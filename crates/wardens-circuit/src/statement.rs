//! The statement of one election: its table set in ring order (= instance order) and heights,
//! derived from the policy alone (plan §Levels). The verifier rebuilds it; nothing here comes
//! from a proof.

use std::sync::Arc;

use ballot::cspvk::CspVk;
use ballot::mldsa_ref::{C_TILDE_LEN, K, MldsaError, MldsaWitness, N, W1_ENC_LEN, w1_encode};
use ballot::params::{Level, PolicyError, StarkElectionParams};

use crate::stark::StarkError;
use crate::tables::Table;
use crate::tables::ballot::BallotAir;
use crate::tables::blake3::Blake3Table;
use crate::tables::keccak::KeccakTable;
use crate::tables::poly::PolyAir;
use crate::tables::pubdata::{PubCAir, PubCtAir, PubW1Air, challenge};
use crate::tables::sib::SibAir;
use crate::tables::sponge::{PERMS_L0, PERMS_L1, SpongeAir, SpongeError};
use crate::tables::tmss::{TmssAir, TmssError};

/// L1 extras: `c_tilde`.
pub const EXTRAS_LEN_L1: usize = C_TILDE_LEN;
/// L2 extras: `c_tilde (48) || w1Encode (768) || weight u64 LE (8)`.
pub const EXTRAS_LEN_L2: usize = C_TILDE_LEN + W1_ENC_LEN + 8;

#[derive(Debug, thiserror::Error)]
pub enum CircuitError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("level not supported by this build")]
    UnsupportedLevel,
    #[error("public extras missing or not allowed at this level")]
    Extras,
    #[error("table shape: {0}")]
    Table(#[from] TmssError),
    #[error("table shape: {0}")]
    Sponge(#[from] SpongeError),
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error("another policy is registered for this election")]
    Conflict,
    #[error("csp key or public challenge: {0}")]
    Mldsa(#[from] MldsaError),
}

/// Per-ballot public data of L1/L2, decoded from the proof's extras and rebuilt into the
/// preprocessed columns of the `Pub*` tables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LevelExtras {
    pub c_tilde: Option<[u8; C_TILDE_LEN]>,
    pub w1: Option<Box<[[u8; N]; K]>>,
    pub weight: Option<u64>,
}

impl LevelExtras {
    /// What a proof at `level` publishes of the credential witness `w` of weight `weight`;
    /// `None` at levels without extras.
    pub fn from_witness(level: Level, w: &MldsaWitness, weight: u64) -> Option<LevelExtras> {
        match level {
            Level::L1 => Some(LevelExtras {
                c_tilde: Some(w.c_tilde),
                ..LevelExtras::default()
            }),
            Level::L2 => Some(LevelExtras {
                c_tilde: Some(w.c_tilde),
                w1: Some(Box::new(w.w1)),
                weight: Some(weight),
            }),
            _ => None,
        }
    }

    /// The extras bytes of `level` (plan §Levels); `None` if a field the level needs is
    /// missing.
    pub fn encode(&self, level: Level) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(extras_len(level)?);
        out.extend_from_slice(self.c_tilde.as_ref()?);
        if level == Level::L2 {
            out.extend_from_slice(&w1_encode(self.w1.as_ref()?));
            out.extend_from_slice(&self.weight?.to_le_bytes());
        }
        Some(out)
    }

    /// Decodes exactly `extras_len(level)` bytes. Every w1 coefficient is a nibble, so `< 16`
    /// holds by decoding.
    pub fn decode(level: Level, bytes: &[u8]) -> Result<LevelExtras, CircuitError> {
        if Some(bytes.len()) != extras_len(level) {
            return Err(CircuitError::Extras);
        }
        let (c_tilde, rest) = bytes
            .split_first_chunk::<C_TILDE_LEN>()
            .ok_or(CircuitError::Extras)?;
        let mut extras = LevelExtras {
            c_tilde: Some(*c_tilde),
            ..LevelExtras::default()
        };
        if level == Level::L2 {
            let (enc, weight) = rest
                .split_first_chunk::<W1_ENC_LEN>()
                .ok_or(CircuitError::Extras)?;
            let weight: [u8; 8] = weight.try_into().map_err(|_| CircuitError::Extras)?;
            let mut w1 = Box::new([[0u8; N]; K]);
            for (poly, bytes) in w1.iter_mut().zip(enc.as_chunks::<{ N / 2 }>().0) {
                for (pair, &b) in poly.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
                    *pair = [b & 15, b >> 4];
                }
            }
            extras.w1 = Some(w1);
            extras.weight = Some(u64::from_le_bytes(weight));
        }
        Ok(extras)
    }
}

/// Tables in instance order and their heights.
#[derive(Clone, Debug)]
pub struct Statement {
    pub level: Level,
    pub tables: Vec<Table>,
    pub heights: Vec<usize>,
}

/// Bytes of public extras after the framed proof at `level`; `None` for the unframed format.
pub fn extras_len(level: Level) -> Option<usize> {
    match level {
        Level::L1 => Some(EXTRAS_LEN_L1),
        Level::L2 => Some(EXTRAS_LEN_L2),
        _ => None,
    }
}

/// Whether the statement at `level` is the same for every ballot of an election, so its
/// setup can be cached (L0, Dev); L1/L2 rebuild per ballot from the extras.
pub fn per_election(level: Level) -> bool {
    extras_len(level).is_none()
}

impl Statement {
    /// `vk` is needed from L2 on, `extras` exactly at L1/L2. At L1/L2, `c` is SampleInBall of
    /// the public `c_tilde`; PubC carries `c`, PubW1 `w1` (L2) and PubCt `c_tilde` (L1) in
    /// their preprocessed columns. At L0, T_sib proves `c` from the private challenge.
    pub fn new(
        p: &StarkElectionParams,
        vk: Option<&Arc<CspVk>>,
        extras: Option<&LevelExtras>,
    ) -> Result<Statement, CircuitError> {
        p.validate()?;
        if extras.is_some() == per_election(p.level) {
            return Err(CircuitError::Extras);
        }
        // T_tmss: credential digest rows at L0/L1, weight public value at L2.
        let (digest_rows, weight_pv) = match p.level {
            Level::L0 | Level::L1 => (true, false),
            Level::L2 => (false, true),
            #[cfg(feature = "dev-no-credential")]
            Level::DevNoCredential => (false, false),
        };
        let tmss = TmssAir::new(
            p.wardens.nu,
            p.wardens.theta,
            p.packing().lanes,
            digest_rows,
            weight_pv,
        )?;
        let blake3 = Blake3Table::new(tmss.hash_rows())?;
        let mut tables = vec![
            Table::Ballot(BallotAir::new(p)?),
            Table::Tmss(tmss),
            Table::Blake3(blake3),
        ];
        match p.level {
            #[cfg(feature = "dev-no-credential")]
            Level::DevNoCredential => {}
            Level::L2 => {
                let vk = vk.ok_or(CircuitError::Extras)?;
                let x = extras.ok_or(CircuitError::Extras)?;
                let (Some(c_tilde), Some(w1), Some(_)) = (&x.c_tilde, &x.w1, x.weight) else {
                    return Err(CircuitError::Extras);
                };
                tables.extend([
                    Table::Poly(PolyAir::new(vk.clone())),
                    Table::PubC(PubCAir::new(&challenge(c_tilde)?)),
                    Table::PubW1(PubW1Air::new(w1)),
                ]);
            }
            Level::L1 => {
                let vk = vk.ok_or(CircuitError::Extras)?;
                let x = extras.ok_or(CircuitError::Extras)?;
                let (Some(c_tilde), None, None) = (&x.c_tilde, &x.w1, x.weight) else {
                    return Err(CircuitError::Extras);
                };
                tables.extend([
                    Table::Keccak(KeccakTable::new(PERMS_L1)?),
                    Table::Sponge(SpongeAir::new(PERMS_L1, &vk.tr)?),
                    Table::Poly(PolyAir::new(vk.clone())),
                    Table::PubC(PubCAir::new(&challenge(c_tilde)?)),
                    Table::PubCt(PubCtAir::new(c_tilde)),
                ]);
            }
            // Nothing of the credential is public: T_sib derives `c` from the sponge's squeeze.
            Level::L0 => {
                let vk = vk.ok_or(CircuitError::Extras)?;
                tables.extend([
                    Table::Keccak(KeccakTable::new(PERMS_L0)?),
                    Table::Sponge(SpongeAir::new(PERMS_L0, &vk.tr)?),
                    Table::Sib(SibAir),
                    Table::Poly(PolyAir::new(vk.clone())),
                ]);
            }
        }
        let heights = tables.iter().map(Table::height).collect();
        Ok(Statement {
            level: p.level,
            tables,
            heights,
        })
    }
}
