//! The statement of one election: its table set in ring order (= instance order) and heights,
//! derived from the policy alone (plan §Levels). The verifier rebuilds it; nothing here comes
//! from a proof.

use std::sync::Arc;

use ballot::cspvk::CspVk;
use ballot::params::{Level, PolicyError, StarkElectionParams};

use crate::stark::StarkError;
use crate::tables::Table;
use crate::tables::ballot::BallotAir;
use crate::tables::blake3::Blake3Table;
use crate::tables::tmss::{TmssAir, TmssError};

/// L1 extras: `c_tilde`.
pub const EXTRAS_LEN_L1: usize = 48;
/// L2 extras: `c_tilde (48) || w1Encode (768) || weight u64 LE (8)`.
pub const EXTRAS_LEN_L2: usize = 48 + 768 + 8;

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
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error("another policy is registered for this election")]
    Conflict,
}

/// Per-ballot public data of L1/L2, decoded from the proof's extras and rebuilt into the
/// preprocessed columns of the `Pub*` tables (filled by the L1/L2 tasks).
#[derive(Clone, Debug, Default)]
pub struct LevelExtras {
    pub c_tilde: Option<[u8; 48]>,
    pub w1: Option<Box<[[u8; 256]; 6]>>,
    pub weight: Option<u64>,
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
    /// `vk` is needed from L2 on, `extras` exactly at L1/L2.
    pub fn new(
        p: &StarkElectionParams,
        _vk: Option<&Arc<CspVk>>,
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
        let tables = vec![
            Table::Ballot(BallotAir::new(p)?),
            Table::Tmss(tmss),
            Table::Blake3(blake3),
        ];
        let complete = match p.level {
            #[cfg(feature = "dev-no-credential")]
            Level::DevNoCredential => true,
            // The credential tables are appended here by the L2, L1 and L0 tasks.
            Level::L0 | Level::L1 | Level::L2 => false,
        };
        if !complete {
            return Err(CircuitError::UnsupportedLevel);
        }
        let heights = tables.iter().map(Table::height).collect();
        Ok(Statement {
            level: p.level,
            tables,
            heights,
        })
    }
}
