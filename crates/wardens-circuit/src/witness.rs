//! Witness of one ballot and its traces. The prover checks natively that the witness opens the
//! package and satisfies the policy before building any trace, so a failing trace is never
//! proved; errors carry no witness data.

use ballot::blake3_ref::{HashKind, Scheduled, mask_lane};
use ballot::mldsa_ref::MldsaWitness;
use ballot::mode::{BallotError, check_ballot};
use ballot::packing::PackError;
use ballot::params::StarkElectionParams;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use wardens_crypto::Fp;
use wardens_protocol::package::{Package, PackageWitness};
use zeroize::Zeroizing;

use crate::blind::{RING_MAIN, RingValues};
use crate::config::Val;
use crate::statement::Statement;
use crate::tables::ballot::ballot_trace;
use crate::tables::blake3::blake3_trace;
use crate::tables::keccak::keccak_trace;
use crate::tables::poly::poly_trace;
use crate::tables::sib::{SibError, sib_trace};
use crate::tables::sponge::{SpongeError, sponge_trace};
use crate::tables::tmss::{TmssError, TmssWitness, tmss_schedule, tmss_trace};
use crate::tables::{Table, fill_ring};

/// Why a witness cannot be proved. Carries no witness value.
#[derive(Debug, thiserror::Error)]
pub enum WitnessError {
    #[error("witness dimensions do not match the policy")]
    Shape,
    #[error("witness nonce is not the package nonce")]
    Nonce,
    #[error("lanes do not unpack to a ballot: {0}")]
    Unpack(PackError),
    #[error("ballot breaks the mode: {0}")]
    Ballot(BallotError),
    #[error("witness does not open the package")]
    Package,
    #[error("table: {0}")]
    Table(TmssError),
    #[error("statement has a table without a witness")]
    UnsupportedTable,
    #[error("statement needs the credential's ml-dsa witness")]
    Credential,
    #[error("table: {0}")]
    Sponge(SpongeError),
    #[error("table: {0}")]
    Sib(SibError),
}

/// The secret inputs of one ballot proof, checked against its package.
pub struct BallotWitness {
    votes: Zeroizing<Vec<u64>>,
    weight: u64,
    tmss: TmssWitness,
    /// The compressions T_tmss proves, in row order.
    sched: Vec<Scheduled>,
    /// The credential's ML-DSA witness, for T_poly, T_keccak, T_sponge and T_sib.
    mldsa: Option<Box<MldsaWitness>>,
}

impl BallotWitness {
    /// Checks `w` against the policy and `pkg`: shape, nonce, votes unpacked from the Shamir
    /// constants `coeffs[l][0]` under the mode, and every `e` and `h` recomputed from the
    /// compressions T_tmss proves.
    pub fn new(
        p: &StarkElectionParams,
        st: &Statement,
        pkg: &Package,
        w: &PackageWitness,
        weight: u64,
    ) -> Result<BallotWitness, WitnessError> {
        let (nu, theta) = (p.wardens.nu, usize::from(p.wardens.theta));
        let lanes = usize::from(p.packing().lanes);
        if w.coeffs.len() != lanes
            || w.coeffs.iter().any(|c| c.len() != theta)
            || w.keys.len() != usize::from(nu)
        {
            return Err(WitnessError::Shape);
        }
        if w.nonce != pkg.nonce {
            return Err(WitnessError::Nonce);
        }
        let constants: Option<Vec<u64>> = w
            .coeffs
            .iter()
            .map(|c| c.first().map(|x| x.value()))
            .collect();
        let constants = Zeroizing::new(constants.ok_or(WitnessError::Shape)?);
        let votes = Zeroizing::new(
            (p.packing())
                .unpack_ballot(&p.mode, &constants, weight)
                .map_err(WitnessError::Unpack)?,
        );
        check_ballot(&p.mode, &votes, weight, p.max_weight).map_err(WitnessError::Ballot)?;
        let tmss = TmssWitness::from_package(w, nu, weight);
        let air = st.tmss().ok_or(WitnessError::UnsupportedTable)?;
        let sched = tmss_schedule(air, &pkg.election_id, &pkg.voter_id, &pkg.nonce, &tmss)
            .map_err(WitnessError::Table)?;
        if !opens(&sched, &tmss, pkg, lanes) {
            return Err(WitnessError::Package);
        }
        Ok(BallotWitness {
            votes,
            weight,
            tmss,
            sched,
            mldsa: None,
        })
    }

    /// Adds the ML-DSA witness of the credential, which `verify_with_witness` accepted.
    pub fn with_credential(mut self, w: Box<MldsaWitness>) -> Self {
        self.mldsa = Some(w);
        self
    }

    /// Full-width traces of every table of `st`, ring filled from `rho`.
    pub fn traces(&self, st: &Statement, rho: &RingValues) -> Result<Traces, WitnessError> {
        let sched = &self.sched;
        let mldsa = self.mldsa.as_deref();
        let inputs = |perms: usize| {
            (mldsa.and_then(|m| m.keccak_inputs.get(..perms))).ok_or(WitnessError::Credential)
        };
        let mut traces = Traces(Vec::with_capacity(st.tables.len()));
        for table in &st.tables {
            let t = match table {
                Table::Ballot(a) => {
                    ballot_trace(a, &self.votes, self.weight).map_err(WitnessError::Ballot)?
                }
                Table::Tmss(a) => tmss_trace(a, sched, &self.tmss).map_err(WitnessError::Table)?,
                Table::Blake3(b) => blake3_trace(b, sched).map_err(WitnessError::Table)?,
                Table::Keccak(t) => {
                    keccak_trace(t, inputs(t.perms())?).map_err(WitnessError::Sponge)?
                }
                Table::Sponge(a) => {
                    sponge_trace(a, inputs(a.perms())?).map_err(WitnessError::Sponge)?
                }
                Table::Sib(_) => {
                    let m = mldsa.ok_or(WitnessError::Credential)?;
                    sib_trace(&m.sib).map_err(WitnessError::Sib)?
                }
                Table::Poly(a) => poly_trace(a, mldsa.ok_or(WitnessError::Credential)?),
                // Public-data tables: only the ring columns are witness.
                Table::PubC(_) | Table::PubW1(_) | Table::PubCt(_) => {
                    RowMajorMatrix::new(Val::zero_vec(table.height() * RING_MAIN), RING_MAIN)
                }
                #[cfg(test)]
                _ => return Err(WitnessError::UnsupportedTable),
            };
            traces.0.push(t);
        }
        fill_ring(&st.tables, &mut traces.0, rho);
        Ok(traces)
    }
}

/// Whether the schedule's mask outputs plus the shares give `pkg.e` and its last commitment
/// block gives `pkg.h`, for every warden.
fn opens(sched: &[Scheduled], w: &TmssWitness, pkg: &Package, lanes: usize) -> bool {
    let com_blocks = |i: u8| {
        sched
            .iter()
            .filter(|s| s.warden == Some(i) && matches!(s.kind, HashKind::Com(_)))
            .count()
    };
    let mut ok = true;
    for s in sched {
        let Some(i) = s.warden else { continue };
        let at = usize::from(i).wrapping_sub(1);
        let out = Zeroizing::new(s.c.compress());
        match s.kind {
            HashKind::MaskOut(t) => {
                for q in 0..4 {
                    let lane = 4 * usize::from(t) + q;
                    if lane >= lanes {
                        break;
                    }
                    let share = w.shares.get(at).and_then(|s| s.get(lane)).copied();
                    let e = share.map(|s| {
                        Fp::from_u64_reduced(s) + Fp::from_u128_reduced(mask_lane(&out, q))
                    });
                    ok &= e.is_some() && e == pkg.e.get(at * lanes + lane).copied();
                }
            }
            HashKind::Com(b) if usize::from(b) + 1 == com_blocks(i) => {
                let mut h = [0u8; 32];
                for (c, word) in h.as_chunks_mut::<4>().0.iter_mut().zip(out.iter()) {
                    c.copy_from_slice(&word.to_le_bytes());
                }
                ok &= pkg.h.get(at) == Some(&h);
            }
            _ => {}
        }
    }
    ok
}

/// Secret traces; zero-filled on drop, on every path out of the prover.
pub struct Traces(pub Vec<RowMajorMatrix<Val>>);

impl Drop for Traces {
    fn drop(&mut self) {
        for t in &mut self.0 {
            t.values.fill(Val::ZERO);
            core::hint::black_box(&t.values);
        }
    }
}

impl Statement {
    fn tmss(&self) -> Option<&crate::tables::tmss::TmssAir> {
        self.tables.iter().find_map(|t| match t {
            Table::Tmss(a) => Some(a),
            _ => None,
        })
    }
}
