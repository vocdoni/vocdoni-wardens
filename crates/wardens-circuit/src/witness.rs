//! Witness of one ballot and its traces. The prover checks natively that the witness opens the
//! package and satisfies the policy before building any trace, so a failing trace is never
//! proved; errors carry no witness data.

use ballot::mode::{BallotError, check_ballot};
use ballot::packing::PackError;
use ballot::params::StarkElectionParams;
use ballot::shake_ref::{ShakePerm, commitment, mask_lane};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use wardens_crypto::{Fp, eval_poly};
use wardens_protocol::package::{Package, PackageWitness};
use zeroize::Zeroizing;

use crate::blind::RingValues;
use crate::config::Val;
use crate::statement::Statement;
use crate::tables::ballot::ballot_trace;
use crate::tables::keccak::{KeccakError, keccak_trace};
use crate::tables::tmss::{TmssError, TmssWitness, tmss_perm, tmss_schedule, tmss_trace};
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
    #[error("table: {0}")]
    Keccak(KeccakError),
}

/// The secret inputs of one ballot proof, checked against its package.
pub struct BallotWitness {
    votes: Zeroizing<Vec<u64>>,
    weight: u64,
    tmss: TmssWitness,
    /// The permutations T_tmss proves, in row order.
    sched: Vec<ShakePerm>,
}

impl BallotWitness {
    /// Checks `w` against the policy and `pkg`: shape, nonce, votes unpacked from the Shamir
    /// constants `coeffs[l][0]` under the mode, and every `e` and `h` recomputed from the
    /// permutations T_tmss proves.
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
        let tmss = TmssWitness::from_package(w, weight);
        let air = st.tmss().ok_or(WitnessError::UnsupportedTable)?;
        let sched = tmss_schedule(air, pkg, &tmss).map_err(WitnessError::Table)?;
        if !opens(&sched, w, pkg, lanes) {
            return Err(WitnessError::Package);
        }
        Ok(BallotWitness {
            votes,
            weight,
            tmss,
            sched,
        })
    }

    /// Full-width traces of every table of `st`, ring filled from `rho`.
    pub fn traces(&self, st: &Statement, rho: &RingValues) -> Result<Traces, WitnessError> {
        let sched = &self.sched;
        // Permutation-index order: T_keccak's permutation `p` is T_tmss's row `p` (`tmss_perm`).
        let in_order = (sched.iter().enumerate()).all(|(r, s)| tmss_perm(s.warden) == r);
        if !in_order {
            return Err(WitnessError::Table(TmssError::Schedule));
        }
        let keccak: Zeroizing<Vec<[u64; 25]>> =
            Zeroizing::new(sched.iter().map(|s| s.input).collect());
        let mut traces = Traces(Vec::with_capacity(st.tables.len()));
        for table in &st.tables {
            let t = match table {
                Table::Ballot(a) => {
                    ballot_trace(a, &self.votes, self.weight).map_err(WitnessError::Ballot)?
                }
                Table::Tmss(a) => tmss_trace(a, sched, &self.tmss).map_err(WitnessError::Table)?,
                Table::Keccak(t) => keccak_trace(t, &keccak).map_err(WitnessError::Keccak)?,
                #[cfg(test)]
                _ => return Err(WitnessError::UnsupportedTable),
            };
            traces.0.push(t);
        }
        fill_ring(&st.tables, &mut traces.0, rho);
        Ok(traces)
    }
}

/// Whether each warden's stream output gives `pkg.h` and, with the shares `f_l(i)` of the
/// witness polynomials, `pkg.e`.
fn opens(sched: &[ShakePerm], w: &PackageWitness, pkg: &Package, lanes: usize) -> bool {
    let mut ok = true;
    for s in sched {
        let at = usize::from(s.warden).wrapping_sub(1);
        ok &= pkg.h.get(at) == Some(&commitment(&s.output));
        for lane in 0..lanes {
            let share = w.coeffs.get(lane).map(|c| eval_poly(c, Fp::from(s.warden)));
            let mask = mask_lane(&s.output, lane).map(Fp::from_u64_reduced);
            let e = share.zip(mask).map(|(s, m)| s + m);
            ok &= e.is_some() && e == pkg.e.get(at * lanes + lane).copied();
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
