//! Witness of one ballot and its traces. The prover checks natively that the witness opens the
//! package and satisfies the policy before building any trace, so a failing trace is never
//! proved; errors carry no witness data.

use ballot::mldsa_ref::MldsaWitness;
use ballot::mode::{BallotError, check_ballot};
use ballot::packing::PackError;
use ballot::params::StarkElectionParams;
use ballot::shake_ref::{ShakePerm, commitment, mask_lane};
use ballot::witness::VoterWitness;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use wardens_crypto::{Fp, eval_poly};
use wardens_protocol::package::{Package, PackageWitness};
use zeroize::Zeroizing;

use crate::blind::RingValues;
use crate::config::Val;
use crate::statement::Statement;
use crate::tables::ballot::ballot_trace;
use crate::tables::keccak::keccak_trace;
use crate::tables::poly::poly_trace;
use crate::tables::sib::{SibError, sib_trace};
use crate::tables::sponge::{SPONGE_PERMS, SpongeError, sponge_trace};
use crate::tables::tmss::{TmssError, TmssWitness, check_schedule, tmss_schedule, tmss_trace};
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
    /// The permutations T_tmss proves, in row order: the streams, voter_id, the handle.
    sched: Vec<ShakePerm>,
    /// The credential's ML-DSA witness, for T_poly, T_keccak, T_sponge and T_sib.
    mldsa: Option<Box<MldsaWitness>>,
}

impl BallotWitness {
    /// Checks `vw` against the policy and `pkg`: shape, nonce, votes unpacked from the Shamir
    /// constants `coeffs[l][0]` under the mode, and every `e` and `h` recomputed from the
    /// permutations T_tmss proves. The handle is checked with the credential, by the caller.
    pub fn new(
        p: &StarkElectionParams,
        st: &Statement,
        pkg: &Package,
        vw: &VoterWitness,
        weight: u64,
    ) -> Result<BallotWitness, WitnessError> {
        let w = &vw.package;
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
        let tmss = TmssWitness::from_package(vw, weight);
        let air = st.tmss().ok_or(WitnessError::UnsupportedTable)?;
        let sched = tmss_schedule(air, pkg, &tmss).map_err(WitnessError::Table)?;
        let streams = sched.get(..usize::from(nu)).ok_or(WitnessError::Shape)?;
        if !opens(streams, w, pkg, lanes) {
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
        let sponge = (mldsa.and_then(|m| m.keccak_inputs.get(..SPONGE_PERMS)))
            .ok_or(WitnessError::Credential)?;
        // Permutation-index order: the ML-DSA sponge, then T_tmss's rows, row `r` at index
        // `SPONGE_PERMS + r`.
        let air = st.tmss().ok_or(WitnessError::UnsupportedTable)?;
        check_schedule(air, sched).map_err(WitnessError::Table)?;
        let mut keccak: Zeroizing<Vec<[u64; 25]>> =
            Zeroizing::new(Vec::with_capacity(SPONGE_PERMS + sched.len()));
        keccak.extend_from_slice(sponge);
        keccak.extend(sched.iter().map(|s| s.input));
        let mut traces = Traces(Vec::with_capacity(st.tables.len()));
        for table in &st.tables {
            let t = match table {
                Table::Ballot(a) => {
                    ballot_trace(a, &self.votes, self.weight).map_err(WitnessError::Ballot)?
                }
                Table::Tmss(a) => tmss_trace(a, sched, &self.tmss).map_err(WitnessError::Table)?,
                Table::Keccak(t) => keccak_trace(t, &keccak).map_err(WitnessError::Sponge)?,
                Table::Sponge(a) => sponge_trace(a, sponge).map_err(WitnessError::Sponge)?,
                Table::Sib(_) => {
                    let m = mldsa.ok_or(WitnessError::Credential)?;
                    sib_trace(&m.sib).map_err(WitnessError::Sib)?
                }
                Table::Poly(a) => poly_trace(a, mldsa.ok_or(WitnessError::Credential)?),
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
