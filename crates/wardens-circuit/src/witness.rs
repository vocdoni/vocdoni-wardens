//! Witness of one ballot and its traces. The prover checks natively that the witness opens the
//! package and satisfies the policy before building any trace, so a failing trace is never
//! proved; errors carry no witness data.

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use wardens_ballot::mode::{BallotError, check_ballot};
use wardens_ballot::packing::PackError;
use wardens_ballot::params::StarkElectionParams;
use wardens_crypto::lattice::{D, Matrix, R_LEN, commit};
use wardens_crypto::{Fp, eval_poly};
use wardens_protocol::package::{Package, PackageWitness};
use zeroize::Zeroizing;

use crate::blind::RingValues;
use crate::config::Val;
use crate::ring::lift;
use crate::statement::Statement;
use crate::tables::ballot::ballot_trace;
use crate::tables::ntt::ntt_trace;
use crate::tables::prod::prod_trace;
use crate::tables::range::range_trace;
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
    #[error("statement has a table without a witness")]
    UnsupportedTable,
}

/// The secret inputs of one ballot proof, checked against its package.
pub struct BallotWitness<'a> {
    votes: Zeroizing<Vec<u64>>,
    weight: u64,
    w: &'a PackageWitness,
}

impl<'a> BallotWitness<'a> {
    /// Checks `w` against the policy and `pkg`: shape, nonce, votes unpacked from the Shamir
    /// constants `coeffs[l][0]` under the mode, and every warden's commitment recomputed from
    /// its shares and `r_i` (`r` is the witness's; the wardens check it against `seed_i`).
    pub fn new(
        p: &StarkElectionParams,
        matrix: &Matrix,
        pkg: &Package,
        w: &'a PackageWitness,
        weight: u64,
    ) -> Result<BallotWitness<'a>, WitnessError> {
        let (nu, theta) = (usize::from(p.wardens.nu), usize::from(p.wardens.theta));
        let lanes = usize::from(p.packing().lanes);
        if w.coeffs.len() != lanes
            || w.coeffs.iter().any(|c| c.len() != theta)
            || w.r.len() != nu
            || w.r.iter().any(|r| r.len() != R_LEN)
            || pkg.commitments.len() != nu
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
        if !opens(matrix, w, pkg) {
            return Err(WitnessError::Package);
        }
        Ok(BallotWitness { votes, weight, w })
    }

    /// Full-width traces of every table of `st`, ring filled from `rho`.
    pub fn traces(&self, st: &Statement, rho: &RingValues) -> Result<Traces, WitnessError> {
        let ntt_air = st.ntt().ok_or(WitnessError::UnsupportedTable)?;
        let lifted = Secret(vec![
            self.w
                .r
                .iter()
                .flat_map(|r| r.iter().map(|&x| lift(x)))
                .collect(),
        ]);
        let (ntt, hats) = ntt_trace(ntt_air, &lifted.0[0]);
        let (mut ntt, hats) = (Traces(vec![ntt]), Secret(hats));
        let mut traces = Traces(Vec::with_capacity(st.tables.len()));
        for table in &st.tables {
            let t = match table {
                Table::Ballot(a) => {
                    ballot_trace(a, &self.votes, self.weight).map_err(WitnessError::Ballot)?
                }
                Table::Ntt(_) => ntt.0.pop().ok_or(WitnessError::UnsupportedTable)?,
                Table::Prod(a) => prod_trace(a, &hats.0, &self.w.coeffs, self.weight),
                Table::Range(a) => {
                    let r: Zeroizing<Vec<i8>> =
                        Zeroizing::new(self.w.r.iter().flat_map(|r| r.iter().copied()).collect());
                    range_trace(a, &r, (ntt_air.height() - ntt_air.used()) * D)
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

/// Whether `commit(matrix, s_i, r_i)` is the package's commitment of every warden `i`, with
/// `s_{i,l} = f_l(i)` from the witness polynomials.
fn opens(matrix: &Matrix, w: &PackageWitness, pkg: &Package) -> bool {
    let mut ok = true;
    for ((i, r), c) in (1u8..).zip(&w.r).zip(&pkg.commitments) {
        let s: Zeroizing<Vec<Fp>> =
            Zeroizing::new(w.coeffs.iter().map(|f| eval_poly(f, Fp::from(i))).collect());
        ok &= commit(matrix, &s, r).is_ok_and(|mine| mine == *c);
    }
    ok
}

/// Field images of `r` (lifted coefficients, transforms); zeroed on drop.
struct Secret(Vec<Vec<Val>>);

impl Drop for Secret {
    fn drop(&mut self) {
        for v in &mut self.0 {
            v.fill(Val::ZERO);
            core::hint::black_box(&*v);
        }
    }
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
