//! Native checks of one ballot witness (STATEMENT.md §Statement). Identical to the STARK's
//! `BallotWitness::new`: shape, nonce, votes unpacked from the Shamir constants `coeffs[l][0]`,
//! `check_ballot`, and every warden's commitment recomputed with `wardens_crypto::lattice::
//! commit`. Errors carry no witness value (STATEMENT.md "Failure modes").
//!
//! Witness-vector fill, `h` fill and the hedged pads land in task 11 on top of this; this
//! module owns the pre-prove rejection side.

use wardens_ballot::mode::{BallotError, check_ballot};

// Test-only skip of the native ballot check inside `check_witness` (mirrors
// `wardens_circuit::groups` kill-switch style). Lets a prover run on a package built from
// out-of-mode votes so the ZC-F / ZC-P / ZC-S negative tests reach the proof body
// (STATEMENT.md "Failure modes"). Absent in non-test builds.
#[cfg(test)]
thread_local! {
    static SKIP_BALLOT_CHECK: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Runs `f` with the native-check skip turned on for this thread. Panics across `f`
/// restore the previous state through the guard drop.
#[cfg(test)]
pub fn with_skip_ballot_check<R>(f: impl FnOnce() -> R) -> R {
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            SKIP_BALLOT_CHECK.with(|c| c.set(self.0));
        }
    }
    let _g = Guard(SKIP_BALLOT_CHECK.with(|c| c.replace(true)));
    f()
}

#[cfg(test)]
pub(crate) fn ballot_check_skipped() -> bool {
    SKIP_BALLOT_CHECK.with(|c| c.get())
}

#[cfg(not(test))]
pub(crate) fn ballot_check_skipped() -> bool {
    false
}
use wardens_ballot::packing::PackError;
use wardens_ballot::params::StarkElectionParams;
use wardens_crypto::lattice::{Matrix, R_LEN, commit};
use wardens_crypto::{Fp, eval_poly};
use wardens_protocol::package::{Package, PackageWitness};
use zeroize::Zeroizing;

/// Why a witness cannot be proved. Carries no witness value (mirrors
/// `wardens_circuit::witness::WitnessError`).
#[derive(Debug, thiserror::Error)]
pub enum WitnessError {
    #[error("witness dimensions do not match the policy")]
    Shape,
    #[error("witness nonce is not the package nonce")]
    Nonce,
    #[error("package is for another election")]
    WrongElection,
    #[error("weight outside [1, max_weight]")]
    Weight,
    #[error("lanes do not unpack to a ballot: {0}")]
    Unpack(PackError),
    #[error("ballot breaks the mode: {0}")]
    Ballot(BallotError),
    #[error("witness does not open the package")]
    Package,
}

/// All of `BallotWitness::new`'s native checks in one call. Returns the unpacked votes (zeroed
/// on drop) when the witness passes, so the caller can feed them to the witness-vector fill.
pub fn check_witness(
    p: &StarkElectionParams,
    matrix: &Matrix,
    pkg: &Package,
    w: &PackageWitness,
    weight: u64,
) -> Result<Zeroizing<Vec<u64>>, WitnessError> {
    if pkg.election_id != p.wardens.election_id {
        return Err(WitnessError::WrongElection);
    }
    if weight == 0 || weight > p.max_weight {
        return Err(WitnessError::Weight);
    }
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
        p.packing()
            .unpack_ballot(&p.mode, &constants, weight)
            .map_err(WitnessError::Unpack)?,
    );
    if !ballot_check_skipped() {
        check_ballot(&p.mode, &votes, weight, p.max_weight).map_err(WitnessError::Ballot)?;
    }
    // Recompute every warden's commitment and compare.
    for ((i, r), c) in (1u8..).zip(&w.r).zip(&pkg.commitments) {
        let s: Zeroizing<Vec<Fp>> =
            Zeroizing::new(w.coeffs.iter().map(|f| eval_poly(f, Fp::from(i))).collect());
        let mine = commit(matrix, &s, r).map_err(|_| WitnessError::Package)?;
        if mine != *c {
            return Err(WitnessError::Package);
        }
    }
    Ok(votes)
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_ballot::mode::BallotMode;
    use wardens_ballot::testing::fixture_with_census;
    use wardens_crypto::lattice::Matrix;

    use super::*;

    fn bench_mode() -> BallotMode {
        BallotMode {
            num_fields: 8,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 2,
            max_value_sum: 72,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        }
    }

    #[test]
    fn honest_bench_witness_passes_the_native_checks() {
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(42),
        );
        let matrix = Matrix::for_election(&f.policy.wardens.election_id).unwrap();
        let votes = check_witness(&f.policy, &matrix, &pkg, &w, 7).unwrap();
        assert_eq!(&*votes, &[3, 1, 0, 2, 3, 3, 0, 1]);
    }

    #[test]
    fn wrong_weight_refused() {
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(1),
        );
        let matrix = Matrix::for_election(&f.policy.wardens.election_id).unwrap();
        assert!(matches!(
            check_witness(&f.policy, &matrix, &pkg, &w, 0),
            Err(WitnessError::Weight)
        ));
        assert!(matches!(
            check_witness(&f.policy, &matrix, &pkg, &w, 999),
            Err(WitnessError::Weight)
        ));
    }

    #[test]
    fn tampered_nonce_refused() {
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let (_, pkg, mut w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(2),
        );
        w.nonce[0] ^= 1;
        let matrix = Matrix::for_election(&f.policy.wardens.election_id).unwrap();
        assert!(matches!(
            check_witness(&f.policy, &matrix, &pkg, &w, 7),
            Err(WitnessError::Nonce)
        ));
    }
}
