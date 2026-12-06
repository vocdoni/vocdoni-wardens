//! Parallel ballot-proof checks: faster than one thread, and the reported failure is the lowest
//! failing position whatever the scheduling.
mod common;

use std::time::{Duration, Instant};

use common::*;
use wardens_protocol::package::{Package, build_package};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::validator::{
    BallotValidator, ValidityError, check_verified_batch, check_verified_batch_on,
};

/// Sleeps per proof; refuses a proof that starts with 0xFF.
struct Slow;

impl BallotValidator for Slow {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        p: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        std::thread::sleep(Duration::from_millis(40));
        match p {
            Some([0xFF, ..]) => Err(ValidityError::Invalid("bad".into())),
            _ => Ok(()),
        }
    }
}

fn batch(n: usize) -> (ElectionParams, Vec<Vec<u8>>) {
    let mut f = fixture(3, 2, 2, 1, n, 77);
    let packages = (0..n)
        .map(|v| build_package(&f.verified, &f.census[v], &[1], &mut f.rng).unwrap())
        .collect();
    (f.params.clone(), packages)
}

#[test]
fn proofs_are_checked_in_parallel() {
    let (params, packages) = batch(16);
    let proofs = vec![vec![1u8]; 16];
    let t = Instant::now();
    check_verified_batch_on(&params, Some(&Slow), &packages, &proofs, 1).unwrap();
    let one = t.elapsed();
    let t = Instant::now();
    check_verified_batch_on(&params, Some(&Slow), &packages, &proofs, 8).unwrap();
    let eight = t.elapsed();
    assert!(one >= Duration::from_millis(16 * 40), "{one:?}");
    assert!(eight * 3 < one, "8 threads {eight:?}, 1 thread {one:?}");
    check_verified_batch(&params, Some(&Slow), &packages, &proofs).unwrap();
}

#[test]
fn the_lowest_failing_position_is_reported() {
    let (params, packages) = batch(16);
    let mut proofs = vec![vec![1u8]; 16];
    proofs[11] = vec![0xFF];
    proofs[5] = vec![0xFF];
    proofs[14] = vec![0xFF];
    for threads in [1, 2, 3, 8, 16] {
        let e = check_verified_batch_on(&params, Some(&Slow), &packages, &proofs, threads);
        assert_eq!(
            e,
            Err(ValidityError::Invalid(
                "package 5: invalid validity proof: bad".into()
            )),
            "{threads} threads"
        );
    }
}

#[test]
fn hold_markers_pass_without_a_proof_and_only_for_packages_outside_the_batch() {
    use wardens_protocol::package::{hold_marker, pkg_digest};
    let (params, mut packages) = batch(3);
    let held = packages.pop().unwrap();
    let mut proofs = vec![vec![1u8]; 2];
    packages.insert(1, hold_marker(&pkg_digest(&held)));
    proofs.insert(1, Vec::new());
    check_verified_batch_on(&params, Some(&Slow), &packages, &proofs, 2).unwrap();
    // A marker with a proof, a repeated marker, or one for a package of the batch is refused.
    let mut with_proof = proofs.clone();
    with_proof[1] = vec![1];
    assert!(check_verified_batch_on(&params, Some(&Slow), &packages, &with_proof, 2).is_err());
    let mut twice = packages.clone();
    twice.push(packages[1].clone());
    let mut twice_proofs = proofs.clone();
    twice_proofs.push(Vec::new());
    assert!(check_verified_batch_on(&params, Some(&Slow), &twice, &twice_proofs, 2).is_err());
    let mut own = packages.clone();
    own[1] = hold_marker(&pkg_digest(&packages[0]));
    assert!(check_verified_batch_on(&params, Some(&Slow), &own, &proofs, 2).is_err());
    // Positions in errors count the marker slots.
    let mut bad = proofs.clone();
    bad[2] = vec![0xFF];
    assert_eq!(
        check_verified_batch_on(&params, Some(&Slow), &packages, &bad, 2),
        Err(ValidityError::Invalid(
            "package 2: invalid validity proof: bad".into()
        ))
    );
}
