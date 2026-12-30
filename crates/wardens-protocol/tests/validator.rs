//! Parallel batch checks: faster than one thread, and the reported failure is the lowest
//! failing position whatever the scheduling.
mod common;

use std::time::{Duration, Instant};

use common::*;
use wardens_protocol::admission::{BatchCheckError, check_batch, check_batch_on};
use wardens_protocol::package::{BallotEnvelope, Package, PackageForm, build_package};
use wardens_protocol::params::{Census, CensusEntry, ElectionParams, voter_id};
use wardens_protocol::validator::{BallotValidator, ValidityError};

/// Sleeps per proof; refuses a proof that starts with 0xFF.
struct Slow;

impl BallotValidator for Slow {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        _: u64,
        p: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        std::thread::sleep(Duration::from_millis(40));
        match p {
            Some([0xFF, ..]) => Err(ValidityError::Invalid("bad".into())),
            _ => Ok(()),
        }
    }

    fn serves(&self, _: &ElectionParams) -> Result<(), ValidityError> {
        Ok(())
    }

    fn max_weight(&self, _: &ElectionParams) -> Option<u64> {
        None
    }

    fn check_census(&self, _: &ElectionParams, _: &[CensusEntry]) -> Result<(), ValidityError> {
        Ok(())
    }
}

/// A batch of `n` signed envelopes, one per voter, proof `[1]` each.
fn batch(n: usize) -> (ElectionParams, Census, Vec<BallotEnvelope>) {
    let mut f = fixture(3, 2, 2, 1, n, 77);
    let params = f.params.clone();
    let envelopes = f
        .voters
        .iter()
        .map(|v| {
            let vid = voter_id(v.public_key().as_bytes());
            let pkg = build_package(
                &f.verified,
                &f.matrix,
                &vid,
                1,
                f.verified.params.start,
                &[1],
                &mut f.rng,
            )
            .unwrap();
            let mut env = BallotEnvelope::sign(&f.params, pkg, v, &mut f.rng).unwrap();
            env.validity_proof = Some(vec![1u8]);
            env
        })
        .collect();
    let census = Census::new(unit_census(&f.census));
    (params, census, envelopes)
}

#[test]
fn proofs_are_checked_in_parallel() {
    let (params, census, envs) = batch(16);
    let t = Instant::now();
    check_batch_on(
        &params,
        Some(&census),
        Some(&Slow),
        &envs,
        PackageForm::Full,
        1,
    )
    .unwrap();
    let one = t.elapsed();
    let t = Instant::now();
    check_batch_on(
        &params,
        Some(&census),
        Some(&Slow),
        &envs,
        PackageForm::Full,
        8,
    )
    .unwrap();
    let eight = t.elapsed();
    assert!(one >= Duration::from_millis(16 * 40), "{one:?}");
    assert!(eight * 3 < one, "8 threads {eight:?}, 1 thread {one:?}");
    check_batch(
        &params,
        Some(&census),
        Some(&Slow),
        &envs,
        PackageForm::Full,
    )
    .unwrap();
}

#[test]
fn the_lowest_failing_position_is_reported() {
    let (params, census, mut envs) = batch(16);
    for i in [11, 5, 14] {
        envs[i].validity_proof = Some(vec![0xFF]);
    }
    for threads in [1, 2, 3, 8, 16] {
        let e = check_batch_on(
            &params,
            Some(&census),
            Some(&Slow),
            &envs,
            PackageForm::Full,
            threads,
        );
        assert_eq!(
            e,
            Err(BatchCheckError::Proof {
                position: 5,
                error: ValidityError::Invalid("bad".into())
            }),
            "{threads} threads"
        );
    }
}
