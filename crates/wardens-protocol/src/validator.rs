//! Pluggable ballot validity (D6.2). Milestone 1 ships only `NoProofValidator`.
use std::collections::BTreeSet;

use thiserror::Error;

use crate::package::{Package, parse_package};
use crate::parallel::first_failure;
use crate::params::ElectionParams;
use crate::wire::MAX_PROOF_BYTES;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidityError {
    #[error("this validator does not accept validity proofs")]
    UnexpectedProof,
    #[error("invalid validity proof: {0}")]
    Invalid(String),
}

pub trait BallotValidator: Send + Sync {
    fn check(
        &self,
        params: &ElectionParams,
        package: &Package,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError>;
}

/// Accepts every well-formed package that carries no proof (honest-voter milestone).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoProofValidator;

impl BallotValidator for NoProofValidator {
    fn check(
        &self,
        _params: &ElectionParams,
        _package: &Package,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        match proof {
            None => Ok(()),
            Some(_) => Err(ValidityError::UnexpectedProof),
        }
    }
}

/// Most threads [`check_verified_batch`] verifies ballot proofs on (fewer on a smaller machine).
pub const MAX_PROOF_THREADS: usize = 8;

/// Warden check of a verified election's batch before it is acked or stored: a validator is
/// injected, there is one proof per package, every package parses for this election with a
/// `(voter_id, nonce)` unique in the batch, and every proof verifies. The proofs are checked in
/// parallel; the error reported is the one of the lowest failing position.
pub fn check_verified_batch(
    params: &ElectionParams,
    validator: Option<&dyn BallotValidator>,
    packages: &[Vec<u8>],
    proofs: &[Vec<u8>],
) -> Result<(), ValidityError> {
    let threads = crate::parallel::threads(MAX_PROOF_THREADS);
    check_verified_batch_on(params, validator, packages, proofs, threads)
}

/// [`check_verified_batch`] on at most `threads` threads (the caller's included).
pub fn check_verified_batch_on(
    params: &ElectionParams,
    validator: Option<&dyn BallotValidator>,
    packages: &[Vec<u8>],
    proofs: &[Vec<u8>],
    threads: usize,
) -> Result<(), ValidityError> {
    let bad = |pos: usize, why: &dyn core::fmt::Display| {
        ValidityError::Invalid(format!("package {pos}: {why}"))
    };
    let validator =
        validator.ok_or_else(|| ValidityError::Invalid("no ballot validator configured".into()))?;
    if proofs.len() != packages.len() {
        return Err(ValidityError::Invalid(format!(
            "{} proofs for {} packages",
            proofs.len(),
            packages.len()
        )));
    }
    let mut seen = BTreeSet::new();
    let mut parsed = Vec::with_capacity(packages.len());
    for (pos, (bytes, proof)) in packages.iter().zip(proofs).enumerate() {
        let pkg = parse_package(params, bytes).map_err(|e| bad(pos, &e))?;
        if !seen.insert((pkg.voter_id, pkg.nonce)) {
            return Err(bad(pos, &"(voter_id, nonce) repeats in the batch"));
        }
        if proof.len() > MAX_PROOF_BYTES {
            return Err(bad(pos, &"proof over MAX_PROOF_BYTES"));
        }
        parsed.push((pkg, proof.as_slice()));
    }
    first_failure(&parsed, threads, |(pkg, proof)| {
        validator.check(params, pkg, Some(proof))
    })
    .map_err(|(pos, e)| bad(pos, &e))
}
