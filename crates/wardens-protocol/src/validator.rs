//! Pluggable ballot validity (D6.2). Milestone 1 ships only `NoProofValidator`.
use std::collections::BTreeSet;

use thiserror::Error;

use crate::package::{Package, hold_marker_target, parse_package, pkg_digest};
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

/// Warden check of a verified batch before it is acked or stored: a validator, one proof per slot,
/// packages that parse with a unique `(handle, nonce)` and valid proofs (checked in parallel, the
/// lowest failing position reported); a hold marker has no proof and names no package of the batch.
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
    let digests: BTreeSet<_> = packages.iter().map(|p| pkg_digest(p)).collect();
    let mut targets = BTreeSet::new();
    for (pos, (bytes, proof)) in packages.iter().zip(proofs).enumerate() {
        if let Some(target) = hold_marker_target(bytes) {
            if !proof.is_empty() || digests.contains(&target) || !targets.insert(target) {
                return Err(bad(
                    pos,
                    &"hold marker with a proof, repeated, or for a package of the batch",
                ));
            }
            continue;
        }
        let pkg = parse_package(params, bytes).map_err(|e| bad(pos, &e))?;
        if !seen.insert((pkg.handle, pkg.nonce)) {
            return Err(bad(pos, &"(handle, nonce) repeats in the batch"));
        }
        if proof.len() > MAX_PROOF_BYTES {
            return Err(bad(pos, &"proof over MAX_PROOF_BYTES"));
        }
        parsed.push((pos, pkg, proof.as_slice()));
    }
    first_failure(&parsed, threads, |(_, pkg, proof)| {
        validator.check(params, pkg, Some(proof))
    })
    .map_err(|(i, e)| bad(parsed.get(i).map_or(i, |p| p.0), &e))
}
