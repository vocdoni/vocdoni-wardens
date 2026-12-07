//! The per-envelope check (D6.2) that the hub runs at admission, every warden on each offered
//! or caught-up batch, and the SDK on every logged package, so no party trusts another's.
use std::collections::HashSet;

use thiserror::Error;
use wardens_crypto::{USER_PK_LEN, UserPublicKey};

use crate::error::PackageError;
use crate::package::{BallotEnvelope, Package, parse_package, pkg_digest};
use crate::params::{Census, ElectionParams, voter_id};
use crate::tags::sig as st;
use crate::validator::{BallotValidator, MAX_PROOF_THREADS, ValidityError};
use crate::wire::{AdmissionError, MAX_PROOF_BYTES};
use crate::{Digest, VoterId};

/// An envelope whose voter is in the census and signed its package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eligible {
    pub package: Package,
    pub digest: Digest,
    /// The voter's census weight.
    pub weight: u64,
}

/// Why a warden refuses an offered or caught-up batch.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BatchCheckError {
    #[error("verified election and no ballot validator configured")]
    NoValidator,
    #[error("package {position}: {error:?}")]
    Refused {
        position: usize,
        error: AdmissionError,
    },
    #[error("package {position}: {error}")]
    Proof {
        position: usize,
        error: ValidityError,
    },
}

enum Fail {
    Refused(AdmissionError),
    Proof(ValidityError),
}

/// Parse for this election (Length/Version/Decode -> Malformed, WrongElection), voter_id ==
/// H(voter_pk) (a key of the wrong length is BadVoterSignature), census -> NotInCensus, then
/// the voter's signature over `pkgDigest` -> BadVoterSignature, cheaper than any proof.
pub fn check_eligibility(
    params: &ElectionParams,
    census: &Census,
    env: &BallotEnvelope,
) -> Result<Eligible, AdmissionError> {
    let package = parse_package(params, &env.package).map_err(|e| match e {
        PackageError::WrongElection => AdmissionError::WrongElection,
        _ => AdmissionError::Malformed,
    })?;
    if env.voter_pk.len() != USER_PK_LEN {
        return Err(AdmissionError::BadVoterSignature);
    }
    if voter_id(&env.voter_pk) != package.voter_id {
        return Err(AdmissionError::VoterIdMismatch);
    }
    let weight = census
        .weight(&package.voter_id)
        .ok_or(AdmissionError::NotInCensus)?;
    let digest = pkg_digest(&env.package);
    let pk =
        UserPublicKey::from_bytes(&env.voter_pk).map_err(|_| AdmissionError::BadVoterSignature)?;
    pk.verify(st::BALLOT, &digest, &env.voter_sig)
        .map_err(|_| AdmissionError::BadVoterSignature)?;
    Ok(Eligible {
        package,
        digest,
        weight,
    })
}

/// The validity proof of an eligible envelope, checked with its census weight. A verified
/// election needs a proof of at most `MAX_PROOF_BYTES`.
pub fn check_proof(
    params: &ElectionParams,
    validator: &dyn BallotValidator,
    eligible: &Eligible,
    proof: Option<&[u8]>,
) -> Result<(), ValidityError> {
    if params.verified() && proof.is_none_or(|p| p.len() > MAX_PROOF_BYTES) {
        return Err(ValidityError::Invalid(
            "missing proof, or over MAX_PROOF_BYTES".into(),
        ));
    }
    validator.check(params, &eligible.package, eligible.weight, proof)
}

/// [`check_eligibility`], then [`check_proof`] (any failure there is InvalidProof).
pub fn check_envelope(
    params: &ElectionParams,
    census: &Census,
    validator: &dyn BallotValidator,
    env: &BallotEnvelope,
) -> Result<Eligible, AdmissionError> {
    let eligible = check_eligibility(params, census, env)?;
    check_proof(params, validator, &eligible, env.validity_proof.as_deref())
        .map_err(|_| AdmissionError::InvalidProof)?;
    Ok(eligible)
}

/// Warden check of a batch before it is acked or stored: [`check_eligibility`] of every
/// envelope, and [`check_proof`] in a verified election, in parallel; then no `pkgDigest` or
/// `(voter_id, nonce)` twice. The error reported is the one of the lowest failing position.
/// An unverified election's proofs are not checked: a hub's injected validator may demand
/// one there, and a warden must not refuse what an honest hub admits.
pub fn check_batch(
    params: &ElectionParams,
    census: &Census,
    validator: Option<&dyn BallotValidator>,
    envelopes: &[BallotEnvelope],
) -> Result<(), BatchCheckError> {
    let threads = crate::parallel::threads(MAX_PROOF_THREADS);
    check_batch_on(params, census, validator, envelopes, threads)
}

/// [`check_batch`] on at most `threads` threads (the caller's included).
pub fn check_batch_on(
    params: &ElectionParams,
    census: &Census,
    validator: Option<&dyn BallotValidator>,
    envelopes: &[BallotEnvelope],
    threads: usize,
) -> Result<(), BatchCheckError> {
    let validator = match validator {
        Some(v) if params.verified() => Some(v),
        None if params.verified() => return Err(BatchCheckError::NoValidator),
        _ => None,
    };
    let checked = crate::parallel::map(envelopes, threads, |env| {
        let e = check_eligibility(params, census, env).map_err(Fail::Refused)?;
        if let Some(v) = validator {
            check_proof(params, v, &e, env.validity_proof.as_deref()).map_err(Fail::Proof)?;
        }
        Ok((e.digest, e.package.voter_id, e.package.nonce))
    });
    let mut digests = HashSet::new();
    let mut nonces: HashSet<(VoterId, [u8; 32])> = HashSet::new();
    for (position, r) in checked.into_iter().enumerate() {
        let (digest, vid, nonce) = r.map_err(|e| match e {
            Fail::Refused(error) => BatchCheckError::Refused { position, error },
            Fail::Proof(error) => BatchCheckError::Proof { position, error },
        })?;
        let dup = if !digests.insert(digest) {
            Some(AdmissionError::DuplicatePackage)
        } else if !nonces.insert((vid, nonce)) {
            Some(AdmissionError::ReusedNonce)
        } else {
            None
        };
        if let Some(error) = dup {
            return Err(BatchCheckError::Refused { position, error });
        }
    }
    Ok(())
}
