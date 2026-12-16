//! The per-envelope check (D6.2) that the hub runs at admission, every warden on each offered
//! or caught-up batch, and the SDK on every logged package, so no party trusts another's.
use std::collections::HashSet;

use thiserror::Error;
use wardens_crypto::{Ciphertext, USER_PK_LEN, USER_SIG_LEN, UserPublicKey};

use crate::error::PackageError;
use crate::package::{
    BallotEnvelope, CLOCK_SKEW, ENVELOPE_VERSION, Package, PackageForm, parse_full_package,
    parse_header_of, parse_package, pkg_digest,
};
use crate::params::{Census, ElectionParams, Eligibility, voter_id};
use crate::tags::sig as st;
use crate::validator::{BallotValidator, MAX_PROOF_THREADS, ValidityError};
use crate::wire::{AdmissionError, MAX_BATCH_BYTES, MAX_PROOF_BYTES, batch_bytes};
use crate::{Digest, VoterId};

/// An envelope whose voter is eligible and signed its package; `package.weight` is the
/// voter's census or credential weight. `package` is the public form whatever form was checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eligible {
    pub package: Package,
    pub digest: Digest,
    /// The ciphertexts of a full-form package, in warden order; empty for the public form.
    pub cts: Vec<Ciphertext>,
}

/// Why a warden refuses an offered or caught-up batch.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BatchCheckError {
    #[error("verified election and no ballot validator configured")]
    NoValidator,
    #[error("batch of {bytes} bytes, over MAX_BATCH_BYTES")]
    TooLarge { bytes: usize },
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

/// The one eligibility check (D6.2) of the hub, every warden and the SDK, cheaper than any
/// proof; error mapping in [`AdmissionError`]. `census` is used in census mode only (`None`:
/// nobody is in it); CSP mode takes the key from the params.
///
/// Order, cheapest refusal first (SPEC section 5.2): envelope version, package header, voter key
/// length, voter id, census membership or credential presence and length, weight, `cast_at` in
/// `[start, end + CLOCK_SKEW]`, the CSP credential, then the package body, and last the voter
/// signature. The clock bound is [`check_cast_at`], at the parties that have a clock. `form` is
/// the full form at submission and the public form everywhere else; the signature is over the
/// digest of the public form either way.
pub fn check_eligibility(
    params: &ElectionParams,
    census: Option<&Census>,
    env: &BallotEnvelope,
    form: PackageForm,
) -> Result<Eligible, AdmissionError> {
    if env.version != ENVELOPE_VERSION {
        return Err(AdmissionError::Malformed);
    }
    let header = parse_header_of(params, form, &env.package).map_err(|e| match e {
        PackageError::WrongElection => AdmissionError::WrongElection,
        _ => AdmissionError::Malformed,
    })?;
    if env.voter_pk.len() != USER_PK_LEN {
        return Err(AdmissionError::BadVoterSignature);
    }
    if voter_id(&env.voter_pk) != header.voter_id {
        return Err(AdmissionError::VoterIdMismatch);
    }
    let (weight, csp) = match &params.eligibility {
        Eligibility::Census { .. } => {
            if env.csp_sig.is_some() {
                return Err(AdmissionError::Malformed);
            }
            let weight = census
                .and_then(|c| c.weight(&header.voter_id))
                .ok_or(AdmissionError::NotInCensus)?;
            (weight, None)
        }
        Eligibility::Csp { csp_pk, .. } => {
            let sig = env.csp_sig.as_deref().ok_or(AdmissionError::NoCredential)?;
            if sig.len() != USER_SIG_LEN {
                return Err(AdmissionError::BadCredential);
            }
            (header.weight, Some((csp_pk, sig)))
        }
    };
    if header.weight != weight || (!params.verified() && weight != 1) {
        return Err(AdmissionError::WeightMismatch);
    }
    if header.cast_at < params.start || header.cast_at > params.end.saturating_add(CLOCK_SKEW) {
        return Err(AdmissionError::CastAtOutOfWindow);
    }
    // A voter makes its own key, so a forged credential is the cheapest refusal to reach first.
    if let Some((csp_pk, sig)) = csp {
        csp_pk
            .verify(&header.election_id, &header.voter_id, weight, sig)
            .map_err(|_| AdmissionError::BadCredential)?;
    }
    let (package, cts) = match form {
        PackageForm::Public => (parse_package(params, &env.package), Vec::new()),
        PackageForm::Full => match parse_full_package(params, &env.package) {
            Ok(f) => (Ok(f.package), f.cts),
            Err(e) => (Err(e), Vec::new()),
        },
    };
    let package = package.map_err(|_| AdmissionError::Malformed)?;
    let digest = match form {
        PackageForm::Public => pkg_digest(&env.package),
        PackageForm::Full => package.digest(),
    };
    let pk =
        UserPublicKey::from_bytes(&env.voter_pk).map_err(|_| AdmissionError::BadVoterSignature)?;
    pk.verify(st::BALLOT, &digest, &env.voter_sig)
        .map_err(|_| AdmissionError::BadVoterSignature)?;
    Ok(Eligible {
        package,
        digest,
        cts,
    })
}

/// The hub's admission and a warden's custody: a `cast_at` more than [`CLOCK_SKEW`] ahead of
/// `now` (unix seconds) is refused, so no ballot can be dated past the voter's later ones.
pub fn check_cast_at(cast_at: u64, now: u64) -> Result<(), AdmissionError> {
    if cast_at > now.saturating_add(CLOCK_SKEW) {
        return Err(AdmissionError::CastAtOutOfWindow);
    }
    Ok(())
}

/// The validity proof of an eligible envelope, checked with the weight its package binds. A
/// verified election needs a proof of at most `MAX_PROOF_BYTES`.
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
    validator.check(params, &eligible.package, eligible.package.weight, proof)
}

/// [`check_eligibility`], then [`check_proof`] (any failure there is InvalidProof).
pub fn check_envelope(
    params: &ElectionParams,
    census: Option<&Census>,
    validator: &dyn BallotValidator,
    env: &BallotEnvelope,
    form: PackageForm,
) -> Result<Eligible, AdmissionError> {
    let eligible = check_eligibility(params, census, env, form)?;
    check_proof(params, validator, &eligible, env.validity_proof.as_deref())
        .map_err(|_| AdmissionError::InvalidProof)?;
    Ok(eligible)
}

/// Warden check of a batch: at most `MAX_BATCH_BYTES`, every envelope eligible, no repeat, and
/// in a verified election every proof valid; the lowest failing position is reported.
/// Unverified proofs are skipped, so a warden never refuses what a hub with a stricter injected
/// validator admitted.
pub fn check_batch(
    params: &ElectionParams,
    census: Option<&Census>,
    validator: Option<&dyn BallotValidator>,
    envelopes: &[BallotEnvelope],
    form: PackageForm,
) -> Result<(), BatchCheckError> {
    check_batch_digests(params, census, validator, envelopes, form).map(|_| ())
}

/// [`check_batch`] on at most `threads` threads (the caller's included).
pub fn check_batch_on(
    params: &ElectionParams,
    census: Option<&Census>,
    validator: Option<&dyn BallotValidator>,
    envelopes: &[BallotEnvelope],
    form: PackageForm,
    threads: usize,
) -> Result<(), BatchCheckError> {
    check_batch_digests_on(params, census, validator, envelopes, form, threads).map(|_| ())
}

/// [`check_batch`], returning each package's digest (recomputed here from its bytes) so a caller
/// does not hash the packages again.
pub fn check_batch_digests(
    params: &ElectionParams,
    census: Option<&Census>,
    validator: Option<&dyn BallotValidator>,
    envelopes: &[BallotEnvelope],
    form: PackageForm,
) -> Result<Vec<Digest>, BatchCheckError> {
    let threads = crate::parallel::threads(MAX_PROOF_THREADS);
    check_batch_digests_on(params, census, validator, envelopes, form, threads)
}

/// [`check_batch`] that skips the per-envelope checks (eligibility, signature, proof) where
/// `known` is set, envelopes the caller saw pass them byte for byte; the size limit and the
/// repeat checks still cover every envelope. A `known` of another length checks every envelope.
pub fn check_batch_known(
    params: &ElectionParams,
    census: Option<&Census>,
    validator: Option<&dyn BallotValidator>,
    envelopes: &[BallotEnvelope],
    form: PackageForm,
    known: &[bool],
) -> Result<(), BatchCheckError> {
    let bytes = batch_bytes(envelopes);
    if bytes > MAX_BATCH_BYTES {
        return Err(BatchCheckError::TooLarge { bytes });
    }
    let validator = match validator {
        Some(v) if params.verified() => Some(v),
        None if params.verified() => return Err(BatchCheckError::NoValidator),
        _ => None,
    };
    let known = |i: usize| known.len() == envelopes.len() && known.get(i) == Some(&true);
    let positions: Vec<usize> = (0..envelopes.len()).collect();
    let threads = crate::parallel::threads(MAX_PROOF_THREADS);
    let checked = crate::parallel::map(&positions, threads, |&i| {
        let env = envelopes
            .get(i)
            .ok_or(Fail::Refused(AdmissionError::Malformed))?;
        if known(i) {
            let header = parse_header_of(params, form, &env.package)
                .map_err(|_| Fail::Refused(AdmissionError::Malformed))?;
            let digest = crate::package::pkg_digest_of(params, form, &env.package)
                .map_err(|_| Fail::Refused(AdmissionError::Malformed))?;
            return Ok((digest, header.voter_id, header.nonce));
        }
        let e = check_eligibility(params, census, env, form).map_err(Fail::Refused)?;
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

/// [`check_batch_digests`] on at most `threads` threads (the caller's included).
pub fn check_batch_digests_on(
    params: &ElectionParams,
    census: Option<&Census>,
    validator: Option<&dyn BallotValidator>,
    envelopes: &[BallotEnvelope],
    form: PackageForm,
    threads: usize,
) -> Result<Vec<Digest>, BatchCheckError> {
    let bytes = batch_bytes(envelopes);
    if bytes > MAX_BATCH_BYTES {
        return Err(BatchCheckError::TooLarge { bytes });
    }
    let validator = match validator {
        Some(v) if params.verified() => Some(v),
        None if params.verified() => return Err(BatchCheckError::NoValidator),
        _ => None,
    };
    let checked = crate::parallel::map(envelopes, threads, |env| {
        let e = check_eligibility(params, census, env, form).map_err(Fail::Refused)?;
        if let Some(v) = validator {
            check_proof(params, v, &e, env.validity_proof.as_deref()).map_err(Fail::Proof)?;
        }
        Ok((e.digest, e.package.voter_id, e.package.nonce))
    });
    let mut digests = HashSet::new();
    let mut order = Vec::with_capacity(envelopes.len());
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
        order.push(digest);
    }
    Ok(order)
}
