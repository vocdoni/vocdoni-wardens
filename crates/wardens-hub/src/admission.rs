//! Batch admission (D6.2, AC-E11): per-envelope checks before anything is offered to wardens.
use std::collections::HashSet;

use wardens_crypto::{USER_PK_LEN, UserPublicKey};
use wardens_protocol::error::PackageError;
use wardens_protocol::package::{BallotEnvelope, parse_package, pkg_digest};
use wardens_protocol::params::{ElectionParams, voter_id};
use wardens_protocol::tags::sig as st;
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::AdmissionError;
use wardens_protocol::{Digest, VoterId};

/// The election's census as a lookup set.
#[derive(Clone, Debug, Default)]
pub struct CensusSet(HashSet<VoterId>);

impl CensusSet {
    pub fn new(ids: impl IntoIterator<Item = VoterId>) -> Self {
        CensusSet(ids.into_iter().collect())
    }

    pub fn contains(&self, id: &VoterId) -> bool {
        self.0.contains(id)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// An admitted batch, in submission order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedBatch {
    pub packages: Vec<Vec<u8>>,
    pub digests: Vec<Digest>,
    pub voter_ids: Vec<VoterId>,
    pub nonces: Vec<[u8; 32]>,
}

/// D6.2 per-envelope checks in this order: parse (Length/Version/Decode -> Malformed,
/// WrongElection -> WrongElection), voter_id == H(voter_pk) (else VoterIdMismatch; a voter_pk of
/// the wrong length is BadVoterSignature), census -> NotInCensus, voter_sig -> BadVoterSignature,
/// validator -> InvalidProof, in-batch duplicate pkgDigest -> DuplicatePackage, in-batch
/// duplicate (voter_id, nonce) -> ReusedNonce. CPU-bound: callers run it in `spawn_blocking`.
/// Every envelope is checked; each failing one is reported once, with its first error.
pub fn admit(
    params: &ElectionParams,
    census: &CensusSet,
    validator: &dyn BallotValidator,
    envelopes: &[BallotEnvelope],
) -> Result<AdmittedBatch, Vec<(u32, AdmissionError)>> {
    let mut errors = Vec::new();
    let mut batch = AdmittedBatch {
        packages: Vec::with_capacity(envelopes.len()),
        digests: Vec::with_capacity(envelopes.len()),
        voter_ids: Vec::with_capacity(envelopes.len()),
        nonces: Vec::with_capacity(envelopes.len()),
    };
    let mut seen_digests = HashSet::new();
    let mut seen_nonces = HashSet::new();
    for (pos, env) in envelopes.iter().enumerate() {
        let pos = u32::try_from(pos).unwrap_or(u32::MAX);
        match check_one(params, census, validator, env) {
            Err(e) => errors.push((pos, e)),
            Ok((digest, vid, nonce)) => {
                if !seen_digests.insert(digest) {
                    errors.push((pos, AdmissionError::DuplicatePackage));
                } else if !seen_nonces.insert((vid, nonce)) {
                    errors.push((pos, AdmissionError::ReusedNonce));
                } else {
                    batch.packages.push(env.package.clone());
                    batch.digests.push(digest);
                    batch.voter_ids.push(vid);
                    batch.nonces.push(nonce);
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(batch)
    } else {
        Err(errors)
    }
}

fn check_one(
    params: &ElectionParams,
    census: &CensusSet,
    validator: &dyn BallotValidator,
    env: &BallotEnvelope,
) -> Result<(Digest, VoterId, [u8; 32]), AdmissionError> {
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
    if !census.contains(&package.voter_id) {
        return Err(AdmissionError::NotInCensus);
    }
    let digest = pkg_digest(&env.package);
    let pk =
        UserPublicKey::from_bytes(&env.voter_pk).map_err(|_| AdmissionError::BadVoterSignature)?;
    pk.verify(st::BALLOT, &digest, &env.voter_sig)
        .map_err(|_| AdmissionError::BadVoterSignature)?;
    validator
        .check(params, &package, env.validity_proof.as_deref())
        .map_err(|_| AdmissionError::InvalidProof)?;
    Ok((digest, package.voter_id, package.nonce))
}
