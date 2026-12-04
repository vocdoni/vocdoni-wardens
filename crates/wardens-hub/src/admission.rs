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

/// Upper bound on admission worker threads, and the smallest envelope count worth a thread.
const MAX_ADMIT_THREADS: usize = 8;
const MIN_CHUNK: usize = 8;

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
    admit_owned(params, census, validator, envelopes.to_vec())
}

/// Same as [`admit`], moving each package into the result instead of copying it. The pure
/// per-envelope checks run on up to [`MAX_ADMIT_THREADS`] threads; duplicate detection stays
/// sequential so the outcome is independent of the thread count.
pub fn admit_owned(
    params: &ElectionParams,
    census: &CensusSet,
    validator: &dyn BallotValidator,
    envelopes: Vec<BallotEnvelope>,
) -> Result<AdmittedBatch, Vec<(u32, AdmissionError)>> {
    let checked = check_all(params, census, validator, &envelopes);
    let mut errors = Vec::new();
    let mut batch = AdmittedBatch {
        packages: Vec::with_capacity(envelopes.len()),
        digests: Vec::with_capacity(envelopes.len()),
        voter_ids: Vec::with_capacity(envelopes.len()),
        nonces: Vec::with_capacity(envelopes.len()),
    };
    let mut seen_digests = HashSet::new();
    let mut seen_nonces = HashSet::new();
    for (pos, (env, res)) in envelopes.into_iter().zip(checked).enumerate() {
        let pos = u32::try_from(pos).unwrap_or(u32::MAX);
        match res {
            Err(e) => errors.push((pos, e)),
            Ok((digest, vid, nonce)) => {
                if !seen_digests.insert(digest) {
                    errors.push((pos, AdmissionError::DuplicatePackage));
                } else if !seen_nonces.insert((vid, nonce)) {
                    errors.push((pos, AdmissionError::ReusedNonce));
                } else {
                    batch.packages.push(env.package);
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

type Checked = Result<(Digest, VoterId, [u8; 32]), AdmissionError>;

/// `check_one` for every envelope, in input order, split over scoped threads.
fn check_all(
    params: &ElectionParams,
    census: &CensusSet,
    validator: &dyn BallotValidator,
    envelopes: &[BallotEnvelope],
) -> Vec<Checked> {
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(MAX_ADMIT_THREADS)
        .min(envelopes.len().div_ceil(MIN_CHUNK))
        .max(1);
    if threads == 1 {
        return envelopes
            .iter()
            .map(|e| check_one(params, census, validator, e))
            .collect();
    }
    let chunk = envelopes.len().div_ceil(threads);
    std::thread::scope(|s| {
        let handles: Vec<_> = envelopes
            .chunks(chunk)
            .map(|part| {
                s.spawn(move || {
                    part.iter()
                        .map(|e| check_one(params, census, validator, e))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .collect()
    })
}

fn check_one(
    params: &ElectionParams,
    census: &CensusSet,
    validator: &dyn BallotValidator,
    env: &BallotEnvelope,
) -> Checked {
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
