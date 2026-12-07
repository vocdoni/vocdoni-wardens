//! Batch admission (D6.2, AC-E11): per-envelope checks before anything is offered to wardens.
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use wardens_crypto::{USER_PK_LEN, UserPublicKey};
use wardens_protocol::error::PackageError;
use wardens_protocol::package::{BallotEnvelope, parse_package, pkg_digest};
use wardens_protocol::params::{ElectionParams, voter_id};
use wardens_protocol::tags::sig as st;
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::{AdmissionError, MAX_PROOF_BYTES};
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
    /// Verified elections: each package's validity proof, forwarded to the wardens and stored
    /// with the batch. Empty otherwise.
    pub proofs: Vec<Vec<u8>>,
}

/// D6.2 per-envelope checks in this order: parse (Length/Version/Decode -> Malformed,
/// WrongElection -> WrongElection), voter_id == H(voter_pk) (else VoterIdMismatch; a voter_pk of
/// the wrong length is BadVoterSignature), census -> NotInCensus, voter_sig -> BadVoterSignature,
/// validator -> InvalidProof, in-batch duplicate pkgDigest -> DuplicatePackage, in-batch
/// duplicate (voter_id, nonce) -> ReusedNonce. In a verified election a missing proof or one over
/// `MAX_PROOF_BYTES` is InvalidProof. CPU-bound: callers run it in `spawn_blocking`.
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
/// per-envelope checks run on up to [`MAX_ADMIT_THREADS`] threads under a global cap; duplicate
/// detection stays sequential so the outcome is independent of the thread count.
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
        proofs: Vec::new(),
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
                    if params.verified() {
                        batch.proofs.push(env.validity_proof.unwrap_or_default());
                    }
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

/// Extra admission threads alive across all batches, capped at the core count so concurrent
/// admissions neither oversubscribe the cores nor multiply OS threads per batch.
static EXTRA_THREADS: AtomicUsize = AtomicUsize::new(0);

/// A share of an extra-thread budget, returned on drop.
struct ThreadLease<'a> {
    pool: &'a AtomicUsize,
    n: usize,
}

impl<'a> ThreadLease<'a> {
    /// Up to `want` threads of `pool`'s `cap`; zero when the budget is spent.
    fn take(pool: &'a AtomicUsize, cap: usize, want: usize) -> Self {
        let mut n = 0;
        let _ = pool.try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
            n = want.min(cap.saturating_sub(used));
            (n > 0).then_some(used + n)
        });
        ThreadLease { pool, n }
    }
}

impl Drop for ThreadLease<'_> {
    fn drop(&mut self) {
        if self.n > 0 {
            self.pool.fetch_sub(self.n, Ordering::AcqRel);
        }
    }
}

/// `check_one` for every envelope, in input order. The caller's thread checks the first chunk;
/// the others go to scoped threads leased from [`EXTRA_THREADS`], and a chunk whose thread cannot
/// be spawned is checked on the caller's thread.
fn check_all(
    params: &ElectionParams,
    census: &CensusSet,
    validator: &dyn BallotValidator,
    envelopes: &[BallotEnvelope],
) -> Vec<Checked> {
    let check = |part: &[BallotEnvelope]| -> Vec<Checked> {
        part.iter()
            .map(|e| check_one(params, census, validator, e))
            .collect()
    };
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let threads = cores
        .min(MAX_ADMIT_THREADS)
        .min(envelopes.len().div_ceil(MIN_CHUNK))
        .max(1);
    let lease = ThreadLease::take(&EXTRA_THREADS, cores, threads - 1);
    if lease.n == 0 {
        return check(envelopes);
    }
    let mut chunks = envelopes.chunks(envelopes.len().div_ceil(lease.n + 1));
    let own = chunks.next().unwrap_or_default();
    std::thread::scope(|s| {
        let spawned: Vec<_> = chunks
            .map(|part| {
                std::thread::Builder::new()
                    .spawn_scoped(s, move || check(part))
                    .map_err(|_| part)
            })
            .collect();
        let mut out = check(own);
        for h in spawned {
            match h {
                Ok(h) => out.extend(h.join().unwrap_or_else(|p| std::panic::resume_unwind(p))),
                Err(part) => out.extend(check(part)),
            }
        }
        out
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
    if params.verified()
        && env
            .validity_proof
            .as_ref()
            .is_none_or(|p| p.len() > MAX_PROOF_BYTES)
    {
        return Err(AdmissionError::InvalidProof);
    }
    validator
        .check(params, &package, env.validity_proof.as_deref())
        .map_err(|_| AdmissionError::InvalidProof)?;
    Ok((digest, package.voter_id, package.nonce))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_leases_share_one_capped_budget() {
        let pool = AtomicUsize::new(0);
        let a = ThreadLease::take(&pool, 4, 3);
        let b = ThreadLease::take(&pool, 4, 3);
        let c = ThreadLease::take(&pool, 4, 3);
        assert_eq!((a.n, b.n, c.n), (3, 1, 0));
        drop(a);
        assert_eq!(ThreadLease::take(&pool, 4, 7).n, 3);
        drop((b, c));
        assert_eq!(pool.load(Ordering::SeqCst), 0);
    }
}
