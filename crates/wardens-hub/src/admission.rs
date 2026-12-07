//! Batch admission (D6.2, AC-E11): per-envelope checks before anything is offered to wardens.
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use wardens_protocol::admission::check_envelope;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::{Census, ElectionParams};
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::AdmissionError;
use wardens_protocol::{Digest, VoterId};

/// Upper bound on admission worker threads, and the smallest envelope count worth a thread.
const MAX_ADMIT_THREADS: usize = 8;
const MIN_CHUNK: usize = 8;

/// An admitted batch, in submission order. Each envelope keeps its voter key and signature,
/// which every warden checks again; `digests`, `voter_ids` and `nonces` follow its order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedBatch {
    pub envelopes: Vec<BallotEnvelope>,
    pub digests: Vec<Digest>,
    pub voter_ids: Vec<VoterId>,
    pub nonces: Vec<[u8; 32]>,
}

impl AdmittedBatch {
    pub fn with_capacity(n: usize) -> AdmittedBatch {
        AdmittedBatch {
            envelopes: Vec::with_capacity(n),
            digests: Vec::with_capacity(n),
            voter_ids: Vec::with_capacity(n),
            nonces: Vec::with_capacity(n),
        }
    }

    pub fn len(&self) -> usize {
        self.envelopes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.envelopes.is_empty()
    }

    /// Keeps the envelopes for which `keep(digest)` holds, in order.
    pub fn retain(&mut self, keep: impl Fn(&Digest) -> bool) {
        let n = self.len();
        let old = std::mem::replace(self, AdmittedBatch::with_capacity(n));
        let rows = old
            .envelopes
            .into_iter()
            .zip(old.digests)
            .zip(old.voter_ids.into_iter().zip(old.nonces));
        for ((env, d), (vid, nonce)) in rows {
            if keep(&d) {
                self.push(env, d, vid, nonce);
            }
        }
    }

    pub fn push(
        &mut self,
        env: BallotEnvelope,
        digest: Digest,
        voter_id: VoterId,
        nonce: [u8; 32],
    ) {
        self.envelopes.push(env);
        self.digests.push(digest);
        self.voter_ids.push(voter_id);
        self.nonces.push(nonce);
    }

    /// Test hook of a dishonest hub that skips admission: nothing is checked.
    #[cfg(feature = "test-hooks")]
    pub fn unchecked(envelopes: Vec<BallotEnvelope>) -> AdmittedBatch {
        let mut b = AdmittedBatch::with_capacity(envelopes.len());
        for env in envelopes {
            b.push_unchecked(env);
        }
        b
    }

    /// Test hook: appends `env` with its digest, voter id and nonce read from its bytes.
    #[cfg(feature = "test-hooks")]
    pub fn push_unchecked(&mut self, env: BallotEnvelope) {
        let field = |at: usize| {
            env.package
                .get(at..at + 32)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0; 32])
        };
        let (vid, nonce) = (field(33), field(65));
        let digest = wardens_protocol::package::pkg_digest(&env.package);
        self.push(env, digest, vid, nonce);
    }
}

/// D6.2 per-envelope checks ([`check_envelope`], shared with the wardens and the SDK), then
/// in-batch duplicate pkgDigest -> DuplicatePackage and duplicate (voter_id, nonce) ->
/// ReusedNonce. CPU-bound: callers run it in `spawn_blocking`. Every envelope is checked; each
/// failing one is reported once, with its first error.
pub fn admit(
    params: &ElectionParams,
    census: &Census,
    validator: &dyn BallotValidator,
    envelopes: &[BallotEnvelope],
) -> Result<AdmittedBatch, Vec<(u32, AdmissionError)>> {
    admit_owned(params, census, validator, envelopes.to_vec())
}

/// Same as [`admit`], moving each envelope into the result instead of copying it. The pure
/// per-envelope checks run on up to [`MAX_ADMIT_THREADS`] threads under a global cap; duplicate
/// detection stays sequential so the outcome is independent of the thread count.
pub fn admit_owned(
    params: &ElectionParams,
    census: &Census,
    validator: &dyn BallotValidator,
    envelopes: Vec<BallotEnvelope>,
) -> Result<AdmittedBatch, Vec<(u32, AdmissionError)>> {
    let checked = check_all(params, census, validator, &envelopes);
    let mut errors = Vec::new();
    let mut batch = AdmittedBatch::with_capacity(envelopes.len());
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
                    batch.push(env, digest, vid, nonce);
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
    census: &Census,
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
    census: &Census,
    validator: &dyn BallotValidator,
    env: &BallotEnvelope,
) -> Checked {
    let e = check_envelope(params, census, validator, env)?;
    Ok((e.digest, e.package.voter_id, e.package.nonce))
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
