//! Batch admission (D6.2, AC-E11): per-envelope checks before anything is offered to wardens.
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use wardens_protocol::admission::{check_cast_at, check_eligibility, check_proof};
use wardens_protocol::package::{BallotEnvelope, PackageForm};
use wardens_protocol::params::{Census, ElectionParams};
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::AdmissionError;
use wardens_protocol::{Digest, VoterId};

/// Upper bound on one batch's admission threads: the ballot-proof check's ceiling
/// (`MAX_PROOF_THREADS`), so both follow the machine up to the same cap.
const MAX_ADMIT_THREADS: usize = wardens_protocol::validator::MAX_PROOF_THREADS;
/// The smallest envelope count worth a thread.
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

    pub(crate) fn len(&self) -> usize {
        self.envelopes.len()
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
    pub fn unchecked(params: &ElectionParams, envelopes: Vec<BallotEnvelope>) -> AdmittedBatch {
        let mut b = AdmittedBatch::with_capacity(envelopes.len());
        for env in envelopes {
            b.push_unchecked(params, env);
        }
        b
    }

    /// Test hook: appends `env` with its digest, voter id and nonce read from its bytes. A
    /// package that does not parse gets the digest of its raw bytes, which no warden recomputes.
    #[cfg(feature = "test-hooks")]
    pub fn push_unchecked(&mut self, params: &ElectionParams, env: BallotEnvelope) {
        let field = |at: usize| {
            env.package
                .get(at..at + 32)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0; 32])
        };
        let (vid, nonce) = (field(33), field(65));
        let digest = wardens_protocol::package::full_pkg_digest(params, &env.package)
            .unwrap_or_else(|_| wardens_protocol::package::pkg_digest(&env.package));
        self.push(env, digest, vid, nonce);
    }
}

/// `check_envelope`, with a `cast_at` at most `CLOCK_SKEW` ahead of `now` (unix seconds), on
/// every envelope, then in-batch duplicates (DuplicatePackage, ReusedNonce) in order, so the
/// outcome does not depend on the thread count. `census` is `None` in CSP mode; the voter cap is
/// the worker's. CPU-bound: run it in `spawn_blocking`.
pub fn admit_owned(
    params: &ElectionParams,
    census: Option<&Census>,
    validator: &dyn BallotValidator,
    envelopes: Vec<BallotEnvelope>,
    now: u64,
) -> Result<AdmittedBatch, Vec<(u32, AdmissionError)>> {
    let checked = check_all(params, census, validator, &envelopes, now);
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

/// `check_one` for every envelope, in input order. The caller's thread and scoped threads leased
/// from [`EXTRA_THREADS`] take envelopes from one shared counter, so a run of cheap refusals
/// leaves no thread idle; a thread that cannot be spawned leaves its share to the others.
fn check_all(
    params: &ElectionParams,
    census: Option<&Census>,
    validator: &dyn BallotValidator,
    envelopes: &[BallotEnvelope],
    now: u64,
) -> Vec<Checked> {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let threads = cores
        .min(MAX_ADMIT_THREADS)
        .min(envelopes.len().div_ceil(MIN_CHUNK))
        .max(1);
    let lease = ThreadLease::take(&EXTRA_THREADS, cores, threads - 1);
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(e) = envelopes.get(i) else {
                return done;
            };
            done.push((i, check_one(params, census, validator, e, now)));
        }
    };
    let mut all = std::thread::scope(|s| {
        let spawned: Vec<_> = (0..lease.n)
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(s, work).ok())
            .collect();
        let mut all = work();
        for h in spawned {
            all.extend(h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)));
        }
        all
    });
    all.sort_unstable_by_key(|(i, _)| *i);
    all.into_iter().map(|(_, c)| c).collect()
}

fn check_one(
    params: &ElectionParams,
    census: Option<&Census>,
    validator: &dyn BallotValidator,
    env: &BallotEnvelope,
    now: u64,
) -> Checked {
    let e = check_eligibility(params, census, env, PackageForm::Full)?;
    check_cast_at(e.package.cast_at, now)?;
    check_proof(params, validator, &e, env.validity_proof.as_deref())
        .map_err(|_| AdmissionError::InvalidProof)?;
    Ok((e.digest, e.package.voter_id, e.package.nonce))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_envelope_is_checked_once_in_order() {
        use wardens_protocol::params::{Eligibility, PARAMS_VERSION};
        use wardens_protocol::validator::NoProofValidator;
        let params = ElectionParams {
            version: PARAMS_VERSION,
            election_id: [1; 32],
            organizer_nonce: [0; 32],
            nu: 1,
            theta: 1,
            quorum_q: 1,
            num_fields: 1,
            max_value: 1,
            start: 0,
            end: 1,
            flags: 0,
            organizer_pk: vec![],
            eligibility: Eligibility::Census {
                root: [0; 32],
                size: 0,
            },
            ballot_rules: [0; 32],
            committee: vec![[1; 32]],
        };
        // Malformed envelopes of different versions: the error says which position it was.
        let envs: Vec<BallotEnvelope> = (0..200u8)
            .map(|v| BallotEnvelope {
                version: v,
                package: vec![v],
                voter_pk: vec![],
                voter_sig: vec![],
                validity_proof: None,
                csp_sig: None,
            })
            .collect();
        let one: Vec<_> = envs
            .iter()
            .map(|e| check_one(&params, None, &NoProofValidator, e, 0))
            .collect();
        assert_eq!(check_all(&params, None, &NoProofValidator, &envs, 0), one);
    }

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
