//! Admission (D6.2, AC-E11): per-envelope checks before anything is queued or offered to wardens.
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use wardens_protocol::admission::{check_cast_at, check_eligibility, check_proof};
use wardens_protocol::package::{BallotEnvelope, PackageForm};
use wardens_protocol::params::{Census, ElectionParams};
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::AdmissionError;
use wardens_protocol::{Digest, VoterId};

use crate::store::QueueIn;

/// Upper bound on one batch's admission threads: the ballot-proof check's ceiling
/// (`MAX_PROOF_THREADS`), so both follow the machine up to the same cap.
const MAX_ADMIT_THREADS: usize = wardens_protocol::validator::MAX_PROOF_THREADS;
/// The smallest envelope count worth a thread.
const MIN_CHUNK: usize = 8;

/// An admitted batch, in submission order. Each envelope holds the public form of its package,
/// without its proof, which stays in the body at its `body_hashes` entry; `cts` holds that
/// package's ciphertexts `ct_1..ct_ν`, which only the hub keeps (SPEC.md "Custody").
/// `digests`, `body_hashes`, `voter_ids`, `nonces` and `cts` follow the envelopes' order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedBatch {
    pub envelopes: Vec<BallotEnvelope>,
    pub digests: Vec<Digest>,
    pub body_hashes: Vec<Digest>,
    pub voter_ids: Vec<VoterId>,
    pub nonces: Vec<[u8; 32]>,
    pub cts: Vec<Vec<Vec<u8>>>,
}

impl AdmittedBatch {
    pub fn with_capacity(n: usize) -> AdmittedBatch {
        AdmittedBatch {
            envelopes: Vec::with_capacity(n),
            digests: Vec::with_capacity(n),
            body_hashes: Vec::with_capacity(n),
            voter_ids: Vec::with_capacity(n),
            nonces: Vec::with_capacity(n),
            cts: Vec::with_capacity(n),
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
            .zip(old.digests.into_iter().zip(old.body_hashes))
            .zip(old.voter_ids.into_iter().zip(old.nonces))
            .zip(old.cts);
        for (((env, (d, h)), (vid, nonce)), cts) in rows {
            if keep(&d) {
                self.push(env, d, h, vid, nonce, cts);
            }
        }
    }

    pub fn push(
        &mut self,
        env: BallotEnvelope,
        digest: Digest,
        body_hash: Digest,
        voter_id: VoterId,
        nonce: [u8; 32],
        cts: Vec<Vec<u8>>,
    ) {
        self.envelopes.push(env);
        self.digests.push(digest);
        self.body_hashes.push(body_hash);
        self.voter_ids.push(voter_id);
        self.nonces.push(nonce);
        self.cts.push(cts);
    }

    /// Test hook of a dishonest hub that skips admission: nothing is checked, and each envelope
    /// is queued as [`Self::push_unchecked`] reads it.
    #[cfg(feature = "test-hooks")]
    pub fn unchecked(params: &ElectionParams, envelopes: Vec<BallotEnvelope>) -> Vec<QueueIn> {
        let mut b = AdmittedBatch::with_capacity(envelopes.len());
        for env in envelopes {
            b.push_unchecked(params, env);
        }
        let rows = b
            .envelopes
            .into_iter()
            .zip(b.digests)
            .zip(b.voter_ids.into_iter().zip(b.nonces))
            .zip(b.cts);
        rows.map(|(((envelope, digest), (voter_id, nonce)), cts)| QueueIn {
            cast_at: wardens_protocol::package::header_cast_at(&envelope.package).unwrap_or(0),
            digest,
            voter_id,
            nonce,
            envelope,
            cts,
        })
        .collect()
    }

    /// Test hook: appends `env` with its digest, voter id and nonce read from its bytes, its
    /// full-form package split into the public form and its ciphertexts. A package that does not
    /// parse is kept as is, with the digest of its raw bytes and no ciphertext.
    #[cfg(feature = "test-hooks")]
    pub fn push_unchecked(&mut self, params: &ElectionParams, mut env: BallotEnvelope) {
        let field = |at: usize| {
            env.package
                .get(at..at + 32)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0; 32])
        };
        let (vid, nonce) = (field(33), field(65));
        let (digest, cts) =
            match wardens_protocol::package::parse_full_package(params, &env.package) {
                Ok(full) => {
                    env.package = full.package.to_bytes();
                    let cts = full.cts.iter().map(|c| c.as_bytes().to_vec()).collect();
                    (full.package.digest(), cts)
                }
                Err(_) => (
                    wardens_protocol::package::pkg_digest(&env.package),
                    Vec::new(),
                ),
            };
        let body_hash = wardens_protocol::body::body_bytes(&env)
            .map(|b| wardens_protocol::body::body_hash(&b))
            .unwrap_or_default();
        self.push(env, digest, body_hash, vid, nonce, cts);
    }
}

/// `check_envelope` (`cast_at` at most `CLOCK_SKEW` past `now`) on each envelope, then repeats
/// within the request in order, whatever the thread count: per envelope what the queue stores, or
/// why it is refused. `census` is `None` in CSP mode. CPU-bound: run it in `spawn_blocking`.
pub fn admit_each(
    params: &ElectionParams,
    census: Option<&Census>,
    validator: &dyn BallotValidator,
    envelopes: Vec<BallotEnvelope>,
    now: u64,
) -> Vec<Result<QueueIn, AdmissionError>> {
    let checked = check_all(params, census, validator, &envelopes, now);
    let mut seen_digests = HashSet::new();
    let mut seen_nonces = HashSet::new();
    let mut out = Vec::with_capacity(envelopes.len());
    for (mut env, res) in envelopes.into_iter().zip(checked) {
        out.push(res.and_then(|a| {
            if !seen_digests.insert(a.digest) {
                return Err(AdmissionError::DuplicatePackage);
            }
            if !seen_nonces.insert((a.voter_id, a.nonce)) {
                return Err(AdmissionError::ReusedNonce);
            }
            // The envelope goes on in the public form, nothing else changed; the ciphertexts
            // stay with the hub (SPEC.md "Custody").
            env.package = a.public;
            Ok(QueueIn {
                digest: a.digest,
                voter_id: a.voter_id,
                nonce: a.nonce,
                cast_at: a.cast_at,
                envelope: env,
                cts: a.cts,
            })
        }));
    }
    out
}

/// What admission keeps of one envelope that passed: its digest, voter id, nonce and `cast_at`,
/// its package's public form and its ciphertexts.
#[derive(Debug, PartialEq, Eq)]
struct Admitted {
    digest: Digest,
    voter_id: VoterId,
    nonce: [u8; 32],
    cast_at: u64,
    public: Vec<u8>,
    cts: Vec<Vec<u8>>,
}

type Checked = Result<Admitted, AdmissionError>;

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
    Ok(Admitted {
        digest: e.digest,
        voter_id: e.package.voter_id,
        nonce: e.package.nonce,
        cast_at: e.package.cast_at,
        public: e.package.to_bytes(),
        cts: e.cts.iter().map(|c| c.as_bytes().to_vec()).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_envelope_is_checked_once_in_order() {
        use wardens_ballot::testing::DigestBoundProof;
        use wardens_protocol::params::{Eligibility, PARAMS_VERSION};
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
            .map(|e| check_one(&params, None, &DigestBoundProof::new(), e, 0))
            .collect();
        assert_eq!(
            check_all(&params, None, &DigestBoundProof::new(), &envs, 0),
            one
        );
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
