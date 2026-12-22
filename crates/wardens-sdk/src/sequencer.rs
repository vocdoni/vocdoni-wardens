//! Sequencer side: queue envelopes at the hub, then follow each one until it leaves the queue,
//! certifying a logged one against the local trusted list (SPEC.md "Ingest queue").
use std::collections::BTreeMap;
use std::time::Duration;

use wardens_protocol::Digest;
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::{ElectionParams, TrustedWardens};
use wardens_protocol::wire::{
    AdmissionError, BATCH_FRAMING_BYTES, BatchDigestsResponse, MAX_BATCH_BYTES, MAX_BODY_BYTES,
    PackageStatus, SubmitOutcome, envelope_bytes, public_envelope_bytes,
};

use crate::client::HubClient;
use crate::error::SdkError;
use crate::flow;

/// Retries retryable errors, up to `attempts` tries. Retry `n` waits `backoff * 2^(n-1)`, not a
/// fixed `backoff`, or a longer `Retry-After`, capped at [`Self::MAX_DELAY`] plus up to 50 %
/// jitter; a call stops after [`Self::MAX_TOTAL_WAIT`] of waits even with tries left.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    pub attempts: u32,
    pub backoff: Duration,
}

/// 250 ms base backoff and enough attempts that [`RetryPolicy::MAX_TOTAL_WAIT`], not the
/// attempt count, ends a call.
impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            attempts: 16,
            backoff: Duration::from_millis(250),
        }
    }
}

impl RetryPolicy {
    /// Longest wait before one retry, jitter excluded; also bounds a hub's `Retry-After`.
    pub const MAX_DELAY: Duration = Duration::from_secs(10);
    /// Longest total wait across the retries of one call.
    pub const MAX_TOTAL_WAIT: Duration = Duration::from_secs(60);

    /// Wait before retry `retry` (1-based) after `waited` in total, or `None` once the budget
    /// is spent. `jitter` is a uniform random `u64`.
    fn next_wait(
        &self,
        retry: u32,
        retry_after: Option<Duration>,
        waited: Duration,
        jitter: u64,
    ) -> Option<Duration> {
        let left = Self::MAX_TOTAL_WAIT.checked_sub(waited)?;
        if left.is_zero() {
            return None;
        }
        let exp = self
            .backoff
            .saturating_mul(1u32 << retry.saturating_sub(1).min(31));
        let base = exp
            .max(retry_after.unwrap_or_default())
            .min(Self::MAX_DELAY);
        let extra = base.mul_f64((jitter % 1001) as f64 / 2000.0);
        Some((base + extra).min(left))
    }
}

/// A random `u64` for retry jitter, from the std per-instance SipHash keys.
fn jitter() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

/// Splits `envelopes`, in order, into requests the hub accepts: each stays within
/// `MAX_BODY_BYTES` with its proofs and `MAX_BATCH_BYTES` without them (an envelope too large on
/// its own goes alone).
pub fn split_for_submission(envelopes: Vec<BallotEnvelope>) -> Vec<Vec<BallotEnvelope>> {
    split_at(envelopes, MAX_BODY_BYTES)
}

/// Bytes of one request [`Sequencer::enqueue_batches`] sends by default: the hub reserves a
/// request's declared length in a budget of four 64 MiB bodies, so smaller requests let more
/// slow uploads share it.
pub const DEFAULT_REQUEST_BYTES: usize = 16 << 20;

/// [`split_for_submission`] with requests of at most `max_body` bytes (at most `MAX_BODY_BYTES`).
fn split_at(envelopes: Vec<BallotEnvelope>, max_body: usize) -> Vec<Vec<BallotEnvelope>> {
    let max_body = max_body.min(MAX_BODY_BYTES);
    let mut out: Vec<Vec<BallotEnvelope>> = Vec::new();
    let mut cur: Vec<BallotEnvelope> = Vec::new();
    let (mut size, mut public) = (BATCH_FRAMING_BYTES, BATCH_FRAMING_BYTES);
    for e in envelopes {
        let (item, item_public) = (envelope_bytes(&e), public_envelope_bytes(&e));
        if !cur.is_empty()
            && (size.saturating_add(item) > max_body
                || public.saturating_add(item_public) > MAX_BATCH_BYTES)
        {
            out.push(std::mem::take(&mut cur));
            (size, public) = (BATCH_FRAMING_BYTES, BATCH_FRAMING_BYTES);
        }
        size = size.saturating_add(item);
        public = public.saturating_add(item_public);
        cur.push(e);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// What became of a queued envelope once it left the queue (SPEC.md "Ingest queue").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fate {
    /// In the log at `batch_no`, `position`, under a certificate checked against the trusted list
    /// over the batch's digests; `log_head` follows from the certificate's fields.
    Logged {
        batch_no: u32,
        position: u32,
        certificate: CustodyCertificate,
        log_head: Digest,
    },
    /// Held in quarantine by these committee indices.
    Quarantined { nacked_by: Vec<u8> },
    /// Rejected by a valid complaint of warden `index`.
    Rejected { index: u8 },
    /// Taken out of the queue, or refused when it was sent.
    Refused(AdmissionError),
    /// The hub does not know it (a held package a later one of its voter dropped, say).
    Unknown,
}

/// How [`Sequencer::wait_logged`] polls: after a `Queued` status's `retry_after_ms`, taken
/// between `POLL_MIN` and `POLL_MAX`; without a hint from `POLL_MIN`, doubling up to `POLL_MAX`.
pub const POLL_MIN: Duration = Duration::from_millis(250);
pub const POLL_MAX: Duration = Duration::from_secs(10);
/// The least hint a moving queue's wait is extended by four times.
const MOVING_MIN: Duration = Duration::from_secs(1);

pub struct Sequencer {
    client: HubClient,
    trusted: TrustedWardens,
    request_bytes: usize,
}

impl Sequencer {
    pub fn new(client: HubClient, trusted: TrustedWardens) -> Self {
        Sequencer {
            client,
            trusted,
            request_bytes: DEFAULT_REQUEST_BYTES,
        }
    }

    /// [`Self::enqueue_batches`] cuts requests at `bytes` (at most `MAX_BODY_BYTES`) instead of
    /// [`DEFAULT_REQUEST_BYTES`].
    pub fn with_request_bytes(self, bytes: usize) -> Self {
        Sequencer {
            request_bytes: bytes.min(MAX_BODY_BYTES),
            ..self
        }
    }

    /// Sends `envelopes` as one request (see [`split_for_submission`]) and returns the outcome of
    /// each, in order. A retryable error sends it again under `retry`: a resend is idempotent,
    /// its envelopes already queued being `AlreadyQueued`.
    pub async fn enqueue(
        &self,
        keys: &VerifiedKeySet,
        envelopes: Vec<BallotEnvelope>,
        retry: RetryPolicy,
    ) -> Result<Vec<SubmitOutcome>, SdkError> {
        self.enqueue_observed(keys, envelopes, retry, |_, _| {})
            .await
    }

    /// [`Self::enqueue`] of requests of at most `request_bytes` (see [`split_for_submission`]),
    /// in order; the outcomes of all. On an error the requests before it are already queued.
    pub async fn enqueue_batches(
        &self,
        keys: &VerifiedKeySet,
        envelopes: Vec<BallotEnvelope>,
        retry: RetryPolicy,
    ) -> Result<Vec<SubmitOutcome>, SdkError> {
        let mut out = Vec::new();
        for batch in split_at(envelopes, self.request_bytes) {
            out.extend(self.enqueue(keys, batch, retry).await?);
        }
        Ok(out)
    }

    /// [`Self::enqueue`], calling `on_retry` with each retryable error and the wait before the
    /// next attempt (for logs and metrics).
    pub async fn enqueue_observed(
        &self,
        keys: &VerifiedKeySet,
        envelopes: Vec<BallotEnvelope>,
        retry: RetryPolicy,
        mut on_retry: impl FnMut(&SdkError, Duration),
    ) -> Result<Vec<SubmitOutcome>, SdkError> {
        flow::check_batch_size(&envelopes)?;
        let n = envelopes.len();
        let req = flow::batch_request(keys.params.election_id, envelopes);
        let mut waited = Duration::ZERO;
        let mut attempt = 1;
        loop {
            let (res, hint) = self.client.submit_hinted(&req).await;
            let e = match res {
                Ok(r) if r.outcomes.len() == n => return Ok(r.outcomes),
                Ok(_) => {
                    return Err(SdkError::InvalidInput(
                        "the hub answered another number of outcomes",
                    ));
                }
                Err(e) if e.is_retryable() && attempt < retry.attempts.max(1) => e,
                Err(e) => return Err(e),
            };
            let Some(d) = retry.next_wait(attempt, hint, waited, jitter()) else {
                return Err(e);
            };
            on_retry(&e, d);
            tokio::time::sleep(d).await;
            waited += d;
            attempt += 1;
        }
    }

    /// Polls each of `digests` until it leaves the queue and certifies the logged ones
    /// ([`flow::check_logged`], one batch fetch each). `Timeout` once `timeout` passed with one
    /// still queued and the queue not moving (SPEC.md "Ingest queue").
    pub async fn wait_logged(
        &self,
        params: &ElectionParams,
        digests: &[Digest],
        timeout: Duration,
    ) -> Result<Vec<Fate>, SdkError> {
        let id = params.election_id;
        let mut deadline = tokio::time::Instant::now() + timeout;
        let mut fates: Vec<Option<Fate>> = vec![None; digests.len()];
        let mut aheads: Vec<Option<u64>> = vec![None; digests.len()];
        let mut batches: BTreeMap<u32, BatchDigestsResponse> = BTreeMap::new();
        let mut wait = POLL_MIN;
        loop {
            // The queue is in order: while the one furthest back (by its last `ahead`, then the
            // last given) is still queued, the others are not asked about.
            let mut order: Vec<(u64, usize)> = (fates.iter().zip(&aheads).enumerate())
                .filter(|(_, (f, _))| f.is_none())
                .map(|(i, (_, a))| (a.map_or(0, |a| a.saturating_add(1)), i))
                .collect();
            order.sort_unstable_by(|a, b| b.cmp(a));
            let mut hint = None;
            for (_, i) in order {
                let (Some(d), Some(fate), Some(last)) =
                    (digests.get(i), fates.get_mut(i), aheads.get_mut(i))
                else {
                    continue;
                };
                *fate = match self.client.package_status(&id, d).await? {
                    PackageStatus::Queued {
                        ahead,
                        retry_after_ms,
                        ..
                    } => {
                        let after = Duration::from_millis(retry_after_ms);
                        // A moving queue is waited for: only one that stalls times out.
                        if last.is_some_and(|l| ahead < l) {
                            let moving =
                                tokio::time::Instant::now() + 4 * after.clamp(MOVING_MIN, POLL_MAX);
                            deadline = deadline.max(moving);
                        }
                        *last = Some(ahead);
                        hint = Some(after);
                        None
                    }
                    PackageStatus::Logged { batch_no, position } => {
                        let r = match batches.entry(batch_no) {
                            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                            std::collections::btree_map::Entry::Vacant(v) => {
                                v.insert(self.client.batch_digests(&id, batch_no).await?)
                            }
                        };
                        let at = flow::check_logged(params, &self.trusted, d, r)?;
                        if at != position || r.entry.batch_no != batch_no {
                            return Err(SdkError::InvalidInput(
                                "the hub's status names another place than its batch",
                            ));
                        }
                        Some(Fate::Logged {
                            batch_no,
                            position,
                            certificate: r.entry.cert.clone(),
                            log_head: r.entry.log_head,
                        })
                    }
                    PackageStatus::Quarantined { nacked_by } => {
                        Some(Fate::Quarantined { nacked_by })
                    }
                    PackageStatus::Rejected { index, .. } => Some(Fate::Rejected { index }),
                    PackageStatus::Refused { error, .. } => Some(Fate::Refused(error)),
                    PackageStatus::Unknown => Some(Fate::Unknown),
                };
                if fate.is_none() {
                    break;
                }
            }
            if fates.iter().all(Option::is_some) {
                return Ok(fates.into_iter().flatten().collect());
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(SdkError::Timeout("queued ballots to leave the queue"));
            }
            let pause = match hint {
                Some(h) if !h.is_zero() => h.clamp(POLL_MIN, POLL_MAX),
                _ => {
                    let w = wait;
                    wait = (wait * 2).min(POLL_MAX);
                    w
                }
            };
            tokio::time::sleep(pause.min(deadline - now)).await;
        }
    }

    /// [`Self::enqueue`], then [`Self::wait_logged`]: each envelope's fate in order. A package
    /// refused as a duplicate is one the hub held before, so its status is followed too.
    pub async fn submit_and_wait(
        &self,
        keys: &VerifiedKeySet,
        envelopes: Vec<BallotEnvelope>,
        retry: RetryPolicy,
        timeout: Duration,
    ) -> Result<Vec<Fate>, SdkError> {
        let digests = (envelopes.iter())
            .map(|e| crate::voter::receipt(&keys.params, e))
            .collect::<Result<Vec<_>, _>>()?;
        let outcomes = self.enqueue(keys, envelopes, retry).await?;
        let follow = |o: &SubmitOutcome| match o {
            SubmitOutcome::Refused { error } => *error == AdmissionError::DuplicatePackage,
            _ => true,
        };
        let waiting: Vec<Digest> = (outcomes.iter().zip(&digests))
            .filter(|(o, _)| follow(o))
            .map(|(_, d)| *d)
            .collect();
        let mut settled = self
            .wait_logged(&keys.params, &waiting, timeout)
            .await?
            .into_iter();
        outcomes
            .into_iter()
            .map(|o| match o {
                SubmitOutcome::Refused { error } if !follow(&o) => Ok(Fate::Refused(error)),
                _ => settled
                    .next()
                    .ok_or(SdkError::InvalidInput("a queued envelope without a fate")),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use wardens_protocol::wire::{batch_bytes, batch_public_bytes};

    use super::*;

    fn envelope(tag: u8, proof: usize) -> BallotEnvelope {
        BallotEnvelope {
            version: wardens_protocol::package::ENVELOPE_VERSION,
            package: vec![tag; 6_337],
            voter_pk: vec![0; 1_952],
            voter_sig: vec![0; 3_309],
            validity_proof: Some(vec![0; proof]),
            csp_sig: None,
        }
    }

    /// P6: a request is cut at `MAX_BODY_BYTES` of whole envelopes, proofs included, and at
    /// `MAX_BATCH_BYTES` of envelopes without them.
    #[test]
    fn sequencer_cuts_requests_at_max_body_bytes() {
        let envs: Vec<_> = (0..70).map(|i| envelope(i, 1_500_000)).collect();
        let batches = split_for_submission(envs.clone());
        assert!(batches.len() > 1);
        for b in &batches {
            assert!(batch_bytes(b) <= MAX_BODY_BYTES);
        }
        assert_eq!(batches.concat(), envs);
        // Each request is full: the next envelope would not have fit.
        for w in batches.windows(2) {
            let with_next = w[0].iter().chain(&w[1][..1]);
            assert!(batch_bytes(with_next) > MAX_BODY_BYTES);
        }
        // Without proofs the public bytes bind, at MAX_BATCH_BYTES.
        let bare: Vec<_> = (0..6_000).map(|i| envelope(i as u8, 0)).collect();
        let batches = split_for_submission(bare.clone());
        assert!(batches.len() > 1);
        for w in batches.windows(2) {
            assert!(batch_public_bytes(&w[0]) <= MAX_BATCH_BYTES);
            let with_next = w[0].iter().chain(&w[1][..1]);
            assert!(batch_public_bytes(with_next) > MAX_BATCH_BYTES);
            assert!(batch_bytes(&w[0]) <= MAX_BODY_BYTES);
        }
        assert_eq!(batches.concat(), bare);
        // A proof too large for any request goes alone.
        let huge = vec![
            envelope(1, 10),
            envelope(2, MAX_BODY_BYTES),
            envelope(3, 10),
        ];
        assert_eq!(split_for_submission(huge).len(), 3);
    }

    /// HUB-8: `enqueue_batches` cuts its requests at 16 MiB by default, or at the size set,
    /// never above `MAX_BODY_BYTES`, with the same order and envelopes.
    #[test]
    fn enqueue_batches_cuts_at_the_request_size() {
        let envs: Vec<_> = (0..70).map(|i| envelope(i, 1_500_000)).collect();
        for cut in [DEFAULT_REQUEST_BYTES, 4 << 20, usize::MAX] {
            let batches = split_at(envs.clone(), cut);
            let cut = cut.min(MAX_BODY_BYTES);
            assert_eq!(batches.concat(), envs);
            for b in &batches {
                assert!(batch_bytes(b) <= cut);
            }
            for w in batches.windows(2) {
                assert!(batch_bytes(w[0].iter().chain(&w[1][..1])) > cut);
            }
        }
        assert_eq!(split_at(envs.clone(), DEFAULT_REQUEST_BYTES).len(), 7);
        assert_eq!(
            split_at(envs.clone(), usize::MAX),
            split_for_submission(envs)
        );
    }

    const MS: Duration = Duration::from_millis(1);

    fn policy(backoff: Duration) -> RetryPolicy {
        RetryPolicy {
            attempts: 100,
            backoff,
        }
    }

    #[test]
    fn waits_grow_exponentially_with_bounded_jitter() {
        let p = policy(100 * MS);
        for (retry, base) in [(1, 100), (2, 200), (3, 400), (4, 800)] {
            let lo = p.next_wait(retry, None, Duration::ZERO, 0).unwrap();
            let hi = p.next_wait(retry, None, Duration::ZERO, 1000).unwrap();
            assert_eq!(lo, base * MS);
            assert_eq!(hi, base * MS * 3 / 2);
            for seed in [1, 7, 499, 12345, u64::MAX] {
                let d = p.next_wait(retry, None, Duration::ZERO, seed).unwrap();
                assert!(lo <= d && d <= hi, "retry {retry} seed {seed}: {d:?}");
            }
        }
        // Capped at MAX_DELAY before jitter, also for absurd retry counts.
        assert_eq!(
            p.next_wait(60, None, Duration::ZERO, 0),
            Some(RetryPolicy::MAX_DELAY)
        );
    }

    #[test]
    fn retry_after_raises_the_wait_up_to_the_cap() {
        let p = policy(10 * MS);
        let s = Duration::from_secs(1);
        assert_eq!(p.next_wait(1, Some(s), Duration::ZERO, 0), Some(s));
        assert!(p.next_wait(1, Some(s), Duration::ZERO, 1000).unwrap() <= s * 3 / 2);
        assert_eq!(
            p.next_wait(1, Some(Duration::from_secs(3600)), Duration::ZERO, 0),
            Some(RetryPolicy::MAX_DELAY)
        );
        // A hint shorter than the backoff does not shorten it.
        assert_eq!(
            policy(2 * s).next_wait(1, Some(s), Duration::ZERO, 0),
            Some(2 * s)
        );
    }

    #[test]
    fn total_wait_is_bounded() {
        let p = policy(Duration::from_secs(1));
        let mut waited = Duration::ZERO;
        let mut retry = 1;
        while let Some(d) = p.next_wait(retry, Some(Duration::from_secs(3600)), waited, u64::MAX) {
            waited += d;
            retry += 1;
        }
        assert_eq!(waited, RetryPolicy::MAX_TOTAL_WAIT);
        assert!(retry > 2);
    }

    #[test]
    fn default_policy_spends_the_whole_budget() {
        let p = RetryPolicy::default();
        let (mut waited, mut retry) = (Duration::ZERO, 1);
        while let Some(d) = p.next_wait(retry, None, waited, 0) {
            waited += d;
            retry += 1;
        }
        assert_eq!(waited, RetryPolicy::MAX_TOTAL_WAIT);
        assert!(retry <= p.attempts, "{retry} retries");
    }

    #[test]
    fn jitter_varies() {
        assert!(
            (0..8)
                .map(|_| jitter())
                .collect::<std::collections::HashSet<_>>()
                .len()
                > 1
        );
    }
}
