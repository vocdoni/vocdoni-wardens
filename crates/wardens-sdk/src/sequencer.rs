//! Sequencer side (D6.1, D6.9): submit batches and verify the returned certificate locally.
use std::time::Duration;

use wardens_protocol::batch::{batch_digest, log_head_next, package_digests, verify_cert_in_log};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::TrustedWardens;
use wardens_protocol::wire::{AdmissionError, BatchCommittedResponse, ErrorCode, SubmitBatch};

use crate::client::HubClient;
use crate::error::{SdkError, VerifyError};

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

pub struct Sequencer {
    client: HubClient,
    trusted: TrustedWardens,
}

impl Sequencer {
    pub fn new(client: HubClient, trusted: TrustedWardens) -> Self {
        Sequencer { client, trusted }
    }

    /// Submits the batch, then verifies the certificate against the packages it sent with the
    /// local `trusted` set before returning it.
    pub async fn submit_batch(
        &self,
        keys: &VerifiedKeySet,
        envelopes: Vec<BallotEnvelope>,
        retry: RetryPolicy,
    ) -> Result<BatchCommittedResponse, SdkError> {
        self.submit_batch_observed(keys, envelopes, retry, |_, _| {})
            .await
    }

    /// [`Self::submit_batch`], calling `on_retry` with each retryable error and the wait before
    /// the next attempt (for logs and metrics).
    pub async fn submit_batch_observed(
        &self,
        keys: &VerifiedKeySet,
        envelopes: Vec<BallotEnvelope>,
        retry: RetryPolicy,
        mut on_retry: impl FnMut(&SdkError, Duration),
    ) -> Result<BatchCommittedResponse, SdkError> {
        let election_id = keys.params.election_id;
        let packages: Vec<Vec<u8>> = envelopes.iter().map(|e| e.package.clone()).collect();
        let req = SubmitBatch {
            election_id,
            envelopes,
        };
        let mut last = None;
        let mut waited = Duration::ZERO;
        for attempt in 0..retry.attempts.max(1) {
            if let Some((e, hint)) = &last {
                let Some(d) = retry.next_wait(attempt, *hint, waited, jitter()) else {
                    break;
                };
                on_retry(e, d);
                tokio::time::sleep(d).await;
                waited += d;
            }
            let (res, hint) = self.client.submit_batch_hinted(&req).await;
            match res {
                Ok(resp) => return self.check(keys, &packages, &resp).map(|()| resp),
                Err(SdkError::Api(e))
                    if e.code == ErrorCode::BatchRejected
                        && !e.batch_errors.is_empty()
                        && e.batch_errors
                            .iter()
                            .all(|(_, a)| *a == AdmissionError::DuplicatePackage) =>
                {
                    // A resubmission after a hub crash that had already committed the batch.
                    return match self.committed_copy(keys, &packages).await? {
                        Some(resp) => Ok(resp),
                        None => Err(SdkError::Api(e)),
                    };
                }
                Err(e) if e.is_retryable() => last = Some((e, hint)),
                Err(e) => return Err(e),
            }
        }
        Err(last.map_or(SdkError::InvalidInput("no attempts made"), |(e, _)| e))
    }

    fn check(
        &self,
        keys: &VerifiedKeySet,
        packages: &[Vec<u8>],
        resp: &BatchCommittedResponse,
    ) -> Result<(), SdkError> {
        let c = &resp.certificate;
        c.verify_with_packages(&keys.params, &self.trusted, packages)
            .map_err(VerifyError::Custody)?;
        if log_head_next(&c.prev_head, c.batch_no, &c.d_b) != resp.log_head {
            return Err(VerifyError::CertHead.into());
        }
        Ok(())
    }

    /// Looks the batch up in `GET /log` by `D_b` and returns its verified certificate.
    async fn committed_copy(
        &self,
        keys: &VerifiedKeySet,
        packages: &[Vec<u8>],
    ) -> Result<Option<BatchCommittedResponse>, SdkError> {
        let id = keys.params.election_id;
        let d_b = batch_digest(&id, &package_digests(packages));
        let log = self.client.log(&id).await?.entries;
        let Some(entry) = log.iter().find(|e| e.d_b == d_b) else {
            return Ok(None);
        };
        verify_cert_in_log(&entry.cert, &log).map_err(VerifyError::Custody)?;
        let resp = BatchCommittedResponse {
            certificate: entry.cert.clone(),
            log_head: entry.log_head,
        };
        self.check(keys, packages, &resp)?;
        Ok(Some(resp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
