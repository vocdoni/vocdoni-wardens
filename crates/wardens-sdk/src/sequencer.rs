//! Sequencer side (D6.1, D6.9): submit batches and verify the returned certificate locally.
use std::time::Duration;

use wardens_protocol::batch::{batch_digest, log_head_next, package_digests, verify_cert_in_log};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::{ElectionParams, TrustedWardens};
use wardens_protocol::wire::{
    AdmissionError, ApiError, BATCH_FRAMING_BYTES, BatchCommittedResponse, ErrorCode,
    MAX_VERIFIED_BATCH_BYTES, SubmitBatch, batch_item_bytes, verified_batch_bytes,
};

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

/// Bytes one envelope adds to a verified batch, counting its voter key and signature too, so a
/// batch under the cap also keeps its request body far below `MAX_BODY_BYTES`.
fn envelope_bytes(e: &BallotEnvelope) -> (usize, usize) {
    let proof = e.validity_proof.as_ref().map_or(0, Vec::len);
    let rest = proof
        .saturating_add(e.voter_pk.len())
        .saturating_add(e.voter_sig.len())
        .saturating_add(20);
    (e.package.len(), rest)
}

/// Splits `envelopes`, in order, into batches a verified election accepts: each stays within
/// `MAX_VERIFIED_BATCH_BYTES` (an envelope too large on its own goes alone). Other elections get
/// one batch.
pub fn split_for_submission(
    params: &ElectionParams,
    envelopes: Vec<BallotEnvelope>,
) -> Vec<Vec<BallotEnvelope>> {
    if !params.verified() {
        return vec![envelopes];
    }
    let mut out: Vec<Vec<BallotEnvelope>> = Vec::new();
    let mut cur: Vec<BallotEnvelope> = Vec::new();
    let mut size = BATCH_FRAMING_BYTES;
    for e in envelopes {
        let (pkg, rest) = envelope_bytes(&e);
        let item = batch_item_bytes(pkg, rest);
        if !cur.is_empty() && size.saturating_add(item) > MAX_VERIFIED_BATCH_BYTES {
            out.push(std::mem::take(&mut cur));
            size = BATCH_FRAMING_BYTES;
        }
        size = size.saturating_add(item);
        cur.push(e);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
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

    /// Submits `envelopes` as the batches of [`split_for_submission`], in order, and returns
    /// their verified responses. On an error the batches before it are already committed.
    pub async fn submit_batches(
        &self,
        keys: &VerifiedKeySet,
        envelopes: Vec<BallotEnvelope>,
        retry: RetryPolicy,
    ) -> Result<Vec<BatchCommittedResponse>, SdkError> {
        let mut out = Vec::new();
        for batch in split_for_submission(&keys.params, envelopes) {
            out.push(self.submit_batch(keys, batch, retry).await?);
        }
        Ok(out)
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
        if keys.params.verified()
            && verified_batch_bytes(envelopes.iter().map(envelope_bytes)) > MAX_VERIFIED_BATCH_BYTES
        {
            return Err(SdkError::InvalidInput(
                "verified batch over MAX_VERIFIED_BATCH_BYTES; use submit_batches",
            ));
        }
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
                    // A resubmission after a hub crash that had already committed the batch, or
                    // (verified) after a timeout that followed a commit leaving packages out.
                    if let Some(resp) = self.committed_copy(keys, &packages).await? {
                        return Ok(resp);
                    }
                    if keys.params.verified() && e.batch_errors.len() < packages.len() {
                        return self.resubmit_unsettled(keys, &req, e).await;
                    }
                    if keys.params.verified() {
                        return self.settled_copy(keys, &packages, e).await;
                    }
                    return Err(SdkError::Api(e));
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
        // Quarantined or refused packages (verified elections) are left out, order kept.
        let digests = package_digests(packages);
        let out = || resp.quarantined.iter().chain(&resp.refused);
        if out().any(|q| !digests.contains(q)) {
            return Err(SdkError::InvalidInput(
                "hub left out a package it was not sent",
            ));
        }
        let logged: Vec<Vec<u8>> = packages
            .iter()
            .zip(&digests)
            .filter(|(_, d)| !out().any(|q| q == *d))
            .map(|(p, _)| p.clone())
            .collect();
        c.verify_with_packages(&keys.params, &self.trusted, &logged)
            .map_err(VerifyError::Custody)?;
        if log_head_next(&c.prev_head, c.batch_no, &c.d_b) != resp.log_head {
            return Err(VerifyError::CertHead.into());
        }
        Ok(())
    }

    /// Verified elections, some positions duplicates: if `GET /packages` shows each of them
    /// logged, held or rejected, the rest is sent once more; the held or rejected ones are
    /// listed as left out of its answer. Otherwise `dup` unchanged.
    async fn resubmit_unsettled(
        &self,
        keys: &VerifiedKeySet,
        req: &SubmitBatch,
        dup: ApiError,
    ) -> Result<BatchCommittedResponse, SdkError> {
        use wardens_protocol::wire::PackageStatus;
        let id = keys.params.election_id;
        let mut drop = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for (pos, _) in &dup.batch_errors {
            let Some(env) = req.envelopes.get(*pos as usize) else {
                return Err(SdkError::Api(dup));
            };
            let d = wardens_protocol::package::pkg_digest(&env.package);
            match self.client.package_status(&id, &d).await? {
                PackageStatus::Logged { .. } => {}
                PackageStatus::Quarantined { .. } | PackageStatus::Rejected { .. } => out.push(d),
                PackageStatus::Unknown => return Err(SdkError::Api(dup)),
            }
            drop.insert(*pos as usize);
        }
        let envelopes: Vec<BallotEnvelope> = req
            .envelopes
            .iter()
            .enumerate()
            .filter(|(i, _)| !drop.contains(i))
            .map(|(_, e)| e.clone())
            .collect();
        let packages: Vec<Vec<u8>> = envelopes.iter().map(|e| e.package.clone()).collect();
        let rest = SubmitBatch {
            election_id: id,
            envelopes,
        };
        let mut resp = self.client.submit_batch_hinted(&rest).await.0?;
        self.check(keys, &packages, &resp)?;
        resp.quarantined.extend(out);
        Ok(resp)
    }

    /// Verified elections, by `GET /packages`: the verified certificate of the one batch that
    /// logged the packages not held or rejected (those are listed as left out), the first
    /// answer's refusal if none was logged, else `dup` unchanged.
    async fn settled_copy(
        &self,
        keys: &VerifiedKeySet,
        packages: &[Vec<u8>],
        dup: ApiError,
    ) -> Result<BatchCommittedResponse, SdkError> {
        use wardens_protocol::wire::PackageStatus;
        let id = keys.params.election_id;
        let digests = package_digests(packages);
        let (mut out, mut batches) = (Vec::new(), std::collections::BTreeSet::new());
        for d in &digests {
            match self.client.package_status(&id, d).await? {
                PackageStatus::Logged { batch_no, .. } => {
                    batches.insert(batch_no);
                }
                PackageStatus::Quarantined { .. } | PackageStatus::Rejected { .. } => out.push(*d),
                PackageStatus::Unknown => return Err(SdkError::Api(dup)),
            }
        }
        let Some(&n) = batches.iter().next() else {
            let errors = (0..u32::try_from(out.len()).unwrap_or(u32::MAX))
                .map(|p| (p, AdmissionError::Quarantined))
                .collect();
            return Err(SdkError::Api(ApiError {
                code: ErrorCode::BatchRejected,
                detail: "every package is quarantined or rejected".into(),
                batch_errors: errors,
            }));
        };
        if batches.len() > 1 {
            return Err(SdkError::Api(dup));
        }
        let log = self.client.log(&id).await?.entries;
        let Some(entry) = log.get(n as usize) else {
            return Err(SdkError::Api(dup));
        };
        verify_cert_in_log(&entry.cert, &log).map_err(VerifyError::Custody)?;
        let resp = BatchCommittedResponse {
            certificate: entry.cert.clone(),
            log_head: entry.log_head,
            quarantined: out,
            refused: Vec::new(),
        };
        self.check(keys, packages, &resp)?;
        Ok(resp)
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
            quarantined: Vec::new(),
            refused: Vec::new(),
        };
        self.check(keys, packages, &resp)?;
        Ok(Some(resp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardens_protocol::params::FLAG_VERIFIED;

    fn params(flags: u8) -> ElectionParams {
        ElectionParams {
            version: 1,
            election_id: [1; 32],
            organizer_nonce: [2; 32],
            nu: 5,
            theta: 3,
            quorum_q: 4,
            num_fields: 16,
            max_value: 10,
            start: 0,
            end: 1,
            flags,
            organizer_pk: vec![],
            census_root: [3; 32],
            census_size: 1,
            committee: vec![],
        }
    }

    fn envelope(tag: u8, proof: usize) -> BallotEnvelope {
        BallotEnvelope {
            package: vec![tag; 6_337],
            voter_pk: vec![0; 1_952],
            voter_sig: vec![0; 3_309],
            validity_proof: Some(vec![0; proof]),
        }
    }

    #[test]
    fn verified_batches_are_split_by_bytes_in_order() {
        let envs: Vec<_> = (0..70).map(|i| envelope(i, 1_500_000)).collect();
        let batches = split_for_submission(&params(FLAG_VERIFIED), envs.clone());
        assert!(batches.len() > 1);
        for b in &batches {
            assert!(verified_batch_bytes(b.iter().map(envelope_bytes)) <= MAX_VERIFIED_BATCH_BYTES);
        }
        assert_eq!(batches.concat(), envs);
        // Each batch is full: the next envelope would not have fit.
        for w in batches.windows(2) {
            let with_next = w[0].iter().chain(&w[1][..1]).map(envelope_bytes);
            assert!(verified_batch_bytes(with_next) > MAX_VERIFIED_BATCH_BYTES);
        }
        // Without the flag nothing is split; a proof too large for any batch goes alone.
        assert_eq!(split_for_submission(&params(0), envs.clone()).len(), 1);
        let huge = vec![
            envelope(1, 10),
            envelope(2, MAX_VERIFIED_BATCH_BYTES),
            envelope(3, 10),
        ];
        assert_eq!(split_for_submission(&params(FLAG_VERIFIED), huge).len(), 3);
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
