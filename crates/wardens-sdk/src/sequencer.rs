//! Sequencer side (D6.1, D6.9): submit batches and verify the returned certificate locally.
use std::time::Duration;

use wardens_protocol::batch::{batch_digest, log_head_next, package_digests, verify_cert_in_log};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::{ElectionParams, TrustedWardens};
use wardens_protocol::wire::{
    AdmissionError, ApiError, BATCH_FRAMING_BYTES, BatchCommittedResponse, CommittedBatch,
    ErrorCode, MAX_VERIFIED_BATCH_BYTES, SubmitBatch, batch_item_bytes, verified_batch_bytes,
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
/// `MAX_VERIFIED_BATCH_BYTES` (an envelope too large on its own goes alone) and the epoch intake.
/// Other elections get one batch.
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
    let intake = (params.revotes.max_epoch_intake as usize).max(1);
    for e in envelopes {
        let (pkg, rest) = envelope_bytes(&e);
        let item = batch_item_bytes(pkg, rest);
        if !cur.is_empty()
            && (size.saturating_add(item) > MAX_VERIFIED_BATCH_BYTES || cur.len() >= intake)
        {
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

/// Seconds past an epoch boundary a waiting package is given to be logged: that epoch's
/// custody round.
const SETTLE_GRACE: u64 = 30;

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The first epoch boundary after `now` (epochs end every `epoch_secs` from `start`).
fn next_boundary(p: &ElectionParams, now: u64) -> u64 {
    let e = u64::from(p.revotes.epoch_secs.max(1));
    let n = now.saturating_sub(p.start) / e + 1;
    p.start.saturating_add(n.saturating_mul(e))
}

/// Positions to drop from a retried batch, with its held and its already logged digests.
type SettledPositions = (
    std::collections::BTreeSet<usize>,
    Vec<wardens_protocol::Digest>,
    Vec<wardens_protocol::Digest>,
);

pub struct Sequencer {
    client: HubClient,
    trusted: TrustedWardens,
}

impl Sequencer {
    pub fn new(client: HubClient, trusted: TrustedWardens) -> Self {
        Sequencer { client, trusted }
    }

    /// Submits the batch, then verifies the certificates against the packages it sent with the
    /// local `trusted` set before returning them. A verified election answers at the end of its
    /// epoch, so the client timeout must exceed `epoch_secs` plus the custody round.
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
        let mut packages: Vec<Vec<u8>> = envelopes.iter().map(|e| e.package.clone()).collect();
        let mut req = SubmitBatch {
            election_id,
            envelopes,
        };
        // Position in `req` -> the caller's position, once settled duplicates are stripped.
        let mut index: Vec<u32> = (0..u32::try_from(packages.len()).unwrap_or(u32::MAX)).collect();
        let (mut out, mut logged, mut stripped) = (Vec::new(), Vec::new(), false);
        let remap = |e: SdkError, index: &[u32]| match e {
            SdkError::Api(mut a) => {
                for (p, _) in &mut a.batch_errors {
                    *p = index.get(*p as usize).copied().unwrap_or(*p);
                }
                SdkError::Api(a)
            }
            e => e,
        };
        let mut last = None;
        let mut waited = Duration::ZERO;
        let mut attempt = 0;
        while attempt < retry.attempts.max(1) {
            if let Some((e, hint)) = &last {
                let Some(d) = retry.next_wait(attempt, *hint, waited, jitter()) else {
                    break;
                };
                on_retry(e, d);
                tokio::time::sleep(d).await;
                waited += d;
            }
            attempt += 1;
            let sent = unix_secs();
            let (res, hint) = self.client.submit_batch_hinted(&req).await;
            let res = match res {
                Ok(resp) => self.check(keys, &packages, &resp).map(|()| resp),
                Err(SdkError::Api(e))
                    if e.code == ErrorCode::BatchRejected
                        && !e.batch_errors.is_empty()
                        && e.batch_errors
                            .iter()
                            .all(|(_, a)| *a == AdmissionError::DuplicatePackage) =>
                {
                    // A resubmission after a hub crash that had already committed the batch, or
                    // (verified) after a timeout that followed a commit leaving packages out.
                    if !keys.params.verified()
                        && let Some(resp) = self.committed_copy(keys, &packages).await?
                    {
                        Ok(resp)
                    } else if keys.params.verified() && e.batch_errors.len() < packages.len() {
                        match self.settle_positions(keys, &req, &e).await? {
                            Some((drop, o, l)) if !stripped => {
                                // The rest goes on under the caller's policy; this costs no try.
                                stripped = true;
                                out.extend(o);
                                logged.extend(l);
                                let keep = |i: &usize| !drop.contains(i);
                                req.envelopes = std::mem::take(&mut req.envelopes)
                                    .into_iter()
                                    .enumerate()
                                    .filter(|(i, _)| keep(i))
                                    .map(|(_, x)| x)
                                    .collect();
                                packages =
                                    req.envelopes.iter().map(|x| x.package.clone()).collect();
                                index = index
                                    .iter()
                                    .enumerate()
                                    .filter(|(i, _)| keep(i))
                                    .map(|(_, p)| *p)
                                    .collect();
                                last = None;
                                attempt -= 1;
                                continue;
                            }
                            _ => Err(SdkError::Api(e)),
                        }
                    } else if keys.params.verified() {
                        self.settled_copy(keys, &packages, e, sent).await
                    } else {
                        Err(SdkError::Api(e))
                    }
                }
                Err(e) if e.is_retryable() => {
                    last = Some((e, hint));
                    continue;
                }
                Err(e) => Err(e),
            };
            return match res {
                Ok(mut resp) => {
                    resp.quarantined.extend(out);
                    resp.already_logged.extend(logged);
                    Ok(resp)
                }
                Err(e) => Err(remap(e, &index)),
            };
        }
        Err(remap(
            last.map_or(SdkError::InvalidInput("no attempts made"), |(e, _)| e),
            &index,
        ))
    }

    /// Every batch's certificate verifies over its slot digests and gives its log head. Outside
    /// verified elections the one batch is exactly the packages sent; in a verified election
    /// each package sent is in a batch, or listed as held or refused.
    fn check(
        &self,
        keys: &VerifiedKeySet,
        packages: &[Vec<u8>],
        resp: &BatchCommittedResponse,
    ) -> Result<(), SdkError> {
        let digests = package_digests(packages);
        let out = || resp.quarantined.iter().chain(&resp.refused);
        if out().any(|q| !digests.contains(q)) {
            return Err(SdkError::InvalidInput(
                "hub left out a package it was not sent",
            ));
        }
        if resp.batches.is_empty() {
            return Err(SdkError::InvalidInput("hub answered without a batch"));
        }
        for b in &resp.batches {
            let c = &b.certificate;
            c.verify_with_digests(&keys.params, &self.trusted, &b.digests)
                .map_err(VerifyError::Custody)?;
            if log_head_next(&c.prev_head, c.batch_no, &c.d_b) != b.log_head {
                return Err(VerifyError::CertHead.into());
            }
        }
        let logged: Vec<_> = digests.iter().filter(|d| !out().any(|q| q == *d)).collect();
        if !keys.params.verified() {
            let [b] = resp.batches.as_slice() else {
                return Err(SdkError::InvalidInput("hub answered with several batches"));
            };
            if b.digests.iter().collect::<Vec<_>>() != logged {
                return Err(VerifyError::Custody(
                    wardens_protocol::error::CustodyError::DigestMismatch,
                )
                .into());
            }
            return Ok(());
        }
        let slots: std::collections::HashSet<_> =
            resp.batches.iter().flat_map(|b| &b.digests).collect();
        if !logged.iter().all(|d| slots.contains(d)) {
            return Err(SdkError::InvalidInput(
                "a package sent is neither in a batch nor held",
            ));
        }
        Ok(())
    }

    /// Verified elections, some positions duplicates: each must be held or rejected, or logged
    /// at the batch and position `GET /packages` names, checked against the verified log. Returns
    /// the positions to drop with the held and the logged digests, or `None`.
    async fn settle_positions(
        &self,
        keys: &VerifiedKeySet,
        req: &SubmitBatch,
        dup: &ApiError,
    ) -> Result<Option<SettledPositions>, SdkError> {
        use wardens_protocol::wire::PackageStatus;
        let id = keys.params.election_id;
        let (mut drop, mut out, mut logged) = (std::collections::BTreeSet::new(), vec![], vec![]);
        let mut log = None;
        for (pos, _) in &dup.batch_errors {
            let Some(env) = req.envelopes.get(*pos as usize) else {
                return Ok(None);
            };
            let d = wardens_protocol::package::pkg_digest(&env.package);
            match self.client.package_status(&id, &d).await? {
                PackageStatus::Logged { batch_no, position } => {
                    if log.is_none() {
                        log = Some(self.client.log(&id).await?.entries);
                    }
                    let entries = log.as_deref().unwrap_or_default();
                    let Some(entry) = entries.get(batch_no as usize) else {
                        return Ok(None);
                    };
                    let batch = self.client.batch(&id, batch_no).await?;
                    let at = batch.packages.get(position as usize);
                    if verify_cert_in_log(&entry.cert, entries).is_err()
                        || entry
                            .cert
                            .verify_with_packages(&keys.params, &self.trusted, &batch.packages)
                            .is_err()
                        || at.map(|p| wardens_protocol::package::pkg_digest(p)) != Some(d)
                    {
                        return Ok(None);
                    }
                    logged.push(d);
                }
                PackageStatus::Quarantined { .. } | PackageStatus::Rejected { .. } => out.push(d),
                PackageStatus::Unknown => return Ok(None),
            }
            drop.insert(*pos as usize);
        }
        Ok(Some((drop, out, logged)))
    }

    /// Verified elections, by `GET /packages`: the verified certificates of the batches that
    /// logged the packages not held or rejected (those are listed as left out), the first
    /// answer's refusal if none was logged, else `dup` unchanged. An `Unknown` package may still
    /// wait for its epoch (the hub refuses a repeat at once), so it is polled until
    /// [`SETTLE_GRACE`] past the first boundary after `sent`; an epoch-end refusal stops sooner.
    async fn settled_copy(
        &self,
        keys: &VerifiedKeySet,
        packages: &[Vec<u8>],
        dup: ApiError,
        sent: u64,
    ) -> Result<BatchCommittedResponse, SdkError> {
        use wardens_protocol::wire::PackageStatus;
        let id = keys.params.election_id;
        let digests = package_digests(packages);
        let deadline = next_boundary(&keys.params, sent).saturating_add(SETTLE_GRACE);
        let (out, batches) = loop {
            let mut waiting = false;
            let (mut out, mut batches) = (Vec::new(), std::collections::BTreeSet::new());
            for d in &digests {
                match self.client.package_status(&id, d).await? {
                    PackageStatus::Logged { batch_no, .. } => {
                        batches.insert(batch_no);
                    }
                    PackageStatus::Quarantined { .. } | PackageStatus::Rejected { .. } => {
                        out.push(*d)
                    }
                    PackageStatus::Unknown => waiting = true,
                }
            }
            if !waiting {
                break (out, batches);
            }
            if unix_secs() >= deadline {
                return Err(SdkError::Api(dup));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        };
        if batches.is_empty() {
            let errors = (0..u32::try_from(out.len()).unwrap_or(u32::MAX))
                .map(|p| (p, AdmissionError::Quarantined))
                .collect();
            return Err(SdkError::Api(ApiError {
                code: ErrorCode::BatchRejected,
                detail: "every package is quarantined or rejected".into(),
                batch_errors: errors,
            }));
        };
        let log = self.client.log(&id).await?.entries;
        let mut committed = Vec::new();
        for n in batches {
            let Some(entry) = log.get(n as usize) else {
                return Err(SdkError::Api(dup));
            };
            verify_cert_in_log(&entry.cert, &log).map_err(VerifyError::Custody)?;
            let batch = self.client.batch_packages(&id, n).await?;
            committed.push(CommittedBatch {
                certificate: entry.cert.clone(),
                log_head: entry.log_head,
                digests: package_digests(&batch.packages),
            });
        }
        let resp = BatchCommittedResponse {
            batches: committed,
            quarantined: out,
            refused: Vec::new(),
            already_logged: Vec::new(),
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
            batches: vec![CommittedBatch {
                certificate: entry.cert.clone(),
                log_head: entry.log_head,
                digests: package_digests(packages),
            }],
            quarantined: Vec::new(),
            refused: Vec::new(),
            already_logged: Vec::new(),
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
            revotes: wardens_protocol::params::RevoteParams {
                max_epoch_intake: 1000,
                ..Default::default()
            },
        }
    }

    fn envelope(tag: u8, proof: usize) -> BallotEnvelope {
        BallotEnvelope {
            package: vec![tag; 6_337],
            voter_pk: vec![0; 1_952],
            voter_sig: vec![0; 3_309],
            validity_proof: Some(vec![0; proof]),
            opening: None,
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
        // A verified batch also stays within the epoch intake.
        let mut p = params(FLAG_VERIFIED);
        p.revotes.max_epoch_intake = 4;
        let small: Vec<_> = (0..10).map(|i| envelope(i, 10)).collect();
        let parts = split_for_submission(&p, small.clone());
        assert_eq!(
            parts.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![4, 4, 2]
        );
        assert_eq!(parts.concat(), small);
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
