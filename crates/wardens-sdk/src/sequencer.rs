//! Sequencer side (D6.1, D6.9): submit batches and verify the returned certificate locally.
use std::time::Duration;

use wardens_protocol::batch::{batch_digest, log_head_next, package_digests, verify_cert_in_log};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::TrustedWardens;
use wardens_protocol::wire::{AdmissionError, BatchCommittedResponse, ErrorCode, SubmitBatch};

use crate::client::HubClient;
use crate::error::{SdkError, VerifyError};

/// Retries `Busy`, `InsufficientCustody` and connection errors, `attempts` tries in total.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    pub attempts: u32,
    pub backoff: Duration,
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
        let election_id = keys.params.election_id;
        let packages: Vec<Vec<u8>> = envelopes.iter().map(|e| e.package.clone()).collect();
        let req = SubmitBatch {
            election_id,
            envelopes,
        };
        let mut last = None;
        for attempt in 0..retry.attempts.max(1) {
            if attempt > 0 {
                tokio::time::sleep(retry.backoff).await;
            }
            match self.client.submit_batch(&req).await {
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
                Err(e) if e.is_retryable() => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or(SdkError::InvalidInput("no attempts made")))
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
