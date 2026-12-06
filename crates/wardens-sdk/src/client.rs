//! Typed HTTP client: one method per hub route (D9). Bodies are postcard.
use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, RETRY_AFTER};
use wardens_protocol::Digest;
use wardens_protocol::ElectionId;
use wardens_protocol::VoterId;
use wardens_protocol::complaint::Ready;
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::wire::{
    ApiError, BatchCommittedResponse, BatchPackagesResponse, BatchResponse, CONTENT_TYPE as OCTETS,
    CensusResponse, CloseElection, CloseResponse, ComplaintResponse, CreateElection,
    CreateElectionResponse, ElectionInfo, ExclusionsResponse, ExtendResponse, ExtendTallyDeadline,
    FreezeResponse, LogResponse, MAX_BODY_BYTES, MAX_TALLY_PROOF_BYTES, ManifestResponse,
    PackageStatus, ReadyResponse, ResultResponse, SubmitBatch, TallyProofResponse, WardensResponse,
    decode, encode, routes,
};

use crate::error::SdkError;

/// Longest hub error body copied into `SdkError::Http`.
const MAX_ERR_BODY: usize = 512;

/// Largest accepted `GET /log` response, the same bound the warden node uses. The log carries
/// every custody certificate (about 32 KB per batch at q = 4, 128 KB at q = 16), so it outgrows
/// `MAX_BODY_BYTES` long before the spec limits are reached. 1 GiB is about 33,500 batches at
/// q = 4 and 8,400 at q = 16. Every other response is capped at `MAX_BODY_BYTES`.
pub const MAX_LOG_BYTES: usize = 1 << 30;

#[derive(Clone, Debug)]
pub struct HubClient {
    base: String,
    http: reqwest::Client,
}

impl HubClient {
    /// `timeout` must exceed the hub's `batch_queue_wait` and `ack_timeout` plus the time to
    /// drain a full batch queue, or a slow batch fails client-side.
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self, SdkError> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(SdkError::Transport)?;
        Ok(HubClient {
            base: base_url.trim_end_matches('/').to_string(),
            http,
        })
    }

    async fn call(&self, req: reqwest::RequestBuilder, max: usize) -> Result<Vec<u8>, SdkError> {
        self.call_hinted(req, max).await.0
    }

    /// Sends `req` and reads the response up to `max` bytes (declared or streamed); a larger
    /// body is `ResponseTooLarge`, so a hub cannot make the client buffer without bound. Also
    /// returns the response's `Retry-After`, in seconds (HTTP dates are ignored).
    async fn call_hinted(
        &self,
        req: reqwest::RequestBuilder,
        max: usize,
    ) -> (Result<Vec<u8>, SdkError>, Option<Duration>) {
        let mut resp = match req.send().await {
            Ok(r) => r,
            Err(e) => return (Err(SdkError::Transport(e)), None),
        };
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        (Self::read_body(&mut resp, max).await, retry_after)
    }

    async fn read_body(resp: &mut reqwest::Response, max: usize) -> Result<Vec<u8>, SdkError> {
        let status = resp.status();
        if resp.content_length().is_some_and(|n| n > max as u64) {
            return Err(SdkError::ResponseTooLarge { limit: max });
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(SdkError::Transport)? {
            if body.len() + chunk.len() > max {
                return Err(SdkError::ResponseTooLarge { limit: max });
            }
            body.extend_from_slice(&chunk);
        }
        if status.is_success() {
            return Ok(body);
        }
        match decode::<ApiError>(&body) {
            Ok(e) => Err(SdkError::Api(e)),
            Err(_) => Err(SdkError::Http {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&body)
                    .chars()
                    .take(MAX_ERR_BODY)
                    .collect(),
            }),
        }
    }

    async fn get_limited(&self, path: &str, max: usize) -> Result<Vec<u8>, SdkError> {
        let url = format!("{}{path}", self.base);
        self.call(self.http.get(url), max).await
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>, SdkError> {
        self.get_limited(path, MAX_BODY_BYTES).await
    }

    async fn post(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>, SdkError> {
        self.post_hinted(path, body).await.0
    }

    async fn post_hinted(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> (Result<Vec<u8>, SdkError>, Option<Duration>) {
        let url = format!("{}{path}", self.base);
        let req = self.http.post(url).header(CONTENT_TYPE, OCTETS).body(body);
        self.call_hinted(req, MAX_BODY_BYTES).await
    }

    pub async fn create_election(
        &self,
        req: &CreateElection,
    ) -> Result<CreateElectionResponse, SdkError> {
        let b = self.post(routes::ELECTIONS, encode(req)?).await?;
        Ok(decode(&b)?)
    }

    pub async fn election(&self, id: &ElectionId) -> Result<ElectionInfo, SdkError> {
        Ok(decode(&self.get(&routes::election(id)).await?)?)
    }

    pub async fn census(&self, id: &ElectionId) -> Result<Vec<VoterId>, SdkError> {
        Ok(self.rolls(id).await?.census)
    }

    /// The census and (verified elections) the dummy voter ids.
    pub async fn rolls(&self, id: &ElectionId) -> Result<CensusResponse, SdkError> {
        Ok(decode(&self.get(&routes::census(id)).await?)?)
    }

    /// Verified elections: one dealer's zero package.
    pub async fn zero_package(
        &self,
        id: &ElectionId,
        dealer: u8,
    ) -> Result<wardens_protocol::zero::ZeroPackage, SdkError> {
        let r: wardens_protocol::wire::ZeroPackageResponse =
            decode(&self.get(&routes::zero_package(id, dealer)).await?)?;
        if (r.package.election_id, r.package.dealer) != (*id, dealer) {
            return Err(SdkError::InvalidInput("hub served another zero package"));
        }
        Ok(r.package)
    }

    /// Verified elections: the published selection, `None` before the hub stored it.
    pub async fn selection(
        &self,
        id: &ElectionId,
    ) -> Result<Option<wardens_protocol::selection::SelectionOutput>, SdkError> {
        let max = wardens_protocol::selection::MAX_SELECTION_RESPONSE_BYTES;
        match self.get_limited(&routes::selection(id), max).await {
            Ok(b) => Ok(Some(
                decode::<wardens_protocol::wire::SelectionResponse>(&b)?.output,
            )),
            Err(SdkError::Api(e)) if e.code == wardens_protocol::wire::ErrorCode::NotFound => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    pub async fn submit_batch(
        &self,
        req: &SubmitBatch,
    ) -> Result<BatchCommittedResponse, SdkError> {
        self.submit_raw_inner(&req.election_id, encode(req)?).await
    }

    /// `submit_batch` plus the hub's `Retry-After`, for the sequencer's backoff.
    pub(crate) async fn submit_batch_hinted(
        &self,
        req: &SubmitBatch,
    ) -> (Result<BatchCommittedResponse, SdkError>, Option<Duration>) {
        let body = match encode(req) {
            Ok(b) => b,
            Err(e) => return (Err(e.into()), None),
        };
        let (r, hint) = self
            .post_hinted(&routes::batches(&req.election_id), body)
            .await;
        (r.and_then(|b| Ok(decode(&b)?)), hint)
    }

    /// Posts an arbitrary body to the batch route (AC-E20 oversize and malformed bodies).
    #[cfg(feature = "test-hooks")]
    pub async fn submit_raw(
        &self,
        id: &ElectionId,
        body: Vec<u8>,
    ) -> Result<BatchCommittedResponse, SdkError> {
        self.submit_raw_inner(id, body).await
    }

    async fn submit_raw_inner(
        &self,
        id: &ElectionId,
        body: Vec<u8>,
    ) -> Result<BatchCommittedResponse, SdkError> {
        Ok(decode(&self.post(&routes::batches(id), body).await?)?)
    }

    pub async fn close(&self, req: &CloseElection) -> Result<CloseResponse, SdkError> {
        let b = self
            .post(&routes::close(&req.election_id), encode(req)?)
            .await?;
        Ok(decode(&b)?)
    }

    /// `POST /extend`: an organizer-signed later tally deadline.
    pub async fn extend(&self, req: &ExtendTallyDeadline) -> Result<ExtendResponse, SdkError> {
        let b = self
            .post(&routes::extend(&req.election_id), encode(req)?)
            .await?;
        Ok(decode(&b)?)
    }

    /// Verified elections: what became of a submitted package (logged, quarantined, rejected).
    pub async fn package_status(
        &self,
        id: &ElectionId,
        digest: &Digest,
    ) -> Result<PackageStatus, SdkError> {
        Ok(decode(&self.get(&routes::package(id, digest)).await?)?)
    }

    pub async fn log(&self, id: &ElectionId) -> Result<LogResponse, SdkError> {
        Ok(decode(
            &self.get_limited(&routes::log(id), MAX_LOG_BYTES).await?,
        )?)
    }

    pub async fn batch(&self, id: &ElectionId, n: u32) -> Result<BatchResponse, SdkError> {
        Ok(decode(&self.get(&routes::batch(id, n)).await?)?)
    }

    /// A batch's packages without their ballot proofs.
    pub async fn batch_packages(
        &self,
        id: &ElectionId,
        n: u32,
    ) -> Result<BatchPackagesResponse, SdkError> {
        Ok(decode(&self.get(&routes::batch_packages(id, n)).await?)?)
    }

    /// Verified elections: the freeze summary and certificate, each once it exists.
    pub async fn freeze(&self, id: &ElectionId) -> Result<FreezeResponse, SdkError> {
        Ok(decode(&self.get(&routes::freeze(id)).await?)?)
    }

    /// Verified elections: the stored Ready of warden `index`.
    pub async fn ready(&self, id: &ElectionId, index: u8) -> Result<Ready, SdkError> {
        let r: ReadyResponse = decode(&self.get(&routes::ready(id, index)).await?)?;
        if r.ready.index != index || r.ready.election_id != *id {
            return Err(SdkError::InvalidInput("hub served another Ready"));
        }
        Ok(r.ready)
    }

    /// Verified elections: the complaint proof warden `index` listed for package `digest`.
    pub async fn complaint(
        &self,
        id: &ElectionId,
        index: u8,
        digest: &Digest,
    ) -> Result<Vec<u8>, SdkError> {
        let r: ComplaintResponse = decode(&self.get(&routes::complaint(id, index, digest)).await?)?;
        if (r.index, r.digest) != (index, *digest) {
            return Err(SdkError::InvalidInput("hub served another complaint"));
        }
        Ok(r.proof)
    }

    /// The tally proof of index `index`'s accepted partial; `None` without one (404).
    pub async fn tally_proof(
        &self,
        id: &ElectionId,
        index: u8,
    ) -> Result<Option<Vec<u8>>, SdkError> {
        let limit = MAX_TALLY_PROOF_BYTES + (1 << 20);
        match self
            .get_limited(&routes::tally_proof(id, index), limit)
            .await
        {
            Ok(b) => {
                let r: TallyProofResponse = decode(&b)?;
                if r.index != index {
                    return Err(SdkError::InvalidInput("tally proof for another index"));
                }
                Ok(Some(r.proof))
            }
            Err(SdkError::Api(e)) if e.code == wardens_protocol::wire::ErrorCode::NotFound => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// `None` while the election is not closed (hub answers 404 `NotFound`).
    pub async fn manifest(&self, id: &ElectionId) -> Result<Option<FinalManifest>, SdkError> {
        match self.get(&routes::manifest(id)).await {
            Ok(b) => {
                let r: ManifestResponse = decode(&b)?;
                Ok(Some(r.manifest))
            }
            Err(SdkError::Api(e)) if e.code == wardens_protocol::wire::ErrorCode::NotFound => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    pub async fn exclusions(&self, id: &ElectionId) -> Result<ExclusionsResponse, SdkError> {
        Ok(decode(&self.get(&routes::exclusions(id)).await?)?)
    }

    pub async fn result(&self, id: &ElectionId) -> Result<ResultResponse, SdkError> {
        Ok(decode(&self.get(&routes::result(id)).await?)?)
    }

    pub async fn wardens(&self) -> Result<WardensResponse, SdkError> {
        Ok(decode(&self.get(routes::WARDENS).await?)?)
    }
}
