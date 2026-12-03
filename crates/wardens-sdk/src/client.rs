//! Typed HTTP client: one method per hub route (D9). Bodies are postcard.
use std::time::Duration;

use reqwest::header::CONTENT_TYPE;
use wardens_protocol::ElectionId;
use wardens_protocol::VoterId;
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::wire::{
    ApiError, BatchCommittedResponse, BatchResponse, CONTENT_TYPE as OCTETS, CensusResponse,
    CloseElection, CloseResponse, CreateElection, CreateElectionResponse, ElectionInfo,
    ExclusionsResponse, LogResponse, ManifestResponse, ResultResponse, SubmitBatch,
    WardensResponse, decode, encode, routes,
};

use crate::error::SdkError;

/// Longest hub error body copied into `SdkError::Http`.
const MAX_ERR_BODY: usize = 512;

#[derive(Clone, Debug)]
pub struct HubClient {
    base: String,
    http: reqwest::Client,
}

impl HubClient {
    /// `timeout` must exceed the hub's `ack_timeout`, or a slow batch fails client-side.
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

    async fn call(&self, req: reqwest::RequestBuilder) -> Result<Vec<u8>, SdkError> {
        let resp = req.send().await.map_err(SdkError::Transport)?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(SdkError::Transport)?;
        if status.is_success() {
            return Ok(body.to_vec());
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

    async fn get(&self, path: &str) -> Result<Vec<u8>, SdkError> {
        let url = format!("{}{path}", self.base);
        self.call(self.http.get(url)).await
    }

    async fn post(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>, SdkError> {
        let url = format!("{}{path}", self.base);
        let req = self.http.post(url).header(CONTENT_TYPE, OCTETS).body(body);
        self.call(req).await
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
        let r: CensusResponse = decode(&self.get(&routes::census(id)).await?)?;
        Ok(r.census)
    }

    pub async fn submit_batch(
        &self,
        req: &SubmitBatch,
    ) -> Result<BatchCommittedResponse, SdkError> {
        self.submit_raw_inner(&req.election_id, encode(req)?).await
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

    pub async fn log(&self, id: &ElectionId) -> Result<LogResponse, SdkError> {
        Ok(decode(&self.get(&routes::log(id)).await?)?)
    }

    pub async fn batch(&self, id: &ElectionId, n: u32) -> Result<BatchResponse, SdkError> {
        Ok(decode(&self.get(&routes::batch(id, n)).await?)?)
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
