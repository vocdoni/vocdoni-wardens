//! HTTP catch-up and reconciliation (D6.8, D7.0). A trait so handlers are testable offline.
use std::future::Future;
use std::time::Duration;

use wardens_protocol::Digest;
use wardens_protocol::ElectionId;
use wardens_protocol::selection::{MAX_SELECTION_RESPONSE_BYTES, SelectionOutput};
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::wire::{
    ApiError, BatchResponse, CensusResponse, ComplaintResponse, ElectionInfo, ErrorCode,
    ExclusionsResponse, FreezeResponse, LogResponse, MAX_BODY_BYTES, ManifestResponse,
    ReadyResponse, ReadyStatus, SelectionResponse, ZeroPackageResponse, decode, routes,
};
use wardens_protocol::zero::ZeroPackage;

use crate::error::NodeError;

pub trait HubApi: Send + Sync {
    fn election(
        &self,
        id: &ElectionId,
    ) -> impl Future<Output = Result<ElectionInfo, NodeError>> + Send;
    fn log(&self, id: &ElectionId) -> impl Future<Output = Result<LogResponse, NodeError>> + Send;
    fn batch(
        &self,
        id: &ElectionId,
        n: u32,
    ) -> impl Future<Output = Result<BatchResponse, NodeError>> + Send;
    /// `None` before close (404 `NotFound`).
    fn manifest(
        &self,
        id: &ElectionId,
    ) -> impl Future<Output = Result<Option<FinalManifest>, NodeError>> + Send;
    fn exclusions(
        &self,
        id: &ElectionId,
    ) -> impl Future<Output = Result<ExclusionsResponse, NodeError>> + Send;
    /// Verified elections: the freeze request and certificate, each once it exists.
    fn freeze(
        &self,
        id: &ElectionId,
    ) -> impl Future<Output = Result<FreezeResponse, NodeError>> + Send;
    /// Verified elections: the stored Ready of warden `index`.
    fn ready(
        &self,
        id: &ElectionId,
        index: u8,
    ) -> impl Future<Output = Result<ReadyResponse, NodeError>> + Send;
    /// Verified elections: whether the hub holds warden `index`'s Ready and which of its
    /// complaints are missing.
    fn ready_status(
        &self,
        id: &ElectionId,
        index: u8,
    ) -> impl Future<Output = Result<ReadyStatus, NodeError>> + Send;
    /// Verified elections: the complaint proof warden `index` listed for package `digest`.
    fn complaint(
        &self,
        id: &ElectionId,
        index: u8,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<u8>, NodeError>> + Send;
    /// The census and (verified elections) the dummy voter ids.
    fn census(
        &self,
        id: &ElectionId,
    ) -> impl Future<Output = Result<CensusResponse, NodeError>> + Send;
    /// Verified elections: one dealer's zero package.
    fn zero_package(
        &self,
        id: &ElectionId,
        dealer: u8,
    ) -> impl Future<Output = Result<ZeroPackage, NodeError>> + Send;
    /// Verified elections: the published selection, once the hub stored it.
    fn selection(
        &self,
        id: &ElectionId,
    ) -> impl Future<Output = Result<SelectionOutput, NodeError>> + Send;
}

/// Largest accepted `GET /log` response. The log carries every custody certificate (about
/// 32 KB per batch at q = 4, 128 KB at q = 16), so it outgrows `MAX_BODY_BYTES` long before the
/// spec limits are reached. 1 GiB is about 33,500 batches at q = 4 and 8,400 at q = 16.
const MAX_LOG_BYTES: usize = 1 << 30;

/// `reqwest` client against the hub's `/v1` API (postcard bodies).
#[derive(Clone, Debug)]
pub struct HttpHubApi {
    client: reqwest::Client,
    base: String,
}

impl HttpHubApi {
    pub fn new(hub_url: &str, timeout: Duration) -> Result<HttpHubApi, NodeError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| NodeError::Http(e.to_string()))?;
        Ok(HttpHubApi {
            client,
            base: hub_url.trim_end_matches('/').to_string(),
        })
    }

    /// GET `path`; the body is read up to `MAX_BODY_BYTES`. A non-2xx body is an `ApiError`.
    async fn get(&self, path: &str) -> Result<Vec<u8>, NodeError> {
        self.get_limited(path, MAX_BODY_BYTES).await
    }

    /// GET `path` with an explicit response limit.
    async fn get_limited(&self, path: &str, max: usize) -> Result<Vec<u8>, NodeError> {
        let mut resp = self
            .client
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .map_err(|e| NodeError::Http(e.to_string()))?;
        let status = resp.status();
        if resp.content_length().is_some_and(|n| n > max as u64) {
            return Err(NodeError::Http("response body too large".into()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| NodeError::Http(e.to_string()))?
        {
            if body.len() + chunk.len() > max {
                return Err(NodeError::Http("response body too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        if status.is_success() {
            return Ok(body);
        }
        match decode::<ApiError>(&body) {
            Ok(e) => Err(NodeError::Hub {
                code: e.code,
                detail: e.detail,
            }),
            Err(_) => Err(NodeError::Http(format!("hub answered HTTP {status}"))),
        }
    }
}

impl HubApi for HttpHubApi {
    async fn election(&self, id: &ElectionId) -> Result<ElectionInfo, NodeError> {
        Ok(decode(&self.get(&routes::election(id)).await?)?)
    }

    async fn log(&self, id: &ElectionId) -> Result<LogResponse, NodeError> {
        Ok(decode(
            &self.get_limited(&routes::log(id), MAX_LOG_BYTES).await?,
        )?)
    }

    async fn batch(&self, id: &ElectionId, n: u32) -> Result<BatchResponse, NodeError> {
        Ok(decode(&self.get(&routes::batch(id, n)).await?)?)
    }

    async fn manifest(&self, id: &ElectionId) -> Result<Option<FinalManifest>, NodeError> {
        match self.get(&routes::manifest(id)).await {
            Ok(body) => Ok(Some(decode::<ManifestResponse>(&body)?.manifest)),
            Err(NodeError::Hub {
                code: ErrorCode::NotFound,
                ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn exclusions(&self, id: &ElectionId) -> Result<ExclusionsResponse, NodeError> {
        Ok(decode(&self.get(&routes::exclusions(id)).await?)?)
    }

    async fn freeze(&self, id: &ElectionId) -> Result<FreezeResponse, NodeError> {
        Ok(decode(&self.get(&routes::freeze(id)).await?)?)
    }

    async fn ready(&self, id: &ElectionId, index: u8) -> Result<ReadyResponse, NodeError> {
        let r: ReadyResponse = decode(&self.get(&routes::ready(id, index)).await?)?;
        if r.ready.index != index || r.ready.election_id != *id {
            return Err(NodeError::Verify("hub served another Ready".into()));
        }
        Ok(r)
    }

    async fn ready_status(&self, id: &ElectionId, index: u8) -> Result<ReadyStatus, NodeError> {
        Ok(decode(&self.get(&routes::ready_status(id, index)).await?)?)
    }

    async fn complaint(
        &self,
        id: &ElectionId,
        index: u8,
        digest: &Digest,
    ) -> Result<Vec<u8>, NodeError> {
        let r: ComplaintResponse = decode(&self.get(&routes::complaint(id, index, digest)).await?)?;
        if (r.index, r.digest) != (index, *digest) {
            return Err(NodeError::Verify("hub served another complaint".into()));
        }
        Ok(r.proof)
    }

    async fn census(&self, id: &ElectionId) -> Result<CensusResponse, NodeError> {
        Ok(decode(&self.get(&routes::census(id)).await?)?)
    }

    async fn zero_package(&self, id: &ElectionId, dealer: u8) -> Result<ZeroPackage, NodeError> {
        let r: ZeroPackageResponse = decode(&self.get(&routes::zero_package(id, dealer)).await?)?;
        if (r.package.election_id, r.package.dealer) != (*id, dealer) {
            return Err(NodeError::Verify("hub served another zero package".into()));
        }
        Ok(r.package)
    }

    async fn selection(&self, id: &ElectionId) -> Result<SelectionOutput, NodeError> {
        let body = self
            .get_limited(&routes::selection(id), MAX_SELECTION_RESPONSE_BYTES)
            .await?;
        Ok(decode::<SelectionResponse>(&body)?.output)
    }
}
