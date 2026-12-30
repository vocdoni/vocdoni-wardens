//! HTTP catch-up and reconciliation (D6.8, D7.0), ballot bodies by address, and the catch-up
//! fetch of this warden's own ciphertexts over its authenticated session. A trait so handlers
//! are testable offline.
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use wardens_ballot::params::MAX_POLICY_LEN;
use wardens_protocol::Digest;
use wardens_protocol::ElectionId;
use wardens_protocol::params::CensusEntry;
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::wire::{
    ApiError, BatchResponse, CensusResponse, ComplaintResponse, ElectionInfo, ErrorCode,
    FETCH_TOKEN_HEADER, FreezeResponse, HubToWarden, LogResponse, MAX_BODY_BYTES, ManifestResponse,
    RETRY_AFTER_SECS, ReadyResponse, ReadyStatus, WardenToHub, decode, hex32, routes,
};

use crate::error::NodeError;
use crate::session::SessionLink;

/// The hub's `Ciphertexts` answer: the requester's own `(pkgDigest, ct_i)` of each package of
/// a logged batch, unchecked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedCts {
    pub election_id: ElectionId,
    pub batch_no: u32,
    pub d_b: Digest,
    pub index: u8,
    pub cts: Vec<(Digest, Vec<u8>)>,
}

/// The body route's answer (SPEC.md "Body route"): the bytes, unchecked; 404; 410 once the
/// proof was purged; 503 with its `Retry-After`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyAnswer {
    Bytes(Vec<u8>),
    NotFound,
    Gone,
    Busy { retry_after: Duration },
}

pub trait HubApi: Send + Sync {
    fn election(
        &self,
        id: &ElectionId,
    ) -> impl Future<Output = Result<ElectionInfo, NodeError>> + Send;
    /// The census as the hub serves it: the caller checks it against the signed params.
    fn census(
        &self,
        id: &ElectionId,
    ) -> impl Future<Output = Result<Vec<CensusEntry>, NodeError>> + Send;
    /// The election's ballot policy as the hub serves it, at most `MAX_POLICY_LEN` bytes: the
    /// caller checks it against the signed params.
    fn policy(&self, id: &ElectionId) -> impl Future<Output = Result<Vec<u8>, NodeError>> + Send;
    /// The log entries from batch `from` (`GET /log?from=`); a hub that ignores the parameter
    /// answers the whole log, which the caller accepts.
    fn log(
        &self,
        id: &ElectionId,
        from: u32,
    ) -> impl Future<Output = Result<LogResponse, NodeError>> + Send;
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
    /// This warden's own ciphertexts of logged batch `n` (`D_b` `d_b`), over its authenticated
    /// session, never HTTP (SPEC.md "Custody"); the caller checks every field.
    fn ciphertexts(
        &self,
        id: &ElectionId,
        n: u32,
        d_b: &Digest,
    ) -> impl Future<Output = Result<FetchedCts, NodeError>> + Send;
    /// `GET /bodies/{hash}` with this member's fetch token, reading at most `max` bytes, and
    /// with `exact` refusing another `Content-Length` before the read; the caller checks length
    /// and address before it decodes anything.
    fn body(
        &self,
        id: &ElectionId,
        hash: &Digest,
        max: usize,
        exact: Option<usize>,
        token: &[u8; 32],
    ) -> impl Future<Output = Result<BodyAnswer, NodeError>> + Send;
    /// Sends a warden-initiated frame on the live session (`EnvelopesChecked`); dropped
    /// without one, as announcements are hints.
    fn notify(&self, msg: WardenToHub);
}

/// Largest accepted `GET /log?from=` response, the hub's own cap. The log carries every custody
/// certificate as held (about 40 KB per batch at ν = 5, 127 KB at ν = 16), so it outgrows
/// `MAX_BODY_BYTES` long before the spec limits are reached.
const MAX_LOG_BYTES: usize = wardens_protocol::wire::MAX_LOG_BYTES;

/// `reqwest` client against the hub's `/v1` API (postcard bodies), and the session link that
/// carries the ciphertext fetches.
#[derive(Clone)]
pub struct HttpHubApi {
    client: reqwest::Client,
    /// Body reads: no redirect is followed, so the token goes to the hub only.
    bodies: reqwest::Client,
    base: String,
    timeout: Duration,
    link: Arc<SessionLink>,
}

impl std::fmt::Debug for HttpHubApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpHubApi")
            .field("base", &self.base)
            .finish()
    }
}

impl HttpHubApi {
    pub fn new(hub_url: &str, timeout: Duration) -> Result<HttpHubApi, NodeError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| NodeError::Http(e.to_string()))?;
        let bodies = body_client()?;
        Ok(HttpHubApi {
            client,
            bodies,
            base: hub_url.trim_end_matches('/').to_string(),
            timeout,
            link: Arc::default(),
        })
    }

    /// The session link the warden's session loop drives.
    pub fn link(&self) -> Arc<SessionLink> {
        self.link.clone()
    }

    /// GET `path`; the body is read up to `MAX_BODY_BYTES`. A non-2xx body is an `ApiError`.
    async fn get(&self, path: &str) -> Result<Vec<u8>, NodeError> {
        self.get_limited(path, MAX_BODY_BYTES).await
    }

    /// GET `path` with an explicit response limit.
    async fn get_limited(&self, path: &str, max: usize) -> Result<Vec<u8>, NodeError> {
        self.get_as(path, max, false).await
    }

    /// [`Self::get_limited`]; `member` sends the session's fetch token for the hub's member
    /// room (SPEC.md "Limits"), on the client that follows no redirect.
    async fn get_as(&self, path: &str, max: usize, member: bool) -> Result<Vec<u8>, NodeError> {
        let url = format!("{}{path}", self.base);
        let req = match self.link.token().filter(|_| member) {
            Some(t) => (self.bodies.get(url))
                .timeout(self.timeout)
                .header(FETCH_TOKEN_HEADER, hex32(&t)),
            None => self.client.get(url),
        };
        let resp = req
            .send()
            .await
            .map_err(|e| NodeError::Unreachable(e.to_string()))?;
        let status = resp.status();
        let body = read_capped(resp, max).await?;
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

/// Reads `resp`'s body, refusing more than `max` bytes.
async fn read_capped(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, NodeError> {
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(NodeError::Http("response body too large".into()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| NodeError::Unreachable(e.to_string()))?
    {
        if body.len() + chunk.len() > max {
            return Err(NodeError::Http("response body too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// A body read that sees no byte for this long ends (SPEC.md "Limits").
pub(crate) const BODY_STALL: Duration = Duration::from_secs(10);
/// Longest body read, however steadily the bytes come.
pub(crate) const BODY_TOTAL: Duration = Duration::from_secs(60);

/// The client of body reads: no redirect is followed, so the fetch token reaches only the
/// configured source.
pub(crate) fn body_client() -> Result<reqwest::Client, NodeError> {
    reqwest::Client::builder()
        .connect_timeout(BODY_STALL)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| NodeError::Http(e.to_string()))
}

/// How [`HttpHubApi`]'s body read reports [`BodyError::Wrong`] and [`BodyError::Stalled`], so
/// the fetcher can label them.
pub(crate) const HUB_WRONG_LENGTH: &str = "wrong body length: ";
pub(crate) const HUB_STALLED: &str = "body read stalled";

/// Why a body read gave no answer.
#[derive(Debug)]
pub(crate) enum BodyError {
    /// The source sent another length than `exact`, or more than `max` bytes.
    Wrong(String),
    /// No byte for [`BODY_STALL`], or not complete within [`BODY_TOTAL`].
    Stalled,
    Failed(NodeError),
}

/// `GET url` with the fetch token, reading at most `max` bytes; with `exact`, a
/// `Content-Length` other than it is refused before the body is read.
pub(crate) async fn get_body(
    client: &reqwest::Client,
    url: &str,
    token: &[u8; 32],
    max: usize,
    exact: Option<usize>,
) -> Result<BodyAnswer, BodyError> {
    let stalled = |_| BodyError::Stalled;
    let unreachable = |e: reqwest::Error| BodyError::Failed(NodeError::Unreachable(e.to_string()));
    let read = async {
        let send = client
            .get(url)
            .header(FETCH_TOKEN_HEADER, hex32(token))
            .send();
        let mut resp = tokio::time::timeout(BODY_STALL, send)
            .await
            .map_err(stalled)?
            .map_err(unreachable)?;
        match resp.status().as_u16() {
            200 => {}
            404 => return Ok(BodyAnswer::NotFound),
            410 => return Ok(BodyAnswer::Gone),
            503 => {
                let secs = (resp.headers().get("retry-after"))
                    .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                    .unwrap_or(RETRY_AFTER_SECS);
                return Ok(BodyAnswer::Busy {
                    retry_after: Duration::from_secs(secs),
                });
            }
            s => {
                return Err(BodyError::Failed(NodeError::Http(format!(
                    "HTTP {s} to a body read"
                ))));
            }
        }
        if let Some(n) = resp.content_length()
            && exact.map_or(n > max as u64, |e| n != e as u64)
        {
            return Err(BodyError::Wrong(format!("Content-Length {n}")));
        }
        let mut body = Vec::with_capacity(exact.unwrap_or(0).min(max));
        loop {
            let chunk = tokio::time::timeout(BODY_STALL, resp.chunk())
                .await
                .map_err(stalled)?
                .map_err(unreachable)?;
            let Some(chunk) = chunk else {
                return Ok(BodyAnswer::Bytes(body));
            };
            if body.len() + chunk.len() > max {
                return Err(BodyError::Wrong("body longer than announced".into()));
            }
            body.extend_from_slice(&chunk);
        }
    };
    tokio::time::timeout(BODY_TOTAL, read)
        .await
        .unwrap_or(Err(BodyError::Stalled))
}

impl HubApi for HttpHubApi {
    async fn election(&self, id: &ElectionId) -> Result<ElectionInfo, NodeError> {
        Ok(decode(&self.get(&routes::election(id)).await?)?)
    }

    async fn census(&self, id: &ElectionId) -> Result<Vec<CensusEntry>, NodeError> {
        Ok(decode::<CensusResponse>(&self.get(&routes::census(id)).await?)?.census)
    }

    async fn policy(&self, id: &ElectionId) -> Result<Vec<u8>, NodeError> {
        self.get_limited(&routes::policy(id), MAX_POLICY_LEN).await
    }

    async fn log(&self, id: &ElectionId, from: u32) -> Result<LogResponse, NodeError> {
        let path = format!("{}?from={from}", routes::log(id));
        Ok(decode(&self.get_limited(&path, MAX_LOG_BYTES).await?)?)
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

    async fn freeze(&self, id: &ElectionId) -> Result<FreezeResponse, NodeError> {
        Ok(decode(&self.get(&routes::freeze(id)).await?)?)
    }

    async fn ready(&self, id: &ElectionId, index: u8) -> Result<ReadyResponse, NodeError> {
        let path = routes::ready(id, index);
        let r: ReadyResponse = decode(&self.get_as(&path, MAX_BODY_BYTES, true).await?)?;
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
        let path = routes::complaint(id, index, digest);
        let r: ComplaintResponse = decode(&self.get_as(&path, MAX_BODY_BYTES, true).await?)?;
        if (r.index, r.digest) != (index, *digest) {
            return Err(NodeError::Verify("hub served another complaint".into()));
        }
        Ok(r.proof)
    }

    async fn ciphertexts(
        &self,
        id: &ElectionId,
        n: u32,
        d_b: &Digest,
    ) -> Result<FetchedCts, NodeError> {
        let fetch = WardenToHub::FetchCiphertexts {
            election_id: *id,
            batch_no: n,
            d_b: *d_b,
        };
        match self.link.send_awaited(fetch, self.timeout).await {
            Some(HubToWarden::Ciphertexts {
                election_id,
                batch_no,
                d_b,
                index,
                cts,
            }) => Ok(FetchedCts {
                election_id,
                batch_no,
                d_b,
                index,
                cts,
            }),
            Some(HubToWarden::Error { code, detail }) => Err(NodeError::Hub { code, detail }),
            Some(_) => Err(NodeError::Verify(
                "hub answered a fetch with another message".into(),
            )),
            None => Err(NodeError::Unreachable(
                "no session, or no answer to the ciphertext fetch in time".into(),
            )),
        }
    }

    async fn body(
        &self,
        id: &ElectionId,
        hash: &Digest,
        max: usize,
        exact: Option<usize>,
        token: &[u8; 32],
    ) -> Result<BodyAnswer, NodeError> {
        let url = format!("{}{}", self.base, routes::body(id, hash));
        get_body(&self.bodies, &url, token, max, exact)
            .await
            .map_err(|e| match e {
                BodyError::Wrong(m) => NodeError::Http(format!("{HUB_WRONG_LENGTH}{m}")),
                BodyError::Stalled => NodeError::Unreachable(HUB_STALLED.into()),
                BodyError::Failed(e) => e,
            })
    }

    fn notify(&self, msg: WardenToHub) {
        self.link.send_initiated(msg);
    }
}
