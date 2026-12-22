//! Typed HTTP client: one method per hub route. Bodies are postcard.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, RANGE, RETRY_AFTER};
use wardens_protocol::Digest;
use wardens_protocol::ElectionId;
use wardens_protocol::batch::LogEntryInfo;
use wardens_protocol::complaint::Ready;
use wardens_protocol::counted::CountedProof;
use wardens_protocol::error::CustodyError;
use wardens_protocol::metadata::MAX_METADATA_BYTES;
use wardens_protocol::params::CensusEntry;
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::wire::{
    ApiError, BatchDigestsResponse, BatchPackagesResponse, BatchResponse, CONTENT_TYPE as OCTETS,
    CensusResponse, CloseElection, CloseResponse, ComplaintResponse, CountedProofResponse,
    CreateElection, CreateElectionResponse, ElectionInfo, ErrorCode, ExclusionsResponse,
    ExtendResponse, ExtendTallyDeadline, FreezeResponse, GroupObject, GroupObjectsResponse,
    GroupPost, LogResponse, MAX_BODY_BYTES, MAX_LOG_PAGE, ManifestResponse, PROTOCOL_HEADER,
    PROTOCOL_VERSION, PackageStatus, QueueStatus, RETRY_AFTER_SECS, ReadyResponse, ResultResponse,
    SubmitBatch, SubmitResponse, SumsResponse, WardensResponse, decode, encode, routes,
};

use crate::error::{SdkError, VerifyError};
use crate::rt;
use crate::transcript::Transcript;

/// Longest hub error body copied into `SdkError::Http`.
const MAX_ERR_BODY: usize = 512;

/// Largest accepted whole `GET /log` response, read only from a hub that serves no pages
/// ([`LogPages`]); the same bound the hub and the warden node use. Every other response,
/// a log page included, is capped at `MAX_BODY_BYTES`.
#[cfg(not(target_arch = "wasm32"))]
pub const MAX_LOG_BYTES: usize = wardens_protocol::wire::MAX_LOG_BYTES;
/// On wasm32 a 4 GiB address space that never shrinks holds the log, its decoded form and the
/// batches in flight, so the cap is 256 MiB.
#[cfg(target_arch = "wasm32")]
pub const MAX_LOG_BYTES: usize = 256 << 20;

/// Tries of one GET answered `Busy` or `Unavailable`, and the `Retry-After` waits they may add
/// up to (SPEC.md "Limits").
pub const GET_TRIES: u32 = 8;
pub const GET_RETRY_BUDGET: Duration = Duration::from_secs(60);

/// Tries of one body read answered 503, the longest wait between two, and the waits they may
/// add up to: a hub rations public body reads (SPEC.md "Body route").
pub const BODY_TRIES: u32 = 64;
pub const BODY_MAX_WAIT: Duration = Duration::from_secs(30);
pub const BODY_RETRY_BUDGET: Duration = Duration::from_secs(600);

/// Largest policy encoding accepted, `wardens_ballot::params::MAX_POLICY_LEN`.
pub const MAX_POLICY_BYTES: usize = 8192;

#[derive(Clone, Debug)]
enum Backend {
    Http {
        client: reqwest::Client,
        timeout: Duration,
    },
    /// GETs answered from a transcript; nothing is sent.
    Replay(Arc<Transcript>),
}

/// A body read from a byte offset on ([`HubClient::body_from`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyPart {
    /// The bytes from the offset on (206).
    From(Vec<u8>),
    /// The whole body, from a server that ignores `Range`.
    Whole(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct HubClient {
    base: String,
    backend: Backend,
    /// Response body bytes read, shared by clones.
    received: Arc<AtomicU64>,
    /// GET responses kept for [`HubClient::transcript`], shared by clones.
    tape: Option<Arc<Mutex<Transcript>>>,
}

impl HubClient {
    /// `timeout` bounds each request, body included. It must exceed the hub's
    /// `batch_queue_wait` and `ack_timeout` plus the time to drain a full batch queue, or a slow
    /// batch fails client-side.
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self, SdkError> {
        let client = reqwest::Client::builder()
            .build()
            .map_err(SdkError::Transport)?;
        Ok(HubClient {
            base: base_url.trim_end_matches('/').to_string(),
            backend: Backend::Http { client, timeout },
            received: Arc::new(AtomicU64::new(0)),
            tape: None,
        })
    }

    /// A client that answers GETs from `transcript` and sends nothing; POSTs fail.
    pub fn replay(transcript: Transcript) -> Self {
        HubClient {
            base: String::new(),
            backend: Backend::Replay(Arc::new(transcript)),
            received: Arc::new(AtomicU64::new(0)),
            tape: None,
        }
    }

    /// This client, keeping every GET response for [`HubClient::transcript`].
    pub fn recording(mut self) -> Self {
        self.tape = Some(Arc::new(Mutex::new(Transcript::new())));
        self
    }

    /// The GET responses a [`HubClient::recording`] client and its clones have read so far.
    pub fn transcript(&self) -> Option<Transcript> {
        let tape = self.tape.as_ref()?;
        Some(tape.lock().unwrap_or_else(PoisonError::into_inner).clone())
    }

    /// Response body bytes this client and its clones have read so far (a check's download).
    pub fn bytes_received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }

    /// Sends `req` and reads the response up to `max` bytes (declared or streamed); a larger
    /// body is `ResponseTooLarge`, so a hub cannot make the client buffer without bound. Also
    /// returns the response's `Retry-After`, in seconds (HTTP dates are ignored).
    async fn call_hinted(
        &self,
        req: reqwest::RequestBuilder,
        max: usize,
    ) -> (Result<(u16, Vec<u8>), SdkError>, Option<Duration>) {
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => return (Err(SdkError::Transport(e)), None),
        };
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        (self.read_body(resp, max).await, retry_after)
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn read_body(
        &self,
        mut resp: reqwest::Response,
        max: usize,
    ) -> Result<(u16, Vec<u8>), SdkError> {
        let status = resp.status().as_u16();
        if resp.content_length().is_some_and(|n| n > max as u64) {
            return Err(SdkError::ResponseTooLarge { limit: max });
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(SdkError::Transport)? {
            self.take(&mut body, &chunk, max)?;
        }
        Ok((status, body))
    }

    /// The wasm backend has no `chunk`; its stream keeps the request's timeout armed.
    #[cfg(target_arch = "wasm32")]
    async fn read_body(
        &self,
        resp: reqwest::Response,
        max: usize,
    ) -> Result<(u16, Vec<u8>), SdkError> {
        use futures_util::StreamExt;
        let status = resp.status().as_u16();
        if resp.content_length().is_some_and(|n| n > max as u64) {
            return Err(SdkError::ResponseTooLarge { limit: max });
        }
        let mut body = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            self.take(&mut body, &chunk.map_err(SdkError::Transport)?, max)?;
        }
        Ok((status, body))
    }

    fn take(&self, body: &mut Vec<u8>, chunk: &[u8], max: usize) -> Result<(), SdkError> {
        if body.len() + chunk.len() > max {
            return Err(SdkError::ResponseTooLarge { limit: max });
        }
        body.extend_from_slice(chunk);
        self.received
            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    /// A 2xx body, or the hub's `ApiError`, or the status with the start of the body.
    fn judge(status: u16, body: Vec<u8>) -> Result<Vec<u8>, SdkError> {
        if (200..300).contains(&status) {
            return Ok(body);
        }
        match decode::<ApiError>(&body) {
            Ok(e) => Err(SdkError::Api(e)),
            Err(_) => Err(SdkError::Http {
                status,
                body: String::from_utf8_lossy(&body)
                    .chars()
                    .take(MAX_ERR_BODY)
                    .collect(),
            }),
        }
    }

    /// One GET; `Busy` and `Unavailable` are tried again after the hub's `Retry-After` (1 s
    /// without one), at most [`GET_TRIES`] times and [`GET_RETRY_BUDGET`] of waiting in all.
    async fn get_limited(&self, path: &str, max: usize) -> Result<Vec<u8>, SdkError> {
        let mut waited = Duration::ZERO;
        let mut tries = 1;
        loop {
            let (r, hint) = self.get_once(path, max).await;
            let wait = hint.unwrap_or(Duration::from_secs(RETRY_AFTER_SECS));
            match r {
                Err(SdkError::Api(e))
                    if matches!(e.code, ErrorCode::Busy | ErrorCode::Unavailable)
                        && tries < GET_TRIES
                        && waited
                            .checked_add(wait)
                            .is_some_and(|w| w <= GET_RETRY_BUDGET) =>
                {
                    rt::sleep(wait).await;
                    waited += wait;
                    tries += 1;
                }
                r => return r,
            }
        }
    }

    async fn get_once(
        &self,
        path: &str,
        max: usize,
    ) -> (Result<Vec<u8>, SdkError>, Option<Duration>) {
        let (read, hint) = self.get_status(path, max).await;
        (
            read.and_then(|(status, body)| Self::judge(status, body)),
            hint,
        )
    }

    /// One GET's status and body, recorded on the tape, and its `Retry-After`.
    async fn get_status(
        &self,
        path: &str,
        max: usize,
    ) -> (Result<(u16, Vec<u8>), SdkError>, Option<Duration>) {
        self.get_from(path, None, max).await
    }

    /// [`Self::get_status`], from byte `from` on when it is set (`Range: bytes={from}-`).
    async fn get_from(
        &self,
        path: &str,
        from: Option<usize>,
        max: usize,
    ) -> (Result<(u16, Vec<u8>), SdkError>, Option<Duration>) {
        let (read, hint) = match &self.backend {
            Backend::Http { client, timeout } => {
                let mut req = client.get(format!("{}{path}", self.base)).timeout(*timeout);
                if let Some(n) = from {
                    req = req.header(RANGE, format!("bytes={n}-"));
                }
                self.call_hinted(req, max).await
            }
            Backend::Replay(t) => (self.replayed(t, path, max), None),
        };
        if let (Some(tape), Ok((status, body))) = (&self.tape, &read) {
            let mut t = tape.lock().unwrap_or_else(PoisonError::into_inner);
            t.responses
                .insert(path.to_string(), (*status, body.clone()));
        }
        (read, hint)
    }

    /// A ballot body by its address, read up to `max` bytes (`body::max_body_len` of the
    /// election); `None` on 404 or 410. A 503 is tried again after its `Retry-After`, capped at
    /// [`BODY_MAX_WAIT`], and in the end is a failed fetch, never a missing body.
    pub async fn body(
        &self,
        id: &ElectionId,
        hash: &Digest,
        max: usize,
    ) -> Result<Option<Vec<u8>>, SdkError> {
        Ok(self.body_read(id, hash, None, max).await?.map(|(_, b)| b))
    }

    /// [`Self::body`] from byte `from` on (`Range: bytes={from}-`), for a reader that holds the
    /// bytes before it. A server that ignores `Range` answers the whole body; one that cannot
    /// serve the range (416) is read whole.
    pub async fn body_from(
        &self,
        id: &ElectionId,
        hash: &Digest,
        from: usize,
        max: usize,
    ) -> Result<Option<BodyPart>, SdkError> {
        Ok(self
            .body_read(id, hash, Some(from), max)
            .await?
            .map(|(ranged, b)| {
                if ranged {
                    BodyPart::From(b)
                } else {
                    BodyPart::Whole(b)
                }
            }))
    }

    /// A body read, from `from` on when set; `true` with the bytes when the server answered the
    /// range (206).
    async fn body_read(
        &self,
        id: &ElectionId,
        hash: &Digest,
        mut from: Option<usize>,
        max: usize,
    ) -> Result<Option<(bool, Vec<u8>)>, SdkError> {
        let path = routes::body(id, hash);
        let mut waited = Duration::ZERO;
        let mut tries = 1;
        loop {
            let (read, hint) = self.get_from(&path, from, max).await;
            let (status, body) = read?;
            let wait = hint
                .unwrap_or(Duration::from_secs(RETRY_AFTER_SECS))
                .min(BODY_MAX_WAIT);
            match status {
                404 | 410 => return Ok(None),
                503 if tries < BODY_TRIES
                    && waited
                        .checked_add(wait)
                        .is_some_and(|w| w <= BODY_RETRY_BUDGET) =>
                {
                    rt::sleep(wait).await;
                    waited += wait;
                    tries += 1;
                }
                416 if from.is_some() => from = None,
                206 if from.is_some() => return Ok(Some((true, body))),
                _ => return Self::judge(status, body).map(|b| Some((false, b))),
            }
        }
    }

    /// A path the transcript lacks reads as a bare 404, as an unknown route does.
    fn replayed(&self, t: &Transcript, path: &str, max: usize) -> Result<(u16, Vec<u8>), SdkError> {
        let Some((status, body)) = t.responses.get(path) else {
            return Ok((404, b"not in transcript".to_vec()));
        };
        let mut out = Vec::new();
        self.take(&mut out, body, max)?;
        Ok((*status, out))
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
        self.post_typed(path, OCTETS, body).await
    }

    async fn post_typed(
        &self,
        path: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> (Result<Vec<u8>, SdkError>, Option<Duration>) {
        let Backend::Http { client, timeout } = &self.backend else {
            return (
                Err(SdkError::InvalidInput("a transcript answers GETs only")),
                None,
            );
        };
        // Every POST says which protocol it speaks; the batch route refuses another one.
        let req = client
            .post(format!("{}{path}", self.base))
            .timeout(*timeout)
            .header(CONTENT_TYPE, content_type)
            .header(PROTOCOL_HEADER, PROTOCOL_VERSION.to_string())
            .body(body);
        let (r, hint) = self.call_hinted(req, MAX_BODY_BYTES).await;
        (r.and_then(|(status, body)| Self::judge(status, body)), hint)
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

    /// The census as served; check it against the params' `census_root` before use.
    pub async fn census(&self, id: &ElectionId) -> Result<Vec<CensusEntry>, SdkError> {
        let r: CensusResponse = decode(&self.get(&routes::census(id)).await?)?;
        Ok(r.census)
    }

    /// `POST /batches`: the hub's outcome for each envelope, once it stored the accepted ones
    /// (SPEC.md "Ingest queue").
    pub async fn submit(&self, req: &SubmitBatch) -> Result<SubmitResponse, SdkError> {
        self.submit_hinted(req).await.0
    }

    /// [`Self::submit`] plus the hub's `Retry-After`, for the sequencer's backoff.
    pub(crate) async fn submit_hinted(
        &self,
        req: &SubmitBatch,
    ) -> (Result<SubmitResponse, SdkError>, Option<Duration>) {
        let body = match encode(req) {
            Ok(b) => b,
            Err(e) => return (Err(e.into()), None),
        };
        let (r, hint) = self
            .post_hinted(&routes::batches(&req.election_id), body)
            .await;
        (r.and_then(|b| Ok(decode(&b)?)), hint)
    }

    /// Posts an arbitrary body to the batch route, for oversize and malformed-body tests.
    #[cfg(feature = "test-hooks")]
    pub async fn submit_raw(
        &self,
        id: &ElectionId,
        body: Vec<u8>,
    ) -> Result<SubmitResponse, SdkError> {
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

    /// What became of a submitted package: queued, logged, quarantined, rejected or refused.
    pub async fn package_status(
        &self,
        id: &ElectionId,
        digest: &Digest,
    ) -> Result<PackageStatus, SdkError> {
        Ok(decode(&self.get(&routes::package(id, digest)).await?)?)
    }

    /// A logged batch's entry and package digests; check them with [`crate::flow::check_logged`].
    pub async fn batch_digests(
        &self,
        id: &ElectionId,
        n: u32,
    ) -> Result<BatchDigestsResponse, SdkError> {
        Ok(decode(&self.get(&routes::batch_digests(id, n)).await?)?)
    }

    /// The election's queue in counts (operators and benchmarks).
    pub async fn queue(&self, id: &ElectionId) -> Result<QueueStatus, SdkError> {
        Ok(decode(&self.get(&routes::queue(id)).await?)?)
    }

    /// The whole log, read in pages ([`LogPages`]).
    pub async fn log(&self, id: &ElectionId) -> Result<LogResponse, SdkError> {
        let mut pages = LogPages::new(self, *id, None);
        let mut entries = Vec::new();
        while let Some(page) = pages.next().await? {
            entries.extend(page);
        }
        Ok(LogResponse { entries })
    }

    /// One page of the log as served: at most `limit` entries from batch `from`, possibly fewer.
    pub async fn log_page(
        &self,
        id: &ElectionId,
        from: u32,
        limit: u32,
    ) -> Result<LogResponse, SdkError> {
        Ok(decode(
            &self.get(&routes::log_page(id, from, limit)).await?,
        )?)
    }

    /// The whole log in one response, at most [`MAX_LOG_BYTES`], for a hub without pages.
    pub async fn log_whole(&self, id: &ElectionId) -> Result<LogResponse, SdkError> {
        Ok(decode(
            &self.get_limited(&routes::log(id), MAX_LOG_BYTES).await?,
        )?)
    }

    /// A logged batch's envelopes without their proofs, and the address of each one's body.
    pub async fn batch(&self, id: &ElectionId, n: u32) -> Result<BatchResponse, SdkError> {
        Ok(decode(&self.get(&routes::batch(id, n)).await?)?)
    }

    /// The same as [`Self::batch`], from its own route.
    pub async fn batch_packages(
        &self,
        id: &ElectionId,
        n: u32,
    ) -> Result<BatchPackagesResponse, SdkError> {
        Ok(decode(&self.get(&routes::batch_packages(id, n)).await?)?)
    }

    /// The freeze summary and certificate, each once it exists.
    pub async fn freeze(&self, id: &ElectionId) -> Result<FreezeResponse, SdkError> {
        Ok(decode(&self.get(&routes::freeze(id)).await?)?)
    }

    /// Once frozen: the encoded commitment sums of the counted set.
    pub async fn sums(&self, id: &ElectionId) -> Result<Vec<u8>, SdkError> {
        let r: SumsResponse = decode(&self.get(&routes::sums(id)).await?)?;
        Ok(r.sums)
    }

    /// Once frozen: membership of `digest` in the counted set, or absence.
    pub async fn counted_proof(
        &self,
        id: &ElectionId,
        digest: &Digest,
    ) -> Result<CountedProof, SdkError> {
        Ok(self.counted(id, digest).await?.proof)
    }

    /// [`Self::counted_proof`] with the counted body's leaf in the frozen proofs tree.
    pub async fn counted(
        &self,
        id: &ElectionId,
        digest: &Digest,
    ) -> Result<CountedProofResponse, SdkError> {
        Ok(decode(&self.get(&routes::counted(id, digest)).await?)?)
    }

    /// The stored Ready of warden `index`.
    pub async fn ready(&self, id: &ElectionId, index: u8) -> Result<Ready, SdkError> {
        let r: ReadyResponse = decode(&self.get(&routes::ready(id, index)).await?)?;
        if r.ready.index != index || r.ready.election_id != *id {
            return Err(SdkError::InvalidInput("hub served another Ready"));
        }
        Ok(r.ready)
    }

    /// The complaint proof warden `index` listed for package `digest`.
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

    /// `None` while the election is not closed (hub answers 404 `NotFound`).
    pub async fn manifest(&self, id: &ElectionId) -> Result<Option<FinalManifest>, SdkError> {
        match self.get(&routes::manifest(id)).await {
            Ok(b) => {
                let r: ManifestResponse = decode(&b)?;
                Ok(Some(r.manifest))
            }
            Err(SdkError::Api(e)) if e.code == ErrorCode::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn exclusions(&self, id: &ElectionId) -> Result<ExclusionsResponse, SdkError> {
        Ok(decode(&self.get(&routes::exclusions(id)).await?)?)
    }

    pub async fn result(&self, id: &ElectionId) -> Result<ResultResponse, SdkError> {
        Ok(decode(&self.get(&routes::result(id)).await?)?)
    }

    /// Verified hubs: the registered ballot policy's encoding, untrusted until decoded and
    /// bound to verified params; `None` when the hub has none for `id` (404).
    pub async fn policy(&self, id: &ElectionId) -> Result<Option<Vec<u8>>, SdkError> {
        match self
            .get_limited(&routes::policy(id), MAX_POLICY_BYTES)
            .await
        {
            Ok(b) => Ok(Some(b)),
            Err(SdkError::Api(e)) if e.code == ErrorCode::NotFound => Ok(None),
            Err(SdkError::Http { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The election's description bytes as stored, unchecked: `None` without one (404). Check
    /// them with [`crate::metadata::validate_metadata`] before use.
    pub async fn metadata(&self, id: &ElectionId) -> Result<Option<Vec<u8>>, SdkError> {
        match self
            .get_limited(&routes::metadata(id), MAX_METADATA_BYTES)
            .await
        {
            Ok(b) => Ok(Some(b)),
            Err(SdkError::Api(e)) if e.code == ErrorCode::NotFound => Ok(None),
            Err(SdkError::Http { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Stores `doc` as the description of `id`: accepted once, for the bytes whose hash is the
    /// election's organizer nonce; the same bytes again succeed.
    pub async fn post_metadata(&self, id: &ElectionId, doc: Vec<u8>) -> Result<(), SdkError> {
        self.post_typed(&routes::metadata(id), "application/json", doc)
            .await
            .0
            .map(|_| ())
    }

    pub async fn wardens(&self) -> Result<WardensResponse, SdkError> {
        Ok(decode(&self.get(routes::WARDENS).await?)?)
    }

    /// `POST /v1/elections/{id}/group`: a manifest, an amendment or a signed result
    /// (SPEC.md "Election groups"); the same bytes again succeed.
    pub async fn post_group(&self, id: &ElectionId, post: &GroupPost) -> Result<(), SdkError> {
        self.post(&routes::group(id), encode(post)?)
            .await
            .map(|_| ())
    }

    /// The group objects stored under election `id`, unchecked.
    pub async fn group_objects(&self, id: &ElectionId) -> Result<Vec<GroupObject>, SdkError> {
        let r: GroupObjectsResponse = decode(&self.get(&routes::group(id)).await?)?;
        Ok(r.objects)
    }

    /// Every manifest and amendment the hub holds for `group_id`, unchecked.
    pub async fn groups(&self, group_id: &Digest) -> Result<Vec<GroupObject>, SdkError> {
        let r: GroupObjectsResponse = decode(&self.get(&routes::groups(group_id)).await?)?;
        Ok(r.objects)
    }
}

/// The log page by page from batch 0; a page must start where the last one ended (`LogPosition`),
/// so a hub cannot skip, repeat or stall. A hub refusing the page query (400, or a transcript's
/// bare 404) is read whole, once (SPEC.md "Limits").
pub struct LogPages<'c> {
    client: &'c HubClient,
    id: ElectionId,
    next: u32,
    /// The entry count to stop at (a manifest's `batch_count`); `None`: at the first empty page.
    end: Option<u32>,
    done: bool,
}

impl<'c> LogPages<'c> {
    pub fn new(client: &'c HubClient, id: ElectionId, end: Option<u32>) -> Self {
        LogPages {
            client,
            id,
            next: 0,
            end,
            done: false,
        }
    }

    /// The next page, `None` once `end` entries were read or a page came back empty. With an
    /// `end`, entries past it are refused (`BatchCountMismatch`) before anyone checks them; a log
    /// that ends short is left to the caller's head and count checks.
    pub async fn next(&mut self) -> Result<Option<Vec<LogEntryInfo>>, SdkError> {
        if self.done || self.end.is_some_and(|end| self.next >= end) {
            return Ok(None);
        }
        let limit = self
            .end
            .map_or(MAX_LOG_PAGE, |end| (end - self.next).min(MAX_LOG_PAGE));
        let page = match self.client.log_page(&self.id, self.next, limit).await {
            Ok(r) => r.entries,
            Err(e) if self.next == 0 && pages_refused(&e) => {
                self.done = true;
                self.client.log_whole(&self.id).await?.entries
            }
            Err(e) => return Err(e),
        };
        let Some(first) = page.first() else {
            self.done = true;
            return Ok(None);
        };
        if first.batch_no != self.next {
            return Err(VerifyError::Custody(CustodyError::LogPosition(first.batch_no)).into());
        }
        let read = u32::try_from(page.len())
            .ok()
            .and_then(|n| self.next.checked_add(n))
            .ok_or(CustodyError::LogPosition(u32::MAX))
            .map_err(VerifyError::Custody)?;
        if let Some(end) = self.end.filter(|&end| read > end) {
            return Err(VerifyError::BatchCountMismatch {
                got: read as usize,
                expected: end,
            }
            .into());
        }
        self.next = read;
        Ok(Some(page))
    }
}

/// The answer of a hub, or a transcript, that serves the log only whole.
fn pages_refused(e: &SdkError) -> bool {
    match e {
        SdkError::Api(a) => a.code == ErrorCode::BadRequest,
        SdkError::Http { status, .. } => *status == 404,
        _ => false,
    }
}
