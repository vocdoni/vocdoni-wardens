//! HTTP API (D9): axum 0.8, routes from `wire::routes`, postcard bodies, `ApiError` errors.
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rand::RngExt;
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::oneshot;
use tower_http::cors::{AllowOrigin, CorsLayer};
use wardens_protocol::ceremony::ElectionKeySet;
use wardens_protocol::crypto::lattice::Matrix;
use wardens_protocol::error::ParamsError;
use wardens_protocol::metadata::{
    MAX_METADATA_BYTES, MAX_TITLE_CHARS, metadata_nonce, plain_text_len,
};
use wardens_protocol::package::{BallotEnvelope, PACKAGE_VERSION, full_pkg_digest, header_cast_at};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    self, AdmissionError, ApiError, BUSY_RETRY_AFTER_SECS, BatchDigestsResponse, CensusResponse,
    CloseElection, CloseResponse, ComplaintResponse, CountedProofResponse, CreateElection,
    CreateElectionResponse, ElectionInfo, ErrorCode, ExclusionsResponse, ExtendResponse,
    ExtendTallyDeadline, FreezeResponse, HubToWarden, LogResponse, MAX_BATCH_BYTES, MAX_BODY_BYTES,
    MAX_LOG_PAGE, ManifestResponse, PROTOCOL_HEADER, PROTOCOL_VERSION, PackageStatus, QueueStatus,
    RETRY_AFTER_SECS, ReadyResponse, ReadyStatus, ResultResponse, SubmitBatch, SubmitOutcome,
    SubmitResponse, SumsResponse, WardenInfo, WardensResponse, batch_public_bytes, parse_hex32,
    peek_envelope_count, routes,
};
use wardens_protocol::{ElectionId, VoterId};

use crate::error::{HubError, api_error};
use crate::metrics::BusyCause;
use crate::store::{EnqueueJob, Enqueued, QueueIn};
use crate::worker::{ElectionCmd, spawn_worker};
use crate::{AppState, now_ms, now_secs, sessions, store};

mod bodies;
mod groups;

pub use bodies::{BodyGate, BodySeats};

/// The read router (every `GET` but the session, the explorer API included, under `cors`) merged
/// with the `POST`s (under `write_cors`) and the warden WebSocket, which never carries CORS headers.
pub fn router(app: AppState, cors: Option<CorsLayer>, write_cors: Option<CorsLayer>) -> Router {
    let read = Router::new()
        .route(routes::HEALTH, get(health))
        .route(routes::ELECTION, get(get_election))
        .route(routes::CENSUS, get(get_census))
        .route(routes::BATCH, get(get_batch))
        .route(routes::BATCH_PACKAGES, get(get_batch_packages))
        .route(routes::BATCH_DIGESTS, get(get_batch_digests))
        .route(routes::QUEUE, get(get_queue))
        .route(routes::LOG, get(get_log))
        .route(routes::MANIFEST, get(get_manifest))
        .route(routes::EXCLUSIONS, get(get_exclusions))
        .route(routes::RESULT, get(get_result))
        .route(routes::FREEZE, get(get_freeze))
        .route(routes::SUMS, get(get_sums))
        .route(routes::COUNTED, get(get_counted))
        .route(routes::COMPLAINT, get(get_complaint))
        .route(routes::READY, get(get_ready))
        .route(routes::READY_STATUS, get(get_ready_status))
        .route(routes::PACKAGE, get(get_package))
        .route(routes::POLICY, get(get_policy))
        .route(routes::METADATA, get(get_metadata))
        .route(routes::WARDENS, get(get_wardens))
        .route(routes::GROUPS, get(groups::get_groups))
        .route(routes::BODY, get(bodies::get_body))
        .nest(crate::explorer::PREFIX, crate::explorer::router())
        // Inside the layer, so a browser can read it.
        .fallback(no_route);
    let posts = Router::new()
        .route(routes::ELECTIONS, post(create_election))
        .route(routes::BATCHES, post(submit_batch))
        .route(routes::CLOSE, post(close_election))
        .route(routes::EXTEND, post(extend_tally_deadline))
        // The path is also a read GET. Merged, OPTIONS goes to the method router that has a handler
        // for it, so the write layer answers the preflight of the POST.
        .route(
            routes::METADATA,
            post(post_metadata).options(|| async { StatusCode::NO_CONTENT }),
        )
        .route(
            routes::GROUP,
            post(groups::post_group)
                .get(groups::get_group)
                .options(|| async { StatusCode::NO_CONTENT }),
        )
        .layer(DefaultBodyLimit::disable());
    let session = Router::new().route(routes::SESSION, get(sessions::ws_handler));
    layered(session, posts, read, cors, write_cors).with_state(app)
}

/// `read` under `cors` and `posts` under `write_cors`, merged with `session`, which never carries
/// CORS headers; the start-up's router (`startup::Gate`) has the same shape.
pub(crate) fn layered<S: Clone + Send + Sync + 'static>(
    session: Router<S>,
    posts: Router<S>,
    read: Router<S>,
    cors: Option<CorsLayer>,
    write_cors: Option<CorsLayer>,
) -> Router<S> {
    let read = match cors {
        Some(cors) => read.layer(cors),
        None => read,
    };
    // Handler errors and body-limit refusals come out through the layer, so they carry the headers.
    let posts = match write_cors {
        Some(cors) => posts.layer(cors),
        None => posts,
    };
    session.merge(posts).merge(read)
}

/// Axum's empty 404, or the explorer's JSON one under its prefix.
async fn no_route(uri: axum::http::Uri) -> Response {
    crate::explorer::not_found(uri.path()).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

/// The CORS layer of the read router for `origins` (`--cors-origin`), `None` when empty: `*`
/// alone allows any origin, otherwise each must be a bare `http(s)://host[:port]`. Browsers
/// may send `Range` and read `Content-Range` and `Accept-Ranges` (the body route).
pub fn cors_layer(origins: &[String]) -> Result<Option<CorsLayer>, String> {
    let methods = [Method::GET, Method::HEAD, Method::OPTIONS];
    let expose = [header::CONTENT_RANGE, header::ACCEPT_RANGES];
    cors_for(origins, &methods, &[header::RANGE], &expose)
}

/// The CORS layer of the `POST` routes for `origins` (`--cors-write-origin`), validated as for
/// [`cors_layer`]; browsers may send `content-type` and the protocol header.
pub fn cors_write_layer(origins: &[String]) -> Result<Option<CorsLayer>, String> {
    cors_for(
        origins,
        &[Method::POST, Method::OPTIONS],
        &[
            header::CONTENT_TYPE,
            header::HeaderName::from_static(PROTOCOL_HEADER),
        ],
        &[],
    )
}

/// The CORS layer for `origins`; `Retry-After` is exposed along with `expose`.
fn cors_for(
    origins: &[String],
    methods: &[Method],
    allow_headers: &[header::HeaderName],
    expose: &[header::HeaderName],
) -> Result<Option<CorsLayer>, String> {
    if origins.is_empty() {
        return Ok(None);
    }
    let allow = if origins.iter().any(|o| o == "*") {
        if origins.len() > 1 {
            return Err("cors origin '*' excludes every other origin".into());
        }
        AllowOrigin::any()
    } else {
        let list = origins
            .iter()
            .map(|o| parse_origin(o))
            .collect::<Result<Vec<_>, _>>()?;
        AllowOrigin::list(list)
    };
    Ok(Some(
        CorsLayer::new()
            .allow_origin(allow)
            .allow_methods(methods.to_vec())
            .allow_headers(allow_headers.to_vec())
            .expose_headers([&[header::RETRY_AFTER][..], expose].concat())
            .max_age(std::time::Duration::from_secs(600)),
    ))
}

/// An origin as browsers send it: scheme, host and optional port, no path (no trailing `/`).
fn parse_origin(o: &str) -> Result<HeaderValue, String> {
    let bad = || format!("cors origin {o:?} is not an http(s)://host[:port] origin");
    let rest = o
        .strip_prefix("https://")
        .or_else(|| o.strip_prefix("http://"))
        .ok_or_else(bad)?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) {
        return Err(bad());
    }
    HeaderValue::from_str(o).map_err(|_| bad())
}

/// An `ApiError` as an HTTP response (status from `ErrorCode::http_status`); `Busy` carries a
/// `Retry-After`, never past `until` (unix seconds) when one is set.
pub struct ApiErr(pub ApiError, pub Option<u64>);

impl ApiErr {
    fn until(mut self, end: u64) -> ApiErr {
        self.1 = Some(end);
        self
    }
}

impl From<ApiError> for ApiErr {
    fn from(e: ApiError) -> Self {
        ApiErr(e, None)
    }
}

impl From<HubError> for ApiErr {
    fn from(e: HubError) -> Self {
        ApiErr(ApiError::from(&e), None)
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.code.http_status())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = wire::encode(&self.0).unwrap_or_default();
        let mut resp = (
            status,
            [
                (header::CONTENT_TYPE, wire::CONTENT_TYPE),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response();
        if self.0.code.is_retryable() {
            let secs = if self.0.code == ErrorCode::Busy {
                let secs = wardens_crypto::os_rng().random_range(BUSY_RETRY_AFTER_SECS);
                (self.1).map_or(secs, |end| secs.min(end.saturating_sub(now_secs())))
            } else {
                RETRY_AFTER_SECS
            };
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        resp
    }
}

type ApiResult = Result<Response, ApiErr>;

fn err(code: ErrorCode, detail: impl Into<String>) -> ApiErr {
    ApiErr(api_error(code, detail), None)
}

/// `Cache-Control` of an audit answer: immutable only if `terminal` was read in the same
/// snapshot as the data, since a terminal election's census, log, batches and policy never
/// change (SPEC.md "Retention"); `no-store` before, so no cache keeps a log still growing.
fn cached_if(mut resp: Response, terminal: bool) -> Response {
    let v = if terminal { FINAL_CACHE } else { "no-store" };
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(v));
    resp
}

const FINAL_CACHE: &str = "public, max-age=31536000, immutable";

fn ok<T: Serialize>(v: &T) -> ApiResult {
    let body = wire::encode(v).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
    Ok(([(header::CONTENT_TYPE, wire::CONTENT_TYPE)], body).into_response())
}

/// Answer to any request the hub cannot serve because it is shutting down.
fn unavailable() -> ApiErr {
    err(ErrorCode::Unavailable, "hub is stopping")
}

/// `fallback`, or `Unavailable` once the dead flag is set: a worker that stopped for shutdown
/// is not a closed election or a hub fault.
fn unless_stopping(app: &AppState, fallback: ApiErr) -> ApiErr {
    if app.dead.is_dead() {
        unavailable()
    } else {
        fallback
    }
}

fn parse_id(s: &str) -> Result<ElectionId, ApiErr> {
    parse_hex32(s).map_err(|_| err(ErrorCode::BadRequest, "election id must be 64 hex digits"))
}

/// Largest body of a close or a deadline extension: an id, a deadline and a signature.
const SMALL_BODY_BYTES: usize = 64 * 1024;

/// `AppInner::control_budget`, in KiB: sixteen close or extension bodies at once.
pub(crate) const CONTROL_BUDGET_KIB: usize = 16 * SMALL_BODY_BYTES / 1024;

/// `AppInner::answer_budget`, in KiB: complaint and Ready answers written at once, hub-wide. Not
/// the heavy seats, which a freeze check's complaint fetches (4 per warden) would exhaust.
pub(crate) const ANSWER_BUDGET_KIB: usize = 128 * 1024;

/// Bytes an answer adds to its stored blob: the index, the digest and the length prefixes.
const ANSWER_FRAMING: usize = 64;

/// Longest read of a close or extension body.
const SMALL_BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Seats for the reads that build large responses (census, log, batches): `reserved` serve only
/// requests that do not look like a browser's ([`heavy_read`]), `open` serve any.
pub struct HeavySeats {
    open: Arc<tokio::sync::Semaphore>,
    reserved: Arc<tokio::sync::Semaphore>,
}

impl HeavySeats {
    /// `n` seats, `n / 2` of them reserved.
    pub fn new(n: usize) -> HeavySeats {
        HeavySeats {
            open: Arc::new(tokio::sync::Semaphore::new(n - n / 2)),
            reserved: Arc::new(tokio::sync::Semaphore::new(n / 2)),
        }
    }
}

/// Largest policy `CreateElection` carries and the policy route serves.
pub const MAX_POLICY_BYTES: usize = wardens_ballot::params::MAX_POLICY_LEN;

/// The `wardens-protocol` header of a POST: a client of another protocol, which would expect
/// another answer, is refused before its body is read and stores nothing.
fn require_protocol(headers: &HeaderMap) -> Result<(), ApiErr> {
    let version = headers
        .get(PROTOCOL_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u16>().ok());
    if version != Some(PROTOCOL_VERSION) {
        return Err(err(
            ErrorCode::ProtocolVersion,
            format!("send header {PROTOCOL_HEADER}: {PROTOCOL_VERSION}"),
        ));
    }
    Ok(())
}

/// Reads a POST body of at most `limit` bytes (`BodyTooLarge` over it, AC-E20), its declared or
/// maximal length first reserved in `body_budget` (`Busy` without room within `admission_wait`).
/// A body not complete within `body_read_timeout` is refused, which frees it (SPEC.md "Limits");
/// a hub that stops answers both waits `Unavailable`.
async fn read_body(
    app: &AppState,
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<(Bytes, OwnedSemaphorePermit), ApiErr> {
    let budget = (&app.body_budget, app.config.body_read_timeout);
    read_body_from(app, budget, headers, body, limit).await
}

/// [`read_body`] of a close or extension, from `control_budget` within `SMALL_BODY_TIMEOUT`.
async fn read_small_body(
    app: &AppState,
    headers: &HeaderMap,
    body: Body,
) -> Result<(Bytes, OwnedSemaphorePermit), ApiErr> {
    let budget = (&app.control_budget, SMALL_BODY_TIMEOUT);
    read_body_from(app, budget, headers, body, SMALL_BODY_BYTES).await
}

async fn read_body_from(
    app: &AppState,
    (budget, deadline): (&Arc<tokio::sync::Semaphore>, std::time::Duration),
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<(Bytes, OwnedSemaphorePermit), ApiErr> {
    let too_large = || err(ErrorCode::BodyTooLarge, format!("body over {limit} bytes"));
    let limit = declared_len(headers, limit)?.unwrap_or(limit);
    let kib = u32::try_from(limit.div_ceil(1024).max(1)).unwrap_or(u32::MAX);
    let room = tokio::time::timeout(
        app.config.admission_wait,
        budget.clone().acquire_many_owned(kib),
    );
    let permit = tokio::select! {
        biased;
        _ = app.dead.wait() => return Err(unavailable()),
        r = room => match r {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => return Err(unavailable()),
            Err(_) => return Err(busy(app, BusyCause::BodyBudget, "request bodies fill the hub's budget")),
        },
    };
    let read = tokio::time::timeout(deadline, axum::body::to_bytes(body, limit));
    tokio::select! {
        biased;
        _ = app.dead.wait() => Err(unavailable()),
        r = read => match r {
            Ok(Ok(bytes)) => Ok((bytes, permit)),
            Ok(Err(_)) => Err(too_large()),
            Err(_) => Err(err(
                ErrorCode::BadRequest,
                format!("body not received within {} s", deadline.as_secs()),
            )),
        },
    }
}

/// The declared `Content-Length`, refused over `limit` (`BodyTooLarge`).
fn declared_len(headers: &HeaderMap, limit: usize) -> Result<Option<usize>, ApiErr> {
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    match declared {
        Some(n) if n > limit as u64 => Err(err(
            ErrorCode::BodyTooLarge,
            format!("body over {limit} bytes"),
        )),
        Some(n) => Ok(Some(usize::try_from(n).unwrap_or(limit))),
        None => Ok(None),
    }
}

/// Frames of a heavy response: the seat is held until hyper has taken the last one.
const HEAVY_FRAME: usize = 64 * 1024;

/// `v` as a response that holds `seat` until its last frame is taken or the client is gone, or
/// until `heavy_write_timeout` plus its size at `heavy_write_rate` (SPEC.md "Sizing under load").
fn ok_heavy<T: Serialize>(app: &AppState, v: &T, seat: OwnedSemaphorePermit) -> ApiResult {
    let body = wire::encode(v).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
    ok_heavy_bytes(app, body, seat)
}

/// [`ok_heavy`] of a value already encoded.
fn ok_heavy_bytes<S: Send + 'static>(app: &AppState, body: Vec<u8>, seat: S) -> ApiResult {
    let len = body.len();
    let end = write_deadline(app, len);
    let headers = [
        (
            header::CONTENT_TYPE,
            HeaderValue::from_static(wire::CONTENT_TYPE),
        ),
        (header::CONTENT_LENGTH, HeaderValue::from(len)),
    ];
    Ok((headers, heavy_body(body, end, seat)).into_response())
}

/// Room for a complaint or Ready answer, taken before it is read: the requesting member's own
/// (SPEC.md "Limits"), else public room in `answer_budget`.
enum AnswerRoom {
    Public(OwnedSemaphorePermit),
    Member(bodies::MemberRoom),
}

/// [`AnswerRoom`] for `len` bytes: a member's while its room has them, never waited for; else
/// public room waited for `admission_wait`, `Busy` without it.
async fn answer_room(
    app: &AppState,
    eid: &ElectionId,
    headers: &HeaderMap,
    len: usize,
) -> Result<AnswerRoom, ApiErr> {
    let cap = app.config.member_answer_bytes / 1024;
    if cap > 0
        && let Some(m) = bodies::member_of(app, eid, headers)
        && let Some(r) = (app.body_seats).member_answer_room((*eid, m), member_kib(len, cap), cap)
    {
        return Ok(AnswerRoom::Member(r));
    }
    public_answer_room(app, len).await.map(AnswerRoom::Public)
}

/// A member's answer takes at most its whole room, so one larger Ready is still served alone.
fn member_kib(len: usize, cap: usize) -> usize {
    len.saturating_add(ANSWER_FRAMING).div_ceil(1024).min(cap)
}

async fn public_answer_room(app: &AppState, len: usize) -> Result<OwnedSemaphorePermit, ApiErr> {
    let room = app
        .answer_budget
        .clone()
        .acquire_many_owned(answer_kib(len));
    match tokio::time::timeout(app.config.admission_wait, room).await {
        Ok(Ok(p)) => Ok(p),
        Ok(Err(_)) => Err(unavailable()),
        Err(_) => Err(answers_full(app)),
    }
}

fn answer_kib(len: usize) -> u32 {
    let kib = len.saturating_add(ANSWER_FRAMING).div_ceil(1024);
    u32::try_from(kib.min(ANSWER_BUDGET_KIB)).unwrap_or(u32::MAX)
}

fn answers_full(app: &AppState) -> ApiErr {
    busy(
        app,
        BusyCause::AnswerBudget,
        "complaint and Ready answers fill the hub's budget",
    )
}

/// A `Busy` refusal for `cause`, counted in the metrics.
fn busy(app: &AppState, cause: BusyCause, detail: &str) -> ApiErr {
    app.metrics.busy(cause);
    err(ErrorCode::Busy, detail)
}

/// `v` written under `room` and its write deadline; a stored row that grew since its length
/// was read takes the difference now or is `Busy`.
fn ok_answer<T: Serialize>(app: &AppState, v: &T, room: AnswerRoom) -> ApiResult {
    let body = wire::encode(v).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
    match room {
        AnswerRoom::Public(mut room) => {
            let need = answer_kib(body.len());
            let have = u32::try_from(room.num_permits()).unwrap_or(u32::MAX);
            if need > have {
                let more = app
                    .answer_budget
                    .clone()
                    .try_acquire_many_owned(need - have);
                room.merge(more.map_err(|_| answers_full(app))?);
            }
            ok_heavy_bytes(app, body, room)
        }
        AnswerRoom::Member(mut room) => {
            let cap = app.config.member_answer_bytes / 1024;
            let need = member_kib(body.len(), cap);
            if need > room.kib() && !room.grow(need - room.kib(), cap) {
                return Err(answers_full(app));
            }
            ok_heavy_bytes(app, body, room)
        }
    }
}

/// When a response of `len` bytes that holds a seat must be written by: `heavy_write_timeout`
/// plus its size at `heavy_write_rate`.
fn write_deadline(app: &AppState, len: usize) -> tokio::time::Instant {
    let rate = app.config.heavy_write_rate.max(1);
    let secs = u64::try_from(len).unwrap_or(u64::MAX) / rate;
    tokio::time::Instant::now()
        + app.config.heavy_write_timeout
        + std::time::Duration::from_secs(secs)
}

/// A response body of `bytes` that holds `seat` until hyper took its last frame, the client is
/// gone or the write deadline of its size passed (the body route's seats).
pub(crate) fn seated_body<S: Send + 'static>(app: &AppState, bytes: Vec<u8>, seat: S) -> Body {
    let end = write_deadline(app, bytes.len());
    heavy_body(bytes, end, seat)
}

/// The frames of a heavy response not yet taken by hyper, and whether the writer gave up.
struct HeavyFeed {
    rx: std::sync::Mutex<tokio::sync::mpsc::Receiver<Bytes>>,
    aborted: std::sync::atomic::AtomicBool,
}

impl HeavyFeed {
    fn rx(&self) -> std::sync::MutexGuard<'_, tokio::sync::mpsc::Receiver<Bytes>> {
        self.rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A body fed `body` by a writer task, the only owner of `body`: each frame is a copy, so a
/// frame hyper still holds pins 64 KiB, not the response. At `end` the writer drops the queued
/// frame, `body` and `seat` together, and the body yields an error so hyper ends the connection.
fn heavy_body<B, S>(body: B, end: tokio::time::Instant, seat: S) -> Body
where
    B: AsRef<[u8]> + Send + 'static,
    S: Send + 'static,
{
    use std::sync::atomic::Ordering;
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
    let feed = Arc::new(HeavyFeed {
        rx: std::sync::Mutex::new(rx),
        aborted: std::sync::atomic::AtomicBool::new(false),
    });
    // Weak, so the body going away (the client is gone) drops the receiver and ends the writer.
    let writer = Arc::downgrade(&feed);
    tokio::spawn(async move {
        let data: &[u8] = body.as_ref();
        for frame in data.chunks(HEAVY_FRAME) {
            match tokio::time::timeout_at(end, tx.send(Bytes::copy_from_slice(frame))).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) => break,
                Err(_) => {
                    if let Some(feed) = writer.upgrade() {
                        feed.aborted.store(true, Ordering::SeqCst);
                        let mut rx = feed.rx();
                        rx.close();
                        while rx.try_recv().is_ok() {}
                    }
                    break;
                }
            }
        }
        drop(tx);
        drop(body);
        drop(seat);
    });
    let timed_out = || std::io::Error::new(std::io::ErrorKind::TimedOut, "heavy write deadline");
    let stream = futures_util::stream::poll_fn(move |cx| {
        if feed.aborted.load(Ordering::SeqCst) {
            return std::task::Poll::Ready(Some(Err(timed_out())));
        }
        match feed.rx().poll_recv(cx) {
            std::task::Poll::Ready(None) if feed.aborted.load(Ordering::SeqCst) => {
                std::task::Poll::Ready(Some(Err(timed_out())))
            }
            p => p.map(|f| f.map(Ok)),
        }
    });
    Body::from_stream(stream)
}

/// A seat for a large response; `Busy` if none frees within `admission_wait`. A request with
/// an `Origin`, `Sec-Fetch-Site` or `Sec-Fetch-Mode` header (a browser) waits for an open seat
/// only; best effort, since no-cors requests to a plain-http hub carry none of them.
async fn heavy_read(app: &AppState, headers: &HeaderMap) -> Result<OwnedSemaphorePermit, ApiErr> {
    let seats = &app.heavy_reads;
    let browser = [header::ORIGIN.as_str(), "sec-fetch-site", "sec-fetch-mode"]
        .into_iter()
        .any(|h| headers.contains_key(h));
    let seat = async {
        if browser {
            return seats.open.clone().acquire_owned().await;
        }
        tokio::select! {
            biased;
            p = seats.reserved.clone().acquire_owned() => p,
            p = seats.open.clone().acquire_owned() => p,
        }
    };
    match tokio::time::timeout(app.config.admission_wait, seat).await {
        Ok(Ok(p)) => Ok(p),
        Ok(Err(_)) => Err(unavailable()),
        Err(_) => Err(busy(
            app,
            BusyCause::HeavyReads,
            "too many large reads at once",
        )),
    }
}

/// Decodes a request body; large ones on the blocking pool (`decode_off_executor`).
async fn decode_body<T>(bytes: Bytes) -> Result<T, ApiErr>
where
    T: serde::de::DeserializeOwned + serde::Serialize + Send + 'static,
{
    crate::decode_off_executor(bytes)
        .await
        .map_err(|e| err(ErrorCode::Internal, e.to_string()))?
        .map_err(|e| err(ErrorCode::BadRequest, e.to_string()))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, ApiErr> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| err(ErrorCode::Internal, e.to_string()))
}

async fn health() -> Response {
    axum::Json(serde_json::json!({"status": "ok"})).into_response()
}

// ---------------------------------------------------------------- POST

/// Cheap refusals first (SPEC.md "Limits", "Ballot policy"), each before the next: the protocol
/// header, the organizer allowlist on the leading params, the body (a policy over
/// `MAX_POLICY_BYTES` refused), the params, the stored id, the committee's sessions, the
/// organizer signature; only then the policy against the signed params, the census, the live
/// caps and its registration. Election and policy are stored in one transaction.
async fn create_election(State(app): State<AppState>, headers: HeaderMap, body: Body) -> ApiResult {
    if let Err(e) = require_protocol(&headers) {
        linger_refused(&app, &headers, Some(body), &e);
        return Err(e);
    }
    let (bytes, _budget) = read_body(&app, &headers, body, MAX_BODY_BYTES).await?;
    // The params lead the body; their bounded length is read first, the census not decoded yet.
    let lead = params_prefix_len(&bytes).map_err(|e| err(ErrorCode::BadRequest, e))?;
    let params = postcard::from_bytes::<ElectionParams>(bytes.get(..lead).unwrap_or_default())
        .map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?;
    if !app.organizer_allowed(&params.organizer_pk) {
        return Err(err(
            ErrorCode::Unauthorized,
            "this hub does not take elections from this organizer",
        ));
    }
    drop(params);
    let req: CreateElection = decode_body(bytes).await?;
    if req.policy.len() > MAX_POLICY_BYTES {
        return Err(err(
            ErrorCode::BadRequest,
            "ballot policy over MAX_POLICY_LEN",
        ));
    }
    req.params
        .validate(&app.registry.trusted, Some(now_secs()))
        .map_err(|e| err(ErrorCode::InvalidParams, e.to_string()))?;
    // SPEC.md "What a verified election still trusts": the freeze quorum leaves nu - r wardens
    // that may be silent, which covers theta - 1 silent (Byzantine) wardens only from
    // nu = 3(theta - 1) + 1 on.
    let (nu, theta) = (u32::from(req.params.nu), u32::from(req.params.theta));
    if nu < 3 * theta.saturating_sub(1) + 1 {
        tracing::warn!(
            nu,
            theta,
            quorum = req.params.freeze_quorum(),
            "election with nu < 3(theta - 1) + 1: theta - 1 silent wardens can stall the tally"
        );
    }
    let eid = req.params.election_id;
    if app
        .db
        .query(move |c| store::election_state(c, &eid))
        .await?
        .is_some()
    {
        return Err(err(ErrorCode::ElectionExists, "election already exists"));
    }
    if let Some(m) = req
        .params
        .committee
        .iter()
        .find(|m| !app.sessions.is_connected(m))
    {
        return Err(err(
            ErrorCode::CommitteeNotConnected,
            format!("committee member {} is not connected", wire::hex32(m)),
        ));
    }
    let (req, sig_ok) = blocking(move || {
        let r = req.params.verify_create_sig(&req.organizer_sig);
        (req, r)
    })
    .await?;
    sig_ok.map_err(|e| err(ErrorCode::BadSignature, e.to_string()))?;
    // The policy is unsigned: only the one whose wardens params and rules the organizer signed
    // passes. Nothing is registered or stored before this point.
    let (req, policy) = blocking(move || {
        let p = wardens_ballot::validator::policy_of(&req.params, &req.policy);
        (req, p)
    })
    .await?;
    let policy = policy.map_err(|e| err(ErrorCode::InvalidParams, format!("policy: {e}")))?;
    // Voters prove in one browser thread; checked at creation only, so live elections stay valid.
    wardens_ballot::cost::check_prover_budget(&policy)
        .map_err(|e| err(ErrorCode::ProverBudget, e.to_string()))?;
    // Every package check and aggregate check of the election needs its matrix.
    blocking(move || Matrix::for_election(&eid))
        .await?
        .map_err(|e| err(ErrorCode::InvalidParams, format!("lattice matrix: {e}")))?;
    // A CSP election has no census; a census election's must match its params and the policy:
    // no weight above `max_weight`, which no proof can carry, nor below the cheapest ballot.
    let (req, policy, census_ok) = blocking(move || {
        let r = req
            .params
            .check_creation_census(&req.census, Some(policy.max_weight))
            .map_err(|e| e.to_string())
            .and_then(|()| match req.params.csp_key() {
                Some(_) => Ok(()),
                None => policy.check_census(&req.census).map_err(|e| e.to_string()),
            });
        (req, policy, r)
    })
    .await?;
    census_ok.map_err(|e| err(ErrorCode::CensusMismatch, e))?;
    // Register, insert and compensation are one section: a concurrent create of the same
    // election committing between a failed insert and its unregister would stay unregistered.
    let creating = app.creating.lock().await;
    if app.dead.is_dead() {
        return Err(unavailable());
    }
    let caps = store::LiveCaps {
        per_organizer: app.config.max_live_elections_per_organizer,
        total: app.config.max_live_elections,
    };
    // Before the costly circuit setup; creates are serialized here, and the insert checks again.
    let pk = req.params.organizer_pk.clone();
    app.db
        .query(move |c| store::check_live_caps(c, &pk, caps))
        .await?;
    // Registering builds the election circuit (matrix expansion and STARK setup).
    let validator = app.validator.clone();
    blocking(move || validator.register(&policy))
        .await?
        .map_err(|e| err(ErrorCode::InvalidParams, e.to_string()))?;
    let CreateElection {
        params,
        census,
        organizer_sig,
        policy,
    } = req;
    let (p, s, now) = (params.clone(), organizer_sig.clone(), now_ms());
    let inserted = app
        .db
        .write(move |c| store::insert_election(c, &p, &s, &census, &policy, now, caps))
        .await;
    if let Err(e) = inserted {
        // A registration without its row would outlive the request.
        if !matches!(
            app.db.query(move |c| store::election_state(c, &eid)).await,
            Ok(Some(_))
        ) {
            app.validator.unregister(&eid);
        }
        return Err(e.into());
    }
    drop(creating);
    tracing::info!(election = %wire::hex32(&eid), nu = params.nu, "election created: KeyCeremony");
    spawn_worker(app.clone(), eid);
    if let Some(push) = sessions::EncodedPush::new(&HubToWarden::KeyCeremonyRequest {
        params: params.clone(),
        organizer_sig,
    }) {
        for m in &params.committee {
            app.sessions.push_encoded(m, &push);
        }
    }
    ok(&CreateElectionResponse {
        election_id: eid,
        state: ElectionState::KeyCeremony,
    })
}

/// The length of the postcard `ElectionParams` leading `body`, read field by field: an organizer
/// key of another length or a committee over `MAX_NU` is refused before any vec is decoded, so
/// the decode that follows reads a few kilobytes at most.
fn params_prefix_len(body: &[u8]) -> Result<usize, &'static str> {
    use wardens_protocol::crypto::USER_PK_LEN;
    let mut at = 0usize;
    let skip = |at: &mut usize, n: usize| match at.checked_add(n) {
        Some(end) if end <= body.len() => {
            *at = end;
            Ok(())
        }
        _ => Err("params: truncated"),
    };
    let varint = |at: &mut usize| -> Result<u64, &'static str> {
        let mut v = 0u64;
        for shift in (0..70).step_by(7) {
            let b = *body.get(*at).ok_or("params: truncated")?;
            *at += 1;
            v |= u64::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err("params: a length does not end")
    };
    // Version, id, nonce, nu, theta, quorum_q, num_fields; max_value, start, end; flags.
    skip(&mut at, 1 + 32 + 32 + 4)?;
    for _ in 0..3 {
        varint(&mut at)?;
    }
    skip(&mut at, 1)?;
    if varint(&mut at)? != USER_PK_LEN as u64 {
        return Err("params: the organizer key is not an ML-DSA-65 key");
    }
    skip(&mut at, USER_PK_LEN)?;
    match varint(&mut at)? {
        0 => skip(&mut at, 32)?,
        1 if varint(&mut at)? == USER_PK_LEN as u64 => skip(&mut at, USER_PK_LEN)?,
        _ => return Err("params: unknown eligibility or CSP key length"),
    }
    varint(&mut at)?;
    skip(&mut at, 32)?;
    let members = varint(&mut at)?;
    if members > u64::from(wardens_protocol::params::MAX_NU) {
        return Err("params: the committee is over MAX_NU");
    }
    skip(&mut at, 32 * members as usize)?;
    Ok(at)
}

/// `POST /batches` (SPEC.md "Ingest queue"): request checks, the queue caps before the body is
/// read, a header-only lookup of known packages, admission of the rest under an admission seat,
/// then the enqueue writer; 202 with one outcome per envelope once the rows are durable.
async fn submit_batch(
    State(app): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let mut slot = Some(body);
    let r = submit_batch_checked(&app, &id, &headers, &mut slot).await;
    if let Err(e) = &r {
        linger_refused(&app, &headers, slot, e);
    }
    r
}

/// [`submit_batch`] with its body in `body` until the body read takes it.
async fn submit_batch_checked(
    app: &AppState,
    id: &str,
    headers: &HeaderMap,
    body: &mut Option<Body>,
) -> ApiResult {
    let eid = parse_id(id)?;
    if app.dead.is_dead() {
        return Err(unavailable());
    }
    require_protocol(headers)?;
    declared_len(headers, MAX_BODY_BYTES)?;
    // Only an election that takes ballots now gets its body read.
    if app.worker(&eid).is_none() {
        return Err(not_open_or_missing(app, eid).await);
    }
    let Some(ctx) = app.ctx(&eid).await? else {
        return Err(not_open_or_missing(app, eid).await);
    };
    let now = now_secs();
    if now < ctx.params.start || now >= ctx.params.end {
        return Err(err(ErrorCode::NotOpen, "election is not open"));
    }
    // Its stored state too: key ceremony, a close accepted or under way takes no ballot; nor
    // does a shard whose group manifest is not stored (SPEC.md "Election groups").
    let (takes, unpublished) = app
        .db
        .query(move |c| {
            Ok((
                store::takes_ballots(c, &eid)?,
                store::group_unpublished(c, &eid)?,
            ))
        })
        .await?;
    if !takes {
        return Err(err(ErrorCode::NotOpen, "election is not open"));
    }
    if unpublished {
        return Err(err(ErrorCode::NotOpen, "group not published"));
    }
    let end = ctx.params.end;
    let close_cap = close_cap(app, &eid, end);
    app.gauge
        .check(app, &eid, 1, close_cap)
        .map_err(|e| before_end(e, end))?;
    let (bytes, budget, count) =
        read_batch_body(app, headers, body.take().unwrap_or_default(), &eid).await?;
    // A request the queue has no room for costs no signature check.
    app.gauge
        .check(app, &eid, count, close_cap)
        .map_err(|e| before_end(e, end))?;
    let req: SubmitBatch = decode_body(bytes).await?;
    // Every batch is served back with keys, signatures and a certificate, its proofs apart in
    // bodies: cap a request by those bytes so that no batch formed from the queue is too large.
    let bytes = batch_public_bytes(&req.envelopes);
    if bytes > MAX_BATCH_BYTES {
        return Err(err(
            ErrorCode::BatchTooLarge,
            format!("{bytes} bytes, a batch takes at most {MAX_BATCH_BYTES}"),
        ));
    }
    #[cfg(feature = "test-hooks")]
    let skip = app.config.skip_admission;
    #[cfg(not(feature = "test-hooks"))]
    let skip = false;
    let n = req.envelopes.len();
    let mut outcomes: Vec<Option<SubmitOutcome>> = vec![None; n];
    // A replay of a logged, queued or quarantined package costs a lookup, not a signature or
    // proof check (SPEC.md "Limits"); the enqueue transaction stays authoritative.
    let p = ctx.clone();
    let (req, keys) = blocking(move || {
        let keys = if skip {
            Vec::new()
        } else {
            replay_keys(&p.params, &req.envelopes)
        };
        (req, keys)
    })
    .await?;
    let known = app
        .db
        .query(move |c| {
            let mut out = Vec::new();
            for k in &keys {
                if let Some(o) =
                    store::existing(c, &eid, &k.digest, &k.voter_id, &k.nonce, k.cast_at)?
                {
                    out.push((k.position as usize, o));
                }
            }
            Ok(out)
        })
        .await?;
    for (pos, o) in known {
        if let Some(slot) = outcomes.get_mut(pos) {
            *slot = Some(o);
        }
    }
    let unknown: Vec<(usize, BallotEnvelope)> = (req.envelopes.into_iter().enumerate())
        .filter(|(i, _)| outcomes.get(*i).is_some_and(Option::is_none))
        .collect();
    let rows = if unknown.is_empty() {
        Vec::new()
    } else {
        let seat = tokio::time::timeout(
            app.config.admission_wait,
            app.admissions.clone().acquire_owned(),
        );
        let _seat = tokio::select! {
            biased;
            _ = app.dead.wait() => return Err(unavailable()),
            r = seat => match r {
                Ok(Ok(s)) => s,
                Ok(Err(_)) => return Err(unavailable()),
                Err(_) => return Err(busy(app, BusyCause::AdmissionSeats, "every admission seat is taken")),
            },
        };
        let validator = app.validator.clone();
        let c2 = ctx.clone();
        blocking(move || {
            let (at, envelopes): (Vec<usize>, Vec<BallotEnvelope>) = unknown.into_iter().unzip();
            #[cfg(feature = "test-hooks")]
            if skip {
                let rows = crate::admission::AdmittedBatch::unchecked(&c2.params, envelopes);
                return at.into_iter().zip(rows.into_iter().map(Ok)).collect();
            }
            let checked = crate::admission::admit_each(
                &c2.params,
                c2.census.as_deref(),
                validator.as_ref(),
                envelopes,
                now_secs(),
            );
            at.into_iter().zip(checked).collect::<Vec<_>>()
        })
        .await?
    };
    let mut queued_at = Vec::new();
    let mut job_rows: Vec<QueueIn> = Vec::new();
    for (pos, r) in rows {
        match r {
            Ok(row) => {
                queued_at.push(pos);
                job_rows.push(row);
            }
            Err(error) => {
                if let Some(slot) = outcomes.get_mut(pos) {
                    *slot = Some(SubmitOutcome::Refused { error });
                }
            }
        }
    }
    if !job_rows.is_empty() {
        let params = &ctx.params;
        let job = EnqueueJob {
            eid,
            start: params.start,
            end: params.end,
            voter_cap: params.voter_cap(),
            max_rejected: Some(app.config.max_rejected_per_voter),
            close_cap,
            rows: job_rows,
        };
        match app.ingest.enqueue(&app.db, job).await {
            Ok(Enqueued::Done(done)) => {
                for (pos, o) in queued_at.into_iter().zip(done) {
                    if let Some(slot) = outcomes.get_mut(pos) {
                        *slot = Some(o);
                    }
                }
            }
            // A request with a ballot already logged or queued still learns where it is.
            Ok(Enqueued::NotOpen) if outcomes.iter().flatten().any(store::is_stored) => {
                for pos in queued_at {
                    if let Some(slot) = outcomes.get_mut(pos) {
                        *slot = Some(SubmitOutcome::Refused {
                            error: AdmissionError::ElectionClosed,
                        });
                    }
                }
            }
            Ok(Enqueued::NotOpen) => return Err(err(ErrorCode::NotOpen, "election is not open")),
            Ok(Enqueued::Full) => {
                let full = busy(app, BusyCause::EnqueueCap, "the ingest queue is full");
                return Err(before_end(full.0, end));
            }
            Err(e) if e.code == ErrorCode::Internal => {
                return Err(unless_stopping(app, ApiErr::from(e)));
            }
            Err(e) => return Err(ApiErr::from(e)),
        }
    }
    drop(budget);
    let outcomes = outcomes
        .into_iter()
        .map(|o| o.ok_or_else(|| err(ErrorCode::Internal, "an envelope without an outcome")))
        .collect::<Result<Vec<_>, _>>()?;
    let body = wire::encode(&SubmitResponse { outcomes })
        .map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
    Ok((
        StatusCode::ACCEPTED,
        [(header::CONTENT_TYPE, wire::CONTENT_TYPE)],
        body,
    )
        .into_response())
}

/// Close-time admission (SPEC.md "Ingest queue"): within `close_guard` of `end`, the most rows the
/// queue may hold to drain by `end + close_drain` at its measured rate, after one custody round.
/// `None` before then or before a batch was logged since start-up.
fn close_cap(app: &AppState, eid: &ElectionId, end: u64) -> Option<u64> {
    let c = &app.config;
    let now = u64::try_from(now_ms()).unwrap_or(0);
    let guard = u64::try_from(c.close_guard.as_millis()).unwrap_or(u64::MAX);
    if now.saturating_add(guard) < end.saturating_mul(1000) {
        return None;
    }
    let stats = app.worker(eid)?.stats();
    let rate = (stats.rate_milli?).max(u64::from(c.close_guard_floor).saturating_mul(1000));
    let drain = u64::try_from(c.close_drain.as_millis()).unwrap_or(u64::MAX);
    let left = (end.saturating_mul(1000).saturating_add(drain))
        .saturating_sub(now)
        .saturating_sub(stats.round_ms);
    // Rows per 1000 s times milliseconds left.
    let cap = u128::from(rate) * u128::from(left) / 1_000_000;
    Some(u64::try_from(cap).unwrap_or(u64::MAX))
}

/// A refusal whose `Retry-After`, if `Busy`, does not point past `end`.
fn before_end(e: ApiError, end: u64) -> ApiErr {
    ApiErr::from(e).until(end)
}

/// Bytes of a batch body read before the rest of its budget is taken; the election id and the
/// envelope count are in the first 42 (SPEC.md "Limits").
const BATCH_PREFIX_BYTES: usize = 64 * 1024;

/// Longest a refused body is read on after its refusal.
const LINGER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Reads and discards an unread `body` after its refusal `e`, in the background: a connection
/// closed with unread upload data is reset, and a proxy reports that as 502, not the refusal.
/// Needs a free `refusal_drains` permit; an oversized declared length is not drained.
fn linger_refused(app: &AppState, headers: &HeaderMap, body: Option<Body>, e: &ApiErr) {
    use futures_util::StreamExt;
    let Some(body) = body else { return };
    if e.0.code == ErrorCode::BodyTooLarge {
        return;
    }
    let Ok(declared) = declared_len(headers, MAX_BODY_BYTES) else {
        return;
    };
    let cap = declared.unwrap_or(MAX_BODY_BYTES);
    let Ok(permit) = app.refusal_drains.clone().try_acquire_owned() else {
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        let mut stream = body.into_data_stream();
        let mut seen = 0usize;
        let drain = async {
            while let Some(Ok(b)) = stream.next().await {
                seen = seen.saturating_add(b.len());
                if seen >= cap {
                    break;
                }
            }
        };
        let _ = tokio::time::timeout(LINGER_TIMEOUT, drain).await;
    });
}

/// A refused body is drained while frames keep coming at least this often.
const DRAIN_IDLE: std::time::Duration = std::time::Duration::from_millis(500);

/// Reads a batch body with its budget and envelope count (SPEC.md "Ingest queue"): the id and the
/// count come under a [`BATCH_PREFIX_BYTES`] share; a wrong id or a count of 0 or over `max_batch`
/// is answered without the rest of the budget, the rest of the body drained unread.
async fn read_batch_body(
    app: &AppState,
    headers: &HeaderMap,
    body: Body,
    eid: &ElectionId,
) -> Result<(Bytes, OwnedSemaphorePermit, u64), ApiErr> {
    use futures_util::StreamExt;
    let limit = declared_len(headers, MAX_BODY_BYTES)?.unwrap_or(MAX_BODY_BYTES);
    let too_large = || err(ErrorCode::BodyTooLarge, format!("body over {limit} bytes"));
    let kib = |n: usize| u32::try_from(n.div_ceil(1024).max(1)).unwrap_or(u32::MAX);
    let first = kib(limit.min(BATCH_PREFIX_BYTES));
    let mut permit = take_budget(app, first).await?;
    let mut stream = body.into_data_stream();
    let mut buf: Vec<u8> = Vec::new();
    let prefix = async {
        // Until the count's varint is complete (at most 10 bytes after the id).
        while buf.len() < 42 && peek_envelope_count(&buf).is_err() {
            match stream.next().await {
                Some(Ok(b)) if buf.len().saturating_add(b.len()) <= limit => {
                    buf.extend_from_slice(&b)
                }
                Some(Ok(_)) => return Err(too_large()),
                Some(Err(_)) => return Err(err(ErrorCode::BadRequest, "body not read")),
                None => break,
            }
        }
        Ok(())
    };
    tokio::select! {
        biased;
        _ = app.dead.wait() => return Err(unavailable()),
        r = tokio::time::timeout(SMALL_BODY_TIMEOUT, prefix) => match r {
            Ok(r) => r?,
            Err(_) => return Err(err(ErrorCode::BadRequest, "body prefix not received in time")),
        },
    }
    let max = app.config.max_batch;
    let count = if buf.get(..32) != Some(eid.as_slice()) {
        Err(err(ErrorCode::BadRequest, "path id differs from body id"))
    } else {
        match peek_envelope_count(&buf) {
            Err(e) => Err(err(ErrorCode::BadRequest, e.to_string())),
            Ok(0) => Err(err(ErrorCode::EmptyBatch, "batch has no envelopes")),
            Ok(n) if n > u64::from(max) => Err(err(
                ErrorCode::BatchTooLarge,
                format!("{n} envelopes, max_batch is {max}"),
            )),
            Ok(n) => Ok(n),
        }
    };
    let count = match count {
        Ok(n) => n,
        Err(refused) => {
            drop(permit);
            // An HTTP/1 client still uploading then reads the answer, not a reset.
            let all = tokio::time::Instant::now() + app.config.body_read_timeout;
            // At most the declared length (or the body cap): a longer body is answered then.
            let mut left = limit.saturating_sub(buf.len());
            while let Ok(Ok(Some(Ok(b)))) =
                tokio::time::timeout_at(all, tokio::time::timeout(DRAIN_IDLE, stream.next())).await
            {
                match left.checked_sub(b.len()) {
                    Some(l) => left = l,
                    None => break,
                }
            }
            return Err(refused);
        }
    };
    // The prefix share goes back before the wait: two bodies never hold each other's room.
    if kib(limit) > first {
        drop(permit);
        permit = take_budget(app, kib(limit)).await?;
    }
    let read = async {
        while let Some(frame) = stream.next().await {
            let b = frame.map_err(|_| err(ErrorCode::BadRequest, "body not read"))?;
            if buf.len().saturating_add(b.len()) > limit {
                return Err(too_large());
            }
            buf.extend_from_slice(&b);
        }
        Ok(())
    };
    let deadline = app.config.body_read_timeout;
    tokio::select! {
        biased;
        _ = app.dead.wait() => return Err(unavailable()),
        r = tokio::time::timeout(deadline, read) => match r {
            Ok(r) => r?,
            Err(_) => return Err(err(
                ErrorCode::BadRequest,
                format!("body not received within {} s", deadline.as_secs()),
            )),
        },
    }
    Ok((Bytes::from(buf), permit, count))
}

/// `kib` of the body budget, waited for at most `admission_wait`.
async fn take_budget(app: &AppState, kib: u32) -> Result<OwnedSemaphorePermit, ApiErr> {
    let room = tokio::time::timeout(
        app.config.admission_wait,
        app.body_budget.clone().acquire_many_owned(kib),
    );
    tokio::select! {
        biased;
        _ = app.dead.wait() => Err(unavailable()),
        r = room => match r {
            Ok(Ok(p)) => Ok(p),
            Ok(Err(_)) => Err(unavailable()),
            Err(_) => Err(busy(app, BusyCause::BodyBudget, "request bodies fill the hub's budget")),
        },
    }
}

/// Header fields of each envelope whose package claims this election and whose voter key
/// matches its voter id, for [`store::existing`]; admission reports the rest (a logged package
/// in another voter's envelope stays `VoterIdMismatch`).
fn replay_keys(params: &ElectionParams, envelopes: &[BallotEnvelope]) -> Vec<store::ReplayKey> {
    let eid = &params.election_id;
    envelopes
        .iter()
        .enumerate()
        .filter_map(|(pos, e)| {
            let p = &e.package;
            if p.first() != Some(&PACKAGE_VERSION) || p.get(1..33) != Some(eid.as_slice()) {
                return None;
            }
            let voter_id: VoterId = p.get(33..65)?.try_into().ok()?;
            if wardens_protocol::params::voter_id(&e.voter_pk) != voter_id {
                return None;
            }
            Some(store::ReplayKey {
                position: u32::try_from(pos).ok()?,
                digest: full_pkg_digest(params, p).ok()?,
                voter_id,
                nonce: p.get(65..97)?.try_into().ok()?,
                cast_at: header_cast_at(p)?,
            })
        })
        .collect()
}

async fn not_open_or_missing(app: &AppState, eid: ElectionId) -> ApiErr {
    if app.dead.is_dead() {
        return unavailable();
    }
    match app.db.query(move |c| store::election_state(c, &eid)).await {
        Ok(Some(_)) => unless_stopping(app, err(ErrorCode::NotOpen, "election is not open")),
        Ok(None) => err(ErrorCode::NotFound, "election not found"),
        Err(e) => unless_stopping(app, e.into()),
    }
}

async fn close_election(
    State(app): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let eid = match parse_id(&id) {
        Ok(eid) => eid,
        Err(e) => {
            linger_refused(&app, &headers, Some(body), &e);
            return Err(e);
        }
    };
    let (bytes, _budget) = read_small_body(&app, &headers, body).await?;
    let req: CloseElection = decode_body(bytes).await?;
    if req.election_id != eid {
        return Err(err(ErrorCode::BadRequest, "path id differs from body id"));
    }
    let Some(stored) = app.db.query(move |c| store::load_election(c, &eid)).await? else {
        return Err(err(ErrorCode::NotFound, "election not found"));
    };
    // A shard closes at its `end` only, so no shard result comes out before its group's.
    if app.db.query(move |c| store::in_group(c, &eid)).await? {
        return Err(err(
            ErrorCode::BadRequest,
            "shard of a group: it closes at its end",
        ));
    }
    // SPEC.md "Close": a close signed before `start` stays invalid, so it cannot be replayed.
    let (params, close) = (stored.params, req.close.clone());
    blocking(move || params.verify_close(&close, Some(now_secs())))
        .await?
        .map_err(|e| match e {
            ParamsError::CloseTime => err(ErrorCode::InvalidState, e.to_string()),
            e => err(ErrorCode::BadSignature, e.to_string()),
        })?;
    if let Some(h) = app.worker(&eid) {
        let (tx, rx) = oneshot::channel();
        let close = ElectionCmd::Close {
            sig: req.close,
            reply: tx,
        };
        if h.cmds.send(close).await.is_ok()
            && let Ok(r) = rx.await
        {
            return match r {
                Ok(state) => ok(&CloseResponse { state }),
                Err(e) if e.code == ErrorCode::Internal => {
                    Err(unless_stopping(&app, ApiErr::from(e)))
                }
                Err(e) => Err(ApiErr::from(e)),
            };
        }
    }
    // No worker: terminal elections answer with their stored state.
    match app
        .db
        .query(move |c| store::election_state(c, &eid))
        .await?
    {
        Some(state) if state.is_terminal() => ok(&CloseResponse { state }),
        Some(_) => Err(unless_stopping(
            &app,
            err(ErrorCode::Internal, "election worker stopped"),
        )),
        None => Err(err(ErrorCode::NotFound, "election not found")),
    }
}

// ---------------------------------------------------------------- GET

fn not_found() -> ApiErr {
    err(ErrorCode::NotFound, "election not found")
}

async fn get_election(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let info = app
        .db
        .query(move |c| {
            let Some(e) = store::load_election(c, &eid)? else {
                return Ok(None);
            };
            let (key_set, batch_count, log_head) = if e.genesis.is_some() {
                let keys = store::keys(c, &eid)?;
                let (n, head) = store::log_len_and_head(c, &eid)?;
                (
                    Some(ElectionKeySet {
                        params: e.params.clone(),
                        keys,
                    }),
                    n,
                    Some(head),
                )
            } else {
                (None, 0, None)
            };
            Ok(Some(ElectionInfo {
                params: e.params,
                organizer_sig: e.organizer_sig,
                state: e.state,
                key_set,
                batch_count,
                log_head,
                close_sig: store::close_request(c, &eid)?.map(|(_, sig)| sig),
            }))
        })
        .await?
        .ok_or_else(not_found)?;
    ok(&info)
}

/// `NotFound` for an unknown election and for a CSP election, which has no census.
async fn get_census(
    State(app): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let seat = heavy_read(&app, &headers).await?;
    let (census, terminal) = app
        .db
        .query(move |c| {
            let tx = c.unchecked_transaction()?;
            let Some(e) = store::load_election(&tx, &eid)? else {
                return Ok(None);
            };
            if e.params.csp_key().is_some() {
                return Ok(None);
            }
            Ok(Some((
                store::census_list(&tx, &eid)?,
                e.state.is_terminal(),
            )))
        })
        .await?
        .ok_or_else(not_found)?;
    Ok(cached_if(
        ok_heavy(&app, &CensusResponse { census }, seat)?,
        terminal,
    ))
}

/// `GET /log`'s query: `from` (none is 0) and, for one page, `limit`, each at most once; any
/// other query is refused, which is how an older client's whole-log fallback is told apart.
fn log_query(query: Option<&str>) -> Result<(u32, Option<u32>), ApiErr> {
    let bad = || {
        err(
            ErrorCode::BadRequest,
            "the parameters are from=<batch number> and limit=<1 or more>",
        )
    };
    let (mut from, mut limit) = (None, None);
    for pair in query
        .filter(|q| !q.is_empty())
        .into_iter()
        .flat_map(|q| q.split('&'))
    {
        let (slot, value) = match pair.split_once('=') {
            Some(("from", v)) => (&mut from, v),
            Some(("limit", v)) => (&mut limit, v),
            _ => return Err(bad()),
        };
        // `parse` takes a leading `+`; only plain decimal digits are a number here.
        if slot.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        *slot = Some(value.parse::<u32>().map_err(|_| bad())?);
    }
    if limit == Some(0) {
        return Err(bad());
    }
    Ok((from.unwrap_or(0), limit.map(|n| n.min(MAX_LOG_PAGE))))
}

/// The log from `from`: one page with `limit`, else all of it unless that would pass
/// `max_log_bytes`, which is refused before it is built. Each answer is read in one snapshot.
async fn get_log(
    State(app): State<AppState>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let (from, limit) = log_query(query.as_deref())?;
    let seat = heavy_read(&app, &headers).await?;
    let (cap, page_bytes) = (app.config.max_log_bytes, app.config.log_page_bytes);
    let (entries, terminal) = app
        .db
        .query(move |c| {
            store::with_state(c, &eid, |tx| {
                Ok(match limit {
                    Some(n) => Some(store::log_page(tx, &eid, from, n, page_bytes)?),
                    None => store::log_entries_capped(tx, &eid, from, cap)?,
                })
            })
        })
        .await?
        .ok_or_else(not_found)?;
    let entries = entries.ok_or_else(|| {
        err(
            ErrorCode::BodyTooLarge,
            format!("the log is over {cap} bytes; read it in pages with from= and limit="),
        )
    })?;
    Ok(cached_if(
        ok_heavy(&app, &LogResponse { entries }, seat)?,
        terminal,
    ))
}

async fn get_batch(
    State(app): State<AppState>,
    Path((id, n)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let n: u32 = n
        .parse()
        .map_err(|_| err(ErrorCode::BadRequest, "batch number must be a u32"))?;
    let seat = heavy_read(&app, &headers).await?;
    // The same fields as `/packages`: the envelopes without proofs and their body hashes.
    let bodies = app.bodies.clone();
    let (body, terminal) = app
        .db
        .query(move |c| {
            store::with_state(c, &eid, |tx| {
                store::batch_packages_wire(tx, &*bodies, &eid, n)
            })
        })
        .await?
        .and_then(|(b, t)| Some((b?, t)))
        .ok_or_else(|| err(ErrorCode::NotFound, "batch not found"))?;
    Ok(cached_if(ok_heavy_bytes(&app, body, seat)?, terminal))
}

async fn get_batch_packages(
    State(app): State<AppState>,
    Path((id, n)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let n: u32 = n
        .parse()
        .map_err(|_| err(ErrorCode::BadRequest, "batch number must be a u32"))?;
    let seat = heavy_read(&app, &headers).await?;
    // Encoded by the store: a stored envelope goes out as stored (SPEC.md "Ingest queue").
    let bodies = app.bodies.clone();
    let (body, terminal) = app
        .db
        .query(move |c| {
            store::with_state(c, &eid, |tx| {
                store::batch_packages_wire(tx, &*bodies, &eid, n)
            })
        })
        .await?
        .and_then(|(b, t)| Some((b?, t)))
        .ok_or_else(|| err(ErrorCode::NotFound, "batch not found"))?;
    Ok(cached_if(ok_heavy_bytes(&app, body, seat)?, terminal))
}

/// A logged batch's entry and package digests: enough to check that a ballot is in it
/// (SPEC.md "Ingest queue"). Small (32 bytes a package) and never changes, so not a heavy read.
async fn get_batch_digests(
    State(app): State<AppState>,
    Path((id, n)): Path<(String, String)>,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let n: u32 = n
        .parse()
        .map_err(|_| err(ErrorCode::BadRequest, "batch number must be a u32"))?;
    let (entry, digests, body_hashes) = app
        .db
        .query(move |c| {
            let Some((entry, digests)) = store::batch_digests(c, &eid, n)? else {
                return Ok(None);
            };
            Ok(Some((
                entry,
                digests,
                store::batch_body_hashes(c, &eid, n)?,
            )))
        })
        .await?
        .ok_or_else(|| err(ErrorCode::NotFound, "batch not found"))?;
    let mut resp = ok(&BatchDigestsResponse {
        entry,
        digests,
        body_hashes,
    })?;
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(FINAL_CACHE));
    Ok(resp)
}

/// The election's queue in counts, for operators and benchmarks (SPEC.md "Ingest queue").
async fn get_queue(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let now = now_ms();
    let counts = app
        .db
        .query(move |c| store::queue_counts(c, &eid, now))
        .await?
        .ok_or_else(not_found)?;
    let stats = app.worker(&eid).map(|h| h.stats()).unwrap_or_default();
    ok(&QueueStatus {
        queued: counts.queued,
        offered: counts.offered,
        queued_bytes: counts.bytes,
        oldest_age_ms: counts
            .oldest_ms
            .map(|at| u64::try_from(now.saturating_sub(at)).unwrap_or(0)),
        in_custody: stats.in_custody,
        logged_last_minute: counts.logged_last_minute,
        failed_offers: stats.failed_offers,
        last_refusal: stats.last_refusal,
        blocked: stats.blocked,
    })
}

async fn get_manifest(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let manifest = app
        .db
        .query(move |c| store::stored_manifest(c, &eid))
        .await?
        .ok_or_else(|| err(ErrorCode::NotFound, "no manifest"))?;
    ok(&ManifestResponse { manifest })
}

async fn get_exclusions(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let resp = app
        .db
        .query(move |c| {
            if store::election_state(c, &eid)?.is_none() {
                return Ok(None);
            }
            Ok(Some(ExclusionsResponse {
                set: store::stored_exclusion_set(c, &eid)?,
            }))
        })
        .await?
        .ok_or_else(not_found)?;
    ok(&resp)
}

async fn get_result(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    groups::embargo(&app, eid).await?;
    let resp = app
        .db
        .query(move |c| {
            let Some(state) = store::election_state(c, &eid)? else {
                return Ok(None);
            };
            Ok(Some(ResultResponse {
                state,
                result: store::stored_result(c, &eid)?,
                partials: store::partials(c, &eid)?,
                abstains: store::abstains(c, &eid)?,
            }))
        })
        .await?
        .ok_or_else(not_found)?;
    ok(&resp)
}

async fn get_freeze(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    #[cfg(feature = "test-hooks")]
    let withhold = app.config.freeze_attack.is_some();
    let resp = app
        .db
        .query(move |c| {
            if store::election_state(c, &eid)?.is_none() {
                return Ok(None);
            }
            #[allow(unused_mut)]
            let mut summary = store::freeze_summary(c, &eid)?;
            // A dishonest hub that pushes a forged freeze does not serve the real one either.
            #[cfg(feature = "test-hooks")]
            if withhold {
                summary = None;
            }
            Ok(Some(FreezeResponse {
                summary,
                certificate: store::freeze_certificate(c, &eid)?,
            }))
        })
        .await?
        .ok_or_else(not_found)?;
    ok(&resp)
}

/// The frozen counted set's commitment sums, which the freeze certificate's acks sign over
/// (SPEC.md "Light receipt check").
async fn get_sums(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let sums = app
        .db
        .query(move |c| store::stored_sums(c, &eid))
        .await?
        .ok_or_else(|| err(ErrorCode::NotFound, "no frozen counted set"))?;
    ok(&SumsResponse { sums })
}

/// Membership of a package digest in the frozen counted set, or its absence; a member of a
/// protocol 14 freeze comes with its body's address and proofs path.
async fn get_counted(
    State(app): State<AppState>,
    Path((id, digest)): Path<(String, String)>,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let digest = parse_hex32(&digest)
        .map_err(|_| err(ErrorCode::BadRequest, "digest must be 64 hex digits"))?;
    let (proof, body) = app
        .db
        .query(move |c| {
            let Some(proof) = store::counted_proof(c, &eid, &digest)? else {
                return Ok(None);
            };
            let body = match &proof {
                wardens_protocol::counted::CountedProof::Member(path) => {
                    store::counted_body(c, &eid, &digest, path.position)?
                }
                wardens_protocol::counted::CountedProof::Absent { .. } => None,
            };
            Ok(Some((proof, body)))
        })
        .await?
        .ok_or_else(|| err(ErrorCode::NotFound, "no frozen counted set"))?;
    ok(&CountedProofResponse { proof, body })
}

async fn get_complaint(
    State(app): State<AppState>,
    Path((id, index, digest)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let index: u8 = index
        .parse()
        .map_err(|_| err(ErrorCode::BadRequest, "index must be a u8"))?;
    let digest = parse_hex32(&digest)
        .map_err(|_| err(ErrorCode::BadRequest, "digest must be 64 hex digits"))?;
    let missing = || err(ErrorCode::NotFound, "no stored complaint");
    let len = app
        .db
        .query(move |c| store::complaint_len(c, &eid, index, &digest))
        .await?
        .ok_or_else(missing)?;
    let room = answer_room(&app, &eid, &headers, len).await?;
    let proof = app
        .db
        .query(move |c| store::complaint(c, &eid, index, &digest))
        .await?
        .ok_or_else(missing)?;
    let answer = ComplaintResponse {
        index,
        digest,
        proof,
    };
    ok_answer(&app, &answer, room)
}

fn parse_index(index: &str) -> Result<u8, ApiErr> {
    index
        .parse()
        .map_err(|_| err(ErrorCode::BadRequest, "index must be a u8"))
}

async fn get_ready(
    State(app): State<AppState>,
    Path((id, index)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult {
    let (eid, index) = (parse_id(&id)?, parse_index(&index)?);
    let missing = || err(ErrorCode::NotFound, "no stored Ready");
    let len = app
        .db
        .query(move |c| store::stored_ready_len(c, &eid, index))
        .await?
        .ok_or_else(missing)?;
    let room = answer_room(&app, &eid, &headers, len).await?;
    let (ready, complete, _) = app
        .db
        .query(move |c| store::stored_ready(c, &eid, index))
        .await?
        .ok_or_else(missing)?;
    ok_answer(&app, &ReadyResponse { ready, complete }, room)
}

async fn get_ready_status(
    State(app): State<AppState>,
    Path((id, index)): Path<(String, String)>,
) -> ApiResult {
    let (eid, index) = (parse_id(&id)?, parse_index(&index)?);
    let status = app
        .db
        .query(move |c| {
            Ok(match store::ready_flags(c, &eid, index)? {
                Some((complete, _)) => ReadyStatus {
                    stored: true,
                    complete,
                    missing: store::missing_complaints(c, &eid, index)?,
                },
                None => ReadyStatus {
                    stored: false,
                    complete: false,
                    missing: Vec::new(),
                },
            })
        })
        .await?;
    ok(&status)
}

/// What became of a submitted package: logged, held in quarantine, rejected with the complaint
/// that rejected it (checkable with the SDK), queued, or refused out of the queue.
async fn get_package(
    State(app): State<AppState>,
    Path((id, digest)): Path<(String, String)>,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let digest = parse_hex32(&digest)
        .map_err(|_| err(ErrorCode::BadRequest, "digest must be 64 hex digits"))?;
    let status = app
        .db
        .query(move |c| {
            if store::election_state(c, &eid)?.is_none() {
                return Ok(None);
            }
            let status = store::package_status(c, &eid, &digest)?;
            let spot = match status {
                PackageStatus::Queued { .. } => store::queue_spot(c, &eid, &digest)?,
                _ => None,
            };
            Ok(Some((status, spot)))
        })
        .await?
        .ok_or_else(not_found)?;
    let (status, spot) = status;
    let stats = app.worker(&eid).map(|h| h.stats()).unwrap_or_default();
    let status = match status {
        PackageStatus::Queued {
            seq,
            ahead,
            since_ms,
            ..
        } => PackageStatus::Queued {
            seq,
            ahead,
            since_ms,
            retry_after_ms: poll_after_ms(ahead, spot, &app.config, &stats),
            blocked: stats.blocked,
        },
        s => s,
    };
    ok(&status)
}

/// The soonest a client should ask again about a queued package (SPEC.md "Ingest queue"): the
/// last custody round (250 ms to 1 s, 1 s while blocked) per `fill` rows ahead and its own, plus
/// the rest of `batch_interval` if its batch is not on offer and will not fill; at most 10 s.
fn poll_after_ms(
    ahead: u64,
    spot: Option<store::QueueSpot>,
    config: &crate::HubConfig,
    stats: &crate::worker::QueueStats,
) -> u64 {
    let fill = u64::from(config.fill());
    let per = match stats.blocked {
        Some(_) => POLL_ROUND_MAX_MS,
        None => stats.round_ms.clamp(POLL_MIN_MS, POLL_ROUND_MAX_MS),
    };
    let spot = spot.unwrap_or_default();
    let interval = match stats.formed_at {
        Some(t) if !spot.offered && spot.queued < fill => (t + config.batch_interval)
            .saturating_duration_since(tokio::time::Instant::now())
            .as_millis(),
        _ => 0,
    };
    (1 + ahead / fill.max(1))
        .saturating_mul(per)
        .saturating_add(u64::try_from(interval).unwrap_or(u64::MAX))
        .clamp(POLL_MIN_MS, POLL_MAX_MS)
}

/// Bounds of [`poll_after_ms`]: the shortest hint, the longest wait per batch, the longest hint.
const POLL_MIN_MS: u64 = 250;
const POLL_ROUND_MAX_MS: u64 = 1_000;
const POLL_MAX_MS: u64 = 10_000;

/// An organizer-signed later tally deadline (SPEC.md "Election states").
async fn extend_tally_deadline(
    State(app): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let (bytes, _budget) = read_small_body(&app, &headers, body).await?;
    let req: ExtendTallyDeadline = decode_body(bytes).await?;
    if req.election_id != eid {
        return Err(err(ErrorCode::BadRequest, "path id differs from body id"));
    }
    let Some(stored) = app.db.query(move |c| store::load_election(c, &eid)).await? else {
        return Err(err(ErrorCode::NotFound, "election not found"));
    };
    let (params, deadline, sig) = (stored.params, req.tally_deadline, req.organizer_sig);
    blocking(move || params.verify_extend_sig(deadline, &sig))
        .await?
        .map_err(|e| err(ErrorCode::BadSignature, e.to_string()))?;
    let Some(h) = app.worker(&eid) else {
        return Err(err(ErrorCode::InvalidState, "election is terminal"));
    };
    let deadline_ms = i64::try_from(deadline.saturating_mul(1000)).unwrap_or(i64::MAX);
    let (tx, rx) = oneshot::channel();
    if h.cmds
        .send(ElectionCmd::Extend {
            deadline_ms,
            reply: tx,
        })
        .await
        .is_err()
    {
        return Err(unless_stopping(
            &app,
            err(ErrorCode::InvalidState, "election is terminal"),
        ));
    }
    match rx.await {
        Ok(Ok(at)) => ok(&ExtendResponse {
            tally_deadline: u64::try_from(at / 1000).unwrap_or(0),
        }),
        Ok(Err(e)) => Err(ApiErr::from(e)),
        Err(_) => Err(unless_stopping(
            &app,
            err(ErrorCode::InvalidState, "election is terminal"),
        )),
    }
}

/// The ballot policy the election was created with, in every state, unsigned: a client binds it
/// to the election's params before trusting it. 404 for an election migrated from schema 21,
/// which has none.
async fn get_policy(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let (policy, terminal) = app
        .db
        .query(move |c| store::with_state(c, &eid, |tx| store::stored_policy(tx, &eid)))
        .await?
        .and_then(|(p, t)| Some((p?, t)))
        .ok_or_else(|| err(ErrorCode::NotFound, "no stored policy"))?;
    if policy.len() > MAX_POLICY_BYTES {
        return Err(err(
            ErrorCode::Internal,
            "registered policy over its size cap",
        ));
    }
    let resp = ([(header::CONTENT_TYPE, wire::CONTENT_TYPE)], policy).into_response();
    Ok(cached_if(resp, terminal))
}

/// `POST /metadata` (SPEC.md "Election metadata"): no auth, only the nonce's preimage passes.
/// Cheap checks first: id, election, size, hash, JSON object, then insert-or-compare.
async fn post_metadata(
    State(app): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let Some(stored) = app.db.query(move |c| store::load_election(c, &eid)).await? else {
        return Err(err(ErrorCode::NotFound, "election not found"));
    };
    let budget = (&app.control_budget, SMALL_BODY_TIMEOUT);
    let (bytes, _budget) = read_body_from(&app, budget, &headers, body, MAX_METADATA_BYTES).await?;
    if metadata_nonce(&bytes) != stored.params.organizer_nonce {
        return Err(err(
            ErrorCode::Conflict,
            "metadata_mismatch: the document's hash is not the election's organizer nonce",
        ));
    }
    let title = metadata_title(&bytes)?;
    store::claim_of_document(&bytes).map_err(|e| err(ErrorCode::BadRequest, e))?;
    let now = now_ms();
    app.db
        .write(move |c| store::put_metadata(c, &eid, &bytes, title.as_deref(), now))
        .await?;
    ok(&())
}

/// The title lists show, if the body is a JSON object; `BadRequest` if it is not. Hub-reported:
/// readers check the document against the params themselves.
fn metadata_title(bytes: &[u8]) -> Result<Option<String>, ApiErr> {
    let doc: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(bytes)
        .map_err(|_| err(ErrorCode::BadRequest, "metadata is not a UTF-8 JSON object"))?;
    Ok(match doc.get("title") {
        Some(serde_json::Value::String(t))
            if plain_text_len(t, false).is_some_and(|n| n <= MAX_TITLE_CHARS) =>
        {
            Some(t.clone())
        }
        _ => None,
    })
}

async fn get_metadata(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let doc = app
        .db
        .query(move |c| store::metadata(c, &eid))
        .await?
        .ok_or_else(|| err(ErrorCode::NotFound, "no metadata for this election"))?;
    Ok(([(header::CONTENT_TYPE, "application/json")], doc).into_response())
}

/// Informational only (never a trust anchor); ascending `WardenId` order.
async fn get_wardens(State(app): State<AppState>) -> ApiResult {
    let wardens = app
        .registry
        .trusted
        .iter()
        .map(|(id, pk)| WardenInfo {
            warden_id: *id,
            slh_pk: pk.as_bytes().to_vec(),
            display_name: app.registry.names.get(id).cloned().unwrap_or_default(),
            connected: app.sessions.is_connected(id),
        })
        .collect();
    ok(&WardensResponse { wardens })
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    /// A response buffer that reports when it is freed.
    struct Tracked(Vec<u8>, Arc<AtomicBool>);

    impl AsRef<[u8]> for Tracked {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    impl Drop for Tracked {
        fn drop(&mut self) {
            self.1.store(true, Ordering::SeqCst);
        }
    }

    /// SPEC.md "Sizing under load": at the write deadline a stalled response frees its seat and
    /// its whole buffer together, though its client stays connected and keeps the frame hyper
    /// took, and the body then fails; over successive stalls only those 64 KiB frames remain.
    #[tokio::test]
    async fn a_stalled_heavy_response_keeps_no_buffer_past_its_deadline() {
        let seats = Arc::new(tokio::sync::Semaphore::new(1));
        let mut connected = Vec::new();
        for cycle in 0..3 {
            let freed = Arc::new(AtomicBool::new(false));
            let buf = Tracked(vec![7; 8 * HEAVY_FRAME + 5], freed.clone());
            let seat = seats.clone().acquire_owned().await.unwrap();
            let end = tokio::time::Instant::now() + Duration::from_millis(200);
            let mut stream = heavy_body(buf, end, seat).into_data_stream();
            let taken = stream.next().await.unwrap().unwrap();
            assert_eq!(taken.len(), HEAVY_FRAME, "cycle {cycle}");
            let seat = tokio::time::timeout(Duration::from_secs(5), seats.acquire())
                .await
                .expect("the seat comes back at the deadline");
            drop(seat);
            assert!(
                freed.load(Ordering::SeqCst),
                "cycle {cycle}: the buffer is freed with the seat"
            );
            assert!(
                stream.next().await.unwrap().is_err(),
                "cycle {cycle}: the body fails, so hyper ends the connection"
            );
            connected.push((stream, taken));
        }
        let held: usize = connected.iter().map(|(_, f)| f.len()).sum();
        assert_eq!(held, 3 * HEAVY_FRAME);
    }

    /// `params_prefix_len` walks the postcard layout of `ElectionParams` exactly, for both
    /// eligibilities and the widest varints, whatever follows the params.
    #[test]
    fn the_params_prefix_is_the_encoded_params() {
        use wardens_protocol::credential::CspPublicKey;
        use wardens_protocol::crypto::USER_PK_LEN;
        use wardens_protocol::params::{Eligibility, MAX_NU};
        let csp = CspPublicKey::from_bytes(&[3; USER_PK_LEN]).unwrap();
        let census = Eligibility::Census {
            root: [1; 32],
            size: u32::MAX,
        };
        let open = Eligibility::Csp {
            csp_pk: csp,
            max_voters: u32::MAX,
        };
        for eligibility in [census, open] {
            let p = ElectionParams {
                version: 1,
                election_id: [2; 32],
                organizer_nonce: [4; 32],
                nu: MAX_NU,
                theta: 3,
                quorum_q: 3,
                num_fields: 255,
                max_value: u64::MAX,
                start: u64::MAX,
                end: 1,
                flags: 0xff,
                organizer_pk: vec![5; USER_PK_LEN],
                eligibility,
                ballot_rules: [6; 32],
                committee: vec![[7; 32]; usize::from(MAX_NU)],
            };
            let mut body = postcard::to_allocvec(&p).unwrap();
            let len = body.len();
            body.extend_from_slice(&[0xff; 64]);
            assert_eq!(params_prefix_len(&body), Ok(len));
            assert_eq!(
                params_prefix_len(&body[..len - 1]),
                Err("params: truncated")
            );
        }
    }

    /// A response read to its end is the encoded bytes, and frees its seat.
    #[tokio::test]
    async fn a_heavy_response_read_to_its_end_is_whole() {
        let seats = Arc::new(tokio::sync::Semaphore::new(1));
        let data: Vec<u8> = (0..3 * HEAVY_FRAME + 17).map(|i| i as u8).collect();
        let seat = seats.clone().acquire_owned().await.unwrap();
        let end = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut stream = heavy_body(data.clone(), end, seat).into_data_stream();
        let mut got = Vec::new();
        while let Some(frame) = stream.next().await {
            got.extend_from_slice(&frame.unwrap());
        }
        assert_eq!(got, data);
        let seat = tokio::time::timeout(Duration::from_secs(5), seats.acquire()).await;
        assert!(seat.is_ok(), "the seat comes back");
    }
}
