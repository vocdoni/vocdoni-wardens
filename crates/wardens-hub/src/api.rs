//! HTTP API (D9): axum 0.8, routes from `wire::routes`, postcard bodies, `ApiError` errors.
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rand::RngExt;
use serde::Serialize;
use tokio::sync::mpsc::OwnedPermit;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::oneshot;
use wardens_protocol::ElectionId;
use wardens_protocol::ceremony::ElectionKeySet;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    self, ApiError, BUSY_RETRY_AFTER_SECS, BatchPackagesResponse, BatchResponse, CensusResponse,
    CloseElection, CloseResponse, ComplaintResponse, CreateElection, CreateElectionResponse,
    ElectionInfo, ErrorCode, ExclusionsResponse, ExtendResponse, ExtendTallyDeadline,
    FreezeResponse, HubToWarden, LogResponse, MAX_BODY_BYTES, MAX_VERIFIED_BATCH_BYTES,
    ManifestResponse, RETRY_AFTER_SECS, ReadyResponse, ReadyStatus, ResultResponse, SubmitBatch,
    TallyProofResponse, WardenInfo, WardensResponse, parse_hex32, peek_envelope_count, routes,
    verified_batch_bytes,
};

use crate::error::{HubError, api_error, batch_rejected};
use crate::worker::{ElectionCmd, WorkerHandle, spawn_worker};
use crate::{AppState, now_ms, now_secs, sessions, store};

pub fn router(app: AppState) -> Router {
    Router::new()
        .route(routes::HEALTH, get(health))
        .route(routes::ELECTIONS, post(create_election))
        .route(routes::ELECTION, get(get_election))
        .route(routes::CENSUS, get(get_census))
        .route(routes::BATCHES, post(submit_batch))
        .route(routes::BATCH, get(get_batch))
        .route(routes::BATCH_PACKAGES, get(get_batch_packages))
        .route(routes::CLOSE, post(close_election))
        .route(routes::LOG, get(get_log))
        .route(routes::MANIFEST, get(get_manifest))
        .route(routes::EXCLUSIONS, get(get_exclusions))
        .route(routes::RESULT, get(get_result))
        .route(routes::FREEZE, get(get_freeze))
        .route(routes::ZERO_PACKAGE, get(get_zero_package))
        .route(routes::SELECTION, get(get_selection))
        .route(routes::TALLY_PROOF, get(get_tally_proof))
        .route(routes::COMPLAINT, get(get_complaint))
        .route(routes::READY, get(get_ready))
        .route(routes::READY_STATUS, get(get_ready_status))
        .route(routes::PACKAGE, get(get_package))
        .route(routes::EXTEND, post(extend_tally_deadline))
        .route(routes::WARDENS, get(get_wardens))
        .route(routes::SESSION, get(sessions::ws_handler))
        .layer(DefaultBodyLimit::disable())
        .with_state(app)
}

/// An `ApiError` as an HTTP response (status from `ErrorCode::http_status`).
pub struct ApiErr(pub ApiError);

impl From<ApiError> for ApiErr {
    fn from(e: ApiError) -> Self {
        ApiErr(e)
    }
}

impl From<HubError> for ApiErr {
    fn from(e: HubError) -> Self {
        ApiErr(ApiError::from(&e))
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.code.http_status())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = wire::encode(&self.0).unwrap_or_default();
        let mut resp = (status, [(header::CONTENT_TYPE, wire::CONTENT_TYPE)], body).into_response();
        if self.0.code.is_retryable() {
            let secs = if self.0.code == ErrorCode::Busy {
                wardens_crypto::os_rng().random_range(BUSY_RETRY_AFTER_SECS)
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
    ApiErr(api_error(code, detail))
}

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

/// Reads a POST body with the 64 MiB limit; over the limit -> `BodyTooLarge` before decoding
/// (AC-E20). A declared `Content-Length` over the limit is refused without reading.
async fn read_body(headers: &HeaderMap, body: Body) -> Result<Bytes, ApiErr> {
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > MAX_BODY_BYTES as u64) {
        return Err(err(ErrorCode::BodyTooLarge, "body over 64 MiB"));
    }
    axum::body::to_bytes(body, MAX_BODY_BYTES)
        .await
        .map_err(|_| err(ErrorCode::BodyTooLarge, "body over 64 MiB"))
}

/// Decodes a request body; large ones on the blocking pool (`decode_off_executor`).
async fn decode_body<T>(bytes: Bytes) -> Result<T, ApiErr>
where
    T: serde::de::DeserializeOwned + Send + 'static,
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

async fn create_election(State(app): State<AppState>, headers: HeaderMap, body: Body) -> ApiResult {
    let bytes = read_body(&headers, body).await?;
    let req: CreateElection = decode_body(bytes).await?;
    req.params
        .validate(&app.registry.trusted, Some(now_secs()))
        .map_err(|e| err(ErrorCode::InvalidParams, e.to_string()))?;
    if req.params.verified() && app.config.validator.is_none() {
        return Err(err(
            ErrorCode::InvalidParams,
            "verified election, but this hub has no ballot validator",
        ));
    }
    if req.params.verified() && app.config.tally_verifier.is_none() {
        return Err(err(
            ErrorCode::InvalidParams,
            "verified election, but this hub has no tally verifier",
        ));
    }
    if req.params.verified() && app.config.complaint_verifier.is_none() {
        return Err(err(
            ErrorCode::InvalidParams,
            "verified election, but this hub has no complaint verifier",
        ));
    }
    if req.params.verified()
        && (app.config.selection_prover.is_none()
            || app.config.selection_verifier.is_none()
            || app.config.zero_verifier.is_none())
    {
        return Err(err(
            ErrorCode::InvalidParams,
            "verified election, but this hub has no selection prover and verifier or no zero verifier",
        ));
    }
    if req.params.verified() && app.config.dummy_prover.is_none() {
        return Err(err(
            ErrorCode::InvalidParams,
            "verified election, but this hub has no dummy prover",
        ));
    }
    // L7: the entry budget also covers this hub's close wait, epochs keep running through it.
    if req.params.verified()
        && req
            .params
            .entry_capacity_with_close(app.config.timeouts.tally_deadline.as_secs())
            > u64::from(wardens_protocol::params::MAX_SELECTION_ENTRIES)
    {
        return Err(err(
            ErrorCode::InvalidParams,
            "the entry budget does not cover this hub's close wait (tally_deadline)",
        ));
    }
    // `validate` enforced nu >= 3 theta - 2 for a verified election; others have no dummies.
    if !req.params.verified() && !req.dummies.is_empty() {
        return Err(err(
            ErrorCode::InvalidParams,
            "dummy voters outside a verified election",
        ));
    }
    let (req, sig_ok) = blocking(move || {
        let r = req.params.verify_create_sig(&req.organizer_sig);
        (req, r)
    })
    .await?;
    sig_ok.map_err(|e| err(ErrorCode::BadSignature, e.to_string()))?;
    let eid = req.params.election_id;
    if app
        .db
        .read(move |c| store::election_state(c, &eid))
        .await?
        .is_some()
    {
        return Err(err(ErrorCode::ElectionExists, "election already exists"));
    }
    let (req, census_ok) = blocking(move || {
        let r = check_rolls(&req);
        (req, r)
    })
    .await?;
    census_ok.map_err(|e| err(ErrorCode::CensusMismatch, e.to_string()))?;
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
    if app.dead.is_dead() {
        return Err(unavailable());
    }
    let CreateElection {
        params,
        census,
        organizer_sig,
        dummies,
    } = req;
    // R4: dummy secrets are sealed under the election key before they touch the database.
    let sealed = if params.verified() {
        let key = app.keys.get_or_create(&eid).map_err(|e| {
            tracing::error!(error = %e, "election key not created");
            err(ErrorCode::Internal, "election key not created")
        })?;
        dummies
            .iter()
            .map(|d| {
                let s = crate::secrets::seal_dummy(&key, &eid, d)
                    .ok_or_else(|| err(ErrorCode::Internal, "dummy secret not sealed"))?;
                Ok((d.voter_id(), s))
            })
            .collect::<Result<Vec<_>, ApiErr>>()?
    } else {
        Vec::new()
    };
    drop(dummies);
    let (p, s, now) = (params.clone(), organizer_sig.clone(), now_ms());
    app.db
        .write(move |c| store::insert_election(c, &p, &s, &census, &sealed, now))
        .await?;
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

/// RH6: the census matches its root, and in a verified election the dummy ids derived from the
/// secret material, sorted, match `dummy_root` and none is in the census.
fn check_rolls(req: &CreateElection) -> Result<(), wardens_protocol::error::ParamsError> {
    let mut ids: Vec<_> = req.dummies.iter().map(|d| d.voter_id()).collect();
    ids.sort_unstable();
    req.params.check_rolls(&req.census, &ids)
}

async fn submit_batch(
    State(app): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let eid = parse_id(&id)?;
    if app.dead.is_dead() {
        return Err(unavailable());
    }
    let bytes = read_body(&headers, body).await?;
    if bytes.get(..32) != Some(eid.as_slice()) {
        return Err(err(ErrorCode::BadRequest, "path id differs from body id"));
    }
    let count =
        peek_envelope_count(&bytes).map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?;
    if count == 0 {
        return Err(err(ErrorCode::EmptyBatch, "batch has no envelopes"));
    }
    if count > u64::from(app.config.max_batch) {
        return Err(err(
            ErrorCode::BatchTooLarge,
            format!("{count} envelopes, max_batch is {}", app.config.max_batch),
        ));
    }
    // The queue slot is taken before decoding and admission, so a full queue costs no
    // signature checks; dropping the permit on any rejection below frees it.
    let permit = match app.worker(&eid) {
        Some(handle) => Some(reserve_slot(&app, &handle).await?),
        None => None,
    };
    let req: SubmitBatch = decode_body(bytes).await?;
    let Some(permit) = permit else {
        return Err(not_open_or_missing(&app, eid).await);
    };
    let Some(ctx) = app.ctx(&eid).await? else {
        return Err(not_open_or_missing(&app, eid).await);
    };
    if ctx.params.verified() {
        let bytes = verified_batch_bytes(req.envelopes.iter().map(|e| {
            let proof = e.validity_proof.as_ref().map_or(0, Vec::len);
            (e.package.len(), proof)
        }));
        if bytes > MAX_VERIFIED_BATCH_BYTES {
            return Err(err(
                ErrorCode::BatchTooLarge,
                format!(
                    "{bytes} bytes with proofs, a verified batch takes at most {MAX_VERIFIED_BATCH_BYTES}"
                ),
            ));
        }
    }
    let validator = app.validator.clone();
    let admitted = blocking(move || {
        crate::admission::admit_owned(&ctx.params, &ctx.census, validator.as_ref(), req.envelopes)
    })
    .await?
    .map_err(|errors| ApiErr(batch_rejected(errors)))?;
    let (tx, rx) = oneshot::channel();
    permit.send(ElectionCmd::SubmitBatch {
        batch: admitted,
        reply: tx,
    });
    match rx.await {
        Ok(Ok(resp)) => ok(&resp),
        Ok(Err(e)) if e.code == ErrorCode::Internal => Err(unless_stopping(&app, ApiErr(e))),
        Ok(Err(e)) => Err(ApiErr(e)),
        Err(_) => Err(worker_dropped_batch(&app, eid).await),
    }
}

/// The worker dropped a queued batch: it stopped because the election turned terminal during
/// admission (`NotOpen`), or it failed on a live election (`Internal`).
async fn worker_dropped_batch(app: &AppState, eid: ElectionId) -> ApiErr {
    match app.db.read(move |c| store::election_state(c, &eid)).await {
        Ok(Some(s)) if !s.is_terminal() => {
            unless_stopping(app, err(ErrorCode::Internal, "election worker stopped"))
        }
        _ => not_open_or_missing(app, eid).await,
    }
}

/// A batch queue slot, or a FIFO wait for one (mpsc `reserve` is fair; `try_reserve` does not
/// overtake waiters) by at most `max_batch_waiters` requests for at most `batch_queue_wait`, then
/// `Busy`. Bodies are read before this, so a slow upload holds no slot or waiter seat.
async fn reserve_slot(
    app: &AppState,
    h: &WorkerHandle,
) -> Result<OwnedPermit<ElectionCmd>, ApiErr> {
    let closed = || unless_stopping(app, err(ErrorCode::NotOpen, "election is not open"));
    let busy = || err(ErrorCode::Busy, "batch queue is full");
    match h.batches.clone().try_reserve_owned() {
        Ok(p) => return Ok(p),
        Err(TrySendError::Closed(_)) => return Err(closed()),
        Err(TrySendError::Full(_)) => {}
    }
    let Ok(_seat) = h.batch_waiters.try_acquire() else {
        return Err(busy());
    };
    let wait = tokio::time::timeout(
        app.config.batch_queue_wait,
        h.batches.clone().reserve_owned(),
    );
    tokio::select! {
        biased;
        _ = app.dead.wait() => Err(unavailable()),
        r = wait => match r {
            Ok(Ok(p)) => Ok(p),
            Ok(Err(_)) => Err(closed()),
            Err(_) => Err(busy()),
        },
    }
}

async fn not_open_or_missing(app: &AppState, eid: ElectionId) -> ApiErr {
    if app.dead.is_dead() {
        return unavailable();
    }
    match app.db.read(move |c| store::election_state(c, &eid)).await {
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
    let eid = parse_id(&id)?;
    let bytes = read_body(&headers, body).await?;
    let req: CloseElection = decode_body(bytes).await?;
    if req.election_id != eid {
        return Err(err(ErrorCode::BadRequest, "path id differs from body id"));
    }
    let Some(stored) = app.db.read(move |c| store::load_election(c, &eid)).await? else {
        return Err(err(ErrorCode::NotFound, "election not found"));
    };
    let params = stored.params;
    blocking(move || params.verify_close_sig(&req.organizer_sig))
        .await?
        .map_err(|e| err(ErrorCode::BadSignature, e.to_string()))?;
    if let Some(h) = app.worker(&eid) {
        let (tx, rx) = oneshot::channel();
        if h.cmds.send(ElectionCmd::Close { reply: tx }).await.is_ok()
            && let Ok(r) = rx.await
        {
            return match r {
                Ok(state) => ok(&CloseResponse { state }),
                Err(e) if e.code == ErrorCode::Internal => Err(unless_stopping(&app, ApiErr(e))),
                Err(e) => Err(ApiErr(e)),
            };
        }
    }
    // No worker: terminal elections answer with their stored state.
    match app.db.read(move |c| store::election_state(c, &eid)).await? {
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
        .read(move |c| {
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
                flag_keys: store::flag_acks(c, &eid)?,
            }))
        })
        .await?
        .ok_or_else(not_found)?;
    ok(&info)
}

async fn get_census(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let (census, dummies) = app
        .db
        .read(move |c| {
            if store::election_state(c, &eid)?.is_none() {
                return Ok(None);
            }
            Ok(Some((
                store::census_list(c, &eid)?,
                store::dummy_list(c, &eid)?,
            )))
        })
        .await?
        .ok_or_else(not_found)?;
    ok(&CensusResponse { census, dummies })
}

async fn get_log(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let entries = app
        .db
        .read(move |c| {
            if store::election_state(c, &eid)?.is_none() {
                return Ok(None);
            }
            Ok(Some(store::log_entries(c, &eid)?))
        })
        .await?
        .ok_or_else(not_found)?;
    ok(&LogResponse { entries })
}

async fn get_batch(
    State(app): State<AppState>,
    Path((id, n)): Path<(String, String)>,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let n: u32 = n
        .parse()
        .map_err(|_| err(ErrorCode::BadRequest, "batch number must be a u32"))?;
    let (entry, packages, proofs) = app
        .db
        .read(move |c| store::batch(c, &eid, n))
        .await?
        .ok_or_else(|| err(ErrorCode::NotFound, "batch not found"))?;
    ok(&BatchResponse {
        entry,
        packages,
        proofs,
    })
}

async fn get_batch_packages(
    State(app): State<AppState>,
    Path((id, n)): Path<(String, String)>,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let n: u32 = n
        .parse()
        .map_err(|_| err(ErrorCode::BadRequest, "batch number must be a u32"))?;
    let (entry, packages) = app
        .db
        .read(move |c| store::batch_packages(c, &eid, n))
        .await?
        .ok_or_else(|| err(ErrorCode::NotFound, "batch not found"))?;
    ok(&BatchPackagesResponse { entry, packages })
}

async fn get_manifest(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let manifest = app
        .db
        .read(move |c| store::stored_manifest(c, &eid))
        .await?
        .ok_or_else(|| err(ErrorCode::NotFound, "no manifest"))?;
    ok(&ManifestResponse { manifest })
}

async fn get_exclusions(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let resp = app
        .db
        .read(move |c| {
            if store::election_state(c, &eid)?.is_none() {
                return Ok(None);
            }
            let (frozen, late): (Vec<_>, Vec<_>) =
                store::reports(c, &eid)?.into_iter().partition(|(_, f)| *f);
            Ok(Some(ExclusionsResponse {
                frozen_reports: frozen.into_iter().map(|(r, _)| r).collect(),
                late_reports: late.into_iter().map(|(r, _)| r).collect(),
                set: store::stored_exclusion_set(c, &eid)?,
            }))
        })
        .await?
        .ok_or_else(not_found)?;
    ok(&resp)
}

async fn get_result(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let resp = app
        .db
        .read(move |c| {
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
    let withhold = app.config.freeze_attack == Some(crate::hooks::FreezeAttack::Split);
    let resp = app
        .db
        .read(move |c| {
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

/// One dealer's zero package (served one at a time: nu of them can exceed one body's limit).
async fn get_zero_package(
    State(app): State<AppState>,
    Path((id, dealer)): Path<(String, String)>,
) -> ApiResult {
    let (eid, dealer) = (parse_id(&id)?, parse_index(&dealer)?);
    let package = app
        .db
        .read(move |c| store::zero_package(c, &eid, dealer))
        .await?
        .ok_or_else(not_found)?;
    ok(&wire::ZeroPackageResponse { package })
}

/// 404 until the selection is stored with its freeze. The stored bytes are the encoded
/// `SelectionResponse` (one field) and are served as they are, the latest from memory.
async fn get_selection(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let cached = app.selection_cache(&eid);
    let body = match cached {
        Some(b) => b,
        None => {
            let b = app
                .db
                .read(move |c| store::selection_bytes(c, &eid))
                .await?
                .ok_or_else(not_found)?;
            let b = Bytes::from(b);
            app.cache_selection(eid, b.clone());
            b
        }
    };
    Ok(([(header::CONTENT_TYPE, wire::CONTENT_TYPE)], body).into_response())
}

async fn get_tally_proof(
    State(app): State<AppState>,
    Path((id, index)): Path<(String, String)>,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let index: u8 = index
        .parse()
        .map_err(|_| err(ErrorCode::BadRequest, "index must be a u8"))?;
    let proof = app
        .db
        .read(move |c| store::partial_proof(c, &eid, index))
        .await?
        .ok_or_else(|| err(ErrorCode::NotFound, "no accepted partial with a proof"))?;
    ok(&TallyProofResponse { index, proof })
}

async fn get_complaint(
    State(app): State<AppState>,
    Path((id, index, digest)): Path<(String, String, String)>,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let index: u8 = index
        .parse()
        .map_err(|_| err(ErrorCode::BadRequest, "index must be a u8"))?;
    let digest = parse_hex32(&digest)
        .map_err(|_| err(ErrorCode::BadRequest, "digest must be 64 hex digits"))?;
    let proof = app
        .db
        .read(move |c| store::complaint(c, &eid, index, &digest))
        .await?
        .ok_or_else(|| err(ErrorCode::NotFound, "no stored complaint"))?;
    ok(&ComplaintResponse {
        index,
        digest,
        proof,
    })
}

fn parse_index(index: &str) -> Result<u8, ApiErr> {
    index
        .parse()
        .map_err(|_| err(ErrorCode::BadRequest, "index must be a u8"))
}

async fn get_ready(
    State(app): State<AppState>,
    Path((id, index)): Path<(String, String)>,
) -> ApiResult {
    let (eid, index) = (parse_id(&id)?, parse_index(&index)?);
    let (ready, complete, _) = app
        .db
        .read(move |c| store::stored_ready(c, &eid, index))
        .await?
        .ok_or_else(|| err(ErrorCode::NotFound, "no stored Ready"))?;
    ok(&ReadyResponse { ready, complete })
}

async fn get_ready_status(
    State(app): State<AppState>,
    Path((id, index)): Path<(String, String)>,
) -> ApiResult {
    let (eid, index) = (parse_id(&id)?, parse_index(&index)?);
    let status = app
        .db
        .read(move |c| {
            Ok(match store::stored_ready(c, &eid, index)? {
                Some((ready, complete, _)) => ReadyStatus {
                    stored: true,
                    complete,
                    missing: store::missing_complaints(c, &eid, &ready)?,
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

/// What became of a submitted package: logged, held in quarantine, or rejected with the
/// complaint that rejected it (checkable with the SDK).
async fn get_package(
    State(app): State<AppState>,
    Path((id, digest)): Path<(String, String)>,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let digest = parse_hex32(&digest)
        .map_err(|_| err(ErrorCode::BadRequest, "digest must be 64 hex digits"))?;
    let status = app
        .db
        .read(move |c| {
            if store::election_state(c, &eid)?.is_none() {
                return Ok(None);
            }
            Ok(Some(store::package_status(c, &eid, &digest)?))
        })
        .await?
        .ok_or_else(not_found)?;
    ok(&status)
}

/// An organizer-signed later tally deadline (README "Election states").
async fn extend_tally_deadline(
    State(app): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let bytes = read_body(&headers, body).await?;
    let req: ExtendTallyDeadline = decode_body(bytes).await?;
    if req.election_id != eid {
        return Err(err(ErrorCode::BadRequest, "path id differs from body id"));
    }
    let Some(stored) = app.db.read(move |c| store::load_election(c, &eid)).await? else {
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
        Ok(Err(e)) => Err(ApiErr(e)),
        Err(_) => Err(unless_stopping(
            &app,
            err(ErrorCode::InvalidState, "election is terminal"),
        )),
    }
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
