//! The public JSON explorer API under `/explorer/v1` (SPEC.md "Explorer API"): read-only, built
//! from dedicated DTOs on the explorer's own connections, documented by an OpenAPI 3.1 document.
use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Serialize;
use utoipa::OpenApi;
use wardens_protocol::package::ENVELOPE_VERSION;
use wardens_protocol::wire::PROTOCOL_VERSION;

use crate::AppState;
use crate::store::HUB_SCHEMA_VERSION;

pub mod dto;
pub mod error;
pub mod input;
pub mod reader;
mod sql;

use dto::{
    Activity, BallotStatus, BallotsPage, BatchDetail, BatchesPage, CommitteeMember, ComplaintsPage,
    ElectionDetail, ElectionSummary, ElectionsPage, ExclusionsPage, GroupView, Hex32, HexBytes,
    Info, Params, ResultView, SearchResult, StateName, Warden, WardensPage,
};
use error::{Code, ErrorBody, ExplorerError};
use input::{ExPath, Query, hex_param, hex32_param, u32_param};

/// Where the router is nested.
pub const PREFIX: &str = "/explorer/v1";

/// Largest response body; a page of 100 items stays far below it.
pub const MAX_RESPONSE_BYTES: usize = 1 << 20;

/// Default of `HubConfig::explorer_work_budget`: SQLite VM instructions per request.
pub const DEFAULT_WORK_BUDGET: u64 = 20_000_000;

type Answer = Result<Response, ExplorerError>;

/// The explorer routes, relative to [`PREFIX`], with JSON 405 answers; the read router's
/// fallback answers its 404s ([`not_found`]).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/info", get(info))
        .route("/elections", get(elections))
        .route("/elections/{electionId}", get(election))
        .route("/elections/{electionId}/batches", get(batches))
        .route("/elections/{electionId}/batches/{batchNo}", get(batch))
        .route(
            "/elections/{electionId}/batches/{batchNo}/ballots",
            get(ballots),
        )
        .route("/elections/{electionId}/ballots/{pkgDigest}", get(ballot))
        .route("/elections/{electionId}/result", get(result))
        .route("/elections/{electionId}/exclusions", get(exclusions))
        .route("/elections/{electionId}/complaints", get(complaints))
        .route("/elections/{electionId}/metadata", get(metadata))
        .route("/elections/{electionId}/activity", get(activity))
        .route("/groups/{groupId}", get(group))
        .route("/wardens", get(wardens))
        .route("/wardens/{wardenId}", get(warden))
        .route("/search", get(search))
        .route("/metrics", get(metrics))
        .route("/openapi.json", get(openapi_json))
        .method_not_allowed_fallback(|| async {
            ExplorerError::new(Code::MethodNotAllowed, "the explorer serves GET only")
        })
}

/// The JSON 404 of an unknown path under [`PREFIX`]; `None` for any other path.
pub fn not_found(path: &str) -> Option<Response> {
    let ours = path == PREFIX
        || path
            .strip_prefix(PREFIX)
            .is_some_and(|r| r.starts_with('/'));
    ours.then(|| ExplorerError::new(Code::RouteNotFound, "no such explorer route").into_response())
}

/// `v` as JSON, refused over [`MAX_RESPONSE_BYTES`].
fn json<T: Serialize>(v: &T) -> Answer {
    let body = serde_json::to_vec(v).map_err(ExplorerError::internal)?;
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(ExplorerError::internal("explorer response over 1 MiB"));
    }
    let ct = HeaderValue::from_static("application/json");
    Ok(([(header::CONTENT_TYPE, ct)], body).into_response())
}

fn election_id(v: &str) -> Result<[u8; 32], ExplorerError> {
    hex32_param("electionId", v)
}

#[utoipa::path(
    get,
    path = "/explorer/v1/metrics",
    tag = "hub",
    responses(
        (status = 200, description = "Ingest metrics since this hub started, from memory: the last 64 batches' phase times, each committee member's custody offers (time queued on its session, time writing, bytes) and acks, the last minute's totals, the writer's hold times with the ballot bodies stored, the `Busy` answers by cause and the warden responses dropped on a full worker queue", body = crate::metrics::MetricsView),
        (status = 400, description = "A query parameter was given", body = ErrorBody),
    )
)]
async fn metrics(State(app): State<AppState>, RawQuery(q): RawQuery) -> Answer {
    Query::parse(q.as_deref(), &[])?;
    let mut view = app.metrics.view();
    (view.writer.body_rows, view.writer.body_bytes) = app.explorer.read(sql::body_totals).await?;
    let ordering = std::sync::atomic::Ordering::Relaxed;
    view.writer.wal_checkpoints = app.wal.passive.load(ordering);
    view.writer.wal_forced_checkpoints = app.wal.forced.load(ordering);
    view.writer.wal_truncate_owed_ms = app.wal.truncate_owed().map_or(0, crate::metrics::ms);
    view.writer.wal_restarts = app.wal.restarts.load(ordering);
    json(&view)
}

#[utoipa::path(
    get,
    path = "/explorer/v1/info",
    tag = "hub",
    responses(
        (status = 200, description = "Versions, mode and counts of this hub", body = Info),
        (status = 400, description = "A query parameter was given", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn info(State(app): State<AppState>, RawQuery(q): RawQuery) -> Answer {
    Query::parse(q.as_deref(), &[])?;
    let elections = app.explorer.read(sql::state_counts).await?;
    let ids: Vec<_> = app.registry.trusted.iter().map(|(id, _)| *id).collect();
    let connected = ids
        .iter()
        .filter(|id| app.sessions.is_connected(id))
        .count();
    json(&Info {
        protocol_version: PROTOCOL_VERSION,
        envelope_version: ENVELOPE_VERSION,
        hub_schema_version: u32::try_from(HUB_SCHEMA_VERSION).unwrap_or(u32::MAX),
        wardens: u32::try_from(ids.len()).unwrap_or(u32::MAX),
        wardens_connected: u32::try_from(connected).unwrap_or(u32::MAX),
        elections,
    })
}

#[utoipa::path(
    get,
    path = "/explorer/v1/elections",
    tag = "elections",
    params(
        ("page" = Option<u32>, Query, minimum = 0, description = "0-based page (default 0)"),
        ("limit" = Option<u32>, Query, minimum = 1, maximum = 100,
            description = "Items per page (default 20)"),
        ("state" = Option<StateName>, Query, description = "Only elections in this state"),
        ("organizer" = Option<String>, Query, pattern = "^(0[xX])?[0-9a-fA-F]{3904}$",
            description = "Only elections of this organizer key (hex)"),
        ("warden" = Option<String>, Query, pattern = "^(0[xX])?[0-9a-fA-F]{64}$",
            description = "Only elections whose committee holds this warden id"),
    ),
    responses(
        (status = 200, description = "Newest first; pages are live, not snapshots", body = ElectionsPage),
        (status = 400, description = "Bad, unknown, repeated or empty parameter (4000, 4001, 4002)", body = ErrorBody),
        (status = 404, description = "Page past the last one (4043)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn elections(State(app): State<AppState>, RawQuery(q): RawQuery) -> Answer {
    let q = Query::parse(
        q.as_deref(),
        &["page", "limit", "state", "organizer", "warden"],
    )?;
    let page = q.page()?;
    let state = q
        .get("state")
        .map(|s| {
            StateName::parse(s).ok_or_else(|| ExplorerError::bad(format!("unknown state {s:?}")))
        })
        .transpose()?;
    let organizer = q
        .get("organizer")
        .map(|v| hex_param("organizer", v, wardens_crypto::USER_PK_LEN))
        .transpose()?;
    let warden = q
        .get("warden")
        .map(|v| hex32_param("warden", v))
        .transpose()?;
    let filter = sql::ElectionFilter {
        state,
        organizer,
        warden,
    };
    let page = app
        .explorer
        .read(move |c| sql::elections(c, &filter, page))
        .await?;
    json(&page)
}

#[utoipa::path(
    get,
    path = "/explorer/v1/elections/{electionId}",
    tag = "elections",
    params(("electionId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$")),
    responses(
        (status = 200, description = "The election with its params and committee", body = ElectionDetail),
        (status = 400, description = "Malformed id (4002) or a query parameter", body = ErrorBody),
        (status = 404, description = "Election not found (4040)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn election(
    State(app): State<AppState>,
    ExPath(id): ExPath<String>,
    RawQuery(q): RawQuery,
) -> Answer {
    Query::parse(q.as_deref(), &[])?;
    let eid = election_id(&id)?;
    let names = app.registry.names.clone();
    let detail = app
        .explorer
        .read(move |c| {
            let e = sql::election(c, &eid)?;
            let (batches, ballots) = sql::log_counts(c, &eid)?;
            let committee = (1u8..)
                .zip(&e.params.committee)
                .map(|(index, id)| CommitteeMember {
                    index,
                    warden_id: Hex32::of(id),
                    display_name: names.get(id).cloned().unwrap_or_default(),
                })
                .collect();
            let timeline = sql::timeline(c, &eid, e.times)?;
            let (queued_count, oldest) = sql::queue_counts(c, &eid)?;
            let now = crate::now_ms();
            Ok(ElectionDetail {
                summary: ElectionSummary::new(
                    &e.params,
                    e.state,
                    [batches, ballots, e.voter_count],
                    e.title,
                ),
                params: Params::of(&e.params),
                params_hex: HexBytes::of(&e.params_bytes),
                failure: dto::Failure::of(e.state),
                committee,
                key_set_digest: e.key_set_digest.as_ref().map(Hex32::of),
                log_head: sql::log_head(c, &eid, e.genesis)?.as_ref().map(Hex32::of),
                manifest_head: sql::manifest_head(c, &eid)?.as_ref().map(Hex32::of),
                quarantined_count: sql::quarantined_count(c, &eid)?,
                queued_count,
                oldest_queued_age_ms: oldest
                    .map(|at| u64::try_from(now.saturating_sub(at)).unwrap_or(0)),
                excluded_count: sql::excluded(c, &eid)?.map(|x| x.len() as u64),
                complaint_count: sql::complaint_count(c, &eid)?,
                timeline,
                pruned: e.purged,
                group: sql::election_group(c, &eid)?,
                proof_suite: sql::proof_suite(c, &eid, &e.params)?,
            })
        })
        .await?;
    json(&detail)
}

#[utoipa::path(
    get,
    path = "/explorer/v1/elections/{electionId}/batches",
    tag = "log",
    params(
        ("electionId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$"),
        ("page" = Option<u32>, Query, minimum = 0, description = "0-based page (default 0)"),
        ("limit" = Option<u32>, Query, minimum = 1, maximum = 100,
            description = "Items per page (default 20)"),
    ),
    responses(
        (status = 200, description = "The log entries, by batch number", body = BatchesPage),
        (status = 400, description = "Malformed id (4002) or a bad parameter (4000, 4001)", body = ErrorBody),
        (status = 404, description = "Election not found (4040) or page past the last one (4043)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn batches(
    State(app): State<AppState>,
    ExPath(id): ExPath<String>,
    RawQuery(q): RawQuery,
) -> Answer {
    let page = Query::parse(q.as_deref(), &["page", "limit"])?.page()?;
    let eid = election_id(&id)?;
    json(
        &app.explorer
            .read(move |c| sql::batches(c, &eid, page))
            .await?,
    )
}

#[utoipa::path(
    get,
    path = "/explorer/v1/elections/{electionId}/batches/{batchNo}",
    tag = "log",
    params(
        ("electionId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$"),
        ("batchNo" = u32, Path, minimum = 0),
    ),
    responses(
        (status = 200, description = "The log entry with its certificate's signers", body = BatchDetail),
        (status = 400, description = "Malformed id (4002), batch number (4000) or a query parameter (4001)", body = ErrorBody),
        (status = 404, description = "Election (4040) or batch (4041) not found", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn batch(
    State(app): State<AppState>,
    ExPath((id, n)): ExPath<(String, String)>,
    RawQuery(q): RawQuery,
) -> Answer {
    Query::parse(q.as_deref(), &[])?;
    let (eid, n) = (election_id(&id)?, u32_param("batchNo", &n)?);
    json(&app.explorer.read(move |c| sql::batch(c, &eid, n)).await?)
}

#[utoipa::path(
    get,
    path = "/explorer/v1/elections/{electionId}/batches/{batchNo}/ballots",
    tag = "log",
    params(
        ("electionId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$"),
        ("batchNo" = u32, Path, minimum = 0),
        ("page" = Option<u32>, Query, minimum = 0, description = "0-based page (default 0)"),
        ("limit" = Option<u32>, Query, minimum = 1, maximum = 100,
            description = "Items per page (default 20)"),
    ),
    responses(
        (status = 200, description = "The batch's packages by position", body = BallotsPage),
        (status = 400, description = "Malformed id (4002), batch number or parameter (4000, 4001)", body = ErrorBody),
        (status = 404, description = "Election (4040) or batch (4041) not found, or page past the last one (4043)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn ballots(
    State(app): State<AppState>,
    ExPath((id, n)): ExPath<(String, String)>,
    RawQuery(q): RawQuery,
) -> Answer {
    let page = Query::parse(q.as_deref(), &["page", "limit"])?.page()?;
    let (eid, n) = (election_id(&id)?, u32_param("batchNo", &n)?);
    json(
        &app.explorer
            .read(move |c| sql::ballots(c, &eid, n, page))
            .await?,
    )
}

#[utoipa::path(
    get,
    path = "/explorer/v1/elections/{electionId}/ballots/{pkgDigest}",
    tag = "log",
    params(
        ("electionId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$"),
        ("pkgDigest" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$",
            description = "A receipt: the package digest"),
    ),
    responses(
        (status = 200, description = "What became of the package, as the hub reports it; `unknown` for a digest this election does not know", body = BallotStatus),
        (status = 400, description = "Malformed id or digest (4002) or a query parameter (4001)", body = ErrorBody),
        (status = 404, description = "Election not found (4040)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn ballot(
    State(app): State<AppState>,
    ExPath((id, d)): ExPath<(String, String)>,
    RawQuery(q): RawQuery,
) -> Answer {
    Query::parse(q.as_deref(), &[])?;
    let (eid, d) = (election_id(&id)?, hex32_param("pkgDigest", &d)?);
    json(&app.explorer.read(move |c| sql::ballot(c, &eid, &d)).await?)
}

#[utoipa::path(
    get,
    path = "/explorer/v1/elections/{electionId}/result",
    tag = "tally",
    params(("electionId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$")),
    responses(
        (status = 200, description = "Tally, partials, abstains, exclusion set and freeze, as stored", body = ResultView),
        (status = 400, description = "Malformed id (4002) or a query parameter (4001)", body = ErrorBody),
        (status = 404, description = "Election not found (4040), or a shard's result before its group's end (4047)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn result(
    State(app): State<AppState>,
    ExPath(id): ExPath<String>,
    RawQuery(q): RawQuery,
) -> Answer {
    Query::parse(q.as_deref(), &[])?;
    let eid = election_id(&id)?;
    json(&app.explorer.read(move |c| sql::result(c, &eid)).await?)
}

#[utoipa::path(
    get,
    path = "/explorer/v1/elections/{electionId}/exclusions",
    tag = "tally",
    params(
        ("electionId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$"),
        ("page" = Option<u32>, Query, minimum = 0, description = "0-based page (default 0)"),
        ("limit" = Option<u32>, Query, minimum = 1, maximum = 100,
            description = "Items per page (default 20)"),
    ),
    responses(
        (status = 200, description = "The excluded package digests, ascending", body = ExclusionsPage),
        (status = 400, description = "Malformed id (4002) or a bad parameter (4000, 4001)", body = ErrorBody),
        (status = 404, description = "Election not found (4040) or page past the last one (4043)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn exclusions(
    State(app): State<AppState>,
    ExPath(id): ExPath<String>,
    RawQuery(q): RawQuery,
) -> Answer {
    let page = Query::parse(q.as_deref(), &["page", "limit"])?.page()?;
    let eid = election_id(&id)?;
    json(
        &app.explorer
            .read(move |c| sql::exclusions(c, &eid, page))
            .await?,
    )
}

#[utoipa::path(
    get,
    path = "/explorer/v1/elections/{electionId}/complaints",
    tag = "tally",
    params(
        ("electionId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$"),
        ("page" = Option<u32>, Query, minimum = 0, description = "0-based page (default 0)"),
        ("limit" = Option<u32>, Query, minimum = 1, maximum = 100,
            description = "Items per page (default 20)"),
    ),
    responses(
        (status = 200, description = "Complaints against logged packages, by warden index then package", body = ComplaintsPage),
        (status = 400, description = "Malformed id (4002) or a bad parameter (4000, 4001)", body = ErrorBody),
        (status = 404, description = "Election not found (4040) or page past the last one (4043)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn complaints(
    State(app): State<AppState>,
    ExPath(id): ExPath<String>,
    RawQuery(q): RawQuery,
) -> Answer {
    let page = Query::parse(q.as_deref(), &["page", "limit"])?.page()?;
    let eid = election_id(&id)?;
    json(
        &app.explorer
            .read(move |c| sql::complaints(c, &eid, page))
            .await?,
    )
}

#[utoipa::path(
    get,
    path = "/explorer/v1/groups/{groupId}",
    tag = "groups",
    params(("groupId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$")),
    responses(
        (status = 200, description = "Every manifest and amendment this hub holds for the group, as signed, with the state of each listed election it holds; hub-reported until the reader checks the signatures and pins the manifest digest", body = GroupView),
        (status = 400, description = "Malformed id (4002) or a query parameter (4001)", body = ErrorBody),
        (status = 404, description = "This hub holds no manifest or amendment of the group (4048)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn group(
    State(app): State<AppState>,
    ExPath(id): ExPath<String>,
    RawQuery(q): RawQuery,
) -> Answer {
    Query::parse(q.as_deref(), &[])?;
    let gid = hex32_param("groupId", &id)?;
    json(&app.explorer.read(move |c| sql::group(c, &gid)).await?)
}

#[utoipa::path(
    get,
    path = "/explorer/v1/wardens",
    tag = "hub",
    params(
        ("page" = Option<u32>, Query, minimum = 0, description = "0-based page (default 0)"),
        ("limit" = Option<u32>, Query, minimum = 1, maximum = 100,
            description = "Items per page (default 20)"),
    ),
    responses(
        (status = 200, description = "The hub's warden registry, ascending id; informational, never a trust anchor", body = WardensPage),
        (status = 400, description = "Bad, unknown, repeated or empty parameter (4000, 4001)", body = ErrorBody),
        (status = 404, description = "Page past the last one (4043)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn wardens(State(app): State<AppState>, RawQuery(q): RawQuery) -> Answer {
    let page = Query::parse(q.as_deref(), &["page", "limit"])?.page()?;
    let all = &app.registry.trusted;
    let pagination = page.of(all.len() as u64)?;
    let listed: Vec<_> = all
        .iter()
        .skip(usize::try_from(page.offset()).unwrap_or(usize::MAX))
        .take(usize::try_from(page.limit).unwrap_or(usize::MAX))
        .map(|(id, pk)| (*id, pk.as_bytes().to_vec()))
        .collect();
    let ids: Vec<_> = listed.iter().map(|(id, _)| *id).collect();
    let stats: Vec<_> = app
        .explorer
        .read(move |c| ids.iter().map(|id| sql::warden_stats(c, id)).collect())
        .await?;
    let wardens = listed
        .iter()
        .zip(stats)
        .map(|((id, pk), st)| warden_view(&app, id, pk, st))
        .collect();
    json(&WardensPage {
        wardens,
        pagination,
    })
}

/// A registered warden with its committee count and the session times the hub saw.
fn warden_view(
    app: &AppState,
    id: &[u8; 32],
    pk: &[u8],
    (election_count, since, last): (u64, Option<i64>, Option<i64>),
) -> Warden {
    let connected = app.sessions.is_connected(id);
    let ms = |v: i64| u64::try_from(v).ok();
    Warden {
        warden_id: Hex32::of(id),
        slh_pk: HexBytes::of(pk),
        display_name: app.registry.names.get(id).cloned().unwrap_or_default(),
        connected,
        election_count,
        connected_since: since.filter(|_| connected).and_then(ms),
        last_seen: if connected {
            u64::try_from(crate::now_ms()).ok()
        } else {
            last.and_then(ms)
        },
    }
}

#[utoipa::path(
    get,
    path = "/explorer/v1/wardens/{wardenId}",
    tag = "hub",
    params(("wardenId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$")),
    responses(
        (status = 200, description = "A registered warden; informational, never a trust anchor", body = Warden),
        (status = 400, description = "Malformed id (4002) or a query parameter (4001)", body = ErrorBody),
        (status = 404, description = "Not in the hub's registry (4045)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn warden(
    State(app): State<AppState>,
    ExPath(id): ExPath<String>,
    RawQuery(q): RawQuery,
) -> Answer {
    Query::parse(q.as_deref(), &[])?;
    let wid = hex32_param("wardenId", &id)?;
    let pk = app
        .registry
        .trusted
        .iter()
        .find(|(w, _)| **w == wid)
        .map(|(_, pk)| pk.as_bytes().to_vec())
        .ok_or_else(|| ExplorerError::new(Code::WardenNotFound, "warden not registered"))?;
    let st = app
        .explorer
        .read(move |c| sql::warden_stats(c, &wid))
        .await?;
    json(&warden_view(&app, &wid, &pk, st))
}

#[utoipa::path(
    get,
    path = "/explorer/v1/elections/{electionId}/metadata",
    tag = "elections",
    params(("electionId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$")),
    responses(
        (status = 200, description = "The stored description document, byte for byte; check that `H(\"election-metadata\", bytes)` is the params' `organizerNonce` before use", content_type = "application/json"),
        (status = 400, description = "Malformed id (4002) or a query parameter (4001)", body = ErrorBody),
        (status = 404, description = "Election not found (4040) or no description (4046)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn metadata(
    State(app): State<AppState>,
    ExPath(id): ExPath<String>,
    RawQuery(q): RawQuery,
) -> Answer {
    Query::parse(q.as_deref(), &[])?;
    let eid = election_id(&id)?;
    let doc = app.explorer.read(move |c| sql::metadata(c, &eid)).await?;
    let ct = HeaderValue::from_static("application/json");
    Ok(([(header::CONTENT_TYPE, ct)], doc).into_response())
}

/// Default and largest `buckets` of the activity route.
const DEFAULT_BUCKETS: u32 = 48;
const MAX_BUCKETS: u32 = 96;

#[utoipa::path(
    get,
    path = "/explorer/v1/elections/{electionId}/activity",
    tag = "log",
    params(
        ("electionId" = String, Path, pattern = "^(0[xX])?[0-9a-fA-F]{64}$"),
        ("buckets" = Option<u32>, Query, minimum = 1, maximum = 96,
            description = "Number of equal buckets (default 48)"),
    ),
    responses(
        (status = 200, description = "Logged packages per bucket by their voter-signed cast time, revotes included", body = Activity),
        (status = 400, description = "Malformed id (4002) or a bad parameter (4000, 4001)", body = ErrorBody),
        (status = 404, description = "Election not found (4040)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn activity(
    State(app): State<AppState>,
    ExPath(id): ExPath<String>,
    RawQuery(q): RawQuery,
) -> Answer {
    let q = Query::parse(q.as_deref(), &["buckets"])?;
    let buckets = q
        .get("buckets")
        .map(|v| u32_param("buckets", v))
        .transpose()?
        .unwrap_or(DEFAULT_BUCKETS);
    if !(1..=MAX_BUCKETS).contains(&buckets) {
        return Err(ExplorerError::bad(format!(
            "buckets must be 1..={MAX_BUCKETS}"
        )));
    }
    let eid = election_id(&id)?;
    let now = crate::now_secs();
    json(
        &app.explorer
            .read(move |c| sql::activity(c, &eid, buckets, now))
            .await?,
    )
}

#[utoipa::path(
    get,
    path = "/explorer/v1/search",
    tag = "hub",
    params(("q" = String, Query, pattern = "^(0[xX])?[0-9a-fA-F]{64}(/(0[xX])?[0-9a-fA-F]{64})?$",
        description = "An election id, or `<electionId>/<pkgDigest>`")),
    responses(
        (status = 200, description = "The election if it exists, then the package if this election knows it", body = SearchResult),
        (status = 400, description = "Missing or malformed `q` (4000, 4002) or another parameter (4001)", body = ErrorBody),
        (status = 503, description = "Busy (5030), retry after `Retry-After`; or over the work budget (5031), not retryable", body = ErrorBody,
            headers(("Retry-After" = u32, description = "Seconds; with 5030 only"))),
    )
)]
async fn search(State(app): State<AppState>, RawQuery(q): RawQuery) -> Answer {
    let q = Query::parse(q.as_deref(), &["q"])?;
    let text = q
        .get("q")
        .ok_or_else(|| ExplorerError::bad("q is required"))?;
    let (eid, digest) = match text.split_once('/') {
        Some((e, d)) => (election_id(e)?, Some(hex32_param("pkgDigest", d)?)),
        None => (election_id(text)?, None),
    };
    let hits = app
        .explorer
        .read(move |c| sql::search(c, &eid, digest.as_ref()))
        .await?;
    json(&SearchResult { hits })
}

#[utoipa::path(
    get,
    path = "/explorer/v1/openapi.json",
    tag = "hub",
    responses((status = 200, description = "This document", content_type = "application/json"))
)]
async fn openapi_json() -> Response {
    static DOC: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let doc = DOC.get_or_init(openapi_document);
    let ct = HeaderValue::from_static("application/json");
    ([(header::CONTENT_TYPE, ct)], doc.as_str()).into_response()
}

/// The OpenAPI document, as served and committed (`apps/explorer/openapi.json`).
pub fn openapi_document() -> String {
    let mut doc = ApiDoc::openapi().to_pretty_json().unwrap_or_default();
    doc.push('\n');
    doc
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Wardens hub explorer API",
        version = "1.0.0",
        description = "Read-only JSON views of a wardens hub's public data. Every value is \
            reported by the hub; only the SDK's verifier checks it.",
        license(name = "BUSL-1.1")
    ),
    paths(
        info,
        elections,
        election,
        batches,
        batch,
        ballots,
        ballot,
        result,
        exclusions,
        complaints,
        metadata,
        activity,
        group,
        wardens,
        warden,
        search,
        metrics,
        openapi_json
    ),
    components(schemas(ErrorBody))
)]
pub struct ApiDoc;
