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
    BallotStatus, BallotsPage, BatchDetail, BatchesPage, CommitteeMember, ComplaintsPage,
    ElectionDetail, ElectionSummary, ElectionsPage, ExclusionsPage, Hex32, HexBytes, Info, Params,
    ResultView, SearchResult, StateName, Warden, WardensPage,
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
        .route("/wardens", get(wardens))
        .route("/search", get(search))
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
        verified: app.config.validator.is_some(),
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
    let q = Query::parse(q.as_deref(), &["page", "limit", "state", "organizer"])?;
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
    let filter = sql::ElectionFilter { state, organizer };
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
            Ok(ElectionDetail {
                summary: ElectionSummary::new(
                    &e.params,
                    e.state,
                    [batches, ballots, e.voter_count],
                ),
                params: Params::of(&e.params),
                params_hex: HexBytes::of(&e.params_bytes),
                failure: dto::Failure::of(e.state),
                committee,
                key_set_digest: e.key_set_digest.as_ref().map(Hex32::of),
                log_head: sql::log_head(c, &eid, e.genesis)?.as_ref().map(Hex32::of),
                manifest_head: sql::manifest_head(c, &eid)?.as_ref().map(Hex32::of),
                quarantined_count: sql::quarantined_count(c, &eid)?,
                excluded_count: sql::excluded(c, &eid)?.map(|x| x.len() as u64),
                complaint_count: sql::complaint_count(c, &eid)?,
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
        (status = 404, description = "Election not found (4040)", body = ErrorBody),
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
    )
)]
async fn wardens(State(app): State<AppState>, RawQuery(q): RawQuery) -> Answer {
    let page = Query::parse(q.as_deref(), &["page", "limit"])?.page()?;
    let all = &app.registry.trusted;
    let pagination = page.of(all.len() as u64)?;
    let wardens = all
        .iter()
        .skip(usize::try_from(page.offset()).unwrap_or(usize::MAX))
        .take(usize::try_from(page.limit).unwrap_or(usize::MAX))
        .map(|(id, pk)| Warden {
            warden_id: Hex32::of(id),
            slh_pk: HexBytes::of(pk.as_bytes()),
            display_name: app.registry.names.get(id).cloned().unwrap_or_default(),
            connected: app.sessions.is_connected(id),
        })
        .collect();
    json(&WardensPage {
        wardens,
        pagination,
    })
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
        wardens,
        search,
        openapi_json
    ),
    components(schemas(ErrorBody))
)]
pub struct ApiDoc;
