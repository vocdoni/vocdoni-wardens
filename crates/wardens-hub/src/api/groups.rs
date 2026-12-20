//! The group routes (SPEC.md "Election groups"): a shard's manifest, a rerun amendment and a
//! signed result, each checked against the election this hub holds and written once; and the
//! reads of an election's and a group's objects.
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use tokio::sync::Semaphore;
use wardens_protocol::Digest;
use wardens_protocol::ElectionId;
use wardens_protocol::group::{
    AmendCause, EARLY_CLOSE_SLACK, GroupAmend, GroupError, GroupManifest, RULE_HASH, ShardRule,
    check_shard_params, open_amend, open_manifest, open_result, state_of_code,
};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{ErrorCode, GroupKind, GroupObjectsResponse, GroupPost, parse_hex32};

use super::{ApiErr, ApiResult, blocking, decode_body, err, not_found, ok, parse_id, read_body};
use crate::store::{self, GroupClaim, NewGroupObject};
use crate::{AppState, now_ms, now_secs};

/// Largest group POST: a 1,024-shard manifest with four 256-byte URLs per shard, an amendment
/// or result and two signatures, rounded up.
pub(super) const MAX_GROUP_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Hash-rule census checks (up to 10^6 hashes each) running at once, per process.
static CENSUS_CHECKS: Semaphore = Semaphore::const_new(2);
/// Longest wait for a census check seat before `Busy`.
const CENSUS_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// Signed results one election keeps; more would let anyone with the key grow the hub's rows.
pub(super) const MAX_RESULTS: usize = 8;

fn bad(e: GroupError) -> ApiErr {
    match e {
        GroupError::Signature(_) => err(ErrorCode::BadSignature, e.to_string()),
        e => err(ErrorCode::BadRequest, e.to_string()),
    }
}

/// What a post asks the hub to do, once its signatures and bindings are checked.
enum Role {
    /// The manifest of an original shard held here.
    Manifest { m: GroupManifest, index: u16 },
    /// An amendment whose rerun election is held here.
    Rerun { m: GroupManifest, a: GroupAmend },
    /// An amendment that replaces the election held here.
    Replaced { m: GroupManifest, a: GroupAmend },
    /// A signed result of a group whose manifest is held here.
    Result {
        m: GroupManifest,
        transcript: Digest,
    },
}

/// Decodes and checks the signatures of a post for election `eid` of `organizer_pk`, on the
/// blocking pool: the cheap refusals before anything is read from the store.
fn open_post(
    post: &GroupPost,
    eid: &ElectionId,
    organizer_pk: &[u8],
    urls: wardens_protocol::group::UrlPolicy,
) -> Result<Role, ApiErr> {
    let manifest = match post {
        GroupPost::Manifest(m) => m,
        GroupPost::Amend { manifest, .. } | GroupPost::Result { manifest, .. } => manifest,
    };
    let (m, digest) = open_manifest(manifest, urls).map_err(bad)?;
    if m.organizer_pk != organizer_pk {
        return Err(err(
            ErrorCode::BadRequest,
            "the group's organizer is not the election's",
        ));
    }
    match post {
        GroupPost::Manifest(_) => {
            let index = m.index_of(eid).ok_or_else(|| {
                err(
                    ErrorCode::BadRequest,
                    "the manifest does not list this election",
                )
            })?;
            Ok(Role::Manifest { m, index })
        }
        GroupPost::Amend { amend, .. } => {
            let a = open_amend(amend, &m, &digest, urls).map_err(bad)?;
            if a.election_id == *eid {
                Ok(Role::Rerun { m, a })
            } else if a.prev_election_id == *eid {
                Ok(Role::Replaced { m, a })
            } else {
                Err(err(
                    ErrorCode::BadRequest,
                    "the amendment names neither this election nor the one it replaces",
                ))
            }
        }
        GroupPost::Result { result, .. } => {
            let transcript = open_result(result, &m, &digest).map_err(bad)?;
            Ok(Role::Result { m, transcript })
        }
    }
}

/// The stored description's claim must be `(group, index, S, attempt)`.
fn check_claim(
    claim: Option<GroupClaim>,
    m: &GroupManifest,
    index: u16,
    attempt: u16,
) -> Result<(), ApiErr> {
    let want = GroupClaim {
        group_id: m.group_id,
        shard: index,
        shards: m.shard_count(),
        attempt,
    };
    match claim {
        Some(c) if c == want => Ok(()),
        Some(_) => Err(err(
            ErrorCode::BadRequest,
            "the stored v4 description names another group, shard, shard count or attempt",
        )),
        None => Err(err(
            ErrorCode::BadRequest,
            "no v4 description of this shard is stored: post it first",
        )),
    }
}

/// A census check seat, waited for at most [`CENSUS_WAIT`], else `Busy` (with `Retry-After`).
async fn census_seat() -> Result<tokio::sync::SemaphorePermit<'static>, ApiErr> {
    match tokio::time::timeout(CENSUS_WAIT, CENSUS_CHECKS.acquire()).await {
        Ok(s) => s.map_err(|e| err(ErrorCode::Internal, e.to_string())),
        Err(_) => Err(err(ErrorCode::Busy, "census checks are busy")),
    }
}

/// Hash rule: every census entry of the election must be of shard `index`. Up to 10^6 hashes,
/// on the blocking pool under [`CENSUS_CHECKS`].
async fn check_census(
    app: &AppState,
    eid: ElectionId,
    m: &GroupManifest,
    index: u16,
) -> Result<(), ApiErr> {
    if m.rule != RULE_HASH {
        return Ok(());
    }
    let _seat = census_seat().await?;
    let census = app.db.query(move |c| store::census_list(c, &eid)).await?;
    let rule = ShardRule::new(&m.organizer_pk, &m.group_nonce, m.shard_count());
    let fits = blocking(move || census.iter().all(|e| rule.of(&e.voter_id) == index)).await?;
    if !fits {
        return Err(err(ErrorCode::BadRequest, "census not of this shard"));
    }
    Ok(())
}

fn object(
    kind: GroupKind,
    m: &GroupManifest,
    obj: &wardens_protocol::group::SignedGroupObject,
) -> NewGroupObject {
    NewGroupObject {
        kind,
        reference: Vec::new(),
        group_id: m.group_id,
        shard: 0,
        attempt: 0,
        ends_at: None,
        subject: None,
        object: obj.clone(),
    }
}

fn manifest_row(m: &GroupManifest, index: u16, attempt: u16, post: &GroupPost) -> NewGroupObject {
    let manifest = match post {
        GroupPost::Manifest(m) => m,
        GroupPost::Amend { manifest, .. } | GroupPost::Result { manifest, .. } => manifest,
    };
    NewGroupObject {
        shard: index,
        attempt,
        ends_at: Some(m.end),
        ..object(GroupKind::Manifest, m, manifest)
    }
}

fn amend_row(m: &GroupManifest, a: &GroupAmend, post: &GroupPost) -> Option<NewGroupObject> {
    let GroupPost::Amend { amend, .. } = post else {
        return None;
    };
    Some(NewGroupObject {
        reference: a.attempt.to_le_bytes().to_vec(),
        shard: a.index,
        attempt: a.attempt,
        subject: Some(a.election_id),
        ..object(GroupKind::Amend, m, amend)
    })
}

/// `POST /v1/elections/{id}/group` (SPEC.md "Election groups"): signatures and cheap checks
/// first, then the store's claim and state, the census last; written once.
pub(super) async fn post_group(
    State(app): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let Some(stored) = app.db.query(move |c| store::load_election(c, &eid)).await? else {
        return Err(not_found());
    };
    let (bytes, _budget) = read_body(&app, &headers, body, MAX_GROUP_BODY_BYTES).await?;
    let post: GroupPost = decode_body(bytes).await?;
    let urls = wardens_protocol::group::UrlPolicy {
        loopback_http: app.config.group_loopback_http,
    };
    let pk = stored.params.organizer_pk.clone();
    let (post, role) = blocking(move || {
        let role = open_post(&post, &eid, &pk, urls);
        (post, role)
    })
    .await?;
    let params = stored.params;
    let rows = match role? {
        Role::Manifest { m, index } => {
            let row = manifest_row(&m, index, 0, &post);
            if let Some(held) = app
                .db
                .query(move |c| store::group_manifest(c, &eid))
                .await?
            {
                return if held.bytes == row.object.bytes {
                    ok(&())
                } else {
                    Err(err(
                        ErrorCode::Conflict,
                        "another manifest is stored for this election",
                    ))
                };
            }
            let entry_digest = m.shard(index).map(|s| s.params_digest).unwrap_or_default();
            check_shard_params(&m, index, &params, &entry_digest, true)
                .map_err(|f| err(ErrorCode::BadRequest, f.to_string()))?;
            let claim = app.db.query(move |c| store::group_claim(c, &eid)).await?;
            check_claim(claim, &m, index, 0)?;
            if now_secs() >= params.start {
                return Err(err(
                    ErrorCode::InvalidState,
                    "a manifest is refused from the shard's start",
                ));
            }
            check_census(&app, eid, &m, index).await?;
            // The census check may have waited: `start` may have passed meanwhile.
            if now_secs() >= params.start {
                return Err(err(
                    ErrorCode::InvalidState,
                    "a manifest is refused from the shard's start",
                ));
            }
            vec![row]
        }
        Role::Rerun { m, a } => {
            let rows: Vec<NewGroupObject> = [
                Some(manifest_row(&m, a.index, a.attempt, &post)),
                amend_row(&m, &a, &post),
            ]
            .into_iter()
            .flatten()
            .collect();
            if already_stored(&app, eid, &rows).await? {
                return ok(&());
            }
            check_shard_params(&m, a.index, &params, &a.params_digest, false)
                .map_err(|f| err(ErrorCode::BadRequest, f.to_string()))?;
            let claim = app.db.query(move |c| store::group_claim(c, &eid)).await?;
            check_claim(claim, &m, a.index, a.attempt)?;
            check_rerun_window(
                &params,
                &m,
                now_secs(),
                app.config.group_amend_lead.as_secs(),
            )?;
            check_census(&app, eid, &m, a.index).await?;
            if now_secs() >= params.start {
                return Err(err(
                    ErrorCode::InvalidState,
                    "a rerun is posted before its start",
                ));
            }
            rows
        }
        Role::Replaced { m, a } => {
            let rows: Vec<NewGroupObject> = amend_row(&m, &a, &post).into_iter().collect();
            if already_stored(&app, eid, &rows).await? {
                return ok(&());
            }
            check_replaced(&app, eid, &params, &m, &a).await?;
            rows
        }
        Role::Result { m, transcript } => {
            let held = app
                .db
                .query(move |c| store::group_manifest(c, &eid))
                .await?;
            let GroupPost::Result { manifest, result } = &post else {
                return Err(err(ErrorCode::Internal, "result post without a result"));
            };
            if held.as_ref().map(|h| &h.bytes) != Some(&manifest.bytes) {
                return Err(err(
                    ErrorCode::BadRequest,
                    "this election holds no manifest of this group",
                ));
            }
            let (held, t) = (
                app.db.query(move |c| store::group_objects(c, &eid)).await?,
                transcript,
            );
            let results: Vec<_> = held
                .iter()
                .filter(|o| o.kind == GroupKind::Result)
                .collect();
            let same = results
                .iter()
                .any(|o| o.object.bytes.get(64..) == Some(t.as_slice()));
            if !same && results.len() >= MAX_RESULTS {
                return Err(err(
                    ErrorCode::Conflict,
                    "this election holds the most signed results it keeps",
                ));
            }
            vec![NewGroupObject {
                reference: transcript.to_vec(),
                ..object(GroupKind::Result, &m, result)
            }]
        }
    };
    let now = now_ms();
    app.db
        .write(move |c| store::put_group_objects(c, &eid, &rows, now))
        .await?;
    ok(&())
}

/// Every row is stored with these bytes already: a repeated post answers 200 at any time.
async fn already_stored(
    app: &AppState,
    eid: ElectionId,
    rows: &[NewGroupObject],
) -> Result<bool, ApiErr> {
    let held = app.db.query(move |c| store::group_objects(c, &eid)).await?;
    Ok(rows.iter().all(|r| {
        held.iter()
            .any(|h| h.kind == r.kind && h.object.bytes == r.object.bytes)
    }))
}

/// A rerun is posted before its own `start`, at least `lead` seconds ahead of it, and ends no
/// earlier than the group (SPEC.md "Election groups").
fn check_rerun_window(
    params: &ElectionParams,
    m: &GroupManifest,
    now: u64,
    lead: u64,
) -> Result<(), ApiErr> {
    if now >= params.start || params.start < now.saturating_add(lead) {
        return Err(err(
            ErrorCode::InvalidState,
            format!("a rerun is posted at least {lead} s before its start"),
        ));
    }
    if params.end < m.end {
        return Err(err(
            ErrorCode::BadRequest,
            "a rerun ends before the group's end",
        ));
    }
    Ok(())
}

/// The election held here is the one the amendment replaces, at its index; it never finished
/// with its manifest (ruling R17) and its stored state fits the cause: the stated failure, past
/// `start` with no manifest, a stored close request before `end − 60 s`, or not finished.
async fn check_replaced(
    app: &AppState,
    eid: ElectionId,
    params: &ElectionParams,
    m: &GroupManifest,
    a: &GroupAmend,
) -> Result<(), ApiErr> {
    let (gid, index, prev) = (m.group_id, a.index, a.attempt - 1);
    let placed = if a.attempt == 1 {
        m.shard(a.index).is_some_and(|s| s.election_id == eid)
    } else {
        app.db
            .query(move |c| store::is_rerun(c, &eid, &gid, index, prev))
            .await?
    };
    if !placed {
        return Err(err(
            ErrorCode::BadRequest,
            "this election is not the shard's current attempt",
        ));
    }
    let (state, manifest, close) = app
        .db
        .query(move |c| {
            Ok((
                store::election_state(c, &eid)?,
                store::group_manifest(c, &eid)?,
                store::close_request(c, &eid)?,
            ))
        })
        .await?;
    let finished = state == Some(ElectionState::Finished);
    if finished && manifest.is_some() {
        return Err(err(
            ErrorCode::InvalidState,
            "a shard that finished with its manifest is never replaced",
        ));
    }
    let early_at = params.end.saturating_sub(EARLY_CLOSE_SLACK);
    let fits = match a.cause {
        AmendCause::Failed => {
            matches!(state, Some(ElectionState::Failed(_))) && state == state_of_code(a.prev_state)
        }
        AmendCause::NoManifest => now_secs() >= params.start && manifest.is_none(),
        AmendCause::ClosedEarly => close.is_some_and(|(_, c)| c.issued_at < early_at),
        AmendCause::Unavailable => !finished,
    };
    if !fits {
        return Err(err(
            ErrorCode::InvalidState,
            "the election's state does not fit the amendment's cause",
        ));
    }
    Ok(())
}

/// `GET /v1/elections/{id}/group`: the group objects stored under the election.
pub(super) async fn get_group(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eid = parse_id(&id)?;
    let objects = app
        .db
        .query(move |c| {
            if store::election_state(c, &eid)?.is_none() {
                return Ok(None);
            }
            Ok(Some(store::group_objects(c, &eid)?))
        })
        .await?
        .ok_or_else(not_found)?;
    ok(&GroupObjectsResponse { objects })
}

/// `GET /v1/groups/{groupId}`: every manifest and amendment this hub holds for the group, each
/// once; empty when it holds none.
pub(super) async fn get_groups(State(app): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let gid = parse_hex32(&id)
        .map_err(|_| err(ErrorCode::BadRequest, "group id must be 64 hex digits"))?;
    let objects = app
        .db
        .query(move |c| store::group_objects_of(c, &gid))
        .await?;
    ok(&GroupObjectsResponse { objects })
}

/// `NotFound` ("embargoed") while a shard's results wait for the later of its own `end` and
/// its manifest's: honest hubs publish no shard result before the group closes.
pub(super) async fn embargo(app: &AppState, eid: ElectionId) -> Result<(), ApiErr> {
    let ends = app
        .db
        .query(move |c| {
            let Some(group_end) = store::group_embargo_end(c, &eid)? else {
                return Ok(None);
            };
            let own = store::load_election(c, &eid)?.map_or(0, |e| e.params.end);
            Ok(Some(group_end.max(own)))
        })
        .await?;
    match ends {
        Some(end) if now_secs() < end => Err(err(
            ErrorCode::NotFound,
            "embargoed: a shard's result is served from the group's end",
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use axum::response::IntoResponse;

    use super::*;

    /// Gate G10: with both census seats taken, a census check waits `CENSUS_WAIT` and is then
    /// `Busy`, answered 503 with a `Retry-After`.
    #[tokio::test]
    async fn a_census_check_waits_five_seconds_for_a_seat_then_is_busy() {
        let held = CENSUS_CHECKS.acquire_many(2).await.unwrap();
        let t0 = tokio::time::Instant::now();
        let Err(e) = census_seat().await else {
            panic!("a seat while both are taken")
        };
        let waited = t0.elapsed();
        assert!(
            waited >= CENSUS_WAIT && waited < CENSUS_WAIT * 2,
            "{waited:?}"
        );
        assert_eq!(CENSUS_WAIT, std::time::Duration::from_secs(5));
        assert_eq!(e.0.code, ErrorCode::Busy);
        let resp = e.into_response();
        assert_eq!(resp.status().as_u16(), 503);
        assert!(resp.headers().contains_key(axum::http::header::RETRY_AFTER));
        drop(held);
        assert!(census_seat().await.is_ok(), "a seat once one is free");
    }
}
