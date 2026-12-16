//! The explorer's queries. Each selects only the columns its DTO needs (never a package,
//! proof, complaint or ciphertext blob) and runs inside the caller's read transaction.
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::{Digest, ElectionId};

use super::dto::{
    ElectionSummary, ElectionsPage, Hex32, HitKind, SearchHit, StateCounts, StateName,
};
use super::error::ExplorerError;
use super::input::Page;

fn state(s: &str) -> Result<ElectionState, ExplorerError> {
    ElectionState::from_db_str(s).ok_or_else(|| ExplorerError::internal("unknown stored state"))
}

fn u64_of(v: i64) -> Result<u64, ExplorerError> {
    u64::try_from(v).map_err(|_| ExplorerError::internal("negative count"))
}

/// Elections per state, through the `elections_by_state` index.
pub fn state_counts(c: &Connection) -> Result<StateCounts, ExplorerError> {
    let mut stmt = c.prepare_cached("SELECT state, count(*) FROM elections GROUP BY state")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut out = StateCounts::default();
    for row in rows {
        let (s, n) = row?;
        out.add(StateName::of(state(&s)?), u64_of(n)?);
    }
    Ok(out)
}

/// `(batch_count, ballot_count)` of an election: batch numbers run from 0 without a gap, so the
/// count is the last one plus one; ballots are `SUM(k)`.
pub fn log_counts(c: &Connection, eid: &ElectionId) -> Result<(u64, u64), ExplorerError> {
    let (batches, ballots): (i64, i64) = c
        .prepare_cached(
            "SELECT coalesce(max(batch_no) + 1, 0), coalesce(sum(k), 0)
             FROM log_entries WHERE election_id = ?1",
        )?
        .query_row(params![eid.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok((u64_of(batches)?, u64_of(ballots)?))
}

/// List filters of `GET /elections`.
pub struct ElectionFilter {
    pub state: Option<StateName>,
    pub organizer: Option<Vec<u8>>,
}

impl ElectionFilter {
    /// The `WHERE` clause and its values.
    fn clause(&self) -> (String, Vec<rusqlite::types::Value>) {
        let mut terms = Vec::new();
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(s) = self.state {
            let marks = vec!["?"; s.db_states().len()].join(", ");
            terms.push(format!("state IN ({marks})"));
            values.extend(s.db_states().iter().map(|v| v.to_string().into()));
        }
        if let Some(pk) = &self.organizer {
            terms.push("organizer_pk = ?".to_string());
            values.push(pk.clone().into());
        }
        let clause = if terms.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", terms.join(" AND "))
        };
        (clause, values)
    }
}

/// One page of elections, newest first (`created_at` only orders, it is never served).
pub fn elections(
    c: &Connection,
    filter: &ElectionFilter,
    page: Page,
) -> Result<ElectionsPage, ExplorerError> {
    let (clause, values) = filter.clause();
    let total: i64 = c.query_row(
        &format!("SELECT count(*) FROM elections {clause}"),
        params_from_iter(values.iter()),
        |r| r.get(0),
    )?;
    let pagination = page.of(u64_of(total)?)?;
    let mut values = values;
    values.push(i64::from(page.limit).into());
    values.push(i64::try_from(page.offset()).unwrap_or(i64::MAX).into());
    let mut stmt = c.prepare(&format!(
        "SELECT params, state, voter_count FROM elections {clause}
         ORDER BY created_at DESC, election_id ASC LIMIT ? OFFSET ?"
    ))?;
    let rows = stmt.query_map(params_from_iter(values.iter()), |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let mut elections = Vec::new();
    for row in rows {
        let (params, s, voters) = row?;
        let params = ElectionParams::decode_canonical(&params)?;
        let (batches, ballots) = log_counts(c, &params.election_id)?;
        elections.push(ElectionSummary::new(
            &params,
            state(&s)?,
            [batches, ballots, u64_of(voters)?],
        ));
    }
    Ok(ElectionsPage {
        elections,
        pagination,
    })
}

/// What the election detail reads from `elections`.
pub struct ElectionRow {
    pub params: ElectionParams,
    pub params_bytes: Vec<u8>,
    pub state: ElectionState,
    pub voter_count: u64,
    pub key_set_digest: Option<Digest>,
    pub genesis: Option<Digest>,
}

fn digest(v: Vec<u8>) -> Result<Digest, ExplorerError> {
    Digest::try_from(v.as_slice()).map_err(|_| ExplorerError::internal("stored digest length"))
}

fn opt_digest(v: Option<Vec<u8>>) -> Result<Option<Digest>, ExplorerError> {
    v.map(digest).transpose()
}

/// The election's row, or 4040.
pub fn election(c: &Connection, eid: &ElectionId) -> Result<ElectionRow, ExplorerError> {
    let row = c
        .prepare_cached(
            "SELECT params, state, voter_count, key_set_digest, genesis FROM elections
             WHERE election_id = ?1",
        )?
        .query_row(params![eid.as_slice()], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<Vec<u8>>>(3)?,
                r.get::<_, Option<Vec<u8>>>(4)?,
            ))
        })
        .optional()?
        .ok_or_else(ExplorerError::election_not_found)?;
    let (params_bytes, s, voters, key_set_digest, genesis) = row;
    Ok(ElectionRow {
        params: ElectionParams::decode_canonical(&params_bytes)?,
        params_bytes,
        state: state(&s)?,
        voter_count: u64_of(voters)?,
        key_set_digest: opt_digest(key_set_digest)?,
        genesis: opt_digest(genesis)?,
    })
}

/// 4040 unless the election exists.
pub fn require_election(c: &Connection, eid: &ElectionId) -> Result<(), ExplorerError> {
    let found = c
        .prepare_cached("SELECT 1 FROM elections WHERE election_id = ?1")?
        .exists(params![eid.as_slice()])?;
    found
        .then_some(())
        .ok_or_else(ExplorerError::election_not_found)
}

/// The head of the last batch, or `genesis` before any.
pub fn log_head(
    c: &Connection,
    eid: &ElectionId,
    genesis: Option<Digest>,
) -> Result<Option<Digest>, ExplorerError> {
    let last: Option<Vec<u8>> = c
        .prepare_cached(
            "SELECT log_head FROM log_entries WHERE election_id = ?1
             ORDER BY batch_no DESC LIMIT 1",
        )?
        .query_row(params![eid.as_slice()], |r| r.get(0))
        .optional()?;
    Ok(opt_digest(last)?.or(genesis))
}

/// The stored manifest's head (the manifest row is small: id, count, head).
pub fn manifest_head(c: &Connection, eid: &ElectionId) -> Result<Option<Digest>, ExplorerError> {
    Ok(crate::store::stored_manifest(c, eid)?.map(|m| m.manifest_head))
}

/// Packages held in quarantine now (`quarantine_held` index).
pub fn quarantined_count(c: &Connection, eid: &ElectionId) -> Result<u64, ExplorerError> {
    let n: i64 = c
        .prepare_cached(
            "SELECT count(*) FROM quarantine WHERE election_id = ?1 AND state = 'held'",
        )?
        .query_row(params![eid.as_slice()], |r| r.get(0))?;
    u64_of(n)
}

/// Complaints whose package is logged: complaints of quarantine-only packages stay private.
pub fn complaint_count(c: &Connection, eid: &ElectionId) -> Result<u64, ExplorerError> {
    let n: i64 = c
        .prepare_cached(
            "SELECT count(*) FROM complaints c JOIN log_packages p
               ON p.election_id = c.election_id AND p.pkg_digest = c.pkg_digest
             WHERE c.election_id = ?1",
        )?
        .query_row(params![eid.as_slice()], |r| r.get(0))?;
    u64_of(n)
}

/// The stored exclusion set's digests (decoded once per request), `None` before it exists.
pub fn excluded(c: &Connection, eid: &ElectionId) -> Result<Option<Vec<Digest>>, ExplorerError> {
    Ok(crate::store::stored_exclusion_set(c, eid)?.map(|s| s.excluded))
}

/// A package this election logged, holds, or rejected; dropped tombstones are unknown.
pub fn package_known(c: &Connection, eid: &ElectionId, d: &Digest) -> Result<bool, ExplorerError> {
    let logged = c
        .prepare_cached("SELECT 1 FROM log_packages WHERE election_id = ?1 AND pkg_digest = ?2")?
        .exists(params![eid.as_slice(), d.as_slice()])?;
    let held = c
        .prepare_cached(
            "SELECT 1 FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2
             AND state IN ('held', 'rejected')",
        )?
        .exists(params![eid.as_slice(), d.as_slice()])?;
    Ok(logged || held)
}

/// `GET /search`: the election if it exists, then the package if it is known to it.
pub fn search(
    c: &Connection,
    eid: &ElectionId,
    d: Option<&Digest>,
) -> Result<Vec<SearchHit>, ExplorerError> {
    if require_election(c, eid).is_err() {
        return Ok(Vec::new());
    }
    let mut hits = vec![SearchHit {
        kind: HitKind::Election,
        election_id: Hex32::of(eid),
        pkg_digest: None,
    }];
    if let Some(d) = d
        && package_known(c, eid, d)?
    {
        hits.push(SearchHit {
            kind: HitKind::Ballot,
            election_id: Hex32::of(eid),
            pkg_digest: Some(Hex32::of(d)),
        });
    }
    Ok(hits)
}
