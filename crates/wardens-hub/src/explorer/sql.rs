//! The explorer's queries. Each selects only the columns its DTO needs (never a package,
//! proof, complaint or ciphertext blob) and runs inside the caller's read transaction.
use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::package::{CD_LEN, CLOCK_SKEW, HEADER_LEN, PackageLayout};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::Consistency;
use wardens_protocol::{Digest, ElectionId};

use super::dto::{
    AbstainEntry, Activity, AmendCauseName, BallotStatus, BallotsPage, Batch, BatchBallot,
    BatchDetail, BatchesPage, Complaint, ComplaintKind, ComplaintPackageStatus, ComplaintsPage,
    ConsistencyName, Decimal, ElectionGroup, ElectionSummary, ElectionsPage, Exclusion,
    ExclusionsPage, Failure, FreezeView, GroupAmendView, GroupManifestView, GroupRule, GroupShard,
    GroupView, Hex32, HexBytes, HitKind, LoggedBallot, Partial, ProofSuite, QueuedBallot,
    RefusedBallot, RejectedBallot, ResultView, SearchHit, StateCounts, StateName, Time,
    TimelineStep, TimelineStepName,
};
use super::error::{Code, ExplorerError};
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
    /// Elections whose committee holds this warden.
    pub warden: Option<[u8; 32]>,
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
        if let Some(w) = &self.warden {
            terms.push(
                "election_id IN (SELECT election_id FROM election_wardens WHERE warden_id = ?)"
                    .to_string(),
            );
            values.push(w.to_vec().into());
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
        "SELECT params, state, voter_count,
           (SELECT title FROM election_metadata m WHERE m.election_id = elections.election_id)
         FROM elections {clause}
         ORDER BY created_at DESC, election_id ASC LIMIT ? OFFSET ?"
    ))?;
    let rows = stmt.query_map(params_from_iter(values.iter()), |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<String>>(3)?,
        ))
    })?;
    let mut elections = Vec::new();
    for row in rows {
        let (params, s, voters, title) = row?;
        let params = ElectionParams::decode_canonical(&params)?;
        let (batches, ballots) = log_counts(c, &params.election_id)?;
        elections.push(ElectionSummary::new(
            &params,
            state(&s)?,
            [batches, ballots, u64_of(voters)?],
            title,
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
    pub title: Option<String>,
    /// `created`, `closing` and `tallying` from the row; unix ms.
    pub times: [Option<i64>; 3],
    /// The purge ended: refusal and quarantine records are not kept (SPEC.md "Retention").
    pub purged: bool,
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
            "SELECT params, state, voter_count, key_set_digest, genesis,
               (SELECT title FROM election_metadata m WHERE m.election_id = e.election_id),
               created_at, closing_at, tallying_at, purged_at IS NOT NULL
             FROM elections e WHERE election_id = ?1",
        )?
        .query_row(params![eid.as_slice()], |r| {
            Ok((
                (
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<Vec<u8>>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                ),
                [r.get(6)?, r.get(7)?, r.get(8)?],
                r.get::<_, bool>(9)?,
            ))
        })
        .optional()?
        .ok_or_else(ExplorerError::election_not_found)?;
    let ((params_bytes, s, voters, key_set_digest, genesis, title), times, purged) = row;
    Ok(ElectionRow {
        params: ElectionParams::decode_canonical(&params_bytes)?,
        params_bytes,
        state: state(&s)?,
        voter_count: u64_of(voters)?,
        key_set_digest: opt_digest(key_set_digest)?,
        genesis: opt_digest(genesis)?,
        title,
        times,
        purged,
    })
}

/// The recorded steps in life order: `created`, `closing` and `tallying` from the election
/// row, `ready` and the end from `election_events`.
pub fn timeline(
    c: &Connection,
    eid: &ElectionId,
    times: [Option<i64>; 3],
) -> Result<Vec<TimelineStep>, ExplorerError> {
    let mut events = std::collections::HashMap::new();
    let mut stmt =
        c.prepare_cached("SELECT step, at FROM election_events WHERE election_id = ?1")?;
    for row in stmt.query_map(params![eid.as_slice()], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })? {
        let (step, at) = row?;
        events.insert(step, at);
    }
    let [created, closing, tallying] = times;
    let steps = [
        (TimelineStepName::Created, created),
        (TimelineStepName::Ready, events.get("ready").copied()),
        (TimelineStepName::Closing, closing),
        (TimelineStepName::Tallying, tallying),
        (TimelineStepName::Finished, events.get("finished").copied()),
        (TimelineStepName::Failed, events.get("failed").copied()),
    ];
    let mut out = Vec::new();
    for (step, at) in steps {
        if let Some(at) = at {
            out.push(TimelineStep {
                step,
                at: u64_of(at)?,
            });
        }
    }
    Ok(out)
}

/// The stored description bytes, or 4040 without the election and 4046 without a description.
pub fn metadata(c: &Connection, eid: &ElectionId) -> Result<Vec<u8>, ExplorerError> {
    require_election(c, eid)?;
    crate::store::metadata(c, eid)?.ok_or_else(|| {
        ExplorerError::new(Code::MetadataNotFound, "this election has no description")
    })
}

/// Logged packages of `eid` per bucket of `[start, min(now, end + skew)]`, by `cast_at`, through
/// the `(election_id, cast_at)` index.
pub fn activity(
    c: &Connection,
    eid: &ElectionId,
    buckets: u32,
    now: u64,
) -> Result<Activity, ExplorerError> {
    let e = election(c, eid)?;
    let from = e.params.start;
    let to = now.min(e.params.end.saturating_add(CLOCK_SKEW)).max(from);
    let span = to - from + 1;
    let bucket_seconds = span.div_ceil(u64::from(buckets)).max(1);
    let mut counts = vec![0u64; usize::try_from(buckets).unwrap_or(0)];
    let mut stmt = c.prepare_cached(
        "SELECT (cast_at - ?2) / ?3, count(*) FROM log_packages
         WHERE election_id = ?1 AND cast_at >= ?2 AND cast_at <= ?4 GROUP BY 1",
    )?;
    let rows = stmt.query_map(
        params![
            eid.as_slice(),
            i64_of(from),
            i64_of(bucket_seconds),
            i64_of(to)
        ],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
    )?;
    for row in rows {
        let (b, n) = row?;
        let slot = usize::try_from(b)
            .ok()
            .and_then(|b| counts.get_mut(b))
            .ok_or_else(|| ExplorerError::internal("activity bucket out of range"))?;
        *slot = u64_of(n)?;
    }
    Ok(Activity {
        from,
        to,
        bucket_seconds,
        counts,
    })
}

/// Per warden: committees it is on, and its stored session times `(connected_since,
/// last_seen)`, unix ms.
pub fn warden_stats(
    c: &Connection,
    id: &[u8; 32],
) -> Result<(u64, Option<i64>, Option<i64>), ExplorerError> {
    let count: i64 = c
        .prepare_cached("SELECT count(*) FROM election_wardens WHERE warden_id = ?1")?
        .query_row(params![id.as_slice()], |r| r.get(0))?;
    let seen: Option<(Option<i64>, i64)> = c
        .prepare_cached("SELECT connected_since, last_seen FROM warden_seen WHERE warden_id = ?1")?
        .query_row(params![id.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok((u64_of(count)?, seen.and_then(|s| s.0), seen.map(|s| s.1)))
}

/// Distinct voters minus those whose final package is in `excluded` (each voter has exactly one
/// final package).
pub fn counted_count(
    c: &Connection,
    eid: &ElectionId,
    voter_count: u64,
    excluded: &[Digest],
) -> Result<u64, ExplorerError> {
    let mut stmt = c.prepare_cached(&format!(
        "SELECT 1 FROM log_packages p WHERE p.election_id = ?1 AND p.pkg_digest = ?2
         AND NOT {SUPERSEDED}"
    ))?;
    let mut finals = 0u64;
    for d in excluded {
        if stmt.exists(params![eid.as_slice(), d.as_slice()])? {
            finals += 1;
        }
    }
    Ok(voter_count.saturating_sub(finals))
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

/// Ballot bodies stored and their bytes, in every election (one row per election).
pub fn body_totals(c: &Connection) -> Result<(u64, u64), ExplorerError> {
    let (rows, bytes): (i64, i64) = c
        .prepare_cached(
            "SELECT coalesce(sum(body_rows), 0), coalesce(sum(body_bytes), 0) FROM elections",
        )?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok((u64_of(rows)?, u64_of(bytes)?))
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

fn i64_of(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn batch_not_found() -> ExplorerError {
    ExplorerError::new(Code::BatchNotFound, "batch not found")
}

/// Acks in a custody certificate, from its first bytes: its postcard encoding starts with the
/// id, batch number, two digests, `k`, then the acks' count.
fn signer_count(prefix: &[u8]) -> Result<u32, ExplorerError> {
    type Head = ([u8; 32], u32, [u8; 32], [u8; 32], u32, u32);
    let (head, _) = postcard::take_from_bytes::<Head>(prefix)
        .map_err(|_| ExplorerError::internal("custody certificate prefix"))?;
    Ok(head.5)
}

/// Bytes of a certificate enough for [`signer_count`] (at most 111 are read).
const CERT_PREFIX: i64 = 128;

type BatchRow = (u32, Vec<u8>, Vec<u8>, u32, Vec<u8>);

fn batch_of(row: BatchRow, signer_count: u32) -> Result<Batch, ExplorerError> {
    let (batch_no, prev_head, d_b, k, log_head) = row;
    Ok(Batch {
        batch_no,
        prev_head: Hex32::of(&digest(prev_head)?),
        d_b: Hex32::of(&digest(d_b)?),
        k,
        log_head: Hex32::of(&digest(log_head)?),
        signer_count,
    })
}

/// One page of the log: batch numbers run from 0 without a gap, so a page is a key range.
pub fn batches(c: &Connection, eid: &ElectionId, page: Page) -> Result<BatchesPage, ExplorerError> {
    require_election(c, eid)?;
    let total: i64 = c
        .prepare_cached(
            "SELECT coalesce(max(batch_no) + 1, 0) FROM log_entries WHERE election_id = ?1",
        )?
        .query_row(params![eid.as_slice()], |r| r.get(0))?;
    let pagination = page.of(u64_of(total)?)?;
    let from = page.offset();
    let mut stmt = c.prepare_cached(
        "SELECT batch_no, prev_head, d_b, k, log_head, substr(cert, 1, ?4) FROM log_entries
         WHERE election_id = ?1 AND batch_no >= ?2 AND batch_no < ?3 ORDER BY batch_no",
    )?;
    let to = from + u64::from(page.limit);
    let rows = stmt.query_map(
        params![eid.as_slice(), i64_of(from), i64_of(to), CERT_PREFIX],
        |r| {
            Ok((
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?),
                r.get::<_, Vec<u8>>(5)?,
            ))
        },
    )?;
    let mut batches = Vec::new();
    for row in rows {
        let (row, cert): (BatchRow, _) = row?;
        batches.push(batch_of(row, signer_count(&cert)?)?);
    }
    Ok(BatchesPage {
        batches,
        pagination,
    })
}

/// One log entry with its certificate's signer indices; 4040 or 4041.
pub fn batch(c: &Connection, eid: &ElectionId, n: u32) -> Result<BatchDetail, ExplorerError> {
    require_election(c, eid)?;
    let (row, cert) = c
        .prepare_cached(
            "SELECT batch_no, prev_head, d_b, k, log_head, cert FROM log_entries
             WHERE election_id = ?1 AND batch_no = ?2",
        )?
        .query_row(params![eid.as_slice(), n], |r| {
            Ok((
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?),
                r.get::<_, Vec<u8>>(5)?,
            ))
        })
        .optional()?
        .ok_or_else(batch_not_found)?;
    let cert: CustodyCertificate = wardens_protocol::wire::decode(&cert)?;
    let signer_indices: Vec<u8> = cert.acks.iter().map(|a| a.index).collect();
    let count = u32::try_from(signer_indices.len()).unwrap_or(u32::MAX);
    Ok(BatchDetail {
        batch: batch_of(row, count)?,
        signer_indices,
    })
}

/// Another logged package of the same voter ranks higher by `(cast_at, batch_no, position)`
/// (SPEC.md "Ballot order"), through the `(election_id, voter_id, nonce)` index (the `+` keeps
/// SQLite off `log_packages_by_cast_at`).
pub(crate) const SUPERSEDED: &str = "EXISTS (SELECT 1 FROM log_packages o
    WHERE o.election_id = p.election_id AND o.voter_id = p.voter_id
    AND (+o.cast_at, o.batch_no, o.position) > (p.cast_at, p.batch_no, p.position))";

/// What the ballot flags need: the state and the exclusion set, read once per request.
pub struct Flags {
    finished: bool,
    excluded: Option<BTreeSet<Digest>>,
}

impl Flags {
    pub fn read(
        c: &Connection,
        eid: &ElectionId,
        state: ElectionState,
    ) -> Result<Flags, ExplorerError> {
        Ok(Flags {
            finished: state == ElectionState::Finished,
            excluded: excluded(c, eid)?.map(|x| x.into_iter().collect()),
        })
    }

    /// `(excluded, counted)` of a logged package.
    fn of(&self, d: &Digest, superseded: bool) -> (Option<bool>, Option<bool>) {
        let excluded = self.excluded.as_ref().map(|x| x.contains(d));
        let counted = self.finished.then(|| !superseded && excluded != Some(true));
        (excluded, counted)
    }
}

fn election_state(c: &Connection, eid: &ElectionId) -> Result<ElectionState, ExplorerError> {
    let s: String = c
        .prepare_cached("SELECT state FROM elections WHERE election_id = ?1")?
        .query_row(params![eid.as_slice()], |r| r.get(0))
        .optional()?
        .ok_or_else(ExplorerError::election_not_found)?;
    state(&s)
}

fn cast_time(v: i64) -> Result<Time, ExplorerError> {
    Ok(Time::of(u64_of(v)?))
}

/// One page of a batch's packages by position (contiguous from 0, so a key range).
pub fn ballots(
    c: &Connection,
    eid: &ElectionId,
    n: u32,
    page: Page,
) -> Result<BallotsPage, ExplorerError> {
    let flags = Flags::read(c, eid, election_state(c, eid)?)?;
    let k: u32 = c
        .prepare_cached("SELECT k FROM log_entries WHERE election_id = ?1 AND batch_no = ?2")?
        .query_row(params![eid.as_slice(), n], |r| r.get(0))
        .optional()?
        .ok_or_else(batch_not_found)?;
    let pagination = page.of(u64::from(k))?;
    let from = page.offset();
    let to = from + u64::from(page.limit);
    let mut stmt = c.prepare_cached(&format!(
        "SELECT p.position, p.pkg_digest, p.voter_id, p.cast_at,
                coalesce(p.pkg_len, length(p.bytes)), {SUPERSEDED}
         FROM log_packages p
         WHERE p.election_id = ?1 AND p.batch_no = ?2 AND p.position >= ?3 AND p.position < ?4
         ORDER BY p.position"
    ))?;
    let rows = stmt.query_map(params![eid.as_slice(), n, i64_of(from), i64_of(to)], |r| {
        Ok((
            r.get::<_, u32>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, bool>(5)?,
        ))
    })?;
    let mut ballots = Vec::new();
    for row in rows {
        let (position, d, voter, cast_at, size, superseded) = row?;
        let d = digest(d)?;
        let (excluded, counted) = flags.of(&d, superseded);
        ballots.push(BatchBallot {
            position,
            pkg_digest: Hex32::of(&d),
            voter_id: Hex32::of(&digest(voter)?),
            cast_at: cast_time(cast_at)?,
            size_bytes: u64_of(size)?,
            superseded,
            excluded,
            counted,
        });
    }
    Ok(BallotsPage {
        ballots,
        pagination,
    })
}

/// What became of package `d`: logged (header, `cd_i` and flags, read with `substr` of the
/// inline package or of the row's `head`, never a package whole), held, rejected (by whom, the
/// proof's digest) or unknown.
pub fn ballot(c: &Connection, eid: &ElectionId, d: &Digest) -> Result<BallotStatus, ExplorerError> {
    let e = election(c, eid)?;
    let layout = PackageLayout::new(&e.params);
    let cds = (1..=e.params.nu)
        .map(|i| {
            let r = layout
                .cd_range(i)
                .ok_or_else(|| ExplorerError::internal("cd range"))?;
            let at = HEADER_LEN + CD_LEN * usize::from(i - 1);
            Ok(format!(
                ", CASE WHEN p.body_id IS NULL THEN substr(p.bytes, {}, {CD_LEN})
                   ELSE substr(p.head, {}, {CD_LEN}) END",
                r.start + 1,
                at + 1
            ))
        })
        .collect::<Result<String, ExplorerError>>()?;
    let sql = format!(
        "SELECT p.batch_no, p.position, p.voter_id, p.cast_at,
                coalesce(p.pkg_len, length(p.bytes)), {SUPERSEDED},
                substr(coalesce(p.head, p.bytes), 1, {HEADER_LEN}){cds}
         FROM log_packages p WHERE p.election_id = ?1 AND p.pkg_digest = ?2"
    );
    let nu = usize::from(e.params.nu);
    let logged = c
        .prepare_cached(&sql)?
        .query_row(params![eid.as_slice(), d.as_slice()], |r| {
            let cds = (0..nu)
                .map(|i| r.get::<_, Vec<u8>>(7 + i))
                .collect::<Result<Vec<_>, _>>()?;
            Ok((
                (
                    r.get::<_, u32>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, bool>(5)?,
                ),
                r.get::<_, Vec<u8>>(6)?,
                cds,
            ))
        })
        .optional()?;
    if let Some(((batch_no, position, voter, cast_at, size, superseded), header, cds)) = logged {
        let (excluded, counted) = Flags::read(c, eid, e.state)?.of(d, superseded);
        let field = |r: std::ops::Range<usize>| {
            header
                .get(r)
                .ok_or_else(|| ExplorerError::internal("stored package header"))
        };
        let version = *field(0..1)?
            .first()
            .ok_or_else(|| ExplorerError::internal("stored package header"))?;
        let nonce = digest(field(65..97)?.to_vec())?;
        let weight = u64::from_le_bytes(
            field(97..105)?
                .try_into()
                .map_err(|_| ExplorerError::internal("stored package weight"))?,
        );
        return Ok(BallotStatus::Logged(LoggedBallot {
            batch_no,
            position,
            voter_id: Hex32::of(&digest(voter)?),
            cast_at: cast_time(cast_at)?,
            size_bytes: u64_of(size)?,
            version,
            nonce: Hex32::of(&nonce),
            weight: Decimal::of(weight),
            cds: cds
                .into_iter()
                .map(|cd| Ok(Hex32::of(&digest(cd)?)))
                .collect::<Result<_, ExplorerError>>()?,
            superseded,
            excluded,
            counted,
        }));
    }
    let held: Option<(String, Option<u8>)> = c
        .prepare_cached(
            "SELECT state, rejected_by FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2",
        )?
        .query_row(params![eid.as_slice(), d.as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    Ok(match held {
        Some((s, _)) if s == "held" => BallotStatus::Quarantined,
        Some((s, Some(index))) if s == "rejected" => {
            let proof: Option<Vec<u8>> = c
                .prepare_cached(
                    "SELECT proof_digest FROM complaints
                     WHERE election_id = ?1 AND idx = ?2 AND pkg_digest = ?3",
                )?
                .query_row(params![eid.as_slice(), index, d.as_slice()], |r| r.get(0))
                .optional()?;
            BallotStatus::Rejected(RejectedBallot {
                rejected_by: index,
                complaint_proof_digest: opt_digest(proof)?.as_ref().map(Hex32::of),
            })
        }
        _ => queue_status(c, eid, d)?,
    })
}

/// A package's place in the ingest queue, or its refusal out of it, else `Unknown`: counts and
/// times only, never the queued row's bytes.
fn queue_status(
    c: &Connection,
    eid: &ElectionId,
    d: &Digest,
) -> Result<BallotStatus, ExplorerError> {
    let queued: Option<(i64, i64, i64)> = c
        .prepare_cached(
            "SELECT q.seq, q.received_at, e.queue_head FROM ingest_queue q
             JOIN elections e ON e.election_id = q.election_id
             WHERE q.election_id = ?1 AND q.pkg_digest = ?2",
        )?
        .query_row(params![eid.as_slice(), d.as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    if let Some((seq, at, head)) = queued {
        return Ok(BallotStatus::Queued(QueuedBallot {
            position: u64::try_from(seq.saturating_sub(head)).unwrap_or(0),
            since: Time::of(u64::try_from(at / 1000).unwrap_or(0)),
        }));
    }
    let refused: Option<(Vec<u8>, i64)> = c
        .prepare_cached(
            "SELECT code, at FROM ingest_refused WHERE election_id = ?1 AND pkg_digest = ?2",
        )?
        .query_row(params![eid.as_slice(), d.as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((code, at)) = refused else {
        return Ok(BallotStatus::Unknown);
    };
    let error: wardens_protocol::wire::AdmissionError = wardens_protocol::wire::decode(&code)
        .map_err(|_| ExplorerError::internal("refusal code"))?;
    let reason = match serde_json::to_value(error) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(serde_json::Value::Object(m)) => m.keys().next().cloned().unwrap_or_default(),
        _ => return Err(ExplorerError::internal("refusal name")),
    };
    Ok(BallotStatus::Refused(RefusedBallot {
        reason,
        at: Time::of(u64::try_from(at / 1000).unwrap_or(0)),
    }))
}

/// Rows in the election's ingest queue and the `received_at` (unix ms) of the oldest.
pub fn queue_counts(c: &Connection, eid: &ElectionId) -> Result<(u64, Option<i64>), ExplorerError> {
    let rows: i64 = c
        .prepare_cached("SELECT queued_rows FROM elections WHERE election_id = ?1")?
        .query_row(params![eid.as_slice()], |r| r.get(0))?;
    let oldest: Option<i64> = c
        .prepare_cached(
            "SELECT received_at FROM ingest_queue WHERE election_id = ?1 ORDER BY seq LIMIT 1",
        )?
        .query_row(params![eid.as_slice()], |r| r.get(0))
        .optional()?;
    Ok((u64::try_from(rows).unwrap_or(0), oldest))
}

/// Indices of a per-warden table, in order.
fn indices(c: &Connection, table: &str, eid: &ElectionId) -> Result<Vec<u8>, ExplorerError> {
    let mut stmt = c.prepare_cached(&format!(
        "SELECT idx FROM {table} WHERE election_id = ?1 ORDER BY idx"
    ))?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, u8>(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The proof suite named by the election's stored policy, which its signed params bind.
pub fn proof_suite(
    c: &Connection,
    eid: &ElectionId,
    params: &ElectionParams,
) -> Result<Option<ProofSuite>, ExplorerError> {
    let Some(bytes) = crate::store::stored_policy(c, eid)? else {
        return Ok(None);
    };
    Ok(wardens_ballot::validator::policy_of(params, &bytes)
        .ok()
        .map(|p| {
            let suite = p.suite();
            ProofSuite {
                suite: format!("{:02x}{:02x}", suite[0], suite[1]),
                legacy: suite != wardens_ballot::params::PROOF_SUITE,
            }
        }))
}

/// The election's result, partials, abstains, exclusion set and (verified) freeze.
pub fn result(c: &Connection, eid: &ElectionId) -> Result<ResultView, ExplorerError> {
    let state = election_state(c, eid)?;
    if let Some(group_end) = crate::store::group_embargo_end(c, eid)? {
        let own = crate::store::load_election(c, eid)?.map_or(0, |e| e.params.end);
        if crate::now_secs() < group_end.max(own) {
            return Err(ExplorerError::new(
                Code::ResultEmbargoed,
                "embargoed: a shard's result is served from the group's end",
            ));
        }
    }
    let voter_count: i64 = c
        .prepare_cached("SELECT voter_count FROM elections WHERE election_id = ?1")?
        .query_row(params![eid.as_slice()], |r| r.get(0))?;
    let result = crate::store::stored_result(c, eid)?;
    let set = crate::store::stored_exclusion_set(c, eid)?;
    let freeze = match crate::store::stored_freeze(c, eid)? {
        Some(f) => {
            let certified = c
                .prepare_cached(
                    "SELECT 1 FROM freezes WHERE election_id = ?1 AND certificate IS NOT NULL",
                )?
                .exists(params![eid.as_slice()])?;
            Some(FreezeView {
                counted_set_digest: Hex32::of(&f.counted_set_digest),
                sums_digest: Hex32::of(&f.sums_digest),
                ready_indices: crate::store::frozen_ready_indices(c, eid)?,
                ack_indices: indices(c, "freeze_acks", eid)?,
                certified,
                proofs_root: f.proofs_root.as_ref().map(Hex32::of),
            })
        }
        None => None,
    };
    Ok(ResultView {
        state: StateName::of(state),
        failure: Failure::of(state),
        tally: result
            .as_ref()
            .map(|r| r.tally.iter().copied().map(Decimal::of).collect()),
        consistency: result.as_ref().map(|r| match r.consistency {
            Consistency::Consistent => ConsistencyName::Consistent,
            Consistency::NoCrossCheck => ConsistencyName::NoCrossCheck,
        }),
        partials: crate::store::partials(c, eid)?
            .into_iter()
            .map(|p| Partial {
                index: p.index,
                sums: p.sums.into_iter().map(Decimal::of).collect(),
                counted_set_digest: Hex32::of(&p.counted_set_digest),
            })
            .collect(),
        abstains: indices(c, "abstains", eid)?
            .into_iter()
            .map(|index| AbstainEntry { index })
            .collect(),
        excluded_count: set.as_ref().map(|s| s.excluded.len() as u64),
        counted_count: set
            .as_ref()
            .map(|s| counted_count(c, eid, u64_of(voter_count)?, &s.excluded))
            .transpose()?,
        exclusion_digest: set.as_ref().map(|s| Hex32::of(&s.exclusion_digest)),
        freeze,
    })
}

/// One page of the exclusion set (sorted digests); empty before the set exists.
pub fn exclusions(
    c: &Connection,
    eid: &ElectionId,
    page: Page,
) -> Result<ExclusionsPage, ExplorerError> {
    require_election(c, eid)?;
    let all = excluded(c, eid)?.unwrap_or_default();
    let pagination = page.of(all.len() as u64)?;
    let exclusions = all
        .iter()
        .skip(usize::try_from(page.offset()).unwrap_or(usize::MAX))
        .take(usize::try_from(page.limit).unwrap_or(usize::MAX))
        .map(|d| Exclusion {
            pkg_digest: Hex32::of(d),
        })
        .collect();
    Ok(ExclusionsPage {
        exclusions,
        pagination,
    })
}

/// One page of the complaints against logged packages, by index then package digest; the
/// kind is the proof blob's first byte, the only byte of it read.
pub fn complaints(
    c: &Connection,
    eid: &ElectionId,
    page: Page,
) -> Result<ComplaintsPage, ExplorerError> {
    let flags = Flags::read(c, eid, election_state(c, eid)?)?;
    let pagination = page.of(complaint_count(c, eid)?)?;
    let mut stmt = c.prepare_cached(
        "SELECT c.idx, c.pkg_digest, c.proof_digest, substr(c.proof, 1, 1)
         FROM complaints c JOIN log_packages p
           ON p.election_id = c.election_id AND p.pkg_digest = c.pkg_digest
         WHERE c.election_id = ?1 ORDER BY c.idx, c.pkg_digest LIMIT ?2 OFFSET ?3",
    )?;
    let rows = stmt.query_map(
        params![eid.as_slice(), page.limit, i64_of(page.offset())],
        |r| {
            Ok((
                r.get::<_, u8>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        },
    )?;
    let mut complaints = Vec::new();
    for row in rows {
        let (index, d, proof_digest, tag) = row?;
        let d = digest(d)?;
        let kind = match tag.as_slice() {
            [wardens_protocol::complaint::BLOB_SEED] => ComplaintKind::Seed,
            [wardens_protocol::complaint::BLOB_MALFORMED] => ComplaintKind::Malformed,
            _ => return Err(ExplorerError::internal("stored complaint tag")),
        };
        let excluded = flags.excluded.as_ref().is_some_and(|x| x.contains(&d));
        complaints.push(Complaint {
            index,
            pkg_digest: Hex32::of(&d),
            proof_digest: Hex32::of(&digest(proof_digest)?),
            kind,
            package_status: if excluded {
                ComplaintPackageStatus::Excluded
            } else {
                ComplaintPackageStatus::Logged
            },
        });
    }
    Ok(ComplaintsPage {
        complaints,
        pagination,
    })
}

/// The group an election's description claims, with the manifest this hub stored for it.
pub fn election_group(
    c: &Connection,
    eid: &ElectionId,
) -> Result<Option<ElectionGroup>, ExplorerError> {
    let Some(claim) = crate::store::group_claim(c, eid)? else {
        return Ok(None);
    };
    let manifest = crate::store::group_manifest(c, eid)?;
    Ok(Some(ElectionGroup {
        group_id: Hex32::of(&claim.group_id),
        shard: claim.shard,
        shards: claim.shards,
        attempt: claim.attempt,
        manifest_digest: manifest
            .as_ref()
            .map(|m| Hex32::of(&wardens_protocol::group::manifest_digest(&m.bytes))),
        published: manifest.is_some(),
    }))
}

/// Every manifest and amendment this hub holds for group `gid`, with the state of each listed
/// election it holds. The hub checked each when it stored it; readers check them again.
pub fn group(c: &Connection, gid: &Digest) -> Result<GroupView, ExplorerError> {
    use wardens_protocol::group::{AmendCause, GroupAmend, GroupManifest, RULE_HASH, UrlPolicy};
    use wardens_protocol::wire::GroupKind;
    let objects = crate::store::group_objects_of(c, gid)?;
    if objects.is_empty() {
        return Err(ExplorerError::new(
            Code::GroupNotFound,
            "this hub holds no manifest or amendment of this group",
        ));
    }
    // What the hub stored passed its own URL policy; reading it back takes any.
    let urls = UrlPolicy {
        loopback_http: true,
    };
    let mut view = GroupView {
        group_id: Hex32::of(gid),
        manifests: Vec::new(),
        amendments: Vec::new(),
    };
    for o in objects {
        let (bytes, sig) = (&o.object.bytes, &o.object.sig);
        match o.kind {
            GroupKind::Manifest => {
                let m = GroupManifest::decode(bytes, urls).map_err(ExplorerError::internal)?;
                let mut shards = Vec::with_capacity(m.shards.len());
                for (index, s) in (0u16..).zip(&m.shards) {
                    let state = crate::store::election_state(c, &s.election_id)?;
                    shards.push(GroupShard {
                        index,
                        election_id: Hex32::of(&s.election_id),
                        census_root: Hex32::of(&s.census_root),
                        census_size: s.size,
                        params_digest: Hex32::of(&s.params_digest),
                        urls: s.urls.clone(),
                        state: state.map(StateName::of),
                    });
                }
                view.manifests.push(GroupManifestView {
                    manifest_digest: Hex32::of(&wardens_protocol::group::manifest_digest(bytes)),
                    start: Time::of(m.start),
                    end: Time::of(m.end),
                    rule: if m.rule == RULE_HASH {
                        GroupRule::Hash
                    } else {
                        GroupRule::District
                    },
                    roll_size: m.roll_size(),
                    shards,
                    manifest_hex: HexBytes::of(bytes),
                    signature_hex: HexBytes::of(sig),
                });
            }
            GroupKind::Amend => {
                let a = GroupAmend::decode(bytes, urls).map_err(ExplorerError::internal)?;
                view.amendments.push(GroupAmendView {
                    manifest_digest: Hex32::of(&a.manifest_digest),
                    index: a.index,
                    attempt: a.attempt,
                    prev_election_id: Hex32::of(&a.prev_election_id),
                    cause: match a.cause {
                        AmendCause::Failed => AmendCauseName::Failed,
                        AmendCause::NoManifest => AmendCauseName::NoManifest,
                        AmendCause::ClosedEarly => AmendCauseName::ClosedEarly,
                        AmendCause::Unavailable => AmendCauseName::Unavailable,
                    },
                    election_id: Hex32::of(&a.election_id),
                    urls: a.urls,
                    amend_hex: HexBytes::of(bytes),
                    signature_hex: HexBytes::of(sig),
                });
            }
            GroupKind::Result => {}
        }
    }
    Ok(view)
}

#[cfg(test)]
mod tests {
    /// `SUPERSEDED` runs per listed ballot: it must search by voter, not by `cast_at`.
    #[test]
    fn superseded_uses_the_voter_index() {
        let dir = std::env::temp_dir().join(format!("wardens-hub-plan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let conn = crate::store::open(&dir.join("hub.db")).unwrap();
        let sql = format!(
            "EXPLAIN QUERY PLAN SELECT 1 FROM log_packages p WHERE p.election_id = ?1 AND {}",
            super::SUPERSEDED
        );
        let plan: Vec<String> = conn
            .prepare(&sql)
            .unwrap()
            .query_map([[7u8; 32].as_slice()], |r| r.get(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let _ = std::fs::remove_dir_all(&dir);
        let inner: Vec<_> = plan.iter().filter(|p| p.contains(" o ")).collect();
        assert!(inner.iter().any(|p| p.contains("voter_id=?")), "{plan:?}");
        assert!(
            !inner.iter().any(|p| p.contains("log_packages_by_cast_at")),
            "{plan:?}"
        );
    }
}
