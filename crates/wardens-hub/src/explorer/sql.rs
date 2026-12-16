//! The explorer's queries. Each selects only the columns its DTO needs (never a package,
//! proof, complaint or ciphertext blob) and runs inside the caller's read transaction.
use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::package::{HEADER_LEN, PackageLayout};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::Consistency;
use wardens_protocol::{Digest, ElectionId};

use super::dto::{
    AbstainEntry, BallotStatus, BallotsPage, Batch, BatchBallot, BatchDetail, BatchesPage,
    Complaint, ComplaintKind, ComplaintPackageStatus, ComplaintsPage, ConsistencyName, Decimal,
    ElectionSummary, ElectionsPage, Exclusion, ExclusionsPage, Failure, FreezeView, Hex32, HitKind,
    LoggedBallot, Partial, RejectedBallot, ResultView, SearchHit, StateCounts, StateName, Time,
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
/// (SPEC.md "Ballot order"), through the `(election_id, voter_id, nonce)` index.
const SUPERSEDED: &str = "EXISTS (SELECT 1 FROM log_packages o
    WHERE o.election_id = p.election_id AND o.voter_id = p.voter_id
    AND (o.cast_at, o.batch_no, o.position) > (p.cast_at, p.batch_no, p.position))";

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
        "SELECT p.position, p.pkg_digest, p.voter_id, p.cast_at, length(p.bytes), {SUPERSEDED}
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

/// What became of package `d`: logged (header, `cd_i` and flags, read with `substr`, never the
/// package whole), held, rejected (by whom, the proof's digest) or unknown.
pub fn ballot(c: &Connection, eid: &ElectionId, d: &Digest) -> Result<BallotStatus, ExplorerError> {
    let e = election(c, eid)?;
    let layout = PackageLayout::new(&e.params);
    let cds = (1..=e.params.nu)
        .map(|i| {
            let r = layout
                .cd_range(i)
                .ok_or_else(|| ExplorerError::internal("cd range"))?;
            Ok(format!(", substr(p.bytes, {}, 32)", r.start + 1))
        })
        .collect::<Result<String, ExplorerError>>()?;
    let sql = format!(
        "SELECT p.batch_no, p.position, p.voter_id, p.cast_at, length(p.bytes), {SUPERSEDED},
                substr(p.bytes, 1, {HEADER_LEN}){cds}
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
        _ => BallotStatus::Unknown,
    })
}

/// Indices of a per-warden table, in order.
fn indices(c: &Connection, table: &str, eid: &ElectionId) -> Result<Vec<u8>, ExplorerError> {
    let mut stmt = c.prepare_cached(&format!(
        "SELECT idx FROM {table} WHERE election_id = ?1 ORDER BY idx"
    ))?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, u8>(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The election's result, partials, abstains, exclusion set and (verified) freeze.
pub fn result(c: &Connection, eid: &ElectionId) -> Result<ResultView, ExplorerError> {
    let state = election_state(c, eid)?;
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
