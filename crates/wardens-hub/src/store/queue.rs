//! The ingest queue (SPEC.md "Ingest queue"): envelopes that passed admission wait here, in
//! arrival order per election, until the election worker offers them. A row references the
//! body holding its public form; its ciphertexts are in `cts` like a logged or held package's.
use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use wardens_protocol::package::{BallotEnvelope, pkg_digest};
use wardens_protocol::wire::{
    AdmissionError, PackageStatus, SubmitOutcome, encode, envelope_bytes, public_envelope_bytes,
};
use wardens_protocol::{Digest, ElectionId, VoterId};

use super::writer_jobs::{phase, phase_cpu};
use super::{
    HubStoreError, behind, body_at, body_cts, corrupt, d32, head_of, held_cast_at, in_quarantine,
    insert_body_row, insert_cts, load_envelope, logged_cast_at, nonce_in_quarantine,
    rejected_count, stored_cast_at, voter_slots,
};
use crate::bodies::{BodyStore, FileBodies, LinkedGroup, Staged, StagedJob};

/// What schema 18 adds to 17: the queue, its refusal records and four `elections` columns. A new
/// file and a migrated one both run it; `downgrade_to_17` undoes it.
pub const HUB_SCHEMA_18: &str = r#"
-- Per election: the next queue seq, the lowest seq still queued (`next_seq` when none), and
-- the rows and `bytes` queued, kept by the triggers below.
ALTER TABLE elections ADD COLUMN next_seq INTEGER NOT NULL DEFAULT 0 CHECK (next_seq >= 0);
ALTER TABLE elections ADD COLUMN queue_head INTEGER NOT NULL DEFAULT 0 CHECK (queue_head >= 0);
ALTER TABLE elections ADD COLUMN queued_rows INTEGER NOT NULL DEFAULT 0 CHECK (queued_rows >= 0);
ALTER TABLE elections ADD COLUMN queued_bytes INTEGER NOT NULL DEFAULT 0 CHECK (queued_bytes >= 0);

-- Admitted envelopes waiting for custody, public form only (SPEC.md "Ingest queue"). `state`
-- 'offered' rows are the batch being offered, at `batch_pos`.
CREATE TABLE IF NOT EXISTS ingest_queue (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    seq         INTEGER NOT NULL CHECK (seq >= 0),
    pkg_digest  BLOB NOT NULL CHECK (length(pkg_digest) = 32),
    voter_id    BLOB NOT NULL,
    nonce       BLOB NOT NULL,
    cast_at     INTEGER NOT NULL,                 -- the header's voter-signed cast_at
    received_at INTEGER NOT NULL,                 -- unix ms
    bytes       INTEGER NOT NULL CHECK (bytes > 0), -- envelope_bytes of the public form
    state       TEXT NOT NULL CHECK (state IN ('queued', 'offered')),
    batch_pos   INTEGER CHECK ((state = 'queued') = (batch_pos IS NULL)),
    package     BLOB NOT NULL,
    voter_pk    BLOB NOT NULL,
    voter_sig   BLOB NOT NULL,
    csp_sig     BLOB,
    proof       BLOB,
    PRIMARY KEY (election_id, seq),
    UNIQUE (election_id, pkg_digest),
    UNIQUE (election_id, voter_id, nonce)
) STRICT;
CREATE INDEX IF NOT EXISTS ingest_queue_by_state ON ingest_queue(election_id, state, seq);
CREATE INDEX IF NOT EXISTS ingest_queue_by_voter ON ingest_queue(election_id, voter_id, cast_at);

-- Why a queued envelope left the queue without being logged; no secret.
CREATE TABLE IF NOT EXISTS ingest_refused (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    pkg_digest  BLOB NOT NULL,
    code        BLOB NOT NULL,                    -- postcard AdmissionError
    at          INTEGER NOT NULL,                 -- unix ms
    PRIMARY KEY (election_id, pkg_digest)
) STRICT, WITHOUT ROWID;

-- Only an election that takes ballots queues one; its terminal state empties the queue.
CREATE TRIGGER IF NOT EXISTS ingest_queue_open_only BEFORE INSERT ON ingest_queue
WHEN NOT EXISTS (SELECT 1 FROM elections WHERE election_id = NEW.election_id
    AND state = 'ready' AND close_requested_at IS NULL)
BEGIN SELECT RAISE(ABORT, 'the election takes no ballot'); END;
CREATE TRIGGER IF NOT EXISTS ingest_queue_gone_when_terminal AFTER UPDATE OF state ON elections
WHEN NEW.state IN ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent')
BEGIN DELETE FROM ingest_queue WHERE election_id = NEW.election_id; END;
-- A row only changes state and position; everything else is written once.
CREATE TRIGGER IF NOT EXISTS ingest_queue_written_once BEFORE UPDATE OF election_id, seq,
    pkg_digest, voter_id, nonce, cast_at, received_at, bytes, package, voter_pk, voter_sig,
    csp_sig, proof ON ingest_queue
BEGIN SELECT RAISE(ABORT, 'a queued envelope is written once'); END;
CREATE TRIGGER IF NOT EXISTS ingest_queue_counted AFTER INSERT ON ingest_queue
BEGIN
    UPDATE elections SET queued_rows = queued_rows + 1, queued_bytes = queued_bytes + NEW.bytes,
        next_seq = max(next_seq, NEW.seq + 1)
    WHERE election_id = NEW.election_id;
END;
CREATE TRIGGER IF NOT EXISTS ingest_queue_uncounted AFTER DELETE ON ingest_queue
BEGIN
    UPDATE elections SET queued_rows = queued_rows - 1, queued_bytes = queued_bytes - OLD.bytes,
        queue_head = coalesce((SELECT min(seq) FROM ingest_queue
            WHERE election_id = OLD.election_id), next_seq)
    WHERE election_id = OLD.election_id;
END;
"#;

/// Schema 17 to 18 inside `open`'s transaction.
pub(super) fn migrate_17_to_18(tx: &rusqlite::Transaction<'_>) -> Result<(), HubStoreError> {
    tx.execute_batch(HUB_SCHEMA_18)?;
    Ok(())
}

/// Takes a schema 18 file back to 17 (`wardens-hub --downgrade-schema 17`): refused unless the
/// queue is empty, then the objects of [`HUB_SCHEMA_18`] are dropped, in one transaction.
pub fn downgrade_to_17(path: &std::path::Path) -> Result<(), HubStoreError> {
    let _lock = super::lock_data_dir(path.parent().unwrap_or(std::path::Path::new(".")))?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 18 {
        return Err(HubStoreError::Schema(format!(
            "version {version}: only a version 18 file goes back to 17"
        )));
    }
    let queued: i64 = tx.query_row("SELECT count(*) FROM ingest_queue", [], |r| r.get(0))?;
    if queued > 0 {
        return Err(HubStoreError::Schema(format!(
            "the ingest queue holds {queued} envelopes; close or finish their elections first"
        )));
    }
    tx.execute_batch(
        "DROP TRIGGER ingest_queue_gone_when_terminal;
         DROP TABLE ingest_queue;
         DROP TABLE ingest_refused;
         ALTER TABLE elections DROP COLUMN next_seq;
         ALTER TABLE elections DROP COLUMN queue_head;
         ALTER TABLE elections DROP COLUMN queued_rows;
         ALTER TABLE elections DROP COLUMN queued_bytes;",
    )?;
    tx.pragma_update(None, "user_version", 17)?;
    tx.commit()?;
    Ok(())
}

/// One admitted envelope to queue: its package in the public form, its ciphertexts apart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueIn {
    pub digest: Digest,
    pub voter_id: VoterId,
    pub nonce: [u8; 32],
    pub cast_at: u64,
    pub envelope: BallotEnvelope,
    pub cts: Vec<Vec<u8>>,
}

/// The caps the enqueue transaction applies (SPEC.md "Ingest queue").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueLimits {
    /// Rows per election.
    pub rows: u64,
    /// `bytes` per election.
    pub bytes: u64,
    /// `bytes` of every election together.
    pub total_bytes: u64,
    /// Rows per voter.
    pub per_voter: u64,
    /// Rows one voter key may queue in a burst; 0 turns the per-key limiter off.
    pub voter_burst: u32,
    /// The limiter's refill: one more row per this many milliseconds.
    pub voter_refill_ms: u64,
}

/// One request's envelopes for one election, with what the transaction checks them against.
#[derive(Clone, Debug)]
pub struct EnqueueJob {
    pub eid: ElectionId,
    /// `params.start` and `params.end` (unix seconds).
    pub start: u64,
    pub end: u64,
    /// `params.voter_cap()`.
    pub voter_cap: u32,
    /// Verified elections: `max_rejected_per_voter`.
    pub max_rejected: Option<u32>,
    /// Close-time admission: the most rows the election's queue may hold after this job.
    pub close_cap: Option<u64>,
    pub rows: Vec<QueueIn>,
}

/// What one job got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Enqueued {
    /// One outcome per row, in order.
    Done(Vec<SubmitOutcome>),
    /// The election takes no ballot now; nothing is stored.
    NotOpen,
    /// A queue cap would be passed; nothing is stored.
    Full,
}

/// The per-key limiter's state (SPEC.md "Ingest queue"): a theoretical arrival time per voter
/// key, on the writer's connection only, rolled back with its transaction, lost on restart.
const VOTER_RATE_TEMP: &str = "
CREATE TEMP TABLE IF NOT EXISTS voter_rate (
    election_id BLOB NOT NULL, voter_id BLOB NOT NULL, tat_ms INTEGER NOT NULL,
    PRIMARY KEY (election_id, voter_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS temp.voter_rate_tat ON voter_rate (tat_ms);
";

/// Threads one request stages its bodies on.
const STAGE_THREADS: usize = 8;

/// Staging threads hub-wide (SPEC.md "Limits"): each holds one body copy and waits on an fsync.
pub const STAGE_SLOTS: usize = 16;

/// A counting semaphore of [`STAGE_SLOTS`] for the blocking pool.
struct Slots {
    free: std::sync::Mutex<usize>,
    freed: std::sync::Condvar,
}

static STAGING: Slots = Slots {
    free: std::sync::Mutex::new(STAGE_SLOTS),
    freed: std::sync::Condvar::new(),
};

/// Slots taken from [`STAGING`], given back on drop.
struct Taken(usize);

impl Slots {
    /// Up to `want` slots, at least one, waiting for the first.
    fn take(&'static self, want: usize) -> Taken {
        let mut free = self.free.lock().unwrap_or_else(|p| p.into_inner());
        while *free == 0 {
            free = self.freed.wait(free).unwrap_or_else(|p| p.into_inner());
        }
        let k = want.clamp(1, *free);
        *free -= k;
        Taken(k)
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        let mut free = STAGING.free.lock().unwrap_or_else(|p| p.into_inner());
        *free += self.0;
        STAGING.freed.notify_all();
    }
}

/// [`stage_masked_job`] with nothing masked: the writer masks what it inserts.
pub fn stage_job(files: &FileBodies, job: &EnqueueJob) -> Result<StagedJob, HubStoreError> {
    stage_masked_job(files, job, None)
}

/// Writes and fsyncs the body of every row of `job` to its election's `tmp/`, and masks its
/// ciphertexts under the election's `key` if given, on up to [`STAGE_THREADS`] threads: what the
/// request does before it hands the job to the writer.
/// Row `i`'s file is `staged[i]`, whichever thread wrote it; an error drops the files written.
pub fn stage_masked_job(
    files: &FileBodies,
    job: &EnqueueJob,
    key: Option<&[u8; 32]>,
) -> Result<StagedJob, HubStoreError> {
    let n = job.rows.len();
    let slots = STAGING.take(n.min(STAGE_THREADS));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let stage = || {
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(row) = job.rows.get(i) else {
                return done;
            };
            let cts = key.map(|k| super::MaskedCts::new(k, &row.digest, &row.cts));
            let staged = cts.transpose().and_then(|cts| {
                let mut s = files.stage_envelope(&job.eid, &row.envelope)?;
                s.cts = cts;
                Ok(s)
            });
            done.push((i, staged));
        }
    };
    let mut results: Vec<Option<Result<Staged, HubStoreError>>> = (0..n).map(|_| None).collect();
    std::thread::scope(|s| {
        let workers: Vec<_> = (1..slots.0).map(|_| s.spawn(stage)).collect();
        let mine = stage();
        let theirs = workers.into_iter().flat_map(|w| match w.join() {
            Ok(done) => done,
            Err(p) => std::panic::resume_unwind(p),
        });
        for (i, r) in mine.into_iter().chain(theirs.collect::<Vec<_>>()) {
            if let Some(slot) = results.get_mut(i) {
                *slot = Some(r);
            }
        }
    });
    drop(slots);
    let mut out = StagedJob::default();
    let mut first = None;
    for r in results {
        match r {
            Some(Ok(s)) => out.0.push(s),
            Some(Err(e)) => {
                first.get_or_insert(e);
            }
            None => {
                first.get_or_insert(HubStoreError::Corrupt("a body was not staged"));
            }
        }
    }
    match first {
        Some(e) => Err(e),
        None => Ok(out),
    }
}

/// What one enqueue transaction linked itself, undone if it rolls back, and the temporary files
/// it staged itself.
struct Links<'a> {
    files: &'a FileBodies,
    /// The group's staged bodies were linked and fsynced before the transaction.
    durable: bool,
    linked: Vec<(ElectionId, Digest)>,
    dirs: std::collections::BTreeSet<std::path::PathBuf>,
    own: StagedJob,
}

/// [`enqueue_with`] into the body files beside `conn`'s file, with no body staged before:
/// each row that is inserted stages its own.
pub fn enqueue(
    conn: &mut Connection,
    jobs: &[EnqueueJob],
    now_ms: i64,
    limits: QueueLimits,
) -> Result<Vec<Enqueued>, HubStoreError> {
    let files = FileBodies::of(conn);
    enqueue_staged(conn, &files, jobs, &[], now_ms, limits)
}

/// `jobs` in one transaction, with `staged` bodies the writer links itself ([`enqueue_with`]).
pub fn enqueue_staged(
    conn: &mut Connection,
    files: &FileBodies,
    jobs: &[EnqueueJob],
    staged: &[StagedJob],
    now_ms: i64,
    limits: QueueLimits,
) -> Result<Vec<Enqueued>, HubStoreError> {
    enqueue_with(conn, files, jobs, (staged, false), now_ms, limits)
}

/// Queues `jobs` in one IMMEDIATE transaction that decides every outcome. Each inserted row's
/// file (`staged[j]`, else staged here) is at its address, fsynced, before the commit: `durable`
/// ones already are; a rollback unlinks each address linked here unless a row holds it.
fn enqueue_with(
    conn: &mut Connection,
    files: &FileBodies,
    jobs: &[EnqueueJob],
    (staged, durable): (&[StagedJob], bool),
    now_ms: i64,
    limits: QueueLimits,
) -> Result<Vec<Enqueued>, HubStoreError> {
    let fits = |(j, s): (&EnqueueJob, &StagedJob)| s.0.is_empty() || s.0.len() == j.rows.len();
    if !staged.is_empty() && (staged.len() != jobs.len() || !jobs.iter().zip(staged).all(fits)) {
        return Err(HubStoreError::Corrupt(
            "staged bodies do not match the jobs",
        ));
    }
    let mut links = Links {
        files,
        durable,
        linked: Vec::new(),
        dirs: Default::default(),
        own: StagedJob::default(),
    };
    let r = enqueue_tx(conn, jobs, staged, now_ms, limits, &mut links);
    if files.stopped() {
        drop(std::mem::take(&mut links.own.0));
    }
    if r.is_err() && !files.stopped() {
        for (eid, hash) in &links.linked {
            if body_at(conn, eid, hash)?.is_none() {
                files
                    .unlink(eid, hash, false)
                    .map_err(|e| HubStoreError::Bodies(e.to_string()))?;
                files.remove_unlogged(eid, hash);
            }
        }
    }
    r
}

fn enqueue_tx(
    conn: &mut Connection,
    jobs: &[EnqueueJob],
    staged: &[StagedJob],
    now_ms: i64,
    limits: QueueLimits,
    links: &mut Links<'_>,
) -> Result<Vec<Enqueued>, HubStoreError> {
    // Read before the transaction: what one body can hold.
    let max_body = super::max_body_bytes(conn)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if limits.voter_burst > 0 {
        tx.execute_batch(VOTER_RATE_TEMP)?;
        // A key whose bucket is full again needs no row.
        tx.prepare_cached("DELETE FROM temp.voter_rate WHERE tat_ms <= ?1")?
            .execute(params![now_ms])?;
    }
    let mut total: u64 = tx
        .query_row(
            "SELECT coalesce(sum(queued_bytes), 0) FROM elections",
            [],
            |r| r.get::<_, i64>(0),
        )?
        .try_into()
        .unwrap_or(u64::MAX);
    let mut cap = HashMap::new();
    let mut out = Vec::with_capacity(jobs.len());
    for (k, job) in jobs.iter().enumerate() {
        let s = staged.get(k).map_or(&[][..], |s| &s.0[..]);
        // The links and the ciphertexts are phases of their own within the rows'.
        out.push(phase_cpu("rows", "rows_cpu", || {
            enqueue_job(
                &tx, job, s, now_ms, limits, max_body, &mut total, &mut cap, links,
            )
        })?);
    }
    if !links.dirs.is_empty() {
        phase("dirs", || crate::bodies::sync_dirs(&links.dirs))
            .map_err(|e| HubStoreError::Bodies(e.to_string()))?;
    }
    #[cfg(feature = "test-hooks")]
    if links
        .files
        .crash_point(crate::hooks::HubCrashPoint::AfterBodyRename)
    {
        return Err(HubStoreError::Corrupt("simulated crash"));
    }
    tx.commit()?;
    #[cfg(feature = "test-hooks")]
    if links
        .files
        .crash_point(crate::hooks::HubCrashPoint::AfterBodyCommit)
    {
        return Err(HubStoreError::Corrupt("simulated crash"));
    }
    Ok(out)
}

/// [`enqueue_group`] into the body files beside `conn`'s file, with no body staged before.
pub fn enqueue_each(
    conn: &mut Connection,
    jobs: &[EnqueueJob],
    now_ms: i64,
    limits: QueueLimits,
) -> Vec<Result<Enqueued, HubStoreError>> {
    let files = FileBodies::of(conn);
    enqueue_group(conn, &files, jobs, Vec::new(), now_ms, limits)
}

/// [`enqueue_linked`] of `staged` bodies the writer links itself.
pub fn enqueue_group(
    conn: &mut Connection,
    files: &FileBodies,
    jobs: &[EnqueueJob],
    staged: Vec<StagedJob>,
    now_ms: i64,
    limits: QueueLimits,
) -> Vec<Result<Enqueued, HubStoreError>> {
    let mut group = LinkedGroup::unlinked(staged);
    let out = enqueue_linked(conn, files, jobs, &mut group, now_ms, limits);
    group.finish(files);
    out
}

/// `jobs` as one group commit; if it fails, each job in its own transaction, so a job that fails
/// cannot fail the others. One result per job. Then the group is cleared ([`LinkedGroup::clear`]),
/// but not after a simulated crash; the caller finishes it off the writer.
pub fn enqueue_linked(
    conn: &mut Connection,
    files: &FileBodies,
    jobs: &[EnqueueJob],
    group: &mut LinkedGroup,
    now_ms: i64,
    limits: QueueLimits,
) -> Vec<Result<Enqueued, HubStoreError>> {
    let staged = (&group.jobs[..], group.durable());
    let out = match enqueue_with(conn, files, jobs, staged, now_ms, limits) {
        Ok(out) => out.into_iter().map(Ok).collect(),
        Err(e) if jobs.len() < 2 || files.stopped() => {
            let mut out = vec![Err(e)];
            out.extend((1..jobs.len()).map(|_| Err(HubStoreError::Corrupt("writer stopped"))));
            out
        }
        Err(e) => {
            tracing::warn!(error = %e, jobs = jobs.len(), "group enqueue failed: one job at a time");
            (jobs.iter().enumerate())
                .map(|(k, j)| {
                    let one = std::slice::from_ref(j);
                    let s = staged.0.get(k).map(std::slice::from_ref);
                    let s = (s.unwrap_or_default(), staged.1);
                    let mut one = enqueue_with(conn, files, one, s, now_ms, limits)?;
                    one.pop().ok_or(HubStoreError::Corrupt("enqueue answer"))
                })
                .collect()
        }
    };
    if files.stopped() {
        for s in &mut group.jobs {
            s.0.clear();
        }
    } else {
        phase("clear", || group.clear(conn, files));
    }
    out
}

fn u(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// Per election, what the voter-cap soft check reads once per enqueue transaction: the slots in
/// use, and the new voters queued (read at the first need, then counted as rows go in).
#[derive(Default)]
struct CapCounts {
    slots: Option<u64>,
    new_queued: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
fn enqueue_job(
    tx: &rusqlite::Transaction<'_>,
    job: &EnqueueJob,
    staged: &[Staged],
    now_ms: i64,
    limits: QueueLimits,
    max_body: usize,
    total: &mut u64,
    caps: &mut HashMap<ElectionId, CapCounts>,
    links: &mut Links<'_>,
) -> Result<Enqueued, HubStoreError> {
    let eid = &job.eid;
    let open: Option<(i64, i64, i64)> = tx
        .prepare_cached(
            "SELECT next_seq, queued_rows, queued_bytes FROM elections
             WHERE election_id = ?1 AND state = 'ready' AND close_requested_at IS NULL",
        )?
        .query_row(params![eid.as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let now_s = u(now_ms) / 1000;
    let Some((next_seq, rows, bytes)) = open.filter(|_| job.start <= now_s && now_s < job.end)
    else {
        return closed(tx, job);
    };
    let add = job.rows.iter().fold(0u64, |a, r| {
        a.saturating_add(envelope_bytes(&r.envelope) as u64)
    });
    let n = job.rows.len() as u64;
    let row_cap = job.close_cap.map_or(limits.rows, |c| c.min(limits.rows));
    if u(rows).saturating_add(n) > row_cap
        || u(bytes).saturating_add(add) > limits.bytes
        || total.saturating_add(add) > limits.total_bytes
    {
        return Ok(Enqueued::Full);
    }
    let mut seq = u(next_seq);
    let counts = caps.entry(*eid).or_default();
    let mut out = Vec::with_capacity(job.rows.len());
    for (i, row) in job.rows.iter().enumerate() {
        // SPEC.md "Ingest queue", Storage: an envelope no body can hold stores nothing.
        if envelope_bytes(&row.envelope) > max_body {
            out.push(SubmitOutcome::Refused {
                error: AdmissionError::Malformed,
            });
            continue;
        }
        let known = existing(tx, eid, &row.digest, &row.voter_id, &row.nonce, row.cast_at)?;
        let o = match known {
            Some(o) => o,
            None => match refusal(tx, job, row, counts, n - i as u64, now_ms, limits)? {
                Some(error) => SubmitOutcome::Refused { error },
                None => insert(tx, eid, row, staged.get(i), now_ms, &mut seq, links)?,
            },
        };
        if matches!(o, SubmitOutcome::Queued { .. }) {
            spend(tx, eid, &row.voter_id, now_ms, limits)?;
            *total = total.saturating_add(envelope_bytes(&row.envelope) as u64);
            if let Some(nq) = counts.new_queued.as_mut()
                && new_voter(tx, eid, &row.voter_id)?
            {
                *nq = nq.saturating_add(1);
            }
        }
        out.push(o);
    }
    Ok(Enqueued::Done(out))
}

/// The wait, in ms, until `voter`'s key has a token again (GCRA: a key may queue while its
/// arrival time is at most `burst - 1` refills ahead of now), or `None` if it has one.
fn rate_wait(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    voter: &VoterId,
    now_ms: i64,
    limits: QueueLimits,
) -> Result<Option<u64>, HubStoreError> {
    if limits.voter_burst == 0 {
        return Ok(None);
    }
    let ahead = (u64::from(limits.voter_burst) - 1).saturating_mul(limits.voter_refill_ms);
    let tat: Option<i64> = tx
        .prepare_cached(
            "SELECT tat_ms FROM temp.voter_rate WHERE election_id = ?1 AND voter_id = ?2",
        )?
        .query_row(params![eid.as_slice(), voter.as_slice()], |r| r.get(0))
        .optional()?;
    let over = u(tat.unwrap_or(0).saturating_sub(now_ms)).saturating_sub(ahead);
    Ok((over > 0).then_some(over))
}

/// Takes one token of `voter`'s bucket for a row just queued.
fn spend(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    voter: &VoterId,
    now_ms: i64,
    limits: QueueLimits,
) -> Result<(), HubStoreError> {
    if limits.voter_burst == 0 {
        return Ok(());
    }
    let t = i64::try_from(limits.voter_refill_ms).unwrap_or(i64::MAX);
    tx.prepare_cached(
        "INSERT INTO temp.voter_rate (election_id, voter_id, tat_ms) VALUES (?1, ?2, ?3 + ?4)
         ON CONFLICT DO UPDATE SET tat_ms = max(tat_ms, ?3) + ?4",
    )?
    .execute(params![eid.as_slice(), voter.as_slice(), now_ms, t])?;
    Ok(())
}

/// True if `voter`'s only queued row is the one just inserted and it holds no slot.
fn new_voter(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    voter: &VoterId,
) -> Result<bool, HubStoreError> {
    let mine: i64 = tx
        .prepare_cached(
            "SELECT count(*) FROM ingest_queue WHERE election_id = ?1 AND voter_id = ?2",
        )?
        .query_row(params![eid.as_slice(), voter.as_slice()], |r| r.get(0))?;
    Ok(mine == 1 && !super::holds_slot(tx, eid, voter)?)
}

/// A job for an election that takes no ballot stores nothing. It is `NotOpen` unless an envelope
/// of it is logged or queued already: then each envelope gets what the store knows of it, the
/// others `Refused { ElectionClosed }`, so a resend still learns where its ballot is.
fn closed(tx: &rusqlite::Transaction<'_>, job: &EnqueueJob) -> Result<Enqueued, HubStoreError> {
    let mut out = Vec::with_capacity(job.rows.len());
    for row in &job.rows {
        let known = existing(
            tx,
            &job.eid,
            &row.digest,
            &row.voter_id,
            &row.nonce,
            row.cast_at,
        )?;
        out.push(known.unwrap_or(SubmitOutcome::Refused {
            error: AdmissionError::ElectionClosed,
        }));
    }
    Ok(if out.iter().any(is_stored) {
        Enqueued::Done(out)
    } else {
        Enqueued::NotOpen
    })
}

/// True for an outcome that says the envelope is in the log or the queue.
pub fn is_stored(o: &SubmitOutcome) -> bool {
    matches!(
        o,
        SubmitOutcome::AlreadyLogged { .. } | SubmitOutcome::AlreadyQueued { .. }
    )
}

/// The outcome of an envelope the store already knows, from its header alone (SPEC.md "Ingest
/// queue": logged, queued, quarantined, nonce reused, `cast_at` behind). Needs no signature
/// check, so the API runs it before admission.
pub fn existing(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
    voter: &VoterId,
    nonce: &[u8; 32],
    cast_at: u64,
) -> Result<Option<SubmitOutcome>, HubStoreError> {
    let (e, d) = (eid.as_slice(), digest.as_slice());
    let logged: Option<(u32, u32)> = conn
        .prepare_cached(
            "SELECT batch_no, position FROM log_packages WHERE election_id = ?1 AND pkg_digest = ?2",
        )?
        .query_row(params![e, d], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    if let Some((batch_no, position)) = logged {
        return Ok(Some(SubmitOutcome::AlreadyLogged { batch_no, position }));
    }
    let queued: Option<i64> = conn
        .prepare_cached("SELECT seq FROM ingest_queue WHERE election_id = ?1 AND pkg_digest = ?2")?
        .query_row(params![e, d], |r| r.get(0))
        .optional()?;
    if let Some(seq) = queued {
        return Ok(Some(SubmitOutcome::AlreadyQueued { seq: u(seq) }));
    }
    let refused = |error| Ok(Some(SubmitOutcome::Refused { error }));
    if in_quarantine(conn, eid, digest)? {
        return refused(AdmissionError::DuplicatePackage);
    }
    let (v, n) = (voter.as_slice(), nonce.as_slice());
    let nonce_used = conn
        .prepare_cached(
            "SELECT 1 FROM log_packages WHERE election_id = ?1 AND voter_id = ?2 AND nonce = ?3",
        )?
        .exists(params![e, v, n])?
        || conn
            .prepare_cached(
                "SELECT 1 FROM ingest_queue WHERE election_id = ?1 AND voter_id = ?2 AND nonce = ?3",
            )?
            .exists(params![e, v, n])?
        || nonce_in_quarantine(conn, eid, voter, nonce, digest)?;
    if nonce_used {
        return refused(AdmissionError::ReusedNonce);
    }
    if let Some(min) = logged_cast_at(conn, eid, voter)?
        && stored_cast_at(cast_at) < min
    {
        return refused(behind(min));
    }
    Ok(None)
}

/// The latest `cast_at` of the voter's queued envelopes.
fn queued_cast_at(
    conn: &Connection,
    eid: &ElectionId,
    voter: &VoterId,
) -> Result<Option<i64>, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT max(cast_at) FROM ingest_queue WHERE election_id = ?1 AND voter_id = ?2",
        )?
        .query_row(params![eid.as_slice(), voter.as_slice()], |r| r.get(0))?)
}

/// The checks of a signed envelope the store does not know yet: rejections (verified), the
/// voter's held and queued `cast_at`, its queued count, its key's rate and the voter cap. `left`
/// counts this row and the job's rows after it.
#[allow(clippy::too_many_arguments)]
fn refusal(
    tx: &rusqlite::Transaction<'_>,
    job: &EnqueueJob,
    row: &QueueIn,
    counts: &mut CapCounts,
    left: u64,
    now_ms: i64,
    limits: QueueLimits,
) -> Result<Option<AdmissionError>, HubStoreError> {
    let (eid, voter) = (&job.eid, &row.voter_id);
    if let Some(max) = job.max_rejected
        && rejected_count(tx, eid, voter)? >= max
    {
        return Ok(Some(AdmissionError::TooManyRejected));
    }
    let floor = held_cast_at(tx, eid, voter)?.max(queued_cast_at(tx, eid, voter)?);
    if let Some(min) = floor.filter(|min| stored_cast_at(row.cast_at) < *min) {
        return Ok(Some(behind(min)));
    }
    let mine: i64 = tx
        .prepare_cached(
            "SELECT count(*) FROM ingest_queue WHERE election_id = ?1 AND voter_id = ?2",
        )?
        .query_row(params![eid.as_slice(), voter.as_slice()], |r| r.get(0))?;
    if u(mine) >= limits.per_voter {
        return Ok(Some(AdmissionError::VoterQueueFull));
    }
    // This envelope alone: a flooding key never refuses the other voters of its request.
    if let Some(retry_after_ms) = rate_wait(tx, eid, voter, now_ms, limits)? {
        return Ok(Some(AdmissionError::VoterRateLimited { retry_after_ms }));
    }
    // SPEC.md "Voter cap": a soft check, only near the cap; the worker's stays authoritative.
    let used = match counts.slots {
        Some(s) => s,
        None => *counts.slots.insert(voter_slots(tx, eid)?),
    };
    let queued: i64 = tx
        .prepare_cached("SELECT queued_rows FROM elections WHERE election_id = ?1")?
        .query_row(params![eid.as_slice()], |r| r.get(0))?;
    if used.saturating_add(u(queued)).saturating_add(left) <= u64::from(job.voter_cap) {
        return Ok(None);
    }
    if mine > 0 || super::holds_slot(tx, eid, voter)? {
        return Ok(None);
    }
    // One scan of the queue per transaction: `enqueue_job` counts the new voters it inserts.
    let new_queued = match counts.new_queued {
        Some(n) => n,
        None => {
            let n: i64 = tx.query_row(
                "SELECT count(DISTINCT q.voter_id) FROM ingest_queue q
                 WHERE q.election_id = ?1
                   AND NOT EXISTS (SELECT 1 FROM log_packages p
                       WHERE p.election_id = ?1 AND p.voter_id = q.voter_id)
                   AND NOT EXISTS (SELECT 1 FROM quarantine h
                       WHERE h.election_id = ?1 AND h.voter_id = q.voter_id AND h.state = 'held')",
                params![eid.as_slice()],
                |r| r.get(0),
            )?;
            *counts.new_queued.insert(u(n))
        }
    };
    if used.saturating_add(new_queued) >= u64::from(job.voter_cap) {
        return Ok(Some(AdmissionError::VoterCapReached));
    }
    Ok(None)
}

fn insert(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    row: &QueueIn,
    staged: Option<&Staged>,
    now_ms: i64,
    seq: &mut u64,
    links: &mut Links<'_>,
) -> Result<SubmitOutcome, HubStoreError> {
    let durable = links.durable && staged.is_some();
    let staged = match staged {
        Some(s) => s,
        None => {
            links
                .own
                .0
                .push(links.files.stage_envelope(eid, &row.envelope)?);
            links
                .own
                .0
                .last()
                .ok_or(HubStoreError::Corrupt("staged body"))?
        }
    };
    let (e, d) = (eid.as_slice(), row.digest.as_slice());
    let env = &row.envelope;
    let bytes = i64::try_from(envelope_bytes(env)).unwrap_or(i64::MAX);
    let env_bytes = i64::try_from(public_envelope_bytes(env)).unwrap_or(i64::MAX);
    let at = i64::try_from(*seq).map_err(|_| HubStoreError::Corrupt("next_seq"))?;
    // Every check passed: the body row is written now, once, with the row that owns it.
    let Some(body) = insert_body_row(tx, staged)? else {
        return stored_at(tx, eid, &staged.hash);
    };
    #[cfg(feature = "test-hooks")]
    crate::hooks::store_fault(crate::hooks::StoreFault::EnqueueAfterBody)?;
    let n = tx
        .prepare_cached(
            "INSERT INTO ingest_queue (election_id, seq, pkg_digest, voter_id, nonce, cast_at,
                 received_at, bytes, state, body_id, head, pkg_len, env_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, ?10, ?11, ?12)
             ON CONFLICT DO NOTHING",
        )?
        .execute(params![
            e,
            at,
            d,
            row.voter_id.as_slice(),
            row.nonce.as_slice(),
            stored_cast_at(row.cast_at),
            now_ms,
            bytes,
            body,
            head_of(&env.package, row.cts.len()),
            i64::try_from(env.package.len()).unwrap_or(i64::MAX),
            env_bytes
        ])?;
    if n == 0 {
        tx.prepare_cached("DELETE FROM ballot_bodies WHERE id = ?1")?
            .execute([body])?;
        // Unreachable after `existing` in this transaction; read the winner back.
        let found: Option<i64> = tx
            .prepare_cached(
                "SELECT seq FROM ingest_queue WHERE election_id = ?1 AND pkg_digest = ?2",
            )?
            .query_row(params![e, d], |r| r.get(0))
            .optional()?;
        return Ok(match found {
            Some(s) => SubmitOutcome::AlreadyQueued { seq: u(s) },
            None => SubmitOutcome::Refused {
                error: AdmissionError::ReusedNonce,
            },
        });
    }
    phase("cts", || {
        insert_cts(tx, body, e, &row.digest, &row.cts, staged.cts.as_ref())
    })?;
    tx.prepare_cached("DELETE FROM ingest_refused WHERE election_id = ?1 AND pkg_digest = ?2")?
        .execute(params![e, d])?;
    // The address is unlogged before its file appears there.
    links.files.add_unlogged(eid, &staged.hash);
    // An unlink drained since the group was linked (a deleted row of the same bytes) may have taken
    // the file. Only the writer unlinks, so what is there now stays until the commit.
    if !(durable && links.files.address(eid, &staged.hash).exists()) {
        let dir = phase("links", || links.files.link(staged))
            .map_err(|e| HubStoreError::Bodies(e.to_string()))?;
        links.linked.push((*eid, staged.hash));
        links.dirs.insert(dir);
    }
    let queued = SubmitOutcome::Queued { seq: *seq };
    *seq = seq.saturating_add(1);
    Ok(queued)
}

/// The outcome of an envelope whose body address already has a row: the same bytes are queued
/// or logged (unreachable after `existing`, which finds the package digest first).
fn stored_at(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    hash: &Digest,
) -> Result<SubmitOutcome, HubStoreError> {
    let (e, h) = (eid.as_slice(), hash.as_slice());
    let queued: Option<i64> = tx
        .prepare_cached(
            "SELECT q.seq FROM ingest_queue q JOIN ballot_bodies b ON b.id = q.body_id
             WHERE b.election_id = ?1 AND b.body_hash = ?2",
        )?
        .query_row(params![e, h], |r| r.get(0))
        .optional()?;
    if let Some(seq) = queued {
        return Ok(SubmitOutcome::AlreadyQueued { seq: u(seq) });
    }
    let logged: Option<(u32, u32)> = tx
        .prepare_cached(
            "SELECT p.batch_no, p.position FROM log_packages p JOIN ballot_bodies b
             ON b.id = p.body_id WHERE b.election_id = ?1 AND b.body_hash = ?2",
        )?
        .query_row(params![e, h], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(match logged {
        Some((batch_no, position)) => SubmitOutcome::AlreadyLogged { batch_no, position },
        None => SubmitOutcome::Refused {
            error: AdmissionError::DuplicatePackage,
        },
    })
}

/// A queued envelope as the worker offers it: its envelope without the proof, which stays in
/// the body at `body_hash` (`len` bytes); `env_bytes` is what `MAX_BATCH_BYTES` counts of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queued {
    pub seq: u64,
    pub digest: Digest,
    pub voter_id: VoterId,
    pub nonce: [u8; 32],
    pub envelope: BallotEnvelope,
    pub cts: Vec<Vec<u8>>,
    pub body_hash: Digest,
    pub len: u32,
    pub env_bytes: u64,
}

/// `(seq, received_at)` of the oldest `queued` rows, at most `max` and, after the first, no more
/// than `max_env_bytes` of envelopes without proofs, as `batch_public_bytes` counts them.
pub fn queue_window(
    conn: &Connection,
    eid: &ElectionId,
    max: usize,
    max_env_bytes: usize,
) -> Result<Vec<(u64, i64)>, HubStoreError> {
    let max_bytes = max_env_bytes;
    let mut stmt = conn.prepare_cached(
        "SELECT seq, env_bytes, received_at FROM ingest_queue
         WHERE election_id = ?1 AND state = 'queued' ORDER BY seq LIMIT ?2",
    )?;
    let limit = i64::try_from(max).unwrap_or(i64::MAX);
    let rows = stmt.query_map(params![eid.as_slice(), limit], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let (mut out, mut total) = (Vec::new(), wardens_protocol::wire::BATCH_FRAMING_BYTES);
    for row in rows {
        let (seq, bytes, at) = row?;
        let size = usize::try_from(bytes).unwrap_or(usize::MAX);
        if !out.is_empty() && total.saturating_add(size) > max_bytes {
            break;
        }
        total = total.saturating_add(size);
        out.push((u(seq), at));
    }
    Ok(out)
}

/// A queued row that did not load: its body (read error or damaged, which the worker checks
/// again), its ciphertexts (damaged, refused) or a body read whole whose package is not the
/// row's `pkg_digest` (refused).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Damaged {
    Body(u64),
    Cts(u64),
    Package(u64),
}

impl Damaged {
    pub fn seq(self) -> u64 {
        match self {
            Damaged::Body(s) | Damaged::Cts(s) | Damaged::Package(s) => s,
        }
    }
}

/// The rows of `seqs` still in the queue, in that order, with their ciphertexts, and apart the
/// rows whose body or ciphertexts did not load.
pub fn load_queued(
    conn: &Connection,
    bodies: &dyn BodyStore,
    eid: &ElectionId,
    seqs: &[u64],
    nu: u8,
) -> Result<(Vec<Queued>, Vec<Damaged>), HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT q.pkg_digest, q.voter_id, q.nonce, q.body_id, b.body_hash, b.len, q.env_bytes
         FROM ingest_queue q JOIN ballot_bodies b ON b.id = q.body_id
         WHERE q.election_id = ?1 AND q.seq = ?2",
    )?;
    let (mut out, mut damaged) = (Vec::with_capacity(seqs.len()), Vec::new());
    for seq in seqs {
        let at = i64::try_from(*seq).unwrap_or(i64::MAX);
        let row = stmt
            .query_row(params![eid.as_slice(), at], |r| {
                Ok((
                    (
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, i64>(3)?,
                    ),
                    (
                        r.get::<_, Option<Vec<u8>>>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                    ),
                ))
            })
            .optional()?;
        let Some(((d, v, n, body_id), (hash, len, env_bytes))) = row else {
            continue;
        };
        let digest = d32(d)?;
        // SPEC.md "Ingest queue": a damaged body is refused like damaged ciphertexts.
        let envelope = load_envelope(conn, bodies, body_id);
        if matches!(&envelope, Ok(e) if pkg_digest(&e.package) != digest) {
            corrupt(body_id, "package digest");
            damaged.push(Damaged::Package(*seq));
            continue;
        }
        let (Ok(envelope), Some(body_hash), Ok(len)) = (
            envelope,
            hash.and_then(|h| Digest::try_from(h.as_slice()).ok()),
            u32::try_from(len),
        ) else {
            damaged.push(Damaged::Body(*seq));
            continue;
        };
        let cts = match body_cts(conn, body_id, nu) {
            Err(HubStoreError::Corrupt(why)) => {
                tracing::error!(package = ?digest, why, "queued package ciphertexts damaged, not offered");
                damaged.push(Damaged::Cts(*seq));
                continue;
            }
            r => r?,
        };
        out.push(Queued {
            seq: *seq,
            digest,
            voter_id: d32(v)?,
            nonce: d32(n)?,
            envelope,
            cts,
            body_hash,
            len,
            env_bytes: u(env_bytes),
        });
    }
    Ok((out, damaged))
}

/// One announced row: `(seq, package digest, body_hash, body length)`.
pub type Announced = (u64, Digest, Digest, u32);

/// The oldest unlogged queue rows from `from_seq` on, in `seq` order, at most `limit`, with
/// `first_seq`, the `seq` of the oldest row still queued (`queue_head`).
pub fn announce_rows(
    conn: &Connection,
    eid: &ElectionId,
    from_seq: u64,
    limit: usize,
) -> Result<(u64, Vec<Announced>), HubStoreError> {
    let head: Option<i64> = conn
        .prepare_cached("SELECT queue_head FROM elections WHERE election_id = ?1")?
        .query_row(params![eid.as_slice()], |r| r.get(0))
        .optional()?;
    let first_seq = u(head.ok_or(HubStoreError::NotFound)?);
    let mut stmt = conn.prepare_cached(
        "SELECT q.seq, q.pkg_digest, b.body_hash, b.len FROM ingest_queue q
         JOIN ballot_bodies b ON b.id = q.body_id
         WHERE q.election_id = ?1 AND q.seq >= ?2 ORDER BY q.seq LIMIT ?3",
    )?;
    let rows = stmt.query_map(
        params![
            eid.as_slice(),
            i64::try_from(from_seq).unwrap_or(i64::MAX),
            i64::try_from(limit).unwrap_or(i64::MAX)
        ],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Option<Vec<u8>>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        },
    )?;
    let mut out = Vec::new();
    for row in rows {
        let (seq, d, h, len) = row?;
        let h = h.ok_or(HubStoreError::Corrupt("body_hash"))?;
        let len = u32::try_from(len).map_err(|_| HubStoreError::Corrupt("body len"))?;
        out.push((u(seq), d32(d)?, d32(h)?, len));
    }
    Ok((first_seq, out))
}

/// Seqs of the `offered` rows in position order: the batch to offer again after a failed offer
/// or a restart, so its `D_b` is the same.
pub fn offered_seqs(conn: &Connection, eid: &ElectionId) -> Result<Vec<u64>, HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT seq FROM ingest_queue WHERE election_id = ?1 AND state = 'offered'
         ORDER BY batch_pos",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, i64>(0))?;
    rows.map(|r| Ok(u(r?))).collect()
}

/// Before an offer, in one transaction: `logged` rows leave the queue, `refused` ones with their
/// ciphertexts and a refusal record, `batch` is marked offered in order and other offered rows go
/// back to `queued`. Returns the seqs it marked (rows gone meanwhile are not); only those go out.
pub fn offer(
    conn: &mut Connection,
    eid: &ElectionId,
    batch: &[u64],
    logged: &[u64],
    refused: &[(u64, AdmissionError)],
    now_ms: i64,
) -> Result<Vec<u64>, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let e = eid.as_slice();
    for seq in logged {
        tx.prepare_cached("DELETE FROM ingest_queue WHERE election_id = ?1 AND seq = ?2")?
            .execute(params![e, i64::try_from(*seq).unwrap_or(i64::MAX)])?;
    }
    for (seq, error) in refused {
        refuse_in(&tx, eid, *seq, *error, now_ms)?;
    }
    tx.prepare_cached(
        "UPDATE ingest_queue SET state = 'queued', batch_pos = NULL
         WHERE election_id = ?1 AND state = 'offered'",
    )?
    .execute(params![e])?;
    let mut marked = Vec::with_capacity(batch.len());
    let mut stmt = tx.prepare_cached(
        "UPDATE ingest_queue SET state = 'offered', batch_pos = ?3 WHERE election_id = ?1 AND seq = ?2",
    )?;
    for seq in batch {
        let pos = i64::try_from(marked.len()).unwrap_or(i64::MAX);
        if stmt.execute(params![e, i64::try_from(*seq).unwrap_or(i64::MAX), pos])? == 1 {
            marked.push(*seq);
        }
    }
    drop(stmt);
    tx.commit()?;
    Ok(marked)
}

/// Takes row `seq` out of the queue with its ciphertexts and records `error` for its digest, in
/// the caller's transaction. Returns the digest, `None` if the row is gone.
pub(super) fn refuse_in(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    seq: u64,
    error: AdmissionError,
    now_ms: i64,
) -> Result<Option<Digest>, HubStoreError> {
    let e = eid.as_slice();
    let d: Option<Vec<u8>> = tx
        .prepare_cached(
            "DELETE FROM ingest_queue WHERE election_id = ?1 AND seq = ?2 RETURNING pkg_digest",
        )?
        .query_row(params![e, i64::try_from(seq).unwrap_or(i64::MAX)], |r| {
            r.get(0)
        })
        .optional()?;
    let Some(d) = d else {
        return Ok(None);
    };
    // Its ciphertexts went with its body (`ON DELETE CASCADE`); a logged or held package of
    // the same digest has its own body and keeps them.
    tx.prepare_cached(
        "INSERT OR REPLACE INTO ingest_refused (election_id, pkg_digest, code, at)
         VALUES (?1, ?2, ?3, ?4)",
    )?
    .execute(params![e, d, encode(&error)?, now_ms])?;
    Ok(Some(d32(d)?))
}

/// [`refuse_in`] of the queue row of `digest`, if there is one, in the caller's transaction.
pub(super) fn refuse_digest_in(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    digest: &Digest,
    error: AdmissionError,
    now_ms: i64,
) -> Result<(), HubStoreError> {
    let seq: Option<i64> = tx
        .prepare_cached("SELECT seq FROM ingest_queue WHERE election_id = ?1 AND pkg_digest = ?2")?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| r.get(0))
        .optional()?;
    if let Some(seq) = seq {
        refuse_in(tx, eid, u(seq), error, now_ms)?;
    }
    Ok(())
}

/// The queue row of `digest`, if there is one, out of the queue as `error`, in one transaction.
pub fn refuse_digest(
    conn: &mut Connection,
    eid: &ElectionId,
    digest: &Digest,
    error: AdmissionError,
    now_ms: i64,
) -> Result<(), HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    refuse_digest_in(&tx, eid, digest, error, now_ms)?;
    tx.commit()?;
    Ok(())
}

/// Rows `seqs` out of the queue, each recorded as `error`, in one transaction that zeroes the
/// ciphertexts it frees. Returns the digests taken out.
pub fn refuse(
    conn: &mut Connection,
    eid: &ElectionId,
    seqs: &[u64],
    error: AdmissionError,
    now_ms: i64,
) -> Result<Vec<Digest>, HubStoreError> {
    super::erasing(conn, |tx| {
        let mut out = Vec::new();
        for seq in seqs {
            out.extend(refuse_in(tx, eid, *seq, error, now_ms)?);
        }
        Ok(out)
    })
}

/// Every row of the election out of the queue as `error` (the end of the close drain), in one
/// transaction that zeroes the ciphertexts it frees. Returns how many.
pub fn sweep(
    conn: &mut Connection,
    eid: &ElectionId,
    error: AdmissionError,
    now_ms: i64,
) -> Result<u64, HubStoreError> {
    super::erasing(conn, |tx| {
        let seqs: Vec<i64> = tx
            .prepare("SELECT seq FROM ingest_queue WHERE election_id = ?1")?
            .query_map(params![eid.as_slice()], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        for seq in &seqs {
            refuse_in(tx, eid, u(*seq), error, now_ms)?;
        }
        Ok(seqs.len() as u64)
    })
}

/// Rows of the election in the queue, queued or offered.
pub fn queued_rows(conn: &Connection, eid: &ElectionId) -> Result<u64, HubStoreError> {
    let rows: i64 = conn
        .prepare_cached("SELECT queued_rows FROM elections WHERE election_id = ?1")?
        .query_row(params![eid.as_slice()], |r| r.get(0))
        .optional()?
        .unwrap_or(0);
    Ok(u(rows))
}

/// True while the election has a queued or offered row.
pub fn queue_nonempty(conn: &Connection, eid: &ElectionId) -> Result<bool, HubStoreError> {
    Ok(queued_rows(conn, eid)? > 0)
}

/// The queue's `PackageStatus` of `digest`: `Queued` (`retry_after_ms` and `blocked` left for
/// the caller), else `Refused`, else `None`.
pub(super) fn queue_status_of(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<PackageStatus>, HubStoreError> {
    let (e, d) = (eid.as_slice(), digest.as_slice());
    let queued: Option<(i64, i64, i64)> = conn
        .prepare_cached(
            "SELECT q.seq, q.received_at, e.queue_head FROM ingest_queue q
             JOIN elections e ON e.election_id = q.election_id
             WHERE q.election_id = ?1 AND q.pkg_digest = ?2",
        )?
        .query_row(params![e, d], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    if let Some((seq, at, head)) = queued {
        return Ok(Some(PackageStatus::Queued {
            seq: u(seq),
            ahead: u(seq.saturating_sub(head)),
            since_ms: u(at),
            retry_after_ms: 0,
            blocked: None,
        }));
    }
    let refused: Option<(Vec<u8>, i64)> = conn
        .prepare_cached(
            "SELECT code, at FROM ingest_refused WHERE election_id = ?1 AND pkg_digest = ?2",
        )?
        .query_row(params![e, d], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(match refused {
        Some((code, at)) => Some(PackageStatus::Refused {
            error: wardens_protocol::wire::decode(&code)?,
            at_ms: u(at),
        }),
        None => None,
    })
}

/// Where a queued package stands, for the status route's poll hint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueSpot {
    /// Its batch is on offer.
    pub offered: bool,
    /// Rows of the election in the queue, queued or offered.
    pub queued: u64,
}

/// The [`QueueSpot`] of a queued `digest` (two index lookups), `None` if it is not queued.
pub fn queue_spot(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<QueueSpot>, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT q.state = 'offered', e.queued_rows FROM ingest_queue q
             JOIN elections e ON e.election_id = q.election_id
             WHERE q.election_id = ?1 AND q.pkg_digest = ?2",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| {
            Ok(QueueSpot {
                offered: r.get(0)?,
                queued: u(r.get(1)?),
            })
        })
        .optional()?)
}

/// The counts `GET /queue` serves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueCounts {
    pub queued: u64,
    pub offered: u64,
    pub bytes: u64,
    /// `received_at` of the oldest row.
    pub oldest_ms: Option<i64>,
    pub logged_last_minute: u64,
}

/// [`QueueCounts`] of the election, `None` if there is no such election. Every query is an
/// index lookup or bounded by the offered batch and the log's entry count.
pub fn queue_counts(
    conn: &Connection,
    eid: &ElectionId,
    now_ms: i64,
) -> Result<Option<QueueCounts>, HubStoreError> {
    let e = eid.as_slice();
    let row: Option<(i64, i64)> = conn
        .prepare_cached("SELECT queued_rows, queued_bytes FROM elections WHERE election_id = ?1")?
        .query_row(params![e], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((rows, bytes)) = row else {
        return Ok(None);
    };
    let offered: i64 = conn
        .prepare_cached(
            "SELECT count(*) FROM ingest_queue WHERE election_id = ?1 AND state = 'offered'",
        )?
        .query_row(params![e], |r| r.get(0))?;
    let oldest: Option<i64> = conn
        .prepare_cached(
            "SELECT received_at FROM ingest_queue WHERE election_id = ?1 ORDER BY seq LIMIT 1",
        )?
        .query_row(params![e], |r| r.get(0))
        .optional()?;
    let logged: i64 = conn
        .prepare_cached(
            "SELECT coalesce(sum(k), 0) FROM log_entries WHERE election_id = ?1 AND committed_at >= ?2",
        )?
        .query_row(params![e, now_ms.saturating_sub(60_000)], |r| r.get(0))?;
    Ok(Some(QueueCounts {
        queued: u(rows.saturating_sub(offered)),
        offered: u(offered),
        bytes: u(bytes),
        oldest_ms: oldest,
        logged_last_minute: u(logged),
    }))
}

/// `(election, rows, bytes)` of every election with a queued row: the API's queue gauge.
pub fn queue_totals(conn: &Connection) -> Result<Vec<(ElectionId, u64, u64)>, HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT election_id, queued_rows, queued_bytes FROM elections WHERE queued_rows > 0",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    rows.map(|r| {
        let (e, n, b) = r?;
        Ok((d32(e)?, u(n), u(b)))
    })
    .collect()
}
