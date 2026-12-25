//! Retention (SPEC.md "Retention"): after the terminal transaction, a purge deletes what the
//! audit does not need, in bounded transactions, and the file gives the space back. Schema 19
//! records the purge and lets it delete the rows the purge takes, of terminal elections only.
use rusqlite::{Connection, TransactionBehavior, params};
use wardens_protocol::state::ElectionState;
use wardens_protocol::{Digest, ElectionId};

use super::{HubStoreError, state_of};
use crate::bodies::FileBodies;

const TERMINAL: &str =
    "('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent')";

/// What schema 19 adds to 18: `elections.purged_at`, and the `no_delete` triggers of the
/// purged tables relaxed to terminal elections (a complaint a frozen Ready lists stays). A new
/// file and a migrated one both run it; `downgrade_to_18` undoes it.
pub const HUB_SCHEMA_19: &str = r#"
-- When the purge of a terminal election ended (unix ms); NULL before.
ALTER TABLE elections ADD COLUMN purged_at INTEGER;

DROP TRIGGER IF EXISTS quarantine_no_delete;
CREATE TRIGGER quarantine_no_delete BEFORE DELETE ON quarantine
WHEN NOT EXISTS (SELECT 1 FROM elections WHERE election_id = OLD.election_id AND state IN
    ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent'))
BEGIN SELECT RAISE(ABORT, 'quarantine rows are kept'); END;
DROP TRIGGER IF EXISTS readys_no_delete;
CREATE TRIGGER readys_no_delete BEFORE DELETE ON readys
WHEN NOT EXISTS (SELECT 1 FROM elections WHERE election_id = OLD.election_id AND state IN
    ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent'))
BEGIN SELECT RAISE(ABORT, 'readys are written once'); END;
DROP TRIGGER IF EXISTS ready_entries_no_delete;
CREATE TRIGGER ready_entries_no_delete BEFORE DELETE ON ready_entries
WHEN NOT EXISTS (SELECT 1 FROM elections WHERE election_id = OLD.election_id AND state IN
    ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent'))
BEGIN SELECT RAISE(ABORT, 'ready entries are written once'); END;
DROP TRIGGER IF EXISTS rejected_partials_no_delete;
CREATE TRIGGER rejected_partials_no_delete BEFORE DELETE ON rejected_partials
WHEN NOT EXISTS (SELECT 1 FROM elections WHERE election_id = OLD.election_id AND state IN
    ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent'))
BEGIN SELECT RAISE(ABORT, 'rejected_partials are written once'); END;
-- A complaint that a frozen Ready of its warden lists justifies an excluded package: kept.
DROP TRIGGER IF EXISTS complaints_no_delete;
CREATE TRIGGER complaints_no_delete BEFORE DELETE ON complaints
WHEN NOT EXISTS (SELECT 1 FROM elections WHERE election_id = OLD.election_id AND state IN
    ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent'))
    OR EXISTS (SELECT 1 FROM ready_entries e JOIN readys r
        ON r.election_id = e.election_id AND r.idx = e.idx
        WHERE e.election_id = OLD.election_id AND e.idx = OLD.idx
        AND e.pkg_digest = OLD.pkg_digest AND r.frozen = 1)
BEGIN SELECT RAISE(ABORT, 'complaints are written once'); END;
"#;

/// The `no_delete` triggers of schema 18, restored by [`downgrade_to_18`].
const HUB_SCHEMA_18_TRIGGERS: &str = r#"
DROP TRIGGER quarantine_no_delete;
CREATE TRIGGER IF NOT EXISTS quarantine_no_delete BEFORE DELETE ON quarantine
BEGIN SELECT RAISE(ABORT, 'quarantine rows are kept'); END;
DROP TRIGGER readys_no_delete;
CREATE TRIGGER IF NOT EXISTS readys_no_delete BEFORE DELETE ON readys
BEGIN SELECT RAISE(ABORT, 'readys are written once'); END;
DROP TRIGGER ready_entries_no_delete;
CREATE TRIGGER IF NOT EXISTS ready_entries_no_delete BEFORE DELETE ON ready_entries
BEGIN SELECT RAISE(ABORT, 'ready entries are written once'); END;
DROP TRIGGER rejected_partials_no_delete;
CREATE TRIGGER IF NOT EXISTS rejected_partials_no_delete BEFORE DELETE ON rejected_partials
BEGIN SELECT RAISE(ABORT, 'rejected_partials are written once'); END;
DROP TRIGGER complaints_no_delete;
CREATE TRIGGER IF NOT EXISTS complaints_no_delete BEFORE DELETE ON complaints
BEGIN SELECT RAISE(ABORT, 'complaints are written once'); END;
ALTER TABLE elections DROP COLUMN purged_at;
"#;

/// Schema 18 to 19 inside `open`'s transaction.
pub(super) fn migrate_18_to_19(tx: &rusqlite::Transaction<'_>) -> Result<(), HubStoreError> {
    tx.execute_batch(HUB_SCHEMA_19)?;
    Ok(())
}

/// Takes a schema 19 file back to 18 (`wardens-hub --downgrade-schema 18`) in one transaction.
/// What a purge deleted stays deleted.
pub fn downgrade_to_18(path: &std::path::Path) -> Result<(), HubStoreError> {
    let _lock = super::lock_data_dir(path.parent().unwrap_or(std::path::Path::new(".")))?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 19 {
        return Err(HubStoreError::Schema(format!(
            "version {version}: only a version 19 file goes back to 18"
        )));
    }
    tx.execute_batch(HUB_SCHEMA_18_TRIGGERS)?;
    tx.pragma_update(None, "user_version", 18)?;
    tx.commit()?;
    Ok(())
}

/// Terminal elections whose purge has not ended, oldest first.
pub fn unpurged(conn: &Connection) -> Result<Vec<ElectionId>, HubStoreError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT election_id FROM elections WHERE state IN {TERMINAL} AND purged_at IS NULL
         ORDER BY rowid"
    ))?;
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(super::d32(r?)?);
    }
    Ok(out)
}

/// The purge, in order: `(statement, rows per transaction, Finished only)`, about 64 MiB a
/// transaction at most. A Failed election keeps its Readys, refused partials and warden
/// flags: they show why it failed.
const PURGE: [(&str, u32, bool); 8] = [
    (
        "DELETE FROM ingest_refused WHERE election_id = ?1 AND pkg_digest IN
         (SELECT pkg_digest FROM ingest_refused WHERE election_id = ?1 LIMIT ?2)",
        65536,
        false,
    ),
    (
        "DELETE FROM quarantine WHERE rowid IN
         (SELECT rowid FROM quarantine WHERE election_id = ?1 LIMIT ?2)",
        32,
        false,
    ),
    (
        "DELETE FROM complaints WHERE rowid IN (SELECT c.rowid FROM complaints c
         WHERE c.election_id = ?1 AND NOT EXISTS (SELECT 1 FROM ready_entries e JOIN readys r
             ON r.election_id = e.election_id AND r.idx = e.idx
             WHERE e.election_id = c.election_id AND e.idx = c.idx
             AND e.pkg_digest = c.pkg_digest AND r.frozen = 1)
         LIMIT ?2)",
        16,
        false,
    ),
    // The entries of a frozen Ready stay: they are what keeps its complaints above.
    (
        "DELETE FROM ready_entries WHERE election_id = ?1 AND (idx, pkg_digest) IN
         (SELECT e.idx, e.pkg_digest FROM ready_entries e JOIN readys r
             ON r.election_id = e.election_id AND r.idx = e.idx
             WHERE e.election_id = ?1 AND r.frozen = 0 LIMIT ?2)",
        65536,
        false,
    ),
    (
        "DELETE FROM readys WHERE rowid IN
         (SELECT rowid FROM readys WHERE election_id = ?1 AND frozen = 0 LIMIT ?2)",
        1,
        true,
    ),
    (
        "DELETE FROM rejected_partials WHERE rowid IN
         (SELECT rowid FROM rejected_partials WHERE election_id = ?1 LIMIT ?2)",
        16,
        true,
    ),
    (
        "DELETE FROM warden_flags WHERE rowid IN
         (SELECT rowid FROM warden_flags WHERE election_id = ?1 LIMIT ?2)",
        16,
        true,
    ),
    (
        "DELETE FROM running_sums WHERE election_id = ?1 AND ?2 > 0",
        1,
        false,
    ),
];

/// [`purge_step_with`] the body files beside `conn`'s file.
pub fn purge_step(
    conn: &mut Connection,
    eid: &ElectionId,
    now_ms: i64,
) -> Result<bool, HubStoreError> {
    let files = FileBodies::of(conn);
    purge_step_with(conn, &files, eid, now_ms)
}

/// One purge transaction of a terminal election: what [`super::purge_cts`] left (nothing in the
/// hub, whose passes run it first), then, `secure_delete` off, the next chunk of [`PURGE`], then the next chunk of proofs ([`purge_proofs`]), or, once nothing is left,
/// `purged_at`. Returns whether the purge has ended.
pub fn purge_step_with(
    conn: &mut Connection,
    files: &FileBodies,
    eid: &ElectionId,
    now_ms: i64,
) -> Result<bool, HubStoreError> {
    if super::purge_cts(conn, eid, super::keys::OFFLINE_ROWS)? > 0 {
        return Ok(false);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let state = state_of(&tx, eid)?;
    let finished = state == ElectionState::Finished;
    for (sql, limit, finished_only) in PURGE {
        if finished_only && !finished {
            continue;
        }
        if tx.execute(sql, params![eid.as_slice(), limit])? > 0 {
            tx.commit()?;
            return Ok(false);
        }
    }
    let proofs = purges_proofs(&tx, eid)?;
    drop(tx);
    if proofs && purge_proofs(conn, files, eid, finished)? > 0 {
        return Ok(false);
    }
    conn.execute(
        "UPDATE elections SET purged_at = ?2 WHERE election_id = ?1",
        params![eid.as_slice(), now_ms],
    )?;
    *files.purge_keep.lock().unwrap_or_else(|p| p.into_inner()) = None;
    Ok(true)
}

/// The proof purge's state for one election: the package digests whose proofs stay (the counted
/// set of a `Finished` election, none of a failed one) and the last body id it looked at.
pub struct PurgeKeep {
    eid: ElectionId,
    keep: std::collections::HashSet<Digest>,
    after: i64,
}

/// Proof bytes one purge transaction takes at most, and bodies.
const PROOF_CHUNK_BYTES: u64 = 64 << 20;
const PROOF_CHUNK_BODIES: usize = 256;

/// The next chunk of the proof purge (SPEC.md "Retention"), all of it on `conn`: the hub runs its
/// parts apart ([`next_proofs`], [`ProofChunk`]). Returns the bodies purged, 0 once none is left.
pub fn purge_proofs(
    conn: &mut Connection,
    files: &FileBodies,
    eid: &ElectionId,
    finished: bool,
) -> Result<usize, HubStoreError> {
    let Some(mut chunk) = scan_proofs(conn, files, eid, finished)? else {
        return Ok(0);
    };
    super::writer_jobs::phase("envs", || chunk.write_envs(files))?;
    chunk.mark(conn, files)?;
    Ok(chunk.bodies.len())
}

/// The next chunk of the proof purge of a terminal election, only read: `None` once no proof is
/// left to purge, or if the election keeps its proofs.
pub fn next_proofs(
    conn: &Connection,
    files: &FileBodies,
    eid: &ElectionId,
) -> Result<Option<ProofChunk>, HubStoreError> {
    let state = state_of(conn, eid)?;
    if !state.is_terminal() {
        return Err(HubStoreError::InvalidState(state));
    }
    if !purges_proofs(conn, eid)? {
        return Ok(None);
    }
    scan_proofs(conn, files, eid, state == ElectionState::Finished)
}

fn purges_proofs(conn: &Connection, eid: &ElectionId) -> Result<bool, HubStoreError> {
    Ok(conn.query_row(
        "SELECT proof_purge FROM elections WHERE election_id = ?1",
        params![eid.as_slice()],
        |r| r.get(0),
    )?)
}

/// Bodies whose proofs go in one transaction.
pub struct ProofChunk {
    eid: ElectionId,
    /// Body id, address, envelope length and whether its envelope file is written.
    bodies: Vec<(i64, Digest, u64, bool)>,
    /// The scan position once the chunk is marked.
    after: i64,
}

impl ProofChunk {
    /// Writes and fsyncs each envelope file, off the writer: a terminal election's logged bodies
    /// change only by its purge, and nothing reads the file while the body's own is there.
    pub fn write_envs(&mut self, files: &FileBodies) -> Result<(), HubStoreError> {
        let io = |e: std::io::Error| HubStoreError::Bodies(e.to_string());
        let mut dirs = std::collections::BTreeSet::new();
        for (id, hash, env_len, written) in &mut self.bodies {
            if files.stopped() {
                return Err(HubStoreError::Corrupt("writer stopped"));
            }
            match files.write_env(&self.eid, hash, *env_len).map_err(io)? {
                Some(dir) => {
                    dirs.insert(dir);
                    *written = true;
                }
                None => tracing::error!(
                    body = id,
                    "ballot body file missing: its proof is not purged"
                ),
            }
        }
        crate::bodies::sync_dirs(&dirs).map_err(io)
    }

    /// One transaction: marks the bodies with an envelope file purged, which lists their own files
    /// for the writer to unlink after the commit.
    pub fn mark(&self, conn: &mut Connection, files: &FileBodies) -> Result<(), HubStoreError> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (id, _, env_len, _) in self.bodies.iter().filter(|b| b.3) {
            tx.prepare_cached("UPDATE ballot_bodies SET proof_purged = 1, len = ?2 WHERE id = ?1")?
                .execute(params![id, i64::try_from(*env_len).unwrap_or(i64::MAX)])?;
        }
        tx.commit()?;
        if let Some(k) = (files
            .purge_keep
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_mut())
        .filter(|k| k.eid == self.eid)
        {
            k.after = self.after;
        }
        Ok(())
    }
}

fn scan_proofs(
    conn: &Connection,
    files: &FileBodies,
    eid: &ElectionId,
    finished: bool,
) -> Result<Option<ProofChunk>, HubStoreError> {
    let mut cache = files.purge_keep.lock().unwrap_or_else(|p| p.into_inner());
    if cache.as_ref().is_none_or(|k| k.eid != *eid) {
        let keep = if finished {
            // No frozen set to tell the counted proofs by: every proof stays.
            if super::stored_exclusion_set(conn, eid)?.is_none() {
                return Ok(None);
            }
            let params = super::load_election(conn, eid)?
                .ok_or(HubStoreError::NotFound)?
                .params;
            super::counted(conn, &params)?
                .into_iter()
                .map(|p| p.digest)
                .collect()
        } else {
            Default::default()
        };
        *cache = Some(PurgeKeep {
            eid: *eid,
            keep,
            after: 0,
        });
    }
    let Some(state) = cache.as_mut() else {
        return Ok(None);
    };
    type Row = (i64, Vec<u8>, Vec<u8>, i64, i64);
    let mut todo = Vec::new();
    // The scan moves on only once this chunk is committed: a failed one is tried again.
    let (mut bytes, mut after) = (0u64, state.after);
    loop {
        let rows: Vec<Row> = conn
            .prepare_cached(
                "SELECT b.id, p.pkg_digest, b.body_hash, b.len, b.env_len
                 FROM ballot_bodies b JOIN log_packages p ON p.body_id = b.id
                 WHERE b.election_id = ?1 AND b.id > ?2 AND b.proof_purged = 0
                     AND b.len > b.env_len
                 ORDER BY b.id LIMIT 1024",
            )?
            .query_map(params![eid.as_slice(), after], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<Result<_, _>>()?;
        if rows.is_empty() {
            break;
        }
        for (id, digest, hash, len, env_len) in rows {
            if todo.len() >= PROOF_CHUNK_BODIES || bytes >= PROOF_CHUNK_BYTES {
                break;
            }
            after = id;
            if state.keep.contains(&super::d32(digest)?) {
                continue;
            }
            let u = |v: i64| u64::try_from(v).unwrap_or(0);
            bytes = bytes.saturating_add(u(len - env_len));
            todo.push((id, super::d32(hash)?, u(env_len), false));
        }
        if todo.len() >= PROOF_CHUNK_BODIES || bytes >= PROOF_CHUNK_BYTES {
            break;
        }
    }
    if todo.is_empty() {
        state.after = after;
        return Ok(None);
    }
    Ok(Some(ProofChunk {
        eid: *eid,
        bodies: todo,
        after,
    }))
}

/// `PRAGMA auto_vacuum` value of incremental mode.
pub const AUTO_VACUUM_INCREMENTAL: i64 = 2;

/// One `incremental_vacuum` step of at most `max_pages` pages; returns the pages freed (0 when
/// the free list is empty or the file is not in incremental mode).
pub fn vacuum_step(conn: &mut Connection, max_pages: i64) -> Result<i64, HubStoreError> {
    let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
    let free: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    if mode != AUTO_VACUUM_INCREMENTAL || free == 0 {
        return Ok(0);
    }
    let n = max_pages.clamp(1, free);
    let mut stmt = conn.prepare(&format!("PRAGMA incremental_vacuum({n})"))?;
    let mut rows = stmt.query([])?;
    // Each step of the statement frees one page.
    while rows.next()?.is_some() {}
    Ok(n)
}

/// `wal_checkpoint(TRUNCATE)`; `false` when a reader kept the WAL from truncating.
pub fn truncate_wal(conn: &mut Connection) -> Result<bool, HubStoreError> {
    Ok(conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        r.get::<_, i64>(0)
    })? == 0)
}

/// File sizes, in bytes, before and after [`vacuum`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vacuumed {
    pub before: u64,
    pub after: u64,
}

/// `wardens-hub --vacuum`, offline (SPEC.md "Retention"): switches the file to incremental
/// auto-vacuum and rewrites it. Refused while an election is not terminal (the copy would hold
/// its ciphertexts) or with less free space than twice the file.
pub fn vacuum(path: &std::path::Path) -> Result<Vacuumed, HubStoreError> {
    let refuse = |why: String| HubStoreError::Schema(format!("vacuum refused: {why}"));
    let _lock = super::lock_data_dir(path.parent().unwrap_or(std::path::Path::new(".")))?;
    // Before `open`, which would upgrade the file: a refused vacuum leaves it as it was.
    if path.exists() {
        let ro = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let live: i64 = ro.query_row(
            &format!("SELECT count(*) FROM elections WHERE state NOT IN {TERMINAL}"),
            [],
            |r| r.get(0),
        )?;
        if live > 0 {
            return Err(refuse(format!(
                "{live} elections are not finished or failed"
            )));
        }
    }
    let mut conn = super::open(path)?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let size = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let before = size(path);
    let free = crate::ingest::free_bytes(dir).map_err(|e| refuse(format!("free space: {e}")))?;
    if free < before.saturating_mul(2) {
        return Err(refuse(format!(
            "{free} bytes free, {} needed (twice the file)",
            before.saturating_mul(2)
        )));
    }
    super::keys::purge_all_cts(&mut conn)?;
    let dir = dir
        .to_str()
        .ok_or_else(|| refuse("data dir is not UTF-8".into()))?;
    conn.execute_batch(&format!(
        "PRAGMA temp_store_directory = '{}'",
        dir.replace('\'', "''")
    ))?;
    conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    conn.execute_batch("VACUUM")?;
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
    if mode != AUTO_VACUUM_INCREMENTAL {
        return Err(refuse(format!("auto_vacuum is {mode} after VACUUM")));
    }
    drop(conn);
    Ok(Vacuumed {
        before,
        after: size(path),
    })
}
