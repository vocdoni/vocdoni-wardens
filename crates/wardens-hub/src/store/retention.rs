//! Retention (SPEC.md "Retention"): after the terminal transaction, a purge deletes what the
//! audit does not need, in bounded transactions, and the file gives the space back. Schema 19
//! records the purge and lets it delete the rows the purge takes, of terminal elections only.
use rusqlite::{Connection, TransactionBehavior, params};
use wardens_protocol::ElectionId;
use wardens_protocol::state::ElectionState;

use super::{HubStoreError, state_of};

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

/// The purge, in this order: `(statement, rows per transaction, Finished only)`. Every row
/// stays within about 64 MiB a transaction (a quarantine row holds a package and its proof, a
/// complaint its proof, a Ready one entry per package it lists). A Failed election keeps its
/// Readys, reports, refused partials and warden flags: they show why it failed.
const PURGE: [(&str, u32, bool); 9] = [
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
        "DELETE FROM exclusion_reports WHERE rowid IN
         (SELECT rowid FROM exclusion_reports WHERE election_id = ?1 AND frozen = 0 LIMIT ?2)",
        64,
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

/// One purge transaction of a terminal election, `secure_delete` off: the next chunk of
/// [`PURGE`], or, once nothing is left, `purged_at`. Returns whether the purge has ended.
pub fn purge_step(
    conn: &mut Connection,
    eid: &ElectionId,
    now_ms: i64,
) -> Result<bool, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let state = state_of(&tx, eid)?;
    if !state.is_terminal() {
        return Err(HubStoreError::InvalidState(state));
    }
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
    tx.execute(
        "UPDATE elections SET purged_at = ?2 WHERE election_id = ?1",
        params![eid.as_slice(), now_ms],
    )?;
    tx.commit()?;
    Ok(true)
}

/// `PRAGMA auto_vacuum` value of incremental mode.
pub const AUTO_VACUUM_INCREMENTAL: i64 = 2;

/// Bytes one `incremental_vacuum` step gives back at most.
pub const VACUUM_STEP_BYTES: i64 = 16 * 1024 * 1024;

/// One bounded `incremental_vacuum` step; returns the pages freed (0 when the free list is
/// empty or the file is not in incremental mode).
pub fn vacuum_step(conn: &mut Connection) -> Result<i64, HubStoreError> {
    let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
    let free: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    if mode != AUTO_VACUUM_INCREMENTAL || free == 0 {
        return Ok(0);
    }
    let page: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    let n = (VACUUM_STEP_BYTES / page.max(1)).clamp(1, free);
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

/// `wardens-hub --vacuum`, offline: switches the file to incremental auto-vacuum and rewrites
/// it with the temporary copy in the data directory (SPEC.md "Retention"). Refused while an
/// election is not terminal (the copy would hold its ciphertexts), or with less free space than
/// twice the file.
pub fn vacuum(path: &std::path::Path) -> Result<Vacuumed, HubStoreError> {
    let refuse = |why: String| HubStoreError::Schema(format!("vacuum refused: {why}"));
    let _lock = super::lock_data_dir(path.parent().unwrap_or(std::path::Path::new(".")))?;
    let conn = super::open(path)?;
    let live: i64 = conn.query_row(
        &format!("SELECT count(*) FROM elections WHERE state NOT IN {TERMINAL}"),
        [],
        |r| r.get(0),
    )?;
    if live > 0 {
        return Err(refuse(format!(
            "{live} elections are not finished or failed"
        )));
    }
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
