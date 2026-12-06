//! Warden sqlite store (D9): schema and the D7.8 publish-once primitives. No secrets are stored
//! here (D8): the election seed is a file (`secrets.rs`), so `secure_delete` is off.
use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use wardens_protocol::batch::{CustodyAck, LogEntryInfo};
use wardens_protocol::complaint::complaint_digest;
use wardens_protocol::freeze::Freeze;
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{ExclusionSet, FinalManifest, LoggedPackage};
use wardens_protocol::wire::{WardenToHub, decode, encode};
use wardens_protocol::zero::ZeroPackage;
use wardens_protocol::{Digest, ElectionId, VoterId};

pub const NODE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS elections (
    election_id       BLOB PRIMARY KEY CHECK (length(election_id) = 32),
    params            BLOB NOT NULL,              -- canonical(params)
    organizer_sig     BLOB NOT NULL,
    my_index          INTEGER NOT NULL CHECK (my_index BETWEEN 1 AND 16),
    election_key      BLOB NOT NULL,              -- postcard WardenElectionKey (public), re-sent on repeat requests
    genesis           BLOB,                       -- log_head_genesis from the verified key set (NULL until Ready)
    end_time          INTEGER NOT NULL,
    hub_state         TEXT NOT NULL,              -- last observed ElectionState::as_db_str()
    closing_seen      INTEGER NOT NULL DEFAULT 0, -- 1 once Closing or later was seen: refuse offers
    halted            INTEGER NOT NULL DEFAULT 0, -- 1 after ConflictingTallyInput: publish nothing more
    secrets_destroyed INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS batches (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    batch_no    INTEGER NOT NULL CHECK (batch_no >= 0),
    d_b         BLOB NOT NULL,
    prev_head   BLOB NOT NULL,
    k           INTEGER NOT NULL CHECK (k >= 1),
    committed   INTEGER NOT NULL DEFAULT 0 CHECK (committed IN (0, 1)),
    log_head    BLOB,                             -- set when committed
    PRIMARY KEY (election_id, batch_no)
) STRICT;

-- The package bytes live in package_blobs so that a status update rewrites only this narrow row
-- and the status scans never walk a blob's overflow pages.
CREATE TABLE IF NOT EXISTS packages (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    pkg_digest  BLOB NOT NULL,
    voter_id    BLOB NOT NULL,                    -- the package's identity field (handle in v4)
    status      TEXT CHECK (status IN ('ok', 'bad_transport')), -- NULL until opened
    nonce       BLOB,                             -- header nonce; NULL if the bytes are too short
    PRIMARY KEY (election_id, batch_no, position),
    FOREIGN KEY (election_id, batch_no) REFERENCES batches(election_id, batch_no) ON DELETE CASCADE
) STRICT;
CREATE INDEX IF NOT EXISTS packages_by_digest ON packages(election_id, pkg_digest);
CREATE INDEX IF NOT EXISTS packages_unopened ON packages(election_id, batch_no, position)
    WHERE status IS NULL;

CREATE TABLE IF NOT EXISTS package_blobs (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    bytes       BLOB NOT NULL,                    -- CanonicalPackage (public)
    PRIMARY KEY (election_id, batch_no, position),
    FOREIGN KEY (election_id, batch_no, position)
        REFERENCES packages(election_id, batch_no, position) ON DELETE CASCADE
) STRICT;

CREATE TABLE IF NOT EXISTS acks (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    d_b         BLOB NOT NULL,
    ack         BLOB NOT NULL,                    -- postcard CustodyAck
    PRIMARY KEY (election_id, batch_no, d_b)
) STRICT;

-- D7.8 warden binding: one row per election, written once by INSERT, never updated.
CREATE TABLE IF NOT EXISTS tally_manifest (
    election_id   BLOB PRIMARY KEY,
    batch_count   INTEGER NOT NULL,
    manifest_head BLOB NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS tally_exclusion (
    election_id      BLOB PRIMARY KEY,
    manifest_head    BLOB NOT NULL,
    exclusion_digest BLOB NOT NULL,
    excluded         BLOB NOT NULL                -- postcard Vec<Digest>
) STRICT;

-- The warden's own exclusion report (verified elections: its Ready), re-sent unchanged.
CREATE TABLE IF NOT EXISTS exclusion_report (
    election_id BLOB PRIMARY KEY,
    message     BLOB NOT NULL                     -- postcard WardenToHub::ExclusionReport or ::Ready
) STRICT;

-- D7.8 publication: exactly one signed PartialResult or Abstain per election.
CREATE TABLE IF NOT EXISTS tally_output (
    election_id BLOB PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('partial', 'abstain')),
    message     BLOB NOT NULL                     -- postcard WardenToHub, sent byte-identical
) STRICT;

-- Verified elections: the one freeze this warden acked, written once.
CREATE TABLE IF NOT EXISTS freeze_ack (
    election_id BLOB PRIMARY KEY,
    freeze      BLOB NOT NULL,                    -- postcard Freeze
    message     BLOB NOT NULL                     -- postcard WardenToHub::FreezeAck, re-sent unchanged
) STRICT;

-- Verified elections: one complaint per package this warden cannot open, proved in the
-- background as soon as the open fails, and kept across restarts.
CREATE TABLE IF NOT EXISTS complaints (
    election_id BLOB NOT NULL,
    pkg_digest  BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    state       TEXT NOT NULL CHECK (state IN ('pending', 'proved', 'skipped')),
    proof       BLOB,                             -- set once, when proved
    attempts    INTEGER NOT NULL DEFAULT 0,       -- failed prover runs
    next_try_at INTEGER NOT NULL DEFAULT 0,       -- unix ms; retry backoff after a failure
    last_error  TEXT,
    PRIMARY KEY (election_id, pkg_digest)
) STRICT;

-- Verified elections: packages of an offer that did not open here (NACKed at custody), kept to
-- prove their complaint; their `complaints` rows have batch_no = position = -1.
CREATE TABLE IF NOT EXISTS quarantine (
    election_id BLOB NOT NULL,
    pkg_digest  BLOB NOT NULL,
    bytes       BLOB NOT NULL,
    PRIMARY KEY (election_id, pkg_digest)
) STRICT;
-- Verified elections: this warden's flag-key encapsulation and tag. Kf_i itself is never stored:
-- it decapsulates from `ct` with the election seed, so it goes with the seed (and this row).
CREATE TABLE IF NOT EXISTS flag_keys (
    election_id BLOB PRIMARY KEY,
    ct          BLOB NOT NULL,
    tag         BLOB NOT NULL,
    ack         BLOB NOT NULL                     -- postcard WardenToHub::FlagKeyAck, re-sent unchanged
) STRICT;
-- Verified elections: the committee's zero packages (RC1), one per dealer. `mine = 1` is the one
-- this warden dealt (its reply re-sent unchanged); the others are the hub's copies, fetched at
-- the close. `status` is whether it opens here; a complaint row of one has batch_no = -2.
CREATE TABLE IF NOT EXISTS zero_packages (
    election_id BLOB NOT NULL,
    dealer      INTEGER NOT NULL CHECK (dealer BETWEEN 1 AND 16),
    pkg_digest  BLOB NOT NULL,
    zero        BLOB NOT NULL,                    -- postcard ZeroPackage
    mine        INTEGER NOT NULL DEFAULT 0 CHECK (mine IN (0, 1)),
    message     BLOB,                             -- mine: postcard WardenToHub::ZeroPackage
    status      TEXT CHECK (status IN ('ok', 'bad_transport')),
    PRIMARY KEY (election_id, dealer)
) STRICT;
CREATE TRIGGER IF NOT EXISTS zero_packages_immutable BEFORE UPDATE OF pkg_digest, zero, mine, message
ON zero_packages
BEGIN SELECT RAISE(ABORT, 'a zero package is written once'); END;
CREATE TRIGGER IF NOT EXISTS complaints_proof_once BEFORE UPDATE ON complaints
WHEN OLD.proof IS NOT NULL AND NEW.proof IS NOT OLD.proof
BEGIN SELECT RAISE(ABORT, 'a complaint proof is written once'); END;

CREATE TRIGGER IF NOT EXISTS freeze_ack_immutable BEFORE UPDATE ON freeze_ack
BEGIN SELECT RAISE(ABORT, 'freeze_ack is immutable'); END;
CREATE TRIGGER IF NOT EXISTS freeze_ack_no_delete BEFORE DELETE ON freeze_ack
BEGIN SELECT RAISE(ABORT, 'freeze_ack is append-only'); END;
CREATE TRIGGER IF NOT EXISTS tally_manifest_immutable BEFORE UPDATE ON tally_manifest
BEGIN SELECT RAISE(ABORT, 'tally_manifest is immutable'); END;
CREATE TRIGGER IF NOT EXISTS tally_exclusion_immutable BEFORE UPDATE ON tally_exclusion
BEGIN SELECT RAISE(ABORT, 'tally_exclusion is immutable'); END;
CREATE TRIGGER IF NOT EXISTS tally_output_immutable BEFORE UPDATE ON tally_output
BEGIN SELECT RAISE(ABORT, 'tally_output is immutable'); END;
CREATE TRIGGER IF NOT EXISTS tally_output_no_delete BEFORE DELETE ON tally_output
BEGIN SELECT RAISE(ABORT, 'tally_output is append-only'); END;
"#;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("stored bytes do not decode: {0}")]
    Decode(#[from] wardens_protocol::error::DecodeError),
    #[error("election {0:?} is halted after a conflicting tally input")]
    Halted(ElectionId),
    #[error("signing failed: {0}")]
    Sign(String),
    #[error("no manifest bound for election {0:?}")]
    ManifestNotBound(ElectionId),
    #[error("batch {0} is already committed with a different D_b")]
    CommittedBatch(u32),
    #[error("stored value out of range: {0}")]
    Corrupt(&'static str),
    #[error("unsupported warden database schema: {0}")]
    Schema(String),
    #[error("package {position}: its {what} repeats in the batch or the stored log")]
    Duplicate { position: u32, what: &'static str },
}

/// Schema version kept in `PRAGMA user_version`. Version 0 is the unversioned layout with
/// `bytes` and `status` in one `packages` row; [`open`] migrates it in place. Version 2 adds
/// `freeze_ack`, which `NODE_SCHEMA` creates if missing; version 3 the `nonce` column; version 4
/// the `complaints` queue, also created by `NODE_SCHEMA`; version 5 its `proof_digest` and
/// `uploaded` columns and the `quarantine` table; version 6 the `flag_keys` table, created by
/// `NODE_SCHEMA` too; version 7 the `zero_packages` table, likewise.
pub const NODE_SCHEMA_VERSION: i64 = 7;

/// `packages` columns of the version 0 layout, in table order.
const V0_PACKAGE_COLUMNS: [&str; 7] = [
    "election_id",
    "batch_no",
    "position",
    "pkg_digest",
    "voter_id",
    "bytes",
    "status",
];

/// Version 0 to 1, run after `NODE_SCHEMA` has created `package_blobs`.
const MIGRATE_V0_TO_V1: &str = r#"
INSERT INTO package_blobs (election_id, batch_no, position, bytes)
    SELECT election_id, batch_no, position, bytes FROM packages;
ALTER TABLE packages DROP COLUMN bytes;
"#;

/// Version 2 to 3, for a `packages` table without `nonce`: the column, filled from the blobs.
const ADD_NONCE: &str = r#"
ALTER TABLE packages ADD COLUMN nonce BLOB;
UPDATE packages SET nonce = (
    SELECT substr(b.bytes, 66, 32) FROM package_blobs b
    WHERE b.election_id = packages.election_id AND b.batch_no = packages.batch_no
      AND b.position = packages.position AND length(b.bytes) >= 97);
"#;

/// Created after `nonce` exists (a version 0 to 2 table gets it from [`ADD_NONCE`]).
const NONCE_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS packages_by_nonce ON packages(election_id, voter_id, nonce);";

/// Opens (or creates) the warden DB with WAL, `synchronous=FULL` and `secure_delete=OFF`, then
/// brings the schema to [`NODE_SCHEMA_VERSION`]. A newer or unknown layout is refused.
pub fn open(path: &std::path::Path) -> Result<Connection, StoreError> {
    let mut conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    // Every table holds public data (D8), so zeroing freed pages would only add writes.
    conn.pragma_update(None, "secure_delete", "OFF")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    migrate(&mut conn)?;
    Ok(conn)
}

fn schema_version(conn: &Connection) -> Result<i64, StoreError> {
    Ok(conn.query_row("PRAGMA user_version", [], |r| r.get(0))?)
}

/// Creates or upgrades the schema in one IMMEDIATE transaction, so a crash leaves either the
/// old layout or the new one.
fn migrate(conn: &mut Connection) -> Result<(), StoreError> {
    if schema_version(conn)? == NODE_SCHEMA_VERSION {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let from = schema_version(&tx)?;
    match from {
        NODE_SCHEMA_VERSION => return Ok(()),
        0..=6 => {}
        v => {
            return Err(StoreError::Schema(format!(
                "version {v} is not supported (this build reads version {NODE_SCHEMA_VERSION})"
            )));
        }
    }
    let columns = package_columns(&tx)?;
    // Version 0 only; no `packages` table: a new database, or one created only in part.
    let from_v0 = from == 0 && !columns.is_empty();
    if from_v0 && columns != V0_PACKAGE_COLUMNS {
        return Err(StoreError::Schema(format!(
            "unversioned database with unknown packages columns {columns:?}"
        )));
    }
    tx.execute_batch(NODE_SCHEMA)?;
    let mut migrated = None;
    if from_v0 {
        let rows: i64 = tx.query_row("SELECT COUNT(*) FROM packages", [], |r| r.get(0))?;
        tracing::info!(
            packages = rows,
            "migrating warden.db to schema version {NODE_SCHEMA_VERSION}; needs free disk of \
             about twice the database and cannot be undone"
        );
        tx.execute_batch(MIGRATE_V0_TO_V1)?;
        migrated = Some(rows);
    }
    if !package_columns(&tx)?.iter().any(|c| c == "nonce") {
        tx.execute_batch(ADD_NONCE)?;
    }
    tx.execute_batch(NONCE_INDEX)?;
    let cols: Vec<String> = tx
        .prepare("SELECT name FROM pragma_table_info('complaints') ORDER BY cid")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if !cols.iter().any(|c| c == "proof_digest") {
        add_complaint_columns(&tx)?;
    }
    tx.pragma_update(None, "user_version", NODE_SCHEMA_VERSION)?;
    tx.commit()?;
    if from > 0 || migrated.is_some() {
        tracing::info!(
            packages = migrated,
            "warden.db migrated to schema version {NODE_SCHEMA_VERSION} (from {from})"
        );
    }
    Ok(())
}

/// Version 4 to 5: the proof digest of every stored complaint (computed here; SQL cannot) and
/// the upload flag (re-uploading is harmless: the hub keeps the first copy).
fn add_complaint_columns(tx: &Connection) -> Result<(), StoreError> {
    tx.execute_batch(
        "ALTER TABLE complaints ADD COLUMN proof_digest BLOB;
         ALTER TABLE complaints ADD COLUMN uploaded INTEGER NOT NULL DEFAULT 0;",
    )?;
    let rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = tx
        .prepare("SELECT election_id, pkg_digest, proof FROM complaints WHERE proof IS NOT NULL")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    let mut stmt = tx.prepare(
        "UPDATE complaints SET proof_digest = ?3 WHERE election_id = ?1 AND pkg_digest = ?2",
    )?;
    for (eid, d, proof) in rows {
        stmt.execute(params![eid, d, complaint_digest(&proof).as_slice()])?;
    }
    Ok(())
}

fn package_columns(conn: &Connection) -> Result<Vec<String>, StoreError> {
    Ok(conn
        .prepare("SELECT name FROM pragma_table_info('packages') ORDER BY cid")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?)
}

/// Outcome of binding a tally input (D7.8 rule 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// First time: stored now.
    Fresh,
    /// Same value as the stored one: idempotent.
    Same,
    /// Different value: the election is now halted; answer `ConflictingTallyInput`.
    Conflict,
}

fn halt(conn: &Connection, eid: &ElectionId) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE elections SET halted = 1 WHERE election_id = ?1",
        params![eid.as_slice()],
    )?;
    tracing::error!(election = %wardens_protocol::wire::hex32(eid), "conflicting tally input; election halted");
    Ok(())
}

pub fn is_halted(conn: &Connection, eid: &ElectionId) -> Result<bool, StoreError> {
    let v: Option<i64> = conn
        .query_row(
            "SELECT halted FROM elections WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(v == Some(1))
}

/// First `TallyStart` binds `manifest_head`; a later different manifest halts the election.
pub fn bind_manifest(conn: &mut Connection, m: &FinalManifest) -> Result<Binding, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO tally_manifest (election_id, batch_count, manifest_head) VALUES (?1, ?2, ?3)",
        params![m.election_id.as_slice(), m.batch_count, m.manifest_head.as_slice()],
    )?;
    let out = if inserted == 1 {
        Binding::Fresh
    } else {
        let (count, head): (u32, Vec<u8>) = tx.query_row(
            "SELECT batch_count, manifest_head FROM tally_manifest WHERE election_id = ?1",
            params![m.election_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if count == m.batch_count && head == m.manifest_head {
            Binding::Same
        } else {
            halt(&tx, &m.election_id)?;
            Binding::Conflict
        }
    };
    tx.commit()?;
    Ok(out)
}

/// First `ExclusionSet` binds `exclusion_digest`. A set whose `manifest_head` differs from the
/// bound manifest, or a later different set, halts the election. Without a bound manifest the
/// set is refused (`ManifestNotBound`) and nothing is bound (preflight F9). The caller checks
/// `set.check()` (digest recomputes) before calling.
pub fn bind_exclusion(conn: &mut Connection, set: &ExclusionSet) -> Result<Binding, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let eid = set.election_id.as_slice();
    let bound_head: Option<Vec<u8>> = tx
        .query_row(
            "SELECT manifest_head FROM tally_manifest WHERE election_id = ?1",
            params![eid],
            |r| r.get(0),
        )
        .optional()?;
    let Some(h) = &bound_head else {
        return Err(StoreError::ManifestNotBound(set.election_id));
    };
    if h.as_slice() != set.manifest_head.as_slice() {
        halt(&tx, &set.election_id)?;
        tx.commit()?;
        return Ok(Binding::Conflict);
    }
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO tally_exclusion (election_id, manifest_head, exclusion_digest, excluded)
         VALUES (?1, ?2, ?3, ?4)",
        params![eid, set.manifest_head.as_slice(), set.exclusion_digest.as_slice(), encode(&set.excluded)?],
    )?;
    let out = if inserted == 1 {
        Binding::Fresh
    } else {
        let digest: Vec<u8> = tx.query_row(
            "SELECT exclusion_digest FROM tally_exclusion WHERE election_id = ?1",
            params![eid],
            |r| r.get(0),
        )?;
        if digest == set.exclusion_digest {
            Binding::Same
        } else {
            halt(&tx, &set.election_id)?;
            Binding::Conflict
        }
    };
    tx.commit()?;
    Ok(out)
}

/// The bound `(batch_count, manifest_head)`, if a `TallyStart` was bound.
pub fn bound_manifest(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<(u32, Digest)>, StoreError> {
    let row: Option<(u32, Vec<u8>)> = conn
        .query_row(
            "SELECT batch_count, manifest_head FROM tally_manifest WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    row.map(|(n, h)| Ok((n, to32(h, "manifest_head")?)))
        .transpose()
}

/// The bound `(manifest_head, exclusion_digest, X)` once both inputs are bound.
pub fn bound_tally_inputs(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<(Digest, Digest, Vec<Digest>)>, StoreError> {
    let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT manifest_head, exclusion_digest, excluded FROM tally_exclusion WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((head, digest, excluded)) = row else {
        return Ok(None);
    };
    let to32 = |v: Vec<u8>| -> Result<Digest, StoreError> {
        v.try_into()
            .map_err(|_| StoreError::Decode(wardens_protocol::error::DecodeError::Truncated))
    };
    Ok(Some((to32(head)?, to32(digest)?, decode(&excluded)?)))
}

/// Verified mode: in one IMMEDIATE transaction, refuse if halted; return the stored ack for the
/// same freeze; halt on a different one (`Conflict`); otherwise call `sign` (the `FreezeAck`),
/// store it and commit. The caller checks the freeze first.
pub fn bind_freeze(
    conn: &mut Connection,
    freeze: &Freeze,
    sign: impl FnOnce() -> Result<WardenToHub, StoreError>,
) -> Result<(Binding, Vec<u8>), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let eid = freeze.election_id;
    if is_halted(&tx, &eid)? {
        return Err(StoreError::Halted(eid));
    }
    let encoded = encode(freeze)?;
    let stored: Option<(Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT freeze, message FROM freeze_ack WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let out = match stored {
        Some((f, message)) if f == encoded => (Binding::Same, message),
        Some(_) => {
            halt(&tx, &eid)?;
            (Binding::Conflict, Vec::new())
        }
        None => {
            let message = encode(&sign()?)?;
            tx.execute(
                "INSERT INTO freeze_ack (election_id, freeze, message) VALUES (?1, ?2, ?3)",
                params![eid.as_slice(), encoded, message],
            )?;
            (Binding::Fresh, message)
        }
    };
    tx.commit()?;
    Ok(out)
}

/// The freeze this warden acked, if any.
pub fn acked_freeze(conn: &Connection, eid: &ElectionId) -> Result<Option<Freeze>, StoreError> {
    let b: Option<Vec<u8>> = conn
        .query_row(
            "SELECT freeze FROM freeze_ack WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(b.map(|b| decode(&b)).transpose()?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind {
    Partial,
    Abstain,
}

impl OutputKind {
    fn as_str(self) -> &'static str {
        match self {
            OutputKind::Partial => "partial",
            OutputKind::Abstain => "abstain",
        }
    }
}

/// The stored tally output, if any (sent byte-identical on every reconnect or request).
pub fn stored_output(conn: &Connection, eid: &ElectionId) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT message FROM tally_output WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?)
}

/// D7.8 rule 3. In one IMMEDIATE transaction: refuse if halted; if an output exists return it
/// unchanged **without calling `sign`**; otherwise call `sign` (which builds and signs the
/// `PartialResult` or `Abstain`), insert it and commit. Returns the bytes to send, which the
/// caller sends only after this returns. Callers serialize per election (one tally task), and the
/// IMMEDIATE lock makes the check-then-sign atomic against any other writer.
pub fn publish_once(
    conn: &mut Connection,
    eid: &ElectionId,
    kind: OutputKind,
    sign: impl FnOnce() -> Result<WardenToHub, StoreError>,
) -> Result<Vec<u8>, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let halted: Option<i64> = tx
        .query_row(
            "SELECT halted FROM elections WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    if halted == Some(1) {
        return Err(StoreError::Halted(*eid));
    }
    let existing: Option<Vec<u8>> = tx
        .query_row(
            "SELECT message FROM tally_output WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(bytes) = existing {
        return Ok(bytes);
    }
    let bytes = encode(&sign()?)?;
    tx.execute(
        "INSERT INTO tally_output (election_id, kind, message) VALUES (?1, ?2, ?3)",
        params![eid.as_slice(), kind.as_str(), bytes],
    )?;
    tx.commit()?;
    Ok(bytes)
}

// ------------------------------------------------------------------ plain CRUD helpers
// Every write below runs in one transaction (or one statement). No secret is ever passed to
// this module: statuses are only `ok | bad_transport` (D8).

/// Per-package result of opening (D6.5.6). The only per-package value derived from secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    BadTransport,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::BadTransport => "bad_transport",
        }
    }

    fn parse(s: Option<String>) -> Result<Option<Status>, StoreError> {
        match s.as_deref() {
            None => Ok(None),
            Some("ok") => Ok(Some(Status::Ok)),
            Some("bad_transport") => Ok(Some(Status::BadTransport)),
            Some(_) => Err(StoreError::Corrupt("package status")),
        }
    }
}

/// One package as stored with its batch (public bytes only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRow {
    pub digest: Digest,
    pub voter_id: VoterId,
    /// `None` for bytes too short to hold the header (they never parse).
    pub nonce: Option<[u8; 32]>,
    pub bytes: Vec<u8>,
}

/// A row of `elections`, decoded.
#[derive(Debug, Clone)]
pub struct ElectionRow {
    pub election_id: ElectionId,
    pub params: ElectionParams,
    pub organizer_sig: Vec<u8>,
    pub my_index: u8,
    /// postcard `WardenElectionKey` (public), re-sent on repeated ceremony requests.
    pub election_key: Vec<u8>,
    pub genesis: Option<Digest>,
    pub end_time: u64,
    pub hub_state: ElectionState,
    pub closing_seen: bool,
    pub halted: bool,
    pub secrets_destroyed: bool,
}

const TERMINAL_STATES: [&str; 4] = [
    "finished",
    "failed_ceremony_timeout",
    "failed_tally_timeout",
    "failed_inconsistent",
];

fn terminal_list() -> String {
    TERMINAL_STATES
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn to32(v: Vec<u8>, what: &'static str) -> Result<Digest, StoreError> {
    v.try_into().map_err(|_| StoreError::Corrupt(what))
}

pub fn insert_election(
    conn: &Connection,
    params: &ElectionParams,
    organizer_sig: &[u8],
    index: u8,
    key_bytes: &[u8],
    now: u64,
) -> Result<(), StoreError> {
    let end = i64::try_from(params.end).map_err(|_| StoreError::Corrupt("end"))?;
    let now = i64::try_from(now).map_err(|_| StoreError::Corrupt("now"))?;
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, my_index, election_key, end_time, hub_state, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            params.election_id.as_slice(),
            params.canonical(),
            organizer_sig,
            index,
            key_bytes,
            end,
            ElectionState::KeyCeremony.as_db_str(),
            now
        ],
    )?;
    Ok(())
}

pub fn has_election(conn: &Connection, eid: &ElectionId) -> Result<bool, StoreError> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM elections WHERE election_id = ?1",
            params![eid.as_slice()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

pub fn election(conn: &Connection, eid: &ElectionId) -> Result<Option<ElectionRow>, StoreError> {
    type Raw = (
        Vec<u8>,
        Vec<u8>,
        u8,
        Vec<u8>,
        Option<Vec<u8>>,
        i64,
        String,
        i64,
        i64,
        i64,
    );
    let raw: Option<Raw> = conn
        .query_row(
            "SELECT params, organizer_sig, my_index, election_key, genesis, end_time, hub_state,
                    closing_seen, halted, secrets_destroyed
             FROM elections WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            },
        )
        .optional()?;
    let Some((params_b, sig, idx, key, genesis, end, state, closing, halted, destroyed)) = raw
    else {
        return Ok(None);
    };
    Ok(Some(ElectionRow {
        election_id: *eid,
        params: ElectionParams::decode_canonical(&params_b)?,
        organizer_sig: sig,
        my_index: idx,
        election_key: key,
        genesis: genesis.map(|g| to32(g, "genesis")).transpose()?,
        end_time: u64::try_from(end).map_err(|_| StoreError::Corrupt("end_time"))?,
        hub_state: ElectionState::from_db_str(&state).ok_or(StoreError::Corrupt("hub_state"))?,
        closing_seen: closing == 1,
        halted: halted == 1,
        secrets_destroyed: destroyed == 1,
    }))
}

fn ids(conn: &Connection, sql: &str) -> Result<Vec<ElectionId>, StoreError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(to32(row?, "election_id")?);
    }
    Ok(out)
}

/// Elections whose last observed hub state is not terminal and whose secrets still exist
/// (reconciliation set, D7.0).
pub fn non_terminal(conn: &Connection) -> Result<Vec<ElectionId>, StoreError> {
    ids(
        conn,
        &format!(
            "SELECT election_id FROM elections WHERE hub_state NOT IN ({}) AND secrets_destroyed = 0
             ORDER BY election_id",
            terminal_list()
        ),
    )
}

/// Terminal elections whose secrets are not yet recorded as destroyed (start-up retry, D8).
pub fn terminal_not_destroyed(conn: &Connection) -> Result<Vec<ElectionId>, StoreError> {
    ids(
        conn,
        &format!(
            "SELECT election_id FROM elections WHERE hub_state IN ({}) AND secrets_destroyed = 0
             ORDER BY election_id",
            terminal_list()
        ),
    )
}

/// Sets the genesis head once. Returns `false` if a different genesis is already stored.
pub fn set_genesis(
    conn: &Connection,
    eid: &ElectionId,
    genesis: &Digest,
) -> Result<bool, StoreError> {
    let n = conn.execute(
        "UPDATE elections SET genesis = ?2
         WHERE election_id = ?1 AND (genesis IS NULL OR genesis = ?2)",
        params![eid.as_slice(), genesis.as_slice()],
    )?;
    Ok(n == 1)
}

/// Records the last observed hub state. A terminal state is never overwritten.
pub fn set_hub_state(
    conn: &Connection,
    eid: &ElectionId,
    state: ElectionState,
) -> Result<(), StoreError> {
    conn.execute(
        &format!(
            "UPDATE elections SET hub_state = ?2 WHERE election_id = ?1 AND hub_state NOT IN ({})",
            terminal_list()
        ),
        params![eid.as_slice(), state.as_db_str()],
    )?;
    Ok(())
}

pub fn set_closing_seen(conn: &Connection, eid: &ElectionId) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE elections SET closing_seen = 1 WHERE election_id = ?1",
        params![eid.as_slice()],
    )?;
    Ok(())
}

pub fn mark_destroyed(conn: &Connection, eid: &ElectionId) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE elections SET secrets_destroyed = 1 WHERE election_id = ?1",
        params![eid.as_slice()],
    )?;
    Ok(())
}

/// Number of locally committed batches and the head after them (`genesis` for none). Batches
/// are committed strictly in order, so they are `0..count`.
pub fn committed_count_and_head(
    conn: &Connection,
    eid: &ElectionId,
    genesis: &Digest,
) -> Result<(u32, Digest), StoreError> {
    let count: u32 = conn.query_row(
        "SELECT COUNT(*) FROM batches WHERE election_id = ?1 AND committed = 1",
        params![eid.as_slice()],
        |r| r.get(0),
    )?;
    let Some(last) = count.checked_sub(1) else {
        return Ok((0, *genesis));
    };
    let head: Option<Vec<u8>> = conn.query_row(
        "SELECT log_head FROM batches WHERE election_id = ?1 AND batch_no = ?2 AND committed = 1",
        params![eid.as_slice(), last],
        |r| r.get(0),
    )?;
    Ok((
        count,
        to32(head.ok_or(StoreError::Corrupt("log_head"))?, "log_head")?,
    ))
}

/// `(d_b, log_head)` of committed batch `n`.
pub fn committed_entry(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
) -> Result<Option<(Digest, Digest)>, StoreError> {
    let row: Option<(Vec<u8>, Option<Vec<u8>>)> = conn
        .query_row(
            "SELECT d_b, log_head FROM batches WHERE election_id = ?1 AND batch_no = ?2 AND committed = 1",
            params![eid.as_slice(), n],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    row.map(|(d, h)| {
        Ok((
            to32(d, "d_b")?,
            to32(h.ok_or(StoreError::Corrupt("log_head"))?, "log_head")?,
        ))
    })
    .transpose()
}

/// `(prev_head, d_b)` of the pending (uncommitted) entry for batch `n`.
pub fn pending(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
) -> Result<Option<(Digest, Digest)>, StoreError> {
    let row: Option<(Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT prev_head, d_b FROM batches WHERE election_id = ?1 AND batch_no = ?2 AND committed = 0",
            params![eid.as_slice(), n],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    row.map(|(p, d)| Ok((to32(p, "prev_head")?, to32(d, "d_b")?)))
        .transpose()
}

fn insert_batch(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    n: u32,
    prev_head: &Digest,
    d_b: &Digest,
    log_head: Option<&Digest>,
    packages: &[PackageRow],
) -> Result<(), StoreError> {
    let k = u32::try_from(packages.len()).map_err(|_| StoreError::Corrupt("K"))?;
    tx.execute(
        "INSERT INTO batches (election_id, batch_no, d_b, prev_head, k, committed, log_head)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            eid.as_slice(),
            n,
            d_b.as_slice(),
            prev_head.as_slice(),
            k,
            i64::from(log_head.is_some()),
            log_head.map(|h| h.as_slice())
        ],
    )?;
    let mut meta = tx.prepare_cached(
        "INSERT INTO packages (election_id, batch_no, position, pkg_digest, voter_id, nonce)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    let mut blob = tx.prepare_cached(
        "INSERT INTO package_blobs (election_id, batch_no, position, bytes) VALUES (?1, ?2, ?3, ?4)",
    )?;
    for (pos, p) in packages.iter().enumerate() {
        let pos = u32::try_from(pos).map_err(|_| StoreError::Corrupt("position"))?;
        meta.execute(params![
            eid.as_slice(),
            n,
            pos,
            p.digest.as_slice(),
            p.voter_id.as_slice(),
            p.nonce.as_ref().map(|x| x.as_slice())
        ])?;
        blob.execute(params![eid.as_slice(), n, pos, p.bytes])?;
    }
    Ok(())
}

/// D6.2 against the stored log: refuses a batch whose `pkgDigest` or `(voter_id, nonce)` repeats
/// inside it or matches a stored package of another batch number, so a hub cannot replay a
/// voter's earlier package after a later one. Entry `n` itself is being replaced or kept.
fn check_unique(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    n: u32,
    packages: &[PackageRow],
) -> Result<(), StoreError> {
    let mut by_digest = tx.prepare_cached(
        "SELECT 1 FROM packages WHERE election_id = ?1 AND pkg_digest = ?2 AND batch_no != ?3",
    )?;
    let mut by_nonce = tx.prepare_cached(
        "SELECT 1 FROM packages
         WHERE election_id = ?1 AND voter_id = ?2 AND nonce = ?3 AND batch_no != ?4",
    )?;
    let (mut digests, mut nonces) = (BTreeSet::new(), BTreeSet::new());
    for (pos, p) in packages.iter().enumerate() {
        let position = u32::try_from(pos).map_err(|_| StoreError::Corrupt("position"))?;
        if !digests.insert(p.digest)
            || by_digest.exists(params![eid.as_slice(), p.digest.as_slice(), n])?
        {
            return Err(StoreError::Duplicate {
                position,
                what: "package digest",
            });
        }
        if let Some(nonce) = &p.nonce
            && (!nonces.insert((p.voter_id, *nonce))
                || by_nonce.exists(params![
                    eid.as_slice(),
                    p.voter_id.as_slice(),
                    nonce.as_slice(),
                    n
                ])?)
        {
            return Err(StoreError::Duplicate {
                position,
                what: "(voter_id, nonce)",
            });
        }
    }
    Ok(())
}

fn committed_d_b(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    n: u32,
) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(tx
        .query_row(
            "SELECT d_b FROM batches WHERE election_id = ?1 AND batch_no = ?2 AND committed = 1",
            params![eid.as_slice(), n],
            |r| r.get(0),
        )
        .optional()?)
}

/// D6.5.4: durably stores the packages as the pending entry for `(eid, n)` in one transaction
/// (`synchronous=FULL`), replacing any pending entry with the same `batch_no`.
pub fn store_pending(
    conn: &mut Connection,
    eid: &ElectionId,
    n: u32,
    prev_head: &Digest,
    d_b: &Digest,
    packages: &[PackageRow],
) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if committed_d_b(&tx, eid, n)?.is_some() {
        return Err(StoreError::CommittedBatch(n));
    }
    check_unique(&tx, eid, n, packages)?;
    tx.execute(
        "DELETE FROM batches WHERE election_id = ?1 AND batch_no = ?2 AND committed = 0",
        params![eid.as_slice(), n],
    )?;
    insert_batch(&tx, eid, n, prev_head, d_b, None, packages)?;
    tx.commit()?;
    Ok(())
}

pub fn store_ack(conn: &Connection, ack: &CustodyAck) -> Result<(), StoreError> {
    conn.execute(
        "INSERT OR IGNORE INTO acks (election_id, batch_no, d_b, ack) VALUES (?1, ?2, ?3, ?4)",
        params![
            ack.election_id.as_slice(),
            ack.batch_no,
            ack.d_b.as_slice(),
            encode(ack)?
        ],
    )?;
    Ok(())
}

pub fn ack_for(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
    d_b: &Digest,
) -> Result<Option<CustodyAck>, StoreError> {
    let bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT ack FROM acks WHERE election_id = ?1 AND batch_no = ?2 AND d_b = ?3",
            params![eid.as_slice(), n, d_b.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(bytes.map(|b| decode(&b)).transpose()?)
}

/// D6.7: marks the pending `(n, d_b)` committed with `log_head` and deletes a pending entry
/// for `n` with a different `d_b`. Returns whether the entry was marked.
pub fn mark_committed(
    conn: &mut Connection,
    eid: &ElectionId,
    n: u32,
    d_b: &Digest,
    log_head: &Digest,
) -> Result<bool, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "DELETE FROM batches WHERE election_id = ?1 AND batch_no = ?2 AND committed = 0 AND d_b != ?3",
        params![eid.as_slice(), n, d_b.as_slice()],
    )?;
    let marked = tx.execute(
        "UPDATE batches SET committed = 1, log_head = ?4
         WHERE election_id = ?1 AND batch_no = ?2 AND d_b = ?3 AND committed = 0",
        params![eid.as_slice(), n, d_b.as_slice(), log_head.as_slice()],
    )?;
    tx.commit()?;
    Ok(marked == 1)
}

/// Catch-up (D6.8): stores a verified log entry as committed, replacing any pending entry with
/// the same `batch_no` (preflight F13). A pending entry with the same `D_b` is kept with its
/// statuses and marked committed.
pub fn store_committed(
    conn: &mut Connection,
    eid: &ElectionId,
    entry: &LogEntryInfo,
    packages: &[PackageRow],
) -> Result<(), StoreError> {
    let n = entry.batch_no;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(d) = committed_d_b(&tx, eid, n)? {
        if d.as_slice() == entry.d_b.as_slice() {
            return Ok(());
        }
        return Err(StoreError::CommittedBatch(n));
    }
    check_unique(&tx, eid, n, packages)?;
    let kept = tx.execute(
        "UPDATE batches SET committed = 1, log_head = ?5
         WHERE election_id = ?1 AND batch_no = ?2 AND d_b = ?3 AND prev_head = ?4 AND committed = 0",
        params![
            eid.as_slice(),
            n,
            entry.d_b.as_slice(),
            entry.prev_head.as_slice(),
            entry.log_head.as_slice()
        ],
    )?;
    if kept == 0 {
        tx.execute(
            "DELETE FROM batches WHERE election_id = ?1 AND batch_no = ?2 AND committed = 0",
            params![eid.as_slice(), n],
        )?;
        insert_batch(
            &tx,
            eid,
            n,
            &entry.prev_head,
            &entry.d_b,
            Some(&entry.log_head),
            packages,
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// A stored package that has no status yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unopened {
    pub batch_no: u32,
    pub position: u32,
    pub digest: Digest,
    pub bytes: Vec<u8>,
}

/// Persists opening results `(batch_no, position, pkg_digest, status)` in one transaction. The
/// digest is part of the key, so a result never lands on a package that replaced the opened one.
pub fn set_statuses(
    conn: &mut Connection,
    eid: &ElectionId,
    results: &[(u32, u32, Digest, Status)],
) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut stmt = tx.prepare_cached(
            "UPDATE packages SET status = ?5
             WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3 AND pkg_digest = ?4",
        )?;
        for (n, pos, digest, st) in results {
            stmt.execute(params![
                eid.as_slice(),
                n,
                pos,
                digest.as_slice(),
                st.as_str()
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Up to `limit` packages not opened yet, in log order; `batch = None` covers every stored
/// batch (pending and committed).
pub fn unopened(
    conn: &Connection,
    eid: &ElectionId,
    batch: Option<u32>,
    limit: u32,
) -> Result<Vec<Unopened>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT p.batch_no, p.position, p.pkg_digest, b.bytes
         FROM packages p
         JOIN package_blobs b
           ON b.election_id = p.election_id AND b.batch_no = p.batch_no AND b.position = p.position
         WHERE p.election_id = ?1 AND p.status IS NULL AND (?2 IS NULL OR p.batch_no = ?2)
         ORDER BY p.batch_no, p.position LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), batch, limit], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get::<_, Vec<u8>>(2)?, r.get(3)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (batch_no, position, digest, bytes) = row?;
        out.push(Unopened {
            batch_no,
            position,
            digest: to32(digest, "pkg_digest")?,
            bytes,
        });
    }
    Ok(out)
}

/// Every committed package in log order with its status (D7.4 input; in a verified election
/// the selection entries, `k` being the position in this list).
pub fn logged_packages(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<(LoggedPackage, Option<Status>)>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT p.batch_no, p.position, p.voter_id, p.pkg_digest, p.status
         FROM packages p JOIN batches b ON b.election_id = p.election_id AND b.batch_no = p.batch_no
         JOIN package_blobs x ON x.election_id = p.election_id AND x.batch_no = p.batch_no
              AND x.position = p.position
         WHERE p.election_id = ?1 AND b.committed = 1
         ORDER BY p.batch_no, p.position",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((
            r.get::<_, u32>(0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get::<_, Vec<u8>>(3)?,
            r.get::<_, Option<String>>(4)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (batch_no, position, voter, digest, status) = row?;
        out.push((
            LoggedPackage {
                batch_no,
                position,
                voter_id: to32(voter, "voter_id")?,
                digest: to32(digest, "pkg_digest")?,
            },
            Status::parse(status)?,
        ));
    }
    Ok(out)
}

/// Bytes of one stored package.
pub fn package_bytes(
    conn: &Connection,
    eid: &ElectionId,
    batch_no: u32,
    position: u32,
) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT bytes FROM package_blobs WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3",
        )?
        .query_row(params![eid.as_slice(), batch_no, position], |r| r.get(0))
        .optional()?)
}

/// A complaint queued for proving: its package's position and the failed attempts so far.
#[derive(Clone, Debug)]
pub struct QueuedComplaint {
    pub digest: Digest,
    /// `(batch, position)` of a logged package; `None` for one held in `quarantine`.
    pub at: Option<(u32, u32)>,
    pub attempts: u32,
}

/// Queues a complaint for each `(batch, position, digest)`; already queued ones are kept. A
/// package NACKed at custody and logged later gets its position, and is proved and uploaded
/// even if the hub had reported it out of quarantine.
pub fn queue_complaints(
    conn: &mut Connection,
    eid: &ElectionId,
    rows: &[(u32, u32, Digest)],
) -> Result<(), StoreError> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO complaints (election_id, pkg_digest, batch_no, position, state)
             VALUES (?1, ?2, ?3, ?4, 'pending')
             ON CONFLICT (election_id, pkg_digest) DO UPDATE SET
                batch_no = excluded.batch_no, position = excluded.position,
                state = CASE WHEN state = 'skipped' THEN 'pending' ELSE state END,
                uploaded = CASE WHEN uploaded = 2 THEN 0 ELSE uploaded END
             WHERE complaints.batch_no < 0",
        )?;
        for (n, pos, d) in rows {
            stmt.execute(params![eid.as_slice(), d.as_slice(), n, pos])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Up to `limit` pending complaints due at `now`: those of committed packages first, in log
/// order (the Ready needs them), then those of quarantined ones. Every logged package gets its
/// complaint: a warden cannot tell which ones a later package supersedes.
pub fn due_complaints(
    conn: &mut Connection,
    eid: &ElectionId,
    now: i64,
    limit: u32,
) -> Result<Vec<QueuedComplaint>, StoreError> {
    let tx = conn.transaction()?;
    let out = {
        let mut stmt = tx.prepare(
            "SELECT c.pkg_digest, c.batch_no, c.position, c.attempts FROM complaints c
             WHERE c.election_id = ?1 AND c.state = 'pending' AND c.next_try_at <= ?2
               AND (c.batch_no < 0 OR EXISTS (SELECT 1 FROM batches b
                    WHERE b.election_id = c.election_id AND b.batch_no = c.batch_no
                      AND b.committed = 1))
             ORDER BY c.batch_no < 0, c.batch_no, c.position LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![eid.as_slice(), now, limit], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, u32>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (d, batch_no, position, attempts) = row?;
            let at = u32::try_from(batch_no)
                .ok()
                .zip(u32::try_from(position).ok());
            out.push(QueuedComplaint {
                digest: to32(d, "pkg_digest")?,
                at,
                attempts,
            });
        }
        out
    };
    tx.commit()?;
    Ok(out)
}

/// Stores a proof once, into a complaint still pending (one skipped meanwhile drops it).
pub fn record_proof(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
    proof: &[u8],
) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE complaints SET state = 'proved', proof = ?3, proof_digest = ?4, last_error = NULL
         WHERE election_id = ?1 AND pkg_digest = ?2 AND proof IS NULL AND state = 'pending'",
        params![
            eid.as_slice(),
            digest.as_slice(),
            proof,
            complaint_digest(proof).as_slice()
        ],
    )?;
    Ok(())
}

/// Records a failed prover run; the complaint is retried from `next_try_at`.
pub fn record_failure(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
    next_try_at: i64,
    error: &str,
) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE complaints SET attempts = attempts + 1, next_try_at = ?3, last_error = ?4
         WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'pending'",
        params![eid.as_slice(), digest.as_slice(), next_try_at, error],
    )?;
    Ok(())
}

/// The stored proof of the complaint against `digest`, if proved.
pub fn complaint_proof(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT proof FROM complaints WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'proved'",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| r.get(0))
        .optional()?
        .flatten())
}

/// The proof digest of the complaint against `digest`, if proved (no proof read).
pub fn complaint_proof_digest(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Digest>, StoreError> {
    let d: Option<Option<Vec<u8>>> = conn
        .prepare_cached(
            "SELECT proof_digest FROM complaints WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'proved'",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| r.get(0))
        .optional()?;
    d.flatten().map(|v| to32(v, "proof_digest")).transpose()
}

/// Up to `limit` proved complaints not yet accepted by the hub.
pub fn pending_uploads(
    conn: &Connection,
    eid: &ElectionId,
    limit: u32,
) -> Result<Vec<Digest>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT pkg_digest FROM complaints WHERE election_id = ?1 AND state = 'proved' AND uploaded = 0
         ORDER BY batch_no, position LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), limit], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(to32(r?, "pkg_digest")?);
    }
    Ok(out)
}

/// The hub accepted the upload of this complaint, or (`obsolete`) does not need it: either way
/// it is not uploaded again during voting (`uploaded` 1 or 2; the Ready re-sends what it lists).
pub fn mark_uploaded(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
    obsolete: bool,
) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE complaints SET uploaded = ?3 WHERE election_id = ?1 AND pkg_digest = ?2",
        params![
            eid.as_slice(),
            digest.as_slice(),
            if obsolete { 2 } else { 1 }
        ],
    )?;
    Ok(())
}

/// The hub reports these quarantined packages rejected or superseded: their complaints are
/// not proved (or not uploaded) and their bytes are dropped. Logged packages are not touched.
pub fn resolve_quarantined(
    conn: &mut Connection,
    eid: &ElectionId,
    digests: &[Digest],
) -> Result<(), StoreError> {
    let tx = conn.transaction()?;
    for d in digests {
        let p = params![eid.as_slice(), d.as_slice()];
        tx.execute(
            "UPDATE complaints SET state = 'skipped'
             WHERE election_id = ?1 AND pkg_digest = ?2 AND batch_no < 0 AND state = 'pending'",
            p,
        )?;
        tx.execute(
            "UPDATE complaints SET uploaded = 2 WHERE election_id = ?1 AND pkg_digest = ?2
             AND batch_no < 0 AND state = 'proved' AND uploaded = 0",
            p,
        )?;
        tx.execute(
            "DELETE FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2
             AND NOT EXISTS (SELECT 1 FROM complaints WHERE election_id = ?1 AND pkg_digest = ?2
                             AND batch_no >= 0)",
            p,
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Non-terminal elections with proved complaints the hub has not accepted yet.
pub fn elections_with_uploads(conn: &Connection) -> Result<Vec<ElectionId>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT election_id FROM complaints WHERE state = 'proved' AND uploaded = 0",
    )?;
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(to32(r?, "election_id")?);
    }
    Ok(out)
}

/// Keeps a NACKed package to prove its complaint, and queues the complaint.
pub fn quarantine_packages(
    conn: &mut Connection,
    eid: &ElectionId,
    packages: &[(Digest, Vec<u8>)],
) -> Result<(), StoreError> {
    let tx = conn.transaction()?;
    for (d, bytes) in packages {
        tx.execute(
            "INSERT OR IGNORE INTO quarantine (election_id, pkg_digest, bytes) VALUES (?1, ?2, ?3)",
            params![eid.as_slice(), d.as_slice(), bytes],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO complaints (election_id, pkg_digest, batch_no, position, state)
             VALUES (?1, ?2, -1, -1, 'pending')",
            params![eid.as_slice(), d.as_slice()],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Stores the zero package this warden dealt and its reply once; returns the stored reply.
pub fn store_dealt_zero(
    conn: &Connection,
    z: &ZeroPackage,
    message: &[u8],
) -> Result<Vec<u8>, StoreError> {
    conn.execute(
        "INSERT OR IGNORE INTO zero_packages (election_id, dealer, pkg_digest, zero, mine, message)
         VALUES (?1, ?2, ?3, ?4, 1, ?5)",
        params![
            z.election_id.as_slice(),
            z.dealer,
            z.digest().as_slice(),
            encode(z)?,
            message
        ],
    )?;
    dealt_zero(conn, &z.election_id)?.ok_or(StoreError::Corrupt("dealt zero package"))
}

/// The reply carrying the zero package this warden dealt, once dealt.
pub fn dealt_zero(conn: &Connection, eid: &ElectionId) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT message FROM zero_packages WHERE election_id = ?1 AND mine = 1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?)
}

/// Stores the hub's copy of a dealer's zero package unless one is stored; returns the stored
/// digest of that dealer (a different one means the hub changed it).
pub fn insert_zero(conn: &Connection, z: &ZeroPackage) -> Result<Digest, StoreError> {
    conn.execute(
        "INSERT OR IGNORE INTO zero_packages (election_id, dealer, pkg_digest, zero) VALUES (?1, ?2, ?3, ?4)",
        params![z.election_id.as_slice(), z.dealer, z.digest().as_slice(), encode(z)?],
    )?;
    let d: Vec<u8> = conn.query_row(
        "SELECT pkg_digest FROM zero_packages WHERE election_id = ?1 AND dealer = ?2",
        params![z.election_id.as_slice(), z.dealer],
        |r| r.get(0),
    )?;
    to32(d, "pkg_digest")
}

/// `(dealer, pkgDigest, status)` of every stored zero package, by dealer.
pub fn zero_rows(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<(u8, Digest, Option<Status>)>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT dealer, pkg_digest, status FROM zero_packages WHERE election_id = ?1 ORDER BY dealer",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((
            r.get::<_, u8>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Option<String>>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (d, p, s) = row?;
        out.push((d, to32(p, "pkg_digest")?, Status::parse(s)?));
    }
    Ok(out)
}

/// A stored zero package's bytes by digest.
pub fn zero_package_bytes(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, StoreError> {
    let z: Option<Vec<u8>> = conn
        .query_row(
            "SELECT zero FROM zero_packages WHERE election_id = ?1 AND pkg_digest = ?2",
            params![eid.as_slice(), digest.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(z.map(|b| decode::<ZeroPackage>(&b))
        .transpose()?
        .map(|z| z.package))
}

/// Records whether a zero package opens here; one that does not gets a complaint queued
/// (batch_no = -2, position = dealer).
pub fn set_zero_status(
    conn: &mut Connection,
    eid: &ElectionId,
    dealer: u8,
    digest: &Digest,
    status: Status,
) -> Result<(), StoreError> {
    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE zero_packages SET status = ?3 WHERE election_id = ?1 AND dealer = ?2",
        params![eid.as_slice(), dealer, status.as_str()],
    )?;
    if status == Status::BadTransport {
        tx.execute(
            "INSERT OR IGNORE INTO complaints (election_id, pkg_digest, batch_no, position, state)
             VALUES (?1, ?2, -2, ?3, 'pending')",
            params![eid.as_slice(), digest.as_slice(), dealer],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// The bytes of a package NACKed at custody.
pub fn quarantined_bytes(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .prepare_cached("SELECT bytes FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2")?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| r.get(0))
        .optional()?)
}

/// Pending complaints of one election (any due time).
pub fn pending_complaints(conn: &Connection, eid: &ElectionId) -> Result<u32, StoreError> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM complaints WHERE election_id = ?1 AND state = 'pending'",
        params![eid.as_slice()],
        |r| r.get(0),
    )?)
}

/// The bytes of the committed package with this digest.
pub fn committed_package_by_digest(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT pb.bytes FROM packages p
             JOIN batches b ON b.election_id = p.election_id AND b.batch_no = p.batch_no
             JOIN package_blobs pb ON pb.election_id = p.election_id
                AND pb.batch_no = p.batch_no AND pb.position = p.position
             WHERE p.election_id = ?1 AND p.pkg_digest = ?2 AND b.committed = 1",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| r.get(0))
        .optional()?)
}

/// `pkgDigest`s of committed packages with status `bad_transport`, sorted and unique.
pub fn bad_digests(conn: &Connection, eid: &ElectionId) -> Result<Vec<Digest>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT p.pkg_digest
         FROM packages p JOIN batches b ON b.election_id = p.election_id AND b.batch_no = p.batch_no
         WHERE p.election_id = ?1 AND b.committed = 1 AND p.status = 'bad_transport'
         ORDER BY p.pkg_digest",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(to32(row?, "pkg_digest")?);
    }
    Ok(out)
}

/// Stores the warden's exclusion report message once; returns the stored bytes (the first
/// stored report wins and is re-sent unchanged).
pub fn store_report(
    conn: &Connection,
    eid: &ElectionId,
    message: &[u8],
) -> Result<Vec<u8>, StoreError> {
    conn.execute(
        "INSERT OR IGNORE INTO exclusion_report (election_id, message) VALUES (?1, ?2)",
        params![eid.as_slice(), message],
    )?;
    stored_report(conn, eid)?.ok_or(StoreError::Corrupt("exclusion_report"))
}

pub fn stored_report(conn: &Connection, eid: &ElectionId) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT message FROM exclusion_report WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?)
}

/// D6.7: pending entries are deleted once the election is terminal.
pub fn delete_pending(conn: &Connection, eid: &ElectionId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM batches WHERE election_id = ?1 AND committed = 0",
        params![eid.as_slice()],
    )?;
    Ok(())
}

/// Stores this warden's flag-key encapsulation, tag and signed ack (first one kept).
pub fn store_flag_key(
    conn: &Connection,
    eid: &ElectionId,
    ct: &[u8],
    tag: &Digest,
    ack: &WardenToHub,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT OR IGNORE INTO flag_keys (election_id, ct, tag, ack) VALUES (?1, ?2, ?3, ?4)",
        params![eid.as_slice(), ct, tag.as_slice(), encode(ack)?],
    )?;
    Ok(())
}

/// The stored flag-key `(ct, tag, ack)` of an election, if any.
pub fn flag_key(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<(Vec<u8>, Digest, WardenToHub)>, StoreError> {
    let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT ct, tag, ack FROM flag_keys WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(ct, tag, ack)| Ok((ct, to32(tag, "tag")?, decode(&ack)?)))
        .transpose()
}

/// Drops the election's flag-key row when its seed is destroyed.
pub fn delete_flag_key(conn: &Connection, eid: &ElectionId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM flag_keys WHERE election_id = ?1",
        params![eid.as_slice()],
    )?;
    Ok(())
}
