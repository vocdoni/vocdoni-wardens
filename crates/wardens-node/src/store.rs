//! Warden sqlite store (D9): schema and the D7.8 publish-once primitives. No secret key is
//! stored here (D8): the election seed is a file (`secrets.rs`). Package blobs are the public
//! form; this warden's own ciphertexts `ct_i` are private and kept apart (`own_cts`,
//! `quarantine_cts`). No per-package secret (`K_i`, `seed_i`, `r_i`, a share) is ever stored:
//! the tally decapsulates the counted packages again (R3).
use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use wardens_protocol::batch::{CustodyAck, LogEntryInfo};
use wardens_protocol::complaint::complaint_digest;
use wardens_protocol::freeze::Freeze;
use wardens_protocol::params::{CensusEntry, ElectionParams, FLAG_VERIFIED};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{ExclusionSet, FinalManifest, LoggedPackage};
use wardens_protocol::wire::{WardenToHub, decode, encode};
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
    closing_seen      INTEGER NOT NULL DEFAULT 0, -- 1 once a close was accepted here: refuse offers
    halted            INTEGER NOT NULL DEFAULT 0, -- 1 after ConflictingTallyInput: publish nothing more
    secrets_destroyed INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL
) STRICT;

-- The census, checked against the signed params before the key ceremony was answered: every
-- offered or caught-up ballot is checked against it, never against what the hub serves later.
CREATE TABLE IF NOT EXISTS census (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    voter_id    BLOB NOT NULL,
    weight      INTEGER NOT NULL CHECK (weight >= 1),
    PRIMARY KEY (election_id, voter_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS batches (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    batch_no    INTEGER NOT NULL CHECK (batch_no >= 0),
    d_b         BLOB NOT NULL,
    prev_head   BLOB NOT NULL,
    k           INTEGER NOT NULL CHECK (k >= 1),
    committed   INTEGER NOT NULL DEFAULT 0 CHECK (committed IN (0, 1)),
    log_head    BLOB,                             -- set when committed
    voters      INTEGER NOT NULL CHECK (voters >= 0), -- distinct voter ids of batches 0..=n
    PRIMARY KEY (election_id, batch_no)
) STRICT;

-- The package bytes live apart (`package_bodies`, before schema 16 `package_blobs`) so that a
-- status update rewrites only this narrow row and the status scans never walk a blob's overflow
-- pages.
CREATE TABLE IF NOT EXISTS packages (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    pkg_digest  BLOB NOT NULL,
    voter_id    BLOB NOT NULL,
    status      TEXT CHECK (status IN ('ok', 'bad_transport')), -- NULL until opened
    nonce       BLOB,                             -- header nonce; NULL if the bytes are too short
    cast_at     INTEGER NOT NULL,                 -- header cast_at; 0 if the bytes are too short
    PRIMARY KEY (election_id, batch_no, position),
    FOREIGN KEY (election_id, batch_no) REFERENCES batches(election_id, batch_no) ON DELETE CASCADE
) STRICT;
CREATE INDEX IF NOT EXISTS packages_by_digest ON packages(election_id, pkg_digest);
CREATE INDEX IF NOT EXISTS packages_unopened ON packages(election_id, batch_no, position)
    WHERE status IS NULL;
CREATE INDEX IF NOT EXISTS packages_by_nonce ON packages(election_id, voter_id, nonce);

CREATE TABLE IF NOT EXISTS package_blobs (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    bytes       BLOB NOT NULL,                    -- CanonicalPackage (public)
    PRIMARY KEY (election_id, batch_no, position),
    FOREIGN KEY (election_id, batch_no, position)
        REFERENCES packages(election_id, batch_no, position) ON DELETE CASCADE
) STRICT;

-- This warden's own ciphertext ct_i of each stored package, written with its package row and
-- never another warden's (SPEC.md "Custody"); it hashes to cd_i of the public form.
CREATE TABLE IF NOT EXISTS own_cts (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    ct          BLOB NOT NULL CHECK (length(ct) = 1088),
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

-- The warden's Ready, re-sent unchanged.
CREATE TABLE IF NOT EXISTS exclusion_report (
    election_id BLOB PRIMARY KEY,
    message     BLOB NOT NULL                     -- postcard WardenToHub::Ready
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
    freeze      BLOB NOT NULL,                    -- postcard Freeze, with its sums digest
    message     BLOB NOT NULL                     -- postcard WardenToHub::FreezeAck, re-sent unchanged
) STRICT;

-- Verified elections: one complaint per package this warden cannot open, proved in the
-- background as soon as the open fails, and kept across restarts.
CREATE TABLE IF NOT EXISTS complaints (
    election_id BLOB NOT NULL,
    pkg_digest  BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    state       TEXT NOT NULL CHECK (state IN ('pending', 'proved', 'skipped')), -- skipped: superseded, resolved or refused
    proof       BLOB,                             -- set once, when proved
    attempts    INTEGER NOT NULL DEFAULT 0,       -- failed prover runs
    next_try_at INTEGER NOT NULL DEFAULT 0,       -- unix ms; retry backoff after a failure
    last_error  TEXT,
    proof_digest BLOB,                            -- H("complaint-proof", proof), set with it
    uploaded    INTEGER NOT NULL DEFAULT 0,       -- 1: the hub holds it, 2: no longer needed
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
-- This warden's own ciphertext of each quarantined package, written with it.
CREATE TABLE IF NOT EXISTS quarantine_cts (
    election_id BLOB NOT NULL,
    pkg_digest  BLOB NOT NULL,
    ct          BLOB NOT NULL CHECK (length(ct) = 1088),
    PRIMARY KEY (election_id, pkg_digest),
    FOREIGN KEY (election_id, pkg_digest)
        REFERENCES quarantine(election_id, pkg_digest) ON DELETE CASCADE
) STRICT;
-- The verified set: bodies this warden fetched and checked, not committed yet; an offer is acked
-- only from these, verified by end + CLOSE_SKEW (SPEC.md "Custody"; schema 18 columns).
CREATE TABLE IF NOT EXISTS validated (
    election_id BLOB NOT NULL,
    pkg_digest  BLOB NOT NULL,
    voter_id    BLOB NOT NULL,
    cast_at     INTEGER NOT NULL,                 -- header cast_at, as in `packages`
    seq         INTEGER NOT NULL,                 -- the voter's validation order; refreshed on re-validation
    PRIMARY KEY (election_id, pkg_digest)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS validated_by_voter ON validated(election_id, voter_id, seq);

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
    #[error("package {position}: a new voter id over the voter cap {cap}")]
    VoterCap { position: u32, cap: u32 },
    #[error("batch {0} does not follow a committed batch")]
    NotNext(u32),
    /// The election's seed is destroyed and its own ciphertexts deleted: none is written again.
    #[error("election {0:?} is destroyed: no ciphertext of it is stored")]
    Destroyed(ElectionId),
    #[error("vacuum refused: {0}")]
    Vacuum(String),
    /// Another process holds the data directory's lock.
    #[error("{0}")]
    InUse(String),
    /// Under [`MIN_FREE_BYTES`] free on the data directory's filesystem: nothing is stored.
    #[error("{0} bytes free on the data directory: under the 2 GiB floor")]
    LowDisk(u64),
}

/// Takes the data directory's lock (`<dir>/lock`, an exclusive `flock` held while the file is
/// open): a running warden and the offline commands exclude each other.
pub fn lock_data_dir(dir: &std::path::Path) -> Result<std::fs::File, StoreError> {
    let in_use = |e: &dyn std::fmt::Display| {
        StoreError::InUse(format!("data directory {} is in use: {e}", dir.display()))
    };
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))
        .map_err(|e| in_use(&e))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| in_use(&"a warden is running there"))?;
    Ok(file)
}

/// The file's `PRAGMA user_version`, read without migrating it.
pub fn schema_version(path: &std::path::Path) -> Result<i64, StoreError> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    Ok(conn.query_row("PRAGMA user_version", [], |r| r.get(0))?)
}

/// Schema 15: `purged` is set once the public data of a destroyed election is deleted
/// (SPEC.md "Secrets and backups").
pub const NODE_SCHEMA_15: &str =
    "ALTER TABLE elections ADD COLUMN purged INTEGER NOT NULL DEFAULT 0 CHECK (purged IN (0, 1));";

/// What schema 16 adds to 15: each package's public bytes stored once per election, by digest
/// (SPEC.md "Custody"), which `packages` rows reference; rows of earlier schemas keep theirs in
/// `package_blobs`. `downgrade_to_15` undoes it.
pub const NODE_SCHEMA_16: &str = r#"
CREATE TABLE IF NOT EXISTS package_bodies (
    id          INTEGER PRIMARY KEY,
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    pkg_digest  BLOB NOT NULL CHECK (length(pkg_digest) = 32),
    bytes       BLOB NOT NULL,                    -- CanonicalPackage (public)
    UNIQUE (election_id, pkg_digest)
) STRICT;
CREATE TRIGGER IF NOT EXISTS package_bodies_written_once BEFORE UPDATE ON package_bodies
BEGIN SELECT RAISE(ABORT, 'a package body is written once'); END;
ALTER TABLE packages ADD COLUMN body_id INTEGER REFERENCES package_bodies(id);
CREATE INDEX IF NOT EXISTS packages_by_body ON packages(body_id) WHERE body_id IS NOT NULL;
"#;

/// What schema 17 adds to 16: each election's ballot policy, stored with its row at the key
/// ceremony and written once (SPEC.md "Ballot policy"); the purge deletes it.
pub const NODE_SCHEMA_17: &str = r#"
CREATE TABLE IF NOT EXISTS election_policies (
    election_id BLOB PRIMARY KEY REFERENCES elections(election_id),
    policy      BLOB NOT NULL                     -- StarkElectionParams::encode
) STRICT;
CREATE TRIGGER IF NOT EXISTS election_policies_written_once BEFORE UPDATE ON election_policies
BEGIN SELECT RAISE(ABORT, 'a ballot policy is written once'); END;
"#;

/// Run by the migrations only: cached messages and acked freezes hold an older protocol's
/// encoding. Every election of a migrated file is terminal, so none is sent again; the
/// append-only triggers come back as they were.
const DROP_CACHED_MESSAGES_17: &str = r#"
DELETE FROM exclusion_report;
DROP TRIGGER freeze_ack_no_delete;
DELETE FROM freeze_ack;
CREATE TRIGGER IF NOT EXISTS freeze_ack_no_delete BEFORE DELETE ON freeze_ack
BEGIN SELECT RAISE(ABORT, 'freeze_ack is append-only'); END;
DROP TRIGGER tally_output_no_delete;
DELETE FROM tally_output;
CREATE TRIGGER IF NOT EXISTS tally_output_no_delete BEFORE DELETE ON tally_output
BEGIN SELECT RAISE(ABORT, 'tally_output is append-only'); END;
"#;

/// What schema 18 adds to 17 (protocol 14): each package's body address, and the verified set's
/// body, verification time and announced position. A body goes with the last `validated` row
/// referencing it unless a package does; `downgrade_to_17` undoes it.
pub const NODE_SCHEMA_18: &str = r#"
ALTER TABLE packages ADD COLUMN body_hash BLOB
    CHECK (body_hash IS NULL OR length(body_hash) = 32);
ALTER TABLE validated ADD COLUMN body_hash BLOB;
ALTER TABLE validated ADD COLUMN body_id INTEGER REFERENCES package_bodies(id);
ALTER TABLE validated ADD COLUMN verified_at INTEGER;
ALTER TABLE validated ADD COLUMN ann_seq INTEGER;
CREATE INDEX IF NOT EXISTS validated_by_verified ON validated(election_id, verified_at);
CREATE INDEX IF NOT EXISTS validated_by_ann_seq ON validated(election_id, ann_seq)
    WHERE ann_seq IS NOT NULL;
CREATE INDEX IF NOT EXISTS validated_by_body ON validated(body_id) WHERE body_id IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS package_bodies_freed_by_validated AFTER DELETE ON validated
WHEN OLD.body_id IS NOT NULL
BEGIN
    DELETE FROM package_bodies WHERE id = OLD.body_id
        AND NOT EXISTS (SELECT 1 FROM packages WHERE body_id = OLD.body_id)
        AND NOT EXISTS (SELECT 1 FROM validated WHERE body_id = OLD.body_id);
END;
"#;

/// `validated` as schema 17 has it (in [`NODE_SCHEMA`]), re-created by `downgrade_to_17`.
const VALIDATED_17: &str = r#"
CREATE TABLE validated (
    election_id BLOB NOT NULL,
    pkg_digest  BLOB NOT NULL,
    voter_id    BLOB NOT NULL,
    cast_at     INTEGER NOT NULL,                 -- header cast_at, as in `packages`
    seq         INTEGER NOT NULL,                 -- the voter's validation order; refreshed on re-validation
    PRIMARY KEY (election_id, pkg_digest)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS validated_by_voter ON validated(election_id, voter_id, seq);
"#;

/// Schema version kept in `PRAGMA user_version`. Versions 14 to 17 are migrated on open unless
/// [`upgrade_refusal`] names an election; any other is refused.
pub const NODE_SCHEMA_VERSION: i64 = 18;

/// Why a schema 14 to 17 file cannot move to 18: an election still running, or one without
/// `FLAG_VERIFIED` (finished included); this build can neither serve nor read them. The first
/// such election and the count, `None` when there is none.
pub fn upgrade_refusal(conn: &Connection) -> Result<Option<String>, StoreError> {
    let live = ids(
        conn,
        &format!(
            "SELECT election_id FROM elections WHERE hub_state NOT IN ({}) AND secrets_destroyed = 0
             ORDER BY election_id",
            terminal_list()
        ),
    )?;
    if let Some(first) = live.first() {
        return Ok(Some(format!(
            "election {} is not finished ({} such): finish it with the previous build or wipe \
             the data directory",
            wardens_protocol::wire::hex32(first),
            live.len()
        )));
    }
    let mut stock = Vec::new();
    let mut stmt =
        conn.prepare("SELECT election_id, params FROM elections ORDER BY election_id")?;
    for row in stmt.query_map([], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
    })? {
        let (id, params) = row?;
        let params = ElectionParams::decode_canonical(&params)?;
        if params.flags & FLAG_VERIFIED == 0 {
            stock.push(to32(id, "election_id")?);
        }
    }
    Ok(stock.first().map(|first| {
        format!(
            "election {} is not verified ({} such): no build after schema 16 reads it; wipe the \
             data directory",
            wardens_protocol::wire::hex32(first),
            stock.len()
        )
    }))
}

/// Why this build must not start on a current-schema file: an election not finished (seed kept)
/// whose stored policy names a legacy proof suite (`wardens_ballot::validator::legacy_suite`).
/// The first such election, its suite and the count; `None` when there is none.
pub fn suite_refusal(conn: &Connection) -> Result<Option<String>, StoreError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT e.election_id, e.params, p.policy FROM elections e
         JOIN election_policies p ON p.election_id = e.election_id
         WHERE e.hub_state NOT IN ({}) AND e.secrets_destroyed = 0 ORDER BY e.election_id",
        terminal_list()
    ))?;
    let mut legacy = Vec::new();
    for row in stmt.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Vec<u8>>(2)?,
        ))
    })? {
        let (id, params, policy) = row?;
        if let Some(suite) = wardens_ballot::validator::legacy_suite(&params, &policy) {
            legacy.push((to32(id, "election_id")?, suite));
        }
    }
    Ok(legacy.first().map(|(id, [b, c])| {
        format!(
            "election {} is live under the legacy proof suite {b:02x}{c:02x} ({} such): close \
             and tally it with the previous build before upgrading",
            wardens_protocol::wire::hex32(id),
            legacy.len()
        )
    }))
}

/// Opens (or creates) the warden DB with WAL, `synchronous=FULL` and `secure_delete=OFF`. A new
/// file gets [`NODE_SCHEMA`] to [`NODE_SCHEMA_18`]; a version 14 to 17 file is migrated in the
/// transaction that reads its version, after [`upgrade_refusal`] found nothing; any other
/// version, or a refusal, leaves the file as it is. The own ciphertexts of elections already
/// destroyed are deleted before it is used (idempotent).
pub fn open(path: &std::path::Path) -> Result<Connection, StoreError> {
    // A refused file stays byte for byte as it was, its WAL too: checked read-only, before any
    // pragma, since closing a read-write connection checkpoints a hard-killed warden's WAL.
    if path.exists() {
        let ro = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let version: i64 = ro.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if (14..NODE_SCHEMA_VERSION).contains(&version)
            && let Some(why) = upgrade_refusal(&ro)?
        {
            return Err(StoreError::Schema(format!(
                "schema {version} to {NODE_SCHEMA_VERSION} refused: {why}"
            )));
        }
        if version == NODE_SCHEMA_VERSION
            && let Some(why) = suite_refusal(&ro)?
        {
            return Err(StoreError::Schema(format!("start refused: {why}")));
        }
    }
    let mut conn = Connection::open(path)?;
    // Takes effect only on a new file, before WAL; `vacuum` switches an older one.
    conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    // Zeroing freed pages costs writes; the deletion of an election's own ciphertexts turns it
    // on for its own transaction (SPEC.md "Secrets and backups").
    conn.pragma_update(None, "secure_delete", "OFF")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    // A checkpointed WAL is truncated back to this size.
    conn.pragma_update(None, "journal_size_limit", JOURNAL_SIZE_LIMIT)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let empty = !tx.prepare("SELECT 1 FROM sqlite_schema")?.exists([])?;
    match version {
        NODE_SCHEMA_VERSION => {}
        0 if empty => {
            tx.execute_batch(NODE_SCHEMA)?;
            tx.execute_batch(NODE_SCHEMA_15)?;
            tx.execute_batch(NODE_SCHEMA_16)?;
            tx.execute_batch(NODE_SCHEMA_17)?;
            tx.execute_batch(NODE_SCHEMA_18)?;
            tx.pragma_update(None, "user_version", NODE_SCHEMA_VERSION)?;
        }
        14..=17 => {
            // Checked again under the write lock: the file may have changed since.
            if let Some(why) = upgrade_refusal(&tx)? {
                return Err(StoreError::Schema(format!(
                    "schema {version} to {NODE_SCHEMA_VERSION} refused: {why}"
                )));
            }
            if version == 14 {
                tx.execute_batch(NODE_SCHEMA_15)?;
            }
            if version <= 15 {
                tx.execute_batch(NODE_SCHEMA_16)?;
            }
            if version <= 16 {
                tx.execute_batch(NODE_SCHEMA_17)?;
            }
            // Protocol 13 changed the stored `Freeze` and messages, as 12 did (P5).
            tx.execute_batch(DROP_CACHED_MESSAGES_17)?;
            tx.execute_batch(NODE_SCHEMA_18)?;
            tx.pragma_update(None, "user_version", NODE_SCHEMA_VERSION)?;
        }
        v => {
            // A new file would lose the seeds of the live elections (start-up destroys a seed
            // without an election row).
            return Err(StoreError::Schema(format!(
                "version {v} is not supported (this build reads versions 14 to \
                 {NODE_SCHEMA_VERSION}); keep this warden.db and run a build that reads it"
            )));
        }
    }
    tx.commit()?;
    let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
    if mode != AUTO_VACUUM_INCREMENTAL {
        tracing::warn!(
            auto_vacuum = mode,
            "warden.db does not give purged space back; run `warden vacuum` once, offline"
        );
    }
    erasing(&mut conn, |tx| {
        for table in ["own_cts", "quarantine_cts"] {
            tx.execute(
                &format!(
                    "DELETE FROM {table} WHERE election_id IN
                     (SELECT election_id FROM elections WHERE secrets_destroyed = 1)"
                ),
                [],
            )?;
        }
        Ok(())
    })?;
    Ok(conn)
}

/// Runs `f` in an immediate transaction with `secure_delete` on, then truncates the WAL: what
/// `f` frees is zeroed. Best effort: unallocated page space, remapped flash blocks, snapshots
/// and backups keep what they hold (SPEC.md "Secrets and backups").
fn erasing<T>(
    conn: &mut Connection,
    f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    conn.pragma_update(None, "secure_delete", "ON")?;
    let out = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(StoreError::from)
        .and_then(|tx| {
            let out = f(&tx)?;
            tx.commit()?;
            Ok(out)
        });
    // The committed outcome stands whatever the housekeeping gives. Column 0 is 1 when an open
    // reader kept the WAL from truncating: it then holds the deleted bytes until a later checkpoint.
    if out.is_ok() {
        match conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            r.get::<_, i64>(0)
        }) {
            Ok(0) => {}
            Ok(_) => {
                tracing::warn!("WAL not truncated after a ciphertext deletion: a reader holds it")
            }
            Err(e) => tracing::warn!(error = %e, "WAL not truncated after a ciphertext deletion"),
        }
    }
    if let Err(e) = conn.pragma_update(None, "secure_delete", "OFF") {
        tracing::warn!(error = %e, "secure_delete left on after a ciphertext deletion");
    }
    out
}

/// `warden downgrade-schema 14`, warden stopped: takes a version 15 file back to 14 in one
/// transaction, so the previous release opens it; a purged election is purged again (at once).
pub fn downgrade_to_14(path: &std::path::Path) -> Result<(), StoreError> {
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 15 {
        return Err(StoreError::Schema(format!(
            "version {version}: only a version 15 file goes back to 14"
        )));
    }
    tx.execute_batch("ALTER TABLE elections DROP COLUMN purged; PRAGMA user_version = 14;")?;
    tx.commit()?;
    Ok(())
}

/// Upper bound of the WAL file after a checkpoint, in bytes (as the hub's).
pub const JOURNAL_SIZE_LIMIT: i64 = 256 * 1024 * 1024;

/// `PRAGMA auto_vacuum` value of incremental mode.
pub const AUTO_VACUUM_INCREMENTAL: i64 = 2;

/// File sizes, in bytes, before and after [`vacuum`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vacuumed {
    pub before: u64,
    pub after: u64,
}

/// Offline one-off: switches the file to incremental auto-vacuum and rewrites it, with the
/// temporary copy on the data volume (SPEC.md "Secrets and backups"). Refused while an election
/// holds a seed (the copy would hold its own ciphertexts) or with less free space than twice the file.
pub fn vacuum(path: &std::path::Path) -> Result<Vacuumed, StoreError> {
    let refuse = |why: String| StoreError::Vacuum(why);
    let conn = open(path)?;
    let live: i64 = conn.query_row(
        "SELECT COUNT(*) FROM elections WHERE secrets_destroyed = 0",
        [],
        |r| r.get(0),
    )?;
    if live > 0 {
        return Err(refuse(format!("{live} elections still hold a seed")));
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let size = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let before = size(path);
    let stat = rustix::fs::statvfs(dir).map_err(|e| refuse(format!("free space: {e}")))?;
    let free = stat.f_bavail.saturating_mul(stat.f_frsize);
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

/// Refuses, in the caller's transaction, to write a ciphertext of a destroyed election: a delayed
/// write never brings back what the destruction deleted (SPEC.md "Custody").
fn refuse_destroyed(conn: &Connection, eid: &ElectionId) -> Result<(), StoreError> {
    if secrets_destroyed(conn, eid)? {
        return Err(StoreError::Destroyed(*eid));
    }
    Ok(())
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

/// Halts the election (D7.8 rule 2): nothing more is published for it.
pub fn halt(conn: &Connection, eid: &ElectionId) -> Result<(), StoreError> {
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
/// The stored ack message of `freeze`, if exactly that freeze was acked and the election is
/// not halted.
pub fn freeze_ack_of(conn: &Connection, freeze: &Freeze) -> Result<Option<Vec<u8>>, StoreError> {
    let eid = freeze.election_id;
    if is_halted(conn, &eid)? {
        return Ok(None);
    }
    let stored: Option<(Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT freeze, message FROM freeze_ack WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let encoded = encode(freeze)?;
    Ok(stored.and_then(|(f, message)| (f == encoded).then_some(message)))
}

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

/// One package as stored with its batch: the public form and this warden's own ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRow {
    pub digest: Digest,
    pub voter_id: VoterId,
    /// `None` for bytes too short to hold the header (they never parse).
    pub nonce: Option<[u8; 32]>,
    /// The header's `cast_at`; 0 for bytes too short to hold the header.
    pub cast_at: u64,
    pub bytes: Vec<u8>,
    /// This warden's `ct_i`, checked against the public form's `cd_i` before it is stored.
    pub own_ct: Vec<u8>,
    /// The address of the body this warden checked the package from (`None` only in tests of
    /// the store alone); the freeze's `proofs_root` is recomputed from it.
    pub body_hash: Option<Digest>,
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

/// Stores a new election with its checked census and its checked policy, in one transaction.
#[allow(clippy::too_many_arguments)]
pub fn insert_election(
    conn: &mut Connection,
    params: &ElectionParams,
    organizer_sig: &[u8],
    index: u8,
    key_bytes: &[u8],
    census: &[CensusEntry],
    policy: &[u8],
    now: u64,
) -> Result<(), StoreError> {
    let end = i64::try_from(params.end).map_err(|_| StoreError::Corrupt("end"))?;
    let now = i64::try_from(now).map_err(|_| StoreError::Corrupt("now"))?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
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
    {
        let mut stmt =
            tx.prepare("INSERT INTO census (election_id, voter_id, weight) VALUES (?1, ?2, ?3)")?;
        for e in census {
            let weight = i64::try_from(e.weight).map_err(|_| StoreError::Corrupt("weight"))?;
            stmt.execute(params![
                params.election_id.as_slice(),
                e.voter_id.as_slice(),
                weight
            ])?;
        }
    }
    tx.execute(
        "INSERT INTO election_policies (election_id, policy) VALUES (?1, ?2)",
        params![params.election_id.as_slice(), policy],
    )?;
    tx.commit()?;
    Ok(())
}

/// The stored ballot policy of the election, `None` before the key ceremony or after the purge.
pub fn stored_policy(conn: &Connection, eid: &ElectionId) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT policy FROM election_policies WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?)
}

/// Every stored ballot policy, by election id.
pub fn stored_policies(conn: &Connection) -> Result<Vec<(ElectionId, Vec<u8>)>, StoreError> {
    let mut stmt =
        conn.prepare("SELECT election_id, policy FROM election_policies ORDER BY election_id")?;
    let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, policy) = row?;
        out.push((to32(id, "election_id")?, policy));
    }
    Ok(out)
}

/// True once a census is stored for the election.
pub fn has_census(conn: &Connection, eid: &ElectionId) -> Result<bool, StoreError> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM census WHERE election_id = ?1 LIMIT 1")?
        .exists(params![eid.as_slice()])?)
}

/// The stored census weight of `voter`, `None` outside the census.
pub fn census_weight(
    conn: &Connection,
    eid: &ElectionId,
    voter: &VoterId,
) -> Result<Option<u64>, StoreError> {
    let w: Option<i64> = conn
        .prepare_cached("SELECT weight FROM census WHERE election_id = ?1 AND voter_id = ?2")?
        .query_row(params![eid.as_slice(), voter.as_slice()], |r| r.get(0))
        .optional()?;
    w.map(|w| u64::try_from(w).map_err(|_| StoreError::Corrupt("weight")))
        .transpose()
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

/// Whether the election's secrets are recorded as destroyed (`false` without a row).
pub fn secrets_destroyed(conn: &Connection, eid: &ElectionId) -> Result<bool, StoreError> {
    let v: Option<i64> = conn
        .prepare_cached("SELECT secrets_destroyed FROM elections WHERE election_id = ?1")?
        .query_row(params![eid.as_slice()], |r| r.get(0))
        .optional()?;
    Ok(v == Some(1))
}

/// Elections not yet recorded destroyed whose `end_time` is before `horizon`
/// (`now - MAX_TALLY_DEADLINE`): their seeds are past the retention deadline (D8).
pub fn expired_elections(conn: &Connection, horizon: u64) -> Result<Vec<ElectionId>, StoreError> {
    let horizon = i64::try_from(horizon).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT election_id FROM elections WHERE secrets_destroyed = 0 AND end_time < ?1
         ORDER BY election_id",
    )?;
    let rows = stmt.query_map(params![horizon], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(to32(row?, "election_id")?);
    }
    Ok(out)
}

/// The smallest `end_time` of the elections whose secrets are not destroyed.
pub fn earliest_live_end(conn: &Connection) -> Result<Option<u64>, StoreError> {
    let end: Option<i64> = conn.query_row(
        "SELECT MIN(end_time) FROM elections WHERE secrets_destroyed = 0",
        [],
        |r| r.get(0),
    )?;
    end.map(|e| u64::try_from(e).map_err(|_| StoreError::Corrupt("end_time")))
        .transpose()
}

/// Records the seed destruction and, in the same transaction, deletes this warden's own
/// ciphertexts of the election (SPEC.md "Custody").
pub fn mark_destroyed(conn: &mut Connection, eid: &ElectionId) -> Result<(), StoreError> {
    erasing(conn, |tx| {
        tx.execute(
            "UPDATE elections SET secrets_destroyed = 1 WHERE election_id = ?1",
            params![eid.as_slice()],
        )?;
        for table in ["validated", "own_cts", "quarantine_cts"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE election_id = ?1"),
                params![eid.as_slice()],
            )?;
        }
        Ok(())
    })
}

/// What opening `path` with this build would do (`warden check-upgrade`), read without
/// changing the file: the refusal [`open`] would give, or what the migration adds.
pub fn check_upgrade(path: &std::path::Path) -> Result<String, StoreError> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let to = NODE_SCHEMA_VERSION;
    if (14..to).contains(&v)
        && let Some(why) = upgrade_refusal(&conn)?
    {
        return Err(StoreError::Schema(format!(
            "schema {v} to {to} refused: {why}"
        )));
    }
    if v == to
        && let Some(why) = suite_refusal(&conn)?
    {
        return Err(StoreError::Schema(format!(
            "schema {v}: start refused: {why}"
        )));
    }
    let bodies = "the body address of each package and the verified set's columns; cached \
                  messages of finished elections are dropped";
    Ok(match v {
        _ if v == to => format!("schema {v}: nothing to do"),
        14 | 15 => format!(
            "schema {v} to {to}: adds package_bodies, election_policies and {bodies}; stored \
             packages keep their bytes in package_blobs until the purge"
        ),
        16 => format!("schema {v} to {to}: adds election_policies and {bodies}"),
        17 => format!("schema {v} to {to}: adds {bodies}"),
        _ => {
            return Err(StoreError::Schema(format!(
                "schema {v}: this build reads 14 to {to}"
            )));
        }
    })
}

/// Takes a schema 18 file back to 17 (`warden downgrade-schema 17`) in one transaction, refused
/// while an election is live. `validated.body_id` has a foreign key, which `DROP COLUMN` refuses:
/// the table is re-created as 17 has it, keeping its 17 columns; bodies only it held go.
pub fn downgrade_to_17(path: &std::path::Path) -> Result<(), StoreError> {
    let mut conn = Connection::open(path)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let v: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if v != 18 {
        return Err(StoreError::Schema(format!(
            "version {v}: only a version 18 file goes back to 17"
        )));
    }
    if let Some(why) = upgrade_refusal(&tx)? {
        return Err(StoreError::Schema(format!(
            "schema 18 to 17 refused: {why}"
        )));
    }
    tx.execute_batch(&format!(
        "DROP TRIGGER package_bodies_freed_by_validated;
         CREATE TEMP TABLE validated_17 AS
             SELECT election_id, pkg_digest, voter_id, cast_at, seq FROM validated;
         DROP TABLE validated;
         {VALIDATED_17}
         INSERT INTO validated SELECT * FROM temp.validated_17;
         DROP TABLE temp.validated_17;
         DELETE FROM package_bodies
             WHERE NOT EXISTS (SELECT 1 FROM packages p WHERE p.body_id = package_bodies.id);
         ALTER TABLE packages DROP COLUMN body_hash;
         PRAGMA user_version = 17;"
    ))?;
    tx.commit()?;
    Ok(())
}

/// Takes a schema 16 file back to 15 (`warden downgrade-schema 15`): every body goes back to
/// `package_blobs`, about `chunk` bytes a transaction (public bytes, live elections too), and
/// the last transaction drops what 16 added.
pub fn downgrade_to_15(path: &std::path::Path, chunk: u64) -> Result<(), StoreError> {
    let mut conn = Connection::open(path)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if v != 16 {
        return Err(StoreError::Schema(format!(
            "version {v}: only a version 16 file goes back to 15"
        )));
    }
    loop {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rows: Vec<(Vec<u8>, i64, i64, i64, i64)> = tx
            .prepare(
                "SELECT p.election_id, p.batch_no, p.position, d.id, length(d.bytes)
                 FROM packages p JOIN package_bodies d ON d.id = p.body_id LIMIT 4096",
            )?
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<Result<_, _>>()?;
        if rows.is_empty() {
            drop(tx);
            break;
        }
        let mut total = 0u64;
        let mut freed = Vec::new();
        for (eid, n, pos, id, len) in rows {
            if !freed.is_empty() && total.saturating_add(len as u64) > chunk {
                break;
            }
            total = total.saturating_add(len as u64);
            tx.execute(
                "INSERT INTO package_blobs (election_id, batch_no, position, bytes)
                 SELECT ?1, ?2, ?3, bytes FROM package_bodies WHERE id = ?4",
                params![eid, n, pos, id],
            )?;
            tx.execute(
                "UPDATE packages SET body_id = NULL
                 WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3",
                params![eid, n, pos],
            )?;
            freed.push(id);
        }
        // Schema 16 has no verified-set reference to check.
        let mut free = tx.prepare_cached(
            "DELETE FROM package_bodies WHERE id = ?1
             AND NOT EXISTS (SELECT 1 FROM packages WHERE body_id = ?1)",
        )?;
        for id in &freed {
            free.execute([id])?;
        }
        drop(free);
        tx.commit()?;
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "DELETE FROM package_bodies;
         DROP INDEX packages_by_body;
         ALTER TABLE packages DROP COLUMN body_id;
         DROP TABLE package_bodies;",
    )?;
    tx.pragma_update(None, "user_version", 15)?;
    tx.commit()?;
    Ok(())
}

/// Elections whose seed is destroyed and whose public data is not purged yet.
pub fn unpurged(conn: &Connection) -> Result<Vec<ElectionId>, StoreError> {
    ids(
        conn,
        "SELECT election_id FROM elections WHERE secrets_destroyed = 1 AND purged = 0
         ORDER BY election_id",
    )
}

/// Packages, with their public bytes (about 52 KB each), one purge transaction deletes at most.
pub const PURGE_PACKAGES: u32 = 1024;

/// The purge deletes, in this order, at most `limit` rows of each statement per transaction
/// (`None`: every row of the election, a few per batch).
const PURGE: [(&str, Option<u32>); 7] = [
    (
        "DELETE FROM packages WHERE rowid IN
         (SELECT rowid FROM packages WHERE election_id = ?1 LIMIT ?2)",
        Some(PURGE_PACKAGES),
    ),
    // Once no package references them.
    (
        "DELETE FROM package_bodies WHERE id IN
         (SELECT id FROM package_bodies WHERE election_id = ?1 LIMIT ?2)",
        Some(PURGE_PACKAGES),
    ),
    (
        "DELETE FROM batches WHERE election_id = ?1; DELETE FROM acks WHERE election_id = ?1",
        None,
    ),
    (
        "DELETE FROM quarantine WHERE rowid IN
         (SELECT rowid FROM quarantine WHERE election_id = ?1 LIMIT ?2)",
        Some(256),
    ),
    (
        "DELETE FROM complaints WHERE rowid IN
         (SELECT rowid FROM complaints WHERE election_id = ?1 LIMIT ?2)",
        Some(16),
    ),
    (
        "DELETE FROM census WHERE election_id = ?1 AND voter_id IN
         (SELECT voter_id FROM census WHERE election_id = ?1 LIMIT ?2)",
        Some(65536),
    ),
    ("DELETE FROM election_policies WHERE election_id = ?1", None),
];

/// One transaction of the purge of a destroyed election (SPEC.md "Retention"), `secure_delete`
/// off: the next chunk of [`PURGE`], or, once nothing is left, the `purged` flag. Returns whether
/// the election is purged. The `elections` row and the publish-once rows stay.
pub fn purge_step(conn: &mut Connection, eid: &ElectionId) -> Result<bool, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !secrets_destroyed(&tx, eid)? {
        return Err(StoreError::Corrupt(
            "purge of an election whose seed is kept",
        ));
    }
    for (sql, limit) in PURGE {
        let mut deleted = 0;
        for one in sql.split_terminator(';') {
            deleted += match limit {
                Some(n) => tx.execute(one, params![eid.as_slice(), n])?,
                None => tx.execute(one, params![eid.as_slice()])?,
            };
        }
        if deleted > 0 {
            tx.commit()?;
            return Ok(false);
        }
    }
    tx.execute(
        "UPDATE elections SET purged = 1 WHERE election_id = ?1",
        params![eid.as_slice()],
    )?;
    tx.commit()?;
    Ok(true)
}

/// One `incremental_vacuum` step of at most `max_pages` pages; returns the pages freed (0 when
/// the free list is empty or the file is not in incremental mode).
pub fn vacuum_step(conn: &Connection, max_pages: i64) -> Result<i64, StoreError> {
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
pub fn truncate_wal(conn: &Connection) -> Result<bool, StoreError> {
    Ok(conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        r.get::<_, i64>(0)
    })? == 0)
}

/// Verified-set rows kept per voter: recording one more evicts the voter's least recently
/// verified (SPEC.md "Custody", "Bounds").
pub const VALIDATED_PER_VOTER: u64 = 4;

/// Verified-set rows per election outside a pending batch, `2 × ANNOUNCE_WINDOW`; only offer and
/// catch-up fetches are recorded past it, at most `MAX_BATCH_PACKAGES` (SPEC.md "Bounds").
pub const VERIFIED_SET_BOUND: u64 = 2 * wardens_protocol::wire::ANNOUNCE_WINDOW;

/// One body that passed its check, to record in the verified set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIn {
    pub pkg_digest: Digest,
    pub body_hash: Digest,
    pub voter_id: VoterId,
    pub cast_at: u64,
    /// This warden's clock (unix s) at the end of the check.
    pub verified_at: u64,
    /// The row's announced `seq`; `None` for an offer or catch-up fetch.
    pub ann_seq: Option<u64>,
    /// The package's public form.
    pub package: Vec<u8>,
}

/// What [`record_verified`] did with one body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// In the set: written now, or held already with this body.
    Held,
    /// Its package is logged here: a replay, kept nowhere.
    Committed,
    /// A pre-verification over [`VERIFIED_SET_BOUND`]: not recorded (`Unavailable`).
    OverBound,
    /// The election is unknown here or destroyed.
    Gone,
}

/// Outcome per body, in order, and the rows evicted to make room.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordedGroup {
    pub outcomes: Vec<Recorded>,
    pub evicted: u64,
}

/// `validated` rows of `?1` whose package is in no pending batch.
const OUTSIDE_PENDING: &str = "NOT EXISTS (SELECT 1 FROM packages p JOIN batches b
         ON b.election_id = p.election_id AND b.batch_no = p.batch_no
     WHERE p.election_id = validated.election_id AND p.pkg_digest = validated.pkg_digest
         AND b.committed = 0)";

fn held_outside_pending(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
) -> Result<u64, StoreError> {
    let n: i64 = tx
        .prepare_cached(&format!(
            "SELECT COUNT(*) FROM validated WHERE election_id = ?1 AND {OUTSIDE_PENDING}"
        ))?
        .query_row(params![eid.as_slice()], |r| r.get(0))?;
    u64::try_from(n).map_err(|_| StoreError::Corrupt("validated"))
}

/// Records verified bodies of `eid` in the caller's transaction (SPEC.md "Custody", "Bounds"),
/// [`VALIDATED_PER_VOTER`] rows per voter. A pre-verification over [`VERIFIED_SET_BOUND`] first
/// drops rows whose announced `seq` is below `first_seq` (gone from the hub's queue), then is not
/// recorded.
pub fn record_verified(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    rows: &[VerifiedIn],
    first_seq: Option<u64>,
) -> Result<RecordedGroup, StoreError> {
    let mut out = RecordedGroup::default();
    let live: Option<i64> = tx
        .query_row(
            "SELECT secrets_destroyed FROM elections WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    if live != Some(0) {
        out.outcomes = vec![Recorded::Gone; rows.len()];
        return Ok(out);
    }
    let mut held_body = tx.prepare_cached(
        "SELECT body_hash FROM validated WHERE election_id = ?1 AND pkg_digest = ?2",
    )?;
    let mut committed = tx.prepare_cached(
        "SELECT 1 FROM packages p JOIN batches b
             ON b.election_id = p.election_id AND b.batch_no = p.batch_no
         WHERE p.election_id = ?1 AND p.pkg_digest = ?2 AND b.committed = 1",
    )?;
    let mut body = tx.prepare_cached(
        "INSERT INTO package_bodies (election_id, pkg_digest, bytes) VALUES (?1, ?2, ?3)
         ON CONFLICT (election_id, pkg_digest) DO NOTHING",
    )?;
    let mut body_id = tx.prepare_cached(
        "SELECT id FROM package_bodies WHERE election_id = ?1 AND pkg_digest = ?2",
    )?;
    // A new body for a digest held already replaces it, as a re-verification.
    let mut upsert = tx.prepare_cached(
        "INSERT INTO validated (election_id, pkg_digest, voter_id, cast_at, seq, body_hash,
             body_id, verified_at, ann_seq)
         VALUES (?1, ?2, ?3, ?4, (SELECT coalesce(MAX(seq), 0) + 1 FROM validated
                                  WHERE election_id = ?1 AND voter_id = ?3), ?5, ?6, ?7, ?8)
         ON CONFLICT (election_id, pkg_digest) DO UPDATE SET seq = excluded.seq,
             body_hash = excluded.body_hash, body_id = excluded.body_id,
             verified_at = excluded.verified_at, ann_seq = excluded.ann_seq",
    )?;
    let mut evict = tx.prepare_cached(
        "DELETE FROM validated WHERE election_id = ?1 AND voter_id = ?2 AND seq <=
             (SELECT seq FROM validated WHERE election_id = ?1 AND voter_id = ?2
              ORDER BY seq DESC LIMIT 1 OFFSET ?3)",
    )?;
    let k = i64::try_from(VALIDATED_PER_VOTER).map_err(|_| StoreError::Corrupt("validated"))?;
    // An upper bound of the rows outside pending batches, counted exactly only near the bound.
    let mut held: i64 = tx
        .prepare_cached("SELECT COUNT(*) FROM validated WHERE election_id = ?1")?
        .query_row(params![eid.as_slice()], |r| r.get(0))?;
    let bound = i64::try_from(VERIFIED_SET_BOUND).map_err(|_| StoreError::Corrupt("bound"))?;
    let (mut exact, mut dropped) = (false, false);
    for v in rows {
        let p = params![eid.as_slice(), v.pkg_digest.as_slice()];
        let had: Option<Vec<u8>> = held_body.query_row(p, |r| r.get(0)).optional()?.flatten();
        if had.as_deref() == Some(v.body_hash.as_slice()) {
            out.outcomes.push(Recorded::Held);
            continue;
        }
        if committed.exists(p)? {
            out.outcomes.push(Recorded::Committed);
            continue;
        }
        // Offer and catch-up fetches go at most `MAX_BATCH_PACKAGES` over the bound.
        let limit = match v.ann_seq {
            Some(_) => bound,
            None => bound + i64::from(wardens_protocol::wire::MAX_BATCH_PACKAGES),
        };
        if had.is_none() && held >= limit {
            if !exact {
                held = i64::try_from(held_outside_pending(tx, eid)?).unwrap_or(i64::MAX);
                exact = true;
            }
            if held >= limit
                && !dropped
                && let Some(first) = first_seq
            {
                let n = tx.execute(
                    &format!(
                        "DELETE FROM validated WHERE election_id = ?1 AND ann_seq < ?2
                         AND {OUTSIDE_PENDING}"
                    ),
                    params![eid.as_slice(), i64::try_from(first).unwrap_or(i64::MAX)],
                )?;
                out.evicted += n as u64;
                held = i64::try_from(held_outside_pending(tx, eid)?).unwrap_or(i64::MAX);
                dropped = true;
            }
            if held >= limit {
                out.outcomes.push(Recorded::OverBound);
                continue;
            }
        }
        body.execute(params![eid.as_slice(), v.pkg_digest.as_slice(), v.package])?;
        let id: i64 = body_id.query_row(p, |r| r.get(0))?;
        upsert.execute(params![
            eid.as_slice(),
            v.pkg_digest.as_slice(),
            v.voter_id.as_slice(),
            i64::try_from(v.cast_at).unwrap_or(i64::MAX),
            v.body_hash.as_slice(),
            id,
            i64::try_from(v.verified_at).unwrap_or(i64::MAX),
            v.ann_seq.map(|s| i64::try_from(s).unwrap_or(i64::MAX)),
        ])?;
        let evicted = evict.execute(params![eid.as_slice(), v.voter_id.as_slice(), k])?;
        out.evicted += evicted as u64;
        if had.is_none() {
            held += 1;
        }
        held -= evicted as i64;
        out.outcomes.push(Recorded::Held);
    }
    Ok(out)
}

/// Rows of the verified set, all elections (the `verified_set_entries` gauge).
pub fn verified_entries(conn: &Connection) -> Result<u64, StoreError> {
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM validated", [], |r| r.get(0))?;
    u64::try_from(n).map_err(|_| StoreError::Corrupt("validated"))
}

/// A body an offer or a batch names, held here: its package's public form, and when it was
/// verified (`None` for a package of a pending batch, acked in time).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldBody {
    pub package: Vec<u8>,
    pub verified_at: Option<u64>,
}

/// For each `(pkg_digest, body_hash)`, the verified-set row with that body, else a package of a
/// pending batch with it (SPEC.md "Custody", step 2), or of any stored batch if `logged`: catch-up
/// then refuses a replay as the store's repeat check does.
pub fn held_bodies(
    conn: &Connection,
    eid: &ElectionId,
    items: &[(Digest, Digest)],
    logged: bool,
) -> Result<Vec<Option<HeldBody>>, StoreError> {
    let mut set = conn.prepare_cached(
        "SELECT d.bytes, v.verified_at FROM validated v JOIN package_bodies d ON d.id = v.body_id
         WHERE v.election_id = ?1 AND v.pkg_digest = ?2 AND v.body_hash = ?3",
    )?;
    let mut pending = conn.prepare_cached(
        "SELECT d.bytes FROM packages p
         JOIN batches b ON b.election_id = p.election_id AND b.batch_no = p.batch_no
         JOIN package_bodies d ON d.id = p.body_id
         WHERE p.election_id = ?1 AND p.pkg_digest = ?2 AND p.body_hash = ?3
             AND (b.committed = 0 OR ?4)
         LIMIT 1",
    )?;
    let mut out = Vec::with_capacity(items.len());
    for (d, h) in items {
        let p = params![eid.as_slice(), d.as_slice(), h.as_slice()];
        let row = set
            .query_row(p, |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<i64>>(1)?))
            })
            .optional()?;
        let held = match row {
            Some((package, at)) => Some(HeldBody {
                package,
                verified_at: Some(at.and_then(|t| u64::try_from(t).ok()).unwrap_or(u64::MAX)),
            }),
            None => pending
                .query_row(
                    params![eid.as_slice(), d.as_slice(), h.as_slice(), logged],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .optional()?
                .map(|package| HeldBody {
                    package,
                    verified_at: None,
                }),
        };
        out.push(held);
    }
    Ok(out)
}

/// For each `(pkg_digest, body_hash)`, whether the verified set holds it with that body.
pub fn verified_bodies(
    conn: &Connection,
    eid: &ElectionId,
    items: &[(Digest, Digest)],
) -> Result<Vec<bool>, StoreError> {
    let mut q = conn.prepare_cached(
        "SELECT 1 FROM validated WHERE election_id = ?1 AND pkg_digest = ?2 AND body_hash = ?3",
    )?;
    (items.iter())
        .map(|(d, h)| Ok(q.exists(params![eid.as_slice(), d.as_slice(), h.as_slice()])?))
        .collect()
}

/// Marks the verified-set rows of acked packages the voter's most recent, so a held ballot's
/// re-admission keeps it (SPEC.md "Admission-time complaints").
fn refresh_validated(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    packages: &[PackageRow],
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare_cached(
        "UPDATE validated SET seq = (SELECT MAX(seq) + 1 FROM validated
                                     WHERE election_id = ?1 AND voter_id = ?3)
         WHERE election_id = ?1 AND pkg_digest = ?2",
    )?;
    for p in packages {
        stmt.execute(params![
            eid.as_slice(),
            p.digest.as_slice(),
            p.voter_id.as_slice()
        ])?;
    }
    Ok(())
}

/// The `body_hash` of each package of stored batch `n` (pending or committed), by position.
pub fn batch_body_hashes(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
) -> Result<Vec<Option<Digest>>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT body_hash FROM packages WHERE election_id = ?1 AND batch_no = ?2 ORDER BY position",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), n], |r| {
        r.get::<_, Option<Vec<u8>>>(0)
    })?;
    let mut out = Vec::new();
    for h in rows {
        out.push(h?.map(|h| to32(h, "body_hash")).transpose()?);
    }
    Ok(out)
}

/// A committed package supersedes its voter's packages cast no later (SPEC.md "Ballot order"):
/// they, and it, need no late re-admission and leave `validated`.
fn forget_validated(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    n: u32,
) -> Result<(), StoreError> {
    let mut committed = tx.prepare_cached(
        "SELECT pkg_digest, voter_id, cast_at FROM packages WHERE election_id = ?1 AND batch_no = ?2",
    )?;
    let rows = committed
        .query_map(params![eid.as_slice(), n], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut forget = tx.prepare_cached(
        "DELETE FROM validated WHERE election_id = ?1 AND voter_id = ?2
         AND (cast_at <= ?3 OR pkg_digest = ?4)",
    )?;
    for (d, v, cast_at) in rows {
        forget.execute(params![eid.as_slice(), v, cast_at, d])?;
    }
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

/// `(d_b, log_head)` of every committed batch, in batch order (one range query).
pub fn committed_entries(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<(Digest, Digest)>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT d_b, log_head FROM batches WHERE election_id = ?1 AND committed = 1
         ORDER BY batch_no",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (d, h) = row?;
        out.push((
            to32(d, "d_b")?,
            to32(h.ok_or(StoreError::Corrupt("log_head"))?, "log_head")?,
        ));
    }
    Ok(out)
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

#[allow(clippy::too_many_arguments)]
fn insert_batch(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    n: u32,
    prev_head: &Digest,
    d_b: &Digest,
    log_head: Option<&Digest>,
    packages: &[PackageRow],
    voters: u64,
) -> Result<(), StoreError> {
    let k = u32::try_from(packages.len()).map_err(|_| StoreError::Corrupt("K"))?;
    let voters = i64::try_from(voters).map_err(|_| StoreError::Corrupt("voters"))?;
    tx.execute(
        "INSERT INTO batches (election_id, batch_no, d_b, prev_head, k, committed, log_head, voters)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            eid.as_slice(),
            n,
            d_b.as_slice(),
            prev_head.as_slice(),
            k,
            i64::from(log_head.is_some()),
            log_head.map(|h| h.as_slice()),
            voters
        ],
    )?;
    let mut meta = tx.prepare_cached(
        "INSERT INTO packages (election_id, batch_no, position, pkg_digest, voter_id, nonce,
             cast_at, body_id, body_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?;
    // A body the election holds already (a replaced offer, a caught-up batch equal to the
    // pending one) is not written again.
    let mut body = tx.prepare_cached(
        "INSERT INTO package_bodies (election_id, pkg_digest, bytes) VALUES (?1, ?2, ?3)
         ON CONFLICT (election_id, pkg_digest) DO NOTHING",
    )?;
    let mut body_id = tx.prepare_cached(
        "SELECT id FROM package_bodies WHERE election_id = ?1 AND pkg_digest = ?2",
    )?;
    let mut ct = tx.prepare_cached(
        "INSERT INTO own_cts (election_id, batch_no, position, ct) VALUES (?1, ?2, ?3, ?4)",
    )?;
    for (pos, p) in packages.iter().enumerate() {
        let pos = u32::try_from(pos).map_err(|_| StoreError::Corrupt("position"))?;
        let wrote = body.execute(params![eid.as_slice(), p.digest.as_slice(), p.bytes])?;
        #[cfg(feature = "test-hooks")]
        crate::hooks::count_body_writes(wrote);
        #[cfg(not(feature = "test-hooks"))]
        let _ = wrote;
        let id: i64 =
            body_id.query_row(params![eid.as_slice(), p.digest.as_slice()], |r| r.get(0))?;
        meta.execute(params![
            eid.as_slice(),
            n,
            pos,
            p.digest.as_slice(),
            p.voter_id.as_slice(),
            p.nonce.as_ref().map(|x| x.as_slice()),
            i64::try_from(p.cast_at).unwrap_or(i64::MAX),
            id,
            p.body_hash.as_ref().map(|h| h.as_slice())
        ])?;
        ct.execute(params![eid.as_slice(), n, pos, p.own_ct])?;
    }
    Ok(())
}

/// The bodies the uncommitted entry of batch `n` references, read before it is replaced.
fn pending_bodies(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    n: u32,
    keep_d_b: Option<&Digest>,
) -> Result<Vec<i64>, StoreError> {
    let mut stmt = tx.prepare_cached(
        "SELECT p.body_id FROM packages p JOIN batches b
             ON b.election_id = p.election_id AND b.batch_no = p.batch_no
         WHERE p.election_id = ?1 AND p.batch_no = ?2 AND b.committed = 0
             AND p.body_id IS NOT NULL AND (?3 IS NULL OR b.d_b != ?3)",
    )?;
    let rows = stmt.query_map(
        params![eid.as_slice(), n, keep_d_b.map(|d| d.as_slice())],
        |r| r.get(0),
    )?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Deletes those of `ids` that no package or verified-set row references any more, in the
/// caller's transaction, after the replacing batch is in (SPEC.md "Custody").
fn free_bodies(tx: &rusqlite::Transaction<'_>, ids: &[i64]) -> Result<(), StoreError> {
    let mut stmt = tx.prepare_cached(
        "DELETE FROM package_bodies WHERE id = ?1
         AND NOT EXISTS (SELECT 1 FROM packages WHERE body_id = ?1)
         AND NOT EXISTS (SELECT 1 FROM validated WHERE body_id = ?1)",
    )?;
    for id in ids {
        stmt.execute([id])?;
    }
    Ok(())
}

/// Free bytes on the filesystem of the database file.
fn free_bytes(conn: &Connection) -> Option<u64> {
    #[cfg(feature = "test-hooks")]
    if let Some(free) = crate::hooks::free_bytes_override() {
        return Some(free);
    }
    let dir = std::path::Path::new(conn.path()?).parent()?;
    let s = rustix::fs::statvfs(dir).ok()?;
    Some(s.f_bavail.saturating_mul(s.f_frsize))
}

/// Below this many free bytes on the data directory's filesystem a batch is not stored
/// (`LowDisk`, answered `Busy`; SPEC.md "Custody").
pub const MIN_FREE_BYTES: u64 = 2 << 30;

fn refuse_low_disk(conn: &Connection) -> Result<(), StoreError> {
    match free_bytes(conn) {
        Some(free) if free < MIN_FREE_BYTES => Err(StoreError::LowDisk(free)),
        _ => Ok(()),
    }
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

/// Before an offer for batch `n` is opened (SPEC.md "Admission-time complaints"): refuses a
/// package whose digest is stored in another batch, or whose `(voter_id, nonce)` is stored under
/// another digest anywhere, `n`'s pending entry included: its seed claim would open that one.
pub fn check_offer_replay(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
    packages: &[PackageRow],
) -> Result<(), StoreError> {
    let mut by_digest = conn.prepare_cached(
        "SELECT 1 FROM packages WHERE election_id = ?1 AND pkg_digest = ?2 AND batch_no != ?3",
    )?;
    let mut by_nonce = conn.prepare_cached(
        "SELECT 1 FROM packages
         WHERE election_id = ?1 AND voter_id = ?2 AND nonce = ?3 AND pkg_digest != ?4",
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
                    p.digest.as_slice()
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

/// Distinct voter ids of batches `0..n`, as stored with batch `n - 1`, which must be committed
/// here: a batch is only stored after the one before it, so the cap never counts a pending one.
fn voters_below(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    n: u32,
) -> Result<u64, StoreError> {
    let Some(last) = n.checked_sub(1) else {
        return Ok(0);
    };
    let count: i64 = tx
        .query_row(
            "SELECT voters FROM batches WHERE election_id = ?1 AND batch_no = ?2 AND committed = 1",
            params![eid.as_slice(), last],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(StoreError::NotNext(n))?;
    u64::try_from(count).map_err(|_| StoreError::Corrupt("voters"))
}

/// Whether voter `?2` has a package in a committed batch below `?3`. Voter first, through
/// `packages_by_nonce`: left to itself SQLite walks every package of the batches below `?3`,
/// quadratic over an election (SPEC.md "Voter cap").
pub const VOTER_COMMITTED_SQL: &str = "SELECT 1 FROM packages p INDEXED BY packages_by_nonce
     CROSS JOIN batches b ON b.election_id = p.election_id AND b.batch_no = p.batch_no
     WHERE p.election_id = ?1 AND p.voter_id = ?2 AND p.batch_no < ?3 AND b.committed = 1
     LIMIT 1";

/// The voter cap on batch `n` (SPEC.md "Voter cap"): distinct voter ids of the committed batches
/// `0..n` plus `packages` may not exceed `cap`; pending batches do not count. Returns that count,
/// stored with the batch. Batch `n - 1` must be committed, else `NotNext`.
fn check_cap(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    n: u32,
    packages: &[PackageRow],
    cap: u32,
) -> Result<u64, StoreError> {
    let mut committed = tx.prepare_cached(VOTER_COMMITTED_SQL)?;
    let mut total = voters_below(tx, eid, n)?;
    let mut seen = BTreeSet::new();
    for (pos, p) in packages.iter().enumerate() {
        if seen.contains(&p.voter_id)
            || committed.exists(params![eid.as_slice(), p.voter_id.as_slice(), n])?
        {
            continue;
        }
        seen.insert(p.voter_id);
        total += 1;
        if total > u64::from(cap) {
            let position = u32::try_from(pos).map_err(|_| StoreError::Corrupt("position"))?;
            return Err(StoreError::VoterCap { position, cap });
        }
    }
    Ok(total)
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
/// (`synchronous=FULL`), replacing any pending entry with the same `batch_no` and writing only
/// the bodies the election lacks. The duplicate and voter-cap checks run in the same
/// transaction; `LowDisk` under [`MIN_FREE_BYTES`] free.
pub fn store_pending(
    conn: &mut Connection,
    eid: &ElectionId,
    n: u32,
    prev_head: &Digest,
    d_b: &Digest,
    packages: &[PackageRow],
    cap: u32,
) -> Result<(), StoreError> {
    refuse_low_disk(conn)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    insert_pending(&tx, eid, n, prev_head, d_b, packages, cap)?;
    tx.commit()?;
    Ok(())
}

fn insert_pending(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    n: u32,
    prev_head: &Digest,
    d_b: &Digest,
    packages: &[PackageRow],
    cap: u32,
) -> Result<(), StoreError> {
    refuse_destroyed(tx, eid)?;
    if committed_d_b(tx, eid, n)?.is_some() {
        return Err(StoreError::CommittedBatch(n));
    }
    check_unique(tx, eid, n, packages)?;
    let voters = check_cap(tx, eid, n, packages, cap)?;
    let replaced = pending_bodies(tx, eid, n, None)?;
    tx.execute(
        "DELETE FROM batches WHERE election_id = ?1 AND batch_no = ?2 AND committed = 0",
        params![eid.as_slice(), n],
    )?;
    insert_batch(tx, eid, n, prev_head, d_b, None, packages, voters)?;
    free_bodies(tx, &replaced)?;
    refresh_validated(tx, eid, packages)?;
    Ok(())
}

/// D6.5.4 and D6.5.5.5 in one transaction (`synchronous=FULL`): [`store_pending`] unless
/// `(n, prev_head, D_b)` is pending already, `ok` statuses when the packages `opened`, and
/// `ack` (a stored one is kept). Returns the ack stored for `(n, D_b)`, the one to send.
#[allow(clippy::too_many_arguments)]
pub fn store_custody(
    conn: &mut Connection,
    eid: &ElectionId,
    n: u32,
    prev_head: &Digest,
    d_b: &Digest,
    packages: &[PackageRow],
    cap: u32,
    opened: bool,
    ack: Option<&CustodyAck>,
) -> Result<Option<CustodyAck>, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if pending(&tx, eid, n)? != Some((*prev_head, *d_b)) {
        refuse_low_disk(&tx)?;
        insert_pending(&tx, eid, n, prev_head, d_b, packages, cap)?;
        if opened {
            let statuses: Vec<_> = (packages.iter().enumerate())
                .map(|(pos, r)| (n, pos as u32, r.digest, Status::Ok))
                .collect();
            update_statuses(&tx, eid, &statuses)?;
        }
    }
    if let Some(ack) = ack {
        store_ack(&tx, ack)?;
    }
    let stored = ack_for(&tx, eid, n, d_b)?;
    tx.commit()?;
    Ok(stored)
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
    let replaced = pending_bodies(&tx, eid, n, Some(d_b))?;
    tx.execute(
        "DELETE FROM batches WHERE election_id = ?1 AND batch_no = ?2 AND committed = 0 AND d_b != ?3",
        params![eid.as_slice(), n, d_b.as_slice()],
    )?;
    free_bodies(&tx, &replaced)?;
    let marked = tx.execute(
        "UPDATE batches SET committed = 1, log_head = ?4
         WHERE election_id = ?1 AND batch_no = ?2 AND d_b = ?3 AND committed = 0",
        params![eid.as_slice(), n, d_b.as_slice(), log_head.as_slice()],
    )?;
    forget_validated(&tx, eid, n)?;
    tx.commit()?;
    Ok(marked == 1)
}

/// Catch-up (D6.8): stores a verified log entry as committed, replacing any pending entry with
/// the same `batch_no` (preflight F13). A pending entry with the same `D_b` is kept with its
/// statuses and marked committed, writing no body. A batch over the voter `cap` is refused;
/// `LowDisk` under [`MIN_FREE_BYTES`] free, retried at the next reconcile.
pub fn store_committed(
    conn: &mut Connection,
    eid: &ElectionId,
    entry: &LogEntryInfo,
    packages: &[PackageRow],
    cap: u32,
) -> Result<(), StoreError> {
    let n = entry.batch_no;
    refuse_low_disk(conn)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    refuse_destroyed(&tx, eid)?;
    if let Some(d) = committed_d_b(&tx, eid, n)? {
        if d.as_slice() == entry.d_b.as_slice() {
            return Ok(());
        }
        return Err(StoreError::CommittedBatch(n));
    }
    check_unique(&tx, eid, n, packages)?;
    let voters = check_cap(&tx, eid, n, packages, cap)?;
    let kept = tx.execute(
        "UPDATE batches SET committed = 1, log_head = ?5, voters = ?6
         WHERE election_id = ?1 AND batch_no = ?2 AND d_b = ?3 AND prev_head = ?4 AND committed = 0",
        params![
            eid.as_slice(),
            n,
            entry.d_b.as_slice(),
            entry.prev_head.as_slice(),
            entry.log_head.as_slice(),
            i64::try_from(voters).map_err(|_| StoreError::Corrupt("voters"))?
        ],
    )?;
    if kept == 0 {
        let replaced = pending_bodies(&tx, eid, n, None)?;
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
            voters,
        )?;
        free_bodies(&tx, &replaced)?;
    }
    forget_validated(&tx, eid, n)?;
    tx.commit()?;
    Ok(())
}

/// A stored package that has no status yet, with this warden's own ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unopened {
    pub batch_no: u32,
    pub position: u32,
    pub digest: Digest,
    pub bytes: Vec<u8>,
    pub ct: Vec<u8>,
}

/// Persists opening results `(batch_no, position, pkg_digest, status)` in one transaction. The
/// digest is part of the key, so a result never lands on a package that replaced the opened one.
pub fn set_statuses(
    conn: &mut Connection,
    eid: &ElectionId,
    results: &[(u32, u32, Digest, Status)],
) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    update_statuses(&tx, eid, results)?;
    tx.commit()?;
    Ok(())
}

fn update_statuses(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    results: &[(u32, u32, Digest, Status)],
) -> Result<(), StoreError> {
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
    Ok(())
}

/// Up to `limit` packages not opened yet and holding their own ciphertext, in log order;
/// `batch = None` covers every stored batch (pending and committed). A package without its
/// ciphertext is left unopened, never `bad_transport` (SPEC.md "Custody").
pub fn unopened(
    conn: &Connection,
    eid: &ElectionId,
    batch: Option<u32>,
    limit: u32,
) -> Result<Vec<Unopened>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT p.batch_no, p.position, p.pkg_digest, coalesce(d.bytes, b.bytes), c.ct
         FROM packages p
         LEFT JOIN package_bodies d ON d.id = p.body_id
         LEFT JOIN package_blobs b
           ON b.election_id = p.election_id AND b.batch_no = p.batch_no AND b.position = p.position
         JOIN own_cts c
           ON c.election_id = p.election_id AND c.batch_no = p.batch_no AND c.position = p.position
         WHERE p.election_id = ?1 AND p.status IS NULL AND (?2 IS NULL OR p.batch_no = ?2)
           AND (d.id IS NOT NULL OR b.position IS NOT NULL)
         ORDER BY p.batch_no, p.position LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), batch, limit], |r| {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get(3)?,
            r.get(4)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (batch_no, position, digest, bytes, ct) = row?;
        out.push(Unopened {
            batch_no,
            position,
            digest: to32(digest, "pkg_digest")?,
            bytes,
            ct,
        });
    }
    Ok(out)
}

/// This warden's own ciphertext of a stored package, if it holds it.
pub fn own_ct(
    conn: &Connection,
    eid: &ElectionId,
    batch_no: u32,
    position: u32,
) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT ct FROM own_cts WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3",
        )?
        .query_row(params![eid.as_slice(), batch_no, position], |r| r.get(0))
        .optional()?)
}

/// Drops a stored own ciphertext that no longer hashes to its `cd_i`, so a repair fetches it
/// again; the package stays unopened.
pub fn drop_own_ct(
    conn: &Connection,
    eid: &ElectionId,
    batch_no: u32,
    position: u32,
) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM own_cts WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3",
        params![eid.as_slice(), batch_no, position],
    )?;
    Ok(())
}

/// Committed batches `(batch_no, D_b)` with a package that lacks this warden's own ciphertext.
pub fn batches_missing_own_cts(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<(u32, Digest)>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT b.batch_no, b.d_b FROM batches b
         JOIN packages p ON p.election_id = b.election_id AND p.batch_no = b.batch_no
         WHERE b.election_id = ?1 AND b.committed = 1
           AND NOT EXISTS (SELECT 1 FROM own_cts c WHERE c.election_id = p.election_id
                           AND c.batch_no = p.batch_no AND c.position = p.position)
         ORDER BY b.batch_no",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (n, d) = row?;
        out.push((n, to32(d, "d_b")?));
    }
    Ok(out)
}

/// `(position, pkgDigest, public bytes)` of every package of stored batch `n`, in order.
pub fn batch_packages(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
) -> Result<Vec<(u32, Digest, Vec<u8>)>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT p.position, p.pkg_digest, coalesce(d.bytes, b.bytes) FROM packages p
         LEFT JOIN package_bodies d ON d.id = p.body_id
         LEFT JOIN package_blobs b
           ON b.election_id = p.election_id AND b.batch_no = p.batch_no AND b.position = p.position
         WHERE p.election_id = ?1 AND p.batch_no = ?2 AND (d.id IS NOT NULL OR b.position IS NOT NULL)
         ORDER BY p.position",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), n], |r| {
        Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?, r.get(2)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (pos, d, bytes) = row?;
        out.push((pos, to32(d, "pkg_digest")?, bytes));
    }
    Ok(out)
}

/// Puts back the own ciphertexts of batch `n` a repair fetched and checked, `(position, ct)`;
/// one already there is kept.
pub fn repair_own_cts(
    conn: &mut Connection,
    eid: &ElectionId,
    n: u32,
    cts: &[(u32, Vec<u8>)],
) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    refuse_destroyed(&tx, eid)?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO own_cts (election_id, batch_no, position, ct)
             SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (SELECT 1 FROM packages
                 WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3)",
        )?;
        for (pos, ct) in cts {
            stmt.execute(params![eid.as_slice(), n, pos, ct])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// How many of `packages` (stored, by position) lack this warden's own ciphertext: a past `ok`
/// status is no evidence that the row is still there (SPEC.md "Custody").
pub fn missing_own_cts(
    conn: &Connection,
    eid: &ElectionId,
    packages: &[LoggedPackage],
) -> Result<usize, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT 1 FROM own_cts WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3",
    )?;
    let mut missing = 0;
    for p in packages {
        if !stmt.exists(params![eid.as_slice(), p.batch_no, p.position])? {
            missing += 1;
        }
    }
    Ok(missing)
}

/// Every committed package in log order with its status (D7.4 input).
pub fn logged_packages(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<(LoggedPackage, Option<Status>)>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT p.batch_no, p.position, p.voter_id, p.pkg_digest, p.status, p.cast_at
         FROM packages p JOIN batches b ON b.election_id = p.election_id AND b.batch_no = p.batch_no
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
            r.get::<_, i64>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (batch_no, position, voter, digest, status, cast_at) = row?;
        out.push((
            LoggedPackage {
                batch_no,
                position,
                voter_id: to32(voter, "voter_id")?,
                digest: to32(digest, "pkg_digest")?,
                cast_at: u64::try_from(cast_at).map_err(|_| StoreError::Corrupt("cast_at"))?,
            },
            Status::parse(status)?,
        ));
    }
    Ok(out)
}

/// The `body_hash` stored with each of `packages` (by position), in order; `None` for a package
/// stored without one.
pub fn body_hashes(
    conn: &Connection,
    eid: &ElectionId,
    packages: &[LoggedPackage],
) -> Result<Vec<Option<Digest>>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT body_hash FROM packages WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3",
    )?;
    let mut out = Vec::with_capacity(packages.len());
    for p in packages {
        let h: Option<Vec<u8>> = stmt
            .query_row(params![eid.as_slice(), p.batch_no, p.position], |r| {
                r.get(0)
            })
            .optional()?
            .flatten();
        out.push(h.map(|h| to32(h, "body_hash")).transpose()?);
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
            "SELECT coalesce(d.bytes, b.bytes) FROM packages p
             LEFT JOIN package_bodies d ON d.id = p.body_id
             LEFT JOIN package_blobs b
               ON b.election_id = p.election_id AND b.batch_no = p.batch_no AND b.position = p.position
             WHERE p.election_id = ?1 AND p.batch_no = ?2 AND p.position = ?3
               AND (d.id IS NOT NULL OR b.position IS NOT NULL)",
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
/// order (the Ready needs them), then those of quarantined ones in NACK order. A complaint
/// whose voter has a committed package of higher rank (`LoggedPackage::rank`) is marked
/// `skipped` instead: only final packages are ever listed.
pub fn due_complaints(
    conn: &mut Connection,
    eid: &ElectionId,
    now: i64,
    limit: u32,
) -> Result<Vec<QueuedComplaint>, StoreError> {
    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE complaints SET state = 'skipped'
         WHERE election_id = ?1 AND state = 'pending' AND EXISTS (
            SELECT 1 FROM packages p JOIN packages later
              ON later.election_id = p.election_id AND later.voter_id = p.voter_id
             AND (later.cast_at, later.batch_no, later.position)
                 > (p.cast_at, p.batch_no, p.position)
            JOIN batches b ON b.election_id = later.election_id AND b.batch_no = later.batch_no
            WHERE p.election_id = complaints.election_id AND p.batch_no = complaints.batch_no
              AND p.position = complaints.position AND b.committed = 1)",
        params![eid.as_slice()],
    )?;
    let out = {
        let mut stmt = tx.prepare(
            "SELECT c.pkg_digest, c.batch_no, c.position, c.attempts FROM complaints c
             WHERE c.election_id = ?1 AND c.state = 'pending' AND c.next_try_at <= ?2
               AND (c.batch_no < 0 OR EXISTS (SELECT 1 FROM batches b
                    WHERE b.election_id = c.election_id AND b.batch_no = c.batch_no
                      AND b.committed = 1))
             ORDER BY c.batch_no < 0, c.batch_no, c.position, c.rowid LIMIT ?3",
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

/// The prover refused the complaint (its seed opens the package): it is skipped, never retried.
pub fn refuse_complaint(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE complaints SET state = 'skipped', last_error = 'the seed opens the package'
         WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'pending'",
        params![eid.as_slice(), digest.as_slice()],
    )?;
    Ok(())
}

/// Whether the complaint against `digest` is skipped.
pub fn complaint_skipped(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<bool, StoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM complaints WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'skipped'",
        )?
        .exists(params![eid.as_slice(), digest.as_slice()])?)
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
/// not proved (or not uploaded), their bytes are dropped and they leave `validated`, as no
/// re-admission is due. Logged packages are not touched.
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
        tx.execute(
            "DELETE FROM validated WHERE election_id = ?1 AND pkg_digest = ?2",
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

/// A package NACKed at custody: its digest, public bytes and this warden's own ciphertext.
pub type Quarantined = (Digest, Vec<u8>, Vec<u8>);

/// Keeps a NACKed package with its own ciphertext to prove its complaint, and queues the
/// complaint.
pub fn quarantine_packages(
    conn: &mut Connection,
    eid: &ElectionId,
    packages: &[Quarantined],
) -> Result<(), StoreError> {
    let tx = conn.transaction()?;
    refuse_destroyed(&tx, eid)?;
    for (d, bytes, ct) in packages {
        tx.execute(
            "INSERT OR IGNORE INTO quarantine (election_id, pkg_digest, bytes) VALUES (?1, ?2, ?3)",
            params![eid.as_slice(), d.as_slice(), bytes],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO quarantine_cts (election_id, pkg_digest, ct) VALUES (?1, ?2, ?3)",
            params![eid.as_slice(), d.as_slice(), ct],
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

/// This warden's own ciphertext of a package NACKed at custody.
pub fn quarantined_ct(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .prepare_cached("SELECT ct FROM quarantine_cts WHERE election_id = ?1 AND pkg_digest = ?2")?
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
            "SELECT coalesce(d.bytes, pb.bytes) FROM packages p
             JOIN batches b ON b.election_id = p.election_id AND b.batch_no = p.batch_no
             LEFT JOIN package_bodies d ON d.id = p.body_id
             LEFT JOIN package_blobs pb ON pb.election_id = p.election_id
                AND pb.batch_no = p.batch_no AND pb.position = p.position
             WHERE p.election_id = ?1 AND p.pkg_digest = ?2 AND b.committed = 1
               AND (d.id IS NOT NULL OR pb.position IS NOT NULL)",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| r.get(0))
        .optional()?)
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
    let tx = conn.unchecked_transaction()?;
    let ids: Vec<i64> = tx
        .prepare(
            "SELECT p.body_id FROM packages p JOIN batches b
                 ON b.election_id = p.election_id AND b.batch_no = p.batch_no
             WHERE p.election_id = ?1 AND b.committed = 0 AND p.body_id IS NOT NULL",
        )?
        .query_map(params![eid.as_slice()], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    tx.execute(
        "DELETE FROM batches WHERE election_id = ?1 AND committed = 0",
        params![eid.as_slice()],
    )?;
    free_bodies(&tx, &ids)?;
    tx.commit()?;
    Ok(())
}
