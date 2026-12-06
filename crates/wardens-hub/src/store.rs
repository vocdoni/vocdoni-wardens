//! Hub sqlite store (D9): schema and the D7.8 hub rules: `FinalManifest` and `ExclusionSet`
//! are committed before they are sent or served, one row per election, immutable, and
//! re-sent from the stored bytes after a restart (never recomputed).
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use wardens_protocol::batch::{CustodyCertificate, LogEntryInfo};
use wardens_protocol::ceremony::{FlagKeyAck, WardenElectionKey};
use wardens_protocol::complaint::{Ready, complaint_digest};
use wardens_protocol::freeze::{Freeze, FreezeAck, FreezeCertificate, FreezeRequest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::selection::{
    SelectionEntry, SelectionOutput, flag_data_digest, selection_digest, selection_entries,
};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{
    Abstain, ElectionResult, ExclusionReport, ExclusionSet, FinalManifest, LoggedPackage,
    PartialResult,
};
use wardens_protocol::tally_proof::{FlaggedEntry, ZeroEntry, tally_entry};
use wardens_protocol::wire::{AdmissionError, decode, encode};
use wardens_protocol::zero::{ZeroPackage, zero_set_digest};
use wardens_protocol::{Digest, ElectionId, VoterId, WardenId};

use crate::admission::CensusSet;
use crate::custody::InFlight;
use crate::error::HubError;

pub const HUB_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS wardens (
    warden_id    BLOB PRIMARY KEY CHECK (length(warden_id) = 32),
    slh_pk       BLOB NOT NULL UNIQUE,
    display_name TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS elections (
    election_id    BLOB PRIMARY KEY CHECK (length(election_id) = 32),
    params         BLOB NOT NULL,                 -- canonical(params)
    organizer_sig  BLOB NOT NULL,
    state          TEXT NOT NULL,                 -- ElectionState::as_db_str()
    created_at     INTEGER NOT NULL,
    closing_at     INTEGER,                       -- entered Closing (tally_deadline base)
    tallying_at    INTEGER,                       -- entered Tallying
    theta_reached_at INTEGER,                     -- the theta-th valid partial arrived (partial_grace base)
    key_set_digest BLOB,                          -- set on Ready
    genesis        BLOB                           -- log_head_genesis, set on Ready
) STRICT;

CREATE TABLE IF NOT EXISTS census (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    voter_id    BLOB NOT NULL,
    PRIMARY KEY (election_id, voter_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS election_keys (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    key         BLOB NOT NULL,                    -- postcard WardenElectionKey
    PRIMARY KEY (election_id, idx)
) STRICT;

CREATE TABLE IF NOT EXISTS log_entries (
    election_id  BLOB NOT NULL REFERENCES elections(election_id),
    batch_no     INTEGER NOT NULL CHECK (batch_no >= 0),
    prev_head    BLOB NOT NULL,
    d_b          BLOB NOT NULL,
    k            INTEGER NOT NULL CHECK (k >= 1),
    cert         BLOB NOT NULL,                   -- postcard CustodyCertificate
    log_head     BLOB NOT NULL,
    committed_at INTEGER NOT NULL,
    PRIMARY KEY (election_id, batch_no)
) STRICT;

CREATE TABLE IF NOT EXISTS log_packages (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    pkg_digest  BLOB NOT NULL,
    voter_id    BLOB NOT NULL,
    nonce       BLOB NOT NULL,
    bytes       BLOB NOT NULL,
    PRIMARY KEY (election_id, batch_no, position),
    UNIQUE (election_id, pkg_digest),
    UNIQUE (election_id, voter_id, nonce),
    FOREIGN KEY (election_id, batch_no) REFERENCES log_entries(election_id, batch_no)
) STRICT;

-- D7.8 rule 1: single row per election, immutable.
CREATE TABLE IF NOT EXISTS manifests (
    election_id BLOB PRIMARY KEY REFERENCES elections(election_id),
    bytes       BLOB NOT NULL                     -- postcard FinalManifest
) STRICT;
CREATE TABLE IF NOT EXISTS exclusion_sets (
    election_id BLOB PRIMARY KEY REFERENCES elections(election_id),
    bytes       BLOB NOT NULL                     -- postcard ExclusionSet
) STRICT;

CREATE TABLE IF NOT EXISTS exclusion_reports (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    report      BLOB NOT NULL,                    -- postcard ExclusionReport (first one kept)
    frozen      INTEGER NOT NULL DEFAULT 0 CHECK (frozen IN (0, 1)), -- 1 = part of the freeze
    received_at INTEGER NOT NULL,
    PRIMARY KEY (election_id, idx)
) STRICT;

CREATE TABLE IF NOT EXISTS partials (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    partial     BLOB NOT NULL,                    -- postcard PartialResult (first one kept)
    received_at INTEGER NOT NULL,
    PRIMARY KEY (election_id, idx)
) STRICT;

CREATE TABLE IF NOT EXISTS abstains (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    abstain     BLOB NOT NULL,                    -- postcard Abstain
    PRIMARY KEY (election_id, idx)
) STRICT;

CREATE TABLE IF NOT EXISTS results (
    election_id BLOB PRIMARY KEY REFERENCES elections(election_id),
    bytes       BLOB NOT NULL                     -- postcard ElectionResult
) STRICT;

CREATE TRIGGER IF NOT EXISTS manifests_immutable BEFORE UPDATE ON manifests
BEGIN SELECT RAISE(ABORT, 'manifests are immutable'); END;
CREATE TRIGGER IF NOT EXISTS manifests_no_delete BEFORE DELETE ON manifests
BEGIN SELECT RAISE(ABORT, 'manifests are immutable'); END;
CREATE TRIGGER IF NOT EXISTS exclusion_sets_immutable BEFORE UPDATE ON exclusion_sets
BEGIN SELECT RAISE(ABORT, 'exclusion sets are immutable'); END;
CREATE TRIGGER IF NOT EXISTS exclusion_sets_no_delete BEFORE DELETE ON exclusion_sets
BEGIN SELECT RAISE(ABORT, 'exclusion sets are immutable'); END;
CREATE TRIGGER IF NOT EXISTS results_immutable BEFORE UPDATE ON results
BEGIN SELECT RAISE(ABORT, 'results are immutable'); END;
"#;

/// Version 1 to 2: the validity proofs of verified elections, one row per package. A table of
/// their own keeps megabyte proofs out of the `log_packages` rows that admission scans.
pub const MIGRATE_V1_TO_V2: &str = r#"
CREATE TABLE IF NOT EXISTS log_proofs (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    proof       BLOB NOT NULL,
    PRIMARY KEY (election_id, batch_no, position),
    FOREIGN KEY (election_id, batch_no, position)
        REFERENCES log_packages(election_id, batch_no, position)
) STRICT;
"#;

/// Version 2 to 3: the verified-mode freeze, its acks and certificate, the tally proofs of
/// accepted partials and the partials refused for a missing or failing proof.
pub const MIGRATE_V2_TO_V3: &str = r#"
CREATE TABLE IF NOT EXISTS freezes (
    election_id        BLOB PRIMARY KEY REFERENCES elections(election_id),
    counted_set_digest BLOB NOT NULL,
    certificate        BLOB                       -- postcard FreezeCertificate, once all nu acks are in
) STRICT;
CREATE TRIGGER IF NOT EXISTS freezes_set_once BEFORE UPDATE ON freezes
WHEN OLD.certificate IS NOT NULL OR NEW.counted_set_digest != OLD.counted_set_digest
BEGIN SELECT RAISE(ABORT, 'a freeze is written once'); END;
CREATE TRIGGER IF NOT EXISTS freezes_no_delete BEFORE DELETE ON freezes
BEGIN SELECT RAISE(ABORT, 'a freeze is written once'); END;

CREATE TABLE IF NOT EXISTS freeze_acks (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    ack         BLOB NOT NULL,                    -- postcard FreezeAck over the stored freeze
    PRIMARY KEY (election_id, idx)
) STRICT;

CREATE TABLE IF NOT EXISTS partial_proofs (
    election_id BLOB NOT NULL,
    idx         INTEGER NOT NULL,
    proof       BLOB NOT NULL,
    PRIMARY KEY (election_id, idx),
    FOREIGN KEY (election_id, idx) REFERENCES partials(election_id, idx)
) STRICT;

CREATE TABLE IF NOT EXISTS rejected_partials (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    partial     BLOB NOT NULL,                    -- postcard PartialResult (first one kept)
    reason      TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (election_id, idx)
) STRICT;
"#;

/// Version 3 to 4: rows of these tables are written once (they are only ever inserted).
pub const MIGRATE_V3_TO_V4: &str = r#"
CREATE TRIGGER IF NOT EXISTS log_proofs_immutable BEFORE UPDATE ON log_proofs
BEGIN SELECT RAISE(ABORT, 'log_proofs are written once'); END;
CREATE TRIGGER IF NOT EXISTS log_proofs_no_delete BEFORE DELETE ON log_proofs
BEGIN SELECT RAISE(ABORT, 'log_proofs are written once'); END;
CREATE TRIGGER IF NOT EXISTS freeze_acks_immutable BEFORE UPDATE ON freeze_acks
BEGIN SELECT RAISE(ABORT, 'freeze_acks are written once'); END;
CREATE TRIGGER IF NOT EXISTS freeze_acks_no_delete BEFORE DELETE ON freeze_acks
BEGIN SELECT RAISE(ABORT, 'freeze_acks are written once'); END;
CREATE TRIGGER IF NOT EXISTS partial_proofs_immutable BEFORE UPDATE ON partial_proofs
BEGIN SELECT RAISE(ABORT, 'partial_proofs are written once'); END;
CREATE TRIGGER IF NOT EXISTS partial_proofs_no_delete BEFORE DELETE ON partial_proofs
BEGIN SELECT RAISE(ABORT, 'partial_proofs are written once'); END;
CREATE TRIGGER IF NOT EXISTS rejected_partials_immutable BEFORE UPDATE ON rejected_partials
BEGIN SELECT RAISE(ABORT, 'rejected_partials are written once'); END;
CREATE TRIGGER IF NOT EXISTS rejected_partials_no_delete BEFORE DELETE ON rejected_partials
BEGIN SELECT RAISE(ABORT, 'rejected_partials are written once'); END;
"#;

/// Version 4 to 5: the Ready messages of verified elections and their complaint proofs, as
/// first released (a Ready stored only with every proof); version 6 reworks both.
pub const MIGRATE_V4_TO_V5: &str = r#"
CREATE TABLE IF NOT EXISTS readys (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    ready       BLOB NOT NULL,                    -- postcard Ready, checked with its complaints
    frozen      INTEGER NOT NULL DEFAULT 0 CHECK (frozen IN (0, 1)), -- 1 = part of the freeze
    received_at INTEGER NOT NULL,
    PRIMARY KEY (election_id, idx)
) STRICT;
CREATE TABLE IF NOT EXISTS complaints (
    election_id BLOB NOT NULL,
    idx         INTEGER NOT NULL,
    pkg_digest  BLOB NOT NULL,
    proof       BLOB NOT NULL,
    PRIMARY KEY (election_id, idx, pkg_digest),
    FOREIGN KEY (election_id, idx) REFERENCES readys(election_id, idx)
) STRICT;
CREATE TRIGGER IF NOT EXISTS readys_set_once BEFORE UPDATE ON readys
WHEN NEW.ready IS NOT OLD.ready OR NEW.election_id IS NOT OLD.election_id
    OR NEW.idx IS NOT OLD.idx OR NEW.frozen < OLD.frozen
BEGIN SELECT RAISE(ABORT, 'readys are written once'); END;
CREATE TRIGGER IF NOT EXISTS readys_no_delete BEFORE DELETE ON readys
BEGIN SELECT RAISE(ABORT, 'readys are written once'); END;
CREATE TRIGGER IF NOT EXISTS complaints_immutable BEFORE UPDATE ON complaints
BEGIN SELECT RAISE(ABORT, 'complaints are written once'); END;
CREATE TRIGGER IF NOT EXISTS complaints_no_delete BEFORE DELETE ON complaints
BEGIN SELECT RAISE(ABORT, 'complaints are written once'); END;
"#;

/// Version 5 to 6, before the complaint rows are copied: Ready completeness, the per-proof
/// complaint table (a proof may arrive before its Ready, during voting), the quarantine of
/// packages a warden could not open at custody, and an organizer-extended tally deadline.
const MIGRATE_V5_TO_V6_PRE: &str = r#"
ALTER TABLE readys ADD COLUMN complete INTEGER NOT NULL DEFAULT 0 CHECK (complete IN (0, 1));
-- Version 5 stored a Ready only together with every proof, already checked.
UPDATE readys SET complete = 1;
DROP TRIGGER readys_set_once;
CREATE TRIGGER readys_set_once BEFORE UPDATE ON readys
WHEN NEW.ready IS NOT OLD.ready OR NEW.election_id IS NOT OLD.election_id
    OR NEW.idx IS NOT OLD.idx OR NEW.frozen < OLD.frozen OR NEW.complete < OLD.complete
BEGIN SELECT RAISE(ABORT, 'readys are written once'); END;
CREATE TABLE complaints_v6 (
    election_id  BLOB NOT NULL REFERENCES elections(election_id),
    idx          INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    pkg_digest   BLOB NOT NULL,
    proof_digest BLOB NOT NULL,                   -- H("complaint-proof", proof)
    proof        BLOB NOT NULL,                   -- checked against the package
    PRIMARY KEY (election_id, idx, pkg_digest)
) STRICT;
CREATE TABLE IF NOT EXISTS quarantine (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    pkg_digest  BLOB NOT NULL,
    voter_id    BLOB NOT NULL,
    nonce       BLOB NOT NULL,
    package     BLOB NOT NULL,
    proof       BLOB NOT NULL,                    -- the ballot validity proof
    nacked_by   INTEGER NOT NULL,                 -- bit i-1: committee index i could not open it
    state       TEXT NOT NULL CHECK (state IN ('held', 'rejected', 'readmitted', 'dropped')),
    rejected_by INTEGER,
    held_at     INTEGER NOT NULL,
    offered     INTEGER NOT NULL DEFAULT 0 CHECK (offered IN (0, 1)), -- in a re-admission offer
    PRIMARY KEY (election_id, pkg_digest)
) STRICT;
CREATE INDEX IF NOT EXISTS quarantine_by_voter ON quarantine(election_id, voter_id);
CREATE INDEX IF NOT EXISTS quarantine_held ON quarantine(election_id, state, held_at);
CREATE TRIGGER IF NOT EXISTS quarantine_no_delete BEFORE DELETE ON quarantine
BEGIN SELECT RAISE(ABORT, 'quarantine rows are kept'); END;
-- Rows stay as tombstones (a resent digest is a duplicate); a dropped or re-admitted row's
-- bytes are cleared and a rejected row's ballot proof, a held row's never change.
CREATE TRIGGER IF NOT EXISTS quarantine_final BEFORE UPDATE ON quarantine
WHEN OLD.state != 'held' OR NEW.offered < OLD.offered
    OR (NEW.state = 'held' AND (NEW.package IS NOT OLD.package OR NEW.proof IS NOT OLD.proof))
    OR (NEW.state = 'rejected' AND NEW.package IS NOT OLD.package)
BEGIN SELECT RAISE(ABORT, 'only a held package changes state'); END;
-- Per warden of an election: strikes issued (a package it NACKed re-admitted and logged without
-- its complaint) and reversed (its valid complaint came later), and whether a Ready or complaint
-- of it failed its check. None ever goes back.
CREATE TABLE IF NOT EXISTS warden_flags (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    strikes     INTEGER NOT NULL DEFAULT 0,
    reversed    INTEGER NOT NULL DEFAULT 0,
    banned      INTEGER NOT NULL DEFAULT 0 CHECK (banned IN (0, 1)),
    PRIMARY KEY (election_id, idx)
) STRICT;
CREATE TRIGGER IF NOT EXISTS warden_flags_monotonic BEFORE UPDATE ON warden_flags
WHEN NEW.strikes < OLD.strikes OR NEW.reversed < OLD.reversed OR NEW.banned < OLD.banned
BEGIN SELECT RAISE(ABORT, 'warden flags never go back'); END;
ALTER TABLE elections ADD COLUMN tally_deadline_at INTEGER; -- unix ms; NULL: closing_at + config
-- An organizer close accepted while packages were held: the close waits, across restarts.
ALTER TABLE elections ADD COLUMN close_requested_at INTEGER;
CREATE TRIGGER IF NOT EXISTS tally_deadline_monotonic BEFORE UPDATE OF tally_deadline_at ON elections
WHEN NEW.tally_deadline_at IS NOT OLD.tally_deadline_at AND (NEW.closing_at IS NULL
    OR NEW.tally_deadline_at IS NULL OR NEW.tally_deadline_at <= OLD.tally_deadline_at)
BEGIN SELECT RAISE(ABORT, 'the tally deadline is set after the close and only moves later'); END;
"#;

/// Version 5 to 6, after the copy: the new complaint table replaces the old one.
const MIGRATE_V5_TO_V6_POST: &str = r#"
DROP TABLE complaints;
ALTER TABLE complaints_v6 RENAME TO complaints;
CREATE TRIGGER complaints_immutable BEFORE UPDATE ON complaints
BEGIN SELECT RAISE(ABORT, 'complaints are written once'); END;
CREATE TRIGGER complaints_no_delete BEFORE DELETE ON complaints
BEGIN SELECT RAISE(ABORT, 'complaints are written once'); END;
CREATE TRIGGER complaints_closed_by_freeze BEFORE INSERT ON complaints
WHEN EXISTS (SELECT 1 FROM readys WHERE election_id = NEW.election_id AND idx = NEW.idx AND frozen = 1)
BEGIN SELECT RAISE(ABORT, 'the Ready of this warden is frozen'); END;
"#;

/// Version 5 to 6 (README upgrade note): the old complaint rows are copied with their proof
/// digests, which SQL cannot compute.
fn migrate_v5_to_v6(tx: &rusqlite::Transaction<'_>) -> Result<(), HubStoreError> {
    tx.execute_batch(MIGRATE_V5_TO_V6_PRE)?;
    {
        let mut read = tx.prepare("SELECT election_id, idx, pkg_digest, proof FROM complaints")?;
        let mut write = tx.prepare(
            "INSERT INTO complaints_v6 (election_id, idx, pkg_digest, proof_digest, proof)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        let rows = read.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        for row in rows {
            let (eid, idx, digest, proof) = row?;
            let pd = complaint_digest(&proof);
            write.execute(params![eid, idx, digest, pd.as_slice(), proof])?;
        }
    }
    tx.execute_batch(MIGRATE_V5_TO_V6_POST)?;
    Ok(())
}

/// Version 6 to 7 (hidden revotes): dummy voters, private handle openings and flag keys, whose
/// secret columns are cleared when the election ends. Quarantine rows are per package; their
/// `voter_id` column holds the package's identity field (the handle).
pub const MIGRATE_V6_TO_V7: &str = r#"
CREATE TABLE IF NOT EXISTS dummies (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    voter_id    BLOB NOT NULL,                    -- public (dummy_root)
    sk          BLOB,                             -- secret enrolment key; NULL once deleted
    credential  BLOB,                             -- CSP credential; NULL once deleted
    PRIMARY KEY (election_id, voter_id)
) STRICT, WITHOUT ROWID;
-- Never served by any route and never logged.
CREATE TABLE IF NOT EXISTS openings (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    pkg_digest  BLOB NOT NULL,
    voter_id    BLOB NOT NULL,
    rho         BLOB NOT NULL,
    PRIMARY KEY (election_id, pkg_digest)
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS flag_keys (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    ct          BLOB NOT NULL,                    -- ML-KEM encapsulation to the warden
    tag         BLOB NOT NULL,                    -- hf_i
    kf          BLOB,                             -- Kf_i; NULL once deleted
    ack         BLOB,                             -- postcard FlagKeyAck once the warden acked
    PRIMARY KEY (election_id, idx)
) STRICT;
DROP INDEX IF EXISTS quarantine_by_voter;
"#;

/// Version 7 to 8 (hidden revotes, close side): the dealers' signed zero packages, the hub's
/// published selection and the full freeze statement; openings, dummy secrets and flag keys
/// are sealed under the election's key (R4), the plaintext columns stay empty.
pub const MIGRATE_V7_TO_V8: &str = r#"
DROP TABLE openings;
CREATE TABLE openings (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    pkg_digest  BLOB NOT NULL,
    sealed      BLOB NOT NULL,                    -- voter_id || rho || seq, sealed; never served
    PRIMARY KEY (election_id, pkg_digest)
) STRICT, WITHOUT ROWID;
ALTER TABLE dummies ADD COLUMN sealed BLOB;       -- sk || credential, sealed; NULL once deleted
ALTER TABLE flag_keys ADD COLUMN kf_sealed BLOB;  -- Kf_i, sealed; NULL once deleted
CREATE TABLE IF NOT EXISTS zero_packages (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    dealer      INTEGER NOT NULL CHECK (dealer BETWEEN 1 AND 16),
    pkg_digest  BLOB NOT NULL,
    zero        BLOB NOT NULL,                    -- postcard ZeroPackage, signature and proof checked
    PRIMARY KEY (election_id, dealer),
    UNIQUE (election_id, pkg_digest)
) STRICT;
CREATE TRIGGER IF NOT EXISTS zero_packages_immutable BEFORE UPDATE ON zero_packages
BEGIN SELECT RAISE(ABORT, 'zero packages are written once'); END;
CREATE TABLE IF NOT EXISTS selections (
    election_id BLOB PRIMARY KEY REFERENCES elections(election_id),
    output      BLOB NOT NULL                     -- postcard SelectionOutput
) STRICT;
CREATE TRIGGER IF NOT EXISTS selections_immutable BEFORE UPDATE ON selections
BEGIN SELECT RAISE(ABORT, 'a selection is written once'); END;
ALTER TABLE freezes ADD COLUMN freeze BLOB;       -- postcard Freeze; counted_set_digest holds its digest
"#;

/// Version 7 wrote openings, dummy secrets and flag keys in plaintext and had no release; a
/// file holding any is refused rather than sealed without a key.
fn migrate_v7_to_v8(tx: &rusqlite::Transaction<'_>) -> Result<(), HubStoreError> {
    let plain: i64 = tx.query_row(
        "SELECT (SELECT COUNT(*) FROM openings) + (SELECT COUNT(*) FROM dummies WHERE sk IS NOT NULL)
              + (SELECT COUNT(*) FROM flag_keys WHERE kf IS NOT NULL)",
        [],
        |r| r.get(0),
    )?;
    if plain > 0 {
        return Err(HubStoreError::Schema(
            "version 7 with plaintext openings, dummy secrets or flag keys was written by a \
             pre-release build and has no migration; start from a new hub.db"
                .into(),
        ));
    }
    tx.execute_batch(MIGRATE_V7_TO_V8)?;
    Ok(())
}

/// Version 8 to 9: secrets are sealed with XChaCha20-Poly1305 instead of the pre-release BLAKE3
/// construction, and the never-written plaintext columns go. A file holding sealed rows of the
/// old format is refused rather than read with the wrong cipher.
pub const MIGRATE_V8_TO_V9: &str = r#"
ALTER TABLE dummies DROP COLUMN sk;
ALTER TABLE dummies DROP COLUMN credential;
ALTER TABLE flag_keys DROP COLUMN kf;
"#;

fn migrate_v8_to_v9(tx: &rusqlite::Transaction<'_>) -> Result<(), HubStoreError> {
    let sealed: i64 = tx.query_row(
        "SELECT (SELECT COUNT(*) FROM openings) + (SELECT COUNT(*) FROM dummies WHERE sealed IS NOT NULL)
              + (SELECT COUNT(*) FROM flag_keys WHERE kf_sealed IS NOT NULL)",
        [],
        |r| r.get(0),
    )?;
    if sealed > 0 {
        return Err(HubStoreError::Schema(
            "version 8 holds secrets sealed in a pre-release format and has no migration; start \
             from a new hub.db"
                .into(),
        ));
    }
    tx.execute_batch(MIGRATE_V8_TO_V9)?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum HubStoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("decode: {0}")]
    Decode(#[from] wardens_protocol::error::DecodeError),
    #[error("election not found")]
    NotFound,
    #[error("invalid state {0:?} for this transition")]
    InvalidState(ElectionState),
    #[error("election already exists")]
    Exists,
    #[error("corrupt row: {0}")]
    Corrupt(&'static str),
    #[error("unsupported hub database schema: {0}")]
    Schema(String),
}

/// Schema version kept in `PRAGMA user_version`. Version 0 is the unversioned layout, which is
/// identical to version 1; version 2 adds `log_proofs` ([`MIGRATE_V1_TO_V2`]), version 3 the
/// verified-tally tables ([`MIGRATE_V2_TO_V3`]), version 4 their write-once triggers and
/// version 5 the Ready messages and complaints ([`MIGRATE_V4_TO_V5`]), version 6 Ready
/// completeness, per-proof complaints, the quarantine and the tally deadline column, version 7
/// the hidden-revote tables ([`MIGRATE_V6_TO_V7`]), version 8 zero packages, selections and
/// the freeze statement ([`MIGRATE_V7_TO_V8`]), version 9 the AEAD sealing ([`MIGRATE_V8_TO_V9`]).
pub const HUB_SCHEMA_VERSION: i64 = 9;

/// Opens (or creates) the hub DB with WAL and `synchronous=FULL`, then brings the schema to
/// [`HUB_SCHEMA_VERSION`] in one IMMEDIATE transaction. A newer version is refused.
pub fn open(path: &std::path::Path) -> Result<Connection, HubStoreError> {
    let mut conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    // Openings, dummy secrets and flag keys are deleted when an election ends: zero their pages.
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    let version = |c: &Connection| c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0));
    if version(&conn)? != HUB_SCHEMA_VERSION {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        match version(&tx)? {
            5 if has_column(&tx, "readys", "complete")? => {
                return Err(HubStoreError::Schema(
                    "version 5 with Ready completeness was written by a pre-release build and \
                     has no migration; start from a new hub.db"
                        .into(),
                ));
            }
            v @ 0..=8 => {
                if v == 0 {
                    tx.execute_batch(HUB_SCHEMA)?;
                }
                if v <= 1 {
                    tx.execute_batch(MIGRATE_V1_TO_V2)?;
                }
                if v <= 2 {
                    tx.execute_batch(MIGRATE_V2_TO_V3)?;
                }
                if v <= 3 {
                    tx.execute_batch(MIGRATE_V3_TO_V4)?;
                }
                if v <= 4 {
                    tx.execute_batch(MIGRATE_V4_TO_V5)?;
                }
                if v <= 5 {
                    migrate_v5_to_v6(&tx)?;
                }
                if v <= 6 {
                    tx.execute_batch(MIGRATE_V6_TO_V7)?;
                }
                if v <= 7 {
                    migrate_v7_to_v8(&tx)?;
                }
                migrate_v8_to_v9(&tx)?;
                tx.pragma_update(None, "user_version", HUB_SCHEMA_VERSION)?;
                tx.commit()?;
                tracing::info!("hub.db at schema version {HUB_SCHEMA_VERSION} (from {v})");
            }
            HUB_SCHEMA_VERSION => {}
            v => {
                return Err(HubStoreError::Schema(format!(
                    "version {v} is not supported (this build reads version {HUB_SCHEMA_VERSION})"
                )));
            }
        }
    }
    if !has_column(&conn, "elections", "close_requested_at")? {
        return Err(HubStoreError::Schema(
            "version 6 without elections.close_requested_at was written by a pre-release build \
             and has no migration; start from a new hub.db"
                .into(),
        ));
    }
    Ok(conn)
}

fn has_column(c: &Connection, table: &str, column: &str) -> Result<bool, HubStoreError> {
    Ok(
        c.prepare("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2")?
            .exists(params![table, column])?,
    )
}

fn state_of(conn: &Connection, eid: &ElectionId) -> Result<ElectionState, HubStoreError> {
    let s: Option<String> = conn
        .query_row(
            "SELECT state FROM elections WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    let s = s.ok_or(HubStoreError::NotFound)?;
    ElectionState::from_db_str(&s).ok_or(HubStoreError::NotFound)
}

pub fn stored_manifest(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<FinalManifest>, HubStoreError> {
    let b: Option<Vec<u8>> = conn
        .query_row(
            "SELECT bytes FROM manifests WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(b.map(|b| decode(&b)).transpose()?)
}

pub fn stored_exclusion_set(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<ExclusionSet>, HubStoreError> {
    let b: Option<Vec<u8>> = conn
        .query_row(
            "SELECT bytes FROM exclusion_sets WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(b.map(|b| decode(&b)).transpose()?)
}

/// `Ready -> Closing` (D7.0, D7.1): in one transaction, store the manifest built from the current
/// log head and move to `Closing`. If a manifest already exists it is returned unchanged. The
/// caller pushes `TallyStart` with the returned manifest only after this commits.
pub fn close_and_store_manifest(
    conn: &mut Connection,
    eid: &ElectionId,
    now: i64,
) -> Result<FinalManifest, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(m) = stored_manifest(&tx, eid)? {
        return Ok(m);
    }
    let state = state_of(&tx, eid)?;
    if state != ElectionState::Ready {
        return Err(HubStoreError::InvalidState(state));
    }
    let (count, head): (u32, Option<Vec<u8>>) = tx.query_row(
        "SELECT COUNT(*), (SELECT log_head FROM log_entries WHERE election_id = ?1 ORDER BY batch_no DESC LIMIT 1)
         FROM log_entries WHERE election_id = ?1",
        params![eid.as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let head = match head {
        Some(h) => h,
        None => tx.query_row(
            "SELECT genesis FROM elections WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get::<_, Vec<u8>>(0),
        )?,
    };
    let manifest_head = head
        .try_into()
        .map_err(|_| HubStoreError::Decode(wardens_protocol::error::DecodeError::Truncated))?;
    let m = FinalManifest {
        election_id: *eid,
        batch_count: count,
        manifest_head,
    };
    tx.execute(
        "INSERT INTO manifests (election_id, bytes) VALUES (?1, ?2)",
        params![eid.as_slice(), encode(&m)?],
    )?;
    tx.execute(
        "UPDATE elections SET state = ?2, closing_at = ?3 WHERE election_id = ?1",
        params![eid.as_slice(), ElectionState::Closing.as_db_str(), now],
    )?;
    tx.commit()?;
    Ok(m)
}

/// Stores a verified report. Before the freeze it counts (`frozen` is set at the freeze);
/// after the freeze it is kept for diagnosis only. The first report per warden is kept.
pub fn insert_report(
    conn: &Connection,
    r: &ExclusionReport,
    now: i64,
) -> Result<(), HubStoreError> {
    conn.execute(
        "INSERT OR IGNORE INTO exclusion_reports (election_id, idx, report, frozen, received_at) VALUES (?1, ?2, ?3, 0, ?4)",
        params![r.election_id.as_slice(), r.index, encode(r)?, now],
    )?;
    Ok(())
}

/// `Closing -> Tallying` (D7.0, D7.3): in one transaction, freeze `X` = the union of the reports
/// received so far, mark them frozen, store the immutable `ExclusionSet` and move to
/// `Tallying`. If a set already exists it is returned unchanged; late reports never change it.
pub fn freeze_exclusion_set(
    conn: &mut Connection,
    eid: &ElectionId,
    now: i64,
) -> Result<ExclusionSet, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(s) = stored_exclusion_set(&tx, eid)? {
        return Ok(s);
    }
    let state = state_of(&tx, eid)?;
    if state != ElectionState::Closing {
        return Err(HubStoreError::InvalidState(state));
    }
    let manifest = stored_manifest(&tx, eid)?.ok_or(HubStoreError::NotFound)?;
    let reports: Vec<ExclusionReport> = {
        let mut stmt =
            tx.prepare("SELECT report FROM exclusion_reports WHERE election_id = ?1 ORDER BY idx")?;
        let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for b in rows {
            let r: ExclusionReport = decode(&b?)?;
            if r.manifest_head == manifest.manifest_head {
                out.push(r);
            }
        }
        out
    };
    let set = ExclusionSet::from_reports(*eid, manifest.manifest_head, &reports);
    for r in &reports {
        tx.execute(
            "UPDATE exclusion_reports SET frozen = 1 WHERE election_id = ?1 AND idx = ?2",
            params![eid.as_slice(), r.index],
        )?;
    }
    tx.execute(
        "INSERT INTO exclusion_sets (election_id, bytes) VALUES (?1, ?2)",
        params![eid.as_slice(), encode(&set)?],
    )?;
    tx.execute(
        "UPDATE elections SET state = ?2, tallying_at = ?3 WHERE election_id = ?1",
        params![eid.as_slice(), ElectionState::Tallying.as_db_str(), now],
    )?;
    tx.commit()?;
    Ok(set)
}

/// Stores a checked complaint proof; the first one per `(index, digest)` is kept. True if
/// this one was stored.
pub fn insert_complaint(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
    digest: &Digest,
    proof: &[u8],
) -> Result<bool, HubStoreError> {
    let n = conn.execute(
        "INSERT OR IGNORE INTO complaints (election_id, idx, pkg_digest, proof_digest, proof)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            eid.as_slice(),
            index,
            digest.as_slice(),
            complaint_digest(proof).as_slice(),
            proof
        ],
    )?;
    Ok(n == 1)
}

pub fn has_complaint(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
    digest: &Digest,
) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM complaints WHERE election_id = ?1 AND idx = ?2 AND pkg_digest = ?3",
        )?
        .exists(params![eid.as_slice(), index, digest.as_slice()])?)
}

/// A stored Ready with its `(complete, frozen)` flags.
pub fn stored_ready(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
) -> Result<Option<(Ready, bool, bool)>, HubStoreError> {
    let row: Option<(Vec<u8>, bool, bool)> = conn
        .query_row(
            "SELECT ready, complete, frozen FROM readys WHERE election_id = ?1 AND idx = ?2",
            params![eid.as_slice(), index],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(b, c, f)| Ok((decode(&b)?, c, f))).transpose()
}

/// Listed packages of `ready` without a stored complaint carrying the signed proof digest.
pub fn missing_complaints(
    conn: &Connection,
    eid: &ElectionId,
    ready: &Ready,
) -> Result<Vec<Digest>, HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT proof_digest FROM complaints WHERE election_id = ?1 AND idx = ?2 AND pkg_digest = ?3",
    )?;
    let mut out = Vec::new();
    for e in &ready.unopenable {
        let pd: Option<Vec<u8>> = stmt
            .query_row(
                params![eid.as_slice(), ready.index, e.digest.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        if pd.as_deref() != Some(e.proof_digest.as_slice()) {
            out.push(e.digest);
        }
    }
    Ok(out)
}

/// Stores a checked Ready (the first per warden is kept) and marks it complete once every
/// listed complaint is stored with the signed proof digest. Returns `(stored ready, complete)`.
pub fn insert_ready(
    conn: &mut Connection,
    ready: &Ready,
    now: i64,
) -> Result<(Ready, bool), HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let eid = ready.election_id;
    tx.execute(
        "INSERT OR IGNORE INTO readys (election_id, idx, ready, complete, frozen, received_at)
         VALUES (?1, ?2, ?3, 0, 0, ?4)",
        params![eid.as_slice(), ready.index, encode(ready)?, now],
    )?;
    let out = complete_if_ready(&tx, &eid, ready.index)?;
    tx.commit()?;
    out.ok_or(HubStoreError::Corrupt("ready row"))
}

/// Marks the stored Ready of `index` complete if every complaint is in; `None` without one.
pub fn complete_if_ready(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
) -> Result<Option<(Ready, bool)>, HubStoreError> {
    let Some((stored, complete, _)) = stored_ready(conn, eid, index)? else {
        return Ok(None);
    };
    if complete {
        return Ok(Some((stored, true)));
    }
    let done = missing_complaints(conn, eid, &stored)?.is_empty();
    if done {
        conn.execute(
            "UPDATE readys SET complete = 1 WHERE election_id = ?1 AND idx = ?2",
            params![eid.as_slice(), index],
        )?;
    }
    Ok(Some((stored, done)))
}

/// Indices of the complete Ready messages.
pub fn complete_readys(conn: &Connection, eid: &ElectionId) -> Result<Vec<u8>, HubStoreError> {
    let mut stmt = conn
        .prepare("SELECT idx FROM readys WHERE election_id = ?1 AND complete = 1 ORDER BY idx")?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, u8>(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Complete (`frozen_only`: frozen) Ready messages, `ORDER BY idx`.
pub fn readys(
    conn: &Connection,
    eid: &ElectionId,
    frozen_only: bool,
) -> Result<Vec<Ready>, HubStoreError> {
    let sql = if frozen_only {
        "SELECT ready FROM readys WHERE election_id = ?1 AND frozen = 1 ORDER BY idx"
    } else {
        "SELECT ready FROM readys WHERE election_id = ?1 AND complete = 1 ORDER BY idx"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(decode(&r?)?);
    }
    Ok(out)
}

/// Indices of the frozen Ready messages.
pub fn frozen_ready_indices(conn: &Connection, eid: &ElectionId) -> Result<Vec<u8>, HubStoreError> {
    let mut stmt =
        conn.prepare("SELECT idx FROM readys WHERE election_id = ?1 AND frozen = 1 ORDER BY idx")?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, u8>(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The complaint proof warden `index` listed for `digest`.
pub fn complaint(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, HubStoreError> {
    Ok(conn
        .query_row(
            "SELECT proof FROM complaints WHERE election_id = ?1 AND idx = ?2 AND pkg_digest = ?3",
            params![eid.as_slice(), index, digest.as_slice()],
            |r| r.get(0),
        )
        .optional()?)
}

/// What happened when a warden's NACK asked to hold a package. Holds are per package: nothing
/// depends on other packages of the same voter (hidden revotes spec, "Admission").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hold {
    /// Held now (or already held; the warden's bit is added).
    Held,
    /// The quarantine holds `max` packages: refused to the submitter.
    Full,
    /// This warden's NACKs already hold `per_warden` packages not yet offered for re-admission:
    /// its NACK of this package is ignored.
    WardenCap,
}

/// One package to hold, with its handle opening (stored in the same transaction).
pub struct QuarantineIn<'a> {
    pub digest: Digest,
    pub handle: Digest,
    pub nonce: [u8; 32],
    pub package: &'a [u8],
    pub proof: &'a [u8],
    /// The sealed opening record (R4), stored with the hold.
    pub opening: Option<&'a [u8]>,
}

/// Stores a package's sealed opening record (first one kept); never served.
pub fn store_opening(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
    sealed: &[u8],
) -> Result<(), HubStoreError> {
    conn.prepare_cached(
        "INSERT OR IGNORE INTO openings (election_id, pkg_digest, sealed) VALUES (?1, ?2, ?3)",
    )?
    .execute(params![eid.as_slice(), digest.as_slice(), sealed])?;
    Ok(())
}

/// Every sealed opening record of the election (the worker's intake sequence resumes past them).
pub fn sealed_openings(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<(Digest, Vec<u8>)>, HubStoreError> {
    let mut stmt =
        conn.prepare("SELECT pkg_digest, sealed FROM openings WHERE election_id = ?1")?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    rows.map(|r| {
        let (d, s) = r?;
        Ok((d32(d)?, s))
    })
    .collect()
}

/// The sealed opening record of a package, if any.
pub fn opening(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, HubStoreError> {
    Ok(conn
        .prepare_cached("SELECT sealed FROM openings WHERE election_id = ?1 AND pkg_digest = ?2")?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| r.get(0))
        .optional()?)
}

/// The quarantine bit of committee index `index`.
pub fn bit(index: u8) -> i64 {
    1i64 << (index.saturating_sub(1) & 15)
}

/// Holds a package a warden could not open, in one transaction.
pub fn hold(
    conn: &mut Connection,
    eid: &ElectionId,
    q: &QuarantineIn<'_>,
    index: u8,
    now: i64,
    max: usize,
    per_warden: usize,
) -> Result<Hold, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let bit = bit(index);
    let state: Option<String> = tx
        .query_row(
            "SELECT state FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2",
            params![eid.as_slice(), q.digest.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    let count = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Result<usize, HubStoreError> {
        let n: i64 = tx.query_row(sql, p, |r| r.get(0))?;
        Ok(usize::try_from(n).unwrap_or(usize::MAX))
    };
    let out = match state.as_deref() {
        Some("held") => {
            tx.execute(
                "UPDATE quarantine SET nacked_by = nacked_by | ?3 WHERE election_id = ?1 AND pkg_digest = ?2",
                params![eid.as_slice(), q.digest.as_slice(), bit],
            )?;
            Hold::Held
        }
        // Not reachable through admission (a quarantined digest is a duplicate).
        Some(_) => Hold::Full,
        None if count(
            "SELECT COUNT(*) FROM quarantine
             WHERE election_id = ?1 AND state = 'held' AND offered = 0 AND nacked_by & ?2 != 0",
            &[&eid.as_slice(), &bit],
        )? >= per_warden =>
        {
            Hold::WardenCap
        }
        None if count(
            "SELECT COUNT(*) FROM quarantine WHERE election_id = ?1 AND state = 'held'",
            &[&eid.as_slice()],
        )? >= max =>
        {
            Hold::Full
        }
        None => {
            tx.execute(
                "INSERT INTO quarantine (election_id, pkg_digest, voter_id, nonce, package, proof,
                     nacked_by, state, held_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'held', ?8)",
                params![
                    eid.as_slice(),
                    q.digest.as_slice(),
                    q.handle.as_slice(),
                    q.nonce.as_slice(),
                    q.package,
                    q.proof,
                    bit,
                    now
                ],
            )?;
            if let Some(o) = q.opening {
                store_opening(&tx, eid, &q.digest, o)?;
            }
            Hold::Held
        }
    };
    tx.commit()?;
    Ok(out)
}

/// Holds a package taken out of an offer that could not reach q because NACKs that hold
/// nothing listed it (`bits`: their wardens): due for re-admission at the next epoch and outside
/// every cap, so a liar's NACK never refuses it.
pub fn park(
    conn: &mut Connection,
    eid: &ElectionId,
    q: &QuarantineIn<'_>,
    bits: i64,
    due: i64,
) -> Result<(), HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let exists = tx
        .prepare_cached("SELECT 1 FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2")?
        .exists(params![eid.as_slice(), q.digest.as_slice()])?;
    if exists {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO quarantine (election_id, pkg_digest, voter_id, nonce, package, proof,
             nacked_by, state, held_at, offered)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'held', ?8, 1)",
        params![
            eid.as_slice(),
            q.digest.as_slice(),
            q.handle.as_slice(),
            q.nonce.as_slice(),
            q.package,
            q.proof,
            bits,
            due
        ],
    )?;
    if let Some(o) = q.opening {
        store_opening(&tx, eid, &q.digest, o)?;
    }
    tx.commit()?;
    Ok(())
}

/// A held package's bytes, handle, nonce and ballot proof, for re-admission.
#[derive(Clone)]
pub struct Held {
    pub digest: Digest,
    pub handle: Digest,
    pub nonce: [u8; 32],
    pub package: Vec<u8>,
    pub proof: Vec<u8>,
}

/// Digests of the packages held since `before` (unix ms) or earlier, oldest first.
pub fn held_since(
    conn: &Connection,
    eid: &ElectionId,
    before: i64,
) -> Result<Vec<Digest>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT pkg_digest FROM quarantine
         WHERE election_id = ?1 AND state = 'held' AND held_at <= ?2 ORDER BY held_at, pkg_digest",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), before], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|r| d32(r?)).collect()
}

/// True while some package of the election is held.
pub fn any_held(conn: &Connection, eid: &ElectionId) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM quarantine WHERE election_id = ?1 AND state = 'held'")?
        .exists(params![eid.as_slice()])?)
}

/// The held packages among `digests`, in that order, up to `max_bytes` of packages and proofs
/// (at least one).
pub fn load_held(
    conn: &Connection,
    eid: &ElectionId,
    digests: &[Digest],
    max_bytes: usize,
) -> Result<Vec<Held>, HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT voter_id, nonce, package, proof FROM quarantine
         WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'held'",
    )?;
    let (mut out, mut bytes) = (Vec::new(), 0usize);
    for d in digests {
        let row = stmt
            .query_row(params![eid.as_slice(), d.as_slice()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })
            .optional()?;
        let Some((v, n, package, proof)) = row else {
            continue;
        };
        let size = package.len().saturating_add(proof.len());
        if !out.is_empty() && bytes.saturating_add(size) > max_bytes {
            break;
        }
        bytes = bytes.saturating_add(size);
        out.push(Held {
            digest: *d,
            handle: d32(v)?,
            nonce: d32(n)?,
            package,
            proof,
        });
    }
    Ok(out)
}

/// Marks held packages offered for re-admission: their hold time is over, so they no longer
/// count against their NACKers' `per_warden` cap.
pub fn mark_offered(
    conn: &Connection,
    eid: &ElectionId,
    digests: &[Digest],
) -> Result<(), HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "UPDATE quarantine SET offered = 1 WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'held'",
    )?;
    for d in digests {
        stmt.execute(params![eid.as_slice(), d.as_slice()])?;
    }
    Ok(())
}

/// Unreversed strikes and the banned flag of each warden of the election that has a row.
pub fn warden_flags(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<BTreeMap<u8, (u32, bool)>, HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT idx, max(strikes - reversed, 0), banned FROM warden_flags WHERE election_id = ?1",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((
            r.get::<_, u8>(0)?,
            (r.get::<_, u32>(1)?, r.get::<_, bool>(2)?),
        ))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Warden `index`'s valid complaint against `digest` was just stored: if the package earned it a
/// strike (re-admitted and logged with its NACK), that strike is reversed. Call it only when
/// the complaint was newly stored, so each pair reverses once.
pub fn reverse_strike(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
    digest: &Digest,
) -> Result<bool, HubStoreError> {
    let struck = conn
        .prepare_cached(
            "SELECT 1 FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2
             AND state = 'readmitted' AND nacked_by & ?3 != 0",
        )?
        .exists(params![eid.as_slice(), digest.as_slice(), bit(index)])?;
    if struck {
        conn.execute(
            "UPDATE warden_flags SET reversed = reversed + 1 WHERE election_id = ?1 AND idx = ?2",
            params![eid.as_slice(), index],
        )?;
    }
    Ok(struck)
}

/// Records an organizer close accepted while the close waits (kept across restarts).
pub fn request_close(conn: &Connection, eid: &ElectionId, now: i64) -> Result<(), HubStoreError> {
    conn.execute(
        "UPDATE elections SET close_requested_at = coalesce(close_requested_at, ?2)
         WHERE election_id = ?1",
        params![eid.as_slice(), now],
    )?;
    Ok(())
}

/// When an organizer close was accepted for the election (unix ms), if one was.
pub fn close_requested_at(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<i64>, HubStoreError> {
    Ok(conn.query_row(
        "SELECT close_requested_at FROM elections WHERE election_id = ?1",
        params![eid.as_slice()],
        |r| r.get(0),
    )?)
}

/// A Ready or complaint of warden `index` failed its check: it is refused from now on.
pub fn ban(conn: &Connection, eid: &ElectionId, index: u8) -> Result<(), HubStoreError> {
    conn.execute(
        "INSERT INTO warden_flags (election_id, idx, banned) VALUES (?1, ?2, 1)
         ON CONFLICT (election_id, idx) DO UPDATE SET banned = 1",
        params![eid.as_slice(), index],
    )?;
    Ok(())
}

/// In the commit transaction of a batch: its held packages become re-admitted, each giving
/// a strike to every warden that NACKed it (q others opened it, and no valid complaint came).
/// Other held packages are never touched.
fn settle_quarantine(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    digests: &[Digest],
) -> Result<(), HubStoreError> {
    let mut readmit = tx.prepare_cached(
        "UPDATE quarantine SET state = 'readmitted', package = X'', proof = X''
         WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'held' RETURNING nacked_by",
    )?;
    let mut strike = tx.prepare_cached(
        "INSERT INTO warden_flags (election_id, idx, strikes) VALUES (?1, ?2, 1)
         ON CONFLICT (election_id, idx) DO UPDATE SET strikes = strikes + 1",
    )?;
    for d in digests {
        let nacked: Option<i64> = readmit
            .query_row(params![eid.as_slice(), d.as_slice()], |r| r.get(0))
            .optional()?;
        for i in (1..=16u8).filter(|i| nacked.is_some_and(|n| n & bit(*i) != 0)) {
            strike.execute(params![eid.as_slice(), i])?;
        }
    }
    Ok(())
}

/// A valid complaint of warden `index` rejects a held package for good.
pub fn reject_held(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
    index: u8,
) -> Result<bool, HubStoreError> {
    Ok(conn.execute(
        "UPDATE quarantine SET state = 'rejected', rejected_by = ?3, proof = X''
         WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'held'",
        params![eid.as_slice(), digest.as_slice(), index],
    )? == 1)
}

/// A held package's bytes: complaints against packages that left quarantine are not needed.
pub fn held_package(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT package FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'held'",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| r.get(0))
        .optional()?)
}

/// `GET /packages/{digest}`.
pub fn package_status(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<wardens_protocol::wire::PackageStatus, HubStoreError> {
    use wardens_protocol::wire::PackageStatus;
    let logged: Option<(u32, u32)> = conn
        .query_row(
            "SELECT batch_no, position FROM log_packages WHERE election_id = ?1 AND pkg_digest = ?2",
            params![eid.as_slice(), digest.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((batch_no, position)) = logged {
        return Ok(PackageStatus::Logged { batch_no, position });
    }
    let q: Option<(String, i64, Option<u8>)> = conn
        .query_row(
            "SELECT state, nacked_by, rejected_by FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2",
            params![eid.as_slice(), digest.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(match q {
        Some((state, _, Some(index))) if state == "rejected" => PackageStatus::Rejected {
            index,
            proof: complaint(conn, eid, index, digest)?.unwrap_or_default(),
        },
        Some((state, nacked, _)) if state == "held" => PackageStatus::Quarantined {
            nacked_by: (1..=16u8)
                .filter(|i| nacked & (1 << (i - 1)) != 0)
                .collect(),
        },
        _ => PackageStatus::Unknown,
    })
}

/// True if `digest` was ever quarantined: submitting it again is a duplicate, so resending a
/// held or rejected package costs no offer.
pub fn in_quarantine(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2")?
        .exists(params![eid.as_slice(), digest.as_slice()])?)
}

/// Stores an organizer-extended tally deadline (unix ms).
pub fn set_tally_deadline(
    conn: &Connection,
    eid: &ElectionId,
    at: i64,
) -> Result<(), HubStoreError> {
    conn.execute(
        "UPDATE elections SET tally_deadline_at = ?2 WHERE election_id = ?1",
        params![eid.as_slice(), at],
    )?;
    Ok(())
}

/// A logged package's bytes by digest.
pub fn package_by_digest(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT bytes FROM log_packages WHERE election_id = ?1 AND pkg_digest = ?2",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| r.get(0))
        .optional()?)
}

/// Verified `Closing -> Tallying`: in one transaction, freeze `X` = the union of the lists of
/// every complete Ready, mark them frozen, store the immutable `ExclusionSet` and move to
/// `Tallying`. An existing set is returned unchanged; later Ready messages never change it.
pub fn freeze_readys(
    conn: &mut Connection,
    eid: &ElectionId,
    now: i64,
) -> Result<ExclusionSet, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(s) = stored_exclusion_set(&tx, eid)? {
        return Ok(s);
    }
    let state = state_of(&tx, eid)?;
    if state != ElectionState::Closing {
        return Err(HubStoreError::InvalidState(state));
    }
    let manifest = stored_manifest(&tx, eid)?.ok_or(HubStoreError::NotFound)?;
    let readys = readys(&tx, eid, false)?;
    let set = ExclusionSet::from_digests(
        *eid,
        manifest.manifest_head,
        readys.iter().flat_map(|r| r.digests().copied()),
    );
    tx.execute(
        "UPDATE readys SET frozen = 1 WHERE election_id = ?1 AND complete = 1",
        params![eid.as_slice()],
    )?;
    tx.execute(
        "INSERT INTO exclusion_sets (election_id, bytes) VALUES (?1, ?2)",
        params![eid.as_slice(), encode(&set)?],
    )?;
    tx.execute(
        "UPDATE elections SET state = ?2, tallying_at = ?3 WHERE election_id = ?1",
        params![eid.as_slice(), ElectionState::Tallying.as_db_str(), now],
    )?;
    tx.commit()?;
    Ok(set)
}

// ------------------------------------------------------------------ plain CRUD helpers

fn d32(v: Vec<u8>) -> Result<Digest, HubStoreError> {
    v.try_into()
        .map_err(|_| HubStoreError::Corrupt("32-byte column"))
}

fn opt_d32(v: Option<Vec<u8>>) -> Result<Option<Digest>, HubStoreError> {
    v.map(d32).transpose()
}

fn is_unique_violation(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _)
            if f.code == rusqlite::ErrorCode::ConstraintViolation
    )
}

/// One `elections` row.
#[derive(Clone, Debug)]
pub struct StoredElection {
    pub params: ElectionParams,
    pub organizer_sig: Vec<u8>,
    pub state: ElectionState,
    pub created_at: i64,
    pub closing_at: Option<i64>,
    pub tallying_at: Option<i64>,
    pub theta_reached_at: Option<i64>,
    pub key_set_digest: Option<Digest>,
    pub genesis: Option<Digest>,
    /// Organizer-extended tally deadline (unix ms), if any.
    pub tally_deadline_at: Option<i64>,
}

/// Mirrors the configured registry into the `wardens` table (informational).
pub fn sync_wardens(
    conn: &mut Connection,
    wardens: &[(WardenId, Vec<u8>, String)],
) -> Result<(), HubStoreError> {
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM wardens", [])?;
    for (id, pk, name) in wardens {
        tx.execute(
            "INSERT INTO wardens (warden_id, slh_pk, display_name) VALUES (?1, ?2, ?3)",
            params![id.as_slice(), pk, name],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Stores a new election in `KeyCeremony` with its census and dummy voters, in one
/// transaction. An existing `election_id` is [`HubStoreError::Exists`].
pub fn insert_election(
    conn: &mut Connection,
    params: &ElectionParams,
    organizer_sig: &[u8],
    census: &[VoterId],
    dummies: &[(VoterId, Vec<u8>)],
    now: i64,
) -> Result<(), HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let r = tx.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            params.election_id.as_slice(),
            params.canonical(),
            organizer_sig,
            ElectionState::KeyCeremony.as_db_str(),
            now
        ],
    );
    match r {
        Err(e) if is_unique_violation(&e) => return Err(HubStoreError::Exists),
        r => {
            r?;
        }
    }
    {
        let mut stmt = tx.prepare("INSERT INTO census (election_id, voter_id) VALUES (?1, ?2)")?;
        for id in census {
            stmt.execute(params![params.election_id.as_slice(), id.as_slice()])?;
        }
        let mut stmt =
            tx.prepare("INSERT INTO dummies (election_id, voter_id, sealed) VALUES (?1, ?2, ?3)")?;
        for (id, sealed) in dummies {
            stmt.execute(params![
                params.election_id.as_slice(),
                id.as_slice(),
                sealed
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// The dummy voter ids, sorted ascending (public).
pub fn dummy_list(conn: &Connection, eid: &ElectionId) -> Result<Vec<VoterId>, HubStoreError> {
    let mut stmt =
        conn.prepare("SELECT voter_id FROM dummies WHERE election_id = ?1 ORDER BY voter_id")?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|r| d32(r?)).collect()
}

/// The dummy voters' sealed secret material, for the dummy prover; empty once deleted.
pub fn dummy_secrets(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<(VoterId, Vec<u8>)>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT voter_id, sealed FROM dummies
         WHERE election_id = ?1 AND sealed IS NOT NULL ORDER BY voter_id",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    rows.map(|r| {
        let (v, sealed) = r?;
        Ok((d32(v)?, sealed))
    })
    .collect()
}

/// Stores warden `index`'s sealed flag key `Kf_i`, its encapsulation and tag (first one kept).
pub fn store_flag_key(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
    ct: &[u8],
    tag: &Digest,
    kf_sealed: &[u8],
) -> Result<(), HubStoreError> {
    conn.execute(
        "INSERT OR IGNORE INTO flag_keys (election_id, idx, ct, tag, kf_sealed) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![eid.as_slice(), index, ct, tag.as_slice(), kf_sealed],
    )?;
    Ok(())
}

/// Warden `index`'s flag-key encapsulation and tag, if drawn.
pub fn flag_offer(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
) -> Result<Option<(Vec<u8>, Digest)>, HubStoreError> {
    let row: Option<(Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT ct, tag FROM flag_keys WHERE election_id = ?1 AND idx = ?2",
            params![eid.as_slice(), index],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    row.map(|(ct, t)| Ok((ct, d32(t)?))).transpose()
}

/// Stores a verified flag-key ack whose tag is the drawn one; false if it is not.
pub fn store_flag_ack(conn: &Connection, ack: &FlagKeyAck) -> Result<bool, HubStoreError> {
    Ok(conn.execute(
        "UPDATE flag_keys SET ack = ?4 WHERE election_id = ?1 AND idx = ?2 AND tag = ?3 AND ack IS NULL",
        params![ack.election_id.as_slice(), ack.index, ack.tag.as_slice(), encode(ack)?],
    )? == 1
        || conn
            .prepare_cached(
                "SELECT 1 FROM flag_keys WHERE election_id = ?1 AND idx = ?2 AND tag = ?3 AND ack IS NOT NULL",
            )?
            .exists(params![ack.election_id.as_slice(), ack.index, ack.tag.as_slice()])?)
}

/// Every stored flag-key ack, by index.
pub fn flag_acks(conn: &Connection, eid: &ElectionId) -> Result<Vec<FlagKeyAck>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT ack FROM flag_keys WHERE election_id = ?1 AND ack IS NOT NULL ORDER BY idx",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|r| Ok(decode(&r?)?)).collect()
}

pub fn load_election(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<StoredElection>, HubStoreError> {
    type Row = (
        Vec<u8>,
        Vec<u8>,
        String,
        i64,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<i64>,
    );
    let row: Option<Row> = conn
        .query_row(
            "SELECT params, organizer_sig, state, created_at, closing_at, tallying_at, theta_reached_at, key_set_digest, genesis, tally_deadline_at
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
    let Some((
        p,
        sig,
        state,
        created_at,
        closing_at,
        tallying_at,
        theta_reached_at,
        ksd,
        genesis,
        tally_deadline_at,
    )) = row
    else {
        return Ok(None);
    };
    Ok(Some(StoredElection {
        params: ElectionParams::decode_canonical(&p)?,
        organizer_sig: sig,
        state: ElectionState::from_db_str(&state).ok_or(HubStoreError::Corrupt("state"))?,
        created_at,
        closing_at,
        tallying_at,
        theta_reached_at,
        key_set_digest: opt_d32(ksd)?,
        genesis: opt_d32(genesis)?,
        tally_deadline_at,
    }))
}

/// Current state only (cheap).
pub fn election_state(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<ElectionState>, HubStoreError> {
    match state_of(conn, eid) {
        Ok(s) => Ok(Some(s)),
        Err(HubStoreError::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn non_terminal_elections(conn: &Connection) -> Result<Vec<ElectionId>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT election_id FROM elections WHERE state IN ('key_ceremony', 'ready', 'closing', 'tallying')",
    )?;
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(d32(r?)?);
    }
    Ok(out)
}

/// The census, sorted ascending.
pub fn census_list(conn: &Connection, eid: &ElectionId) -> Result<Vec<VoterId>, HubStoreError> {
    let mut stmt =
        conn.prepare("SELECT voter_id FROM census WHERE election_id = ?1 ORDER BY voter_id")?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(d32(r?)?);
    }
    Ok(out)
}

pub fn load_census(conn: &Connection, eid: &ElectionId) -> Result<CensusSet, HubStoreError> {
    Ok(CensusSet::new(census_list(conn, eid)?).with_dummies(dummy_list(conn, eid)?))
}

/// Stores a verified key (first one per index kept). Returns whether it was new.
pub fn store_key(
    conn: &Connection,
    eid: &ElectionId,
    key: &WardenElectionKey,
) -> Result<bool, HubStoreError> {
    let n = conn.execute(
        "INSERT OR IGNORE INTO election_keys (election_id, idx, key) VALUES (?1, ?2, ?3)",
        params![eid.as_slice(), key.index, encode(key)?],
    )?;
    Ok(n == 1)
}

/// Stored keys, `ORDER BY idx`.
pub fn keys(conn: &Connection, eid: &ElectionId) -> Result<Vec<WardenElectionKey>, HubStoreError> {
    let mut stmt =
        conn.prepare("SELECT key FROM election_keys WHERE election_id = ?1 ORDER BY idx")?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(decode(&r?)?);
    }
    Ok(out)
}

/// `KeyCeremony -> Ready`.
pub fn set_ready(
    conn: &Connection,
    eid: &ElectionId,
    key_set_digest: &Digest,
    genesis: &Digest,
) -> Result<(), HubStoreError> {
    let state = state_of(conn, eid)?;
    if state != ElectionState::KeyCeremony {
        return Err(HubStoreError::InvalidState(state));
    }
    conn.execute(
        "UPDATE elections SET state = ?2, key_set_digest = ?3, genesis = ?4 WHERE election_id = ?1",
        params![
            eid.as_slice(),
            ElectionState::Ready.as_db_str(),
            key_set_digest.as_slice(),
            genesis.as_slice()
        ],
    )?;
    Ok(())
}

/// Any non-terminal state -> `Failed{reason}`. Idempotent: a terminal election keeps its
/// state, which is returned.
pub fn fail(
    conn: &mut Connection,
    eid: &ElectionId,
    reason: FailReason,
) -> Result<ElectionState, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let state = state_of(&tx, eid)?;
    if state.is_terminal() {
        return Ok(state);
    }
    let failed = ElectionState::Failed(reason);
    tx.execute(
        "UPDATE elections SET state = ?2 WHERE election_id = ?1",
        params![eid.as_slice(), failed.as_db_str()],
    )?;
    delete_secrets(&tx, eid)?;
    tx.commit()?;
    Ok(failed)
}

/// `wal_checkpoint(TRUNCATE)` (R4: no WAL frame outlives the terminal cleanup). False while busy.
pub fn checkpoint_truncate(conn: &Connection) -> Result<bool, HubStoreError> {
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
    Ok(busy == 0)
}

/// Deletes the election's handle openings, dummy secrets and flag keys (B16), in the
/// transaction that makes it terminal.
fn delete_secrets(tx: &Connection, eid: &ElectionId) -> Result<(), HubStoreError> {
    let e = params![eid.as_slice()];
    tx.execute("DELETE FROM openings WHERE election_id = ?1", e)?;
    tx.execute("UPDATE dummies SET sealed = NULL WHERE election_id = ?1", e)?;
    tx.execute(
        "UPDATE flag_keys SET kf_sealed = NULL WHERE election_id = ?1",
        e,
    )?;
    Ok(())
}

/// Openings, dummy secrets and flag keys still stored for the election (zero once it ended).
pub fn secret_rows(conn: &Connection, eid: &ElectionId) -> Result<i64, HubStoreError> {
    Ok(conn.query_row(
        "SELECT (SELECT COUNT(*) FROM openings WHERE election_id = ?1)
              + (SELECT COUNT(*) FROM dummies WHERE election_id = ?1 AND sealed IS NOT NULL)
              + (SELECT COUNT(*) FROM flag_keys WHERE election_id = ?1 AND kf_sealed IS NOT NULL)",
        params![eid.as_slice()],
        |r| r.get(0),
    )?)
}

/// `(committed batch count, current log head)`; the head is genesis for an empty log.
/// Before `Ready` (no genesis) this is `InvalidState`.
pub fn log_len_and_head(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<(u32, Digest), HubStoreError> {
    let genesis: Option<Vec<u8>> = conn
        .query_row(
            "SELECT genesis FROM elections WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(HubStoreError::NotFound)?;
    let Some(genesis) = genesis else {
        return Err(HubStoreError::InvalidState(state_of(conn, eid)?));
    };
    let (count, head): (u32, Option<Vec<u8>>) = conn.query_row(
        "SELECT COUNT(*), (SELECT log_head FROM log_entries WHERE election_id = ?1 ORDER BY batch_no DESC LIMIT 1)
         FROM log_entries WHERE election_id = ?1",
        params![eid.as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((count, d32(head.unwrap_or(genesis))?))
}

/// In-log duplicates of an admitted batch (D6.2): `DuplicatePackage` is checked before
/// `ReusedNonce` for each position.
pub fn digest_or_nonce_in_log(
    conn: &Connection,
    eid: &ElectionId,
    digests: &[Digest],
    voter_nonces: &[(VoterId, [u8; 32])],
) -> Result<Vec<(u32, AdmissionError)>, HubStoreError> {
    let mut by_digest = conn
        .prepare_cached("SELECT 1 FROM log_packages WHERE election_id = ?1 AND pkg_digest = ?2")?;
    let mut by_nonce = conn.prepare_cached(
        "SELECT 1 FROM log_packages WHERE election_id = ?1 AND voter_id = ?2 AND nonce = ?3",
    )?;
    let mut out = Vec::new();
    for (pos, (d, (vid, nonce))) in digests.iter().zip(voter_nonces).enumerate() {
        let pos = u32::try_from(pos).unwrap_or(u32::MAX);
        if by_digest.exists(params![eid.as_slice(), d.as_slice()])? {
            out.push((pos, AdmissionError::DuplicatePackage));
        } else if by_nonce.exists(params![eid.as_slice(), vid.as_slice(), nonce.as_slice()])? {
            out.push((pos, AdmissionError::ReusedNonce));
        }
    }
    Ok(out)
}

/// Appends the batch in flight to the log, in one IMMEDIATE transaction that first checks
/// `state = 'ready'`, that no manifest exists and that `batch_no` is the next index; otherwise
/// `InvalidState` and nothing is inserted (D7.0: no entry after the manifest). Each new
/// package's handle opening is stored in the same transaction (RM8).
pub fn commit_batch(
    conn: &mut Connection,
    eid: &ElectionId,
    inflight: &InFlight,
    cert: &CustodyCertificate,
    log_head: &Digest,
    now: i64,
) -> Result<(), HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let state = state_of(&tx, eid)?;
    if state != ElectionState::Ready || stored_manifest(&tx, eid)?.is_some() {
        return Err(HubStoreError::InvalidState(state));
    }
    let count: u32 = tx.query_row(
        "SELECT COUNT(*) FROM log_entries WHERE election_id = ?1",
        params![eid.as_slice()],
        |r| r.get(0),
    )?;
    if count != inflight.batch_no {
        return Err(HubStoreError::InvalidState(state));
    }
    tx.execute(
        "INSERT INTO log_entries (election_id, batch_no, prev_head, d_b, k, cert, log_head, committed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            eid.as_slice(),
            inflight.batch_no,
            inflight.prev_head.as_slice(),
            inflight.d_b.as_slice(),
            inflight.k,
            encode(cert)?,
            log_head.as_slice(),
            now
        ],
    )?;
    {
        let b = &inflight.batch;
        let mut stmt = tx.prepare(
            "INSERT INTO log_packages (election_id, batch_no, position, pkg_digest, voter_id, nonce, bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        let rows = b
            .packages
            .iter()
            .zip(&b.digests)
            .zip(b.handles.iter().zip(&b.nonces));
        for (pos, ((bytes, d), (vid, nonce))) in rows.enumerate() {
            let pos = u32::try_from(pos).map_err(|_| HubStoreError::Corrupt("position"))?;
            stmt.execute(params![
                eid.as_slice(),
                inflight.batch_no,
                pos,
                d.as_slice(),
                vid.as_slice(),
                nonce.as_slice(),
                bytes
            ])?;
        }
        let mut stmt = tx.prepare(
            "INSERT INTO log_proofs (election_id, batch_no, position, proof) VALUES (?1, ?2, ?3, ?4)",
        )?;
        for (pos, proof) in b.proofs.iter().enumerate() {
            let pos = u32::try_from(pos).map_err(|_| HubStoreError::Corrupt("position"))?;
            stmt.execute(params![eid.as_slice(), inflight.batch_no, pos, proof])?;
        }
        for (d, o) in b.digests.iter().zip(&b.sealed) {
            if let Some(o) = o {
                store_opening(&tx, eid, d, o)?;
            }
        }
    }
    settle_quarantine(&tx, eid, &inflight.batch.digests)?;
    tx.commit()?;
    Ok(())
}

fn entry_from_row(
    batch_no: u32,
    prev_head: Vec<u8>,
    d_b: Vec<u8>,
    k: u32,
    cert: Vec<u8>,
    log_head: Vec<u8>,
) -> Result<LogEntryInfo, HubStoreError> {
    Ok(LogEntryInfo {
        batch_no,
        prev_head: d32(prev_head)?,
        d_b: d32(d_b)?,
        k,
        cert: decode(&cert)?,
        log_head: d32(log_head)?,
    })
}

/// The log, in `batch_no` order.
pub fn log_entries(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<LogEntryInfo>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT batch_no, prev_head, d_b, k, cert, log_head FROM log_entries WHERE election_id = ?1 ORDER BY batch_no",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((
            r.get::<_, u32>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get::<_, u32>(3)?,
            r.get::<_, Vec<u8>>(4)?,
            r.get::<_, Vec<u8>>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (n, p, d, k, c, h) = r?;
        out.push(entry_from_row(n, p, d, k, c, h)?);
    }
    Ok(out)
}

/// A log entry, its packages in position order and their proofs (empty unless verified).
pub type StoredBatch = (LogEntryInfo, Vec<Vec<u8>>, Vec<Vec<u8>>);

/// One log entry with its packages and proofs in position order.
pub fn batch(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
) -> Result<Option<StoredBatch>, HubStoreError> {
    let Some((entry, packages)) = batch_packages(conn, eid, n)? else {
        return Ok(None);
    };
    let mut stmt = conn.prepare(
        "SELECT proof FROM log_proofs WHERE election_id = ?1 AND batch_no = ?2 ORDER BY position",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), n], |r| r.get::<_, Vec<u8>>(0))?;
    let mut proofs = Vec::new();
    for r in rows {
        proofs.push(r?);
    }
    if !proofs.is_empty() && proofs.len() != packages.len() {
        return Err(HubStoreError::Corrupt("log_proofs"));
    }
    Ok(Some((entry, packages, proofs)))
}

/// A log entry and its packages in position order.
pub type StoredPackages = (LogEntryInfo, Vec<Vec<u8>>);

/// One log entry with its packages in position order (no proofs).
pub fn batch_packages(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
) -> Result<Option<StoredPackages>, HubStoreError> {
    let row = conn
        .query_row(
            "SELECT batch_no, prev_head, d_b, k, cert, log_head FROM log_entries WHERE election_id = ?1 AND batch_no = ?2",
            params![eid.as_slice(), n],
            |r| {
                Ok((
                    r.get::<_, u32>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((n, p, d, k, c, h)) = row else {
        return Ok(None);
    };
    let entry = entry_from_row(n, p, d, k, c, h)?;
    let mut stmt = conn.prepare(
        "SELECT bytes FROM log_packages WHERE election_id = ?1 AND batch_no = ?2 ORDER BY position",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), n], |r| r.get::<_, Vec<u8>>(0))?;
    let mut packages = Vec::new();
    for r in rows {
        packages.push(r?);
    }
    Ok(Some((entry, packages)))
}

/// Every stored report with its `frozen` flag, `ORDER BY idx`.
pub fn reports(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<(ExclusionReport, bool)>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT report, frozen FROM exclusion_reports WHERE election_id = ?1 ORDER BY idx",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (b, frozen) = r?;
        out.push((decode(&b)?, frozen == 1));
    }
    Ok(out)
}

pub fn report_count(conn: &Connection, eid: &ElectionId) -> Result<u32, HubStoreError> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM exclusion_reports WHERE election_id = ?1",
        params![eid.as_slice()],
        |r| r.get(0),
    )?)
}

/// Inserts a tally message (first one per index kept) only while the election is `Tallying`.
/// Returns whether it was stored; a differing re-send is logged at error level.
fn insert_tally_msg(
    conn: &Connection,
    table: &'static str,
    column: &'static str,
    eid: &ElectionId,
    index: u8,
    bytes: &[u8],
    now: Option<i64>,
) -> Result<bool, HubStoreError> {
    let state = state_of(conn, eid)?;
    if state != ElectionState::Tallying {
        return Err(HubStoreError::InvalidState(state));
    }
    let existing: Option<Vec<u8>> = conn
        .query_row(
            &format!("SELECT {column} FROM {table} WHERE election_id = ?1 AND idx = ?2"),
            params![eid.as_slice(), index],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(existing) = existing {
        if existing != bytes {
            tracing::error!(
                election = %wardens_protocol::wire::hex32(eid),
                index,
                table,
                "differing re-send ignored; the first message is kept"
            );
        }
        return Ok(false);
    }
    match now {
        Some(now) => conn.execute(
            &format!(
                "INSERT INTO {table} (election_id, idx, {column}, received_at) VALUES (?1, ?2, ?3, ?4)"
            ),
            params![eid.as_slice(), index, bytes, now],
        )?,
        None => conn.execute(
            &format!("INSERT INTO {table} (election_id, idx, {column}) VALUES (?1, ?2, ?3)"),
            params![eid.as_slice(), index, bytes],
        )?,
    };
    Ok(true)
}

pub fn insert_partial(
    conn: &Connection,
    p: &PartialResult,
    now: i64,
) -> Result<bool, HubStoreError> {
    insert_tally_msg(
        conn,
        "partials",
        "partial",
        &p.election_id,
        p.index,
        &encode(p)?,
        Some(now),
    )
}

pub fn insert_abstain(conn: &Connection, a: &Abstain) -> Result<bool, HubStoreError> {
    insert_tally_msg(
        conn,
        "abstains",
        "abstain",
        &a.election_id,
        a.index,
        &encode(a)?,
        None,
    )
}

/// Stored partials, `ORDER BY idx`.
pub fn partials(conn: &Connection, eid: &ElectionId) -> Result<Vec<PartialResult>, HubStoreError> {
    let mut stmt =
        conn.prepare("SELECT partial FROM partials WHERE election_id = ?1 ORDER BY idx")?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(decode(&r?)?);
    }
    Ok(out)
}

/// Stored abstains, `ORDER BY idx`.
pub fn abstains(conn: &Connection, eid: &ElectionId) -> Result<Vec<Abstain>, HubStoreError> {
    let mut stmt =
        conn.prepare("SELECT abstain FROM abstains WHERE election_id = ?1 ORDER BY idx")?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(decode(&r?)?);
    }
    Ok(out)
}

/// Records when the theta-th valid partial arrived (only if not yet set). Returns the stored
/// value.
pub fn set_theta_reached(
    conn: &Connection,
    eid: &ElectionId,
    now: i64,
) -> Result<Option<i64>, HubStoreError> {
    conn.execute(
        "UPDATE elections SET theta_reached_at = ?2 WHERE election_id = ?1 AND theta_reached_at IS NULL",
        params![eid.as_slice(), now],
    )?;
    Ok(conn.query_row(
        "SELECT theta_reached_at FROM elections WHERE election_id = ?1",
        params![eid.as_slice()],
        |r| r.get(0),
    )?)
}

/// `Tallying -> Finished`: stores the result and the state in one transaction.
pub fn finish(
    conn: &mut Connection,
    eid: &ElectionId,
    result: &ElectionResult,
) -> Result<(), HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let state = state_of(&tx, eid)?;
    if state != ElectionState::Tallying {
        return Err(HubStoreError::InvalidState(state));
    }
    tx.execute(
        "INSERT INTO results (election_id, bytes) VALUES (?1, ?2)",
        params![eid.as_slice(), encode(result)?],
    )?;
    tx.execute(
        "UPDATE elections SET state = ?2 WHERE election_id = ?1",
        params![eid.as_slice(), ElectionState::Finished.as_db_str()],
    )?;
    delete_secrets(&tx, eid)?;
    tx.commit()?;
    Ok(())
}

pub fn stored_result(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<ElectionResult>, HubStoreError> {
    let b: Option<Vec<u8>> = conn
        .query_row(
            "SELECT bytes FROM results WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(b.map(|b| decode(&b)).transpose()?)
}

// ------------------------------------------------------------------ verified tally

/// Every committed package in log order (`select_counted` input).
pub fn logged_packages(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<LoggedPackage>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT batch_no, position, voter_id, pkg_digest FROM log_packages
         WHERE election_id = ?1 ORDER BY batch_no, position",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((
            r.get::<_, u32>(0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get::<_, Vec<u8>>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (batch_no, position, voter, digest) = r?;
        out.push(LoggedPackage {
            batch_no,
            position,
            voter_id: d32(voter)?,
            digest: d32(digest)?,
        });
    }
    Ok(out)
}

/// Every committed slot `(batch_no, position, bytes)` in log order.
fn log_slots(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<(u32, u32, Vec<u8>)>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT batch_no, position, bytes FROM log_packages WHERE election_id = ?1
         ORDER BY batch_no, position",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// R6: logged ballot entries plus packages still held, against the RC2 cap of 2^16.
pub fn selection_budget_used(conn: &Connection, eid: &ElectionId) -> Result<u32, HubStoreError> {
    Ok(conn.query_row(
        "SELECT (SELECT COUNT(*) FROM log_packages WHERE election_id = ?1)
              + (SELECT COUNT(*) FROM quarantine WHERE election_id = ?1 AND state = 'held')",
        params![eid.as_slice()],
        |r| r.get(0),
    )?)
}

/// R5: whether `(handle, nonce)` is reserved by a logged, held or rejected package.
pub fn nonce_reserved(
    conn: &Connection,
    eid: &ElectionId,
    handle: &Digest,
    nonce: &[u8; 32],
) -> Result<bool, HubStoreError> {
    let p = params![eid.as_slice(), handle.as_slice(), nonce.as_slice()];
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM log_packages WHERE election_id = ?1 AND voter_id = ?2 AND nonce = ?3",
        )?
        .exists(p)?
        || conn
            .prepare_cached(
                "SELECT 1 FROM quarantine WHERE election_id = ?1 AND voter_id = ?2 AND nonce = ?3
                 AND state IN ('held', 'rejected')",
            )?
            .exists(p)?)
}

/// R5: a held package whose digest or `(handle, nonce)` a logged package took meanwhile can
/// never be logged: it is dropped on its own instead of failing a whole batch.
pub fn drop_conflicting_held(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<Digest>, HubStoreError> {
    let mut stmt = conn.prepare(
        "UPDATE quarantine SET state = 'dropped', package = X'', proof = X''
         WHERE election_id = ?1 AND state = 'held' AND (
            EXISTS (SELECT 1 FROM log_packages l WHERE l.election_id = quarantine.election_id
                    AND l.pkg_digest = quarantine.pkg_digest)
            OR EXISTS (SELECT 1 FROM log_packages l WHERE l.election_id = quarantine.election_id
                    AND l.voter_id = quarantine.voter_id AND l.nonce = quarantine.nonce))
         RETURNING pkg_digest",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|r| d32(r?)).collect()
}

/// Stores a checked zero package (one per dealer, first one kept). Returns whether it was new.
pub fn insert_zero_package(conn: &Connection, z: &ZeroPackage) -> Result<bool, HubStoreError> {
    Ok(conn.execute(
        "INSERT OR IGNORE INTO zero_packages (election_id, dealer, pkg_digest, zero) VALUES (?1, ?2, ?3, ?4)",
        params![z.election_id.as_slice(), z.dealer, z.digest().as_slice(), encode(z)?],
    )? == 1)
}

/// Every stored zero package, by dealer.
pub fn zero_packages(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<ZeroPackage>, HubStoreError> {
    let mut stmt =
        conn.prepare("SELECT zero FROM zero_packages WHERE election_id = ?1 ORDER BY dealer")?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|r| Ok(decode(&r?)?)).collect()
}

/// `(dealer, pkgDigest)` of every stored zero package, by dealer.
pub fn zero_digests(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<(u8, Digest)>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT dealer, pkg_digest FROM zero_packages WHERE election_id = ?1 ORDER BY dealer",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((r.get::<_, u8>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    rows.map(|r| {
        let (d, p) = r?;
        Ok((d, d32(p)?))
    })
    .collect()
}

/// A zero package's bytes by digest (complaints against it).
pub fn zero_package_bytes(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, HubStoreError> {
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

/// The selection's public inputs and the hub's sealed private ones, from its own tables after
/// the exclusion set is frozen: entries, `(pkgDigest, sealed opening record)` (entry order),
/// census, dummies, flag tags and sealed flag keys (index order). `None` while one is missing.
/// Without `secrets` the sealed lists are left empty (the statement alone, L8).
pub type SelectionInputs = (
    Vec<SelectionEntry>,
    Vec<(Digest, Vec<u8>)>,
    Vec<VoterId>,
    Vec<VoterId>,
    Vec<Digest>,
    Vec<Vec<u8>>,
);

pub fn selection_inputs(
    conn: &Connection,
    params: &ElectionParams,
    secrets: bool,
) -> Result<Option<SelectionInputs>, HubStoreError> {
    let eid = &params.election_id;
    let Some(set) = stored_exclusion_set(conn, eid)? else {
        return Ok(None);
    };
    let slots = log_slots(conn, eid)?;
    let packages = slots.iter().map(|s| s.2.as_slice());
    let Some(entries) = selection_entries(params, packages, &set.as_set()) else {
        return Ok(None);
    };
    let mut openings = Vec::new();
    let private = if secrets { slots.as_slice() } else { &[] };
    for (_, _, b) in private {
        let d = wardens_protocol::package::pkg_digest(b);
        match opening(conn, eid, &d)? {
            Some(o) => openings.push((d, o)),
            None => return Ok(None),
        }
    }
    let mut tags = Vec::new();
    let mut keys = Vec::new();
    for i in 1..=params.nu {
        let row: Option<(Vec<u8>, Option<Vec<u8>>)> = conn
            .query_row(
                "SELECT tag, kf_sealed FROM flag_keys WHERE election_id = ?1 AND idx = ?2",
                params![eid.as_slice(), i],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((tag, Some(kf))) = row else {
            return Ok(None);
        };
        tags.push(d32(tag)?);
        if secrets {
            keys.push(kf);
        }
    }
    Ok(Some((
        entries,
        openings,
        census_list(conn, eid)?,
        dummy_list(conn, eid)?,
        tags,
        keys,
    )))
}

/// The stored selection's encoded bytes (also the encoding of its `SelectionResponse`).
pub fn selection_bytes(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<Vec<u8>>, HubStoreError> {
    Ok(conn
        .query_row(
            "SELECT output FROM selections WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?)
}

/// One dealer's stored zero package.
pub fn zero_package(
    conn: &Connection,
    eid: &ElectionId,
    dealer: u8,
) -> Result<Option<ZeroPackage>, HubStoreError> {
    let z: Option<Vec<u8>> = conn
        .query_row(
            "SELECT zero FROM zero_packages WHERE election_id = ?1 AND dealer = ?2",
            params![eid.as_slice(), dealer],
            |r| r.get(0),
        )
        .optional()?;
    Ok(z.map(|b| decode(&b)).transpose()?)
}

/// The published selection, once stored.
pub fn stored_selection(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<SelectionOutput>, HubStoreError> {
    let b: Option<Vec<u8>> = conn
        .query_row(
            "SELECT output FROM selections WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(b.map(|b| decode(&b)).transpose()?)
}

/// The valid zero packages: every stored one outside `X`.
fn zero_set(
    conn: &Connection,
    eid: &ElectionId,
    set: &ExclusionSet,
) -> Result<Vec<(u8, Digest)>, HubStoreError> {
    let x = set.as_set();
    Ok(zero_digests(conn, eid)?
        .into_iter()
        .filter(|(_, d)| !x.contains(d))
        .collect())
}

/// Stores the selection and the freeze it gives once and returns the freeze. Idempotent: an
/// existing freeze is returned unchanged and `output` dropped.
pub fn ensure_freeze(
    conn: &mut Connection,
    eid: &ElectionId,
    nu: u8,
    output: &SelectionOutput,
) -> Result<Freeze, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(f) = stored_freeze(&tx, eid)? {
        return Ok(f);
    }
    let (Some(m), Some(set)) = (stored_manifest(&tx, eid)?, stored_exclusion_set(&tx, eid)?) else {
        return Err(HubStoreError::NotFound);
    };
    let freeze = Freeze {
        election_id: *eid,
        batch_count: m.batch_count,
        manifest_head: m.manifest_head,
        exclusion_digest: set.exclusion_digest,
        selection_digest: selection_digest(&output.proof),
        flag_digest: flag_data_digest(eid, nu, &output.flags),
        zero_set_digest: zero_set_digest(eid, &zero_set(&tx, eid, &set)?),
        n_selected: output.n_selected,
    };
    tx.execute(
        "INSERT INTO selections (election_id, output) VALUES (?1, ?2)",
        params![eid.as_slice(), encode(output)?],
    )?;
    tx.execute(
        "INSERT INTO freezes (election_id, counted_set_digest, freeze) VALUES (?1, ?2, ?3)",
        params![eid.as_slice(), freeze.digest().as_slice(), encode(&freeze)?],
    )?;
    tx.commit()?;
    Ok(freeze)
}

/// The stored freeze, once [`ensure_freeze`] ran.
pub fn stored_freeze(conn: &Connection, eid: &ElectionId) -> Result<Option<Freeze>, HubStoreError> {
    let b: Option<Option<Vec<u8>>> = conn
        .query_row(
            "SELECT freeze FROM freezes WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(b.flatten().map(|b| decode(&b)).transpose()?)
}

/// `GET /freeze`: the stored freeze with the indices of its Ready messages.
pub fn freeze_summary(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<wardens_protocol::wire::FreezeSummary>, HubStoreError> {
    Ok(freeze_request(conn, eid)?.map(|r| wardens_protocol::wire::FreezeSummary::of(&r)))
}

/// The freeze request every warden gets: the stored freeze with the frozen Ready messages and
/// the valid zero packages.
pub fn freeze_request(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<FreezeRequest>, HubStoreError> {
    let Some(freeze) = stored_freeze(conn, eid)? else {
        return Ok(None);
    };
    let (Some(manifest), Some(set)) = (
        stored_manifest(conn, eid)?,
        stored_exclusion_set(conn, eid)?,
    ) else {
        return Ok(None);
    };
    Ok(Some(FreezeRequest {
        zero_set: zero_set(conn, eid, &set)?,
        manifest,
        set,
        readys: readys(conn, eid, true)?,
        selection_digest: freeze.selection_digest,
        flag_digest: freeze.flag_digest,
        n_selected: freeze.n_selected,
    }))
}

/// Stores a verified ack over the stored freeze (first one per index kept).
pub fn insert_freeze_ack(conn: &Connection, ack: &FreezeAck) -> Result<(), HubStoreError> {
    conn.execute(
        "INSERT OR IGNORE INTO freeze_acks (election_id, idx, ack) VALUES (?1, ?2, ?3)",
        params![ack.freeze.election_id.as_slice(), ack.index, encode(ack)?],
    )?;
    Ok(())
}

/// Stored freeze acks, `ORDER BY idx`.
pub fn freeze_acks(conn: &Connection, eid: &ElectionId) -> Result<Vec<FreezeAck>, HubStoreError> {
    let mut stmt =
        conn.prepare("SELECT ack FROM freeze_acks WHERE election_id = ?1 ORDER BY idx")?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(decode(&r?)?);
    }
    Ok(out)
}

pub fn store_certificate(
    conn: &Connection,
    eid: &ElectionId,
    cert: &FreezeCertificate,
) -> Result<(), HubStoreError> {
    conn.execute(
        "UPDATE freezes SET certificate = ?2 WHERE election_id = ?1 AND certificate IS NULL",
        params![eid.as_slice(), encode(cert)?],
    )?;
    Ok(())
}

pub fn freeze_certificate(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<FreezeCertificate>, HubStoreError> {
    let b: Option<Option<Vec<u8>>> = conn
        .query_row(
            "SELECT certificate FROM freezes WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(b.flatten().map(|b| decode(&b)).transpose()?)
}

/// Warden `index`'s tally statement v2, rebuilt from the hub's own tables: the freeze, the
/// flagged entries (every non-excluded logged ballot, log order), the valid zero packages'
/// entries (dealer order) and its flag-key tag.
pub type TallyInputs = (Freeze, Vec<FlaggedEntry>, Vec<ZeroEntry>, Digest);

pub fn tally_inputs(
    conn: &Connection,
    params: &ElectionParams,
    index: u8,
) -> Result<TallyInputs, HubStoreError> {
    let eid = &params.election_id;
    let corrupt = || HubStoreError::Corrupt("tally inputs");
    let freeze = stored_freeze(conn, eid)?.ok_or(HubStoreError::NotFound)?;
    let set = stored_exclusion_set(conn, eid)?.ok_or(HubStoreError::NotFound)?;
    let output = stored_selection(conn, eid)?.ok_or(HubStoreError::NotFound)?;
    let x = set.as_set();
    let mut entries = Vec::new();
    let slots = log_slots(conn, eid)?;
    for (k, (_, _, bytes)) in slots.iter().enumerate() {
        if x.contains(&wardens_protocol::package::pkg_digest(bytes)) {
            continue;
        }
        entries.push(FlaggedEntry {
            k: u32::try_from(k).map_err(|_| corrupt())?,
            entry: tally_entry(params, index, bytes).map_err(|_| corrupt())?,
            flag: output.flag(params.nu, k, index).ok_or_else(corrupt)?,
        });
    }
    let mut zero = Vec::new();
    for (dealer, d) in zero_set(conn, eid, &set)? {
        let bytes = zero_package_bytes(conn, eid, &d)?.ok_or_else(corrupt)?;
        let pkg =
            wardens_protocol::package::parse_package(params, &bytes).map_err(|_| corrupt())?;
        zero.push(ZeroEntry::from_package(params, index, dealer, &pkg).ok_or_else(corrupt)?);
    }
    let tag = flag_offer(conn, eid, index)?.ok_or_else(corrupt)?.1;
    Ok((freeze, entries, zero, tag))
}

/// Stores a proof-checked partial and its tally proof in one transaction.
pub fn insert_proven_partial(
    conn: &mut Connection,
    p: &PartialResult,
    proof: &[u8],
    now: i64,
) -> Result<bool, HubStoreError> {
    let tx = conn.transaction()?;
    let fresh = insert_partial(&tx, p, now)?;
    if fresh {
        tx.execute(
            "INSERT INTO partial_proofs (election_id, idx, proof) VALUES (?1, ?2, ?3)",
            params![p.election_id.as_slice(), p.index, proof],
        )?;
    }
    tx.commit()?;
    Ok(fresh)
}

pub fn partial_proof(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
) -> Result<Option<Vec<u8>>, HubStoreError> {
    Ok(conn
        .query_row(
            "SELECT proof FROM partial_proofs WHERE election_id = ?1 AND idx = ?2",
            params![eid.as_slice(), index],
            |r| r.get(0),
        )
        .optional()?)
}

pub fn has_partial(conn: &Connection, eid: &ElectionId, index: u8) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM partials WHERE election_id = ?1 AND idx = ?2")?
        .exists(params![eid.as_slice(), index])?)
}

/// Records a partial refused for a missing or failing tally proof (first one per index kept);
/// it counts as absent.
pub fn insert_rejected(
    conn: &Connection,
    p: &PartialResult,
    reason: &str,
    now: i64,
) -> Result<(), HubStoreError> {
    conn.execute(
        "INSERT OR IGNORE INTO rejected_partials (election_id, idx, partial, reason, received_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![p.election_id.as_slice(), p.index, encode(p)?, reason, now],
    )?;
    Ok(())
}

pub fn is_rejected(conn: &Connection, eid: &ElectionId, index: u8) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM rejected_partials WHERE election_id = ?1 AND idx = ?2")?
        .exists(params![eid.as_slice(), index])?)
}

// ------------------------------------------------------------------ async wrapper

/// The hub's single connection behind a mutex, used only inside `spawn_blocking`. After the
/// dead flag is set (kill, crash point, shutdown) every write is refused.
#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    dead: Arc<std::sync::atomic::AtomicBool>,
}

impl Db {
    pub fn new(conn: Connection, dead: Arc<std::sync::atomic::AtomicBool>) -> Db {
        Db {
            conn: Arc::new(Mutex::new(conn)),
            dead,
        }
    }

    /// Runs a read-only closure on the blocking pool.
    pub async fn read<T, F>(&self, f: F) -> Result<T, HubError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, HubStoreError> + Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            f(&guard).map_err(HubError::from)
        })
        .await
        .map_err(|e| HubError::Join(e.to_string()))?
    }

    /// Runs a writing closure on the blocking pool; refused once the hub is dead.
    pub async fn write<T, F>(&self, f: F) -> Result<T, HubError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, HubStoreError> + Send + 'static,
    {
        let conn = self.conn.clone();
        let dead = self.dead.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            if dead.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(HubError::Stopped);
            }
            f(&mut guard).map_err(HubError::from)
        })
        .await
        .map_err(|e| HubError::Join(e.to_string()))?
    }

    /// Waits until no closure holds the connection (used by kill/shutdown so nothing of this
    /// hub instance writes after they return).
    pub async fn quiesce(&self) {
        let conn = self.conn.clone();
        let _ = tokio::task::spawn_blocking(move || {
            drop(conn.lock().unwrap_or_else(|p| p.into_inner()));
        })
        .await;
    }
}
