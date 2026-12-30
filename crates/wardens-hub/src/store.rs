//! Hub sqlite store (D9): schema and the D7.8 hub rules: `FinalManifest` and `ExclusionSet`
//! are committed before they are sent or served, one row per election, immutable, and
//! re-sent from the stored bytes after a restart (never recomputed).
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use wardens_protocol::batch::{CustodyCertificate, LogEntryInfo};
use wardens_protocol::ceremony::WardenElectionKey;
use wardens_protocol::complaint::{Ready, complaint_digest};
use wardens_protocol::counted::{CountedProof, CountedTree, LeafPath, level_widths, prove_with};
use wardens_protocol::error::PackageError;
use wardens_protocol::freeze::{Freeze, FreezeAck, FreezeCertificate, FreezeRequest};
use wardens_protocol::package::{BallotEnvelope, Package, header_cast_at, parse_package};
use wardens_protocol::params::{Census, CensusEntry, ElectionParams, FLAG_VERIFIED, SignedClose};
use wardens_protocol::proofs::{self, ProofsTree};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{
    Abstain, CommitmentSums, ElectionResult, ExclusionSet, FinalManifest, LoggedPackage,
    PartialResult, counted_set, sums_digest,
};
use wardens_protocol::wire::{
    AdmissionError, BATCH_FRAMING_BYTES, decode, encode, public_envelope_bytes,
};
use wardens_protocol::{Digest, ElectionId, VoterId, WardenId};

use crate::custody::InFlight;
use crate::error::HubError;

mod bodies;
pub use bodies::*;
mod groups;
pub use groups::*;
mod keys;
pub use keys::*;
mod queue;
pub use queue::*;
mod retention;
pub use retention::*;
mod wal;
mod writer_jobs;
pub use wal::*;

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
    genesis        BLOB,                          -- log_head_genesis, set on Ready
    tally_deadline_at  INTEGER,                   -- unix ms; NULL: closing_at + config
    -- An accepted organizer close: it may wait for held packages, across restarts, and its
    -- signature goes with every TallyStart, so wardens accept the close before `end`.
    close_requested_at INTEGER,
    close_sig          BLOB,                      -- postcard SignedClose
    -- Distinct voter ids in the log, kept by commit_batch: the voter cap's count (SPEC.md
    -- "Voter cap"). Committed ids never leave it.
    voter_count        INTEGER NOT NULL DEFAULT 0 CHECK (voter_count >= 0),
    -- params.organizer_pk: the live-election caps count per organizer.
    organizer_pk       BLOB NOT NULL DEFAULT x''
) STRICT;
CREATE INDEX IF NOT EXISTS elections_by_organizer ON elections(organizer_pk, state);
CREATE INDEX IF NOT EXISTS elections_by_state ON elections(state);

CREATE TABLE IF NOT EXISTS census (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    voter_id    BLOB NOT NULL,
    weight      INTEGER NOT NULL CHECK (weight >= 1),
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
    cast_at     INTEGER NOT NULL,                 -- the header's voter-signed cast_at
    bytes       BLOB NOT NULL,
    PRIMARY KEY (election_id, batch_no, position),
    UNIQUE (election_id, pkg_digest),
    UNIQUE (election_id, voter_id, nonce),
    FOREIGN KEY (election_id, batch_no) REFERENCES log_entries(election_id, batch_no)
) STRICT;

-- The private ciphertexts ct_1..ct_nu of each logged or held package: offered and fetched only
-- by their own warden over its session, never served on a public route (SPEC.md "Custody").
CREATE TABLE IF NOT EXISTS cts (
    election_id BLOB NOT NULL,
    pkg_digest  BLOB NOT NULL,
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    ct          BLOB NOT NULL CHECK (length(ct) = 1088),
    PRIMARY KEY (election_id, pkg_digest, idx)
) STRICT, WITHOUT ROWID;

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

-- Validity proofs of verified elections, one row per package, kept out of the `log_packages`
-- rows that admission scans.
-- The commitment sums of every logged package (CommitmentSums::encode), rewritten by each
-- commit_batch; the close subtracts the logged packages it does not count.
CREATE TABLE IF NOT EXISTS running_sums (
    election_id BLOB PRIMARY KEY REFERENCES elections(election_id),
    sums        BLOB NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS log_proofs (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    proof       BLOB NOT NULL,
    PRIMARY KEY (election_id, batch_no, position),
    FOREIGN KEY (election_id, batch_no, position)
        REFERENCES log_packages(election_id, batch_no, position)
) STRICT;

-- The voter key and signature of every logged package, and in CSP mode its credential
-- signature, which wardens and auditors check.
CREATE TABLE IF NOT EXISTS log_voters (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    voter_pk    BLOB NOT NULL,
    voter_sig   BLOB NOT NULL,                    -- over pkgDigest, tag ballot
    csp_sig     BLOB,                             -- CSP mode: over eid || voter_id || weight
    PRIMARY KEY (election_id, batch_no, position),
    FOREIGN KEY (election_id, batch_no, position)
        REFERENCES log_packages(election_id, batch_no, position)
) STRICT;

-- Verified elections: the freeze, its acks and certificate.
CREATE TABLE IF NOT EXISTS freezes (
    election_id        BLOB PRIMARY KEY REFERENCES elections(election_id),
    counted_set_digest BLOB NOT NULL,
    sums               BLOB NOT NULL,             -- CommitmentSums::encode of the counted set
    certificate        BLOB                       -- postcard FreezeCertificate, once all nu acks are in
) STRICT;
-- The counted-set Merkle tree of a freeze (`wardens_protocol::counted`), level 0 the sorted
-- package digests, each level in chunks of COUNTED_CHUNK nodes, for membership proofs.
CREATE TABLE IF NOT EXISTS counted_tree (
    election_id BLOB NOT NULL REFERENCES freezes(election_id),
    level       INTEGER NOT NULL,
    chunk       INTEGER NOT NULL,
    nodes       BLOB NOT NULL,                    -- 32-byte digests, concatenated
    PRIMARY KEY (election_id, level, chunk)
) STRICT;
CREATE TABLE IF NOT EXISTS freeze_acks (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    ack         BLOB NOT NULL,                    -- postcard FreezeAck over the stored freeze
    PRIMARY KEY (election_id, idx)
) STRICT;
-- Partials whose aggregate does not open the hub's commitment sums; they count as absent.
CREATE TABLE IF NOT EXISTS rejected_partials (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    partial     BLOB NOT NULL,                    -- postcard PartialResult (first one kept)
    reason      TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (election_id, idx)
) STRICT;

-- Verified elections: the Ready messages and their complaint proofs; a proof may arrive before
-- its Ready, during voting.
CREATE TABLE IF NOT EXISTS readys (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    ready       BLOB NOT NULL,                    -- postcard Ready, checked with its complaints
    frozen      INTEGER NOT NULL DEFAULT 0 CHECK (frozen IN (0, 1)), -- 1 = part of the freeze
    received_at INTEGER NOT NULL,
    complete    INTEGER NOT NULL DEFAULT 0 CHECK (complete IN (0, 1)),
    -- Listed entries without a stored complaint of the signed proof digest; 0 iff complete.
    missing     INTEGER NOT NULL DEFAULT 0 CHECK (missing >= 0),
    PRIMARY KEY (election_id, idx)
) STRICT;
-- The entries of each stored Ready, so an arriving complaint completes it with one lookup.
CREATE TABLE IF NOT EXISTS ready_entries (
    election_id  BLOB NOT NULL,
    idx          INTEGER NOT NULL,
    pkg_digest   BLOB NOT NULL,
    proof_digest BLOB NOT NULL,
    PRIMARY KEY (election_id, idx, pkg_digest),
    FOREIGN KEY (election_id, idx) REFERENCES readys(election_id, idx)
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS complaints (
    election_id  BLOB NOT NULL REFERENCES elections(election_id),
    idx          INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    pkg_digest   BLOB NOT NULL,
    proof_digest BLOB NOT NULL,                   -- H("complaint-proof", proof)
    proof        BLOB NOT NULL,                   -- checked against the package
    PRIMARY KEY (election_id, idx, pkg_digest)
) STRICT;

-- Verified elections: packages a warden could not open at custody.
CREATE TABLE IF NOT EXISTS quarantine (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    pkg_digest  BLOB NOT NULL,
    voter_id    BLOB NOT NULL,
    nonce       BLOB NOT NULL,
    cast_at     INTEGER NOT NULL,                 -- the header's voter-signed cast_at
    package     BLOB NOT NULL,
    proof       BLOB NOT NULL,                    -- the ballot validity proof
    nacked_by   INTEGER NOT NULL,                 -- bit i-1: committee index i could not open it
    state       TEXT NOT NULL CHECK (state IN ('held', 'rejected', 'readmitted', 'dropped')),
    rejected_by INTEGER,
    held_at     INTEGER NOT NULL,
    offered     INTEGER NOT NULL DEFAULT 0 CHECK (offered IN (0, 1)), -- in a re-admission offer
    voter_pk    BLOB NOT NULL,
    voter_sig   BLOB NOT NULL,
    csp_sig     BLOB,                             -- CSP mode: the credential, re-offered with it
    PRIMARY KEY (election_id, pkg_digest)
) STRICT;
CREATE INDEX IF NOT EXISTS quarantine_by_voter ON quarantine(election_id, voter_id);
CREATE INDEX IF NOT EXISTS quarantine_held ON quarantine(election_id, state, held_at);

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
CREATE TRIGGER IF NOT EXISTS freezes_set_once BEFORE UPDATE ON freezes
WHEN OLD.certificate IS NOT NULL OR NEW.counted_set_digest != OLD.counted_set_digest
    OR NEW.sums != OLD.sums
BEGIN SELECT RAISE(ABORT, 'a freeze is written once'); END;
CREATE TRIGGER IF NOT EXISTS freezes_no_delete BEFORE DELETE ON freezes
BEGIN SELECT RAISE(ABORT, 'a freeze is written once'); END;
CREATE TRIGGER IF NOT EXISTS counted_tree_immutable BEFORE UPDATE ON counted_tree
BEGIN SELECT RAISE(ABORT, 'counted_tree is written once'); END;
CREATE TRIGGER IF NOT EXISTS counted_tree_no_delete BEFORE DELETE ON counted_tree
BEGIN SELECT RAISE(ABORT, 'counted_tree is written once'); END;
CREATE TRIGGER IF NOT EXISTS log_proofs_immutable BEFORE UPDATE ON log_proofs
BEGIN SELECT RAISE(ABORT, 'log_proofs are written once'); END;
CREATE TRIGGER IF NOT EXISTS log_proofs_no_delete BEFORE DELETE ON log_proofs
BEGIN SELECT RAISE(ABORT, 'log_proofs are written once'); END;
CREATE TRIGGER IF NOT EXISTS log_voters_immutable BEFORE UPDATE ON log_voters
BEGIN SELECT RAISE(ABORT, 'log_voters are written once'); END;
CREATE TRIGGER IF NOT EXISTS log_voters_no_delete BEFORE DELETE ON log_voters
BEGIN SELECT RAISE(ABORT, 'log_voters are written once'); END;
CREATE TRIGGER IF NOT EXISTS freeze_acks_immutable BEFORE UPDATE ON freeze_acks
BEGIN SELECT RAISE(ABORT, 'freeze_acks are written once'); END;
CREATE TRIGGER IF NOT EXISTS freeze_acks_no_delete BEFORE DELETE ON freeze_acks
BEGIN SELECT RAISE(ABORT, 'freeze_acks are written once'); END;
CREATE TRIGGER IF NOT EXISTS rejected_partials_immutable BEFORE UPDATE ON rejected_partials
BEGIN SELECT RAISE(ABORT, 'rejected_partials are written once'); END;
CREATE TRIGGER IF NOT EXISTS rejected_partials_no_delete BEFORE DELETE ON rejected_partials
BEGIN SELECT RAISE(ABORT, 'rejected_partials are written once'); END;
CREATE TRIGGER IF NOT EXISTS readys_set_once BEFORE UPDATE ON readys
WHEN NEW.ready IS NOT OLD.ready OR NEW.election_id IS NOT OLD.election_id
    OR NEW.idx IS NOT OLD.idx OR NEW.frozen < OLD.frozen OR NEW.complete < OLD.complete
BEGIN SELECT RAISE(ABORT, 'readys are written once'); END;
CREATE TRIGGER IF NOT EXISTS readys_no_delete BEFORE DELETE ON readys
BEGIN SELECT RAISE(ABORT, 'readys are written once'); END;
-- A warden's later valid proof may replace its stored one until its Ready is frozen.
CREATE TRIGGER IF NOT EXISTS complaints_immutable BEFORE UPDATE ON complaints
WHEN NEW.election_id IS NOT OLD.election_id OR NEW.idx IS NOT OLD.idx
    OR NEW.pkg_digest IS NOT OLD.pkg_digest
    OR EXISTS (SELECT 1 FROM readys WHERE election_id = OLD.election_id AND idx = OLD.idx AND frozen = 1)
BEGIN SELECT RAISE(ABORT, 'complaints are written once'); END;
CREATE TRIGGER IF NOT EXISTS ready_entries_immutable BEFORE UPDATE ON ready_entries
BEGIN SELECT RAISE(ABORT, 'ready entries are written once'); END;
CREATE TRIGGER IF NOT EXISTS ready_entries_no_delete BEFORE DELETE ON ready_entries
BEGIN SELECT RAISE(ABORT, 'ready entries are written once'); END;
CREATE TRIGGER IF NOT EXISTS complaints_no_delete BEFORE DELETE ON complaints
BEGIN SELECT RAISE(ABORT, 'complaints are written once'); END;
CREATE TRIGGER IF NOT EXISTS complaints_closed_by_freeze BEFORE INSERT ON complaints
WHEN EXISTS (SELECT 1 FROM readys WHERE election_id = NEW.election_id AND idx = NEW.idx AND frozen = 1)
BEGIN SELECT RAISE(ABORT, 'the Ready of this warden is frozen'); END;
-- SPEC.md "Custody": an election's ciphertexts go in the transaction that records its terminal
-- state, a held package's when it is dropped or rejected, and none is written afterwards.
CREATE TRIGGER IF NOT EXISTS cts_gone_when_terminal AFTER UPDATE OF state ON elections
WHEN NEW.state IN ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent')
BEGIN DELETE FROM cts WHERE election_id = NEW.election_id; END;
CREATE TRIGGER IF NOT EXISTS cts_gone_when_not_held AFTER UPDATE OF state ON quarantine
WHEN NEW.state IN ('dropped', 'rejected')
BEGIN DELETE FROM cts WHERE election_id = NEW.election_id AND pkg_digest = NEW.pkg_digest; END;
CREATE TRIGGER IF NOT EXISTS cts_live_only BEFORE INSERT ON cts
WHEN NOT EXISTS (SELECT 1 FROM elections WHERE election_id = NEW.election_id
    AND state IN ('key_ceremony', 'ready', 'closing', 'tallying'))
BEGIN SELECT RAISE(ABORT, 'no ciphertext of a terminal election is written'); END;
CREATE TRIGGER IF NOT EXISTS quarantine_no_delete BEFORE DELETE ON quarantine
BEGIN SELECT RAISE(ABORT, 'quarantine rows are kept'); END;
-- Rows stay as tombstones (a resent digest is a duplicate); a dropped or re-admitted row's
-- bytes are cleared and a rejected row's ballot proof, a held row's never change.
CREATE TRIGGER IF NOT EXISTS quarantine_final BEFORE UPDATE ON quarantine
WHEN OLD.state != 'held' OR NEW.offered < OLD.offered
    OR (NEW.state = 'held' AND (NEW.package IS NOT OLD.package OR NEW.proof IS NOT OLD.proof
        OR NEW.voter_pk IS NOT OLD.voter_pk OR NEW.voter_sig IS NOT OLD.voter_sig
        OR NEW.csp_sig IS NOT OLD.csp_sig))
    OR (NEW.state = 'rejected' AND NEW.package IS NOT OLD.package)
BEGIN SELECT RAISE(ABORT, 'only a held package changes state'); END;
CREATE TRIGGER IF NOT EXISTS warden_flags_monotonic BEFORE UPDATE ON warden_flags
WHEN NEW.strikes < OLD.strikes OR NEW.reversed < OLD.reversed OR NEW.banned < OLD.banned
BEGIN SELECT RAISE(ABORT, 'warden flags never go back'); END;
CREATE TRIGGER IF NOT EXISTS tally_deadline_monotonic BEFORE UPDATE OF tally_deadline_at ON elections
WHEN NEW.tally_deadline_at IS NOT OLD.tally_deadline_at AND (NEW.closing_at IS NULL
    OR NEW.tally_deadline_at IS NULL OR NEW.tally_deadline_at <= OLD.tally_deadline_at)
BEGIN SELECT RAISE(ABORT, 'the tally deadline is set after the close and only moves later'); END;
"#;

/// What schema 17 adds to 16 (SPEC.md "Explorer API"): new tables, triggers and one index, no
/// change to an existing table. A new file and a migrated one both run it.
pub const HUB_SCHEMA_17: &str = r#"
-- An election's description, the bytes whose hash is its organizer nonce; written once.
-- `title` is the hub's reading of the document's title, for lists, never checked by readers.
CREATE TABLE IF NOT EXISTS election_metadata (
    election_id BLOB PRIMARY KEY REFERENCES elections(election_id),
    bytes       BLOB NOT NULL CHECK (length(bytes) <= 32768),
    title       TEXT,
    stored_at   INTEGER NOT NULL
) STRICT;
CREATE TRIGGER IF NOT EXISTS election_metadata_immutable BEFORE UPDATE ON election_metadata
BEGIN SELECT RAISE(ABORT, 'election metadata is written once'); END;
CREATE TRIGGER IF NOT EXISTS election_metadata_no_delete BEFORE DELETE ON election_metadata
BEGIN SELECT RAISE(ABORT, 'election metadata is written once'); END;

-- When an election became ready, and finished or failed (unix ms, hub clock), written by the
-- statement that changes the state; changes made before schema 17 have no row.
CREATE TABLE IF NOT EXISTS election_events (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    step        TEXT NOT NULL CHECK (step IN ('ready', 'finished', 'failed')),
    at          INTEGER NOT NULL,
    PRIMARY KEY (election_id, step)
) STRICT;
CREATE TRIGGER IF NOT EXISTS election_events_on_state AFTER UPDATE OF state ON elections
WHEN NEW.state IS NOT OLD.state AND NEW.state IN ('ready', 'finished', 'failed_ceremony_timeout',
    'failed_tally_timeout', 'failed_inconsistent')
BEGIN
    INSERT OR IGNORE INTO election_events (election_id, step, at) VALUES (NEW.election_id,
        CASE NEW.state WHEN 'ready' THEN 'ready' WHEN 'finished' THEN 'finished' ELSE 'failed' END,
        CAST(unixepoch('subsec') * 1000 AS INTEGER));
END;

-- Each election's committee, from its params, for the warden views.
CREATE TABLE IF NOT EXISTS election_wardens (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    warden_id   BLOB NOT NULL CHECK (length(warden_id) = 32),
    PRIMARY KEY (election_id, idx)
) STRICT;
CREATE INDEX IF NOT EXISTS election_wardens_by_warden ON election_wardens(warden_id, election_id);

-- Sessions the hub saw (unix ms): `connected_since` is the open session's start, NULL when
-- none is open.
CREATE TABLE IF NOT EXISTS warden_seen (
    warden_id       BLOB PRIMARY KEY CHECK (length(warden_id) = 32),
    connected_since INTEGER,
    last_seen       INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS log_packages_by_cast_at ON log_packages(election_id, cast_at);
"#;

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
    #[error("tally: {0}")]
    Tally(#[from] wardens_protocol::error::TallyError),
    /// The write contradicts a stored message of the same sender.
    #[error("conflict: {0}")]
    Conflict(&'static str),
    /// A commit would log more distinct voters than the cap; the package of the first voter
    /// over it.
    #[error("voter cap reached")]
    VoterCap(Digest),
    /// A new election would exceed a live-election cap.
    #[error("{0}")]
    LiveCap(String),
    /// A commit would log a package cast before its voter's latest logged one.
    #[error("package cast before its voter's latest logged one ({min})")]
    CastAtBehind { digest: Digest, min: u64 },
    /// Another process holds the data directory's lock.
    #[error("{0}")]
    InUse(String),
    /// The body store failed to read (`crate::bodies::BodyStore`).
    #[error("body store: {0}")]
    Bodies(String),
}

/// Takes the data directory's lock (`<dir>/lock`, an exclusive `flock` held while the file is
/// open): a running hub and the offline commands exclude each other.
pub fn lock_data_dir(dir: &std::path::Path) -> Result<std::fs::File, HubStoreError> {
    let in_use = |e: &dyn std::fmt::Display| {
        HubStoreError::InUse(format!("data directory {} is in use: {e}", dir.display()))
    };
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))
        .map_err(|e| in_use(&e))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| in_use(&"a hub is running there"))?;
    Ok(file)
}

/// A logged or held package, parsed: the hub keeps the public form only (SPEC.md "Ballot
/// package").
pub fn parse_logged(params: &ElectionParams, bytes: &[u8]) -> Result<Package, PackageError> {
    parse_package(params, bytes)
}

/// Stores the ciphertexts `cts[i - 1]` of package `digest` under its `body`, masked under the
/// election's key, in the caller's transaction: appended, so a ballot's rows go to the end of
/// the table (SPEC.md "Custody"). `masked`, made before the writer ([`stage_masked_job`]), is
/// taken only if it was made under that key.
fn insert_cts(
    tx: &rusqlite::Transaction<'_>,
    body: i64,
    eid: &[u8],
    digest: &Digest,
    cts: &[Vec<u8>],
    masked: Option<&MaskedCts>,
) -> Result<(), HubStoreError> {
    use std::borrow::Cow;
    let rows = match cts_key(tx, eid)? {
        None => Cow::Borrowed(cts),
        Some(key) => match masked.and_then(|m| m.under(&key, cts.len())) {
            Some(rows) => Cow::Borrowed(rows),
            None => Cow::Owned(keys::masked(&key, digest, cts)?),
        },
    };
    let mut stmt = tx.prepare_cached(
        "INSERT INTO cts (election_id, pkg_digest, idx, ct, body_id) VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for (i, ct) in (1u8..).zip(rows.iter()) {
        stmt.execute(params![eid, digest.as_slice(), i, ct, body])?;
    }
    Ok(())
}

/// The statements of [`body_cts`] and [`package_cts`]. They must need no sorter: the key would
/// enter it.
pub const BODY_CTS_SQL: &str = "SELECT c.idx, c.ct, c.pkg_digest, k.key, k.election_id IS NOT NULL
     FROM cts c LEFT JOIN cts_keys k ON k.election_id = c.election_id
     WHERE c.body_id = ?1 ORDER BY c.idx";
pub const PACKAGE_CTS_SQL: &str =
    "SELECT c.idx, c.ct, c.pkg_digest, k.key, k.election_id IS NOT NULL
     FROM cts c LEFT JOIN cts_keys k ON k.election_id = c.election_id
     WHERE c.body_id IS NULL AND c.election_id = ?1 AND c.pkg_digest = ?2 ORDER BY c.idx";

/// The ciphertexts `ct_1..ct_ν` of the package in `body`, in index order; see [`package_cts`].
pub fn body_cts(conn: &Connection, body: i64, nu: u8) -> Result<Vec<Vec<u8>>, HubStoreError> {
    let mut stmt = conn.prepare_cached(BODY_CTS_SQL)?;
    indexed_cts(stmt.query([body])?, nu)
}

/// The ciphertexts `ct_1..ct_ν` the hub holds for package `digest`, in index order: by the body
/// of its queue, held or logged row, else (logged before schema 20) by digest. Anything but
/// exactly indices `1..=nu` is corruption: a gap would hand a ciphertext to the wrong warden.
pub fn package_cts(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
    nu: u8,
) -> Result<Vec<Vec<u8>>, HubStoreError> {
    let body: Option<i64> = conn
        .prepare_cached(
            "SELECT coalesce(
                 (SELECT body_id FROM ingest_queue WHERE election_id = ?1 AND pkg_digest = ?2),
                 (SELECT body_id FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2),
                 (SELECT body_id FROM log_packages WHERE election_id = ?1 AND pkg_digest = ?2))",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| r.get(0))?;
    if let Some(body) = body {
        return body_cts(conn, body, nu);
    }
    let mut stmt = conn.prepare_cached(PACKAGE_CTS_SQL)?;
    let rows = stmt.query(params![eid.as_slice(), digest.as_slice()])?;
    indexed_cts(rows, nu)
}

fn indexed_cts(mut rows: rusqlite::Rows<'_>, nu: u8) -> Result<Vec<Vec<u8>>, HubStoreError> {
    let mut out = Vec::with_capacity(usize::from(nu));
    while let Some(row) = rows.next()? {
        let (idx, ct) = keys::unmasked(row)?;
        if usize::try_from(idx).ok() != Some(out.len() + 1) {
            return Err(HubStoreError::Corrupt("package ciphertext index gap"));
        }
        out.push(ct);
    }
    if out.len() != usize::from(nu) {
        return Err(HubStoreError::Corrupt("package ciphertext count"));
    }
    Ok(out)
}

/// What schema 22 changes from 21 (SPEC.md "Ballot policy"): each election's ballot policy,
/// written once with its election and never deleted (audit core); the unverified tally's
/// reports are gone.
pub const HUB_SCHEMA_22: &str = r#"
DROP TABLE IF EXISTS exclusion_reports;
CREATE TABLE IF NOT EXISTS election_policies (
    election_id BLOB PRIMARY KEY REFERENCES elections(election_id),
    policy      BLOB NOT NULL                     -- StarkElectionParams::encode
) STRICT;
CREATE TRIGGER IF NOT EXISTS election_policies_written_once BEFORE UPDATE ON election_policies
BEGIN SELECT RAISE(ABORT, 'a ballot policy is written once'); END;
CREATE TRIGGER IF NOT EXISTS election_policies_kept BEFORE DELETE ON election_policies
BEGIN SELECT RAISE(ABORT, 'a ballot policy is audit core and never deleted'); END;
"#;

/// Schema version kept in `PRAGMA user_version`. Versions 16 to 23 are migrated on open, 16 to 22
/// unless [`upgrade_refusal`] names an election; any other is refused.
pub const HUB_SCHEMA_VERSION: i64 = 24;

/// The first schema whose upgrade keeps live elections; an older file holding one is refused.
const LIVE_UPGRADES_FROM: i64 = 23;

/// Why a schema 16 to 22 file cannot be upgraded: an election not yet terminal, or one without
/// `FLAG_VERIFIED` (terminal included), which this build can neither serve nor read. The first
/// such election and the count; `None` when there is none.
pub fn upgrade_refusal(conn: &Connection) -> Result<Option<String>, HubStoreError> {
    let mut live = Vec::new();
    let mut stock = Vec::new();
    let mut stmt =
        conn.prepare("SELECT election_id, params, state FROM elections ORDER BY election_id")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in rows {
        let (id, params, state) = row?;
        let id: ElectionId = id
            .try_into()
            .map_err(|_| HubStoreError::Corrupt("election_id"))?;
        if !LIVE_STATES.contains(&format!("'{state}'")) {
            if ElectionParams::decode_canonical(&params)?.flags & FLAG_VERIFIED == 0 {
                stock.push(id);
            }
        } else {
            live.push(id);
        }
    }
    let named = |ids: &[ElectionId], what: &str, then: &str| {
        ids.first().map(|first| {
            format!(
                "election {} is {what} ({} such): {then}",
                wardens_protocol::wire::hex32(first),
                ids.len()
            )
        })
    };
    Ok(named(
        &live,
        "not finished",
        "finish it with the previous build or wipe the data directory",
    )
    .or_else(|| {
        named(
            &stock,
            "not verified",
            "no build after schema 21 reads it; wipe the data directory",
        )
    }))
}

/// Why this build must not start on a file of schema 23 or later: a live election whose stored
/// policy names a legacy proof suite (`wardens_ballot::validator::legacy_suite`). The first such
/// election, its suite and the count; `None` when there is none.
pub fn suite_refusal(conn: &Connection) -> Result<Option<String>, HubStoreError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT e.election_id, e.params, p.policy FROM elections e
         JOIN election_policies p ON p.election_id = e.election_id
         WHERE e.state IN {LIVE_STATES} ORDER BY e.election_id"
    ))?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let mut legacy = Vec::new();
    for row in rows {
        let (id, params, policy) = row?;
        let id: ElectionId = id
            .try_into()
            .map_err(|_| HubStoreError::Corrupt("election_id"))?;
        if let Some(suite) = wardens_ballot::validator::legacy_suite(&params, &policy) {
            legacy.push((id, suite));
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

/// Opens (or creates) the hub DB with WAL and `synchronous=FULL`: a new file gets every schema
/// text; a 16 to 23 file is migrated in the transaction that reads its version, then its bodies
/// move ([`move_into_bodies`], [`move_into_files`]); any other version is refused.
pub fn open(path: &std::path::Path) -> Result<Connection, HubStoreError> {
    open_upgrading(path, MOVE_CHUNK_BYTES, None)
}

/// [`open`], reporting each migration and sweep step to `progress` (`/v1/health`).
pub fn open_reporting(
    path: &std::path::Path,
    progress: &crate::startup::Progress,
) -> Result<Connection, HubStoreError> {
    open_with(path, MOVE_CHUNK_BYTES, None, progress)
}

/// [`open`], moving at most `max_chunks` chunks of `chunk` bytes into bodies (tests stop an
/// upgrade half way with it; the next `open` finishes it).
pub fn open_upgrading(
    path: &std::path::Path,
    chunk: u64,
    max_chunks: Option<usize>,
) -> Result<Connection, HubStoreError> {
    open_with(path, chunk, max_chunks, &Default::default())
}

fn open_with(
    path: &std::path::Path,
    chunk: u64,
    max_chunks: Option<usize>,
    progress: &crate::startup::Progress,
) -> Result<Connection, HubStoreError> {
    use crate::startup::Phase;
    // A refused file stays byte for byte as it was: checked read-only, before any pragma.
    if path.exists() {
        let ro = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let version: i64 = ro.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if (16..LIVE_UPGRADES_FROM).contains(&version)
            && let Some(why) = upgrade_refusal(&ro)?
        {
            return Err(HubStoreError::Schema(format!(
                "schema {version} to {HUB_SCHEMA_VERSION} refused: {why}"
            )));
        }
        if (LIVE_UPGRADES_FROM..=HUB_SCHEMA_VERSION).contains(&version)
            && let Some(why) = suite_refusal(&ro)?
        {
            return Err(HubStoreError::Schema(format!("start refused: {why}")));
        }
    }
    let mut conn = Connection::open(path)?;
    conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE);
    // Both take effect only on a new file, before WAL: 16 KiB pages suit the large package
    // rows, and `--vacuum` switches an older file to incremental auto-vacuum.
    conn.pragma_update(None, "page_size", 16384)?;
    conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    // Zeroing freed pages costs writes; the deletion of an election's ciphertexts turns it on
    // for its own transaction (SPEC.md "Secrets and backups").
    conn.pragma_update(None, "secure_delete", "OFF")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    // A checkpointed WAL is truncated back to this size (the hub's writer checkpoints at most
    // every 64 MiB, `WAL_POLICY`).
    conn.pragma_update(None, "journal_size_limit", 256 * 1024 * 1024)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let empty = !tx.prepare("SELECT 1 FROM sqlite_schema")?.exists([])?;
    if (16..LIVE_UPGRADES_FROM).contains(&version) {
        // Before any change: the refused file stays byte for byte as it was.
        if let Some(why) = upgrade_refusal(&tx)? {
            return Err(HubStoreError::Schema(format!(
                "schema {version} to {HUB_SCHEMA_VERSION} refused: {why}"
            )));
        }
        // Only 16 to 19 move envelopes into bodies: 20 to 23 change no row of a live election.
        if version < 20 {
            upgrade_room(&tx, path)?;
        }
        files_room(path)?;
    }
    if (16..HUB_SCHEMA_VERSION).contains(&version) {
        // Its DDL reads every row of the tables it indexes: no row count to report.
        progress.step(
            Phase::Migrating,
            format!("schema {version} to {HUB_SCHEMA_VERSION}"),
            None,
        );
    }
    match version {
        HUB_SCHEMA_VERSION => {}
        0 if empty => {
            tx.execute_batch(HUB_SCHEMA)?;
            tx.execute_batch(HUB_SCHEMA_17)?;
            tx.execute_batch(HUB_SCHEMA_18)?;
            tx.execute_batch(HUB_SCHEMA_19)?;
            migrate_19_to_20(&tx)?;
            tx.execute_batch(HUB_SCHEMA_21)?;
            tx.execute_batch(HUB_SCHEMA_22)?;
            migrate_22_to_23(&tx)?;
            tx.execute_batch(HUB_SCHEMA_24)?;
            tx.pragma_update(None, "user_version", HUB_SCHEMA_VERSION)?;
        }
        16..=23 => {
            if version == 16 {
                migrate_16_to_17(&tx)?;
            }
            if version <= 17 {
                migrate_17_to_18(&tx)?;
            }
            if version <= 18 {
                migrate_18_to_19(&tx)?;
            }
            if version <= 19 {
                migrate_19_to_20(&tx)?;
            }
            if version <= 20 {
                migrate_20_to_21(&tx)?;
            }
            if version <= 21 {
                tx.execute_batch(HUB_SCHEMA_22)?;
            }
            if version <= 22 {
                migrate_22_to_23(&tx)?;
            }
            migrate_23_to_24(&tx)?;
            tx.pragma_update(None, "user_version", HUB_SCHEMA_VERSION)?;
        }
        v => {
            return Err(HubStoreError::Schema(format!(
                "version {v} is not supported (this build reads version {HUB_SCHEMA_VERSION}); \
                 start from a new hub.db"
            )));
        }
    }
    // No session survives a restart.
    tx.execute("UPDATE warden_seen SET connected_since = NULL", [])?;
    tx.commit()?;
    // A cut upgrade resumes here, with the same free-space check as before step 1.
    let (queued, held, _) = pending_moves(&conn)?;
    if queued + held > 0 {
        room_for_moves(path, queued, held)?;
    }
    if !bodies::move_reporting(&mut conn, chunk, max_chunks, progress)? {
        return Ok(conn);
    }
    if !bodies::move_into_files(&mut conn, chunk, max_chunks, progress)? {
        return Ok(conn);
    }
    let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
    if mode != AUTO_VACUUM_INCREMENTAL {
        tracing::warn!(
            auto_vacuum = mode,
            "hub.db does not give purged space back; run `wardens-hub --vacuum` once, offline"
        );
    }
    // Before anything is served. The rows those keys opened are the purge's.
    keys::sweep_keys(&mut conn)?;
    // Whatever an earlier run left owed: nothing else reads the file yet.
    truncate_wal(&mut conn)?;
    Ok(conn)
}

/// Refuses an upgrade to 20, before anything changes, when moving the queued and held
/// envelopes into bodies would leave less than 2 GiB free (one chunk of it at a time).
fn upgrade_room(
    tx: &rusqlite::Transaction<'_>,
    path: &std::path::Path,
) -> Result<(), HubStoreError> {
    let queued: i64 = if version_has_queue(tx)? {
        tx.query_row("SELECT count(*) FROM ingest_queue", [], |r| r.get(0))?
    } else {
        0
    };
    let held: i64 = tx.query_row(
        "SELECT count(*) FROM quarantine WHERE state = 'held'",
        [],
        |r| r.get(0),
    )?;
    room_for_moves(
        path,
        u64::try_from(queued).unwrap_or(0),
        u64::try_from(held).unwrap_or(0),
    )
}

/// `Schema` with nothing changed when `queued` and `held` envelopes are to move into bodies and
/// the file's filesystem has less than 2 GiB plus one chunk free.
fn room_for_moves(path: &std::path::Path, queued: u64, held: u64) -> Result<(), HubStoreError> {
    if queued == 0 && held == 0 {
        return Ok(());
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let need = crate::ingest::MIN_FREE_BYTES.saturating_add(MOVE_CHUNK_BYTES);
    let free = crate::ingest::free_bytes(dir)
        .map_err(|e| HubStoreError::Schema(format!("free space before the upgrade: {e}")))?;
    if free < need {
        return Err(HubStoreError::Schema(format!(
            "the upgrade to schema 20 moves {queued} queued and {held} held envelopes: \
             {free} bytes free, {need} needed; nothing was changed"
        )));
    }
    Ok(())
}

/// Refuses the upgrade to 23, before anything changes, when moving the bodies into files would
/// leave less than 2 GiB plus one chunk free.
fn files_room(path: &std::path::Path) -> Result<(), HubStoreError> {
    let check = check_upgrade(path)?;
    if check.to_files > 0 && check.free < check.needed {
        return Err(HubStoreError::Schema(format!(
            "the upgrade to schema 23 moves {} bytes of ballot bodies into files: {} bytes \
             free, {} needed; nothing was changed",
            check.to_files, check.free, check.needed
        )));
    }
    Ok(())
}

fn version_has_queue(tx: &rusqlite::Transaction<'_>) -> Result<bool, HubStoreError> {
    Ok(tx
        .prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'ingest_queue'")?
        .exists([])?)
}

/// Schema 16 to 17 inside `open`'s transaction: the new objects, then each stored election's
/// committee decoded from its params. A row that does not decode aborts the whole migration.
fn migrate_16_to_17(tx: &rusqlite::Transaction<'_>) -> Result<(), HubStoreError> {
    tx.execute_batch(HUB_SCHEMA_17)?;
    let mut rows = tx.prepare("SELECT params FROM elections")?;
    let mut ins = tx.prepare(
        "INSERT INTO election_wardens (election_id, idx, warden_id) VALUES (?1, ?2, ?3)",
    )?;
    let mut it = rows.query([])?;
    while let Some(r) = it.next()? {
        let params = ElectionParams::decode_canonical(&r.get::<_, Vec<u8>>(0)?)?;
        insert_committee(&mut ins, &params)?;
    }
    Ok(())
}

fn insert_committee(
    ins: &mut rusqlite::Statement<'_>,
    params: &ElectionParams,
) -> Result<(), HubStoreError> {
    for (idx, w) in (1u8..).zip(&params.committee) {
        ins.execute(params![params.election_id.as_slice(), idx, w.as_slice()])?;
    }
    Ok(())
}

/// [`secure_deleting`], after which the WAL is owed a truncation ([`WalWatch::owe_truncate`]):
/// until then it, or the database file, may hold what `f` deleted.
fn erasing<T>(
    conn: &mut Connection,
    f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, HubStoreError>,
) -> Result<T, HubStoreError> {
    let out = secure_deleting(conn, f)?;
    wal::note_erased();
    Ok(out)
}

/// Runs `f` in an immediate transaction with `secure_delete` on: what `f` frees is zeroed. Best
/// effort: unallocated page space, remapped flash blocks, snapshots and backups keep what they
/// hold (SPEC.md "Secrets and backups").
fn secure_deleting<T>(
    conn: &mut Connection,
    f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, HubStoreError>,
) -> Result<T, HubStoreError> {
    conn.pragma_update(None, "secure_delete", "ON")?;
    let out = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(HubStoreError::from)
        .and_then(|tx| {
            let out = f(&tx)?;
            tx.commit()?;
            Ok(out)
        });
    // The committed outcome stands whatever the housekeeping gives.
    if let Err(e) = conn.pragma_update(None, "secure_delete", "OFF") {
        tracing::warn!(error = %e, "secure_delete left on after a deletion");
    }
    out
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

/// `Ready -> Closing` (D7.0, D7.1): in one transaction, store the manifest built from the log head
/// and move to `Closing`, refused while the ingest queue holds a row; an existing manifest is
/// returned unchanged. The caller pushes `TallyStart` with it only after this commits.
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
    // SPEC.md "Ingest queue": the close drain empties the queue first.
    if queue_nonempty(&tx, eid)? {
        return Err(HubStoreError::Conflict("the ingest queue is not empty"));
    }
    let (count, head) = last_entry(&tx, eid)?;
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

/// What [`put_complaint`] did with a checked proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Put {
    /// First proof of this `(index, digest)`.
    New,
    /// Replaced a stored proof that no stored Ready of the warden signed (SPEC.md "Ready
    /// messages": a warden restored from a backup re-proves).
    Replaced,
    /// The stored proof stays: the same one, or the one its Ready signed.
    Kept,
}

/// Stores a checked complaint proof of warden `index`, then credits it to the warden's stored
/// Ready if that lists it with this proof digest. Run it inside the caller's transaction.
pub fn put_complaint(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
    digest: &Digest,
    proof: &[u8],
) -> Result<Put, HubStoreError> {
    let pd = complaint_digest(proof);
    let stored: Option<Vec<u8>> = conn
        .prepare_cached(
            "SELECT proof_digest FROM complaints WHERE election_id = ?1 AND idx = ?2 AND pkg_digest = ?3",
        )?
        .query_row(params![eid.as_slice(), index, digest.as_slice()], |r| {
            r.get(0)
        })
        .optional()?;
    let put = match stored {
        None => {
            conn.execute(
                "INSERT INTO complaints (election_id, idx, pkg_digest, proof_digest, proof)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    eid.as_slice(),
                    index,
                    digest.as_slice(),
                    pd.as_slice(),
                    proof
                ],
            )?;
            Put::New
        }
        Some(old) if old == pd || ready_lists(conn, eid, index, digest, &old)? => Put::Kept,
        Some(_) => {
            conn.execute(
                "UPDATE complaints SET proof_digest = ?4, proof = ?5
                 WHERE election_id = ?1 AND idx = ?2 AND pkg_digest = ?3",
                params![
                    eid.as_slice(),
                    index,
                    digest.as_slice(),
                    pd.as_slice(),
                    proof
                ],
            )?;
            Put::Replaced
        }
    };
    if put != Put::Kept {
        // The proof digest this entry now has may be the one the Ready waited for.
        conn.prepare_cached(
            "UPDATE readys SET missing = missing - 1, complete = (missing = 1)
             WHERE election_id = ?1 AND idx = ?2 AND complete = 0 AND EXISTS
                 (SELECT 1 FROM ready_entries WHERE election_id = ?1 AND idx = ?2
                  AND pkg_digest = ?3 AND proof_digest = ?4)",
        )?
        .execute(params![
            eid.as_slice(),
            index,
            digest.as_slice(),
            pd.as_slice()
        ])?;
    }
    Ok(put)
}

/// True if the stored Ready of `index` lists `digest` with proof digest `pd`.
fn ready_lists(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
    digest: &Digest,
    pd: &[u8],
) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM ready_entries WHERE election_id = ?1 AND idx = ?2 AND pkg_digest = ?3
             AND proof_digest = ?4",
        )?
        .exists(params![eid.as_slice(), index, digest.as_slice(), pd])?)
}

/// The proof digest warden `index`'s stored Ready lists for `digest`, if any.
pub fn ready_entry_proof(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
    digest: &Digest,
) -> Result<Option<Digest>, HubStoreError> {
    let pd: Option<Vec<u8>> = conn
        .prepare_cached(
            "SELECT proof_digest FROM ready_entries WHERE election_id = ?1 AND idx = ?2 AND pkg_digest = ?3",
        )?
        .query_row(params![eid.as_slice(), index, digest.as_slice()], |r| {
            r.get(0)
        })
        .optional()?;
    opt_d32(pd)
}

/// True once a Ready or complaint of warden `index` failed its check.
pub fn is_banned(conn: &Connection, eid: &ElectionId, index: u8) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM warden_flags WHERE election_id = ?1 AND idx = ?2 AND banned = 1",
        )?
        .exists(params![eid.as_slice(), index])?)
}

/// The proof digest of the stored complaint of `(index, digest)`, if any.
pub fn complaint_proof_digest(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
    digest: &Digest,
) -> Result<Option<Digest>, HubStoreError> {
    let pd: Option<Vec<u8>> = conn
        .prepare_cached(
            "SELECT proof_digest FROM complaints WHERE election_id = ?1 AND idx = ?2 AND pkg_digest = ?3",
        )?
        .query_row(params![eid.as_slice(), index, digest.as_slice()], |r| {
            r.get(0)
        })
        .optional()?;
    opt_d32(pd)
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

/// Bytes of warden `index`'s stored Ready, if any, read without the Ready.
pub fn stored_ready_len(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
) -> Result<Option<usize>, HubStoreError> {
    let len: Option<i64> = conn
        .query_row(
            "SELECT length(ready) FROM readys WHERE election_id = ?1 AND idx = ?2",
            params![eid.as_slice(), index],
            |r| r.get(0),
        )
        .optional()?;
    Ok(len.map(|n| usize::try_from(n).unwrap_or(usize::MAX)))
}

/// The `(complete, frozen)` flags of warden `index`'s stored Ready, if any.
pub fn ready_flags(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
) -> Result<Option<(bool, bool)>, HubStoreError> {
    Ok(conn
        .prepare_cached("SELECT complete, frozen FROM readys WHERE election_id = ?1 AND idx = ?2")?
        .query_row(params![eid.as_slice(), index], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?)
}

/// Listed packages of the stored Ready of `index` without a stored complaint carrying the
/// signed proof digest, in digest order.
pub fn missing_complaints(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
) -> Result<Vec<Digest>, HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT e.pkg_digest FROM ready_entries e
         WHERE e.election_id = ?1 AND e.idx = ?2 AND NOT EXISTS
             (SELECT 1 FROM complaints c WHERE c.election_id = ?1 AND c.idx = ?2
              AND c.pkg_digest = e.pkg_digest AND c.proof_digest = e.proof_digest)
         ORDER BY e.pkg_digest",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), index], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|r| d32(r?)).collect()
}

/// Stores a checked Ready (the first per warden is kept) with its entries, and counts the
/// listed complaints not stored yet; it is complete at zero. Returns `(stored ready, complete)`.
pub fn insert_ready(
    conn: &mut Connection,
    ready: &Ready,
    now: i64,
) -> Result<(Ready, bool), HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (eid, index) = (ready.election_id, ready.index);
    let new = tx.execute(
        "INSERT OR IGNORE INTO readys (election_id, idx, ready, complete, frozen, received_at)
         VALUES (?1, ?2, ?3, 0, 0, ?4)",
        params![eid.as_slice(), index, encode(ready)?, now],
    )? == 1;
    if new {
        {
            let mut entry = tx.prepare_cached(
                "INSERT INTO ready_entries (election_id, idx, pkg_digest, proof_digest)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for e in &ready.unopenable {
                entry.execute(params![
                    eid.as_slice(),
                    index,
                    e.digest.as_slice(),
                    e.proof_digest.as_slice()
                ])?;
            }
        }
        let missing = missing_complaints(&tx, &eid, index)?.len();
        let missing = i64::try_from(missing).map_err(|_| HubStoreError::Corrupt("missing"))?;
        tx.execute(
            "UPDATE readys SET missing = ?3, complete = (?3 = 0) WHERE election_id = ?1 AND idx = ?2",
            params![eid.as_slice(), index, missing],
        )?;
    }
    let out = stored_ready(&tx, &eid, index)?.map(|(r, complete, _)| (r, complete));
    tx.commit()?;
    out.ok_or(HubStoreError::Corrupt("ready row"))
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
/// Bytes of the complaint proof of `(index, digest)`, if stored, read without the proof.
pub fn complaint_len(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
    digest: &Digest,
) -> Result<Option<usize>, HubStoreError> {
    let len: Option<i64> = conn
        .query_row(
            "SELECT length(proof) FROM complaints
             WHERE election_id = ?1 AND idx = ?2 AND pkg_digest = ?3",
            params![eid.as_slice(), index, digest.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(len.map(|n| usize::try_from(n).unwrap_or(usize::MAX)))
}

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

/// What happened when a warden's NACK asked to hold a package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hold {
    /// Held now (or already held; the warden's bit is added). `cancelled`: the voter's held
    /// packages cast no later than this one, dropped.
    Held { cancelled: Vec<Digest> },
    /// The quarantine holds `max` packages: refused to the submitter.
    Full,
    /// This warden's NACKs already hold `per_warden` packages not yet offered for re-admission:
    /// its NACK of this package is ignored.
    WardenCap,
}

/// One package to hold, with what a warden needs to check it again at re-admission and the
/// ciphertexts each warden is offered then.
pub struct QuarantineIn<'a> {
    pub digest: Digest,
    pub voter_id: VoterId,
    pub nonce: [u8; 32],
    pub envelope: &'a BallotEnvelope,
    pub cts: &'a [Vec<u8>],
}

impl QuarantineIn<'_> {
    fn proof(&self) -> &[u8] {
        self.envelope.validity_proof.as_deref().unwrap_or_default()
    }
}

/// The quarantine bit of committee index `index`.
pub fn bit(index: u8) -> i64 {
    1i64 << (index.saturating_sub(1) & 15)
}

/// [`hold_all`] of one package.
pub fn hold(
    conn: &mut Connection,
    eid: &ElectionId,
    q: &QuarantineIn<'_>,
    index: u8,
    now: i64,
    max: usize,
    per_warden: usize,
) -> Result<Hold, HubStoreError> {
    let one = std::slice::from_ref(q);
    (hold_all(conn, eid, one, index, now, max, per_warden)?.pop())
        .ok_or(HubStoreError::Corrupt("hold"))
}

/// Holds the packages a warden's NACK says it could not open, all in one transaction. A queued
/// package leaves the queue for the quarantine, or with `QuarantineFull` when there is no room.
/// One result per package, in order.
pub fn hold_all(
    conn: &mut Connection,
    eid: &ElectionId,
    packages: &[QuarantineIn<'_>],
    index: u8,
    now: i64,
    max: usize,
    per_warden: usize,
) -> Result<Vec<Hold>, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let out = (packages.iter())
        .map(|q| hold_one(&tx, eid, q, index, now, max, per_warden))
        .collect::<Result<Vec<_>, _>>()?;
    tx.commit()?;
    Ok(out)
}

fn hold_one(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    q: &QuarantineIn<'_>,
    index: u8,
    now: i64,
    max: usize,
    per_warden: usize,
) -> Result<Hold, HubStoreError> {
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
    Ok(match state.as_deref() {
        Some("held") => {
            tx.execute(
                "UPDATE quarantine SET nacked_by = nacked_by | ?3 WHERE election_id = ?1 AND pkg_digest = ?2",
                params![eid.as_slice(), q.digest.as_slice(), bit],
            )?;
            Hold::Held {
                cancelled: Vec::new(),
            }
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
            refuse_digest_in(tx, eid, &q.digest, AdmissionError::QuarantineFull, now)?;
            Hold::Full
        }
        None => Hold::Held {
            cancelled: insert_held(tx, eid, q, bit, now, false)?,
        },
    })
}

/// Holds a package taken out of an offer that could not reach q because NACKs that hold
/// nothing listed it (`bits`: their wardens): due for re-admission at once, alone, and outside
/// every cap, so a liar's NACK never refuses it. Returns the voter's held packages it supersedes,
/// dropped.
pub fn park(
    conn: &mut Connection,
    eid: &ElectionId,
    q: &QuarantineIn<'_>,
    bits: i64,
    due: i64,
) -> Result<Vec<Digest>, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let exists = tx
        .prepare_cached("SELECT 1 FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2")?
        .exists(params![eid.as_slice(), q.digest.as_slice()])?;
    if exists {
        return Ok(Vec::new());
    }
    let cancelled = insert_held(&tx, eid, q, bits, due, true)?;
    tx.commit()?;
    Ok(cancelled)
}

/// Inserts `q` as held in the caller's transaction, at most one held package per voter (SPEC.md
/// "Ballot order"): it drops the voter's held packages cast no later, and is dropped at once if
/// cast before the held one. A held row takes its queue row's body (one is written from `q` if
/// it has none). Returns the digests dropped, `q`'s own included.
fn insert_held(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    q: &QuarantineIn<'_>,
    bits: i64,
    held_at: i64,
    offered: bool,
) -> Result<Vec<Digest>, HubStoreError> {
    let cast_at = cast_at_of(&q.envelope.package);
    let later = tx
        .prepare_cached(
            "SELECT 1 FROM quarantine WHERE election_id = ?1 AND voter_id = ?2 AND state = 'held'
             AND cast_at > ?3",
        )?
        .exists(params![eid.as_slice(), q.voter_id.as_slice(), cast_at])?;
    let (cancelled, state) = if later {
        (vec![q.digest], "dropped")
    } else {
        (drop_superseded(tx, eid, &q.voter_id, cast_at)?, "held")
    };
    // The queue row's body moves to the quarantine row; a package dropped on arrival has none.
    let queued = queued_ref(tx, eid, &q.digest)?;
    let fresh_body = !later && queued.is_none();
    let body = match (later, queued) {
        (true, _) => None,
        (false, Some(r)) => Some(r),
        (false, None) => {
            let proof = Some(q.proof().to_vec());
            let env = BallotEnvelope {
                validity_proof: proof,
                ..q.envelope.clone()
            };
            let head = head_of(&env.package, q.cts.len());
            let len = i64::try_from(env.package.len()).unwrap_or(i64::MAX);
            Some((insert_body(tx, eid.as_slice(), &env)?, head, len))
        }
    };
    let (body_id, head, pkg_len) = match body {
        Some((id, head, len)) => (Some(id), Some(head), Some(len)),
        None => (None, None, None),
    };
    tx.execute(
        "INSERT INTO quarantine (election_id, pkg_digest, voter_id, nonce, cast_at, package, proof,
             voter_pk, voter_sig, csp_sig, nacked_by, state, held_at, offered, body_id, head,
             pkg_len)
         VALUES (?1, ?2, ?3, ?4, ?6, X'', X'', X'', X'', NULL, ?5, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            eid.as_slice(),
            q.digest.as_slice(),
            q.voter_id.as_slice(),
            q.nonce.as_slice(),
            bits,
            cast_at,
            state,
            held_at,
            offered,
            body_id,
            head,
            pkg_len
        ],
    )?;
    // Dropped on arrival, the ciphertexts it had while queued go with its queue row's body
    // below (SPEC.md "Secrets and backups"); a body written here gets them now.
    if let (Some(id), true) = (body_id, fresh_body) {
        insert_cts(tx, id, eid.as_slice(), &q.digest, q.cts, None)?;
    }
    #[cfg(feature = "test-hooks")]
    crate::hooks::store_fault(crate::hooks::StoreFault::HoldAfterRow)?;
    // SPEC.md "Ingest queue": it leaves the queue for the quarantine, which owns its ciphertexts.
    tx.prepare_cached("DELETE FROM ingest_queue WHERE election_id = ?1 AND pkg_digest = ?2")?
        .execute(params![eid.as_slice(), q.digest.as_slice()])?;
    let held: i64 = tx
        .prepare_cached(
            "SELECT COUNT(*) FROM quarantine WHERE election_id = ?1 AND voter_id = ?2 AND state = 'held'",
        )?
        .query_row(params![eid.as_slice(), q.voter_id.as_slice()], |r| r.get(0))?;
    debug_assert!(held <= 1, "{held} held packages of one voter");
    if held > 1 {
        return Err(HubStoreError::Corrupt(
            "more than one held package of a voter",
        ));
    }
    Ok(cancelled)
}

/// Packages of `voter` rejected by a valid complaint in this election.
pub fn rejected_count(
    conn: &Connection,
    eid: &ElectionId,
    voter: &VoterId,
) -> Result<u32, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT COUNT(*) FROM quarantine WHERE election_id = ?1 AND voter_id = ?2 AND state = 'rejected'",
        )?
        .query_row(params![eid.as_slice(), voter.as_slice()], |r| r.get(0))?)
}

/// A held package's voter, nonce, envelope (without its ballot proof), body address and
/// ciphertexts, for re-admission.
#[derive(Clone)]
pub struct Held {
    pub digest: Digest,
    pub voter_id: VoterId,
    pub nonce: [u8; 32],
    pub envelope: BallotEnvelope,
    pub body_hash: Digest,
    pub cts: Vec<Vec<u8>>,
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

/// The held packages among `digests`, in that order, up to `max_bytes` as `batch_public_bytes`
/// counts it (at least one package).
pub fn load_held(
    conn: &Connection,
    bodies: &dyn crate::bodies::BodyStore,
    eid: &ElectionId,
    digests: &[Digest],
    max_bytes: usize,
    nu: u8,
) -> Result<Vec<Held>, HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT voter_id, nonce, package, proof, voter_pk, voter_sig, csp_sig, body_id
         FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'held'",
    )?;
    let (mut out, mut bytes) = (Vec::new(), BATCH_FRAMING_BYTES);
    for d in digests {
        let row = stmt
            .query_row(params![eid.as_slice(), d.as_slice()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    BallotEnvelope {
                        version: wardens_protocol::package::ENVELOPE_VERSION,
                        package: r.get(2)?,
                        validity_proof: Some(r.get(3)?),
                        voter_pk: r.get(4)?,
                        voter_sig: r.get(5)?,
                        csp_sig: r.get(6)?,
                    },
                    r.get::<_, Option<i64>>(7)?,
                ))
            })
            .optional()?;
        let Some((v, n, inline, body_id)) = row else {
            continue;
        };
        // A damaged body is not offered, as damaged ciphertexts below are not.
        let (envelope, body_hash) = match body_id {
            Some(id) => match load_envelope_of(conn, bodies, id, d) {
                Ok(e) => (e, body_hash_of(conn, id)?),
                Err(_) => continue,
            },
            None => {
                let hash = wardens_protocol::body::body_hash(&wardens_protocol::body::body_bytes(
                    &inline,
                )?);
                let envelope = BallotEnvelope {
                    validity_proof: None,
                    ..inline
                };
                (envelope, hash)
            }
        };
        // A package with damaged ciphertexts is not offered; the rest of the window is.
        let cts = match body_id
            .map_or_else(|| package_cts(conn, eid, d, nu), |b| body_cts(conn, b, nu))
        {
            Err(HubStoreError::Corrupt(why)) => {
                tracing::error!(package = ?d, why, "held package ciphertexts damaged, not offered");
                continue;
            }
            r => r?,
        };
        let size = public_envelope_bytes(&envelope);
        if !out.is_empty() && bytes.saturating_add(size) > max_bytes {
            break;
        }
        bytes = bytes.saturating_add(size);
        out.push(Held {
            digest: *d,
            voter_id: d32(v)?,
            nonce: d32(n)?,
            envelope,
            body_hash,
            cts,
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
pub fn request_close(
    conn: &Connection,
    eid: &ElectionId,
    now: i64,
    sig: &SignedClose,
) -> Result<(), HubStoreError> {
    conn.execute(
        "UPDATE elections SET close_requested_at = coalesce(close_requested_at, ?2),
             close_sig = coalesce(close_sig, ?3)
         WHERE election_id = ?1",
        params![eid.as_slice(), now, encode(sig)?],
    )?;
    Ok(())
}

/// True while the election takes ballots as stored: `ready` and no organizer close accepted. The
/// worker's own check stays authoritative.
pub fn takes_ballots(conn: &Connection, eid: &ElectionId) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM elections WHERE election_id = ?1 AND state = 'ready'
             AND close_requested_at IS NULL",
        )?
        .exists(params![eid.as_slice()])?)
}

/// The accepted organizer close of the election, if any: when (unix ms) and its signature.
pub fn close_request(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<(i64, SignedClose)>, HubStoreError> {
    let (at, sig): (Option<i64>, Option<Vec<u8>>) = conn.query_row(
        "SELECT close_requested_at, close_sig FROM elections WHERE election_id = ?1",
        params![eid.as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let sig = sig.map(|b| decode::<SignedClose>(&b)).transpose()?;
    Ok(at.zip(sig))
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
/// a strike to every warden that NACKed it (q others opened it, and no valid complaint came),
/// and its voters' held packages cast no later than their latest logged one are dropped. A
/// re-admitted row lets go of its body after the log row took it; a dropped one frees it.
/// Returns the dropped digests.
fn settle_quarantine(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    digests: &[Digest],
    voters: &BTreeMap<VoterId, i64>,
) -> Result<Vec<Digest>, HubStoreError> {
    let mut readmit = tx.prepare_cached(
        "UPDATE quarantine SET state = 'readmitted', package = X'', proof = X'', voter_pk = X'',
             voter_sig = X'', csp_sig = NULL, body_id = NULL, head = NULL, pkg_len = NULL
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
    let mut dropped = Vec::new();
    for (v, cast_at) in voters {
        dropped.extend(drop_superseded(tx, eid, v, *cast_at)?);
    }
    Ok(dropped)
}

/// Drops the voter's held packages that a package cast at `cast_at` supersedes: those cast no
/// later, so a held newer ballot still counts if it is re-admitted (SPEC.md "Ballot order").
fn drop_superseded(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    voter: &VoterId,
    cast_at: i64,
) -> Result<Vec<Digest>, HubStoreError> {
    let mut drop = tx.prepare_cached(
        "UPDATE quarantine SET state = 'dropped', package = X'', proof = X'', voter_pk = X'',
             voter_sig = X'', csp_sig = NULL, body_id = NULL, head = NULL, pkg_len = NULL
         WHERE election_id = ?1 AND voter_id = ?2 AND state = 'held' AND cast_at <= ?3
         RETURNING pkg_digest",
    )?;
    let rows = drop.query_map(params![eid.as_slice(), voter.as_slice(), cast_at], |r| {
        r.get::<_, Vec<u8>>(0)
    })?;
    rows.map(|r| d32(r?)).collect()
}

/// A package's `cast_at` as stored: bytes too short for a header (never admitted) store 0.
/// An admitted one never saturates: params bound `end + CLOCK_SKEW` to an i64.
fn cast_at_of(package: &[u8]) -> i64 {
    header_cast_at(package).map_or(0, |t| i64::try_from(t).unwrap_or(i64::MAX))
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
    bodies: &dyn crate::bodies::BodyStore,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, HubStoreError> {
    let row = conn
        .prepare_cached(
            "SELECT package, body_id FROM quarantine
             WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'held'",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], inline_or_body)
        .optional()?;
    row.map(|r| package_of(conn, bodies, r)).transpose()
}

/// True if `digest` is logged or held: a complaint against it still counts.
pub fn logged_or_held(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM log_packages WHERE election_id = ?1 AND pkg_digest = ?2
             UNION ALL SELECT 1 FROM quarantine
             WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'held'",
        )?
        .exists(params![eid.as_slice(), digest.as_slice()])?)
}

fn inline_or_body(r: &rusqlite::Row<'_>) -> rusqlite::Result<(Vec<u8>, Option<i64>)> {
    Ok((r.get(0)?, r.get(1)?))
}

/// A row's package bytes: inline, or the `package` field of its body.
fn package_of(
    conn: &Connection,
    bodies: &dyn crate::bodies::BodyStore,
    (inline, body): (Vec<u8>, Option<i64>),
) -> Result<Vec<u8>, HubStoreError> {
    match body {
        Some(id) => body_package(conn, bodies, id),
        None => Ok(inline),
    }
}

/// `GET /packages/{digest}`: logged, then quarantined or rejected, then queued, then refused out
/// of the queue, else unknown. `Queued` leaves `retry_after_ms` and `blocked` to the caller.
pub fn package_status(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<wardens_protocol::wire::PackageStatus, HubStoreError> {
    use wardens_protocol::wire::PackageStatus;
    // One snapshot: a commit between the lookups would read a ballot moving from the queue to the
    // log (or the quarantine) as found in neither, `Unknown`.
    let _snapshot = (conn.is_autocommit())
        .then(|| conn.unchecked_transaction())
        .transpose()?;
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
        _ => queue_status_of(conn, eid, digest)?.unwrap_or(PackageStatus::Unknown),
    })
}

/// True if `digest` was ever quarantined: submitting it again is a duplicate, so resending a
/// held, rejected or superseded package costs no offer.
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
    bodies: &dyn crate::bodies::BodyStore,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, HubStoreError> {
    let row = conn
        .prepare_cached(
            "SELECT bytes, body_id FROM log_packages WHERE election_id = ?1 AND pkg_digest = ?2",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], inline_or_body)
        .optional()?;
    row.map(|r| package_of(conn, bodies, r)).transpose()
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

/// The states of a live election, as stored.
const LIVE_STATES: &str = "('key_ceremony', 'ready', 'closing', 'tallying')";

/// Caps on non-terminal elections, checked when one is created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveCaps {
    pub per_organizer: usize,
    pub total: usize,
}

/// [`HubStoreError::LiveCap`] when one more live election of `organizer_pk` would pass `caps`.
pub fn check_live_caps(
    conn: &Connection,
    organizer_pk: &[u8],
    caps: LiveCaps,
) -> Result<(), HubStoreError> {
    let count = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Result<usize, HubStoreError> {
        let n: i64 = conn.query_row(sql, p, |r| r.get(0))?;
        Ok(usize::try_from(n).unwrap_or(usize::MAX))
    };
    let mine = count(
        &format!(
            "SELECT COUNT(*) FROM elections WHERE organizer_pk = ?1 AND state IN {LIVE_STATES}"
        ),
        &[&organizer_pk],
    )?;
    if mine >= caps.per_organizer {
        return Err(HubStoreError::LiveCap(format!(
            "this organizer holds {mine} live elections, the most per organizer"
        )));
    }
    let all = count(
        &format!("SELECT COUNT(*) FROM elections WHERE state IN {LIVE_STATES}"),
        &[],
    )?;
    if all >= caps.total {
        return Err(HubStoreError::LiveCap(format!(
            "the hub holds {all} live elections, its most"
        )));
    }
    Ok(())
}

/// Stores a new election in `KeyCeremony` with its census, its checked ballot policy and a fresh
/// ciphertext key, in one transaction that also counts the live elections against `caps`
/// (`LiveCap`). An existing `election_id` is [`HubStoreError::Exists`].
pub fn insert_election(
    conn: &mut Connection,
    params: &ElectionParams,
    organizer_sig: &[u8],
    census: &[CensusEntry],
    policy: &[u8],
    now: i64,
    caps: LiveCaps,
) -> Result<(), HubStoreError> {
    let key = zeroize::Zeroizing::new(wardens_crypto::random_bytes::<32>());
    // `secure_delete`, for the rewrite of the keys table.
    secure_deleting(conn, |tx| {
        check_live_caps(tx, &params.organizer_pk, caps)?;
        let r = tx.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, organizer_pk)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            params.election_id.as_slice(),
            params.canonical(),
            organizer_sig,
            ElectionState::KeyCeremony.as_db_str(),
            now,
            params.organizer_pk
        ],
    );
        match r {
            Err(e) if is_unique_violation(&e) => return Err(HubStoreError::Exists),
            r => {
                r?;
            }
        }
        insert_committee(
            &mut tx.prepare(
                "INSERT INTO election_wardens (election_id, idx, warden_id) VALUES (?1, ?2, ?3)",
            )?,
            params,
        )?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO census (election_id, voter_id, weight) VALUES (?1, ?2, ?3)",
            )?;
            for e in census {
                let weight =
                    i64::try_from(e.weight).map_err(|_| HubStoreError::Corrupt("weight"))?;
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
        keys::rewrite_keys(tx, |_| false, Some((&params.election_id, &key)))
    })
}

/// The ballot policy the election was created with; `None` for one migrated from schema 21.
pub fn stored_policy(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<Vec<u8>>, HubStoreError> {
    Ok(conn
        .query_row(
            "SELECT policy FROM election_policies WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?)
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

/// `f` and whether the election is terminal, in one read transaction (`None` for an unknown
/// election), so an answer is marked final only if the data read is the final data.
pub fn with_state<T>(
    conn: &Connection,
    eid: &ElectionId,
    f: impl FnOnce(&Connection) -> Result<T, HubStoreError>,
) -> Result<Option<(T, bool)>, HubStoreError> {
    let _snapshot = (conn.is_autocommit())
        .then(|| conn.unchecked_transaction())
        .transpose()?;
    let Some(state) = election_state(conn, eid)? else {
        return Ok(None);
    };
    Ok(Some((f(conn)?, state.is_terminal())))
}

pub fn non_terminal_elections(conn: &Connection) -> Result<Vec<ElectionId>, HubStoreError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT election_id FROM elections WHERE state IN {LIVE_STATES}"
    ))?;
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(d32(r?)?);
    }
    Ok(out)
}

/// The census with its weights, sorted ascending by voter id.
pub fn census_list(conn: &Connection, eid: &ElectionId) -> Result<Vec<CensusEntry>, HubStoreError> {
    let mut stmt = conn
        .prepare("SELECT voter_id, weight FROM census WHERE election_id = ?1 ORDER BY voter_id")?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (id, weight) = r?;
        out.push(CensusEntry {
            voter_id: d32(id)?,
            weight: u64::try_from(weight).map_err(|_| HubStoreError::Corrupt("weight"))?,
        });
    }
    Ok(out)
}

pub fn load_census(conn: &Connection, eid: &ElectionId) -> Result<Census, HubStoreError> {
    Ok(Census::new(census_list(conn, eid)?))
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

/// Any non-terminal state -> `Failed{reason}`, deleting the election's ciphertext key. Idempotent:
/// a terminal election keeps its state, which is returned.
pub fn fail(
    conn: &mut Connection,
    eid: &ElectionId,
    reason: FailReason,
) -> Result<ElectionState, HubStoreError> {
    // Outside `erasing`: nothing is erased, so no truncation is owed.
    let state = state_of(conn, eid)?;
    if state.is_terminal() {
        return Ok(state);
    }
    erasing(conn, |tx| {
        let failed = ElectionState::Failed(reason);
        keys::end_election(tx, eid, failed)?;
        Ok(failed)
    })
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
    let (count, head) = last_entry(conn, eid)?;
    Ok((count, d32(head.unwrap_or(genesis))?))
}

/// `(committed batch count, last log head)` from the last entry alone: batch numbers are
/// contiguous from 0 (`commit_batch` appends only the next one), so no count scans the log.
fn last_entry(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<(u32, Option<Vec<u8>>), HubStoreError> {
    let last: Option<(u32, Vec<u8>)> = conn
        .prepare_cached(
            "SELECT batch_no, log_head FROM log_entries WHERE election_id = ?1
             ORDER BY batch_no DESC LIMIT 1",
        )?
        .query_row(params![eid.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(match last {
        Some((n, head)) => (
            n.checked_add(1).ok_or(HubStoreError::Corrupt("batch_no"))?,
            Some(head),
        ),
        None => (0, None),
    })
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

/// True if `(voter, nonce)` was ever quarantined under a digest other than `digest`: a package
/// reusing the nonce and ciphertexts of a held or rejected one would make every honest warden
/// publish that one's seed (SPEC.md "Seed and malformed claims").
pub fn nonce_in_quarantine(
    conn: &Connection,
    eid: &ElectionId,
    voter: &VoterId,
    nonce: &[u8; 32],
    digest: &Digest,
) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM quarantine WHERE election_id = ?1 AND voter_id = ?2 AND nonce = ?3
             AND pkg_digest != ?4",
        )?
        .exists(params![
            eid.as_slice(),
            voter.as_slice(),
            nonce.as_slice(),
            digest.as_slice()
        ])?)
}

/// One envelope of a submitted batch, read from its package header before admission.
pub struct ReplayKey {
    pub position: u32,
    pub digest: Digest,
    pub voter_id: VoterId,
    pub nonce: [u8; 32],
    pub cast_at: u64,
}

/// Positions of a submitted batch that repeat a logged or ever-quarantined package or its
/// `(voter_id, nonce)`, or are cast before their voter's latest logged one, refused before any
/// signature check from the public log only; the worker's check stays authoritative.
pub fn replay_refusals(
    conn: &Connection,
    eid: &ElectionId,
    keys: &[ReplayKey],
) -> Result<Vec<(u32, AdmissionError)>, HubStoreError> {
    let mut out = Vec::new();
    for k in keys {
        let (d, v, n) = (&[k.digest], &[(k.voter_id, k.nonce)], &k.nonce);
        let logged = digest_or_nonce_in_log(conn, eid, d, v)?;
        if let Some((_, e)) = logged.first() {
            out.push((k.position, *e));
        } else if in_quarantine(conn, eid, &k.digest)? {
            out.push((k.position, AdmissionError::DuplicatePackage));
        } else if nonce_in_quarantine(conn, eid, &k.voter_id, n, &k.digest)? {
            out.push((k.position, AdmissionError::ReusedNonce));
        } else if let Some(min) = logged_cast_at(conn, eid, &k.voter_id)?
            && stored_cast_at(k.cast_at) < min
        {
            out.push((k.position, behind(min)));
        }
    }
    Ok(out)
}

/// `CastAtBehind` with a stored `cast_at` as its bound.
fn behind(min: i64) -> AdmissionError {
    AdmissionError::CastAtBehind {
        min: u64::try_from(min).unwrap_or(0),
    }
}

/// A header `cast_at` as the store keeps it.
fn stored_cast_at(cast_at: u64) -> i64 {
    i64::try_from(cast_at).unwrap_or(i64::MAX)
}

/// The latest `cast_at` of a voter's logged packages. The `+` keeps SQLite on the
/// `(election_id, voter_id, nonce)` index: with `log_packages_by_cast_at` its min/max shortcut
/// walks every logged package of the election for a first-time voter.
pub const LOGGED_LATEST_SQL: &str =
    "SELECT max(+cast_at) FROM log_packages WHERE election_id = ?1 AND voter_id = ?2";

/// The latest `cast_at` of the voter's logged packages.
fn logged_cast_at(
    conn: &Connection,
    eid: &ElectionId,
    voter: &VoterId,
) -> Result<Option<i64>, HubStoreError> {
    Ok(conn
        .prepare_cached(LOGGED_LATEST_SQL)?
        .query_row(params![eid.as_slice(), voter.as_slice()], |r| r.get(0))?)
}

/// The latest `cast_at` of the voter's held packages.
fn held_cast_at(
    conn: &Connection,
    eid: &ElectionId,
    voter: &VoterId,
) -> Result<Option<i64>, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT max(cast_at) FROM quarantine
             WHERE election_id = ?1 AND voter_id = ?2 AND state = 'held'",
        )?
        .query_row(params![eid.as_slice(), voter.as_slice()], |r| r.get(0))?)
}

/// SPEC.md "Ballot order": positions of an admitted batch cast before the latest `cast_at` of
/// their voter's logged or held packages, or of an earlier position of the batch, which no
/// counted set could ever pick (`CastAtBehind`). Ties pass: the later logged one counts.
pub fn cast_at_refusals(
    conn: &Connection,
    eid: &ElectionId,
    voters: &[VoterId],
    cast_ats: &[u64],
) -> Result<Vec<(u32, AdmissionError)>, HubStoreError> {
    let mut latest: std::collections::HashMap<VoterId, Option<i64>> = Default::default();
    let mut out = Vec::new();
    for (pos, (v, c)) in voters.iter().zip(cast_ats).enumerate() {
        let pos = u32::try_from(pos).unwrap_or(u32::MAX);
        let floor = match latest.get(v) {
            Some(f) => *f,
            None => logged_cast_at(conn, eid, v)?.max(held_cast_at(conn, eid, v)?),
        };
        let cast_at = stored_cast_at(*c);
        if let Some(min) = floor.filter(|min| cast_at < *min) {
            out.push((pos, behind(min)));
            latest.insert(*v, Some(min));
        } else {
            latest.insert(*v, Some(cast_at));
        }
    }
    Ok(out)
}

/// Held packages of the election, quarantined or parked: their count and stored bytes.
pub fn held_retained(conn: &Connection, eid: &ElectionId) -> Result<(u64, u64), HubStoreError> {
    let (n, bytes): (i64, i64) = conn
        .prepare_cached(
            "SELECT COUNT(*), coalesce(sum(length(h.package) + length(h.proof)
                 + length(h.voter_pk) + length(h.voter_sig) + coalesce(length(h.csp_sig), 0)
                 + coalesce(b.len, 0)), 0)
             FROM quarantine h LEFT JOIN ballot_bodies b ON b.id = h.body_id
             WHERE h.election_id = ?1 AND h.state = 'held'",
        )?
        .query_row(params![eid.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok((
        u64::try_from(n).unwrap_or(0),
        u64::try_from(bytes).unwrap_or(0),
    ))
}

/// Voter ids holding a slot of the voter cap: the log's, and those of held packages whose voter
/// has nothing logged (SPEC.md "Voter cap"). A slot of a held package is freed when it is
/// rejected or dropped and its voter has no other logged or held package.
pub fn voter_slots(conn: &Connection, eid: &ElectionId) -> Result<u64, HubStoreError> {
    let logged: i64 = conn.query_row(
        "SELECT voter_count FROM elections WHERE election_id = ?1",
        params![eid.as_slice()],
        |r| r.get(0),
    )?;
    let held: i64 = conn.query_row(
        "SELECT COUNT(DISTINCT q.voter_id) FROM quarantine q
         WHERE q.election_id = ?1 AND q.state = 'held' AND NOT EXISTS
             (SELECT 1 FROM log_packages p WHERE p.election_id = ?1 AND p.voter_id = q.voter_id)",
        params![eid.as_slice()],
        |r| r.get(0),
    )?;
    u64::try_from(logged.saturating_add(held)).map_err(|_| HubStoreError::Corrupt("voter_count"))
}

/// True if `voter` holds a slot: it has a logged or a held package.
pub fn holds_slot(
    conn: &Connection,
    eid: &ElectionId,
    voter: &VoterId,
) -> Result<bool, HubStoreError> {
    let logged = conn
        .prepare_cached(
            "SELECT 1 FROM log_packages WHERE election_id = ?1 AND voter_id = ?2 LIMIT 1",
        )?
        .exists(params![eid.as_slice(), voter.as_slice()])?;
    Ok(logged
        || conn
            .prepare_cached(
                "SELECT 1 FROM quarantine WHERE election_id = ?1 AND voter_id = ?2 AND state = 'held'",
            )?
            .exists(params![eid.as_slice(), voter.as_slice()])?)
}

/// The voter cap for a batch about to be offered: in position order, a voter id holding a slot
/// or met earlier passes, a new one passes while slots in use stay below `cap`, else its position
/// is `VoterCapReached`. A batch that fits even if every voter is new needs no lookup.
pub fn cap_refusals(
    conn: &Connection,
    eid: &ElectionId,
    voters: &[VoterId],
    cap: u32,
) -> Result<Vec<(u32, AdmissionError)>, HubStoreError> {
    let mut used = voter_slots(conn, eid)?;
    if used.saturating_add(voters.len() as u64) <= u64::from(cap) {
        return Ok(Vec::new());
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (pos, v) in voters.iter().enumerate() {
        let pos = u32::try_from(pos).unwrap_or(u32::MAX);
        if seen.contains(v) || holds_slot(conn, eid, v)? {
            continue;
        }
        if used < u64::from(cap) {
            used += 1;
            seen.insert(*v);
        } else {
            out.push((pos, AdmissionError::VoterCapReached));
        }
    }
    Ok(out)
}

/// Logs the batch in flight with `running_sums` in one IMMEDIATE transaction (D7.0: `ready`, no
/// manifest, next `batch_no`; `VoterCap` over `cap`). A log row takes its queue or held row's
/// body; `Corrupt` without one or without ν `cts`. Returns the held packages it superseded.
#[allow(clippy::too_many_arguments)]
pub fn commit_batch(
    conn: &mut Connection,
    eid: &ElectionId,
    inflight: &InFlight,
    cert: &CustodyCertificate,
    log_head: &Digest,
    now: i64,
    cap: u32,
    running_sums: &[u8],
) -> Result<Vec<Digest>, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let state = state_of(&tx, eid)?;
    if state != ElectionState::Ready || stored_manifest(&tx, eid)?.is_some() {
        return Err(HubStoreError::InvalidState(state));
    }
    let mut logged_casts: BTreeMap<VoterId, i64> = BTreeMap::new();
    let (count, _) = last_entry(&tx, eid)?;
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
        let mut package = tx.prepare(
            "INSERT INTO log_packages (election_id, batch_no, position, pkg_digest, voter_id,
                 nonce, cast_at, bytes, body_id, head, pkg_len)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, X'', ?8, ?9, ?10)",
        )?;
        let mut held_cts = tx.prepare("SELECT count(*) FROM cts WHERE body_id = ?1")?;
        let mut logged_voter = tx.prepare(
            "SELECT 1 FROM log_packages WHERE election_id = ?1 AND voter_id = ?2 LIMIT 1",
        )?;
        let mut logged_latest = tx.prepare(LOGGED_LATEST_SQL)?;
        let mut new_voters: i64 = 0;
        let logged_voters: i64 = tx.query_row(
            "SELECT voter_count FROM elections WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )?;
        // A logged package leaves the ingest queue in the same transaction.
        let mut dequeue =
            tx.prepare("DELETE FROM ingest_queue WHERE election_id = ?1 AND pkg_digest = ?2")?;
        let rows = b
            .cast_ats
            .iter()
            .zip(&b.digests)
            .zip(b.voter_ids.iter().zip(&b.nonces))
            .zip(&b.cts);
        let inflight_eid = *eid;
        for (pos, (((at, d), (vid, nonce)), cts)) in rows.enumerate() {
            let pos = u32::try_from(pos).map_err(|_| HubStoreError::Corrupt("position"))?;
            let cast_at = stored_cast_at(*at);
            let latest = logged_casts.entry(*vid).or_insert(cast_at);
            *latest = (*latest).max(cast_at);
            let (eid, n) = (eid.as_slice(), inflight.batch_no);
            // SPEC.md "Ballot order": never log a package its voter's logged ones outrank.
            let min: Option<i64> =
                logged_latest.query_row(params![eid, vid.as_slice()], |r| r.get(0))?;
            if let Some(min) = min.filter(|min| cast_at < *min) {
                return Err(HubStoreError::CastAtBehind {
                    digest: *d,
                    min: u64::try_from(min).unwrap_or(0),
                });
            }
            // Before its row: a second package of the voter in this batch finds the first.
            if !logged_voter.exists(params![eid, vid.as_slice()])? {
                new_voters += 1;
                if logged_voters.saturating_add(new_voters) > i64::from(cap) {
                    return Err(HubStoreError::VoterCap(*d));
                }
            }
            let (body, head, pkg_len) = match queued_ref(&tx, &inflight_eid, d)? {
                Some(r) => r,
                None => held_ref(&tx, &inflight_eid, d)?.ok_or(HubStoreError::Corrupt("ref"))?,
            };
            let held: i64 = held_cts.query_row([body], |r| r.get(0))?;
            if usize::try_from(held).ok() != Some(cts.len()) {
                return Err(HubStoreError::Corrupt("cts"));
            }
            package.execute(params![
                eid,
                n,
                pos,
                d.as_slice(),
                vid.as_slice(),
                nonce.as_slice(),
                cast_at,
                body,
                head,
                pkg_len
            ])?;
            #[cfg(feature = "test-hooks")]
            crate::hooks::store_fault(crate::hooks::StoreFault::CommitAfterLog)?;
            dequeue.execute(params![eid, d.as_slice()])?;
        }
        let counted = tx.execute(
            "UPDATE elections SET voter_count = voter_count + ?2
             WHERE election_id = ?1 AND voter_count + ?2 <= ?3",
            params![eid.as_slice(), new_voters, cap],
        )?;
        if counted != 1 {
            return Err(HubStoreError::Corrupt("voter_count"));
        }
    }
    tx.execute(
        "INSERT INTO running_sums (election_id, sums) VALUES (?1, ?2)
         ON CONFLICT (election_id) DO UPDATE SET sums = excluded.sums",
        params![eid.as_slice(), running_sums],
    )?;
    #[cfg(feature = "test-hooks")]
    crate::hooks::store_fault(crate::hooks::StoreFault::ReadmitAfterLog)?;
    let dropped = settle_quarantine(&tx, eid, &inflight.batch.digests, &logged_casts)?;
    tx.commit()?;
    Ok(dropped)
}

/// The commitment sums of every logged package, as the last commit stored them; empty before
/// the first commit.
pub fn running_sums(
    conn: &Connection,
    params: &ElectionParams,
) -> Result<CommitmentSums, HubStoreError> {
    let stored: Option<Vec<u8>> = conn
        .query_row(
            "SELECT sums FROM running_sums WHERE election_id = ?1",
            params![params.election_id.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    match stored {
        Some(b) => {
            CommitmentSums::decode(params, &b).map_err(|_| HubStoreError::Corrupt("running sums"))
        }
        None => Ok(CommitmentSums::new(params)),
    }
}

/// The envelopes of `digests`, each from the body of its queue row, else of its held row, and
/// checked against its digest: what the worker reads back for a hold, a park or its sums.
pub fn envelopes_of(
    conn: &Connection,
    bodies: &dyn crate::bodies::BodyStore,
    eid: &ElectionId,
    digests: &[Digest],
) -> Result<Vec<BallotEnvelope>, HubStoreError> {
    let mut queued = conn.prepare_cached(
        "SELECT body_id FROM ingest_queue WHERE election_id = ?1 AND pkg_digest = ?2",
    )?;
    let mut held = conn.prepare_cached(
        "SELECT body_id FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2 AND body_id IS NOT NULL",
    )?;
    let mut out = Vec::with_capacity(digests.len());
    for d in digests {
        let at = params![eid.as_slice(), d.as_slice()];
        let id: Option<i64> = match queued.query_row(at, |r| r.get(0)).optional()? {
            Some(id) => Some(id),
            None => held.query_row(at, |r| r.get(0)).optional()?,
        };
        let id = id.ok_or(HubStoreError::Corrupt("no body for a package in custody"))?;
        out.push(load_envelope_of(conn, bodies, id, d)?);
    }
    Ok(out)
}

/// Logged packages read per store call while the close subtracts them; each chunk is parsed on
/// several threads.
const SUMS_CHUNK: usize = 256;

/// The commitment sums of `counted`: the running sums less every logged package outside it
/// (superseded or excluded), so only those are read. Refused as `Corrupt` unless the running
/// sums count the whole log and `counted` is part of it.
pub fn counted_sums(
    conn: &Connection,
    bodies: &dyn crate::bodies::BodyStore,
    params: &ElectionParams,
    counted: &[LoggedPackage],
) -> Result<CommitmentSums, HubStoreError> {
    let eid = &params.election_id;
    let mut sums = running_sums(conn, params)?;
    let logged = logged_packages(conn, eid)?;
    if sums.count() != logged.len() as u64 {
        return Err(HubStoreError::Corrupt("running sums"));
    }
    let keep: std::collections::HashSet<(u32, u32)> =
        counted.iter().map(|p| (p.batch_no, p.position)).collect();
    let dropped: Vec<LoggedPackage> = logged
        .into_iter()
        .filter(|p| !keep.contains(&(p.batch_no, p.position)))
        .collect();
    let threads =
        wardens_protocol::parallel::threads(wardens_protocol::validator::MAX_PROOF_THREADS);
    for chunk in dropped.chunks(SUMS_CHUNK) {
        let mut bytes = Vec::with_capacity(chunk.len());
        counted_package_bytes(conn, bodies, eid, chunk, |b| {
            bytes.push(b.to_vec());
            Ok(())
        })?;
        let parsed = wardens_protocol::parallel::map(&bytes, threads, |b| parse_logged(params, b));
        for pkg in parsed {
            let pkg = pkg.map_err(|_| HubStoreError::Corrupt("logged package"))?;
            sums.sub(&pkg)
                .map_err(|_| HubStoreError::Corrupt("logged package"))?;
        }
    }
    if sums.count() != counted.len() as u64 {
        return Err(HubStoreError::Corrupt("counted set"));
    }
    Ok(sums)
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
    log_entries_from(conn, eid, 0)
}

/// The log entries with `batch_no >= from` (`GET /log?from=`), in order.
pub fn log_entries_from(
    conn: &Connection,
    eid: &ElectionId,
    from: u32,
) -> Result<Vec<LogEntryInfo>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT batch_no, prev_head, d_b, k, cert, log_head FROM log_entries
         WHERE election_id = ?1 AND batch_no >= ?2 ORDER BY batch_no",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), from], |r| {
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

/// Bytes of a postcard varint holding `v`.
fn varint_len(v: u64) -> usize {
    (64 - v.max(1).leading_zeros() as usize).div_ceil(7)
}

/// Bytes of a [`LogEntryInfo`]'s encoding whose certificate encodes in `cert_len` bytes: two
/// varints, three digests and the certificate, as stored.
pub fn log_entry_wire_len(batch_no: u32, k: u32, cert_len: usize) -> usize {
    varint_len(batch_no.into()) + varint_len(k.into()) + 3 * 32 + cert_len
}

/// The entries `GET /log?from=` without `limit` serves, or `None` when their `LogResponse`
/// would pass `cap` bytes. Sized from the stored certificate lengths before any row is decoded;
/// the caller holds one snapshot over both reads.
pub fn log_entries_capped(
    conn: &Connection,
    eid: &ElectionId,
    from: u32,
    cap: usize,
) -> Result<Option<Vec<LogEntryInfo>>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT batch_no, k, length(cert) FROM log_entries
         WHERE election_id = ?1 AND batch_no >= ?2 ORDER BY batch_no",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), from], |r| {
        Ok((
            r.get::<_, u32>(0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let (mut count, mut bytes) = (0u64, 0usize);
    for r in rows {
        let (n, k, len) = r?;
        count += 1;
        let len = usize::try_from(len).map_err(|_| HubStoreError::Corrupt("log cert length"))?;
        bytes = bytes.saturating_add(log_entry_wire_len(n, k, len));
        if bytes > cap {
            return Ok(None);
        }
    }
    if bytes.saturating_add(varint_len(count)) > cap {
        return Ok(None);
    }
    log_entries_from(conn, eid, from).map(Some)
}

/// One `GET /log?from=&limit=` page: at most `limit` entries from `from`, cut before the page's
/// `LogResponse` would pass `max_bytes`, but never empty while entry `from` exists, so a reader
/// always advances.
pub fn log_page(
    conn: &Connection,
    eid: &ElectionId,
    from: u32,
    limit: u32,
    max_bytes: usize,
) -> Result<Vec<LogEntryInfo>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT batch_no, prev_head, d_b, k, cert, log_head FROM log_entries
         WHERE election_id = ?1 AND batch_no >= ?2 ORDER BY batch_no LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), from, limit], |r| {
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
    let mut bytes = varint_len(limit.into());
    for r in rows {
        let (n, p, d, k, c, h) = r?;
        bytes = bytes.saturating_add(log_entry_wire_len(n, k, c.len()));
        if bytes > max_bytes && !out.is_empty() {
            break;
        }
        out.push(entry_from_row(n, p, d, k, c, h)?);
    }
    Ok(out)
}

/// A log entry and its envelopes in position order.
pub type StoredBatch = (LogEntryInfo, Vec<BallotEnvelope>);

/// One log entry with its envelopes in position order, ballot proofs included.
pub fn batch(
    conn: &Connection,
    bodies: &dyn crate::bodies::BodyStore,
    eid: &ElectionId,
    n: u32,
) -> Result<Option<StoredBatch>, HubStoreError> {
    let Some((entry, rows)) = batch_rows(conn, eid, n)? else {
        return Ok(None);
    };
    let mut envelopes = Vec::with_capacity(rows.len());
    let mut inline = false;
    for row in rows {
        envelopes.push(match row {
            LoggedRow::Inline(e) => {
                inline = true;
                e
            }
            LoggedRow::Body { id } => load_body(conn, bodies, id)?,
        });
    }
    if inline {
        let mut stmt = conn.prepare(
            "SELECT position, proof FROM log_proofs WHERE election_id = ?1 AND batch_no = ?2",
        )?;
        let rows = stmt.query_map(params![eid.as_slice(), n], |r| {
            Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        for r in rows {
            let (pos, proof) = r?;
            envelopes
                .get_mut(pos as usize)
                .ok_or(HubStoreError::Corrupt("log_proofs"))?
                .validity_proof = Some(proof);
        }
    }
    Ok(Some((entry, envelopes)))
}

/// One log entry with its package digests in position order (`GET /batches/{n}/digests`).
pub fn batch_digests(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
) -> Result<Option<(LogEntryInfo, Vec<Digest>)>, HubStoreError> {
    let row = conn
        .prepare_cached(
            "SELECT batch_no, prev_head, d_b, k, cert, log_head FROM log_entries
             WHERE election_id = ?1 AND batch_no = ?2",
        )?
        .query_row(params![eid.as_slice(), n], |r| {
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, u32>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Vec<u8>>(5)?,
            ))
        })
        .optional()?;
    let Some((n, p, d, k, c, h)) = row else {
        return Ok(None);
    };
    let entry = entry_from_row(n, p, d, k, c, h)?;
    let mut stmt = conn.prepare_cached(
        "SELECT pkg_digest FROM log_packages WHERE election_id = ?1 AND batch_no = ?2
         ORDER BY position",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), n], |r| r.get::<_, Vec<u8>>(0))?;
    let digests = rows.map(|r| d32(r?)).collect::<Result<_, _>>()?;
    Ok(Some((entry, digests)))
}

/// The body address of each package of logged batch `n`, in position order; empty if it is not
/// logged. A package logged inline (before schema 20) is hashed from its row.
pub fn batch_body_hashes(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
) -> Result<Vec<Digest>, HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT p.body_id, b.body_hash FROM log_packages p
         LEFT JOIN ballot_bodies b ON b.id = p.body_id
         WHERE p.election_id = ?1 AND p.batch_no = ?2 ORDER BY p.position",
    )?;
    let rows: Vec<(Option<i64>, Option<Vec<u8>>)> = stmt
        .query_map(params![eid.as_slice(), n], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    if rows.iter().all(|(id, _)| id.is_some()) {
        let hashes = rows.into_iter().map(|(_, h)| match h {
            Some(h) => d32(h),
            None => Err(HubStoreError::Corrupt("body_hash")),
        });
        return hashes.collect();
    }
    let Some((_, envelopes)) = inline_batch(conn, eid, n)? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(rows.len());
    for ((id, h), env) in rows.into_iter().zip(envelopes) {
        out.push(match (id, h, env) {
            (Some(_), Some(h), _) => d32(h)?,
            (None, _, Some(env)) => {
                wardens_protocol::body::body_hash(&wardens_protocol::body::body_bytes(&env)?)
            }
            _ => return Err(HubStoreError::Corrupt("body_hash")),
        });
    }
    Ok(out)
}

/// A log entry and, per position, its inline package with its proof (`None`: in a body).
type InlineBatch = (LogEntryInfo, Vec<Option<BallotEnvelope>>);

/// Logged batch `n` with each inline package as stored with its proof.
fn inline_batch(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
) -> Result<Option<InlineBatch>, HubStoreError> {
    let Some((entry, rows)) = batch_rows(conn, eid, n)? else {
        return Ok(None);
    };
    let mut envelopes: Vec<Option<BallotEnvelope>> = rows
        .into_iter()
        .map(|r| match r {
            LoggedRow::Inline(e) => Some(e),
            LoggedRow::Body { .. } => None,
        })
        .collect();
    let mut stmt = conn.prepare(
        "SELECT position, proof FROM log_proofs WHERE election_id = ?1 AND batch_no = ?2",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), n], |r| {
        Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    for r in rows {
        let (pos, proof) = r?;
        if let Some(Some(e)) = envelopes.get_mut(pos as usize) {
            e.validity_proof = Some(proof);
        }
    }
    Ok(Some((entry, envelopes)))
}

/// What a catch-up fetch of one member's own ciphertexts finds (SPEC.md "Custody").
#[derive(Debug, PartialEq, Eq)]
pub enum OwnCts {
    /// No such election or logged batch.
    NotFound,
    /// The election is terminal: its ciphertexts are gone or about to be.
    Terminal(ElectionState),
    /// The batch is logged under another `D_b`.
    OtherBatch,
    /// The hub does not hold a ciphertext of the batch (lost, or a restored backup).
    Missing,
    /// `(pkgDigest, ct_i)` of each package, in position order.
    Found(Vec<(Digest, Vec<u8>)>),
}

/// Committee index `index`'s own ciphertexts of logged batch `n`, read in one transaction with
/// the election's state, so nothing is served once it is terminal.
pub fn own_cts_of_batch(
    conn: &Connection,
    params: &ElectionParams,
    n: u32,
    d_b: &Digest,
    index: u8,
) -> Result<OwnCts, HubStoreError> {
    let eid = &params.election_id;
    let tx = conn.unchecked_transaction()?;
    match election_state(&tx, eid)? {
        None => return Ok(OwnCts::NotFound),
        Some(s) if s.is_terminal() => return Ok(OwnCts::Terminal(s)),
        Some(_) => {}
    }
    let logged: Option<Vec<u8>> = tx
        .query_row(
            "SELECT d_b FROM log_entries WHERE election_id = ?1 AND batch_no = ?2",
            params![eid.as_slice(), n],
            |r| r.get(0),
        )
        .optional()?;
    match logged {
        None => return Ok(OwnCts::NotFound),
        Some(d) if d.as_slice() != d_b.as_slice() => return Ok(OwnCts::OtherBatch),
        Some(_) => {}
    }
    let mut stmt = tx.prepare(
        "SELECT p.pkg_digest, coalesce(
             (SELECT ct FROM cts WHERE body_id = p.body_id AND idx = ?3),
             (SELECT ct FROM cts WHERE body_id IS NULL AND election_id = p.election_id
                 AND pkg_digest = p.pkg_digest AND idx = ?3))
         FROM log_packages p
         WHERE p.election_id = ?1 AND p.batch_no = ?2 ORDER BY p.position",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), n, index], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
    })?;
    let key = cts_key(&tx, eid.as_slice())?;
    let mut out = Vec::new();
    for row in rows {
        let (d, ct) = row?;
        // No partial answer: a package whose ciphertext is not held fails the whole fetch.
        let Some(mut ct) = ct else {
            return Ok(OwnCts::Missing);
        };
        if let Some(key) = &key {
            keys::mask(key, &d, i64::from(index), &mut ct)?;
        }
        out.push((d32(d)?, ct));
    }
    Ok(OwnCts::Found(out))
}

/// One logged package as stored: inline (before schema 20; ballot proof apart, in `log_proofs`)
/// or a body (its envelope as admitted, and its ballot proof).
enum LoggedRow {
    Inline(BallotEnvelope),
    Body { id: i64 },
}

/// A log entry and its packages as stored, in position order. An inline package without its
/// `log_voters` row (a damaged store) gets an empty key and signature, which every checker
/// refuses.
fn batch_rows(
    conn: &Connection,
    eid: &ElectionId,
    n: u32,
) -> Result<Option<(LogEntryInfo, Vec<LoggedRow>)>, HubStoreError> {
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
        "SELECT p.bytes, v.voter_pk, v.voter_sig, v.csp_sig, p.body_id
         FROM log_packages p
         LEFT JOIN log_voters v USING (election_id, batch_no, position)
         WHERE p.election_id = ?1 AND p.batch_no = ?2 ORDER BY p.position",
    )?;
    let rows = stmt.query_map(params![eid.as_slice(), n], |r| {
        Ok(match r.get::<_, Option<i64>>(4)? {
            Some(id) => LoggedRow::Body { id },
            None => LoggedRow::Inline(BallotEnvelope {
                version: wardens_protocol::package::ENVELOPE_VERSION,
                package: r.get(0)?,
                voter_pk: r.get::<_, Option<Vec<u8>>>(1)?.unwrap_or_default(),
                voter_sig: r.get::<_, Option<Vec<u8>>>(2)?.unwrap_or_default(),
                validity_proof: None,
                csp_sig: r.get(3)?,
            }),
        })
    })?;
    let out = rows.collect::<Result<Vec<_>, _>>()?;
    Ok(Some((entry, out)))
}

/// One log entry with its envelopes in position order, without ballot proofs.
pub fn batch_packages(
    conn: &Connection,
    bodies: &dyn crate::bodies::BodyStore,
    eid: &ElectionId,
    n: u32,
) -> Result<Option<StoredBatch>, HubStoreError> {
    let Some((entry, rows)) = batch_rows(conn, eid, n)? else {
        return Ok(None);
    };
    let mut envelopes = Vec::with_capacity(rows.len());
    for row in rows {
        envelopes.push(match row {
            LoggedRow::Inline(e) => e,
            LoggedRow::Body { id } => decode_body(id, &read_envelope(conn, bodies, id)?, None)?,
        });
    }
    Ok(Some((entry, envelopes)))
}

/// `GET /batches/{n}` and `/packages` as encoded: `postcard(entry) || varint(k) || envelope_1
/// .. envelope_k || varint(k) || body_hash_1 .. body_hash_k`, a `BatchPackagesResponse` (and a
/// `BatchResponse`, of the same fields) of [`batch_packages`] and [`batch_body_hashes`]. A body's
/// envelope is copied as stored, never decoded.
pub fn batch_packages_wire(
    conn: &Connection,
    bodies: &dyn crate::bodies::BodyStore,
    eid: &ElectionId,
    n: u32,
) -> Result<Option<Vec<u8>>, HubStoreError> {
    let Some((entry, rows)) = batch_rows(conn, eid, n)? else {
        return Ok(None);
    };
    let hashes = batch_body_hashes(conn, eid, n)?;
    if hashes.len() != rows.len() {
        return Err(HubStoreError::Corrupt("batch body hashes"));
    }
    let mut out = encode(&entry)?;
    let mut k = [0u8; 10];
    out.extend_from_slice(
        postcard::to_slice(&rows.len(), &mut k)
            .map_err(|_| HubStoreError::Corrupt("package count"))?,
    );
    for row in rows {
        match row {
            LoggedRow::Inline(e) => out.extend_from_slice(&encode(&e)?),
            LoggedRow::Body { id } => out.extend_from_slice(&read_envelope(conn, bodies, id)?),
        }
    }
    out.extend_from_slice(&encode(&hashes)?);
    Ok(Some(out))
}

/// Inserts a tally message (first one per index kept) only while the election is `Tallying`.
/// Returns whether it was stored. A differing re-send, or a message of an index that already has
/// a row in one of `others`, is `Conflict` and logged at error level: a warden publishes exactly
/// one signed tally message (SPEC.md "One election, step by step").
#[allow(clippy::too_many_arguments)]
fn insert_tally_msg(
    conn: &Connection,
    table: &'static str,
    column: &'static str,
    others: &[&'static str],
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
    let conflict = |why: &'static str| {
        tracing::error!(
            election = %wardens_protocol::wire::hex32(eid),
            index,
            table,
            "{why}; the first message is kept"
        );
        Err(HubStoreError::Conflict(why))
    };
    if let Some(existing) = existing {
        if existing != bytes {
            return conflict("a differing tally message of this warden is stored");
        }
        return Ok(false);
    }
    for other in others {
        let found = conn
            .prepare_cached(&format!(
                "SELECT 1 FROM {other} WHERE election_id = ?1 AND idx = ?2"
            ))?
            .exists(params![eid.as_slice(), index])?;
        if found {
            return conflict("this warden already published another kind of tally message");
        }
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
        &["abstains"],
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
        &["partials", "rejected_partials"],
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

/// Committee indexes with a stored partial, abstain or rejected partial: they answered the tally.
pub fn tally_answers(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<std::collections::BTreeSet<u8>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT idx FROM partials WHERE election_id = ?1 UNION SELECT idx FROM abstains
         WHERE election_id = ?1 UNION SELECT idx FROM rejected_partials WHERE election_id = ?1",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| r.get::<_, u8>(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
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

/// `Tallying -> Finished`: stores the result and the state and deletes the election's ciphertext
/// key, in one transaction.
pub fn finish(
    conn: &mut Connection,
    eid: &ElectionId,
    result: &ElectionResult,
) -> Result<(), HubStoreError> {
    erasing(conn, |tx| {
        let state = state_of(tx, eid)?;
        if state != ElectionState::Tallying {
            return Err(HubStoreError::InvalidState(state));
        }
        tx.execute(
            "INSERT INTO results (election_id, bytes) VALUES (?1, ?2)",
            params![eid.as_slice(), encode(result)?],
        )?;
        keys::end_election(tx, eid, ElectionState::Finished)
    })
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

/// Every committed package in log order (`counted_set` input).
pub fn logged_packages(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<LoggedPackage>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT batch_no, position, voter_id, pkg_digest, cast_at FROM log_packages
         WHERE election_id = ?1 ORDER BY batch_no, position",
    )?;
    let rows = stmt.query_map(params![eid.as_slice()], |r| {
        Ok((
            r.get::<_, u32>(0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get::<_, Vec<u8>>(3)?,
            r.get::<_, i64>(4)?,
        ))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (batch_no, position, voter, digest, cast_at) = r?;
        out.push(LoggedPackage {
            batch_no,
            position,
            voter_id: d32(voter)?,
            digest: d32(digest)?,
            cast_at: u64::try_from(cast_at).map_err(|_| HubStoreError::Corrupt("cast_at"))?,
        });
    }
    Ok(out)
}

/// The counted set of the frozen exclusion set, from the hub's own log; fails over the voter cap.
pub fn counted(
    conn: &Connection,
    params: &ElectionParams,
) -> Result<Vec<LoggedPackage>, HubStoreError> {
    let eid = &params.election_id;
    let set = stored_exclusion_set(conn, eid)?.ok_or(HubStoreError::NotFound)?;
    Ok(counted_set(
        params,
        &logged_packages(conn, eid)?,
        &set.as_set(),
    )?)
}

/// Hands the bytes of each logged package of `counted` to `f`, in order, one row at a time.
pub fn counted_package_bytes(
    conn: &Connection,
    bodies: &dyn crate::bodies::BodyStore,
    eid: &ElectionId,
    counted: &[LoggedPackage],
    mut f: impl FnMut(&[u8]) -> Result<(), HubStoreError>,
) -> Result<(), HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT bytes, body_id FROM log_packages
         WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3",
    )?;
    for p in counted {
        let row = stmt.query_row(
            params![eid.as_slice(), p.batch_no, p.position],
            inline_or_body,
        )?;
        f(&package_of(conn, bodies, row)?)?;
    }
    Ok(())
}

/// Nodes per `counted_tree` row (32 KiB): a membership proof reads about two rows per level.
pub const COUNTED_CHUNK: usize = 1024;

/// Whether the freeze of `eid` is stored.
pub fn has_freeze(conn: &Connection, eid: &ElectionId) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM freezes WHERE election_id = ?1")?
        .exists(params![eid.as_slice()])?)
}

/// Stores the freeze of the frozen exclusion set once: the counted-set digest, the counted
/// set's commitment sums, its Merkle tree and, at protocol 14, its proofs tree and root.
/// Idempotent: the log and `X` are immutable by then, so a recomputation after a crash gives the
/// same values, and a second call keeps the first.
pub fn insert_freeze(
    conn: &mut Connection,
    eid: &ElectionId,
    tree: &CountedTree,
    sums: &CommitmentSums,
    proofs: Option<&ProofsTree>,
) -> Result<(), HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if has_freeze(&tx, eid)? {
        return Ok(());
    }
    let root = proofs.map(|p| p.root());
    tx.execute(
        "INSERT INTO freezes (election_id, counted_set_digest, sums, proofs_root)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            eid.as_slice(),
            tree.digest(eid).as_slice(),
            sums.encode(),
            root.as_ref().map(|r| r.as_slice())
        ],
    )?;
    store_tree(&tx, "counted_tree", eid, tree.levels())?;
    if let Some(p) = proofs {
        store_proofs_tree(&tx, eid, p)?;
    }
    tx.commit()?;
    Ok(())
}

/// The levels of a freeze's tree in `table`, each in chunks of [`COUNTED_CHUNK`] nodes.
fn store_tree(
    tx: &Connection,
    table: &'static str,
    eid: &ElectionId,
    levels: &[Vec<Digest>],
) -> Result<(), HubStoreError> {
    let mut stmt = tx.prepare(&format!(
        "INSERT INTO {table} (election_id, level, chunk, nodes) VALUES (?1, ?2, ?3, ?4)"
    ))?;
    for (level, nodes) in levels.iter().enumerate() {
        for (chunk, part) in nodes.chunks(COUNTED_CHUNK).enumerate() {
            stmt.execute(params![
                eid.as_slice(),
                i64::try_from(level).map_err(|_| HubStoreError::Corrupt("tree level"))?,
                i64::try_from(chunk).map_err(|_| HubStoreError::Corrupt("tree chunk"))?,
                part.concat()
            ])?;
        }
    }
    Ok(())
}

/// Stores the proofs tree of a freeze, in the caller's transaction (part of [`insert_freeze`]).
pub fn store_proofs_tree(
    tx: &Connection,
    eid: &ElectionId,
    tree: &ProofsTree,
) -> Result<(), HubStoreError> {
    store_tree(tx, "proofs_tree", eid, tree.levels())
}

/// `(package digest, body_hash)` of every package of the counted set (the proofs tree's input).
pub fn counted_bodies(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<(Digest, Digest)>, HubStoreError> {
    let params = load_election(conn, eid)?
        .ok_or(HubStoreError::NotFound)?
        .params;
    let counted = counted(conn, &params)?;
    let mut by_batch: BTreeMap<u32, Vec<Digest>> = BTreeMap::new();
    let mut out = Vec::with_capacity(counted.len());
    for p in &counted {
        if let std::collections::btree_map::Entry::Vacant(v) = by_batch.entry(p.batch_no) {
            v.insert(batch_body_hashes(conn, eid, p.batch_no)?);
        }
        let hash = by_batch
            .get(&p.batch_no)
            .and_then(|h| h.get(p.position as usize))
            .ok_or(HubStoreError::Corrupt("counted package"))?;
        out.push((p.digest, *hash));
    }
    Ok(out)
}

/// The path of leaf `position` in the stored proofs tree of `eid`'s freeze.
pub fn proofs_path(
    conn: &Connection,
    eid: &ElectionId,
    position: u64,
) -> Result<LeafPath, HubStoreError> {
    let count = tree_count(conn, "proofs_tree", eid)?;
    if position >= count {
        return Err(HubStoreError::Corrupt("proofs tree position"));
    }
    let read = tree_reader(conn, "proofs_tree", eid, count)?;
    proofs::path_with(count, position, read)
}

/// Leaves of a stored freeze tree.
fn tree_count(conn: &Connection, table: &str, eid: &ElectionId) -> Result<u64, HubStoreError> {
    let count: i64 = conn.query_row(
        &format!(
            "SELECT COALESCE(SUM(length(nodes)), 0) / 32 FROM {table}
             WHERE election_id = ?1 AND level = 0"
        ),
        params![eid.as_slice()],
        |r| r.get(0),
    )?;
    u64::try_from(count).map_err(|_| HubStoreError::Corrupt("freeze tree"))
}

/// Node `i` of `level` of a stored freeze tree of `count` leaves, reading a chunk per level and
/// keeping the last one read.
fn tree_reader<'c>(
    conn: &'c Connection,
    table: &str,
    eid: &ElectionId,
    count: u64,
) -> Result<impl FnMut(usize, u64) -> Result<Digest, HubStoreError> + 'c, HubStoreError> {
    let widths = level_widths(count);
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT nodes FROM {table} WHERE election_id = ?1 AND level = ?2 AND chunk = ?3"
    ))?;
    let eid = *eid;
    let mut last: BTreeMap<usize, (u64, Vec<u8>)> = BTreeMap::new();
    let chunk_len = COUNTED_CHUNK as u64;
    Ok(
        move |level: usize, i: u64| -> Result<Digest, HubStoreError> {
            if widths.get(level).is_none_or(|w| i >= *w) {
                return Err(HubStoreError::Corrupt("freeze tree"));
            }
            let chunk = i / chunk_len;
            if last.get(&level).is_none_or(|(c, _)| *c != chunk) {
                let nodes: Vec<u8> = stmt.query_row(
                    params![
                        eid.as_slice(),
                        i64::try_from(level).map_err(|_| HubStoreError::Corrupt("tree level"))?,
                        i64::try_from(chunk).map_err(|_| HubStoreError::Corrupt("tree chunk"))?
                    ],
                    |r| r.get(0),
                )?;
                last.insert(level, (chunk, nodes));
            }
            let at =
                usize::try_from(i % chunk_len).map_err(|_| HubStoreError::Corrupt("tree"))? * 32;
            last.get(&level)
                .and_then(|(_, nodes)| nodes.get(at..at + 32))
                .and_then(|b| Digest::try_from(b).ok())
                .ok_or(HubStoreError::Corrupt("freeze tree"))
        },
    )
}

/// The body of counted package `digest` at leaf `position` and its proofs path, for a freeze
/// with a proofs root; `None` for a freeze from before protocol 14.
pub fn counted_body(
    conn: &Connection,
    eid: &ElectionId,
    digest: &Digest,
    position: u64,
) -> Result<Option<wardens_protocol::wire::CountedBody>, HubStoreError> {
    if stored_freeze(conn, eid)?
        .and_then(|f| f.proofs_root)
        .is_none()
    {
        return Ok(None);
    }
    let at: Option<(u32, u32)> = conn
        .prepare_cached(
            "SELECT batch_no, position FROM log_packages WHERE election_id = ?1 AND pkg_digest = ?2",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let (n, pos) = at.ok_or(HubStoreError::Corrupt("counted package not logged"))?;
    let body_hash = *batch_body_hashes(conn, eid, n)?
        .get(pos as usize)
        .ok_or(HubStoreError::Corrupt("body_hash"))?;
    Ok(Some(wardens_protocol::wire::CountedBody {
        body_hash,
        proofs_path: proofs_path(conn, eid, position)?,
    }))
}

/// The stored freeze (manifest, `X`, counted-set digest, sums digest), once it is stored.
pub fn stored_freeze(conn: &Connection, eid: &ElectionId) -> Result<Option<Freeze>, HubStoreError> {
    type Row = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);
    let row: Option<Row> = conn
        .query_row(
            "SELECT counted_set_digest, sums, proofs_root FROM freezes WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let (Some((digest, sums, proofs_root)), Some(m), Some(set)) = (
        row,
        stored_manifest(conn, eid)?,
        stored_exclusion_set(conn, eid)?,
    ) else {
        return Ok(None);
    };
    Ok(Some(Freeze {
        election_id: *eid,
        batch_count: m.batch_count,
        manifest_head: m.manifest_head,
        exclusion_digest: set.exclusion_digest,
        counted_set_digest: d32(digest)?,
        sums_digest: sums_digest(eid, &sums),
        proofs_root: opt_d32(proofs_root)?,
    }))
}

/// `GET /sums`: the stored encoding of the counted set's commitment sums.
pub fn stored_sums(conn: &Connection, eid: &ElectionId) -> Result<Option<Vec<u8>>, HubStoreError> {
    Ok(conn
        .query_row(
            "SELECT sums FROM freezes WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?)
}

/// `GET /counted/{digest}`: membership of `receipt` in the stored counted set, or its absence,
/// from the stored tree, reading a few rows per level.
pub fn counted_proof(
    conn: &Connection,
    eid: &ElectionId,
    receipt: &Digest,
) -> Result<Option<CountedProof>, HubStoreError> {
    if !has_freeze(conn, eid)? {
        return Ok(None);
    }
    let count = tree_count(conn, "counted_tree", eid)?;
    let read = tree_reader(conn, "counted_tree", eid, count)?;
    Ok(Some(prove_with(count, receipt, read)?))
}

/// `GET /freeze`: the stored freeze with the indices of its Ready messages.
pub fn freeze_summary(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<wardens_protocol::wire::FreezeSummary>, HubStoreError> {
    let Some(freeze) = stored_freeze(conn, eid)? else {
        return Ok(None);
    };
    let (Some(manifest), Some(set)) = (
        stored_manifest(conn, eid)?,
        stored_exclusion_set(conn, eid)?,
    ) else {
        return Ok(None);
    };
    Ok(Some(wardens_protocol::wire::FreezeSummary {
        manifest,
        set,
        ready_indices: frozen_ready_indices(conn, eid)?,
        counted_set_digest: freeze.counted_set_digest,
        sums_digest: freeze.sums_digest,
        proofs_root: freeze.proofs_root,
    }))
}

/// The freeze request every warden gets: the stored freeze with the frozen Ready messages;
/// `None` before the freeze, or for one stored before protocol 14, which is never requested.
pub fn freeze_request(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<FreezeRequest>, HubStoreError> {
    let Some(freeze) = stored_freeze(conn, eid)? else {
        return Ok(None);
    };
    let Some(proofs_root) = freeze.proofs_root else {
        return Ok(None);
    };
    let (Some(manifest), Some(set)) = (
        stored_manifest(conn, eid)?,
        stored_exclusion_set(conn, eid)?,
    ) else {
        return Ok(None);
    };
    Ok(Some(FreezeRequest {
        manifest,
        set,
        readys: readys(conn, eid, true)?,
        counted_set_digest: freeze.counted_set_digest,
        sums_digest: freeze.sums_digest,
        proofs_root,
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

/// The stored partial of `index`, as stored (postcard).
pub fn partial_bytes(
    conn: &Connection,
    eid: &ElectionId,
    index: u8,
) -> Result<Option<Vec<u8>>, HubStoreError> {
    Ok(conn
        .prepare_cached("SELECT partial FROM partials WHERE election_id = ?1 AND idx = ?2")?
        .query_row(params![eid.as_slice(), index], |r| r.get(0))
        .optional()?)
}

pub fn has_abstain(conn: &Connection, eid: &ElectionId, index: u8) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM abstains WHERE election_id = ?1 AND idx = ?2")?
        .exists(params![eid.as_slice(), index])?)
}

/// Records a partial whose aggregate failed its check (first one per index kept); it counts as
/// absent.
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

// ------------------------------------------------------------------ descriptions and sessions

/// What [`put_metadata`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataPut {
    Stored,
    /// These bytes were already stored.
    Same,
}

/// Stores `bytes` as the description of `eid` in one write transaction: the first bytes stay,
/// the same bytes again are [`MetadataPut::Same`], any others `Conflict("metadata_exists")`.
/// The caller has checked that their hash is the election's nonce.
pub fn put_metadata(
    conn: &mut Connection,
    eid: &ElectionId,
    bytes: &[u8],
    title: Option<&str>,
    now: i64,
) -> Result<MetadataPut, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let stored: Option<Vec<u8>> = tx
        .query_row(
            "SELECT bytes FROM election_metadata WHERE election_id = ?1",
            params![eid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    let out = match stored {
        Some(b) if b == bytes => MetadataPut::Same,
        Some(_) => return Err(HubStoreError::Conflict("metadata_exists")),
        None => {
            tx.execute(
                "INSERT INTO election_metadata (election_id, bytes, title, stored_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![eid.as_slice(), bytes, title, now],
            )?;
            insert_claim(&tx, eid, bytes)?;
            MetadataPut::Stored
        }
    };
    tx.commit()?;
    Ok(out)
}

/// The stored description bytes of `eid`.
pub fn metadata(conn: &Connection, eid: &ElectionId) -> Result<Option<Vec<u8>>, HubStoreError> {
    Ok(conn
        .prepare_cached("SELECT bytes FROM election_metadata WHERE election_id = ?1")?
        .query_row(params![eid.as_slice()], |r| r.get(0))
        .optional()?)
}

/// A warden session opened at `since` (unix ms).
pub fn session_opened(conn: &Connection, id: &WardenId, since: i64) -> Result<(), HubStoreError> {
    conn.execute(
        "INSERT INTO warden_seen (warden_id, connected_since, last_seen) VALUES (?1, ?2, ?2)
         ON CONFLICT (warden_id) DO UPDATE
         SET connected_since = excluded.connected_since, last_seen = excluded.last_seen",
        params![id.as_slice(), since],
    )?;
    Ok(())
}

/// The session opened at `since` closed at `now`; a newer session's row is left alone.
pub fn session_closed(
    conn: &Connection,
    id: &WardenId,
    since: i64,
    now: i64,
) -> Result<(), HubStoreError> {
    conn.execute(
        "UPDATE warden_seen SET connected_since = NULL, last_seen = max(last_seen, ?3)
         WHERE warden_id = ?1 AND connected_since = ?2",
        params![id.as_slice(), since, now],
    )?;
    Ok(())
}

// ------------------------------------------------------------------ async wrapper

/// Read-only connections that serve HTTP reads beside the writer.
pub const READ_CONNECTIONS: usize = 4;

/// Read-only connections for the election workers alone, so that no HTTP read can keep a worker
/// waiting: a few, so one long read (a window of held bodies, the log at the close) blocks no other.
pub const WORKER_CONNECTIONS: usize = 4;

/// Cached prepared statements per connection. One enqueued row cycles through about 20, and an
/// LRU cache smaller than that cycle misses on every statement (rusqlite's default is 16).
pub const STATEMENT_CACHE: usize = 128;

/// Opens a read-only connection to the hub DB (WAL lets it read beside the writer).
pub fn open_reader(path: &std::path::Path) -> Result<Connection, HubStoreError> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.pragma_update(None, "query_only", "ON")?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE);
    Ok(conn)
}

/// A read-only connection out of the pool, back in it on drop.
struct Lent<'a> {
    conn: Option<Connection>,
    pool: &'a Readers,
}

impl Drop for Lent<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.conn.take() {
            self.pool
                .idle
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(c);
        }
    }
}

/// Idle read-only connections and the permits that hand them out.
struct Readers {
    idle: Mutex<Vec<Connection>>,
    permits: Arc<tokio::sync::Semaphore>,
    total: u32,
}

impl Readers {
    fn of(idle: Vec<Connection>) -> Option<Arc<Readers>> {
        let n = idle.len();
        (n > 0).then(|| {
            Arc::new(Readers {
                idle: Mutex::new(idle),
                permits: Arc::new(tokio::sync::Semaphore::new(n)),
                total: u32::try_from(n).unwrap_or(u32::MAX),
            })
        })
    }

    /// Runs `f` on the blocking pool with one connection, waiting for one to come back.
    async fn run<T, F>(self: Arc<Self>, f: F) -> Result<T, HubError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, HubStoreError> + Send + 'static,
    {
        let Ok(permit) = self.permits.clone().acquire_owned().await else {
            return Err(HubError::Stopped);
        };
        tokio::task::spawn_blocking(move || {
            // A permit guarantees an idle connection. It lives in the closure and drops after
            // the guard returns the connection, also when the caller's future is dropped first.
            let _permit = permit;
            let lent = Lent {
                conn: self.idle.lock().unwrap_or_else(|p| p.into_inner()).pop(),
                pool: &self,
            };
            let conn = lent
                .conn
                .as_ref()
                .ok_or(HubError::Store(HubStoreError::Corrupt("reader pool")))?;
            f(conn).map_err(HubError::from)
        })
        .await
        .map_err(|e| HubError::Join(e.to_string()))?
    }
}

/// The writer's page cache (SPEC.md "Sizing under load"): with less, a transaction writes pages to
/// the WAL before it commits and reads them back. SQLite's default is 2,000 KiB.
const WRITER_CACHE_KIB: i64 = 32 * 1024;

/// The hub's single writing connection behind a mutex, and two small pools of read-only ones, for
/// the HTTP routes and for the election workers (SPEC.md "Sizing under load"), used only inside
/// `spawn_blocking`. After the dead flag is set (kill, crash point, shutdown) every write is refused.
#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    readers: Option<Arc<Readers>>,
    worker_readers: Option<Arc<Readers>>,
    dead: Arc<std::sync::atomic::AtomicBool>,
    /// The writer's WAL, checked after every writer job ([`forced_restart`]).
    wal: Option<Arc<WalWatch>>,
    /// Test hook: a forced checkpoint after a job takes this much longer.
    #[cfg(feature = "test-hooks")]
    checkpoint_delay: Option<std::time::Duration>,
    /// The body files, settled after every writer job ([`crate::store::after_job`]).
    files: Arc<std::sync::OnceLock<Arc<crate::bodies::FileBodies>>>,
    /// Set while [`drain_later`] runs, so one drainer at most.
    draining: Arc<std::sync::atomic::AtomicBool>,
    /// What held the writing connection since the last logged minute.
    jobs: Arc<writer_jobs::WriterJobs>,
}

/// Drains `body_unlinks` a chunk at a time on the blocking pool, taking the writer's connection
/// for each chunk only, until it is empty or the hub is dead.
fn drain_later(
    conn: Arc<Mutex<Connection>>,
    files: Arc<crate::bodies::FileBodies>,
    dead: Arc<std::sync::atomic::AtomicBool>,
    draining: Arc<std::sync::atomic::AtomicBool>,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    if draining.swap(true, SeqCst) {
        return;
    }
    rt.spawn_blocking(move || {
        let _done = DrainDone(draining);
        loop {
            let mut guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            if dead.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            match after_job(&mut guard, &files) {
                Ok(true) => {}
                Ok(false) => return,
                Err(e) => {
                    tracing::warn!(error = %e, "body files not settled");
                    return;
                }
            }
            drop(guard);
            std::thread::yield_now();
        }
    });
}

/// Clears the drainer's flag when it ends, by any path.
struct DrainDone(Arc<std::sync::atomic::AtomicBool>);

impl Drop for DrainDone {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Db {
    /// Every read on the writer's connection.
    pub fn new(conn: Connection, dead: Arc<std::sync::atomic::AtomicBool>) -> Db {
        Db {
            conn: Arc::new(Mutex::new(conn)),
            readers: None,
            worker_readers: None,
            dead,
            wal: None,
            #[cfg(feature = "test-hooks")]
            checkpoint_delay: None,
            files: Arc::default(),
            draining: Arc::default(),
            jobs: Arc::default(),
        }
    }

    /// Attaches the body files: the writer's connection gets the temporary trigger that notes
    /// logged bodies, and every later job is followed by [`after_job`]. Its statement journals and
    /// temporary tables stay in memory: they hold pages of the database, which must not reach the
    /// system's temporary directory. Set first, as it drops what temporary tables there are.
    pub fn attach_files(&self, files: Arc<crate::bodies::FileBodies>) -> Result<(), HubStoreError> {
        let guard = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        guard.pragma_update(None, "temp_store", "MEMORY")?;
        guard.pragma_update(None, "cache_size", -WRITER_CACHE_KIB)?;
        guard.execute_batch(BODY_LOGGED_TEMP)?;
        files.set_dead(self.dead.clone());
        let _ = self.files.set(files);
        Ok(())
    }

    /// Logs what held the writing connection since the last call, by kind of job.
    pub fn log_writer_minute(&self) {
        self.jobs.log_minute();
    }

    /// Test hook: the kinds of writer jobs since the last logged minute, with their phases.
    #[cfg(feature = "test-hooks")]
    pub fn writer_kinds(&self) -> BTreeMap<&'static str, Vec<&'static str>> {
        self.jobs.kinds()
    }

    /// The attached body files.
    pub fn files(&self) -> Option<Arc<crate::bodies::FileBodies>> {
        self.files.get().cloned()
    }

    /// The writer's dead flag.
    pub fn dead_flag(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.dead.clone()
    }

    /// A writing closure run on this thread, for the start-up steps before the hub serves.
    pub fn write_now<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, HubStoreError>,
    ) -> Result<T, HubStoreError> {
        let mut guard = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        wal::take_erased();
        let out = f(&mut guard);
        if let Some(w) = &self.wal {
            w.owe_if_erased();
        }
        out
    }

    /// [`Db::new`] with `readers` serving [`Db::query`].
    pub fn with_readers(
        conn: Connection,
        readers: Vec<Connection>,
        dead: Arc<std::sync::atomic::AtomicBool>,
    ) -> Db {
        Db {
            readers: Readers::of(readers),
            ..Db::new(conn, dead)
        }
    }

    /// [`Db`] with `readers` serving [`Db::worker_query`].
    pub fn with_worker_readers(self, readers: Vec<Connection>) -> Db {
        Db {
            worker_readers: Readers::of(readers),
            ..self
        }
    }

    /// [`Db`] whose writer forces a RESTART after a job once `wal` passes [`WAL_POLICY`]'s bound.
    pub fn with_wal(self, wal: Arc<WalWatch>) -> Db {
        Db {
            wal: Some(wal),
            ..self
        }
    }

    /// Test hook: each forced checkpoint after a writer job takes `d` longer.
    #[cfg(feature = "test-hooks")]
    pub fn with_checkpoint_delay(self, d: std::time::Duration) -> Db {
        Db {
            checkpoint_delay: Some(d),
            ..self
        }
    }

    /// Takes every reader of the pool until the guard drops, once the reads in progress end;
    /// `None` without a pool.
    pub async fn hold_readers(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let r = self.readers.as_ref()?;
        r.permits.clone().acquire_many_owned(r.total).await.ok()
    }

    /// Takes every reader of both pools until the guards drop, once the reads in progress end. No
    /// read waits for a permit or the writer while it holds one, so this cannot deadlock.
    pub async fn hold_all_readers(&self) -> Vec<tokio::sync::OwnedSemaphorePermit> {
        let mut held = Vec::from_iter(self.hold_readers().await);
        if let Some(r) = self.worker_readers.as_ref() {
            held.extend(r.permits.clone().acquire_many_owned(r.total).await);
        }
        held
    }

    /// A read on a read-only connection, which sees the last committed state and never waits
    /// for the writer; on the writer's connection when the pool is empty.
    pub async fn query<T, F>(&self, f: F) -> Result<T, HubError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, HubStoreError> + Send + 'static,
    {
        match self.readers.clone() {
            Some(readers) => readers.run(f).await,
            None => self.read(f).await,
        }
    }

    /// An election worker's read, on the workers' own connections and in one snapshot, as if it
    /// ran between two writer jobs. It sees every write the worker awaited, but not a job of
    /// another task still running: a read that must follow one uses [`Db::read`].
    pub async fn worker_query<T, F>(&self, f: F) -> Result<T, HubError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, HubStoreError> + Send + 'static,
    {
        match self.worker_readers.clone() {
            Some(readers) => readers.run(|c| f(&*c.unchecked_transaction()?)).await,
            None => self.read(f).await,
        }
    }

    /// [`Db::worker_query`] for a closure that reads body files: a snapshot per statement, none
    /// while it reads a file, so the WAL can start over meanwhile. Only for rows no other task
    /// changes, as the bodies in a live election's queue or quarantine are to its worker.
    pub async fn worker_query_bodies<T, F>(&self, f: F) -> Result<T, HubError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, HubStoreError> + Send + 'static,
    {
        match self.worker_readers.clone() {
            Some(readers) => readers.run(f).await,
            None => self.read(f).await,
        }
    }

    /// Runs a read-only closure on the writer's connection, on the blocking pool.
    pub async fn read<T, F>(&self, f: F) -> Result<T, HubError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, HubStoreError> + Send + 'static,
    {
        let (conn, jobs) = (self.conn.clone(), self.jobs.clone());
        tokio::task::spawn_blocking(move || {
            let asked = std::time::Instant::now();
            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            let started = std::time::Instant::now();
            let used = writer_jobs::WriterJobs::start();
            let out = f(&guard).map_err(HubError::from);
            let held = started.elapsed();
            drop(guard);
            jobs.end(writer_jobs::kind_of::<F>(), started - asked, held, used);
            out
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
        Ok(self.write_held(f).await?.0)
    }

    /// [`Db::write`], with how long the job held the writer: from taking the connection to
    /// after the forced checkpoint that may follow it, without the wait for the connection.
    pub async fn write_held<T, F>(&self, f: F) -> Result<(T, std::time::Duration), HubError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, HubStoreError> + Send + 'static,
    {
        let (conn, wal) = (self.conn.clone(), self.wal.clone());
        let (dead, draining) = (self.dead.clone(), self.draining.clone());
        let (files, jobs) = (self.files.get().cloned(), self.jobs.clone());
        #[cfg(feature = "test-hooks")]
        let delay = self.checkpoint_delay;
        tokio::task::spawn_blocking(move || {
            let asked = std::time::Instant::now();
            let mut guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            let started = std::time::Instant::now();
            let used = writer_jobs::WriterJobs::start();
            if dead.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(HubError::Stopped);
            }
            wal::take_erased();
            let out = f(&mut guard).map_err(HubError::from);
            if let Some(w) = &wal {
                w.owe_if_erased();
            }
            if let Some(files) = files
                && !dead.load(std::sync::atomic::Ordering::SeqCst)
            {
                match writer_jobs::phase("settle", || after_job(&mut guard, &files)) {
                    Ok(true) => drain_later(conn.clone(), files, dead.clone(), draining),
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "body files not settled after a writer job")
                    }
                }
            }
            if let Some(w) = wal {
                match writer_jobs::phase("checkpoint", || forced_restart(&guard, &w, WAL_POLICY)) {
                    Err(e) => tracing::warn!(error = %e, "forced WAL checkpoint failed"),
                    #[cfg(feature = "test-hooks")]
                    Ok(true) => {
                        if let Some(d) = delay {
                            std::thread::sleep(d);
                        }
                    }
                    Ok(_) => {}
                }
            }
            let held = started.elapsed();
            drop(guard);
            jobs.end(writer_jobs::kind_of::<F>(), started - asked, held, used);
            out.map(|v| (v, held))
        })
        .await
        .map_err(|e| HubError::Join(e.to_string()))?
    }

    /// Waits until no closure holds the connection and no body is being linked (used by kill/shutdown so nothing of this
    /// hub instance writes after they return).
    pub async fn quiesce(&self) {
        let (conn, files) = (self.conn.clone(), self.files());
        let _ = tokio::task::spawn_blocking(move || {
            drop(conn.lock().unwrap_or_else(|p| p.into_inner()));
            if let Some(files) = files {
                files.quiesce();
            }
        })
        .await;
    }
}
