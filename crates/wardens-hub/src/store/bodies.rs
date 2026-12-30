//! Ballot bodies (SPEC.md "Ingest queue", Storage): each admitted envelope's public form and
//! ballot proof are written once, at enqueue, to a file at its address (`crate::bodies`); a
//! `ballot_bodies` row holds the address, and the queue, log and quarantine rows reference it,
//! so a commit moves a reference, never the bytes. Rows logged before schema 20 kept their bytes
//! inline until the upgrade to 23 moved them into files.
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use wardens_protocol::package::{BallotEnvelope, CD_LEN, ENVELOPE_VERSION, HEADER_LEN};
use wardens_protocol::wire::decode;
use wardens_protocol::{Digest, ElectionId};

use super::HubStoreError;
use crate::bodies::{BodyRead, BodyStore, FileBodies, Staged};
use wardens_protocol::body;

/// What schema 20 adds to 19, the queue aside ([`QUEUE_20`]): the bodies, their counters, the
/// reference columns of the log and the quarantine, and the triggers that free a body with its
/// last reference. A new file and a migrated one both run it; `downgrade_to_19` undoes it.
pub const HUB_SCHEMA_20: &str = r#"
-- One admitted envelope: the public form (postcard `BallotEnvelope`, `validity_proof` None, as
-- admitted) then, verified, its proof; `len` bytes in all, the first `env_len` the envelope.
CREATE TABLE IF NOT EXISTS ballot_bodies (
    id          INTEGER PRIMARY KEY,
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    len         INTEGER NOT NULL CHECK (len > 0),
    env_len     INTEGER NOT NULL CHECK (env_len > 0 AND env_len <= len)
) STRICT;
CREATE TRIGGER IF NOT EXISTS ballot_bodies_written_once BEFORE UPDATE ON ballot_bodies
BEGIN SELECT RAISE(ABORT, 'a ballot body is written once'); END;

-- Per election: the bodies stored and their `len`, kept by the triggers below.
ALTER TABLE elections ADD COLUMN body_rows INTEGER NOT NULL DEFAULT 0 CHECK (body_rows >= 0);
ALTER TABLE elections ADD COLUMN body_bytes INTEGER NOT NULL DEFAULT 0 CHECK (body_bytes >= 0);
CREATE TRIGGER IF NOT EXISTS ballot_bodies_counted AFTER INSERT ON ballot_bodies
BEGIN
    UPDATE elections SET body_rows = body_rows + 1, body_bytes = body_bytes + NEW.len
    WHERE election_id = NEW.election_id;
END;
CREATE TRIGGER IF NOT EXISTS ballot_bodies_uncounted AFTER DELETE ON ballot_bodies
BEGIN
    UPDATE elections SET body_rows = body_rows - 1, body_bytes = body_bytes - OLD.len
    WHERE election_id = OLD.election_id;
END;

-- A row in a body has `bytes`/`package` X'', its `head` (header || cd_1..cd_nu) and `pkg_len`.
ALTER TABLE log_packages ADD COLUMN body_id INTEGER REFERENCES ballot_bodies(id);
ALTER TABLE log_packages ADD COLUMN head BLOB;
ALTER TABLE log_packages ADD COLUMN pkg_len INTEGER;
CREATE INDEX IF NOT EXISTS log_packages_by_body ON log_packages(body_id) WHERE body_id IS NOT NULL;
ALTER TABLE quarantine ADD COLUMN body_id INTEGER REFERENCES ballot_bodies(id);
ALTER TABLE quarantine ADD COLUMN head BLOB;
ALTER TABLE quarantine ADD COLUMN pkg_len INTEGER;
CREATE INDEX IF NOT EXISTS quarantine_by_body ON quarantine(body_id) WHERE body_id IS NOT NULL;

-- A logged package, and a held one, is inline or in a body, never both or neither.
CREATE TRIGGER IF NOT EXISTS log_packages_one_form BEFORE INSERT ON log_packages
WHEN (NEW.body_id IS NULL) = (length(NEW.bytes) = 0)
    OR (NEW.body_id IS NOT NULL AND (NEW.head IS NULL OR NEW.pkg_len IS NULL))
BEGIN SELECT RAISE(ABORT, 'a logged package is inline or in a body'); END;
CREATE TRIGGER IF NOT EXISTS quarantine_one_form BEFORE INSERT ON quarantine
WHEN NEW.state = 'held' AND ((NEW.body_id IS NULL) = (length(NEW.package) = 0)
    OR (NEW.body_id IS NOT NULL AND (NEW.head IS NULL OR NEW.pkg_len IS NULL)))
BEGIN SELECT RAISE(ABORT, 'a held package is inline or in a body'); END;

-- A body goes with its last reference: a refused, dropped or re-admitted row, the terminal
-- state's queue deletion and the purge free it in their own transaction.
CREATE TRIGGER IF NOT EXISTS quarantine_body_freed AFTER DELETE ON quarantine
WHEN OLD.body_id IS NOT NULL
BEGIN
    DELETE FROM ballot_bodies WHERE id = OLD.body_id
        AND NOT EXISTS (SELECT 1 FROM ingest_queue WHERE body_id = OLD.body_id)
        AND NOT EXISTS (SELECT 1 FROM log_packages WHERE body_id = OLD.body_id)
        AND NOT EXISTS (SELECT 1 FROM quarantine WHERE body_id = OLD.body_id);
END;
CREATE TRIGGER IF NOT EXISTS quarantine_body_dropped AFTER UPDATE OF body_id ON quarantine
WHEN OLD.body_id IS NOT NULL AND NEW.body_id IS NOT OLD.body_id
BEGIN
    DELETE FROM ballot_bodies WHERE id = OLD.body_id
        AND NOT EXISTS (SELECT 1 FROM ingest_queue WHERE body_id = OLD.body_id)
        AND NOT EXISTS (SELECT 1 FROM log_packages WHERE body_id = OLD.body_id)
        AND NOT EXISTS (SELECT 1 FROM quarantine WHERE body_id = OLD.body_id);
END;
"#;

/// Schemas 20 to 22 kept each body's bytes in parts of a quarter page, so pages fill: part k of
/// body b is row b * 4096 + k. Schema 23 moves them into files and drops the table; a new file
/// never creates it.
pub const BODY_PARTS_20: &str = r#"
CREATE TABLE IF NOT EXISTS ballot_body_parts (
    id    INTEGER PRIMARY KEY,
    bytes BLOB NOT NULL
) STRICT;
CREATE TRIGGER IF NOT EXISTS ballot_body_parts_written_once BEFORE UPDATE ON ballot_body_parts
BEGIN SELECT RAISE(ABORT, 'a ballot body is written once'); END;
CREATE TRIGGER IF NOT EXISTS ballot_body_parts_gone AFTER DELETE ON ballot_bodies
BEGIN
    DELETE FROM ballot_body_parts WHERE id >= OLD.id * 4096 AND id < (OLD.id + 1) * 4096;
END;
"#;

/// The objects of [`BODY_PARTS_20`], dropped once the upgrade to 23 has moved every body.
const DROP_BODY_PARTS: &str = "DROP TRIGGER ballot_body_parts_gone;
DROP TRIGGER ballot_body_parts_written_once;
DROP TABLE ballot_body_parts;
DROP TABLE IF EXISTS downgrade_to_22;";

/// What schema 23 adds to 22: body addresses and purge flags, `env_bytes`, the unlink list, the
/// proofs tree and root, the per-election purge flag and the purge's triggers. No table is
/// rebuilt: `ballot_bodies` is the parent of four foreign keys.
pub const HUB_SCHEMA_23: &str = r#"
ALTER TABLE ballot_bodies ADD COLUMN body_hash BLOB
    CHECK (body_hash IS NULL OR length(body_hash) = 32);
ALTER TABLE ballot_bodies ADD COLUMN proof_purged INTEGER NOT NULL DEFAULT 0
    CHECK (proof_purged IN (0, 1));
-- The queue row's envelope without its proof: what MAX_BATCH_BYTES counts.
ALTER TABLE ingest_queue ADD COLUMN env_bytes INTEGER NOT NULL DEFAULT 1 CHECK (env_bytes > 0);
DROP TRIGGER ingest_queue_written_once;
CREATE TRIGGER IF NOT EXISTS ingest_queue_written_once BEFORE UPDATE OF election_id, seq,
    pkg_digest, voter_id, nonce, cast_at, received_at, bytes, env_bytes, body_id, head, pkg_len
    ON ingest_queue
BEGIN SELECT RAISE(ABORT, 'a queued envelope is written once'); END;
-- Addresses whose body row is gone or purged, for the writer to unlink after the commit.
CREATE TABLE IF NOT EXISTS body_unlinks (
    election_id BLOB NOT NULL,
    body_hash   BLOB NOT NULL,
    PRIMARY KEY (election_id, body_hash)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS ballot_bodies_unlinked AFTER DELETE ON ballot_bodies
WHEN OLD.body_hash IS NOT NULL
BEGIN
    INSERT OR IGNORE INTO body_unlinks (election_id, body_hash)
    VALUES (OLD.election_id, OLD.body_hash);
END;
-- A proof purge keeps the envelope file: the body file goes, and its bytes leave body_bytes.
CREATE TRIGGER IF NOT EXISTS ballot_bodies_purged AFTER UPDATE OF proof_purged ON ballot_bodies
WHEN OLD.proof_purged = 0 AND NEW.proof_purged = 1
BEGIN
    UPDATE elections SET body_bytes = body_bytes - (OLD.len - NEW.len)
    WHERE election_id = OLD.election_id;
    INSERT OR IGNORE INTO body_unlinks (election_id, body_hash)
    VALUES (OLD.election_id, OLD.body_hash);
END;
ALTER TABLE freezes ADD COLUMN proofs_root BLOB
    CHECK (proofs_root IS NULL OR length(proofs_root) = 32);
DROP TRIGGER freezes_set_once;
CREATE TRIGGER IF NOT EXISTS freezes_set_once BEFORE UPDATE ON freezes
WHEN OLD.certificate IS NOT NULL OR NEW.counted_set_digest != OLD.counted_set_digest
    OR NEW.sums != OLD.sums OR NEW.proofs_root IS NOT OLD.proofs_root
BEGIN SELECT RAISE(ABORT, 'a freeze is written once'); END;
-- The proofs tree of a freeze (`wardens_protocol::proofs`), laid out as `counted_tree`.
CREATE TABLE IF NOT EXISTS proofs_tree (
    election_id BLOB NOT NULL REFERENCES freezes(election_id),
    level       INTEGER NOT NULL,
    chunk       INTEGER NOT NULL,
    nodes       BLOB NOT NULL,
    PRIMARY KEY (election_id, level, chunk)
) STRICT;
CREATE TRIGGER IF NOT EXISTS proofs_tree_immutable BEFORE UPDATE ON proofs_tree
BEGIN SELECT RAISE(ABORT, 'proofs_tree is written once'); END;
CREATE TRIGGER IF NOT EXISTS proofs_tree_no_delete BEFORE DELETE ON proofs_tree
BEGIN SELECT RAISE(ABORT, 'proofs_tree is written once'); END;
-- 1: the terminal purge deletes the proofs outside the counted set (elections created at 23).
ALTER TABLE elections ADD COLUMN proof_purge INTEGER NOT NULL DEFAULT 1
    CHECK (proof_purge IN (0, 1));
"#;

/// Schema 23 once every body has its address: one body per address and election, none inserted
/// without one, and a body changed only by its proof purge, once, in a terminal election that
/// purges.
pub const HUB_SCHEMA_23_INDEX: &str = r#"
CREATE UNIQUE INDEX IF NOT EXISTS ballot_bodies_by_hash ON ballot_bodies(election_id, body_hash);
CREATE TRIGGER IF NOT EXISTS ballot_bodies_hashed BEFORE INSERT ON ballot_bodies
WHEN NEW.body_hash IS NULL
BEGIN SELECT RAISE(ABORT, 'a ballot body is stored at its address'); END;
CREATE TRIGGER IF NOT EXISTS ballot_bodies_written_once BEFORE UPDATE ON ballot_bodies
WHEN NOT (OLD.proof_purged = 0 AND NEW.proof_purged = 1 AND NEW.len = OLD.env_len
    AND NEW.id = OLD.id AND NEW.election_id = OLD.election_id AND NEW.env_len = OLD.env_len
    AND NEW.body_hash IS OLD.body_hash
    AND EXISTS (SELECT 1 FROM elections WHERE election_id = OLD.election_id
        AND proof_purge = 1 AND state IN ('finished', 'failed_ceremony_timeout',
            'failed_tally_timeout', 'failed_inconsistent')))
BEGIN SELECT RAISE(ABORT, 'a ballot body is written once'); END;
"#;

/// The `ballot_bodies_written_once` of schemas 20 to 22, which `downgrade_to_22` restores.
const BODIES_WRITTEN_ONCE_20: &str = r#"
CREATE TRIGGER IF NOT EXISTS ballot_bodies_written_once BEFORE UPDATE ON ballot_bodies
BEGIN SELECT RAISE(ABORT, 'a ballot body is written once'); END;
"#;

/// Schema 22 to 23 inside `open`'s transaction: the new objects, each body's address from its
/// parts, the unique index, the freezes re-encoded. Equal bodies of one election abort it, naming
/// both; existing elections keep their proofs, their bytes move after ([`move_into_files`]).
pub(super) fn migrate_22_to_23(tx: &rusqlite::Transaction<'_>) -> Result<(), HubStoreError> {
    tx.execute_batch(HUB_SCHEMA_23)?;
    tx.execute_batch("UPDATE elections SET proof_purge = 0")?;
    tx.execute_batch("DROP TRIGGER ballot_bodies_written_once")?;
    if has_table(tx, "ballot_body_parts")? {
        let ids: Vec<(i64, Vec<u8>)> = tx
            .prepare("SELECT id, election_id FROM ballot_bodies ORDER BY id")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        let mut seen: std::collections::HashMap<(Vec<u8>, Digest), i64> = Default::default();
        let mut set = tx.prepare("UPDATE ballot_bodies SET body_hash = ?2 WHERE id = ?1")?;
        for (id, eid) in ids {
            let hash = body::body_hash(&body_bytes(tx, id, None)?.0);
            if let Some(first) = seen.insert((eid.clone(), hash), id) {
                return Err(HubStoreError::Schema(format!(
                    "ballot bodies {first} and {id} of election {} hold the same bytes; \
                     nothing was changed",
                    wardens_protocol::wire::hex32(&eid.try_into().unwrap_or([0; 32]))
                )));
            }
            set.execute(params![id, hash.as_slice()])?;
        }
    }
    tx.execute_batch(HUB_SCHEMA_23_INDEX)?;
    reencode_freezes(tx, true)?;
    Ok(())
}

/// The protocol 12 and 13 form of a stored freeze, ack and certificate: no `proofs_root`.
mod v12 {
    use serde::{Deserialize, Serialize};
    use wardens_protocol::{Digest, ElectionId};

    #[derive(Serialize, Deserialize)]
    pub struct Freeze {
        pub election_id: ElectionId,
        pub batch_count: u32,
        pub manifest_head: Digest,
        pub exclusion_digest: Digest,
        pub counted_set_digest: Digest,
        pub sums_digest: Digest,
    }

    #[derive(Serialize, Deserialize)]
    pub struct FreezeAck {
        pub freeze: Freeze,
        pub index: u8,
        pub sig: Vec<u8>,
    }

    #[derive(Serialize, Deserialize)]
    pub struct FreezeCertificate {
        pub freeze: Freeze,
        pub acks: Vec<FreezeAck>,
    }
}

fn freeze_up(f: v12::Freeze) -> wardens_protocol::freeze::Freeze {
    wardens_protocol::freeze::Freeze {
        election_id: f.election_id,
        batch_count: f.batch_count,
        manifest_head: f.manifest_head,
        exclusion_digest: f.exclusion_digest,
        counted_set_digest: f.counted_set_digest,
        sums_digest: f.sums_digest,
        proofs_root: None,
    }
}

fn freeze_down(f: wardens_protocol::freeze::Freeze) -> Result<v12::Freeze, HubStoreError> {
    if f.proofs_root.is_some() {
        return Err(HubStoreError::Schema(
            "a freeze with a proofs root has no schema 22 form".into(),
        ));
    }
    Ok(v12::Freeze {
        election_id: f.election_id,
        batch_count: f.batch_count,
        manifest_head: f.manifest_head,
        exclusion_digest: f.exclusion_digest,
        counted_set_digest: f.counted_set_digest,
        sums_digest: f.sums_digest,
    })
}

fn ack_up(a: v12::FreezeAck) -> wardens_protocol::freeze::FreezeAck {
    wardens_protocol::freeze::FreezeAck {
        freeze: freeze_up(a.freeze),
        index: a.index,
        sig: a.sig,
    }
}

fn ack_down(a: wardens_protocol::freeze::FreezeAck) -> Result<v12::FreezeAck, HubStoreError> {
    Ok(v12::FreezeAck {
        freeze: freeze_down(a.freeze)?,
        index: a.index,
        sig: a.sig,
    })
}

/// The triggers that keep stored freezes and acks as written, lifted while they are re-encoded.
const FREEZE_TRIGGERS_DROP: &str = "DROP TRIGGER freezes_set_once;
DROP TRIGGER freeze_acks_immutable;
DROP TRIGGER freeze_acks_no_delete;";

/// `freezes_set_once` of schema 23.
const FREEZES_SET_ONCE_23: &str = r#"
CREATE TRIGGER IF NOT EXISTS freezes_set_once BEFORE UPDATE ON freezes
WHEN OLD.certificate IS NOT NULL OR NEW.counted_set_digest != OLD.counted_set_digest
    OR NEW.sums != OLD.sums OR NEW.proofs_root IS NOT OLD.proofs_root
BEGIN SELECT RAISE(ABORT, 'a freeze is written once'); END;
"#;

/// `freezes_set_once` of schemas 16 to 22.
const FREEZES_SET_ONCE_22: &str = r#"
CREATE TRIGGER IF NOT EXISTS freezes_set_once BEFORE UPDATE ON freezes
WHEN OLD.certificate IS NOT NULL OR NEW.counted_set_digest != OLD.counted_set_digest
    OR NEW.sums != OLD.sums
BEGIN SELECT RAISE(ABORT, 'a freeze is written once'); END;
"#;

const FREEZE_ACKS_TRIGGERS: &str = r#"
CREATE TRIGGER IF NOT EXISTS freeze_acks_immutable BEFORE UPDATE ON freeze_acks
BEGIN SELECT RAISE(ABORT, 'freeze_acks are written once'); END;
CREATE TRIGGER IF NOT EXISTS freeze_acks_no_delete BEFORE DELETE ON freeze_acks
BEGIN SELECT RAISE(ABORT, 'freeze_acks are written once'); END;
"#;

/// Stored freeze certificates and acks to protocol 14's encoding (`up`, `proofs_root` None) or
/// back to protocol 13's (refused for a freeze with a root), with their triggers lifted for this
/// transaction only, as the warden's migration to 17 does with its cached messages.
fn reencode_freezes(tx: &rusqlite::Transaction<'_>, up: bool) -> Result<(), HubStoreError> {
    use wardens_protocol::wire::encode;
    tx.execute_batch(FREEZE_TRIGGERS_DROP)?;
    let certs: Vec<(Vec<u8>, Vec<u8>)> = tx
        .prepare("SELECT election_id, certificate FROM freezes WHERE certificate IS NOT NULL")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (eid, bytes) in certs {
        let out = if up {
            let c: v12::FreezeCertificate = decode(&bytes)?;
            encode(&wardens_protocol::freeze::FreezeCertificate {
                freeze: freeze_up(c.freeze),
                acks: c.acks.into_iter().map(ack_up).collect(),
            })?
        } else {
            let c: wardens_protocol::freeze::FreezeCertificate = decode(&bytes)?;
            encode(&v12::FreezeCertificate {
                freeze: freeze_down(c.freeze)?,
                acks: c.acks.into_iter().map(ack_down).collect::<Result<_, _>>()?,
            })?
        };
        tx.execute(
            "UPDATE freezes SET certificate = ?2 WHERE election_id = ?1",
            params![eid, out],
        )?;
    }
    let acks: Vec<(Vec<u8>, i64, Vec<u8>)> = tx
        .prepare("SELECT election_id, idx, ack FROM freeze_acks")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    for (eid, idx, bytes) in acks {
        let out = if up {
            encode(&ack_up(decode::<v12::FreezeAck>(&bytes)?))?
        } else {
            encode(&ack_down(decode::<wardens_protocol::freeze::FreezeAck>(
                &bytes,
            )?)?)?
        };
        tx.execute(
            "UPDATE freeze_acks SET ack = ?3 WHERE election_id = ?1 AND idx = ?2",
            params![eid, idx, out],
        )?;
    }
    tx.execute_batch(if up {
        FREEZES_SET_ONCE_23
    } else {
        FREEZES_SET_ONCE_22
    })?;
    tx.execute_batch(FREEZE_ACKS_TRIGGERS)?;
    Ok(())
}

/// A logged row's storage never changes (the downgrade lifts it while it inlines bodies).
const LOG_FORM_FIXED: &str = r#"
CREATE TRIGGER IF NOT EXISTS log_packages_form_fixed BEFORE UPDATE OF bytes, body_id, head,
    pkg_len ON log_packages
BEGIN SELECT RAISE(ABORT, 'a logged package keeps its storage'); END;
"#;

/// A held row's storage never changes; a rejected one keeps its body until the purge (the
/// upgrade and the downgrade lift it while they move a held row's bytes).
const QUARANTINE_FINAL_20: &str = r#"
CREATE TRIGGER IF NOT EXISTS quarantine_final BEFORE UPDATE ON quarantine
WHEN OLD.state != 'held' OR NEW.offered < OLD.offered
    OR (NEW.state = 'held' AND (NEW.package IS NOT OLD.package OR NEW.proof IS NOT OLD.proof
        OR NEW.voter_pk IS NOT OLD.voter_pk OR NEW.voter_sig IS NOT OLD.voter_sig
        OR NEW.csp_sig IS NOT OLD.csp_sig OR NEW.body_id IS NOT OLD.body_id))
    OR (NEW.state = 'rejected' AND (NEW.package IS NOT OLD.package
        OR NEW.body_id IS NOT OLD.body_id))
BEGIN SELECT RAISE(ABORT, 'only a held package changes state'); END;
"#;

/// The private ciphertexts at schema 20 (SPEC.md "Custody"): one row per package and member,
/// appended in arrival order and found by the package's body; rows from before schema 20 keep
/// `body_id` NULL and are found by digest. The custody triggers keep their schema 19 rules.
pub const CTS_20: &str = r#"
CREATE TABLE IF NOT EXISTS cts (
    id          INTEGER PRIMARY KEY,
    election_id BLOB NOT NULL,
    pkg_digest  BLOB NOT NULL,
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    ct          BLOB NOT NULL CHECK (length(ct) = 1088),
    body_id     INTEGER REFERENCES ballot_bodies(id) ON DELETE CASCADE
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS cts_by_body ON cts(body_id, idx);
CREATE UNIQUE INDEX IF NOT EXISTS cts_by_digest ON cts(election_id, pkg_digest, idx)
    WHERE body_id IS NULL;
CREATE INDEX IF NOT EXISTS cts_by_election ON cts(election_id);
CREATE TRIGGER IF NOT EXISTS cts_gone_when_terminal AFTER UPDATE OF state ON elections
WHEN NEW.state IN ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent')
BEGIN DELETE FROM cts WHERE election_id = NEW.election_id; END;
CREATE TRIGGER IF NOT EXISTS cts_gone_when_not_held AFTER UPDATE OF state ON quarantine
WHEN NEW.state IN ('dropped', 'rejected')
BEGIN
    DELETE FROM cts WHERE body_id = OLD.body_id;
    DELETE FROM cts WHERE body_id IS NULL AND election_id = NEW.election_id
        AND pkg_digest = NEW.pkg_digest;
END;
CREATE TRIGGER IF NOT EXISTS cts_live_only BEFORE INSERT ON cts
WHEN NOT EXISTS (SELECT 1 FROM elections WHERE election_id = NEW.election_id
    AND state IN ('key_ceremony', 'ready', 'closing', 'tallying'))
BEGIN SELECT RAISE(ABORT, 'no ciphertext of a terminal election is written'); END;
"#;

/// The ciphertext table and triggers of schemas 16 to 19, which `downgrade_to_19` recreates.
const CTS_19: &str = r#"
CREATE TABLE IF NOT EXISTS cts (
    election_id BLOB NOT NULL,
    pkg_digest  BLOB NOT NULL,
    idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
    ct          BLOB NOT NULL CHECK (length(ct) = 1088),
    PRIMARY KEY (election_id, pkg_digest, idx)
) STRICT, WITHOUT ROWID;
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
"#;

const CTS_TRIGGERS: &str = "DROP TRIGGER cts_gone_when_terminal; DROP TRIGGER cts_gone_when_not_held; DROP TRIGGER cts_live_only;";

/// Only an election that takes ballots queues one (part of the schema 20 queue; the upgrade
/// lifts it while it moves the rows of an election in its close drain).
const QUEUE_OPEN_ONLY: &str = r#"
CREATE TRIGGER IF NOT EXISTS ingest_queue_open_only BEFORE INSERT ON ingest_queue
WHEN NOT EXISTS (SELECT 1 FROM elections WHERE election_id = NEW.election_id
    AND state = 'ready' AND close_requested_at IS NULL)
BEGIN SELECT RAISE(ABORT, 'the election takes no ballot'); END;
"#;

/// The schema 20 queue: no envelope bytes, a body reference, `head` and `pkg_len`; `bytes`
/// stays the `envelope_bytes` the caps count. Its triggers are those of schema 18 plus one.
pub const QUEUE_20: &str = r#"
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
    body_id     INTEGER NOT NULL REFERENCES ballot_bodies(id),
    head        BLOB NOT NULL,
    pkg_len     INTEGER NOT NULL CHECK (pkg_len > 0),
    PRIMARY KEY (election_id, seq),
    UNIQUE (election_id, pkg_digest),
    UNIQUE (election_id, voter_id, nonce)
) STRICT;
CREATE INDEX IF NOT EXISTS ingest_queue_by_state ON ingest_queue(election_id, state, seq);
CREATE INDEX IF NOT EXISTS ingest_queue_by_voter ON ingest_queue(election_id, voter_id, cast_at);
CREATE INDEX IF NOT EXISTS ingest_queue_by_body ON ingest_queue(body_id);

CREATE TRIGGER IF NOT EXISTS ingest_queue_gone_when_terminal AFTER UPDATE OF state ON elections
WHEN NEW.state IN ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent')
BEGIN DELETE FROM ingest_queue WHERE election_id = NEW.election_id; END;
CREATE TRIGGER IF NOT EXISTS ingest_queue_written_once BEFORE UPDATE OF election_id, seq,
    pkg_digest, voter_id, nonce, cast_at, received_at, bytes, body_id, head, pkg_len ON ingest_queue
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
CREATE TRIGGER IF NOT EXISTS ingest_queue_body_freed AFTER DELETE ON ingest_queue
BEGIN
    DELETE FROM ballot_bodies WHERE id = OLD.body_id
        AND NOT EXISTS (SELECT 1 FROM ingest_queue WHERE body_id = OLD.body_id)
        AND NOT EXISTS (SELECT 1 FROM log_packages WHERE body_id = OLD.body_id)
        AND NOT EXISTS (SELECT 1 FROM quarantine WHERE body_id = OLD.body_id);
END;
"#;

/// The schema 18 queue's triggers and indexes, which the rename in [`migrate_19_to_20`] would
/// otherwise carry to `ingest_queue_v19`.
const QUEUE_19_OBJECTS: &str = r#"
DROP TRIGGER ingest_queue_open_only;
DROP TRIGGER ingest_queue_gone_when_terminal;
DROP TRIGGER ingest_queue_written_once;
DROP TRIGGER ingest_queue_counted;
DROP TRIGGER ingest_queue_uncounted;
DROP INDEX ingest_queue_by_state;
DROP INDEX ingest_queue_by_voter;
"#;

/// Bodies read where a decode is needed and found damaged, since start-up (metrics route).
pub static BODY_CORRUPT: AtomicU64 = AtomicU64::new(0);

/// Counts and logs a damaged body.
pub(super) fn corrupt(body_id: i64, why: &'static str) -> HubStoreError {
    BODY_CORRUPT.fetch_add(1, Ordering::Relaxed);
    tracing::error!(body_id, why, "damaged ballot body");
    HubStoreError::Corrupt("ballot body")
}

/// Bytes one migration or downgrade transaction moves at most.
pub const MOVE_CHUNK_BYTES: u64 = 64 << 20;

/// `header || cd_1 .. cd_nu` of a public-form package: what the explorer reads of a logged one.
/// A package of no layout of `nu` slots (never admitted) gives what it has of the header.
pub fn head_of(package: &[u8], nu: usize) -> Vec<u8> {
    use wardens_protocol::package::PackageLayout;
    let body = package.len().checked_sub(HEADER_LEN);
    let slot = body.filter(|b| nu > 0 && b % nu == 0).map(|b| b / nu);
    let fixed = CD_LEN + wardens_crypto::lattice::T0_BYTES;
    let nf = slot
        .and_then(|s| s.checked_sub(fixed))
        .filter(|r| r % 8 == 0);
    let mut head = package
        .get(..HEADER_LEN.min(package.len()))
        .unwrap_or_default()
        .to_vec();
    if let Some(nf) = nf {
        let layout = PackageLayout { nu, nf: nf / 8 };
        for i in (1..=nu).filter_map(|i| u8::try_from(i).ok()) {
            if let Some(cd) = layout.cd_range(i).and_then(|r| package.get(r)) {
                head.extend_from_slice(cd);
            }
        }
    }
    head
}

/// The `package` field of a stored envelope, without copying it.
pub(super) fn envelope_package(envelope: &[u8]) -> Option<&[u8]> {
    let ((_version, package), _): ((u8, &[u8]), _) = postcard::take_from_bytes(envelope).ok()?;
    Some(package)
}

/// Parts one body had at most in schemas 20 to 22 (the `4096` of the part ids).
pub const BODY_PARTS: i64 = 4096;

/// The most bytes one stored body holds: what one request carries.
pub fn max_body_bytes(_conn: &Connection) -> Result<usize, HubStoreError> {
    Ok(wardens_protocol::wire::MAX_BODY_BYTES)
}

/// The first `want` bytes of body `id`'s parts (all with `None`); `Corrupt` (counted) when the
/// parts do not add up to the body's `len`. Only the upgrade to 23 reads parts.
fn body_bytes(
    conn: &Connection,
    id: i64,
    want: Option<i64>,
) -> Result<(Vec<u8>, i64), HubStoreError> {
    let (len, env_len): (i64, i64) = conn
        .prepare_cached("SELECT len, env_len FROM ballot_bodies WHERE id = ?1")?
        .query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?
        .ok_or_else(|| corrupt(id, "missing"))?;
    let want = want.map_or(len, |w| w.min(len));
    let mut stmt = conn.prepare_cached(
        "SELECT bytes FROM ballot_body_parts WHERE id >= ?1 AND id < ?2 ORDER BY id",
    )?;
    let mut rows = stmt.query(params![id * BODY_PARTS, (id + 1) * BODY_PARTS])?;
    let mut out = Vec::with_capacity(usize::try_from(want).unwrap_or(0));
    while (out.len() as i64) < want {
        let Some(r) = rows.next()? else { break };
        out.extend_from_slice(&r.get::<_, Vec<u8>>(0)?);
    }
    let whole = want == len;
    if (out.len() as i64) < want || whole && ((out.len() as i64) > len || rows.next()?.is_some()) {
        return Err(corrupt(id, "parts"));
    }
    out.truncate(usize::try_from(want).unwrap_or(0));
    Ok((out, env_len))
}

/// Body `id` from its parts, decoded (the downgrade to 19).
fn parts_body(conn: &Connection, id: i64) -> Result<BallotEnvelope, HubStoreError> {
    let (mut all, env_len) = body_bytes(conn, id, None)?;
    let proof = all.split_off(usize::try_from(env_len).unwrap_or(0));
    decode_body(id, &all, (!proof.is_empty()).then_some(proof))
}

/// The row at address `(eid, hash)`: its id and whether its proof was purged.
pub fn body_at(
    conn: &Connection,
    eid: &ElectionId,
    hash: &Digest,
) -> Result<Option<(i64, bool)>, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT id, proof_purged FROM ballot_bodies WHERE election_id = ?1 AND body_hash = ?2",
        )?
        .query_row(params![eid.as_slice(), hash.as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?)
}

/// `len` of the body at `(eid, hash)`, if one is stored.
pub fn body_len(
    conn: &Connection,
    eid: &ElectionId,
    hash: &Digest,
) -> Result<Option<u64>, HubStoreError> {
    let len: Option<i64> = conn
        .prepare_cached("SELECT len FROM ballot_bodies WHERE election_id = ?1 AND body_hash = ?2")?
        .query_row(params![eid.as_slice(), hash.as_slice()], |r| r.get(0))
        .optional()?;
    Ok(len.map(|l| u64::try_from(l).unwrap_or(0)))
}

/// Body `id`'s election, address, `len` and `env_len`.
fn body_row(conn: &Connection, id: i64) -> Result<(ElectionId, Digest, u64, u64), HubStoreError> {
    type Row = (Vec<u8>, Option<Vec<u8>>, i64, i64);
    let row: Option<Row> = conn
        .prepare_cached(
            "SELECT election_id, body_hash, len, env_len FROM ballot_bodies WHERE id = ?1",
        )?
        .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .optional()?;
    let (eid, hash, len, env_len) = row.ok_or_else(|| corrupt(id, "missing"))?;
    let eid = ElectionId::try_from(eid.as_slice()).map_err(|_| corrupt(id, "election"))?;
    let hash = hash
        .and_then(|h| Digest::try_from(h.as_slice()).ok())
        .ok_or_else(|| corrupt(id, "body_hash"))?;
    let u = |v: i64| u64::try_from(v).unwrap_or(0);
    Ok((eid, hash, u(len), u(env_len)))
}

/// Body `id` as stored: the envelope bytes and the ballot proof (None when it has none).
pub fn read_body(
    conn: &Connection,
    bodies: &dyn BodyStore,
    id: i64,
) -> Result<(Vec<u8>, Option<Vec<u8>>), HubStoreError> {
    let (eid, hash, len, env_len) = body_row(conn, id)?;
    let mut all = match bodies.read(&eid, &hash) {
        Ok(BodyRead::Present(b)) if b.len() as u64 == len => b,
        Ok(BodyRead::Purged) => return Err(corrupt(id, "proof purged")),
        Ok(_) => return Err(corrupt(id, "body")),
        Err(e) => return Err(HubStoreError::Bodies(e.to_string())),
    };
    let proof = all.split_off(usize::try_from(env_len).unwrap_or(0));
    Ok((all, (!proof.is_empty()).then_some(proof)))
}

/// The envelope bytes of body `id`, without reading its proof.
pub(super) fn read_envelope(
    conn: &Connection,
    bodies: &dyn BodyStore,
    id: i64,
) -> Result<Vec<u8>, HubStoreError> {
    let (eid, hash, _, env_len) = body_row(conn, id)?;
    match bodies.read_envelope(&eid, &hash, env_len) {
        Ok(Some(b)) if b.len() as u64 == env_len => Ok(b),
        Ok(_) => Err(corrupt(id, "envelope")),
        Err(e) => Err(HubStoreError::Bodies(e.to_string())),
    }
}

/// Body `id` decoded, its proof set.
pub(super) fn load_body(
    conn: &Connection,
    bodies: &dyn BodyStore,
    id: i64,
) -> Result<BallotEnvelope, HubStoreError> {
    let (env, proof) = read_body(conn, bodies, id)?;
    decode_body(id, &env, proof)
}

/// Body `id`'s envelope decoded, without its proof.
pub(super) fn load_envelope(
    conn: &Connection,
    bodies: &dyn BodyStore,
    id: i64,
) -> Result<BallotEnvelope, HubStoreError> {
    decode_body(id, &read_envelope(conn, bodies, id)?, None)
}

/// [`load_envelope`] of the package `digest` names, else corrupt: the offer is digest-only, so
/// damaged bytes would reach the hub's sums (SPEC.md "Ingest queue").
pub(super) fn load_envelope_of(
    conn: &Connection,
    bodies: &dyn BodyStore,
    id: i64,
    digest: &Digest,
) -> Result<BallotEnvelope, HubStoreError> {
    let envelope = load_envelope(conn, bodies, id)?;
    if wardens_protocol::package::pkg_digest(&envelope.package) != *digest {
        return Err(corrupt(id, "package digest"));
    }
    Ok(envelope)
}

/// The package bytes of body `id`.
pub(super) fn body_package(
    conn: &Connection,
    bodies: &dyn BodyStore,
    id: i64,
) -> Result<Vec<u8>, HubStoreError> {
    let env = read_envelope(conn, bodies, id)?;
    envelope_package(&env)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| corrupt(id, "package"))
}

/// The address of body `id`.
pub(super) fn body_hash_of(conn: &Connection, id: i64) -> Result<Digest, HubStoreError> {
    Ok(body_row(conn, id)?.1)
}

/// A stored envelope decoded, its proof set from the `proof` column.
pub(super) fn decode_body(
    id: i64,
    envelope: &[u8],
    proof: Option<Vec<u8>>,
) -> Result<BallotEnvelope, HubStoreError> {
    let mut env: BallotEnvelope = decode(envelope).map_err(|_| corrupt(id, "envelope"))?;
    if env.validity_proof.is_some() {
        return Err(corrupt(id, "proof inside the envelope"));
    }
    env.validity_proof = proof;
    Ok(env)
}

fn io(e: std::io::Error) -> HubStoreError {
    HubStoreError::Bodies(e.to_string())
}

/// The row of staged body `s` in the caller's transaction; `None` when its address already has
/// one (the file is then not linked).
pub fn insert_body_row(tx: &Connection, s: &Staged) -> Result<Option<i64>, HubStoreError> {
    let n = tx
        .prepare_cached(
            "INSERT INTO ballot_bodies (election_id, len, env_len, body_hash)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
        )?
        .execute(params![
            s.eid.as_slice(),
            i64::try_from(s.len).unwrap_or(i64::MAX),
            i64::try_from(s.env_len).unwrap_or(i64::MAX),
            s.hash.as_slice()
        ])?;
    Ok((n == 1).then(|| tx.last_insert_rowid()))
}

/// Stores `env` as a new body of `eid` in the caller's transaction, its file written and linked
/// at once (the upgrades and a held package that was never queued); returns its id. A rollback
/// leaves the file with no row, which `--check-bodies` lists.
pub fn insert_body(
    tx: &Connection,
    eid: &[u8],
    env: &BallotEnvelope,
) -> Result<i64, HubStoreError> {
    let eid = ElectionId::try_from(eid).map_err(|_| HubStoreError::Corrupt("election_id"))?;
    let files = FileBodies::of(tx);
    let s = files.stage_envelope_alone(&eid, env)?;
    let row = tx
        .prepare_cached(
            "INSERT INTO ballot_bodies (election_id, len, env_len, body_hash)
             VALUES (?1, ?2, ?3, ?4)",
        )
        .and_then(|mut st| {
            st.execute(params![
                eid.as_slice(),
                i64::try_from(s.len).unwrap_or(i64::MAX),
                i64::try_from(s.env_len).unwrap_or(i64::MAX),
                s.hash.as_slice()
            ])
        });
    let out = row.map_err(HubStoreError::from).and_then(|_| {
        let id = tx.last_insert_rowid();
        let dir = files.link(&s).map_err(io)?;
        crate::bodies::sync_dir(&dir).map_err(io)?;
        Ok(id)
    });
    let _ = std::fs::remove_file(&s.tmp);
    out
}

/// Notes every logged body on the writer's connection, so the unlogged set loses it after the
/// commit ([`after_job`]); rolled back with its transaction.
pub const BODY_LOGGED_TEMP: &str = r#"
CREATE TEMP TABLE IF NOT EXISTS body_logged (election_id BLOB, body_hash BLOB);
CREATE TEMP TRIGGER IF NOT EXISTS body_logged_on_log AFTER INSERT ON log_packages
WHEN NEW.body_id IS NOT NULL
BEGIN
    INSERT INTO body_logged SELECT election_id, body_hash FROM ballot_bodies WHERE id = NEW.body_id;
END;
"#;

/// After every writer job, before the writer takes the next: the bodies logged leave the
/// unlogged set, and one chunk of `body_unlinks` is drained, so a terminal state's many entries
/// never hold the writer for long. Returns whether entries are left.
pub fn after_job(conn: &mut Connection, files: &FileBodies) -> Result<bool, HubStoreError> {
    let logged: Vec<(Vec<u8>, Vec<u8>)> = conn
        .prepare_cached("SELECT election_id, body_hash FROM temp.body_logged")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    if !logged.is_empty() {
        conn.execute("DELETE FROM temp.body_logged", [])?;
        for (e, h) in logged {
            if let (Ok(e), Ok(h)) = (
                ElectionId::try_from(e.as_slice()),
                Digest::try_from(h.as_slice()),
            ) {
                files.remove_unlogged(&e, &h);
            }
        }
    }
    drain_unlinks_chunk(conn, files)?;
    Ok(conn
        .prepare_cached("SELECT 1 FROM body_unlinks LIMIT 1")?
        .exists([])?)
}

/// Entries of `body_unlinks` one drain takes at most.
pub const UNLINK_CHUNK: i64 = 4096;

/// Drains all of `body_unlinks` ([`drain_unlinks_chunk`] until it is empty). Returns the entries
/// drained.
pub fn drain_unlinks(conn: &mut Connection, files: &FileBodies) -> Result<usize, HubStoreError> {
    let mut total = 0;
    loop {
        let n = drain_unlinks_chunk(conn, files)?;
        if n == 0 {
            return Ok(total);
        }
        total += n;
    }
}

/// Unlinks each address of one chunk of `body_unlinks` unless a row holds it again (a purged
/// row keeps its `.env`), fsyncs the directories, then deletes the entries and drops the bodies
/// from the unlogged set. Returns the entries drained.
pub fn drain_unlinks_chunk(
    conn: &mut Connection,
    files: &FileBodies,
) -> Result<usize, HubStoreError> {
    {
        let entries: Vec<(Vec<u8>, Vec<u8>)> = conn
            .prepare_cached("SELECT election_id, body_hash FROM body_unlinks LIMIT ?1")?
            .query_map([UNLINK_CHUNK], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        if entries.is_empty() {
            return Ok(0);
        }
        let mut dirs = BTreeSet::new();
        let mut gone = Vec::new();
        for (e, h) in &entries {
            let (Ok(eid), Ok(hash)) = (
                ElectionId::try_from(e.as_slice()),
                Digest::try_from(h.as_slice()),
            ) else {
                continue;
            };
            match body_at(conn, &eid, &hash)? {
                None => {
                    dirs.insert(files.unlink(&eid, &hash, true).map_err(io)?);
                    gone.push((eid, hash));
                }
                Some((_, true)) => {
                    dirs.insert(files.unlink(&eid, &hash, false).map_err(io)?);
                }
                Some((_, false)) => {}
            }
        }
        dirs.retain(|d| d.is_dir());
        crate::bodies::sync_dirs(&dirs).map_err(io)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut del = tx.prepare_cached(
                "DELETE FROM body_unlinks WHERE election_id = ?1 AND body_hash = ?2",
            )?;
            for (e, h) in &entries {
                del.execute(params![e, h])?;
            }
        }
        tx.commit()?;
        for (eid, hash) in gone {
            files.remove_unlogged(&eid, &hash);
        }
        Ok(entries.len())
    }
}

/// `(election, address)` of every body a queue or quarantine row references: the unlogged set.
pub fn unlogged_bodies(conn: &Connection) -> Result<Vec<(ElectionId, Digest)>, HubStoreError> {
    let mut stmt = conn.prepare(
        "SELECT b.election_id, b.body_hash FROM ballot_bodies b
         WHERE b.body_hash IS NOT NULL
           AND (EXISTS (SELECT 1 FROM ingest_queue q WHERE q.body_id = b.id)
               OR EXISTS (SELECT 1 FROM quarantine h WHERE h.body_id = b.id))",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (e, h) = r?;
        out.push((super::d32(e)?, super::d32(h)?));
    }
    Ok(out)
}

/// The start-up check of the queued and held rows: a row whose body file is missing or not its
/// `len` long is reported at `error`, counted, and refused `CustodyRefused` (a queued row leaves
/// the queue, a held one is dropped). Returns how many.
pub fn refuse_missing_bodies(
    conn: &mut Connection,
    files: &FileBodies,
    now_ms: i64,
) -> Result<usize, HubStoreError> {
    type Row = (String, Vec<u8>, Vec<u8>, i64, Vec<u8>, i64);
    let rows: Vec<Row> = conn
        .prepare(
            "SELECT 'queue', q.election_id, q.pkg_digest, q.seq, b.body_hash, b.len
             FROM ingest_queue q JOIN ballot_bodies b ON b.id = q.body_id
             UNION ALL
             SELECT 'held', h.election_id, h.pkg_digest, 0, b.body_hash, b.len
             FROM quarantine h JOIN ballot_bodies b ON b.id = h.body_id WHERE h.state = 'held'",
        )?
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<Result<_, _>>()?;
    let mut bad = Vec::new();
    for (table, e, d, seq, h, len) in rows {
        let (eid, digest, hash) = (super::d32(e)?, super::d32(d)?, super::d32(h)?);
        let size = std::fs::metadata(files.address(&eid, &hash))
            .map(|m| m.len())
            .ok();
        if size != u64::try_from(len).ok() {
            BODY_CORRUPT.fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                election = %wardens_protocol::wire::hex32(&eid),
                package = %wardens_protocol::wire::hex32(&digest),
                ?size,
                len,
                "ballot body file missing or of another length: refused"
            );
            bad.push((table == "queue", eid, digest, seq));
        }
    }
    if bad.is_empty() {
        return Ok(0);
    }
    let error = wardens_protocol::wire::AdmissionError::CustodyRefused;
    super::erasing(conn, |tx| {
        for (queued, eid, digest, seq) in &bad {
            if *queued {
                super::refuse_in(tx, eid, u64::try_from(*seq).unwrap_or(0), error, now_ms)?;
            } else {
                tx.prepare_cached(
                    "UPDATE quarantine SET state = 'dropped', package = X'', proof = X'',
                         voter_pk = X'', voter_sig = X'', csp_sig = NULL, body_id = NULL,
                         head = NULL, pkg_len = NULL
                     WHERE election_id = ?1 AND pkg_digest = ?2 AND state = 'held'",
                )?
                .execute(params![eid.as_slice(), digest.as_slice()])?;
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO ingest_refused (election_id, pkg_digest, code, at)
                     VALUES (?1, ?2, ?3, ?4)",
                )?
                .execute(params![
                    eid.as_slice(),
                    digest.as_slice(),
                    wardens_protocol::wire::encode(&error)?,
                    now_ms
                ])?;
            }
        }
        Ok(())
    })?;
    drain_unlinks(conn, files)?;
    Ok(bad.len())
}

/// The full comparison of the body directory and `ballot_bodies`, of `election` or of all:
/// every unpurged file hashed against its `body_hash` and `len`, every envelope file's length
/// against `env_len`, files with no row and rows with no file. `stop` ends it early; a `live`
/// check (hub running) reads a mismatch again and skips one the writer is still settling.
pub fn check_files(
    conn: &Connection,
    files: &FileBodies,
    election: Option<&ElectionId>,
    live: bool,
    stop: &dyn Fn() -> bool,
) -> Result<Vec<String>, HubStoreError> {
    check_files_with(conn, files, election, live, stop, &mut Pace::new(0), false)
}

/// Paces a check's reads to `rate` bytes a second; 0 does not pace.
pub struct Pace {
    rate: u64,
    start: std::time::Instant,
    bytes: u64,
}

impl Pace {
    pub fn new(rate: u64) -> Pace {
        Pace {
            rate,
            start: std::time::Instant::now(),
            bytes: 0,
        }
    }

    /// Notes `n` bytes read and sleeps until they are due at the rate.
    fn take(&mut self, n: u64) {
        if self.rate == 0 {
            return;
        }
        self.bytes = self.bytes.saturating_add(n);
        let due = std::time::Duration::from_secs_f64(self.bytes as f64 / self.rate as f64);
        if let Some(left) = due.checked_sub(self.start.elapsed()) {
            std::thread::sleep(left);
        }
    }
}

/// The hub's background check (SPEC.md "Ingest queue", Storage): [`check_files`] of every
/// election in turn, non-terminal ones first, then terminal ones, then body directories of no
/// election, reads paced at `rate`. Returns each election's problems, in check order.
pub fn check_paced(
    conn: &Connection,
    files: &FileBodies,
    rate: u64,
    stop: &dyn Fn() -> bool,
) -> Result<Vec<(ElectionId, Vec<String>)>, HubStoreError> {
    let sql = format!(
        "SELECT election_id, state NOT IN {l} FROM elections
         ORDER BY state NOT IN {l}, created_at, election_id",
        l = super::LIVE_STATES
    );
    let mut order = Vec::new();
    let mut stmt = conn.prepare(&sql)?;
    for r in stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, bool>(1)?)))? {
        let (e, terminal) = r?;
        order.push((super::d32(e)?, terminal));
    }
    let known: std::collections::HashSet<ElectionId> = order.iter().map(|(e, _)| *e).collect();
    for e in files.election_ids().map_err(io)? {
        if !known.contains(&e) {
            order.push((e, true));
        }
    }
    let mut pace = Pace::new(rate);
    let mut out = Vec::new();
    for (eid, terminal) in order {
        if stop() {
            break;
        }
        let found = check_files_with(conn, files, Some(&eid), true, stop, &mut pace, terminal)?;
        out.push((eid, found));
    }
    Ok(out)
}

fn check_files_with(
    conn: &Connection,
    files: &FileBodies,
    election: Option<&ElectionId>,
    live: bool,
    stop: &dyn Fn() -> bool,
    pace: &mut Pace,
    drop_cache: bool,
) -> Result<Vec<String>, HubStoreError> {
    let mut out = Vec::new();
    let hex = wardens_protocol::wire::hex32;
    type Row = (i64, Vec<u8>, Vec<u8>, i64, i64, bool);
    let mut rows: std::collections::HashMap<(ElectionId, Digest), (i64, u64, u64, bool)> =
        Default::default();
    {
        let mut stmt = conn.prepare(
            "SELECT id, election_id, body_hash, len, env_len, proof_purged FROM ballot_bodies
             WHERE body_hash IS NOT NULL AND (?1 OR election_id = ?2)",
        )?;
        let e = election.map_or_else(Vec::new, |e| e.to_vec());
        let it = stmt.query_map(params![election.is_none(), e], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?;
        for r in it {
            let (id, e, h, len, env_len, purged): Row = r?;
            let u = |v: i64| u64::try_from(v).unwrap_or(0);
            rows.insert(
                (super::d32(e)?, super::d32(h)?),
                (id, u(len), u(env_len), purged),
            );
        }
    }
    let mut seen: std::collections::HashSet<(ElectionId, Digest, bool)> = Default::default();
    for f in files.files(election).map_err(io)? {
        if stop() {
            return Ok(out);
        }
        let Some(hash) = f.hash else {
            out.push(format!("{}: not a body file", f.path.display()));
            continue;
        };
        seen.insert((f.eid, hash, f.env));
        let Some(&(id, len, env_len, purged)) = rows.get(&(f.eid, hash)) else {
            if !live || !settling(conn, files, &f.eid, &hash, &f.path)? {
                out.push(format!("{}: no body row", f.path.display()));
            }
            continue;
        };
        if f.env {
            if f.size != env_len {
                out.push(format!(
                    "body {id} ({}): envelope file of {} bytes, {env_len} expected",
                    hex(&hash),
                    f.size
                ));
            }
        } else if purged {
            if live && (files.is_linking(&f.eid, &hash) || !f.path.exists()) {
                continue;
            }
            out.push(format!(
                "body {id} ({}): purged, body file still there",
                hex(&hash)
            ));
        } else {
            let bytes = read_once(&f.path, drop_cache).map_err(io)?;
            pace.take(bytes.len() as u64);
            if bytes.len() as u64 != len || body::body_hash(&bytes) != hash {
                out.push(format!(
                    "body {id} ({}): file does not hash to its address or is not {len} bytes",
                    hex(&hash)
                ));
            }
        }
    }
    for ((eid, hash), (id, _, _, purged)) in &rows {
        let path = if *purged {
            files.env_path(eid, hash)
        } else {
            files.address(eid, hash)
        };
        let gone_or_back = || -> Result<bool, HubStoreError> {
            Ok(path.exists() || body_at(conn, eid, hash)?.is_none())
        };
        if !seen.contains(&(*eid, *hash, *purged)) && !(live && gone_or_back()?) {
            let what = if *purged { "envelope file" } else { "file" };
            out.push(format!("body {id} ({}): no {what}", hex(hash)));
        }
    }
    Ok(out)
}

/// Reads a file; with `drop_cache`, asks the kernel to drop its pages after, so a check of a
/// cold archive does not evict what the hub serves.
fn read_once(path: &std::path::Path, drop_cache: bool) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)?;
    if drop_cache {
        let _ = rustix::fs::fadvise(&f, 0, None, rustix::fs::Advice::DontNeed);
    }
    Ok(bytes)
}

/// True while a file with no row in the check's snapshot is one the hub is settling: its enqueue
/// group is in progress, its row exists now, or the file is under a minute old.
fn settling(
    conn: &Connection,
    files: &FileBodies,
    eid: &ElectionId,
    hash: &Digest,
    path: &std::path::Path,
) -> Result<bool, HubStoreError> {
    // The group first: once it is cleared the row, or no file, is there.
    if files.is_linking(eid, hash) || body_at(conn, eid, hash)?.is_some() {
        return Ok(true);
    }
    let age = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok());
    Ok(age.is_none_or(|a| a < std::time::Duration::from_secs(60)))
}

/// Where a package to log or hold takes its body from: `(body_id, head, pkg_len)`.
pub type BodyRef = (i64, Vec<u8>, i64);

/// The body reference of `digest`'s queue row, if it is queued.
pub(super) fn queued_ref(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<BodyRef>, HubStoreError> {
    Ok(tx
        .prepare_cached(
            "SELECT body_id, head, pkg_len FROM ingest_queue WHERE election_id = ?1 AND pkg_digest = ?2",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?)
}

/// The body reference of `digest`'s held quarantine row, if it is held in a body.
pub(super) fn held_ref(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    digest: &Digest,
) -> Result<Option<BodyRef>, HubStoreError> {
    Ok(tx
        .prepare_cached(
            "SELECT body_id, head, pkg_len FROM quarantine WHERE election_id = ?1
             AND pkg_digest = ?2 AND state = 'held' AND body_id IS NOT NULL",
        )?
        .query_row(params![eid.as_slice(), digest.as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?)
}

/// Bodies referenced by other than exactly one queue, log or quarantine row, references to no
/// body, and ciphertext rows of no body: empty on a sound store.
pub fn body_violations(conn: &Connection) -> Result<Vec<String>, HubStoreError> {
    let mut out = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT b.id, (SELECT count(*) FROM ingest_queue WHERE body_id = b.id)
             + (SELECT count(*) FROM log_packages WHERE body_id = b.id)
             + (SELECT count(*) FROM quarantine WHERE body_id = b.id) AS refs
         FROM ballot_bodies b WHERE refs != 1",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
    for r in rows {
        let (id, refs) = r?;
        out.push(format!("body {id}: {refs} references"));
    }
    // A ciphertext row outlives its body only if a cascade was lost.
    let mut stmt = conn.prepare(
        "SELECT DISTINCT body_id FROM cts WHERE body_id IS NOT NULL
         AND body_id NOT IN (SELECT id FROM ballot_bodies)",
    )?;
    for r in stmt.query_map([], |r| r.get::<_, i64>(0))? {
        out.push(format!("cts: body {} missing", r?));
    }
    for table in ["ingest_queue", "log_packages", "quarantine"] {
        let mut stmt = conn.prepare(&format!(
            "SELECT t.body_id FROM {table} t LEFT JOIN ballot_bodies b ON b.id = t.body_id
             WHERE t.body_id IS NOT NULL AND b.id IS NULL"
        ))?;
        let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
        for r in rows {
            out.push(format!("{table}: body {} missing", r?));
        }
    }
    Ok(out)
}

/// Schema 19 to 20, step 1, inside `open`'s transaction: the old queue becomes
/// `ingest_queue_v19` (its counts rebuilt as its rows move), the old `cts` `cts_v19`, and the
/// new objects are created.
pub(super) fn migrate_19_to_20(tx: &rusqlite::Transaction<'_>) -> Result<(), HubStoreError> {
    tx.execute_batch(QUEUE_19_OBJECTS)?;
    tx.execute_batch(
        "ALTER TABLE ingest_queue RENAME TO ingest_queue_v19;
         UPDATE elections SET queued_rows = 0, queued_bytes = 0;",
    )?;
    tx.execute_batch(HUB_SCHEMA_20)?;
    tx.execute_batch(LOG_FORM_FIXED)?;
    tx.execute_batch("DROP TRIGGER quarantine_final")?;
    tx.execute_batch(QUARANTINE_FINAL_20)?;
    tx.execute_batch(QUEUE_20)?;
    tx.execute_batch(QUEUE_OPEN_ONLY)?;
    tx.execute_batch(CTS_TRIGGERS)?;
    tx.execute_batch("ALTER TABLE cts RENAME TO cts_v19")?;
    tx.execute_batch(CTS_20)?;
    Ok(())
}

fn has_table(conn: &Connection, name: &str) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1")?
        .exists([name])?)
}

/// What step 2 of the upgrade still has to move: `(queue rows, held rows, bytes)`.
pub fn pending_moves(conn: &Connection) -> Result<(u64, u64, u64), HubStoreError> {
    let u = |v: i64| u64::try_from(v).unwrap_or(0);
    let queue: (i64, i64) = if has_table(conn, "ingest_queue_v19")? {
        conn.query_row(
            "SELECT count(*), coalesce(sum(length(package) + length(voter_pk) + length(voter_sig)
                 + coalesce(length(csp_sig), 0) + coalesce(length(proof), 0)), 0)
             FROM ingest_queue_v19",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?
    } else {
        (0, 0)
    };
    let held: (i64, i64) = conn.query_row(
        &format!(
            "SELECT count(*), coalesce(sum({HELD_LEN}), 0) FROM quarantine WHERE {HELD_INLINE}"
        ),
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((u(queue.0), u(held.0), u(queue.1).saturating_add(u(held.1))))
}

const HELD_INLINE: &str = "state = 'held' AND body_id IS NULL AND length(package) > 0";
const HELD_LEN: &str = "length(package) + length(voter_pk) + length(voter_sig)
    + coalesce(length(csp_sig), 0) + length(proof)";

/// ν of a stored package: its ciphertext rows.
fn nu_of(
    tx: &rusqlite::Transaction<'_>,
    eid: &[u8],
    digest: &[u8],
) -> Result<usize, HubStoreError> {
    let n: i64 = tx
        .prepare_cached(&format!(
            "SELECT count(*) FROM {} WHERE election_id = ?1 AND pkg_digest = ?2",
            legacy_table(tx)?
        ))?
        .query_row(params![eid, digest], |r| r.get(0))?;
    Ok(usize::try_from(n).unwrap_or(0))
}

/// Where ciphertexts without a body are: `cts_v19` during the upgrade, then `cts` rows with no
/// body (an inline held row written after the upgrade, by hand or by a test, moves later).
fn legacy_table(tx: &rusqlite::Transaction<'_>) -> Result<&'static str, HubStoreError> {
    Ok(if has_table(tx, "cts_v19")? {
        "cts_v19"
    } else {
        "(SELECT * FROM cts WHERE body_id IS NULL)"
    })
}

/// Moves package `digest`'s ciphertexts from `cts_v19` to `cts`, under `body` (None: logged
/// before schema 20, found by digest).
fn move_cts(
    tx: &rusqlite::Transaction<'_>,
    eid: &[u8],
    digest: &[u8],
    body: Option<i64>,
) -> Result<u64, HubStoreError> {
    if !has_table(tx, "cts_v19")? {
        let n = tx
            .prepare_cached(
                "UPDATE cts SET body_id = ?3
                 WHERE body_id IS NULL AND election_id = ?1 AND pkg_digest = ?2",
            )?
            .execute(params![eid, digest, body])?;
        return Ok(n as u64);
    }
    let n = tx
        .prepare_cached(
            "INSERT INTO cts (election_id, pkg_digest, idx, ct, body_id)
         SELECT election_id, pkg_digest, idx, ct, ?3 FROM cts_v19
         WHERE election_id = ?1 AND pkg_digest = ?2 ORDER BY idx",
        )?
        .execute(params![eid, digest, body])?;
    tx.prepare_cached("DELETE FROM cts_v19 WHERE election_id = ?1 AND pkg_digest = ?2")?
        .execute(params![eid, digest])?;
    Ok(n as u64)
}

/// Step 2 of the upgrade to 20, resumable: old queue rows, then inline held packages, move into
/// bodies `chunk` bytes a transaction, a WAL checkpoint after each, at most `max_chunks`
/// transactions. Returns whether nothing is left to move.
pub fn move_into_bodies(
    conn: &mut Connection,
    chunk: u64,
    max_chunks: Option<usize>,
) -> Result<bool, HubStoreError> {
    move_reporting(conn, chunk, max_chunks, &Default::default())
}

/// [`move_into_bodies`], reporting the rows moved to `progress`.
pub(super) fn move_reporting(
    conn: &mut Connection,
    chunk: u64,
    max_chunks: Option<usize>,
    progress: &crate::startup::Progress,
) -> Result<bool, HubStoreError> {
    // The old ciphertext rows are private: the pages they leave are zeroed.
    conn.pragma_update(None, "secure_delete", "ON")?;
    let out = move_chunks(conn, chunk, max_chunks, progress);
    conn.pragma_update(None, "secure_delete", "OFF")?;
    out
}

fn move_chunks(
    conn: &mut Connection,
    chunk: u64,
    max_chunks: Option<usize>,
    progress: &crate::startup::Progress,
) -> Result<bool, HubStoreError> {
    let mut done_chunks = 0usize;
    // Counted once: each round below only asks whether a source has a row left.
    let (queue_rows, held_rows, bytes) = pending_moves(conn)?;
    let to_move = queue_rows + held_rows + legacy_cts(conn)?;
    if to_move > 0 {
        progress.step(
            crate::startup::Phase::Migrating,
            "schema 20: moving envelopes and ciphertexts into bodies",
            Some(to_move),
        );
    }
    let mut moved_so_far = 0u64;
    loop {
        let queue = any_row(conn, "ingest_queue_v19", "1")?;
        let held = any_row(conn, "quarantine", HELD_INLINE)?;
        let legacy = any_row(conn, "cts_v19", "1")?;
        if !queue && !held && !legacy {
            for t in ["ingest_queue_v19", "cts_v19"] {
                if has_table(conn, t)? {
                    conn.execute_batch(&format!("DROP TABLE {t}"))?;
                }
            }
            return Ok(true);
        }
        if max_chunks.is_some_and(|m| done_chunks >= m) {
            return Ok(false);
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let moved = if queue {
            move_queue_chunk(&tx, chunk)?
        } else if held {
            move_held_chunk(&tx, chunk)?
        } else {
            move_legacy_cts_chunk(&tx, chunk)?
        };
        tx.commit()?;
        done_chunks += 1;
        moved_so_far += moved;
        progress.done(moved_so_far);
        tracing::info!(
            moved,
            moved_so_far,
            to_move,
            bytes,
            "schema 20: queued and held envelopes and logged ciphertext rows moved (of `to_move`)"
        );
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    }
}

/// True if `table` exists and has a row matching `cond`.
fn any_row(conn: &Connection, table: &str, cond: &str) -> Result<bool, HubStoreError> {
    if !has_table(conn, table)? {
        return Ok(false);
    }
    Ok(conn
        .prepare(&format!("SELECT 1 FROM {table} WHERE {cond} LIMIT 1"))?
        .exists([])?)
}

/// Rows of `cts_v19` left: the ciphertexts of packages logged before schema 20.
fn legacy_cts(conn: &Connection) -> Result<u64, HubStoreError> {
    if !has_table(conn, "cts_v19")? {
        return Ok(0);
    }
    let n: i64 = conn.query_row("SELECT count(*) FROM cts_v19", [], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Moves up to `chunk` bytes of `cts_v19` rows to `cts` with no body; those of an election no
/// longer live are deleted (the terminal deletion of an earlier run did not finish).
fn move_legacy_cts_chunk(tx: &rusqlite::Transaction<'_>, chunk: u64) -> Result<u64, HubStoreError> {
    tx.execute_batch(
        "DELETE FROM cts_v19 WHERE election_id NOT IN (SELECT election_id FROM elections
             WHERE state IN ('key_ceremony', 'ready', 'closing', 'tallying'))",
    )?;
    let rows = i64::try_from(chunk / 1088).unwrap_or(i64::MAX).max(1);
    let keys: Vec<(Vec<u8>, Vec<u8>)> = tx
        .prepare("SELECT DISTINCT election_id, pkg_digest FROM cts_v19 LIMIT ?1")?
        .query_map([rows / 16 + 1], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut moved = 0u64;
    for (eid, d) in &keys {
        moved += move_cts(tx, eid, d, None)?;
    }
    Ok(moved)
}

/// Moves the oldest rows of `ingest_queue_v19`, up to `chunk` bytes (at least one row), with
/// `ingest_queue_open_only` lifted: a row may belong to an election in its close drain.
fn move_queue_chunk(tx: &rusqlite::Transaction<'_>, chunk: u64) -> Result<u64, HubStoreError> {
    tx.execute_batch("DROP TRIGGER ingest_queue_open_only")?;
    let moved = move_queue_rows(tx, chunk)?;
    tx.execute_batch(QUEUE_OPEN_ONLY)?;
    Ok(moved)
}

fn move_queue_rows(tx: &rusqlite::Transaction<'_>, chunk: u64) -> Result<u64, HubStoreError> {
    type Old = (
        Vec<u8>,
        i64,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        i64,
        i64,
        i64,
        String,
        Option<i64>,
    );
    let mut stmt = tx.prepare(
        "SELECT election_id, seq, pkg_digest, voter_id, nonce, cast_at, received_at, bytes, state,
             batch_pos, package, voter_pk, voter_sig, csp_sig, proof
         FROM ingest_queue_v19 ORDER BY election_id, seq LIMIT 4096",
    )?;
    let mut rows = stmt.query([])?;
    let (mut moved, mut total) = (0u64, 0u64);
    while let Some(r) = rows.next()? {
        let old: Old = (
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
        );
        let env = BallotEnvelope {
            version: ENVELOPE_VERSION,
            package: r.get(10)?,
            voter_pk: r.get(11)?,
            voter_sig: r.get(12)?,
            csp_sig: r.get(13)?,
            validity_proof: r.get(14)?,
        };
        let size = wardens_protocol::wire::envelope_bytes(&env) as u64
            + env.validity_proof.as_ref().map_or(0, |p| p.len() as u64);
        if moved > 0 && total.saturating_add(size) > chunk {
            break;
        }
        total = total.saturating_add(size);
        let (eid, seq, digest) = (&old.0, old.1, &old.2);
        let head = head_of(&env.package, nu_of(tx, eid, digest)?);
        let body = insert_body(tx, eid, &env)?;
        move_cts(tx, eid, digest, Some(body))?;
        tx.prepare_cached(
            "INSERT INTO ingest_queue (election_id, seq, pkg_digest, voter_id, nonce, cast_at,
                 received_at, bytes, state, batch_pos, body_id, head, pkg_len)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?
        .execute(params![
            eid,
            seq,
            digest,
            old.3,
            old.4,
            old.5,
            old.6,
            old.7,
            old.8,
            old.9,
            body,
            head,
            env.package.len() as i64
        ])?;
        tx.prepare_cached("DELETE FROM ingest_queue_v19 WHERE election_id = ?1 AND seq = ?2")?
            .execute(params![eid, seq])?;
        moved += 1;
    }
    Ok(moved)
}

/// Moves inline held packages into bodies, up to `chunk` bytes (at least one row). The
/// `quarantine_final` trigger, which forbids any change of a held row's storage, is lifted for
/// this transaction only.
fn move_held_chunk(tx: &rusqlite::Transaction<'_>, chunk: u64) -> Result<u64, HubStoreError> {
    tx.execute_batch("DROP TRIGGER quarantine_final")?;
    let mut stmt = tx.prepare(&format!(
        "SELECT election_id, pkg_digest, package, voter_pk, voter_sig, csp_sig, proof
         FROM quarantine WHERE {HELD_INLINE} LIMIT 4096"
    ))?;
    let mut rows = stmt.query([])?;
    let (mut moved, mut total) = (0u64, 0u64);
    while let Some(r) = rows.next()? {
        let (eid, digest): (Vec<u8>, Vec<u8>) = (r.get(0)?, r.get(1)?);
        let env = BallotEnvelope {
            version: ENVELOPE_VERSION,
            package: r.get(2)?,
            voter_pk: r.get(3)?,
            voter_sig: r.get(4)?,
            csp_sig: r.get(5)?,
            validity_proof: Some(r.get(6)?),
        };
        let size = wardens_protocol::wire::envelope_bytes(&env) as u64;
        if moved > 0 && total.saturating_add(size) > chunk {
            break;
        }
        total = total.saturating_add(size);
        let head = head_of(&env.package, nu_of(tx, &eid, &digest)?);
        let body = insert_body(tx, &eid, &env)?;
        move_cts(tx, &eid, &digest, Some(body))?;
        tx.prepare_cached(
            "UPDATE quarantine SET body_id = ?3, head = ?4, pkg_len = ?5, package = X'',
                 proof = X'', voter_pk = X'', voter_sig = X'', csp_sig = NULL
             WHERE election_id = ?1 AND pkg_digest = ?2",
        )?
        .execute(params![eid, digest, body, head, env.package.len() as i64])?;
        moved += 1;
    }
    drop(rows);
    drop(stmt);
    tx.execute_batch(QUARANTINE_FINAL_20)?;
    Ok(moved)
}

/// The schema 19 queue, recreated by [`downgrade_to_19`] exactly as schema 18 created it.
const QUEUE_19: &str = r#"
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

/// The `quarantine_final` trigger of schemas 16 to 19.
const QUARANTINE_FINAL_19: &str = r#"
CREATE TRIGGER IF NOT EXISTS quarantine_final BEFORE UPDATE ON quarantine
WHEN OLD.state != 'held' OR NEW.offered < OLD.offered
    OR (NEW.state = 'held' AND (NEW.package IS NOT OLD.package OR NEW.proof IS NOT OLD.proof
        OR NEW.voter_pk IS NOT OLD.voter_pk OR NEW.voter_sig IS NOT OLD.voter_sig
        OR NEW.csp_sig IS NOT OLD.csp_sig))
    OR (NEW.state = 'rejected' AND NEW.package IS NOT OLD.package)
BEGIN SELECT RAISE(ABORT, 'only a held package changes state'); END;
"#;

/// Elections that are not terminal and hold a queued, held or logged ballot: a downgrade
/// would need their queue back in the old form, so it waits for them (SPEC.md "Secrets and
/// backups": roll forward).
fn downgrade_blockers(conn: &Connection) -> Result<i64, HubStoreError> {
    Ok(conn.query_row(
        "SELECT count(*) FROM elections e WHERE state NOT IN ('finished',
             'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent')
         AND (EXISTS (SELECT 1 FROM ingest_queue q WHERE q.election_id = e.election_id)
             OR EXISTS (SELECT 1 FROM quarantine h WHERE h.election_id = e.election_id)
             OR EXISTS (SELECT 1 FROM log_packages p WHERE p.election_id = e.election_id))",
        [],
        |r| r.get(0),
    )?)
}

/// `wardens-hub --downgrade-schema 19`: refused while a live election holds a ballot or a row
/// is queued; else every body goes back inline, `chunk` bytes a transaction (resumable), and the
/// last transaction drops the schema 20 objects and recreates the old queue.
pub fn downgrade_to_19(path: &std::path::Path, chunk: u64) -> Result<(), HubStoreError> {
    let _lock = super::lock_data_dir(path.parent().unwrap_or(std::path::Path::new(".")))?;
    let mut conn = Connection::open(path)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 20 {
        return Err(HubStoreError::Schema(format!(
            "version {version}: only a version 20 file goes back to 19"
        )));
    }
    if has_table(&conn, "ingest_queue_v19")? {
        return Err(HubStoreError::Schema(
            "the upgrade to 20 has not finished: start this build once first".into(),
        ));
    }
    let live = downgrade_blockers(&conn)?;
    let queued: i64 = conn.query_row(
        "SELECT (SELECT count(*) FROM ingest_queue) + (SELECT count(*) FROM cts)",
        [],
        |r| r.get(0),
    )?;
    if live > 0 || queued > 0 {
        return Err(HubStoreError::Schema(format!(
            "{live} live elections hold ballots and {queued} envelopes are queued: \
             schema 20 cannot go back until they end (roll forward instead)"
        )));
    }
    while inline_chunk(&mut conn, chunk)? > 0 {
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(CTS_TRIGGERS)?;
    tx.execute_batch("DROP TABLE cts")?;
    tx.execute_batch(
        "DROP TRIGGER ingest_queue_body_freed;
         DROP TRIGGER ingest_queue_open_only;
         DROP TRIGGER ingest_queue_gone_when_terminal;
         DROP TRIGGER ingest_queue_written_once;
         DROP TRIGGER ingest_queue_counted;
         DROP TRIGGER ingest_queue_uncounted;
         DROP TABLE ingest_queue;
         DROP TRIGGER quarantine_body_freed;
         DROP TRIGGER quarantine_body_dropped;
         DROP TRIGGER quarantine_one_form;
         DROP TRIGGER quarantine_final;
         DROP TRIGGER log_packages_one_form;
         DROP TRIGGER log_packages_form_fixed;
         DROP INDEX log_packages_by_body;
         DROP INDEX quarantine_by_body;
         ALTER TABLE log_packages DROP COLUMN body_id;
         ALTER TABLE log_packages DROP COLUMN head;
         ALTER TABLE log_packages DROP COLUMN pkg_len;
         ALTER TABLE quarantine DROP COLUMN body_id;
         ALTER TABLE quarantine DROP COLUMN head;
         ALTER TABLE quarantine DROP COLUMN pkg_len;
         DROP TRIGGER ballot_bodies_counted;
         DROP TRIGGER ballot_bodies_uncounted;
         DROP TRIGGER ballot_bodies_written_once;
         DROP TRIGGER ballot_body_parts_gone;
         DROP TRIGGER ballot_body_parts_written_once;
         DROP TABLE ballot_body_parts;
         DROP TABLE ballot_bodies;
         ALTER TABLE elections DROP COLUMN body_rows;
         ALTER TABLE elections DROP COLUMN body_bytes;",
    )?;
    tx.execute_batch(QUEUE_19)?;
    tx.execute_batch(QUARANTINE_FINAL_19)?;
    tx.execute_batch(CTS_19)?;
    tx.pragma_update(None, "user_version", 19)?;
    tx.commit()?;
    Ok(())
}

/// One downgrade transaction: logged and quarantined packages of up to `chunk` bytes of bodies
/// go back inline (log: `bytes`, `log_voters`, `log_proofs`). Returns how many moved.
fn inline_chunk(conn: &mut Connection, chunk: u64) -> Result<u64, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch("DROP TRIGGER log_packages_form_fixed; DROP TRIGGER quarantine_final;")?;
    let (mut moved, mut total) = (0u64, 0u64);
    {
        let mut stmt = tx.prepare(
            "SELECT p.election_id, p.batch_no, p.position, b.id, b.len
             FROM log_packages p JOIN ballot_bodies b ON b.id = p.body_id LIMIT 4096",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let len: i64 = r.get(4)?;
            if moved > 0 && total.saturating_add(len as u64) > chunk {
                break;
            }
            total = total.saturating_add(len as u64);
            let (eid, n, pos, id): (Vec<u8>, i64, i64, i64) =
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?);
            let env = parts_body(&tx, id)?;
            tx.prepare_cached(
                "UPDATE log_packages SET bytes = ?4, body_id = NULL, head = NULL, pkg_len = NULL
                 WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3",
            )?
            .execute(params![eid, n, pos, env.package])?;
            tx.prepare_cached(
                "INSERT INTO log_voters (election_id, batch_no, position, voter_pk, voter_sig,
                     csp_sig) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?
            .execute(params![
                eid,
                n,
                pos,
                env.voter_pk,
                env.voter_sig,
                env.csp_sig
            ])?;
            if let Some(p) = &env.validity_proof {
                tx.prepare_cached(
                    "INSERT INTO log_proofs (election_id, batch_no, position, proof)
                     VALUES (?1, ?2, ?3, ?4)",
                )?
                .execute(params![eid, n, pos, p])?;
            }
            tx.prepare_cached("DELETE FROM ballot_bodies WHERE id = ?1")?
                .execute([id])?;
            moved += 1;
        }
    }
    {
        let mut stmt = tx.prepare(
            "SELECT h.election_id, h.pkg_digest, b.id, b.len
             FROM quarantine h JOIN ballot_bodies b ON b.id = h.body_id LIMIT 4096",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let len: i64 = r.get(3)?;
            if moved > 0 && total.saturating_add(len as u64) > chunk {
                break;
            }
            total = total.saturating_add(len as u64);
            let (eid, d, id): (Vec<u8>, Vec<u8>, i64) = (r.get(0)?, r.get(1)?, r.get(2)?);
            let env = parts_body(&tx, id)?;
            tx.prepare_cached(
                "UPDATE quarantine SET package = ?3, voter_pk = ?4, voter_sig = ?5, csp_sig = ?6,
                     proof = CASE state WHEN 'rejected' THEN X'' ELSE ?7 END,
                     body_id = NULL, head = NULL, pkg_len = NULL
                 WHERE election_id = ?1 AND pkg_digest = ?2",
            )?
            .execute(params![
                eid,
                d,
                env.package,
                env.voter_pk,
                env.voter_sig,
                env.csp_sig,
                env.validity_proof.unwrap_or_default()
            ])?;
            moved += 1;
        }
    }
    tx.execute_batch(LOG_FORM_FIXED)?;
    tx.execute_batch(QUARANTINE_FINAL_20)?;
    tx.commit()?;
    Ok(moved)
}

/// The bytes of a part: four parts and their cells fill a page.
fn part_len(conn: &Connection) -> Result<usize, HubStoreError> {
    let page: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    Ok(usize::try_from(page / 4 - 32).unwrap_or(992).max(992))
}

/// What the upgrade to 23 still has to move into files: `(bodies in parts, inline logged
/// packages, bytes)`; nothing once `ballot_body_parts` is gone.
pub fn pending_files(conn: &Connection) -> Result<(u64, u64, u64), HubStoreError> {
    if !has_table(conn, "ballot_body_parts")? {
        return Ok((0, 0, 0));
    }
    let u = |v: i64| u64::try_from(v).unwrap_or(0);
    let (n, bytes): (i64, i64) = conn.query_row(
        "SELECT count(*), coalesce(sum(len), 0) FROM ballot_bodies b
         WHERE EXISTS (SELECT 1 FROM ballot_body_parts p
             WHERE p.id >= b.id * 4096 AND p.id < (b.id + 1) * 4096)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (i, ibytes): (i64, i64) = conn.query_row(
        "SELECT count(*), coalesce(sum(length(p.bytes) + coalesce(length(v.voter_pk), 0)
             + coalesce(length(v.voter_sig), 0) + coalesce(length(v.csp_sig), 0)
             + coalesce(length(f.proof), 0)), 0)
         FROM log_packages p
         LEFT JOIN log_voters v ON v.election_id = p.election_id AND v.batch_no = p.batch_no
             AND v.position = p.position
         LEFT JOIN log_proofs f ON f.election_id = p.election_id AND f.batch_no = p.batch_no
             AND f.position = p.position
         WHERE p.body_id IS NULL",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((u(n), u(i), u(bytes).saturating_add(u(ibytes))))
}

/// Step 2 of the upgrade to 23, resumable: bodies in parts, then packages logged inline before
/// schema 20, move to files, `chunk` bytes and at most `max_chunks` transactions, each file
/// fsynced before its bytes are dropped. Returns whether nothing is left.
pub(super) fn move_into_files(
    conn: &mut Connection,
    chunk: u64,
    max_chunks: Option<usize>,
    progress: &crate::startup::Progress,
) -> Result<bool, HubStoreError> {
    if !has_table(conn, "ballot_body_parts")? {
        return Ok(true);
    }
    let files = FileBodies::of(conn);
    let (bodies, inline, bytes) = pending_files(conn)?;
    progress.step(
        crate::startup::Phase::Migrating,
        "schema 23: moving ballot bodies into files",
        Some(bodies + inline),
    );
    let (mut done_chunks, mut moved_so_far, mut cursor) = (0usize, 0u64, 0i64);
    loop {
        if max_chunks.is_some_and(|m| done_chunks >= m) {
            return Ok(false);
        }
        let mut moved = move_parts_chunk(conn, &files, chunk)?;
        if moved == 0 {
            moved = move_inline_chunk(conn, &files, chunk, &mut cursor)?;
        }
        if moved == 0 {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(DROP_BODY_PARTS)?;
            tx.commit()?;
            return Ok(true);
        }
        done_chunks += 1;
        moved_so_far += moved;
        progress.done(moved_so_far);
        tracing::info!(
            moved,
            moved_so_far,
            to_move = bodies + inline,
            bytes,
            "schema 23: ballot bodies moved into files"
        );
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    }
}

/// Bodies still in parts, oldest first, up to `chunk` bytes (at least one): each file written
/// and linked, the directories fsynced, then one transaction drops their parts.
fn move_parts_chunk(
    conn: &mut Connection,
    files: &FileBodies,
    chunk: u64,
) -> Result<u64, HubStoreError> {
    let (mut ids, mut total, mut dirs) = (Vec::new(), 0u64, BTreeSet::new());
    let mut next: Option<i64> =
        conn.query_row("SELECT min(id) / 4096 FROM ballot_body_parts", [], |r| {
            r.get(0)
        })?;
    while let Some(id) = next {
        let (eid, hash, len, env_len) = body_row(conn, id)?;
        if !ids.is_empty() && total.saturating_add(len) > chunk {
            break;
        }
        let (bytes, _) = body_bytes(conn, id, None)?;
        if body::body_hash(&bytes) != hash {
            return Err(corrupt(id, "parts do not hash to the body's address"));
        }
        let s = files.stage(&eid, &bytes, env_len).map_err(io)?;
        dirs.insert(files.link(&s).map_err(io)?);
        std::fs::remove_file(&s.tmp).map_err(io)?;
        total = total.saturating_add(len);
        ids.push(id);
        next = conn.query_row(
            "SELECT min(id) / 4096 FROM ballot_body_parts WHERE id >= ?1",
            [(id + 1) * BODY_PARTS],
            |r| r.get(0),
        )?;
    }
    crate::bodies::sync_dirs(&dirs).map_err(io)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for id in &ids {
        tx.prepare_cached("DELETE FROM ballot_body_parts WHERE id >= ?1 AND id < ?2")?
            .execute(params![id * BODY_PARTS, (id + 1) * BODY_PARTS])?;
    }
    tx.commit()?;
    Ok(ids.len() as u64)
}

/// The envelope of a package logged inline (before schema 20), with its `log_voters` and
/// `log_proofs` rows.
fn inline_envelope(
    conn: &Connection,
    eid: &[u8],
    n: i64,
    pos: i64,
    package: Vec<u8>,
) -> Result<BallotEnvelope, HubStoreError> {
    type Voter = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);
    let voter: Option<Voter> = conn
        .prepare_cached(
            "SELECT voter_pk, voter_sig, csp_sig FROM log_voters
             WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3",
        )?
        .query_row(params![eid, n, pos], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let proof: Option<Vec<u8>> = conn
        .prepare_cached(
            "SELECT proof FROM log_proofs
             WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3",
        )?
        .query_row(params![eid, n, pos], |r| r.get(0))
        .optional()?;
    let (voter_pk, voter_sig, csp_sig) = voter.unwrap_or_default();
    Ok(BallotEnvelope {
        version: ENVELOPE_VERSION,
        package,
        voter_pk,
        voter_sig,
        csp_sig,
        validity_proof: proof,
    })
}

/// What stops the move to schema 23 with the file left as it is ([`migrate_22_to_23`],
/// [`move_inline_chunk`]): two bodies of one election with the same bytes, or a package logged
/// inline whose bytes a body row holds. Hashes only bodies that agree on length and first part.
fn move_dead_end(conn: &Connection) -> Result<Option<String>, HubStoreError> {
    let hex = |e: &[u8]| wardens_protocol::wire::hex32(&e.try_into().unwrap_or([0; 32]));
    let hash_of = |id: i64| -> Result<Digest, HubStoreError> {
        Ok(body::body_hash(&body_bytes(conn, id, None)?.0))
    };
    let groups: Vec<(Vec<u8>, i64)> = conn
        .prepare(
            "SELECT election_id, len FROM ballot_bodies GROUP BY election_id, len
             HAVING count(*) > 1",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut first_part = conn.prepare(
        "SELECT bytes FROM ballot_body_parts WHERE id >= ?1 AND id < ?2 ORDER BY id LIMIT 1",
    )?;
    for (eid, len) in groups {
        let ids: Vec<i64> = conn
            .prepare_cached(
                "SELECT id FROM ballot_bodies WHERE election_id = ?1 AND len = ?2 ORDER BY id",
            )?
            .query_map(params![eid, len], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let mut by_head: std::collections::BTreeMap<Vec<u8>, Vec<i64>> = Default::default();
        for id in ids {
            let head: Option<Vec<u8>> = first_part
                .query_row(params![id * BODY_PARTS, (id + 1) * BODY_PARTS], |r| {
                    r.get(0)
                })
                .optional()?;
            by_head
                .entry(head.unwrap_or_default())
                .or_default()
                .push(id);
        }
        for ids in by_head.into_values().filter(|v| v.len() > 1) {
            let mut seen = std::collections::HashMap::new();
            for id in ids {
                if let Some(first) = seen.insert(hash_of(id)?, id) {
                    return Ok(Some(format!(
                        "ballot bodies {first} and {id} of election {} hold the same bytes",
                        hex(&eid)
                    )));
                }
            }
        }
    }
    if !has_table(conn, "log_voters")? {
        return Ok(None);
    }
    // A package logged inline and also held, queued or logged with a body of the same digest.
    let with_body = "SELECT body_id FROM log_packages WHERE election_id = ?1 AND pkg_digest = ?2
            AND body_id IS NOT NULL
        UNION SELECT body_id FROM ingest_queue WHERE election_id = ?1 AND pkg_digest = ?2
            AND body_id IS NOT NULL
        UNION SELECT body_id FROM quarantine WHERE election_id = ?1 AND pkg_digest = ?2
            AND body_id IS NOT NULL";
    type Inline = (Vec<u8>, i64, i64, Vec<u8>, Vec<u8>);
    let inline: Vec<Inline> = conn
        .prepare(
            "SELECT election_id, batch_no, position, pkg_digest, bytes FROM log_packages
             WHERE body_id IS NULL ORDER BY rowid",
        )?
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<Result<_, _>>()?;
    for (eid, n, pos, digest, package) in inline {
        let ids: Vec<i64> = conn
            .prepare_cached(with_body)?
            .query_map(params![eid, digest], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        if ids.is_empty() {
            continue;
        }
        let hash = body::body_hash(&body::body_bytes(&inline_envelope(
            conn, &eid, n, pos, package,
        )?)?);
        for id in ids {
            if hash_of(id)? == hash {
                return Ok(Some(format!(
                    "the package logged inline at batch {n}, position {pos} of election {} \
                     has the bytes of ballot body {id}",
                    hex(&eid)
                )));
            }
        }
    }
    Ok(None)
}

/// Packages logged inline, in row order after `cursor`, up to `chunk` bytes (at least one):
/// each becomes a body with its file, and one transaction points the log row at it and drops the
/// inline bytes, the `log_voters` row and the `log_proofs` row.
fn move_inline_chunk(
    conn: &mut Connection,
    files: &FileBodies,
    chunk: u64,
    cursor: &mut i64,
) -> Result<u64, HubStoreError> {
    type Row = (i64, Vec<u8>, i64, i64, Vec<u8>);
    let rows: Vec<Row> = conn
        .prepare(
            "SELECT rowid, election_id, batch_no, position, bytes FROM log_packages
             WHERE body_id IS NULL AND rowid > ?1 ORDER BY rowid LIMIT 4096",
        )?
        .query_map([*cursor], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<Result<_, _>>()?;
    let mut nus: std::collections::HashMap<Vec<u8>, usize> = Default::default();
    let (mut todo, mut total, mut dirs) = (Vec::new(), 0u64, BTreeSet::new());
    for (rowid, eid, n, pos, package) in rows {
        let env = inline_envelope(conn, &eid, n, pos, package)?;
        let bytes = body::body_bytes(&env)?;
        if !todo.is_empty() && total.saturating_add(bytes.len() as u64) > chunk {
            break;
        }
        total = total.saturating_add(bytes.len() as u64);
        let nu = match nus.get(&eid) {
            Some(nu) => *nu,
            None => {
                let params: Vec<u8> = conn.query_row(
                    "SELECT params FROM elections WHERE election_id = ?1",
                    [&eid],
                    |r| r.get(0),
                )?;
                let nu = usize::from(
                    wardens_protocol::params::ElectionParams::decode_canonical(&params)?.nu,
                );
                *nus.entry(eid.clone()).or_insert(nu)
            }
        };
        let id = ElectionId::try_from(eid.as_slice())
            .map_err(|_| HubStoreError::Corrupt("election_id"))?;
        let env_len = bytes.len() - env.validity_proof.as_ref().map_or(0, Vec::len);
        let s = files.stage(&id, &bytes, env_len as u64).map_err(io)?;
        dirs.insert(files.link(&s).map_err(io)?);
        std::fs::remove_file(&s.tmp).map_err(io)?;
        let head = head_of(&env.package, nu);
        todo.push((rowid, eid, n, pos, s, head, env.package.len() as i64));
    }
    if todo.is_empty() {
        return Ok(0);
    }
    crate::bodies::sync_dirs(&dirs).map_err(io)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "DROP TRIGGER log_packages_form_fixed; DROP TRIGGER log_voters_no_delete;
         DROP TRIGGER log_proofs_no_delete;",
    )?;
    for (rowid, eid, n, pos, s, head, pkg_len) in &todo {
        let body = insert_body_row(&tx, s)?.ok_or(HubStoreError::Corrupt(
            "an inline logged package's body is at another row's address",
        ))?;
        tx.prepare_cached(
            "UPDATE log_packages SET bytes = X'', body_id = ?2, head = ?3, pkg_len = ?4
             WHERE rowid = ?1",
        )?
        .execute(params![rowid, body, head, pkg_len])?;
        for table in ["log_voters", "log_proofs"] {
            tx.prepare_cached(&format!(
                "DELETE FROM {table} WHERE election_id = ?1 AND batch_no = ?2 AND position = ?3"
            ))?
            .execute(params![eid, n, pos])?;
        }
        *cursor = *rowid;
    }
    tx.execute_batch(LOG_FORM_FIXED)?;
    tx.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS log_voters_no_delete BEFORE DELETE ON log_voters
BEGIN SELECT RAISE(ABORT, 'log_voters are written once'); END;
CREATE TRIGGER IF NOT EXISTS log_proofs_no_delete BEFORE DELETE ON log_proofs
BEGIN SELECT RAISE(ABORT, 'log_proofs are written once'); END;",
    )?;
    tx.commit()?;
    Ok(todo.len() as u64)
}

/// The queue's `ingest_queue_written_once` of schemas 20 to 22.
const QUEUE_WRITTEN_ONCE_20: &str = r#"
CREATE TRIGGER IF NOT EXISTS ingest_queue_written_once BEFORE UPDATE OF election_id, seq,
    pkg_digest, voter_id, nonce, cast_at, received_at, bytes, body_id, head, pkg_len ON ingest_queue
BEGIN SELECT RAISE(ABORT, 'a queued envelope is written once'); END;
"#;

/// The objects of schema 23 the downgrade drops, after the freezes are re-encoded.
const DROP_SCHEMA_23: &str = r#"
DROP TRIGGER ballot_bodies_purged;
DROP TRIGGER ballot_bodies_unlinked;
DROP TRIGGER ballot_bodies_hashed;
DROP TRIGGER ballot_bodies_written_once;
DROP INDEX ballot_bodies_by_hash;
DROP TABLE body_unlinks;
ALTER TABLE ballot_bodies DROP COLUMN body_hash;
ALTER TABLE ballot_bodies DROP COLUMN proof_purged;
DROP TRIGGER ingest_queue_written_once;
ALTER TABLE ingest_queue DROP COLUMN env_bytes;
ALTER TABLE freezes DROP COLUMN proofs_root;
DROP TRIGGER proofs_tree_immutable;
DROP TRIGGER proofs_tree_no_delete;
DROP TABLE proofs_tree;
ALTER TABLE elections DROP COLUMN proof_purge;
"#;

/// `wardens-hub --downgrade-schema 22`, refused before the upgrade's move ends or once an
/// election was created at 23: bodies back into parts, `chunk` bytes a transaction (resumable),
/// then freezes to protocol 13 and schema 23 dropped; the body files go last.
pub fn downgrade_to_22(path: &std::path::Path, chunk: u64) -> Result<(), HubStoreError> {
    let _lock = super::lock_data_dir(path.parent().unwrap_or(std::path::Path::new(".")))?;
    let mut conn = Connection::open(path)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 23 {
        return Err(HubStoreError::Schema(format!(
            "version {version}: only a version 23 file goes back to 22"
        )));
    }
    let files = FileBodies::open(path);
    let pending = has_table(&conn, "ballot_body_parts")?;
    let (bodies, inline, _) = pending_files(&conn)?;
    if pending && (bodies > 0 || inline > 0) && has_downgrade_mark(&conn)? == 0 {
        return Err(HubStoreError::Schema(
            "the upgrade to 23 has not finished: start this build once first".into(),
        ));
    }
    let purging: i64 = conn.query_row(
        "SELECT count(*) FROM elections WHERE proof_purge = 1",
        [],
        |r| r.get(0),
    )?;
    if purging > 0 {
        return Err(HubStoreError::Schema(format!(
            "{purging} elections were created at schema 23 and may have lost their proofs: \
             schema 23 cannot go back (roll forward instead)"
        )));
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(BODY_PARTS_20)?;
    tx.execute_batch(DOWNGRADE_MARK)?;
    tx.commit()?;
    let part = part_len(&conn)?;
    let mut cursor = 0i64;
    loop {
        let rows: Vec<i64> = conn
            .prepare("SELECT id FROM ballot_bodies WHERE id > ?1 ORDER BY id LIMIT 4096")?
            .query_map([cursor], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        if rows.is_empty() {
            break;
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut total = 0u64;
        for id in rows {
            cursor = id;
            let has_parts = tx
                .prepare_cached("SELECT 1 FROM ballot_body_parts WHERE id >= ?1 AND id < ?2")?
                .exists(params![id * BODY_PARTS, (id + 1) * BODY_PARTS])?;
            if has_parts {
                continue;
            }
            let (eid, hash, len, _) = body_row(&tx, id)?;
            let bytes = match files.read(&eid, &hash).map_err(io)? {
                BodyRead::Present(b) if b.len() as u64 == len && body::body_hash(&b) == hash => b,
                _ => return Err(corrupt(id, "file")),
            };
            if bytes.len().div_ceil(part) > BODY_PARTS as usize {
                return Err(corrupt(id, "body over its parts"));
            }
            let mut ins =
                tx.prepare_cached("INSERT INTO ballot_body_parts (id, bytes) VALUES (?1, ?2)")?;
            for (k, c) in (0i64..).zip(bytes.chunks(part)) {
                ins.execute(params![id * BODY_PARTS + k, c])?;
            }
            total = total.saturating_add(len);
            if total >= chunk {
                break;
            }
        }
        tx.commit()?;
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch("DROP TABLE downgrade_to_22")?;
    reencode_freezes(&tx, false)?;
    tx.execute_batch(DROP_SCHEMA_23)?;
    tx.execute_batch(BODIES_WRITTEN_ONCE_20)?;
    tx.execute_batch(QUEUE_WRITTEN_ONCE_20)?;
    tx.pragma_update(None, "user_version", 22)?;
    tx.commit()?;
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    match std::fs::remove_dir_all(files.root()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(e)),
        _ => Ok(()),
    }
}

/// A started downgrade: its parts are not an unfinished upgrade's.
const DOWNGRADE_MARK: &str = "CREATE TABLE IF NOT EXISTS downgrade_to_22 (x INTEGER) STRICT;";

fn has_downgrade_mark(conn: &Connection) -> Result<i64, HubStoreError> {
    Ok(i64::from(has_table(conn, "downgrade_to_22")?))
}

/// What opening the file with this build would do (`wardens-hub --check-upgrade`), read without
/// changing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeCheck {
    pub version: i64,
    /// Queue rows and inline held packages to move into bodies, and their bytes.
    pub queued: u64,
    pub held: u64,
    pub bytes: u64,
    /// Bytes of ballot bodies the upgrade to 23 moves out of the file into body files.
    pub to_files: u64,
    /// Live elections, which an upgrade from 23 leaves with their ciphertexts unencrypted.
    pub live: u64,
    /// Free bytes on the file's filesystem, and what the moves need.
    pub free: u64,
    pub needed: u64,
    /// What stops the upgrade: an election ([`super::upgrade_refusal`]) or two bodies that would
    /// share an address; from schema 23 on, what stops the start ([`super::suite_refusal`]).
    pub refusal: Option<String>,
}

impl UpgradeCheck {
    /// True if `open` would refuse the file as it is.
    pub fn refused(&self) -> bool {
        !(16..=super::HUB_SCHEMA_VERSION).contains(&self.version)
            || self.refusal.is_some()
            || (self.queued + self.held > 0 || self.to_files > 0) && self.free < self.needed
    }
}

impl std::fmt::Display for UpgradeCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let to = super::HUB_SCHEMA_VERSION;
        let room = |f: &mut std::fmt::Formatter<'_>| {
            write!(
                f,
                "; {} bytes free, {} needed{}",
                self.free,
                self.needed,
                if self.refused() { ": REFUSED" } else { "" }
            )
        };
        match self.version {
            v if !(16..=to).contains(&v) => write!(f, "schema {v}: this build reads 16 to {to}"),
            v if v == to && self.refusal.is_some() => write!(
                f,
                "schema {v}: REFUSED: {}",
                self.refusal.as_deref().unwrap_or_default()
            ),
            v if self.refusal.is_some() => write!(
                f,
                "schema {v} to {to}: REFUSED: {}",
                self.refusal.as_deref().unwrap_or_default()
            ),
            v if v == to && self.queued + self.held == 0 && self.to_files == 0 => {
                write!(f, "schema {v}: nothing to do")
            }
            v if v == 23 && self.queued + self.held == 0 && self.to_files == 0 => write!(
                f,
                "schema {v} to {to}: adds the ciphertext keys; {} live elections keep theirs \
                 unencrypted until they end",
                self.live
            ),
            v if self.queued + self.held == 0 => {
                write!(f, "schema {v} to {to}: ")?;
                if v < 23 {
                    write!(
                        f,
                        "hashes every ballot body in one transaction (not resumable), then "
                    )?;
                }
                write!(
                    f,
                    "moves {} bytes of ballot bodies into files, 64 MiB a transaction",
                    self.to_files
                )?;
                room(f)
            }
            v => {
                write!(
                    f,
                    "schema {v} to {to}: moves {} queued and {} held envelopes ({} bytes) into \
                     body files, 64 MiB a transaction",
                    self.queued, self.held, self.bytes,
                )?;
                if v < 23 {
                    write!(
                        f,
                        ", then hashes every ballot body in one transaction (not resumable)"
                    )?;
                }
                room(f)
            }
        }
    }
}

/// Reads what [`super::open`] would do to the file at `path`, opening it read-only.
pub fn check_upgrade(path: &std::path::Path) -> Result<UpgradeCheck, HubStoreError> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let u = |v: i64| u64::try_from(v).unwrap_or(0);
    // Schema 20 and later keep every envelope in bodies already.
    let (queued, held, bytes) = if (20..=super::HUB_SCHEMA_VERSION).contains(&version) {
        pending_moves(&conn)?
    } else if (16..20).contains(&version) {
        let (q, qb): (i64, i64) = if has_table(&conn, "ingest_queue")? {
            conn.query_row(
                "SELECT count(*), coalesce(sum(length(package) + length(voter_pk)
                     + length(voter_sig) + coalesce(length(csp_sig), 0)
                     + coalesce(length(proof), 0)), 0) FROM ingest_queue",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?
        } else {
            (0, 0)
        };
        let (h, hb): (i64, i64) = conn.query_row(
            "SELECT count(*), coalesce(sum(length(package) + length(voter_pk) + length(voter_sig)
                 + coalesce(length(csp_sig), 0) + length(proof)), 0)
             FROM quarantine WHERE state = 'held'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        (u(q), u(h), u(qb).saturating_add(u(hb)))
    } else {
        (0, 0, 0)
    };
    // Bodies in parts (20 to 22, or a cut upgrade) and packages logged inline before 20.
    let to_files = if (16..20).contains(&version) {
        let inline: i64 = conn.query_row(
            "SELECT coalesce(sum(length(bytes)), 0) FROM log_packages",
            [],
            |r| r.get(0),
        )?;
        let proofs: i64 = if has_table(&conn, "log_proofs")? {
            conn.query_row(
                "SELECT coalesce(sum(length(proof)), 0) FROM log_proofs",
                [],
                |r| r.get(0),
            )?
        } else {
            0
        };
        u(inline).saturating_add(u(proofs)).saturating_add(bytes)
    } else if (20..=super::HUB_SCHEMA_VERSION).contains(&version)
        && has_table(&conn, "ballot_body_parts")?
    {
        if version < 23 {
            let parts: i64 =
                conn.query_row("SELECT coalesce(sum(len), 0) FROM ballot_bodies", [], |r| {
                    r.get(0)
                })?;
            let inline: i64 = conn.query_row(
                "SELECT coalesce(sum(length(p.bytes) + coalesce(length(f.proof), 0)), 0)
                 FROM log_packages p LEFT JOIN log_proofs f ON f.election_id = p.election_id
                     AND f.batch_no = p.batch_no AND f.position = p.position
                 WHERE p.body_id IS NULL",
                [],
                |r| r.get(0),
            )?;
            u(parts).saturating_add(u(inline))
        } else {
            pending_files(&conn)?.2
        }
    } else {
        0
    };
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let refusal = if (16..super::LIVE_UPGRADES_FROM).contains(&version) {
        match super::upgrade_refusal(&conn)? {
            None if version >= 20 && has_table(&conn, "ballot_body_parts")? => {
                move_dead_end(&conn)?
            }
            r => r,
        }
    } else if (super::LIVE_UPGRADES_FROM..=super::HUB_SCHEMA_VERSION).contains(&version) {
        super::suite_refusal(&conn)?
    } else {
        None
    };
    let live: i64 = if (16..=super::HUB_SCHEMA_VERSION).contains(&version) {
        conn.query_row(
            &format!(
                "SELECT count(*) FROM elections WHERE state IN {}",
                super::LIVE_STATES
            ),
            [],
            |r| r.get(0),
        )?
    } else {
        0
    };
    // The body files take their bytes in full; the file's freed pages are reused, not given back.
    let needed = crate::ingest::MIN_FREE_BYTES
        .saturating_add(MOVE_CHUNK_BYTES)
        .saturating_add(to_files);
    Ok(UpgradeCheck {
        version,
        queued,
        held,
        bytes,
        to_files,
        live: u(live),
        free: crate::ingest::free_bytes(dir).unwrap_or(0),
        needed,
        refusal,
    })
}

/// `wardens-hub --check-bodies [election]`, offline and read-only: every body a queue, log or
/// held row references, of `election` or of all, decoded and its package's `pkg-digest`
/// compared with the row's, the invariant of [`body_violations`], and the body directory against
/// the table ([`check_files`]). Returns the problems.
pub fn check_bodies(
    path: &std::path::Path,
    election: Option<&ElectionId>,
) -> Result<Vec<String>, HubStoreError> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let files = FileBodies::open(path);
    let mut out = body_violations(&conn)?;
    let all = election.is_none();
    let e = election.map_or_else(Vec::new, |e| e.to_vec());
    for (table, row) in [
        ("ingest_queue", "'seq ' || seq"),
        ("log_packages", "batch_no || '/' || position"),
        ("quarantine", "'held'"),
    ] {
        let mut stmt = conn.prepare(&format!(
            "SELECT t.pkg_digest, {row}, t.body_id FROM {table} t
             WHERE t.body_id IS NOT NULL AND (?1 OR t.election_id = ?2)"
        ))?;
        let mut rows = stmt.query(params![all, e])?;
        while let Some(r) = rows.next()? {
            let (digest, at, id): (Vec<u8>, String, i64) = (r.get(0)?, r.get(1)?, r.get(2)?);
            let ok = read_envelope(&conn, &files, id)
                .ok()
                .and_then(|env| decode::<BallotEnvelope>(&env).ok())
                .is_some_and(|v| wardens_protocol::package::pkg_digest(&v.package) == digest[..]);
            if !ok {
                out.push(format!("{table} {at}: body {id} does not hold its package"));
            }
        }
    }
    out.extend(check_files(&conn, &files, election, false, &|| false)?);
    Ok(out)
}
