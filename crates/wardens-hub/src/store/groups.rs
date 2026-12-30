//! Election groups at the hub (SPEC.md "Election groups"): the group a stored shard (v4)
//! description claims, and the manifests, amendments and results the hub accepted, written once and kept
//! through every purge (audit core).
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use wardens_protocol::group::SignedGroupObject;
use wardens_protocol::wire::{GroupKind, GroupObject, parse_hex32};
use wardens_protocol::{Digest, ElectionId};

use super::HubStoreError;

/// What schema 21 adds to 20: the claims of stored shard descriptions and the group objects. A
/// new file and a migrated one both run it; `downgrade_to_20` undoes it.
pub const HUB_SCHEMA_21: &str = r#"
-- The group a stored shard description binds its election to; written with the description.
CREATE TABLE IF NOT EXISTS group_claims (
    election_id BLOB PRIMARY KEY REFERENCES elections(election_id),
    group_id    BLOB NOT NULL CHECK (length(group_id) = 32),
    shard       INTEGER NOT NULL CHECK (shard BETWEEN 0 AND 1023),
    shards      INTEGER NOT NULL CHECK (shards BETWEEN 1 AND 1024),
    attempt     INTEGER NOT NULL CHECK (attempt BETWEEN 0 AND 65535)
) STRICT;
CREATE TRIGGER IF NOT EXISTS group_claims_immutable BEFORE UPDATE ON group_claims
BEGIN SELECT RAISE(ABORT, 'group claims are written once'); END;
CREATE TRIGGER IF NOT EXISTS group_claims_no_delete BEFORE DELETE ON group_claims
BEGIN SELECT RAISE(ABORT, 'group claims are written once'); END;

-- Manifests (ref empty), amendments (ref = u16 LE attempt) and signed results (ref = the
-- transcript) the hub accepted for an election; `ends_at` is a manifest's `end` (unix s),
-- `subject` the election an amendment creates, `digest` a manifest's digest (copies group by it).
CREATE TABLE IF NOT EXISTS group_objects (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    kind        TEXT NOT NULL CHECK (kind IN ('manifest', 'amend', 'result')),
    ref         BLOB NOT NULL,
    group_id    BLOB NOT NULL CHECK (length(group_id) = 32),
    shard       INTEGER NOT NULL,
    attempt     INTEGER NOT NULL,
    ends_at     INTEGER,
    subject     BLOB,
    digest      BLOB,
    bytes       BLOB NOT NULL,
    sig         BLOB NOT NULL,
    stored_at   INTEGER NOT NULL,
    PRIMARY KEY (election_id, kind, ref)
) STRICT;
CREATE INDEX IF NOT EXISTS group_objects_by_group ON group_objects(group_id, kind, shard, attempt);
CREATE TRIGGER IF NOT EXISTS group_objects_immutable BEFORE UPDATE ON group_objects
BEGIN SELECT RAISE(ABORT, 'group objects are written once'); END;
CREATE TRIGGER IF NOT EXISTS group_objects_no_delete BEFORE DELETE ON group_objects
BEGIN SELECT RAISE(ABORT, 'group objects are written once'); END;
"#;

/// The objects of schema 21, dropped by [`downgrade_to_20`].
const DROP_21: &str = r#"
DROP TABLE group_objects;
DROP TABLE group_claims;
"#;

/// The group a shard (v4) description claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupClaim {
    pub group_id: Digest,
    pub shard: u16,
    pub shards: u16,
    pub attempt: u16,
}

/// The group of a description document: `None` unless its `v` is 4, the shard version; `Err`
/// for a v4 document without a well-formed `group` (readers refuse it, so the hub does not store
/// it). Version 2 documents described stock shards and claim nothing.
pub fn claim_of_document(bytes: &[u8]) -> Result<Option<GroupClaim>, &'static str> {
    let doc: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(bytes).map_err(|_| "not a JSON object")?;
    if doc.get("v").and_then(serde_json::Value::as_u64) != Some(4) {
        return Ok(None);
    }
    let bad = "a v4 description needs group {id, shard, shards, attempt}";
    let g = doc.get("group").and_then(|g| g.as_object()).ok_or(bad)?;
    if g.len() != 4 {
        return Err(bad);
    }
    let id = g.get("id").and_then(|v| v.as_str()).ok_or(bad)?;
    if id.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(bad);
    }
    let group_id = parse_hex32(id).map_err(|_| bad)?;
    let num = |k: &str| {
        g.get(k)
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .ok_or(bad)
    };
    let (shard, shards, attempt) = (num("shard")?, num("shards")?, num("attempt")?);
    if shards == 0 || shards > wardens_protocol::group::MAX_SHARDS || shard >= shards {
        return Err(bad);
    }
    Ok(Some(GroupClaim {
        group_id,
        shard,
        shards,
        attempt,
    }))
}

/// Inside `put_metadata`'s transaction: the claim of a newly stored description.
pub(super) fn insert_claim(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    bytes: &[u8],
) -> Result<(), HubStoreError> {
    if let Ok(Some(c)) = claim_of_document(bytes) {
        tx.execute(
            "INSERT INTO group_claims (election_id, group_id, shard, shards, attempt)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                eid.as_slice(),
                c.group_id.as_slice(),
                c.shard,
                c.shards,
                c.attempt
            ],
        )?;
    }
    Ok(())
}

/// Schema 20 to 21 inside `open`'s transaction: the new tables, then the claim of every stored
/// shard description (an older hub stored them unread).
pub(super) fn migrate_20_to_21(tx: &rusqlite::Transaction<'_>) -> Result<(), HubStoreError> {
    tx.execute_batch(HUB_SCHEMA_21)?;
    let mut rows = tx.prepare("SELECT election_id, bytes FROM election_metadata")?;
    let mut it = rows.query([])?;
    while let Some(r) = it.next()? {
        let eid = super::d32(r.get::<_, Vec<u8>>(0)?)?;
        insert_claim(tx, &eid, &r.get::<_, Vec<u8>>(1)?)?;
    }
    Ok(())
}

/// Takes a schema 21 file back to 20 (`wardens-hub --downgrade-schema 20`) in one transaction;
/// refused while it holds a group object, which is audit data.
pub fn downgrade_to_20(path: &std::path::Path) -> Result<(), HubStoreError> {
    let _lock = super::lock_data_dir(path.parent().unwrap_or(std::path::Path::new(".")))?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 21 {
        return Err(HubStoreError::Schema(format!(
            "version {version}: only a version 21 file goes back to 20"
        )));
    }
    let objects: i64 = tx.query_row("SELECT count(*) FROM group_objects", [], |r| r.get(0))?;
    if objects > 0 {
        return Err(HubStoreError::Schema(format!(
            "the file holds {objects} group objects, which schema 20 cannot keep"
        )));
    }
    tx.execute_batch(DROP_21)?;
    tx.pragma_update(None, "user_version", 20)?;
    tx.commit()?;
    Ok(())
}

pub fn group_claim(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<GroupClaim>, HubStoreError> {
    let row = conn
        .prepare_cached(
            "SELECT group_id, shard, shards, attempt FROM group_claims WHERE election_id = ?1",
        )?
        .query_row(params![eid.as_slice()], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, u16>(1)?,
                r.get::<_, u16>(2)?,
                r.get::<_, u16>(3)?,
            ))
        })
        .optional()?;
    row.map(|(g, shard, shards, attempt)| {
        Ok(GroupClaim {
            group_id: super::d32(g)?,
            shard,
            shards,
            attempt,
        })
    })
    .transpose()
}

/// A shard that may not take ballots yet: its description claims a group and the hub holds no
/// manifest for it.
pub fn group_unpublished(conn: &Connection, eid: &ElectionId) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM group_claims c WHERE c.election_id = ?1 AND NOT EXISTS
             (SELECT 1 FROM group_objects o WHERE o.election_id = ?1 AND o.kind = 'manifest')",
        )?
        .exists(params![eid.as_slice()])?)
}

/// The election claims a group or holds a group object: a shard, closed only at its `end`.
pub fn in_group(conn: &Connection, eid: &ElectionId) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 WHERE EXISTS (SELECT 1 FROM group_claims WHERE election_id = ?1)
             OR EXISTS (SELECT 1 FROM group_objects WHERE election_id = ?1)",
        )?
        .exists(params![eid.as_slice()])?)
}

/// The latest `end` of the manifests stored for the election (unix s): its results are
/// embargoed until then and its own `end`.
pub fn group_embargo_end(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<u64>, HubStoreError> {
    let end: Option<i64> = conn
        .prepare_cached(
            "SELECT max(ends_at) FROM group_objects WHERE election_id = ?1 AND kind = 'manifest'",
        )?
        .query_row(params![eid.as_slice()], |r| r.get(0))?;
    Ok(end.and_then(|e| u64::try_from(e).ok()))
}

fn kind_str(k: GroupKind) -> &'static str {
    match k {
        GroupKind::Manifest => "manifest",
        GroupKind::Amend => "amend",
        GroupKind::Result => "result",
    }
}

fn kind_of(s: &str) -> Result<GroupKind, HubStoreError> {
    Ok(match s {
        "manifest" => GroupKind::Manifest,
        "amend" => GroupKind::Amend,
        "result" => GroupKind::Result,
        _ => return Err(HubStoreError::Corrupt("group object kind")),
    })
}

/// One object to store under an election.
#[derive(Clone, Debug)]
pub struct NewGroupObject {
    pub kind: GroupKind,
    /// Empty for a manifest, the u16 LE attempt for an amendment, the transcript for a result.
    pub reference: Vec<u8>,
    pub group_id: Digest,
    pub shard: u16,
    pub attempt: u16,
    /// A manifest's `end`.
    pub ends_at: Option<u64>,
    /// The election an amendment creates.
    pub subject: Option<ElectionId>,
    pub object: SignedGroupObject,
}

/// What [`put_group_objects`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupPut {
    Stored,
    /// Every object was already stored with the same bytes.
    Same,
}

/// Stores `objects` under `eid` in one write transaction. An object whose key holds the same
/// bytes is kept as it was; other bytes under the key, or another amendment of the same group,
/// shard and attempt anywhere on this hub, are `Conflict` and nothing is stored.
pub fn put_group_objects(
    conn: &mut Connection,
    eid: &ElectionId,
    objects: &[NewGroupObject],
    now: i64,
) -> Result<GroupPut, HubStoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut stored = false;
    for o in objects {
        let kind = kind_str(o.kind);
        let held: Option<Vec<u8>> = tx
            .query_row(
                "SELECT bytes FROM group_objects WHERE election_id = ?1 AND kind = ?2 AND ref = ?3",
                params![eid.as_slice(), kind, o.reference],
                |r| r.get(0),
            )
            .optional()?;
        match held {
            Some(b) if b == o.object.bytes => continue,
            Some(_) => return Err(HubStoreError::Conflict("group_object_exists")),
            None => {}
        }
        if o.kind == GroupKind::Amend {
            let mut other = tx.prepare_cached(
                "SELECT 1 FROM group_objects WHERE kind = 'amend' AND group_id = ?1
                 AND shard = ?2 AND attempt = ?3 AND bytes != ?4",
            )?;
            if other.exists(params![
                o.group_id.as_slice(),
                o.shard,
                o.attempt,
                o.object.bytes
            ])? {
                return Err(HubStoreError::Conflict("amendment_exists"));
            }
        }
        let ends_at = o.ends_at.map(|e| i64::try_from(e).unwrap_or(i64::MAX));
        tx.execute(
            "INSERT INTO group_objects (election_id, kind, ref, group_id, shard, attempt,
                 ends_at, subject, digest, bytes, sig, stored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                eid.as_slice(),
                kind,
                o.reference,
                o.group_id.as_slice(),
                o.shard,
                o.attempt,
                ends_at,
                o.subject.as_ref().map(|s| s.as_slice()),
                (o.kind == GroupKind::Manifest)
                    .then(|| wardens_protocol::group::manifest_digest(&o.object.bytes).to_vec()),
                o.object.bytes,
                o.object.sig,
                now
            ],
        )?;
        stored = true;
    }
    tx.commit()?;
    Ok(if stored {
        GroupPut::Stored
    } else {
        GroupPut::Same
    })
}

fn objects_from(
    stmt: &mut rusqlite::CachedStatement<'_>,
    key: &[u8],
) -> Result<Vec<GroupObject>, HubStoreError> {
    let rows = stmt.query_map(params![key], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (kind, bytes, sig) = r?;
        out.push(GroupObject {
            kind: kind_of(&kind)?,
            object: SignedGroupObject { bytes, sig },
        });
    }
    Ok(out)
}

/// The group objects stored under `eid`, oldest first.
pub fn group_objects(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Vec<GroupObject>, HubStoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT kind, bytes, sig FROM group_objects WHERE election_id = ?1 ORDER BY rowid",
    )?;
    objects_from(&mut stmt, eid)
}

/// Every manifest and amendment this hub holds for group `gid`, each once, oldest first.
pub fn group_objects_of(
    conn: &Connection,
    gid: &Digest,
) -> Result<Vec<GroupObject>, HubStoreError> {
    // A manifest is stored once per shard election: its copies group by digest, never bytes.
    let mut stmt = conn.prepare_cached(
        "SELECT kind, bytes, sig FROM group_objects WHERE rowid IN
         (SELECT min(rowid) FROM group_objects WHERE group_id = ?1
          AND kind IN ('manifest', 'amend') GROUP BY kind, coalesce(digest, bytes))
         ORDER BY rowid",
    )?;
    objects_from(&mut stmt, gid)
}

/// The manifest stored under `eid`.
pub fn group_manifest(
    conn: &Connection,
    eid: &ElectionId,
) -> Result<Option<SignedGroupObject>, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT bytes, sig FROM group_objects WHERE election_id = ?1 AND kind = 'manifest'",
        )?
        .query_row(params![eid.as_slice()], |r| {
            Ok(SignedGroupObject {
                bytes: r.get(0)?,
                sig: r.get(1)?,
            })
        })
        .optional()?)
}

/// `eid` is the election of attempt `attempt` of shard `shard` of group `gid`: it holds the
/// amendment that created it.
pub fn is_rerun(
    conn: &Connection,
    eid: &ElectionId,
    gid: &Digest,
    shard: u16,
    attempt: u16,
) -> Result<bool, HubStoreError> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM group_objects WHERE election_id = ?1 AND kind = 'amend'
             AND subject = ?1 AND group_id = ?2 AND shard = ?3 AND attempt = ?4",
        )?
        .exists(params![eid.as_slice(), gid.as_slice(), shard, attempt])?)
}
