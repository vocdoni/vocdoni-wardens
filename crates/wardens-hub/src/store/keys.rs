//! The keys of the stored ciphertexts (SPEC.md "Secrets and backups"): each election's `cts` rows
//! are masked under its own random key, and its terminal transaction deletes the key, so that
//! transaction does not grow with the ballots. The purge deletes the unreadable rows later.
use rusqlite::types::ValueRef;
use rusqlite::{Connection, TransactionBehavior, params};
use subtle::ConstantTimeEq;
use wardens_protocol::ElectionId;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::hex32;
use zeroize::Zeroizing;

use super::{HubStoreError, LIVE_STATES, erasing, secure_deleting, state_of, truncate_wal};

/// What schema 24 adds to 23: the keys, and the terminal deletion of `cts` rows left to the
/// elections without one.
pub const HUB_SCHEMA_24: &str = r#"
-- NULL: a live election of schema 23, whose ciphertexts are stored as they are. No row: they
-- cannot be read. Rewritten whole at every change (`rewrite_keys`), and with no trigger or foreign
-- key: either would put its pages in a statement journal, which can spill to a temporary file.
CREATE TABLE IF NOT EXISTS cts_keys (
    election_id BLOB PRIMARY KEY,
    key         BLOB CHECK (length(key) = 32)
) STRICT;
DROP TRIGGER IF EXISTS cts_gone_when_terminal;
CREATE TRIGGER cts_gone_when_terminal AFTER UPDATE OF state ON elections
WHEN NEW.state IN ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent')
    AND NOT EXISTS (SELECT 1 FROM cts_keys WHERE election_id = NEW.election_id AND key IS NOT NULL)
BEGIN DELETE FROM cts WHERE election_id = NEW.election_id; END;
"#;

/// The trigger of schemas 20 to 23, which `downgrade_to_23` restores.
const CTS_GONE_23: &str = r#"
CREATE TRIGGER IF NOT EXISTS cts_gone_when_terminal AFTER UPDATE OF state ON elections
WHEN NEW.state IN ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent')
BEGIN DELETE FROM cts WHERE election_id = NEW.election_id; END;
"#;

const NO_KEY: HubStoreError = HubStoreError::Corrupt("ciphertext key");

/// Schema 23 to 24 inside `open`'s transaction; live elections keep their plain rows.
pub(super) fn migrate_23_to_24(tx: &rusqlite::Transaction<'_>) -> Result<(), HubStoreError> {
    tx.execute_batch(HUB_SCHEMA_24)?;
    tx.execute(
        &format!(
            "INSERT INTO cts_keys (election_id, key)
             SELECT election_id, NULL FROM elections WHERE state IN {LIVE_STATES} ORDER BY rowid"
        ),
        [],
    )?;
    Ok(())
}

/// An election's key, zeroed when dropped.
type Key = Zeroizing<[u8; 32]>;

/// A stored key: `None` for an election whose ciphertexts are stored as they are.
fn key_of(v: ValueRef<'_>) -> Result<Option<&[u8; 32]>, HubStoreError> {
    let blob = v.as_blob_or_null().map_err(rusqlite::Error::from)?;
    blob.map(|b| b.try_into().map_err(|_| NO_KEY)).transpose()
}

/// The key of the live election `eid`, `None` if it stores its ciphertexts as they are;
/// `Corrupt` without a row. It never changes while the election is live.
pub fn cts_key(conn: &Connection, eid: &[u8]) -> Result<Option<Key>, HubStoreError> {
    let mut stmt = conn.prepare_cached("SELECT key FROM cts_keys WHERE election_id = ?1")?;
    let mut rows = stmt.query([eid])?;
    let row = rows.next()?.ok_or(NO_KEY)?;
    Ok(key_of(row.get_ref(0)?)?.map(|k| Zeroizing::new(*k)))
}

/// Masks or unmasks `ct` in place.
pub(super) fn mask(
    key: &[u8; 32],
    digest: &[u8],
    idx: i64,
    ct: &mut [u8],
) -> Result<(), HubStoreError> {
    let bad = |_| HubStoreError::Corrupt("ciphertext row");
    let digest = digest
        .try_into()
        .map_err(|_| HubStoreError::Corrupt("ciphertext row"))?;
    let index = u8::try_from(idx).map_err(|_| HubStoreError::Corrupt("ciphertext row"))?;
    wardens_crypto::mask_ct(key, digest, index, ct.try_into().map_err(bad)?);
    Ok(())
}

/// A ballot's ciphertexts masked before the writer, with the key they were masked under, which
/// the writer compares with the stored one.
#[derive(Clone, PartialEq, Eq)]
pub struct MaskedCts {
    key: Key,
    cts: Vec<Vec<u8>>,
}

// The key never reaches a log.
impl std::fmt::Debug for MaskedCts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MaskedCts({})", self.cts.len())
    }
}

impl MaskedCts {
    pub(super) fn new(
        key: &[u8; 32],
        digest: &[u8],
        cts: &[Vec<u8>],
    ) -> Result<MaskedCts, HubStoreError> {
        Ok(MaskedCts {
            key: Zeroizing::new(*key),
            cts: masked(key, digest, cts)?,
        })
    }

    /// The rows, if there are `n` of them masked under `key`.
    pub(super) fn under(&self, key: &[u8; 32], n: usize) -> Option<&[Vec<u8>]> {
        let same = bool::from(self.key[..].ct_eq(&key[..]));
        (same && self.cts.len() == n).then_some(&self.cts[..])
    }
}

/// `cts` of the package `digest`, in index order, as stored under `key`.
pub(super) fn masked(
    key: &[u8; 32],
    digest: &[u8],
    cts: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, HubStoreError> {
    (1i64..)
        .zip(cts)
        .map(|(i, ct)| {
            let mut ct = ct.clone();
            mask(key, digest, i, &mut ct)?;
            Ok(ct)
        })
        .collect()
}

/// A `cts` row with its key, `(idx, ct, pkg_digest, key, has a key row)`, readable again.
pub(super) fn unmasked(r: &rusqlite::Row<'_>) -> Result<(i64, Vec<u8>), HubStoreError> {
    if !r.get::<_, bool>(4)? {
        return Err(NO_KEY);
    }
    let (idx, mut ct): (i64, Vec<u8>) = (r.get(0)?, r.get(1)?);
    if let Some(key) = key_of(r.get_ref(3)?)? {
        let digest = r.get_ref(2)?.as_blob().map_err(rusqlite::Error::from)?;
        mask(key, digest, idx, &mut ct)?;
    }
    Ok((idx, ct))
}

/// Rewrites `cts_keys` whole without the elections `gone`, then adds `new`, in a transaction with
/// `secure_delete` on: single-row changes could leave a key in the slack of a page. A damaged row
/// is dropped and logged, so it stops its own election only, which then has no key.
pub(super) fn rewrite_keys(
    tx: &rusqlite::Transaction<'_>,
    gone: impl Fn(&[u8]) -> bool,
    new: Option<(&ElectionId, &[u8; 32])>,
) -> Result<(), HubStoreError> {
    let mut keep: Vec<(Vec<u8>, Option<Key>)> = Vec::new();
    {
        let mut stmt = tx.prepare("SELECT election_id, key FROM cts_keys ORDER BY rowid")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let (eid, key) = (r.get_ref(0)?.as_blob(), key_of(r.get_ref(1)?));
            match (eid, key) {
                (Ok(eid), _) if gone(eid) => {}
                (Ok(eid), Ok(key)) => {
                    keep.push((eid.to_vec(), key.map(|k| Zeroizing::new(*k))));
                }
                (eid, _) => tracing::error!(
                    election = ?eid.ok().and_then(|e| e.try_into().ok()).map(hex32),
                    "damaged ciphertext key dropped: the election's ciphertexts cannot be read"
                ),
            }
        }
    }
    tx.execute("DELETE FROM cts_keys", [])?;
    let mut ins = tx.prepare("INSERT INTO cts_keys (election_id, key) VALUES (?1, ?2)")?;
    for (eid, key) in &keep {
        ins.execute(params![eid, key.as_ref().map(|k| &k[..])])?;
    }
    if let Some((eid, key)) = new {
        ins.execute(params![eid.as_slice(), &key[..]])?;
    }
    Ok(())
}

/// Queue rows one statement of [`end_election`] deletes at most. The queue's triggers give each
/// statement a journal, which may be in memory and holds every page the statement changes.
const END_QUEUE_ROWS: i64 = 128;

/// Ciphertext rows one statement of [`end_election`] deletes at most: SQLite lists them in memory.
const END_CTS_ROWS: i64 = 8_192;

/// Records the terminal `state` and deletes the election's key, under `erasing`. The key goes by
/// statements of its own: a trigger's journal could spill its page to a temporary file. So do the
/// queue and the ciphertexts of an election without a key, before the state's triggers look.
pub(super) fn end_election(
    tx: &rusqlite::Transaction<'_>,
    eid: &ElectionId,
    state: ElectionState,
) -> Result<(), HubStoreError> {
    {
        let mut queued = tx.prepare(
            "DELETE FROM ingest_queue WHERE rowid IN (SELECT rowid FROM ingest_queue
             WHERE election_id = ?1 ORDER BY seq LIMIT ?2)",
        )?;
        while queued.execute(params![eid.as_slice(), END_QUEUE_ROWS])? > 0 {}
    }
    // The condition of `cts_gone_when_terminal`. No trigger, so no journal.
    let keyed = tx
        .prepare("SELECT 1 FROM cts_keys WHERE election_id = ?1 AND key IS NOT NULL")?
        .exists(params![eid.as_slice()])?;
    if !keyed {
        let mut cts = tx.prepare(
            "DELETE FROM cts WHERE id IN (SELECT id FROM cts WHERE election_id = ?1 LIMIT ?2)",
        )?;
        while cts.execute(params![eid.as_slice(), END_CTS_ROWS])? > 0 {}
    }
    tx.execute(
        "UPDATE elections SET state = ?2 WHERE election_id = ?1",
        params![eid.as_slice(), state.as_db_str()],
    )?;
    rewrite_keys(tx, |e| e == eid.as_slice(), None)
}

/// Deletes the keys of elections that are not live; [`end_election`] leaves none, so one found
/// is logged.
pub(super) fn sweep_keys(conn: &mut Connection) -> Result<(), HubStoreError> {
    let gone: Vec<Vec<u8>> = conn
        .prepare(&format!(
            "SELECT election_id FROM cts_keys WHERE election_id NOT IN
             (SELECT election_id FROM elections WHERE state IN {LIVE_STATES})"
        ))?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if gone.is_empty() {
        return Ok(());
    }
    tracing::error!(
        keys = gone.len(),
        "ciphertext keys outlived their elections: deleted now"
    );
    erasing(conn, |tx| {
        rewrite_keys(tx, |e| gone.iter().any(|g| g == e), None)
    })
}

/// One step of the purge of a terminal election's ciphertexts: at most `rows` rows, zeroed, since
/// a copy of the key made during the election would still open them. Returns the rows deleted.
pub fn purge_cts(
    conn: &mut Connection,
    eid: &ElectionId,
    rows: i64,
) -> Result<usize, HubStoreError> {
    let state = state_of(conn, eid)?;
    if !state.is_terminal() {
        return Err(HubStoreError::InvalidState(state));
    }
    let any = |conn: &Connection, table: &str| -> Result<bool, HubStoreError> {
        Ok(conn
            .prepare(&format!(
                "SELECT 1 FROM {table} WHERE election_id = ?1 LIMIT 1"
            ))?
            .exists([eid.as_slice()])?)
    };
    // Backstop for a terminal state recorded without `end_election`.
    if any(conn, "cts_keys")? {
        sweep_keys(conn)?;
    }
    if !any(conn, "cts")? {
        return Ok(0);
    }
    secure_deleting(conn, |tx| {
        Ok(tx.execute(
            "DELETE FROM cts WHERE id IN (SELECT id FROM cts WHERE election_id = ?1 LIMIT ?2)",
            params![eid.as_slice(), rows],
        )?)
    })
}

/// Rows a [`purge_cts`] step takes where nothing waits for the writer.
pub(super) const OFFLINE_ROWS: i64 = 8192;

/// Every ciphertext row of every terminal election, offline (`--vacuum`, the downgrade).
pub(super) fn purge_all_cts(conn: &mut Connection) -> Result<(), HubStoreError> {
    let eids: Vec<Vec<u8>> = conn
        .prepare(&format!(
            "SELECT election_id FROM elections WHERE state NOT IN {LIVE_STATES}"
        ))?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for eid in eids {
        let eid = super::d32(eid)?;
        while purge_cts(conn, &eid, OFFLINE_ROWS)? > 0 {
            truncate_wal(conn)?;
        }
    }
    Ok(())
}

/// `wardens-hub --downgrade-schema 23`: refused while a live election holds masked ciphertexts,
/// which 23 cannot read (any without a NULL key row); deletes the rows of terminal elections in steps (resumable), then, in
/// one transaction, what schema 24 added.
pub fn downgrade_to_23(path: &std::path::Path) -> Result<(), HubStoreError> {
    let _lock = super::lock_data_dir(path.parent().unwrap_or(std::path::Path::new(".")))?;
    let mut conn = Connection::open(path)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 24 {
        return Err(HubStoreError::Schema(format!(
            "version {version}: only a version 24 file goes back to 23"
        )));
    }
    let live: i64 = conn.query_row(
        &format!(
            "SELECT count(*) FROM elections e WHERE e.state IN {LIVE_STATES}
                 AND EXISTS (SELECT 1 FROM cts c WHERE c.election_id = e.election_id)
                 AND NOT EXISTS (SELECT 1 FROM cts_keys k
                     WHERE k.election_id = e.election_id AND k.key IS NULL)"
        ),
        [],
        |r| r.get(0),
    )?;
    if live > 0 {
        return Err(HubStoreError::Schema(format!(
            "{live} live elections hold encrypted ciphertexts, which schema 23 cannot read: \
             finish them with this build first"
        )));
    }
    purge_all_cts(&mut conn)?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch("DROP TRIGGER cts_gone_when_terminal; DROP TABLE cts_keys;")?;
    tx.execute_batch(CTS_GONE_23)?;
    tx.pragma_update(None, "user_version", 23)?;
    tx.commit()?;
    truncate_wal(&mut conn)?;
    Ok(())
}
