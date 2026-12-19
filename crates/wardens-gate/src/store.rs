//! The gate's SQLite store: CSP bindings, consumed challenges and the limit counters. Every
//! counter is checked and incremented in the transaction that allows the action; a failure
//! refuses the request (fail closed).
use std::path::Path;
use std::sync::{Arc, Mutex};

use csp::{Bound, IssuanceStore, StoreError};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use wardens_protocol::{ElectionId, VoterId};

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS bindings (
    election_id  BLOB NOT NULL CHECK (length(election_id) = 32),
    identity_key BLOB NOT NULL CHECK (length(identity_key) = 32),
    voter_id     BLOB NOT NULL CHECK (length(voter_id) = 32),
    weight       INTEGER NOT NULL CHECK (weight >= 1),
    PRIMARY KEY (election_id, identity_key)
) STRICT;
-- A solution is consumed by inserting its challenge: a second insert fails.
CREATE TABLE IF NOT EXISTS used_challenges (
    challenge TEXT PRIMARY KEY,
    expires   INTEGER NOT NULL
) STRICT;
-- `window` is the start of the counted period (unix seconds; 0 for counters without one).
CREATE TABLE IF NOT EXISTS counters (
    key    TEXT PRIMARY KEY,
    window INTEGER NOT NULL,
    count  INTEGER NOT NULL CHECK (count >= 0)
) STRICT;
"#;

/// Schema 2: each election the gate served and its `end`, for the retention sweep (SPEC.md
/// "Retention").
pub const SCHEMA_2: &str = r#"
CREATE TABLE IF NOT EXISTS gate_elections (
    election_id BLOB PRIMARY KEY CHECK (length(election_id) = 32),
    end         INTEGER NOT NULL
) STRICT;
"#;

/// Version 1 is migrated on open; any other is refused.
pub const SCHEMA_VERSION: i64 = 2;

/// The store's connection, shared by the handlers.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

/// One limit: at most `max` in the period of `window` seconds that holds `now` (0: forever).
#[derive(Clone, Debug)]
pub struct Limit {
    pub key: String,
    pub max: u64,
    pub window: u64,
}

/// Why [`Store::take`] refused: the first limit reached, and when its period ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reached {
    pub key: String,
    pub retry_after: Option<u64>,
}

fn start_of(window: u64, now: u64) -> u64 {
    if window == 0 { 0 } else { now - now % window }
}

/// `limits` all below their max: increments each and commits. Otherwise nothing changes.
fn take_in(
    tx: &rusqlite::Transaction<'_>,
    limits: &[Limit],
    now: u64,
) -> Result<Result<(), Reached>, rusqlite::Error> {
    for l in limits {
        let start = start_of(l.window, now);
        let count: Option<(i64, i64)> = tx
            .query_row(
                "SELECT window, count FROM counters WHERE key = ?1",
                [&l.key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let used = match count {
            Some((w, c)) if w as u64 == start => c as u64,
            _ => 0,
        };
        if used >= l.max {
            let retry_after = (l.window > 0).then(|| start + l.window - now);
            return Ok(Err(Reached {
                key: l.key.clone(),
                retry_after,
            }));
        }
    }
    for l in limits {
        let start = start_of(l.window, now) as i64;
        tx.execute(
            "INSERT INTO counters (key, window, count) VALUES (?1, ?2, 1)
             ON CONFLICT (key) DO UPDATE SET
               count = CASE WHEN window = excluded.window THEN count + 1 ELSE 1 END,
               window = excluded.window",
            params![l.key, start],
        )?;
    }
    Ok(Ok(()))
}

impl Store {
    /// Opens (or creates) `<dir>/gate.db`; version 1 is migrated in the transaction that reads
    /// it, another version is refused.
    pub fn open(path: &Path) -> Result<Store, rusqlite::Error> {
        let mut conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        // A checkpointed WAL is truncated back to this size (as the hub's and the warden's).
        conn.pragma_update(None, "journal_size_limit", 256 * 1024 * 1024)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let v: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match v {
            0 => {
                tx.execute_batch(SCHEMA)?;
                tx.execute_batch(SCHEMA_2)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
            1 => {
                tx.execute_batch(SCHEMA_2)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
            SCHEMA_VERSION => {}
            _ => {
                return Err(rusqlite::Error::InvalidParameterName(format!(
                    "gate.db schema {v} is not supported"
                )));
            }
        }
        tx.commit()?;
        Ok(Store {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&mut Connection) -> T) -> T {
        f(&mut self.conn.lock().unwrap_or_else(|p| p.into_inner()))
    }

    /// Consumes a solution: true the first time its challenge is inserted, false after. Expired
    /// challenges and old windowed counters are pruned on the way.
    pub fn consume(
        &self,
        challenge: &str,
        expires: u64,
        now: u64,
    ) -> Result<bool, rusqlite::Error> {
        self.with(|c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM used_challenges WHERE expires <= ?1",
                [now as i64],
            )?;
            // Windowed counters of a finished day; the per-election ones (window 0) stay.
            tx.execute(
                "DELETE FROM counters WHERE window > 0 AND window + 86400 <= ?1",
                [now as i64],
            )?;
            let n = tx.execute(
                "INSERT OR IGNORE INTO used_challenges (challenge, expires) VALUES (?1, ?2)",
                params![challenge, expires as i64],
            )?;
            tx.commit()?;
            Ok(n == 1)
        })
    }

    /// Records an election the gate serves, with its signed `end`, once.
    pub fn note_election(&self, eid: &ElectionId, end: u64) -> Result<(), rusqlite::Error> {
        self.with(|c| {
            c.execute(
                "INSERT OR IGNORE INTO gate_elections (election_id, end) VALUES (?1, ?2)",
                params![eid.as_slice(), i64::try_from(end).unwrap_or(i64::MAX)],
            )
            .map(|_| ())
        })
    }

    /// The recorded elections whose `end` is before `now`, with it.
    pub fn past_end(&self, now: u64) -> Result<Vec<(ElectionId, u64)>, rusqlite::Error> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT election_id, end FROM gate_elections WHERE end < ?1 ORDER BY election_id",
            )?;
            let now = i64::try_from(now).unwrap_or(i64::MAX);
            let rows = st.query_map([now], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (e, end) = row?;
                if let Ok(e) = ElectionId::try_from(e) {
                    out.push((e, u64::try_from(end).unwrap_or(0)));
                }
            }
            Ok(out)
        })
    }

    /// Deletes in one transaction an election's bindings, its invitation and per-address mail
    /// counters and its record (SPEC.md "Retention").
    pub fn forget_election(&self, eid: &ElectionId) -> Result<(), rusqlite::Error> {
        let e = hex::encode(eid);
        self.with(|c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM bindings WHERE election_id = ?1",
                [eid.as_slice()],
            )?;
            tx.execute(
                "DELETE FROM counters WHERE key = ?1 OR substr(key, 1, length(?2)) = ?2",
                params![format!("mail/election/{e}"), format!("mail/address/{e}/")],
            )?;
            tx.execute(
                "DELETE FROM gate_elections WHERE election_id = ?1",
                [eid.as_slice()],
            )?;
            tx.commit()
        })
    }

    /// Elections the store holds bindings or mail counters of and has no record for (served
    /// before schema 2).
    pub fn unrecorded(&self) -> Result<Vec<ElectionId>, rusqlite::Error> {
        self.with(|c| {
            let mut out = std::collections::BTreeSet::new();
            let mut st = c.prepare(
                "SELECT DISTINCT election_id FROM bindings
                 WHERE election_id NOT IN (SELECT election_id FROM gate_elections)",
            )?;
            for row in st.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
                out.extend(ElectionId::try_from(row?).ok());
            }
            let mut st = c.prepare(
                "SELECT key FROM counters WHERE key LIKE 'mail/election/%'
                 OR key LIKE 'mail/address/%'",
            )?;
            for row in st.query_map([], |r| r.get::<_, String>(0))? {
                let key = row?;
                let hex = key
                    .strip_prefix("mail/election/")
                    .or_else(|| key.strip_prefix("mail/address/"))
                    .and_then(|rest| rest.get(..64));
                let id: Option<ElectionId> = hex.and_then(|h| hex::decode(h).ok()?.try_into().ok());
                out.extend(id);
            }
            let mut known = c.prepare("SELECT 1 FROM gate_elections WHERE election_id = ?1")?;
            let mut todo = Vec::new();
            for e in out {
                if !known.exists([e.as_slice()])? {
                    todo.push(e);
                }
            }
            Ok(todo)
        })
    }

    /// Deletes the monthly mail counters of months before `current` (`mail/month/YYYY-MM`).
    pub fn prune_months(&self, current: &str) -> Result<usize, rusqlite::Error> {
        self.with(|c| {
            c.execute(
                "DELETE FROM counters WHERE key LIKE 'mail/month/%' AND key < ?1",
                [current],
            )
        })
    }

    /// Increments every limit of `limits` in one transaction if none is reached.
    pub fn take(&self, limits: &[Limit], now: u64) -> Result<Result<(), Reached>, rusqlite::Error> {
        self.with(|c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let r = take_in(&tx, limits, now)?;
            tx.commit()?;
            Ok(r)
        })
    }

    /// A store for one credential request: a new binding also takes `limit` (the requester's
    /// hourly count); a voter already bound takes nothing.
    pub fn for_request(&self, limit: Limit, now: u64) -> RequestStore {
        RequestStore {
            store: self.clone(),
            limit,
            now,
            reached: Arc::new(Mutex::new(None)),
        }
    }
}

/// [`IssuanceStore`] of one request; [`RequestStore::reached`] says why it refused.
pub struct RequestStore {
    store: Store,
    limit: Limit,
    now: u64,
    reached: Arc<Mutex<Option<Reached>>>,
}

/// The store error a reached request limit becomes inside the issuer.
pub const LIMIT_REACHED: &str = "request limit reached";

impl RequestStore {
    pub fn reached(&self) -> Arc<Mutex<Option<Reached>>> {
        self.reached.clone()
    }
}

impl IssuanceStore for RequestStore {
    fn bind(
        &self,
        eid: &ElectionId,
        identity_key: &[u8; 32],
        voter_id: &VoterId,
        weight: u64,
        cap: Option<u32>,
    ) -> Result<Bound, StoreError> {
        let err = |e: rusqlite::Error| StoreError(e.to_string());
        self.store.with(|c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(err)?;
            let stored: Option<(Vec<u8>, i64)> = tx
                .query_row(
                    "SELECT voter_id, weight FROM bindings WHERE election_id = ?1 AND identity_key = ?2",
                    params![eid.as_slice(), identity_key.as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(err)?;
            if let Some((v, w)) = stored {
                let v: VoterId = v.try_into().map_err(|_| StoreError("voter id".into()))?;
                return Ok(Bound::Stored(v, w as u64));
            }
            let n: i64 = tx
                .query_row(
                    "SELECT count(*) FROM bindings WHERE election_id = ?1",
                    [eid.as_slice()],
                    |r| r.get(0),
                )
                .map_err(err)?;
            if cap.is_some_and(|c| n as u64 >= u64::from(c)) {
                return Ok(Bound::CapReached);
            }
            if let Err(r) = take_in(&tx, std::slice::from_ref(&self.limit), self.now).map_err(err)? {
                *self.reached.lock().unwrap_or_else(|p| p.into_inner()) = Some(r);
                return Err(StoreError(LIMIT_REACHED.into()));
            }
            tx.execute(
                "INSERT INTO bindings (election_id, identity_key, voter_id, weight) VALUES (?1, ?2, ?3, ?4)",
                params![eid.as_slice(), identity_key.as_slice(), voter_id.as_slice(), weight as i64],
            )
            .map_err(err)?;
            tx.commit().map_err(err)?;
            Ok(Bound::Stored(*voter_id, weight))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consume_prunes_old_windowed_counters_and_keeps_per_election_ones() {
        let dir = std::env::temp_dir().join(format!("gate-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("gate.db")).unwrap();
        let lim = |key: &str, window| Limit {
            key: key.into(),
            max: 5,
            window,
        };
        let limits = [lim("mail/day", 86_400), lim("mail/election/e", 0)];
        assert_eq!(store.take(&limits, 100_000).unwrap(), Ok(()));
        let keys = |s: &Store| -> Vec<String> {
            s.with(|c| {
                let mut st = c.prepare("SELECT key FROM counters ORDER BY key").unwrap();
                st.query_map([], |r| r.get(0))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect()
            })
        };
        assert_eq!(keys(&store), ["mail/day", "mail/election/e"]);
        assert!(store.consume("c", 500_000, 100_000 + 86_400).unwrap());
        assert_eq!(keys(&store), ["mail/election/e"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
