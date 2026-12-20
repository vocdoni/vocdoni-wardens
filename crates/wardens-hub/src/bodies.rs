//! Ballot bodies by address (SPEC.md "Admission rules"): every reader of body bytes goes through
//! [`BodyStore`], keyed by `(election_id, body_hash)`. [`SqliteBodies`] reads the schema 23
//! `ballot_body_parts` on its own read-only connections.
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rusqlite::Connection;
use wardens_protocol::{Digest, ElectionId};

use crate::HubConfig;
use crate::error::HubError;
use crate::store::{self, Db, HubStoreError};

/// What a body read finds at an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyRead {
    /// The whole body: envelope, then proof.
    Present(Vec<u8>),
    /// Its proof was purged; only the envelope is kept.
    Purged,
    Missing,
}

/// The hub's ballot bodies. Reads never touch the hub's writer.
pub trait BodyStore: Send + Sync + 'static {
    fn read(&self, eid: &ElectionId, hash: &Digest) -> std::io::Result<BodyRead>;
    /// The envelope of a body, its first `env_len` bytes, also after a proof purge; `None`
    /// when neither is stored.
    fn read_envelope(
        &self,
        eid: &ElectionId,
        hash: &Digest,
        env_len: u64,
    ) -> std::io::Result<Option<Vec<u8>>>;
    /// True if the body is stored, `len` bytes long and hashes to `hash`.
    fn intact(&self, eid: &ElectionId, hash: &Digest, len: u64) -> std::io::Result<bool>;
    /// True while the body's package is queued or held, not logged.
    fn unlogged(&self, eid: &ElectionId, hash: &Digest) -> bool;
}

/// The hub's body store: `bodies_override` under `test-hooks`, else [`SqliteBodies`] on the
/// hub's file.
pub fn open_store(config: &HubConfig, db: &Db) -> Result<Arc<dyn BodyStore>, HubError> {
    let _ = db;
    #[cfg(feature = "test-hooks")]
    if let Some(b) = &config.bodies_override {
        return Ok(b.clone());
    }
    Ok(Arc::new(SqliteBodies::open(&config.db_path())?))
}

/// Bodies in `ballot_body_parts`, read on a pool of read-only connections it opens itself, so
/// a caller holding a reader or the writer never waits for a seat of its own pool.
pub struct SqliteBodies {
    path: PathBuf,
    idle: Mutex<Vec<Connection>>,
}

impl SqliteBodies {
    pub fn open(path: &Path) -> Result<SqliteBodies, HubStoreError> {
        let first = store::open_reader(path)?;
        Ok(SqliteBodies {
            path: path.to_path_buf(),
            idle: Mutex::new(vec![first]),
        })
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, HubStoreError>,
    ) -> Result<T, HubStoreError> {
        let taken = self.idle.lock().unwrap_or_else(|p| p.into_inner()).pop();
        let conn = match taken {
            Some(c) => c,
            None => store::open_reader(&self.path)?,
        };
        let out = f(&conn);
        self.idle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(conn);
        out
    }
}

fn io(e: HubStoreError) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

impl BodyStore for SqliteBodies {
    fn read(&self, eid: &ElectionId, hash: &Digest) -> std::io::Result<BodyRead> {
        self.with(|c| store::stored_body(c, eid, hash, None))
            .map_err(io)
            .map(|found| match found {
                Some((_, true)) => BodyRead::Purged,
                Some((bytes, false)) => BodyRead::Present(bytes),
                None => BodyRead::Missing,
            })
    }

    fn read_envelope(
        &self,
        eid: &ElectionId,
        hash: &Digest,
        env_len: u64,
    ) -> std::io::Result<Option<Vec<u8>>> {
        self.with(|c| store::stored_body(c, eid, hash, Some(env_len)))
            .map_err(io)
            .map(|found| found.map(|(bytes, _)| bytes))
    }

    fn intact(&self, eid: &ElectionId, hash: &Digest, len: u64) -> std::io::Result<bool> {
        Ok(match self.read(eid, hash)? {
            BodyRead::Present(b) => {
                b.len() as u64 == len && wardens_protocol::body::body_hash(&b) == *hash
            }
            BodyRead::Purged | BodyRead::Missing => false,
        })
    }

    fn unlogged(&self, eid: &ElectionId, hash: &Digest) -> bool {
        // A failed read answers "unlogged": its cache header is the short one.
        self.with(|c| store::body_unlogged(c, eid, hash))
            .unwrap_or(true)
    }
}
