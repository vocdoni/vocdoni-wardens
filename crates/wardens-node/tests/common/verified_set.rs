//! Verified-set helpers (task N1): synthetic rows recorded straight into a store, waits on the
//! fake hub's `EnvelopesChecked`, and a hub that checks the store when the warden reports.
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusqlite::{Connection, TransactionBehavior};
use wardens_node::NodeError;
use wardens_node::hub_api::{BodyAnswer, FetchedCts, HubApi};
use wardens_node::store::{RecordedGroup, VerifiedIn, record_verified};
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::CensusEntry;
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::wire::{
    BatchResponse, ElectionInfo, ErrorCode, FreezeResponse, LogResponse, ReadyResponse,
    ReadyStatus, WardenToHub,
};
use wardens_protocol::{Digest, ElectionId};

use super::fake_hub::FakeHub;

/// A digest whose first eight bytes are `i` and the rest `fill`.
pub fn tagged(i: u64, fill: u8) -> Digest {
    let mut d = [fill; 32];
    d[..8].copy_from_slice(&i.to_be_bytes());
    d
}

/// A synthetic verified body `i` of `voter`, with a `len`-byte package.
pub fn verified_row(i: u64, voter: Digest, ann_seq: Option<u64>, len: usize) -> VerifiedIn {
    VerifiedIn {
        pkg_digest: tagged(i, 0x11),
        body_hash: tagged(i, 0x22),
        voter_id: voter,
        cast_at: i,
        verified_at: 1,
        ann_seq,
        package: vec![(i % 251) as u8; len],
    }
}

/// Records `rows` of `eid` in one immediate transaction, as `record.rs` does.
pub fn record(
    conn: &mut Connection,
    eid: &ElectionId,
    rows: &[VerifiedIn],
    first_seq: Option<u64>,
) -> RecordedGroup {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let out = record_verified(&tx, eid, rows, first_seq).unwrap();
    tx.commit().unwrap();
    out
}

/// A fresh store with one bare election row (no params: store-level tests only).
pub fn store_with_election(dir: &Path, eid: ElectionId) -> Connection {
    let conn = wardens_node::store::open(&dir.join(wardens_node::DB_FILE)).unwrap();
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, my_index, election_key,
             end_time, hub_state, created_at)
         VALUES (?1, x'00', x'00', 1, x'00', 0, 'voting', 0)",
        [eid.as_slice()],
    )
    .unwrap();
    conn
}

/// Puts each body of `envs` in the node's verified set as verified now, written straight into
/// its store (no per-voter bound), and holds the bodies at the fake hub.
pub fn hold_verified(h: &super::Harness, envs: &[BallotEnvelope]) {
    let mut db = h.db();
    let tx = db.transaction().unwrap();
    for e in envs {
        let hash = h.hub.put_body(e);
        let d = wardens_protocol::package::pkg_digest(&e.package);
        tx.execute(
            "INSERT INTO package_bodies (election_id, pkg_digest, bytes) VALUES (?1, ?2, ?3)",
            rusqlite::params![h.e.eid().as_slice(), d.as_slice(), e.package],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO validated (election_id, pkg_digest, voter_id, cast_at, seq, body_hash,
                 body_id, verified_at)
             VALUES (?1, ?2, ?3, 0, 1, ?4, last_insert_rowid(), ?5)",
            rusqlite::params![
                h.e.eid().as_slice(),
                d.as_slice(),
                &e.package[33..65],
                hash.as_slice(),
                super::now() as i64
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

/// Every digest the warden reported so far: `(verified, failed)`.
pub fn reported(hub: &FakeHub) -> (Vec<Digest>, Vec<(Digest, ErrorCode)>) {
    hub.checked()
        .into_iter()
        .fold((vec![], vec![]), |(mut v, mut f), (x, y)| {
            v.extend(x);
            f.extend(y);
            (v, f)
        })
}

/// Waits (at most 10 s) until `n` digests were reported, then returns them.
pub async fn wait_reported(hub: &FakeHub, n: usize) -> (Vec<Digest>, Vec<(Digest, ErrorCode)>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (v, f) = reported(hub);
        if v.len() + f.len() >= n || Instant::now() > deadline {
            return (v, f);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Body addresses the fake hub served, in order.
pub fn body_calls(hub: &FakeHub) -> Vec<Digest> {
    hub.with(|s| s.body_calls.iter().map(|(h, _)| *h).collect())
}

/// [`FakeHub`] that, when the warden reports verified digests, counts which of them its store
/// holds at that moment (`validated` rows, read on another connection), and serves each body
/// after `body_delay`.
#[derive(Clone)]
pub struct CheckingHub {
    pub inner: FakeHub,
    pub db: PathBuf,
    /// Per `EnvelopesChecked`: verified digests reported, and how many were stored then.
    pub seen: Arc<Mutex<Vec<(usize, usize)>>>,
    pub body_delay: Duration,
}

impl CheckingHub {
    pub fn new(inner: &FakeHub, dir: &Path, body_delay: Duration) -> CheckingHub {
        CheckingHub {
            inner: inner.clone(),
            db: dir.join(wardens_node::DB_FILE),
            seen: Arc::default(),
            body_delay,
        }
    }
}

impl HubApi for CheckingHub {
    async fn election(&self, id: &ElectionId) -> Result<ElectionInfo, NodeError> {
        self.inner.election(id).await
    }
    async fn policy(&self, id: &ElectionId) -> Result<Vec<u8>, NodeError> {
        self.inner.policy(id).await
    }
    async fn census(&self, id: &ElectionId) -> Result<Vec<CensusEntry>, NodeError> {
        self.inner.census(id).await
    }
    async fn log(&self, id: &ElectionId, from: u32) -> Result<LogResponse, NodeError> {
        self.inner.log(id, from).await
    }
    async fn batch(&self, id: &ElectionId, n: u32) -> Result<BatchResponse, NodeError> {
        self.inner.batch(id, n).await
    }
    async fn manifest(&self, id: &ElectionId) -> Result<Option<FinalManifest>, NodeError> {
        self.inner.manifest(id).await
    }
    async fn freeze(&self, id: &ElectionId) -> Result<FreezeResponse, NodeError> {
        self.inner.freeze(id).await
    }
    async fn ready(&self, id: &ElectionId, index: u8) -> Result<ReadyResponse, NodeError> {
        self.inner.ready(id, index).await
    }
    async fn ready_status(&self, id: &ElectionId, index: u8) -> Result<ReadyStatus, NodeError> {
        self.inner.ready_status(id, index).await
    }
    async fn complaint(
        &self,
        id: &ElectionId,
        index: u8,
        digest: &Digest,
    ) -> Result<Vec<u8>, NodeError> {
        self.inner.complaint(id, index, digest).await
    }
    async fn ciphertexts(
        &self,
        id: &ElectionId,
        n: u32,
        d_b: &Digest,
    ) -> Result<FetchedCts, NodeError> {
        self.inner.ciphertexts(id, n, d_b).await
    }
    async fn body(
        &self,
        id: &ElectionId,
        hash: &Digest,
        max: usize,
        exact: Option<usize>,
        token: &[u8; 32],
    ) -> Result<BodyAnswer, NodeError> {
        tokio::time::sleep(self.body_delay).await;
        self.inner.body(id, hash, max, exact, token).await
    }
    fn notify(&self, msg: WardenToHub) {
        if let WardenToHub::EnvelopesChecked { verified, .. } = &msg {
            let conn = Connection::open(&self.db).unwrap();
            let mut q = conn
                .prepare("SELECT 1 FROM validated WHERE pkg_digest = ?1")
                .unwrap();
            let stored = (verified.iter())
                .filter(|d| q.exists([d.as_slice()]).unwrap())
                .count();
            self.seen.lock().unwrap().push((verified.len(), stored));
        }
        self.inner.notify(msg);
    }
}
