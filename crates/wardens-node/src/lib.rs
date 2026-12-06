//! Warden node of the masked Shamir wardens PoC (spec D5.3, D6.5-D6.8, D7.2-D7.8, D8).
//!
//! [`Node`] holds the handlers; they are independent of the socket so tests call
//! [`Node::handle_push`] directly. [`run`] wraps a node in the WebSocket session loop.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod catchup;
pub mod ceremony;
pub mod config;
pub mod custody;
pub mod error;
#[cfg(feature = "test-hooks")]
pub mod hooks;
pub mod hub_api;
pub mod identity;
pub mod metrics;
pub mod reconcile;
pub mod secrets;
pub mod session;
pub mod store;
pub mod tally;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use tokio::sync::watch;
use wardens_crypto::{KemDecapsKey, KemSeed, WardenSigningKey};
use wardens_protocol::ceremony::{WardenElectionKey, seed_matches_commit};
use wardens_protocol::complaint::{ComplaintProver, ComplaintVerifier, complaint_inputs};
use wardens_protocol::package::{open_share, parse_package};
use wardens_protocol::params::{ElectionParams, TrustedWardens, warden_id};
use wardens_protocol::selection::SelectionVerifier;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally_proof::TallyProver;
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::MAX_COMPLAINT_PROOF_BYTES;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub, decode, hex32};
use wardens_protocol::zero::{ZeroProver, ZeroVerifier};
use wardens_protocol::{Digest, ElectionId, WardenId};

pub use config::{NodeTimeouts, WardenConfig};
pub use error::NodeError;
pub use session::{WardenHandle, run};

use crate::hub_api::HubApi;
use crate::metrics::{Metrics, Snapshot};
use crate::secrets::{SecretError, SecretStore};
use crate::store::{ElectionRow, Status, StoreError};

/// The warden DB file inside the data dir.
pub const DB_FILE: &str = "warden.db";
/// Packages opened per DB round trip.
const OPEN_CHUNK: u32 = 256;

/// State shared by the handlers, the background opens and the session layer.
pub(crate) struct Core {
    pub(crate) sk: WardenSigningKey,
    pub(crate) warden_id: WardenId,
    db: Mutex<Connection>,
    pub(crate) secrets: SecretStore,
    pub(crate) trusted: TrustedWardens,
    /// Checks the ballot proofs of verified elections; without one such batches get no ack.
    pub(crate) validator: Option<Arc<dyn BallotValidator>>,
    /// Proves the partial sums of verified elections; without one such elections get nothing.
    pub(crate) tally_prover: Option<Arc<dyn TallyProver>>,
    /// Proves this warden's complaints and checks everyone's, in verified elections.
    pub(crate) complaint_prover: Option<Arc<dyn ComplaintProver>>,
    pub(crate) complaint_verifier: Option<Arc<dyn ComplaintVerifier>>,
    pub(crate) complaint_threads: usize,
    /// Verified elections: deals this warden's zero package, checks everyone's, and checks the
    /// hub's selection proof before any freeze ack (hidden revotes, RC1 and RC2).
    pub(crate) zero_prover: Option<Arc<dyn ZeroProver>>,
    pub(crate) zero_verifier: Option<Arc<dyn ZeroVerifier>>,
    pub(crate) selection_verifier: Option<Arc<dyn SelectionVerifier>>,
    /// Elections with a prover task running; the flag asks it for one more pass.
    provers: Mutex<HashMap<ElectionId, bool>>,
    /// Bumped after each prover pass, so the session re-sends progress or the Ready.
    pub(crate) prover_events: watch::Sender<u64>,
    /// Elections closed while complaints are still being proved (progress messages).
    pub(crate) proving_at_close: Mutex<HashSet<ElectionId>>,
    /// Complaints of other wardens already checked: `(election, index, digest, proof digest)`.
    pub(crate) checked_complaints: Mutex<HashSet<(ElectionId, u8, Digest, Digest)>>,
    pub(crate) timeouts: NodeTimeouts,
    pub(crate) metrics: Metrics,
    /// Preflight F11: set by `kill()` and by crash points; every loop selects on it and the
    /// store refuses every access after it is set.
    pub(crate) dead: watch::Sender<bool>,
    /// Number of running background open tasks (`Node::idle`).
    busy: watch::Sender<usize>,
    #[cfg(feature = "test-hooks")]
    pub(crate) hooks: hooks::NodeHooks,
    #[cfg(feature = "test-hooks")]
    pub(crate) crashed: watch::Sender<bool>,
    /// `NodeHooks::nack_openable` lied already.
    #[cfg(feature = "test-hooks")]
    pub(crate) lied: std::sync::atomic::AtomicBool,
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Runs blocking work (DB with `synchronous=FULL`, fsync, decapsulation, SLH-DSA) on the
/// blocking pool, never on the async executor.
pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, NodeError> + Send + 'static,
) -> Result<T, NodeError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| NodeError::Join(e.to_string()))?
}

/// Opens one package toward warden `index`: `None` is `bad_transport` (parse or open failure).
/// The recovered shares are zeroized when the returned value is dropped.
pub(crate) fn open_one(
    params: &ElectionParams,
    index: u8,
    dk: &KemDecapsKey,
    bytes: &[u8],
) -> Option<zeroize::Zeroizing<Vec<wardens_crypto::Fp>>> {
    let pkg = parse_package(params, bytes).ok()?;
    open_share(params, index, dk, &pkg).ok()
}

/// Removes an election's prover entry when its task ends, even by a panic.
struct ProverGuard(Arc<Core>, ElectionId);

impl Drop for ProverGuard {
    fn drop(&mut self) {
        locked(&self.0.provers).remove(&self.1);
    }
}

pub(crate) fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct BusyGuard(Arc<Core>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.busy.send_modify(|n| *n = n.saturating_sub(1));
    }
}

impl Core {
    fn lock(&self) -> MutexGuard<'_, Connection> {
        // A panic inside a closure unwinds through rusqlite's transaction guard, which rolls
        // back, so the connection itself is still usable.
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn is_dead(&self) -> bool {
        *self.dead.borrow()
    }

    /// Runs `f` on the DB in the calling (blocking) thread. Refused once the node is dead.
    pub(crate) fn with_db<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, StoreError>,
    ) -> Result<T, NodeError> {
        if self.is_dead() {
            return Err(NodeError::Stopped);
        }
        let mut conn = self.lock();
        Ok(f(&mut conn)?)
    }

    /// [`Core::with_db`] on the blocking pool.
    pub(crate) async fn db<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, NodeError> {
        let core = self.clone();
        blocking(move || core.with_db(f)).await
    }

    /// Counts a batch the store refused for a repeated package.
    pub(crate) fn count_refusal(&self, e: &NodeError) {
        if matches!(e, NodeError::Store(StoreError::Duplicate { .. })) {
            self.metrics.batch_refused();
        }
    }

    /// Fires a test crash point: the node becomes dead (socket dropped, store refuses writes).
    #[cfg(feature = "test-hooks")]
    pub(crate) fn crash_at(&self, point: hooks::NodeCrashPoint) -> bool {
        if self.hooks.crash_at != Some(point) {
            return false;
        }
        tracing::warn!(?point, "test hook: simulated crash");
        self.dead.send_replace(true);
        self.crashed.send_replace(true);
        true
    }

    /// Opens, on the blocking pool, the stored packages of `batch` (or of every batch) that
    /// have no status yet. Runs after the ack is queued (D6.5.6).
    pub(crate) fn spawn_open(self: &Arc<Self>, eid: ElectionId, batch: Option<u32>) {
        self.busy.send_modify(|n| *n += 1);
        let guard = BusyGuard(self.clone());
        let core = self.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            if let Err(e) = core.open_unopened(&eid, batch) {
                tracing::warn!(election = %hex32(&eid), error = %e, "background open failed");
            }
        });
    }

    /// Reads `rho_i` (`None` if destroyed) and checks it, in constant time, against the seed
    /// commitment `g_i` of this warden's stored election key. A replaced or damaged seed file
    /// is an error: it must never be used to open (and so mark `bad_transport`) any package.
    pub(crate) fn load_seed(&self, row: &ElectionRow) -> Result<Option<KemSeed>, NodeError> {
        let eid = &row.election_id;
        let Some(seed) = self.secrets.read_seed(eid)? else {
            return Ok(None);
        };
        let key = decode::<WardenElectionKey>(&row.election_key)?;
        if !seed_matches_commit(eid, row.my_index, &seed, &key.g) {
            tracing::error!(election = %hex32(eid), "seed file does not match the published seed commitment; refusing to use it");
            return Err(SecretError::CommitmentMismatch.into());
        }
        Ok(Some(seed))
    }

    /// Starts the background prover of `eid` (or asks the running one for another pass). It
    /// proves due complaints on up to `complaint_threads` threads, persists each proof, and
    /// retries a failed one with backoff without holding up the others.
    pub(crate) fn kick_prover(self: &Arc<Self>, eid: ElectionId) {
        if self.complaint_prover.is_none() || self.is_dead() {
            return;
        }
        {
            let mut running = locked(&self.provers);
            if let Some(again) = running.get_mut(&eid) {
                *again = true;
                return;
            }
            running.insert(eid, false);
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            locked(&self.provers).remove(&eid);
            return;
        };
        let core = self.clone();
        handle.spawn_blocking(move || {
            // Clears the entry however the task ends, so a later kick starts a new one.
            let _guard = ProverGuard(core.clone(), eid);
            loop {
                let worked = core.prove_due(&eid).unwrap_or_else(|e| {
                    tracing::warn!(election = %hex32(&eid), error = %e, "complaint prover pass failed");
                    0
                });
                core.prover_events.send_modify(|n| *n = n.wrapping_add(1));
                let mut running = locked(&core.provers);
                let again = running.get_mut(&eid).map(std::mem::take).unwrap_or(false);
                if (worked == 0 && !again) || core.is_dead() {
                    return;
                }
            }
        });
    }

    /// One prover pass: the due complaints of committed, still final packages, in parallel.
    /// Returns how many were tried.
    fn prove_due(&self, eid: &ElectionId) -> Result<usize, NodeError> {
        let Some(prover) = self.complaint_prover.clone() else {
            return Ok(0);
        };
        let Some(row) = self.with_db(|c| store::election(c, eid))? else {
            return Ok(0);
        };
        if !row.params.verified() || row.secrets_destroyed {
            return Ok(0);
        }
        let threads = self.complaint_threads.max(1);
        let limit = u32::try_from(threads * 2).unwrap_or(u32::MAX);
        let due = self.with_db(|c| store::due_complaints(c, eid, now_ms(), limit))?;
        if due.is_empty() {
            return Ok(0);
        }
        let Some(seed) = self.load_seed(&row)? else {
            return Ok(0);
        };
        let ek = decode::<WardenElectionKey>(&row.election_key)?.ek;
        let (params, index) = (&row.params, row.my_index);
        let prove = |q: &store::QueuedComplaint| -> Result<Vec<u8>, String> {
            let bytes = self
                .with_db(|c| match q.at {
                    Some((n, pos)) => store::package_bytes(c, eid, n, pos),
                    None => match store::quarantined_bytes(c, eid, &q.digest)? {
                        Some(b) => Ok(Some(b)),
                        None => store::zero_package_bytes(c, eid, &q.digest),
                    },
                })
                .map_err(|e| e.to_string())?
                .ok_or("package bytes missing")?;
            let pkg = parse_package(params, &bytes).map_err(|e| e.to_string())?;
            let (ct, ctx, h) =
                complaint_inputs(index, &pkg).ok_or("index outside the committee")?;
            // A panicking prover is one failed attempt of this package, retried with backoff.
            let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                prover.prove(params, index, &seed, &ek, ct, &ctx, h)
            }))
            .map_err(|_| "complaint prover panicked".to_string())?;
            let proof = proved.map_err(|e| e.to_string())?;
            if proof.len() > MAX_COMPLAINT_PROOF_BYTES {
                return Err("proof over MAX_COMPLAINT_PROOF_BYTES".into());
            }
            Ok(proof)
        };
        let _ = wardens_protocol::parallel::first_failure(&due, threads, |q| {
            let r = match prove(q) {
                Ok(proof) => self.with_db(|c| store::record_proof(c, eid, &q.digest, &proof)),
                Err(why) => {
                    let base = self.timeouts.complaint_retry.as_millis();
                    let delay = base
                        .saturating_mul(1u128 << q.attempts.min(16))
                        .min(300_000);
                    let next = now_ms().saturating_add(i64::try_from(delay).unwrap_or(300_000));
                    tracing::warn!(election = %hex32(eid), attempts = q.attempts + 1, error = %why,
                        "complaint proof failed; retrying later");
                    self.with_db(|c| store::record_failure(c, eid, &q.digest, next, &why))
                }
            };
            if let Err(e) = r {
                tracing::warn!(election = %hex32(eid), error = %e, "complaint not recorded");
            }
            Ok::<(), ()>(())
        });
        Ok(due.len())
    }

    /// Opens every unopened package of `batch` (or all) and persists only `ok | bad_transport`
    /// (D8: shares and `K_i` stay in zeroizing memory). Without a seed nothing can be opened.
    /// In a verified election each package that does not open is queued for a complaint.
    pub(crate) fn open_unopened(
        self: &Arc<Self>,
        eid: &ElectionId,
        batch: Option<u32>,
    ) -> Result<(), NodeError> {
        let Some(row) = self.with_db(|c| store::election(c, eid))? else {
            return Ok(());
        };
        let Some(seed) = self.load_seed(&row)? else {
            return Ok(());
        };
        let dk = KemDecapsKey::from_seed(&seed);
        drop(seed);
        loop {
            let rows = self.with_db(|c| store::unopened(c, eid, batch, OPEN_CHUNK))?;
            if rows.is_empty() {
                return Ok(());
            }
            let mut results = Vec::with_capacity(rows.len());
            for p in rows {
                let t = Instant::now();
                let ok = open_one(&row.params, row.my_index, &dk, &p.bytes).is_some();
                self.metrics.opened(t.elapsed());
                let status = if ok { Status::Ok } else { Status::BadTransport };
                results.push((p.batch_no, p.position, p.digest, status));
            }
            self.with_db(|c| store::set_statuses(c, eid, &results))?;
            if row.params.verified() {
                let bad: Vec<_> = results
                    .iter()
                    .filter(|r| r.3 == Status::BadTransport)
                    .map(|r| (r.0, r.1, r.2))
                    .collect();
                if !bad.is_empty() {
                    self.with_db(|c| store::queue_complaints(c, eid, &bad))?;
                    self.kick_prover(*eid);
                }
            }
        }
    }
}

/// Result of one handler; short-lived, so its size does not matter.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Outcome {
    Reply(WardenToHub),
    /// Send nothing (ignored ceremony hook, crash point).
    #[cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
    Silent,
}

/// Work to start once the reply is queued (D6.5.6: open only after the ack).
pub(crate) struct After {
    pub(crate) eid: ElectionId,
    pub(crate) batch: u32,
}

pub(crate) type Handled = Result<(Outcome, Option<After>), NodeError>;

/// The election a push is about (route key of the per-election queues).
pub(crate) fn election_of(msg: &HubToWarden) -> Option<ElectionId> {
    match msg {
        HubToWarden::KeyCeremonyRequest { params, .. } => Some(params.election_id),
        HubToWarden::CustodyOffer { election_id, .. }
        | HubToWarden::BatchCommitted { election_id, .. }
        | HubToWarden::Finished { election_id }
        | HubToWarden::ElectionFailed { election_id, .. }
        | HubToWarden::QuarantineResolved { election_id, .. }
        | HubToWarden::FlagKey { election_id, .. } => Some(*election_id),
        HubToWarden::TallyStart { manifest } => Some(manifest.election_id),
        HubToWarden::ZeroDeal { key_set } => Some(key_set.params.election_id),
        HubToWarden::ExclusionSet { set } => Some(set.election_id),
        HubToWarden::FreezeRequest { request } => Some(request.manifest.election_id),
        HubToWarden::FreezeCertificate { certificate } => Some(certificate.freeze.election_id),
        HubToWarden::Challenge { .. }
        | HubToWarden::SessionAccepted { .. }
        | HubToWarden::Ok
        | HubToWarden::Error { .. }
        | HubToWarden::Chunk(_) => None,
    }
}

/// Node core: sk, warden id, DB, secret store, hub API, trusted set, hooks.
pub struct Node<A: HubApi> {
    pub(crate) core: Arc<Core>,
    pub(crate) api: A,
}

impl<A: HubApi> Node<A> {
    pub fn new(
        sk: WardenSigningKey,
        db: Connection,
        secrets: SecretStore,
        api: A,
        trusted: TrustedWardens,
        timeouts: NodeTimeouts,
    ) -> Node<A> {
        let warden_id = warden_id(&sk.public_key());
        Node {
            core: Arc::new(Core {
                sk,
                warden_id,
                db: Mutex::new(db),
                secrets,
                trusted,
                validator: None,
                tally_prover: None,
                complaint_prover: None,
                complaint_verifier: None,
                complaint_threads: 1,
                zero_prover: None,
                zero_verifier: None,
                selection_verifier: None,
                provers: Mutex::default(),
                prover_events: watch::Sender::new(0),
                proving_at_close: Mutex::default(),
                checked_complaints: Mutex::default(),
                timeouts,
                metrics: Metrics::default(),
                dead: watch::Sender::new(false),
                busy: watch::Sender::new(0),
                #[cfg(feature = "test-hooks")]
                hooks: hooks::NodeHooks::default(),
                #[cfg(feature = "test-hooks")]
                crashed: watch::Sender::new(false),
                #[cfg(feature = "test-hooks")]
                lied: std::sync::atomic::AtomicBool::new(false),
            }),
            api,
        }
    }

    /// Opens `<data_dir>/warden.db` and `<data_dir>/secrets` (removing stale tmp seeds).
    pub fn open(
        data_dir: &Path,
        sk: WardenSigningKey,
        api: A,
        trusted: TrustedWardens,
        timeouts: NodeTimeouts,
    ) -> Result<Node<A>, NodeError> {
        std::fs::create_dir_all(data_dir)?;
        let db = store::open(&data_dir.join(DB_FILE))?;
        let secrets = SecretStore::open(data_dir)?;
        Ok(Node::new(sk, db, secrets, api, trusted, timeouts))
    }

    /// Installs the ballot validator of verified elections; call before the node is shared.
    pub fn with_validator(mut self, validator: Option<Arc<dyn BallotValidator>>) -> Node<A> {
        match Arc::get_mut(&mut self.core) {
            Some(core) => core.validator = validator,
            None => tracing::error!("with_validator called on a shared node; not installed"),
        }
        self
    }

    /// Installs the tally prover of verified elections; call before the node is shared.
    pub fn with_tally_prover(mut self, prover: Option<Arc<dyn TallyProver>>) -> Node<A> {
        match Arc::get_mut(&mut self.core) {
            Some(core) => core.tally_prover = prover,
            None => tracing::error!("with_tally_prover called on a shared node; not installed"),
        }
        self
    }

    /// Installs the complaint prover and verifier of verified elections; call before the node is
    /// shared.
    pub fn with_complaints(
        mut self,
        prover: Option<Arc<dyn ComplaintProver>>,
        verifier: Option<Arc<dyn ComplaintVerifier>>,
    ) -> Node<A> {
        match Arc::get_mut(&mut self.core) {
            Some(core) => {
                core.complaint_prover = prover;
                core.complaint_verifier = verifier;
            }
            None => tracing::error!("with_complaints called on a shared node; not installed"),
        }
        self
    }

    /// Installs the zero prover and verifier and the selection verifier of verified elections;
    /// call before the node is shared.
    pub fn with_revotes(
        mut self,
        zero_prover: Option<Arc<dyn ZeroProver>>,
        zero_verifier: Option<Arc<dyn ZeroVerifier>>,
        selection_verifier: Option<Arc<dyn SelectionVerifier>>,
    ) -> Node<A> {
        match Arc::get_mut(&mut self.core) {
            Some(core) => {
                core.zero_prover = zero_prover;
                core.zero_verifier = zero_verifier;
                core.selection_verifier = selection_verifier;
            }
            None => tracing::error!("with_revotes called on a shared node; not installed"),
        }
        self
    }

    /// Complaints proved at once; call before the node is shared.
    pub fn with_complaint_threads(mut self, threads: usize) -> Node<A> {
        match Arc::get_mut(&mut self.core) {
            Some(core) => core.complaint_threads = threads.max(1),
            None => tracing::error!("with_complaint_threads called on a shared node; not set"),
        }
        self
    }

    /// Installs test hooks; call before the node is shared.
    #[cfg(feature = "test-hooks")]
    pub fn with_hooks(mut self, hooks: hooks::NodeHooks) -> Node<A> {
        match Arc::get_mut(&mut self.core) {
            Some(core) => core.hooks = hooks,
            None => tracing::error!("with_hooks called on a shared node; hooks not installed"),
        }
        self
    }

    pub fn warden_id(&self) -> WardenId {
        self.core.warden_id
    }

    /// Logs an error for each open verified election this node cannot serve: without a
    /// validator it acks no batch, without a tally prover it publishes nothing.
    pub fn log_unservable_verified(&self) -> Result<(), NodeError> {
        let core = &self.core;
        for eid in core.with_db(|c| store::non_terminal(c))? {
            let Some(row) = core.with_db(|c| store::election(c, &eid))? else {
                continue;
            };
            if !row.params.verified() {
                continue;
            }
            if core.validator.is_none() {
                tracing::error!(election = %hex32(&eid), "verified election, but no ballot validator: no batch will be acked");
            }
            if core.tally_prover.is_none() {
                tracing::error!(election = %hex32(&eid), "verified election, but no tally prover: no sum or abstain will be published");
            }
            if core.zero_prover.is_none()
                || core.zero_verifier.is_none()
                || core.selection_verifier.is_none()
            {
                tracing::error!(election = %hex32(&eid), "verified election, but no zero prover, zero verifier or selection verifier: no zero package dealt or freeze acked");
            }
            if core.complaint_prover.is_none() || core.complaint_verifier.is_none() {
                tracing::error!(election = %hex32(&eid), "verified election, but no complaint prover or verifier: no complaint will be proved or checked");
            }
        }
        Ok(())
    }

    pub fn metrics(&self) -> Snapshot {
        self.core.metrics.snapshot()
    }

    /// True after `kill` or a crash point: the node sends and stores nothing more.
    pub fn is_dead(&self) -> bool {
        self.core.is_dead()
    }

    /// Resolves when no background open task is running (preflight F20).
    pub async fn idle(&self) {
        let mut rx = self.core.busy.subscribe();
        let _ = rx.wait_for(|n| *n == 0).await;
    }

    /// Handles one hub push and returns the response message (the session layer adds the push
    /// id). Errors become `WardenToHub::Error{code, detail}`.
    pub async fn handle_push(&self, msg: HubToWarden) -> Option<WardenToHub> {
        let mut out = None;
        self.handle_push_then(msg, |reply| out = reply).await;
        out
    }

    /// Handles one push, hands the reply to `send` (which queues it on the socket), and only
    /// then starts follow-up work such as opening the acked packages.
    pub(crate) async fn handle_push_then(
        &self,
        msg: HubToWarden,
        send: impl FnOnce(Option<WardenToHub>),
    ) {
        let (reply, after) = self.dispatch(msg).await;
        send(reply);
        if let Some(After { eid, batch }) = after
            && !self.core.is_dead()
        {
            self.core.spawn_open(eid, Some(batch));
        }
    }

    async fn dispatch(&self, msg: HubToWarden) -> (Option<WardenToHub>, Option<After>) {
        if self.core.is_dead() {
            return (None, None);
        }
        let eid = election_of(&msg);
        let res: Handled = match msg {
            HubToWarden::KeyCeremonyRequest {
                params,
                organizer_sig,
            } => self
                .on_key_ceremony(params, organizer_sig)
                .await
                .map(|o| (o, None)),
            HubToWarden::FlagKey {
                election_id,
                index,
                ct,
                tag,
            } => self
                .on_flag_key(election_id, index, ct, tag)
                .await
                .map(|o| (o, None)),
            HubToWarden::ZeroDeal { key_set } => {
                self.on_zero_deal(key_set).await.map(|o| (o, None))
            }
            HubToWarden::CustodyOffer {
                election_id,
                batch_no,
                prev_head,
                d_b,
                packages,
                proofs,
            } => {
                self.on_custody_offer(election_id, batch_no, prev_head, d_b, packages, proofs)
                    .await
            }
            HubToWarden::BatchCommitted {
                election_id,
                batch_no,
                d_b,
                log_head,
            } => self
                .on_batch_committed(election_id, batch_no, d_b, log_head)
                .await
                .map(|o| (o, None)),
            HubToWarden::TallyStart { manifest } => {
                self.on_tally_start(&manifest).await.map(|o| (o, None))
            }
            HubToWarden::ExclusionSet { set } => {
                self.on_exclusion_set(&set).await.map(|o| (o, None))
            }
            HubToWarden::FreezeRequest { request } => {
                self.on_freeze_request(&request).await.map(|o| (o, None))
            }
            HubToWarden::FreezeCertificate { certificate } => self
                .on_freeze_certificate(&certificate)
                .await
                .map(|o| (o, None)),
            HubToWarden::Finished { election_id } => self
                .on_terminal(election_id, ElectionState::Finished)
                .await
                .map(|o| (o, None)),
            HubToWarden::ElectionFailed {
                election_id,
                reason,
            } => self
                .on_terminal(election_id, ElectionState::Failed(reason))
                .await
                .map(|o| (o, None)),
            // Only stops work on packages that are not logged (`store::resolve_quarantined`).
            HubToWarden::QuarantineResolved {
                election_id,
                digests,
            } => self
                .core
                .db(move |c| store::resolve_quarantined(c, &election_id, &digests))
                .await
                .map(|()| (Outcome::Reply(WardenToHub::Ok), None)),
            // Responses to warden-initiated frames: never answered (preflight F1 rule 7).
            HubToWarden::Ok | HubToWarden::Error { .. } => return (None, None),
            HubToWarden::Challenge { .. }
            | HubToWarden::SessionAccepted { .. }
            | HubToWarden::Chunk(_) => Err(NodeError::refused(
                ErrorCode::BadRequest,
                "handshake frame after the handshake, or a chunk outside a transfer",
            )),
        };
        match res {
            Ok((Outcome::Reply(m), after)) => (Some(m), after),
            Ok((Outcome::Silent, _)) => (None, None),
            Err(NodeError::Stopped) => (None, None),
            Err(e) => {
                let code = e.code();
                let election = eid.as_ref().map(hex32).unwrap_or_default();
                if code == ErrorCode::ConflictingTallyInput {
                    tracing::error!(%election, error = %e, "push refused: conflicting tally input");
                } else {
                    tracing::warn!(%election, ?code, error = %e, "push refused");
                }
                (
                    Some(WardenToHub::Error {
                        code,
                        detail: e.to_string(),
                    }),
                    None,
                )
            }
        }
    }
}
