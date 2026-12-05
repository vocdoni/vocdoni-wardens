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

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use tokio::sync::watch;
use wardens_crypto::{KemDecapsKey, KemSeed, WardenSigningKey};
use wardens_protocol::ceremony::{WardenElectionKey, seed_matches_commit};
use wardens_protocol::complaint::{ComplaintProver, ComplaintVerifier};
use wardens_protocol::package::{open_share, parse_package};
use wardens_protocol::params::{ElectionParams, TrustedWardens, warden_id};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally_proof::TallyProver;
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub, decode, hex32};
use wardens_protocol::{ElectionId, WardenId};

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

    /// Opens every unopened package of `batch` (or all) and persists only `ok | bad_transport`
    /// (D8: shares and `K_i` stay in zeroizing memory). Without a seed nothing can be opened.
    pub(crate) fn open_unopened(
        &self,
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
        }
    }
}

/// Result of one handler.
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
        | HubToWarden::ElectionFailed { election_id, .. } => Some(*election_id),
        HubToWarden::TallyStart { manifest } => Some(manifest.election_id),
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
                timeouts,
                metrics: Metrics::default(),
                dead: watch::Sender::new(false),
                busy: watch::Sender::new(0),
                #[cfg(feature = "test-hooks")]
                hooks: hooks::NodeHooks::default(),
                #[cfg(feature = "test-hooks")]
                crashed: watch::Sender::new(false),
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
