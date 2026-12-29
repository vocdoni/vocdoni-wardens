//! Warden node of the wardens PoC (spec D5.3, D6.5-D6.8, D7.2-D7.8, D8).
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

pub(crate) mod announce;
pub(crate) mod bodies;
pub mod budget;
pub mod catchup;
pub mod ceremony;
pub mod config;
pub mod custody;
pub mod error;
pub(crate) mod fetch;
#[cfg(feature = "test-hooks")]
pub mod hooks;
pub mod hub_api;
pub mod identity;
pub mod metrics;
pub mod reconcile;
pub(crate) mod record;
pub mod secrets;
pub mod session;
pub mod store;
pub mod tally;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use tokio::sync::watch;
use wardens_ballot::validator::PolicyValidator;
use wardens_crypto::lattice::{Commitment, Matrix, Opening, check};
use wardens_crypto::{
    Ciphertext, KemDecapsKey, KemSeed, WardenSigningKey, ballot_ctx, lattice_seed,
};
use wardens_protocol::ceremony::{WardenElectionKey, seed_matches_commit};
use wardens_protocol::complaint::{
    ComplaintError, ComplaintProver, ComplaintVerifier, prove_complaint,
};
use wardens_protocol::credential::CspPublicKey;
use wardens_protocol::error::{OpenError, PackageError};
use wardens_protocol::package::{
    BallotEnvelope, PACKAGE_VERSION, Package, PackageForm, PackageLayout, check_share,
    kem_ct_digest, parse_package,
};
use wardens_protocol::params::{
    Census, CensusEntry, ElectionParams, Eligibility, MAX_CENSUS_WEIGHT, MAX_TALLY_DEADLINE,
    TrustedWardens, warden_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::LoggedPackage;
use wardens_protocol::vacuum::VacuumPace;
use wardens_protocol::wire::MAX_COMPLAINT_PROOF_BYTES;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub, decode, hex32};
use wardens_protocol::{Digest, ElectionId, VoterId, WardenId};

pub use config::{NodeTimeouts, Proofs, WardenConfig};
pub use error::NodeError;
pub use session::{WardenHandle, run};

use crate::bodies::{BodyFetcher, BodySink};
use crate::budget::ProvingBudget;
use crate::hub_api::HubApi;
use crate::metrics::{Metrics, Snapshot};
use crate::secrets::{SecretError, SecretStore};
use crate::store::{ElectionRow, Status, StoreError};

/// The warden DB file inside the data dir.
pub const DB_FILE: &str = "warden.db";

/// `warden check-upgrade`: [`store::check_upgrade`] on the data dir's database.
pub fn check_upgrade(data_dir: &std::path::Path) -> Result<String, NodeError> {
    Ok(store::check_upgrade(&data_dir.join(DB_FILE))?)
}

/// `warden policy`: the stored policy bytes of one election, read only.
pub fn stored_policy(
    data_dir: &std::path::Path,
    eid: &ElectionId,
) -> Result<Option<Vec<u8>>, NodeError> {
    let conn = rusqlite::Connection::open_with_flags(
        data_dir.join(DB_FILE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(StoreError::from)?;
    Ok(store::stored_policy(&conn, eid)?)
}

/// `warden downgrade-schema [VERSION]`: back to `to` (one version back by default), 18 to 17
/// ([`store::downgrade_to_17`], refused while an election is live), 16 to 15
/// ([`store::downgrade_to_15`], 64 MiB a transaction) then 15 to 14 ([`store::downgrade_to_14`]).
/// Schema 17 does not go back: its elections are verified-only, with stored policies, and the
/// previous builds cannot serve them (SPEC.md "Signals, timeouts and versions").
pub fn downgrade_schema(data_dir: &std::path::Path, to: Option<i64>) -> Result<i64, NodeError> {
    let _lock = store::lock_data_dir(data_dir)?;
    let path = data_dir.join(DB_FILE);
    let mut v = store::schema_version(&path)?;
    let to = to.unwrap_or(v - 1);
    if v == 17 || (v == 18 && to < 17) {
        return Err(store::StoreError::Schema(
            "schema 17 does not go back: keep this build, or wipe the data directory and run \
             the previous one"
                .into(),
        )
        .into());
    }
    if !(14..v).contains(&to) {
        return Err(
            store::StoreError::Schema(format!("version {v} does not go back to {to}")).into(),
        );
    }
    while v > to {
        match v {
            18 => store::downgrade_to_17(&path)?,
            16 => store::downgrade_to_15(&path, 64 << 20)?,
            15 => store::downgrade_to_14(&path)?,
            _ => return Err(store::StoreError::Schema(format!("version {v}")).into()),
        }
        v -= 1;
    }
    Ok(v)
}

/// `warden vacuum`: [`store::vacuum`] on the data dir's database; the warden must be stopped.
pub fn vacuum(data_dir: &std::path::Path) -> Result<store::Vacuumed, NodeError> {
    let _lock = store::lock_data_dir(data_dir)?;
    Ok(store::vacuum(&data_dir.join(DB_FILE))?)
}
/// Packages opened per DB round trip.
const OPEN_CHUNK: u32 = 256;

/// State shared by the handlers, the background opens and the session layer.
pub(crate) struct Core {
    pub(crate) sk: WardenSigningKey,
    pub(crate) warden_id: WardenId,
    db: Mutex<Connection>,
    pub(crate) secrets: SecretStore,
    pub(crate) trusted: TrustedWardens,
    /// Checks every ballot proof against the election's registered policy.
    pub(crate) validator: Arc<dyn PolicyValidator>,
    /// Proves this warden's complaints and checks everyone's.
    pub(crate) complaint_prover: Arc<dyn ComplaintProver>,
    pub(crate) complaint_verifier: Arc<dyn ComplaintVerifier>,
    /// Shared by the complaint proofs of every election.
    pub(crate) budget: ProvingBudget,
    /// Each election's lattice matrix, expanded once (public data).
    matrices: Mutex<HashMap<ElectionId, Arc<Matrix>>>,
    /// Each CSP election's key, decoded on its first credential (public data).
    csp_keys: Mutex<HashMap<ElectionId, CspPublicKey>>,
    /// Elections with a prover task running; the flag asks it for one more pass.
    provers: Mutex<HashMap<ElectionId, bool>>,
    /// Bumped after each prover pass, so the session re-sends progress or the Ready.
    pub(crate) prover_events: watch::Sender<u64>,
    /// Elections closed while complaints are still being proved (progress messages).
    pub(crate) proving_at_close: Mutex<HashSet<ElectionId>>,
    /// Verified close: the final packages that do not open here, per election and bound
    /// `manifest_head`. The log is fixed once bound and `open_all` has set every status, so
    /// the progress ticks do not reread it.
    pub(crate) unopenable_finals: Mutex<HashMap<ElectionId, (Digest, Arc<UnopenableFinals>)>>,
    /// Complaints of other wardens already checked: `(election, index, digest, proof digest)`.
    pub(crate) checked_complaints: Mutex<HashSet<(ElectionId, u8, Digest, Digest)>>,
    /// Signatures of complaint uploads still in progress, by `(election, package digest)`: a
    /// retry re-sends the same signed bytes (the proof is written once).
    pub(crate) upload_sigs: Mutex<HashMap<(ElectionId, Digest), Vec<u8>>>,
    /// Per election, what the last offer of its pending batch passed (`custody::CheckedOffer`).
    pub(crate) checked_offers: Mutex<HashMap<ElectionId, custody::CheckedOffer>>,
    pub(crate) timeouts: NodeTimeouts,
    pub(crate) metrics: Metrics,
    /// Preflight F11: set by `kill()` and by crash points; every loop selects on it and the
    /// store refuses every access after it is set.
    pub(crate) dead: watch::Sender<bool>,
    /// Running background open tasks per election (`Node::idle`, `Node::idle_for`).
    busy: watch::Sender<HashMap<ElectionId, usize>>,
    /// Serializes seed loads with seed destruction: once `destroy_election` returns, no load
    /// can start (SPEC.md "Secret lifecycle").
    seed_lock: Mutex<()>,
    /// Woken after each destruction: the purge task starts at once (SPEC.md "Retention").
    pub(crate) purge_wake: tokio::sync::Notify,
    /// Held by the one purge running.
    purge_lock: Mutex<()>,
    /// Outages of the hub, for their log lines.
    pub(crate) hub_reach: reconcile::HubReach,
    /// Custody offers and commits being handled; the vacuum pauses meanwhile.
    offers_in_flight: AtomicUsize,
    /// The vacuum run in progress, kept across the passes that pause it.
    vacuum: Mutex<VacuumPace>,
    /// Reads bodies (`fetch.rs`) and records what passed (`record.rs`); started on first use,
    /// since the builders (`with_hooks`, ...) need the only reference to the core.
    pub(crate) fetcher: OnceLock<Arc<dyn BodyFetcher>>,
    pub(crate) sink: OnceLock<Arc<dyn BodySink>>,
    /// The elections that take bodies, and the announcements' rate (`announce.rs`).
    pub(crate) gate: announce::Gate,
    /// This member's seats on the body route, from the live session's `SessionAccepted`.
    fetch_token: Mutex<[u8; 32]>,
    /// `--body-mirror`, read by the fetcher.
    pub(crate) body_mirrors: Vec<config::Url>,
    #[cfg(feature = "test-hooks")]
    pub(crate) hooks: hooks::NodeHooks,
    #[cfg(feature = "test-hooks")]
    pub(crate) crashed: watch::Sender<bool>,
    /// `NodeHooks::nack_openable` lied already.
    #[cfg(feature = "test-hooks")]
    pub(crate) lied: std::sync::atomic::AtomicBool,
}

/// Longest vacuum pass; the purge task starts the next after [`session::VACUUM_RETRY`].
pub const VACUUM_PASS: Duration = Duration::from_secs(5);

/// One custody offer or commit being handled (`Core::offer_in_flight`).
pub struct InFlightOffer(Arc<Core>);

impl Drop for InFlightOffer {
    fn drop(&mut self) {
        self.0.offers_in_flight.fetch_sub(1, Ordering::AcqRel);
    }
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

/// The form of the packages of an offer or a caught-up batch: the public one, as logged
/// (SPEC.md "Ballot package").
pub(crate) const OFFER_FORM: PackageForm = PackageForm::Public;

/// A stored package, parsed: the public form.
pub(crate) fn parse_stored(params: &ElectionParams, bytes: &[u8]) -> Result<Package, PackageError> {
    parse_package(params, bytes)
}

/// Whether a stored package opens toward warden `index` with `ct`: `Some(false)` is
/// `bad_transport`, `None` a `ct` not bound to `cd_i` (a fault that says nothing of the voter,
/// SPEC.md "Custody"). `unbound` is the `skip_ct_check` kill switch, read with `test-hooks` only.
pub(crate) fn check_one(
    params: &ElectionParams,
    matrix: &Matrix,
    index: u8,
    dk: &KemDecapsKey,
    bytes: &[u8],
    ct: &[u8],
    unbound: bool,
) -> Option<bool> {
    let ct = Ciphertext::from_slice(ct).ok()?;
    #[cfg_attr(not(feature = "test-hooks"), allow(unused_mut))]
    let Ok(mut pkg) = parse_stored(params, bytes) else {
        return Some(false);
    };
    #[cfg(feature = "test-hooks")]
    if unbound
        && let Some(cd) = usize::from(index)
            .checked_sub(1)
            .and_then(|i| pkg.cds.get_mut(i))
    {
        *cd = kem_ct_digest(&ct);
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = unbound;
    match check_share(params, matrix, index, dk, &pkg, &ct) {
        Ok(_) => Some(true),
        Err(OpenError::CtMismatch) => None,
        Err(_) => Some(false),
    }
}

/// Warden `index`'s opening of a stored public-form package, parsing only the header and that
/// slot: as [`check_share`] for a package that passed admission or catch-up (SPEC.md "Tally").
/// `CtMismatch` if `ct` is not bound to `cd_i`; `None` if the slot does not open.
pub fn open_own_slot(
    params: &ElectionParams,
    matrix: &Matrix,
    index: u8,
    dk: &KemDecapsKey,
    bytes: &[u8],
    ct: &[u8],
) -> Result<Option<Opening>, OpenError> {
    let layout = PackageLayout::new(params);
    if bytes.len() != layout.public_len() || bytes.first() != Some(&PACKAGE_VERSION) {
        return Ok(None);
    }
    let header = |r: std::ops::Range<usize>| -> Option<[u8; 32]> { bytes.get(r)?.try_into().ok() };
    let (Some(eid), Some(voter), Some(nonce), Some(weight), Some(cd)) = (
        header(1..33),
        header(33..65),
        header(65..97),
        bytes.get(97..105).and_then(|w| w.try_into().ok()),
        layout.cd_range(index).and_then(|r| bytes.get(r)),
    ) else {
        return Ok(None);
    };
    let weight = u64::from_le_bytes(weight);
    if eid != params.election_id || !(1..=MAX_CENSUS_WEIGHT).contains(&weight) {
        return Ok(None);
    }
    let ct = Ciphertext::from_slice(ct).map_err(|_| OpenError::CtMismatch)?;
    if cd != kem_ct_digest(&ct).as_slice() {
        return Err(OpenError::CtMismatch);
    }
    let (Some(t0), Some(t1)) = (layout.public_t0_range(index), layout.public_t1_range(index))
    else {
        return Ok(None);
    };
    let Some(Ok(c)) = (bytes.get(t0.start..t1.end)).map(|b| Commitment::read(b, layout.nf)) else {
        return Ok(None);
    };
    let seed = lattice_seed(&dk.decaps(&ct), &ballot_ctx(&eid, &voter, &nonce), index);
    Ok(check(matrix, &seed, &c))
}

/// The final packages of a manifest log that do not open here, by digest.
pub(crate) type UnopenableFinals = std::collections::BTreeMap<Digest, LoggedPackage>;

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

struct BusyGuard(Arc<Core>, ElectionId);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.busy.send_modify(|m| {
            if let Some(n) = m.get_mut(&self.1) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    m.remove(&self.1);
                }
            }
        });
    }
}

/// Swaps the CSP key of `params` for the cached one of its election; a key other than the
/// cached one replaces it.
fn share_csp_key(keys: &mut HashMap<ElectionId, CspPublicKey>, params: &mut ElectionParams) {
    if let Eligibility::Csp { csp_pk, .. } = &mut params.eligibility {
        let cached = keys
            .entry(params.election_id)
            .or_insert_with(|| csp_pk.clone());
        if cached != csp_pk {
            *cached = csp_pk.clone();
        }
        *csp_pk = cached.clone();
    }
}

impl Core {
    fn lock(&self) -> MutexGuard<'_, Connection> {
        // A panic inside a closure unwinds through rusqlite's transaction guard, which rolls
        // back, so the connection itself is still usable.
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// In census mode, the stored census entries of the voters `envelopes` name, read by index
    /// so no whole census is held; a census election without a stored census is refused. A CSP
    /// election has no census: `None`.
    pub(crate) fn batch_census(
        &self,
        params: &ElectionParams,
        envelopes: &[BallotEnvelope],
    ) -> Result<Option<Census>, NodeError> {
        if params.csp_key().is_some() {
            return Ok(None);
        }
        let eid = &params.election_id;
        let ids: HashSet<VoterId> = envelopes
            .iter()
            .map(|e| custody::voter_id_of(&e.package))
            .collect();
        let entries = self.with_db(|c| {
            if !store::has_census(c, eid)? {
                return Ok(None);
            }
            let mut out = Vec::with_capacity(ids.len());
            for id in &ids {
                if let Some(weight) = store::census_weight(c, eid, id)? {
                    out.push(CensusEntry {
                        voter_id: *id,
                        weight,
                    });
                }
            }
            Ok(Some(out))
        })?;
        let entries = entries.ok_or_else(|| {
            NodeError::refused(
                ErrorCode::InvalidState,
                "no census stored for this election",
            )
        })?;
        Ok(Some(Census::new(entries)))
    }

    pub(crate) fn is_dead(&self) -> bool {
        *self.dead.borrow()
    }

    /// The `skip_ct_check` test hook; always false without `test-hooks`.
    pub(crate) fn ct_check_off(&self) -> bool {
        #[cfg(feature = "test-hooks")]
        return self.hooks.skip_ct_check;
        #[cfg(not(feature = "test-hooks"))]
        false
    }

    /// The election's lattice matrix, expanded on first use (about 1 ms) and cached.
    pub(crate) fn matrix(&self, params: &ElectionParams) -> Result<Arc<Matrix>, NodeError> {
        let eid = params.election_id;
        if let Some(m) = locked(&self.matrices).get(&eid) {
            return Ok(m.clone());
        }
        let m = Matrix::for_election(&eid).map_err(|e| {
            NodeError::refused(ErrorCode::InvalidParams, format!("lattice matrix: {e}"))
        })?;
        Ok(locked(&self.matrices)
            .entry(eid)
            .or_insert_with(|| Arc::new(m))
            .clone())
    }

    /// `params` with the election's cached CSP key, so every batch shares one decoded key.
    pub(crate) fn with_csp_key(&self, mut params: ElectionParams) -> ElectionParams {
        share_csp_key(&mut locked(&self.csp_keys), &mut params);
        params
    }

    /// Drops the cached matrix, CSP key and final packages, and the body state, of an election
    /// that needs no more checks. The gate goes first, so no new state of it is made after.
    pub(crate) fn forget_election(&self, eid: &ElectionId) {
        self.gate.forget(eid);
        locked(&self.matrices).remove(eid);
        locked(&self.csp_keys).remove(eid);
        locked(&self.unopenable_finals).remove(eid);
        locked(&self.checked_offers).remove(eid);
        locked(&self.upload_sigs).retain(|(e, _), _| e != eid);
        if let Some(f) = self.fetcher.get() {
            f.forget(eid);
        }
        if let Some(s) = self.sink.get() {
            s.forget(eid);
        }
    }

    /// The fetch token of the current (or last) session; zero before the first.
    pub(crate) fn fetch_token(&self) -> [u8; 32] {
        *locked(&self.fetch_token)
    }

    /// A new session with `token`: its hub may have lost its readiness marks, so announced
    /// bodies are reported again.
    pub(crate) fn session_accepted(&self, token: [u8; 32]) {
        *locked(&self.fetch_token) = token;
        if let Some(s) = self.sink.get() {
            s.session();
        }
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
        if matches!(
            e,
            NodeError::Store(StoreError::Duplicate { .. } | StoreError::VoterCap { .. })
        ) {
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
        self.busy.send_modify(|m| *m.entry(eid).or_default() += 1);
        let guard = BusyGuard(self.clone(), eid);
        let core = self.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            #[cfg(feature = "test-hooks")]
            if let Some((e, d)) = core.hooks.open_delay
                && e == eid
            {
                std::thread::sleep(d);
            }
            if let Err(e) = core.open_unopened(&eid, batch) {
                tracing::warn!(election = %hex32(&eid), error = %e, "background open failed");
            }
        });
    }

    /// The seed retention deadline (D8): `end + MAX_TALLY_DEADLINE`, in unix seconds.
    pub(crate) fn seed_deadline(&self, row: &ElectionRow) -> u64 {
        row.end_time.saturating_add(MAX_TALLY_DEADLINE)
    }

    /// Past the retention deadline no seed use may start, whether or not the file is gone yet.
    pub(crate) fn seed_expired(&self, row: &ElectionRow) -> bool {
        now_secs() > self.seed_deadline(row)
    }

    /// Refuses once the seed is expired or recorded as destroyed (read fresh, not from `row`);
    /// long loops over one loaded key call it between chunks.
    pub(crate) fn check_seed_live(&self, row: &ElectionRow) -> Result<(), NodeError> {
        if self.seed_expired(row) {
            return Err(NodeError::refused(
                ErrorCode::InvalidState,
                "past end + MAX_TALLY_DEADLINE; the seed is not used",
            ));
        }
        let eid = row.election_id;
        if self.with_db(|c| store::secrets_destroyed(c, &eid))? {
            return Err(NodeError::refused(
                ErrorCode::InvalidState,
                "the election's seed is destroyed",
            ));
        }
        Ok(())
    }

    /// Reads `rho_i` and checks it in constant time against this warden's seed commitment `g_i`.
    /// Refused after expiry or destruction; a missing, replaced or damaged file of a live election
    /// is an error, so such a seed never decides that a package does not open.
    pub(crate) fn load_seed(&self, row: &ElectionRow) -> Result<KemSeed, NodeError> {
        let eid = &row.election_id;
        let _gate = locked(&self.seed_lock);
        self.check_seed_live(row)?;
        let Some(seed) = self.secrets.read_seed(eid)? else {
            tracing::error!(election = %hex32(eid), "seed file missing for a live election; refusing to act on it");
            return Err(NodeError::refused(
                ErrorCode::InvalidState,
                "seed file missing for a live election",
            ));
        };
        let key = decode::<WardenElectionKey>(&row.election_key)?;
        if !seed_matches_commit(eid, row.my_index, &seed, &key.g) {
            tracing::error!(election = %hex32(eid), "seed file does not match the published seed commitment; refusing to use it");
            return Err(SecretError::CommitmentMismatch.into());
        }
        Ok(seed)
    }

    /// Destroys the seed of every election past its retention deadline (D8), however busy its
    /// queue is; returns the elections destroyed.
    pub(crate) fn expire_due(&self) -> Result<Vec<ElectionId>, NodeError> {
        let horizon = now_secs().saturating_sub(MAX_TALLY_DEADLINE);
        let due = self.with_db(|c| store::expired_elections(c, horizon))?;
        for eid in &due {
            tracing::warn!(election = %hex32(eid), "past end + MAX_TALLY_DEADLINE; destroying seed");
            self.destroy_election(eid, None)?;
        }
        Ok(due)
    }

    /// Purges every destroyed election not purged yet (SPEC.md "Retention"), one bounded
    /// transaction at a time with the connection released in between, while `go()` holds; then
    /// gives the space back. A no-op while another purge runs. Returns the elections purged and
    /// whether the vacuum was cut short ([`VACUUM_PASS`], or custody work in flight).
    pub(crate) fn purge_destroyed(
        &self,
        go: &dyn Fn() -> bool,
    ) -> Result<(Vec<ElectionId>, bool), NodeError> {
        #[cfg(feature = "test-hooks")]
        if self.hooks.hold_purge {
            return Ok((Vec::new(), false));
        }
        let _one = match self.purge_lock.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return Ok((Vec::new(), false)),
        };
        // Only once the seed file is gone too (SPEC.md "Retention").
        let kept: HashSet<ElectionId> = self.secrets.list()?.into_iter().collect();
        let todo: Vec<ElectionId> = (self.with_db(|c| store::unpurged(c))?.into_iter())
            .filter(|e| !kept.contains(e))
            .collect();
        let mut done = Vec::new();
        for eid in todo {
            let (started, mut steps) = (Instant::now(), 1u32);
            while !self.with_db(|c| store::purge_step(c, &eid))? {
                if !go() {
                    return Ok((done, false));
                }
                steps += 1;
            }
            // Its policy row went with the rest: no ballot of it is checked again.
            self.validator.unregister(&eid);
            tracing::info!(
                election = %hex32(&eid),
                steps,
                ms = started.elapsed().as_millis() as u64,
                "election data purged"
            );
            done.push(eid);
        }
        // Also after a stop between a purge and its vacuum: the free list says what is left.
        let (freed, finished) = self.give_back(go)?;
        if finished
            && (freed > 0 || !done.is_empty())
            && !self.with_db(|c| store::truncate_wal(c))?
        {
            tracing::debug!("WAL not truncated after a purge: a reader holds it");
        }
        Ok((done, !finished))
    }

    /// `incremental_vacuum` steps paced to a hold budget ([`VacuumPace`]), each followed by a
    /// pause as long as itself, for at most [`VACUUM_PASS`] and none while custody work is in
    /// flight, so purges are not held up. Returns the run's pages freed and whether it ended.
    fn give_back(&self, go: &dyn Fn() -> bool) -> Result<(i64, bool), NodeError> {
        let started = Instant::now();
        let mut pace = locked(&self.vacuum);
        while go() {
            if self.offers_in_flight.load(Ordering::Acquire) > 0 || started.elapsed() > VACUUM_PASS
            {
                return Ok((pace.freed, false));
            }
            let n = pace.pages();
            // The hold is the step's run, not its wait for the connection.
            let (pages, held) = self.with_db(|c| {
                let started = Instant::now();
                #[cfg(feature = "test-hooks")]
                if let Some(h) = &self.hooks.slow_vacuum_step {
                    h(n);
                }
                Ok((store::vacuum_step(c, n)?, started.elapsed()))
            })?;
            if pages == 0 {
                let run = std::mem::take(&mut *pace);
                if run.freed > 0 {
                    tracing::info!(
                        pages = run.freed,
                        steps = run.steps,
                        held_ms = run.held.as_millis() as u64,
                        max_hold_ms = run.max_hold.as_millis() as u64,
                        "incremental vacuum gave space back"
                    );
                }
                return Ok((run.freed, true));
            }
            std::thread::sleep(pace.record(pages, held));
        }
        Ok((pace.freed, false))
    }

    /// Counts a custody offer or commit being handled until the guard drops; the vacuum waits.
    pub(crate) fn offer_in_flight(self: &Arc<Self>) -> InFlightOffer {
        self.offers_in_flight.fetch_add(1, Ordering::AcqRel);
        InFlightOffer(self.clone())
    }

    /// When [`Core::expire_due`] has work next: the earliest retention deadline still pending.
    pub(crate) fn next_expiry(&self) -> Result<Option<u64>, NodeError> {
        let end = self.with_db(|c| store::earliest_live_end(c))?;
        Ok(end.map(|e| e.saturating_add(MAX_TALLY_DEADLINE).saturating_add(1)))
    }

    /// Starts the background prover of `eid` (or asks the running one for another pass). It
    /// proves due complaints within the proving budget, persists each proof, and retries a
    /// failed one with backoff without holding up the others.
    pub(crate) fn kick_prover(self: &Arc<Self>, eid: ElectionId) {
        if self.is_dead() {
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
        let prover = self.complaint_prover.clone();
        let Some(row) = self.with_db(|c| store::election(c, eid))? else {
            return Ok(0);
        };
        if row.secrets_destroyed || self.seed_expired(&row) {
            return Ok(0);
        }
        let threads = self.budget.slots();
        let limit = u32::try_from(threads * 2).unwrap_or(u32::MAX);
        let due = self.with_db(|c| store::due_complaints(c, eid, now_ms(), limit))?;
        if due.is_empty() {
            return Ok(0);
        }
        let ek = decode::<WardenElectionKey>(&row.election_key)?.ek;
        let (params, index) = (&row.params, row.my_index);
        let matrix = self.matrix(params)?;
        let prove = |q: &store::QueuedComplaint| -> Result<Vec<u8>, Failed> {
            let (bytes, ct) = self
                .with_db(|c| {
                    Ok(match q.at {
                        Some((n, pos)) => (
                            store::package_bytes(c, eid, n, pos)?,
                            store::own_ct(c, eid, n, pos)?,
                        ),
                        None => (
                            store::quarantined_bytes(c, eid, &q.digest)?,
                            store::quarantined_ct(c, eid, &q.digest)?,
                        ),
                    })
                })
                .map_err(|e| Failed::Retry(e.to_string()))?;
            let bytes = bytes.ok_or_else(|| Failed::Retry("package bytes missing".into()))?;
            // SPEC.md "Custody": no complaint without this warden's own, bound ciphertext.
            let ct = ct
                .and_then(|ct| Ciphertext::from_slice(&ct).ok())
                .ok_or_else(|| Failed::Retry("own ciphertext missing".into()))?;
            let pkg = parse_stored(params, &bytes).map_err(|e| Failed::Retry(e.to_string()))?;
            // A panicking prover is one failed attempt of this package, retried with backoff.
            let blob = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _slot = self.budget.acquire();
                // Loaded only once a slot is held, so the expiry check is the last word before
                // this use; a proof already running when the seed expires may finish.
                let seed = self
                    .load_seed(&row)
                    .map_err(|e| Failed::Retry(e.to_string()))?;
                self.complaint_blob(
                    prover.as_ref(),
                    params,
                    &matrix,
                    index,
                    &seed,
                    &ek,
                    &pkg,
                    &ct,
                )
                .map_err(|e| match e {
                    ComplaintError::Opens => Failed::Opens,
                    e => Failed::Retry(e.to_string()),
                })
            }))
            .map_err(|_| Failed::Retry("complaint prover panicked".into()))??;
            if blob.len() > MAX_COMPLAINT_PROOF_BYTES {
                return Err(Failed::Retry("proof over MAX_COMPLAINT_PROOF_BYTES".into()));
            }
            Ok(blob)
        };
        let _ = wardens_protocol::parallel::first_failure(&due, threads, |q| {
            let r = match prove(q) {
                Ok(proof) => self.with_db(|c| store::record_proof(c, eid, &q.digest, &proof)),
                // Its status says it does not open, its own seed says it does: no complaint.
                Err(Failed::Opens) => {
                    tracing::error!(election = %hex32(eid), package = %hex32(&q.digest),
                        "internal error: a package that did not open here opens under its seed; not listed");
                    self.with_db(|c| store::refuse_complaint(c, eid, &q.digest))
                }
                Err(Failed::Retry(why)) => {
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

    /// This warden's complaint blob against `pkg` ([`prove_complaint`]). A lying test warden
    /// skips its refusal of a seed that opens.
    #[allow(clippy::too_many_arguments)]
    fn complaint_blob(
        &self,
        prover: &dyn ComplaintProver,
        params: &ElectionParams,
        matrix: &Matrix,
        index: u8,
        seed: &KemSeed,
        ek: &[u8],
        pkg: &Package,
        ct: &Ciphertext,
    ) -> Result<Vec<u8>, ComplaintError> {
        #[cfg(feature = "test-hooks")]
        if self.hooks.list_openable || self.hooks.nack_openable {
            let (_, ctx, _) = wardens_protocol::complaint::complaint_inputs(index, pkg)
                .ok_or_else(|| ComplaintError::Invalid("index outside the committee".into()))?;
            let (claim, proof) = prover.prove(params, index, seed, ek, ct, &ctx)?;
            return Ok(wardens_protocol::complaint::encode_complaint(
                &claim, ct, &proof,
            ));
        }
        prove_complaint(prover, params, matrix, index, seed, ek, pkg, ct)
    }

    /// Opens the unopened packages of `batch` (or all) and persists only `ok | bad_transport` (D8):
    /// nothing after expiry or destruction, an error for a live election without a usable seed.
    /// In a verified election each package that does not open is queued for a complaint.
    pub(crate) fn open_unopened(
        self: &Arc<Self>,
        eid: &ElectionId,
        batch: Option<u32>,
    ) -> Result<(), NodeError> {
        let Some(row) = self.with_db(|c| store::election(c, eid))? else {
            return Ok(());
        };
        if row.secrets_destroyed || self.seed_expired(&row) {
            return Ok(());
        }
        let mut key: Option<(KemDecapsKey, Arc<Matrix>)> = None;
        loop {
            let rows = self.with_db(|c| store::unopened(c, eid, batch, OPEN_CHUNK))?;
            if rows.is_empty() {
                return Ok(());
            }
            self.check_seed_live(&row)?;
            // The seed is read only when a package waits for it.
            let (dk, matrix) = match &key {
                Some(k) => k,
                None => {
                    let seed = self.load_seed(&row)?;
                    let dk = KemDecapsKey::from_seed(&seed);
                    drop(seed);
                    key.insert((dk, self.matrix(&row.params)?))
                }
            };
            let mut results = Vec::with_capacity(rows.len());
            let mut unbound = Vec::new();
            for p in rows {
                let t = Instant::now();
                let ok = check_one(
                    &row.params,
                    matrix,
                    row.my_index,
                    dk,
                    &p.bytes,
                    &p.ct,
                    self.ct_check_off(),
                );
                self.metrics.opened(t.elapsed());
                match ok {
                    Some(ok) => {
                        let status = if ok { Status::Ok } else { Status::BadTransport };
                        results.push((p.batch_no, p.position, p.digest, status));
                    }
                    None => unbound.push((p.batch_no, p.position)),
                }
            }
            // A stored ciphertext that no longer hashes to its cd_i is dropped for a repair; its
            // package stays unopened (SPEC.md "Custody").
            for (n, pos) in unbound {
                tracing::error!(election = %hex32(eid), batch = n, position = pos,
                    "stored own ciphertext does not match its package; dropped for a repair");
                self.with_db(|c| store::drop_own_ct(c, eid, n, pos))?;
            }
            self.with_db(|c| store::set_statuses(c, eid, &results))?;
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

/// Why a complaint was not proved.
enum Failed {
    /// The claimed seed opens the commitment: never retried.
    Opens,
    /// Any other failure, retried with backoff.
    Retry(String),
}

/// Result of one handler. One lives per push and moves straight to the socket, so the size of
/// `WardenToHub` is not worth a box.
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
        | HubToWarden::EnvelopesAvailable { election_id, .. }
        | HubToWarden::BatchCommitted { election_id, .. }
        | HubToWarden::Finished { election_id }
        | HubToWarden::ElectionFailed { election_id, .. }
        | HubToWarden::QuarantineResolved { election_id, .. } => Some(*election_id),
        HubToWarden::TallyStart { manifest, .. } => Some(manifest.election_id),
        HubToWarden::FreezeRequest { request } => Some(request.manifest.election_id),
        HubToWarden::FreezeCertificate { certificate } => Some(certificate.freeze.election_id),
        HubToWarden::Challenge { .. }
        | HubToWarden::SessionAccepted { .. }
        | HubToWarden::Ok
        | HubToWarden::Error { .. }
        | HubToWarden::Chunk(_)
        | HubToWarden::Ciphertexts { .. } => None,
    }
}

/// Starts the fetcher over the node's hub API, given the sink.
type StartFetcher = dyn Fn(&Arc<Core>, Arc<dyn BodySink>) -> Arc<dyn BodyFetcher> + Send + Sync;

/// Node core: sk, warden id, DB, secret store, hub API, trusted set, hooks.
pub struct Node<A: HubApi> {
    pub(crate) core: Arc<Core>,
    pub(crate) api: A,
    start_fetcher: Box<StartFetcher>,
    notify: record::Notify,
}

/// Every [`BODIES_LOG_EVERY`] the body counters at `info` (`bodies:`), while the node lives. The
/// verified set's gauge is counted here, not after each record commit.
async fn log_bodies(core: Weak<Core>) {
    loop {
        tokio::time::sleep(BODIES_LOG_EVERY).await;
        let Some(core) = core.upgrade().filter(|c| !c.is_dead()) else {
            return;
        };
        if let Ok(n) = core.db(|c| store::verified_entries(c)).await {
            core.metrics.set_verified_entries(n);
        }
        let m = core.metrics.snapshot();
        tracing::info!(
            fetched = m.bodies_fetched_total,
            failures = m.body_fetch_failures_total,
            verified_set = m.verified_set_entries,
            evictions = m.verified_set_evictions_total,
            labeled = %m.labeled_bodies(),
            "bodies:"
        );
    }
}

/// Period of the `bodies:` log line (P9: a warden opens no metrics socket).
pub const BODIES_LOG_EVERY: Duration = Duration::from_secs(60);

impl<A: HubApi + Clone + 'static> Node<A> {
    pub fn new(
        sk: WardenSigningKey,
        db: Connection,
        secrets: SecretStore,
        api: A,
        trusted: TrustedWardens,
        timeouts: NodeTimeouts,
        proofs: Proofs,
    ) -> Node<A> {
        let warden_id = warden_id(&sk.public_key());
        Node {
            core: Arc::new(Core {
                sk,
                warden_id,
                db: Mutex::new(db),
                secrets,
                trusted,
                validator: proofs.validator,
                complaint_prover: proofs.complaint_prover,
                complaint_verifier: proofs.complaint_verifier,
                budget: ProvingBudget::new(1),
                matrices: Mutex::default(),
                csp_keys: Mutex::default(),
                provers: Mutex::default(),
                prover_events: watch::Sender::new(0),
                proving_at_close: Mutex::default(),
                unopenable_finals: Mutex::default(),
                checked_offers: Mutex::default(),
                checked_complaints: Mutex::default(),
                upload_sigs: Mutex::default(),
                timeouts,
                metrics: Metrics::default(),
                dead: watch::Sender::new(false),
                busy: watch::Sender::new(HashMap::new()),
                seed_lock: Mutex::default(),
                purge_wake: tokio::sync::Notify::new(),
                purge_lock: Mutex::default(),
                hub_reach: Default::default(),
                offers_in_flight: AtomicUsize::new(0),
                vacuum: Mutex::default(),
                fetcher: OnceLock::new(),
                sink: OnceLock::new(),
                gate: announce::Gate::default(),
                fetch_token: Mutex::new([0; 32]),
                body_mirrors: Vec::new(),
                #[cfg(feature = "test-hooks")]
                hooks: hooks::NodeHooks::default(),
                #[cfg(feature = "test-hooks")]
                crashed: watch::Sender::new(false),
                #[cfg(feature = "test-hooks")]
                lied: std::sync::atomic::AtomicBool::new(false),
            }),
            notify: {
                let api = api.clone();
                Arc::new(move |m| api.notify(m))
            },
            start_fetcher: {
                let api = api.clone();
                Box::new(move |core, sink| {
                    let mirrors = core.body_mirrors.clone();
                    fetch::start(core, &mirrors, api.clone(), sink)
                })
            },
            api,
        }
    }

    /// Opens `<data_dir>/warden.db` and `<data_dir>/secrets` (removing stale tmp seeds), then
    /// registers the stored policy of every election it holds and marks those not ended as
    /// taking bodies, before any session exists.
    pub fn open(
        data_dir: &Path,
        sk: WardenSigningKey,
        api: A,
        trusted: TrustedWardens,
        timeouts: NodeTimeouts,
        proofs: Proofs,
    ) -> Result<Node<A>, NodeError> {
        identity::create_data_dir(data_dir)?;
        let db = store::open(&data_dir.join(DB_FILE))?;
        let secrets = SecretStore::open(data_dir)?;
        let node = Node::new(sk, db, secrets, api, trusted, timeouts, proofs);
        node.register_stored_policies()?;
        for eid in node.core.with_db(|c| store::non_terminal(c))? {
            node.core.gate.hold(eid);
        }
        Ok(node)
    }

    /// The body mirrors the fetcher tries before the hub; call before the node is shared.
    pub fn with_body_mirrors(mut self, mirrors: Vec<config::Url>) -> Node<A> {
        match Arc::get_mut(&mut self.core) {
            Some(core) => core.body_mirrors = mirrors,
            None => tracing::error!("with_body_mirrors called on a shared node; not set"),
        }
        self
    }
}

impl<A: HubApi> Node<A> {
    /// The fetcher, with the sink and the `bodies:` log line, started on first use.
    pub(crate) fn fetcher(&self) -> &Arc<dyn BodyFetcher> {
        self.core.fetcher.get_or_init(|| {
            let sink = self
                .core
                .sink
                .get_or_init(|| record::start(&self.core, self.notify.clone()))
                .clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(log_bodies(Arc::downgrade(&self.core)));
            }
            (self.start_fetcher)(&self.core, sink)
        })
    }

    /// `EnvelopesAvailable` read by the session, outside the election's queue (`announce.rs`).
    pub(crate) fn on_announce(
        &self,
        eid: ElectionId,
        first_seq: u64,
        items: Vec<(Digest, Digest, u32, u64)>,
    ) {
        self.fetcher();
        announce::from_session(
            &self.core,
            announce::Announced {
                eid,
                first_seq,
                items,
            },
        );
    }

    /// Registers each stored policy with the validator; one that no longer registers (another
    /// proof suite after an upgrade) is logged and its election gets no ack, as a policy that
    /// never registered.
    pub fn register_stored_policies(&self) -> Result<usize, NodeError> {
        let mut n = 0;
        for (eid, bytes) in self.core.with_db(|c| store::stored_policies(c))? {
            let Some(row) = self.core.with_db(|c| store::election(c, &eid))? else {
                continue;
            };
            let checked = wardens_ballot::validator::policy_of(&row.params, &bytes)
                .map_err(|e| e.to_string())
                .and_then(|p| self.core.validator.register(&p).map_err(|e| e.to_string()));
            match checked {
                Ok(()) => n += 1,
                Err(e) => tracing::error!(election = %hex32(&eid), error = %e,
                    "stored ballot policy does not register: no batch of it will be acked"),
            }
        }
        Ok(n)
    }

    /// Slots of the proving budget (see [`config::proving_slots_for`]); call before the node is
    /// shared.
    pub fn with_proving_slots(mut self, slots: usize) -> Node<A> {
        match Arc::get_mut(&mut self.core) {
            Some(core) => core.budget = ProvingBudget::new(slots),
            None => tracing::error!("with_proving_slots called on a shared node; not set"),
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

    /// Purges the public data of every destroyed election (SPEC.md "Retention"); the session's
    /// purge task runs it at start-up and after each destruction. Returns the elections purged.
    pub fn purge_destroyed(&self) -> Result<Vec<ElectionId>, NodeError> {
        Ok(self.core.purge_destroyed(&|| true)?.0)
    }

    pub fn warden_id(&self) -> WardenId {
        self.core.warden_id
    }

    /// Elections with body state: the gate's, the offer caches, the fetcher's and the sink's
    /// (test hook).
    #[cfg(feature = "test-hooks")]
    pub fn body_state_elections(&self) -> [usize; 4] {
        [
            self.core.gate.len(),
            locked(&self.core.checked_offers).len(),
            self.core.fetcher.get().map_or(0, |f| f.elections()),
            self.core.sink.get().map_or(0, |s| s.elections()),
        ]
    }

    /// Store reads of announced elections not known live (test hook).
    #[cfg(feature = "test-hooks")]
    pub fn announce_lookups(&self) -> u64 {
        (self.core.gate.reads).load(std::sync::atomic::Ordering::Relaxed)
    }

    /// As a new session would: the hub's marks may be lost (test hook).
    #[cfg(feature = "test-hooks")]
    pub fn new_session(&self, token: [u8; 32]) {
        self.core.session_accepted(token);
    }

    /// Entries of `eid`'s re-offer cache (test hook).
    #[cfg(feature = "test-hooks")]
    pub fn checked_offer_entries(&self, eid: &ElectionId) -> usize {
        locked(&self.core.checked_offers)
            .get(eid)
            .map_or(0, custody::CheckedOffer::len)
    }

    pub fn metrics(&self) -> Snapshot {
        self.core.metrics.snapshot()
    }

    /// Holds the vacuum as a custody offer being handled does, until the guard drops.
    #[cfg(feature = "test-hooks")]
    pub fn custody_in_flight(&self) -> InFlightOffer {
        self.core.offer_in_flight()
    }

    /// Hub outages seen since start-up, each logged once at `warn`.
    pub fn hub_outages(&self) -> u64 {
        self.core.hub_reach.outages()
    }

    /// True after `kill` or a crash point: the node sends and stores nothing more.
    pub fn is_dead(&self) -> bool {
        self.core.is_dead()
    }

    /// Resolves when no background open task is running (preflight F20); for shutdown.
    pub async fn idle(&self) {
        let mut rx = self.core.busy.subscribe();
        let _ = rx.wait_for(|m| m.is_empty()).await;
    }

    /// Resolves when no background open task of `eid` is running: another election's load
    /// never delays this one's close (SPEC.md "Tally").
    pub async fn idle_for(&self, eid: &ElectionId) {
        let mut rx = self.core.busy.subscribe();
        let _ = rx.wait_for(|m| !m.contains_key(eid)).await;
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
        let _offer = matches!(
            msg,
            HubToWarden::CustodyOffer { .. } | HubToWarden::BatchCommitted { .. }
        )
        .then(|| self.core.offer_in_flight());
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
                digests,
                body_hashes,
                cts,
            } => {
                self.on_custody_offer(
                    election_id,
                    batch_no,
                    prev_head,
                    d_b,
                    custody::Offered {
                        digests,
                        body_hashes,
                        cts,
                    },
                )
                .await
            }
            // A hint, never answered (the session routes it outside the election's queue).
            HubToWarden::EnvelopesAvailable {
                election_id,
                first_seq,
                items,
            } => {
                self.fetcher();
                let a = announce::Announced {
                    eid: election_id,
                    first_seq,
                    items,
                };
                announce::handle(&self.core, a).await;
                return (None, None);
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
            HubToWarden::TallyStart {
                manifest,
                close_sig,
            } => self
                .on_tally_start(&manifest, close_sig.as_ref())
                .await
                .map(|o| (o, None)),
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
            HubToWarden::Ok | HubToWarden::Error { .. } | HubToWarden::Ciphertexts { .. } => {
                return (None, None);
            }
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

#[cfg(test)]
mod tests {
    use wardens_crypto::UserSigningKey;

    use super::*;

    fn params(seed: u8) -> ElectionParams {
        ElectionParams {
            version: wardens_protocol::params::PARAMS_VERSION,
            election_id: [7; 32],
            organizer_nonce: [0; 32],
            nu: 1,
            theta: 1,
            quorum_q: 1,
            num_fields: 1,
            max_value: 1,
            start: 0,
            end: 1,
            flags: 0,
            organizer_pk: vec![],
            eligibility: Eligibility::Csp {
                csp_pk: CspPublicKey::from_user_key(
                    &UserSigningKey::from_seed(&[seed; 32]).public_key(),
                ),
                max_voters: 2,
            },
            ballot_rules: [0; 32],
            committee: vec![[0; 32]],
        }
    }

    fn key(p: &ElectionParams) -> &CspPublicKey {
        p.csp_key().unwrap()
    }

    #[test]
    fn batches_share_the_cached_csp_key_and_a_new_key_replaces_it() {
        let mut keys = HashMap::new();
        let (mut first, mut again) = (params(1), params(1));
        share_csp_key(&mut keys, &mut first);
        assert!(!key(&again).shares_decode(key(&first)));
        share_csp_key(&mut keys, &mut again);
        assert!(key(&again).shares_decode(key(&first)));
        assert_eq!(again, params(1));
        let mut other = params(2);
        share_csp_key(&mut keys, &mut other);
        assert_eq!(other, params(2));
        assert!(!key(&other).shares_decode(key(&first)));
        assert!(keys[&[7; 32]].shares_decode(key(&other)));
    }
}
