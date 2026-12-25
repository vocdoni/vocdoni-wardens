//! In-process cluster: a real `wardens-hub` and real warden nodes talking over localhost
//! sockets, each with its own data directory under `CARGO_TARGET_TMPDIR/e2e/<test name>`.
use std::collections::HashMap;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::testing::{DigestBoundProof, TEST_MAX_WEIGHT, test_mode};
use wardens_ballot::validator::PolicyValidator;
use wardens_crypto::{KemDecapsKey, KemSeed, WardenSigningKey};
use wardens_hub::hooks::HubHooks;
use wardens_hub::{HubConfig, HubHandle, HubTimeouts, RegisteredWarden};
use wardens_node::hooks::NodeHooks;
use wardens_node::{NodeTimeouts, Proofs, WardenConfig, WardenHandle};
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::complaint::ComplaintVerifier;
use wardens_protocol::complaint_testing::{DecapsComplaintVerifier, TagComplaintProver};
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::{CensusEntry, ElectionParams, TrustedWardens};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    AdmissionError, ApiError, ErrorCode, HubToWarden, ResultResponse, WardenToHub, hex32,
};
use wardens_protocol::{ElectionId, WardenId};
use wardens_sdk::{ElectionSpec, Fate, HubClient, Organizer, RetryPolicy, SdkError, Sequencer};

use super::keys::{organizer_sk, voter_vid, warden_pk, warden_sk, warden_wid};
use super::util::{now_s, wait_until};

/// Generous client timeout: must exceed every hub `ack_timeout` used by the tests.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(120);
/// Bound for start-up, reconnects and the key ceremony.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(180);

/// A submission once its envelopes left the hub's queue (SPEC.md "Ingest queue"): the
/// certificate and log head of the batch that logged them (the last, if several), the packages
/// held instead, and each envelope's fate.
#[derive(Clone, Debug)]
pub struct Committed {
    pub certificate: CustodyCertificate,
    pub log_head: wardens_protocol::Digest,
    pub quarantined: Vec<wardens_protocol::Digest>,
    pub fates: Vec<Fate>,
}

impl Committed {
    /// `fates` of a submission of `digests`: a certified batch when one envelope is logged,
    /// else `BatchRejected` with each envelope's error (`Quarantined` for a held one).
    pub fn of(
        digests: &[wardens_protocol::Digest],
        fates: Vec<Fate>,
    ) -> Result<Committed, SdkError> {
        let (mut quarantined, mut errors, mut last) = (Vec::new(), Vec::new(), None);
        for (pos, (d, f)) in (0u32..).zip(digests.iter().zip(&fates)) {
            match f {
                Fate::Logged {
                    batch_no,
                    certificate,
                    log_head,
                    ..
                } => {
                    if last.as_ref().is_none_or(|(n, _, _)| batch_no > n) {
                        last = Some((*batch_no, certificate.clone(), *log_head));
                    }
                }
                Fate::Refused(e) => errors.push((pos, *e)),
                Fate::Quarantined { .. } | Fate::Rejected { .. } | Fate::Unknown => {
                    quarantined.push(*d);
                    errors.push((pos, AdmissionError::Quarantined));
                }
            }
        }
        match last {
            Some((_, certificate, log_head)) => Ok(Committed {
                certificate,
                log_head,
                quarantined,
                fates,
            }),
            None => Err(SdkError::Api(ApiError {
                code: ErrorCode::BatchRejected,
                detail: "no envelope was logged".into(),
                batch_errors: errors,
            })),
        }
    }
}

pub struct ClusterConfig {
    /// Registry size (3, 5 or 8). Cluster wardens are numbered 1..=n_wardens.
    pub n_wardens: usize,
    pub hub: HubTimeouts,
    pub node: NodeTimeouts,
    pub max_batch: u32,
    /// How long a batch smaller than `max_batch` waits for more envelopes.
    pub batch_linger: Duration,
    pub hub_hooks: HubHooks,
    /// Per warden (index 0 is warden 1); missing entries are the default hooks.
    pub node_hooks: Vec<NodeHooks>,
    /// The hub's ballot validator (`None`: the shared fake, `DigestBoundProof`).
    pub hub_validator: Option<Arc<dyn PolicyValidator>>,
    /// Every warden's ballot validator (`None`: a fake of its own per warden).
    pub node_validator: Option<Arc<dyn PolicyValidator>>,
    /// The hub flips a bit of the first package's own ciphertext in every member's offer.
    pub alter_offered_ct: bool,
    /// The hub flips a bit of the first package's `cd_1` in every custody offer.
    pub alter_offered_cd: bool,
    /// The hub's answer to every catch-up fetch of own ciphertexts.
    pub tamper_catch_up_cts: Option<wardens_hub::hooks::CatchUpTamper>,
    /// A dishonest hub's freeze request in verified elections.
    pub freeze_attack: Option<wardens_hub::hooks::FreezeAttack>,
    /// The hub appends batch 0's first package to every later offer (a replaying hub).
    pub replay_logged: bool,
    /// The hub skips admission and offers every submitted envelope unchecked.
    pub skip_admission: bool,
    /// No purge at the hub or the wardens, so a test reads what a terminal election recorded.
    pub hold_purge: bool,
    /// Per-warden complaint prover overrides (a slow warden).
    pub complaint_provers: Vec<(usize, Arc<dyn wardens_protocol::complaint::ComplaintProver>)>,
    /// Every warden's proving budget (`None`: the machine's default).
    pub proving_slots: Option<usize>,
    /// Election groups over loopback `http` hubs, reruns with no lead time (SPEC.md "Election
    /// groups").
    pub groups: bool,
    /// Last edit of the hub's config, for limits no other field sets.
    pub tweak_hub: Option<fn(&mut HubConfig)>,
    /// The hub's `batch_fill`: ready rows that form a batch at once.
    pub batch_fill: Option<u32>,
}

/// Node timeouts used by every test: fast reconnects and a 1 s reconciliation poll.
pub fn node_timeouts() -> NodeTimeouts {
    NodeTimeouts {
        backoff_min: Duration::from_millis(50),
        backoff_max: Duration::from_millis(500),
        reconcile_interval: Duration::from_secs(1),
        http_timeout: super::util::sc(Duration::from_secs(20)),
        progress_interval: Duration::from_millis(500),
        complaint_retry: Duration::from_millis(200),
        commit_wait: Duration::from_secs(2),
    }
}

impl ClusterConfig {
    /// `n` wardens, the given hub timeouts, `node_timeouts()`, `max_batch` 512, queue 4, no hooks.
    pub fn new(n_wardens: usize, hub: HubTimeouts) -> ClusterConfig {
        ClusterConfig {
            n_wardens,
            hub,
            node: node_timeouts(),
            max_batch: 512,
            batch_linger: Duration::from_millis(50),
            hub_hooks: HubHooks::default(),
            node_hooks: Vec::new(),
            hub_validator: None,
            node_validator: None,
            alter_offered_ct: false,
            alter_offered_cd: false,
            tamper_catch_up_cts: None,
            freeze_attack: None,
            replay_logged: false,
            skip_admission: false,
            hold_purge: false,
            complaint_provers: Vec::new(),
            proving_slots: None,
            groups: false,
            tweak_hub: None,
            batch_fill: None,
        }
    }

    /// Each submission of `n` envelopes logged as one batch: rows turn ready one by one as the
    /// wardens check their bodies, so a batch waits for `n` of them (SPEC.md "Batches").
    pub fn batches_of(self, n: u32) -> ClusterConfig {
        ClusterConfig {
            batch_fill: Some(n),
            batch_linger: super::util::sc(Duration::from_secs(30)),
            ..self
        }
    }
}

type SeedLog = Arc<Mutex<HashMap<(usize, ElectionId), [u8; 64]>>>;

struct WardenSlot {
    config: WardenConfig,
    handle: Option<WardenHandle>,
    /// Restarts get an empty fake, as a restarted process does: it registers what it stored.
    fresh_validator: bool,
}

/// A created election whose key set the organizer verified (D5.5), and its ballot policy.
#[derive(Clone)]
pub struct Election {
    pub id: ElectionId,
    pub params: ElectionParams,
    pub policy: StarkElectionParams,
    pub keys: VerifiedKeySet,
}

pub struct Cluster {
    hub_config: HubConfig,
    hub: Option<HubHandle>,
    wardens: Vec<WardenSlot>,
    trusted: TrustedWardens,
    seeds: SeedLog,
    client: HubClient,
    organizer: Arc<Organizer>,
    complaint_verifier: Arc<dyn ComplaintVerifier>,
    /// As [`WardenSlot::fresh_validator`], for the hub.
    fresh_hub_validator: bool,
}

/// The test complaint verifier over the seeds the cluster captured.
fn decaps_verifier(seeds: &SeedLog) -> Arc<dyn ComplaintVerifier> {
    let seeds = seeds.clone();
    Arc::new(DecapsComplaintVerifier::new(Arc::new(
        move |ek: &[u8]| {
            let all: Vec<[u8; 64]> = seeds
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .values()
                .copied()
                .collect();
            all.iter().find_map(|b| {
                let seed = KemSeed::from_bytes(b);
                (KemDecapsKey::from_seed(&seed).encaps_key().to_bytes() == ek).then_some(seed)
            })
        },
    )))
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

fn write_identity(dir: &std::path::Path, sk: &WardenSigningKey) {
    use std::io::Write;
    std::fs::create_dir_all(dir).expect("warden dir");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(wardens_node::identity::IDENTITY_FILE))
        .expect("identity file");
    f.write_all(&sk.to_bytes()).expect("write identity");
}

/// Adds the seed capture (AC-E9) to a warden's hooks unless the test installed its own.
fn with_capture(mut hooks: NodeHooks, i: usize, seeds: &SeedLog) -> NodeHooks {
    if hooks.on_seed_written.is_none() {
        let seeds = seeds.clone();
        hooks.on_seed_written = Some(Arc::new(move |eid, rho| {
            seeds
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert((i, eid), rho);
        }));
    }
    hooks
}

/// Data root of the cluster `name`, wiped by [`Cluster::start`].
fn root_of(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("e2e")
        .join(name)
}

/// `SELECT COUNT(*)` on a hub DB; 0 while it cannot be read.
pub fn hub_count(path: &std::path::Path, sql: &str) -> i64 {
    rusqlite::Connection::open(path)
        .and_then(|c| {
            c.busy_timeout(Duration::from_secs(5))?;
            c.query_row(sql, [], |r| r.get(0))
        })
        .unwrap_or(0)
}

impl Cluster {
    /// Root = `CARGO_TARGET_TMPDIR/e2e/<name>`, wiped first. Hub on `127.0.0.1:0` (the bound port
    /// is reused on restart); wardens get the deterministic keys; returns once every warden has
    /// an authenticated session.
    pub async fn start(name: &str, cfg: ClusterConfig) -> Cluster {
        init_tracing();
        assert!((1..=super::keys::MAX_WARDENS).contains(&cfg.n_wardens));
        let root = root_of(name);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("root dir");

        let registry: Vec<RegisteredWarden> = (1..=cfg.n_wardens)
            .map(|i| RegisteredWarden {
                slh_pk: warden_pk(i),
                display_name: format!("warden-{i}"),
            })
            .collect();
        let trusted = TrustedWardens::from_public_keys((1..=cfg.n_wardens).map(warden_pk))
            .expect("trusted set");
        // The test complaint pair everywhere: the verifier decapsulates with the seeds the
        // cluster captures.
        let seeds: SeedLog = Arc::default();
        let complaint_verifier = decaps_verifier(&seeds);
        let hub_validator =
            (cfg.hub_validator.clone()).unwrap_or_else(|| Arc::new(DigestBoundProof::new()));
        let mut hub_config = HubConfig::with_defaults(
            "127.0.0.1:0".parse().expect("addr"),
            root.join("hub"),
            registry,
            hub_validator,
            complaint_verifier.clone(),
        );
        hub_config.timeouts = cfg.hub;
        hub_config.allow_any_organizer = true;
        hub_config.max_batch = cfg.max_batch;
        hub_config.batch_linger = cfg.batch_linger;
        hub_config.batch_interval = Duration::ZERO;
        hub_config.hooks = cfg.hub_hooks.clone();
        hub_config.alter_offered_ct = cfg.alter_offered_ct;
        hub_config.alter_offered_cd = cfg.alter_offered_cd;
        hub_config.tamper_catch_up_cts = cfg.tamper_catch_up_cts;
        hub_config.freeze_attack = cfg.freeze_attack;
        hub_config.replay_logged = cfg.replay_logged;
        hub_config.skip_admission = cfg.skip_admission;
        hub_config.hold_purge = cfg.hold_purge;
        if cfg.groups {
            hub_config.group_loopback_http = true;
            hub_config.group_amend_lead = Duration::ZERO;
        }
        hub_config.batch_fill = cfg.batch_fill;
        if let Some(tweak) = cfg.tweak_hub {
            tweak(&mut hub_config);
        }
        let hub = wardens_hub::run(hub_config.clone())
            .await
            .expect("hub start");
        hub_config.listen = hub.addr;
        let hub_url = format!("http://{}", hub.addr);

        let mut wardens = Vec::new();
        for i in 1..=cfg.n_wardens {
            let dir = root.join(format!("warden-{i}"));
            write_identity(&dir, warden_sk(i));
            let proofs = Proofs {
                validator: (cfg.node_validator.clone())
                    .unwrap_or_else(|| Arc::new(DigestBoundProof::new())),
                complaint_prover: (cfg.complaint_provers.iter().find(|(w, _)| *w == i))
                    .map_or_else(|| Arc::new(TagComplaintProver) as _, |(_, p)| p.clone()),
                complaint_verifier: complaint_verifier.clone(),
            };
            let mut config =
                WardenConfig::with_defaults(hub_url.clone(), dir, trusted.clone(), proofs);
            config.timeouts = cfg.node.clone();
            if let Some(n) = cfg.proving_slots {
                config.proving_slots = n;
            }
            let mut hooks = cfg.node_hooks.get(i - 1).cloned().unwrap_or_default();
            hooks.hold_purge |= cfg.hold_purge;
            config.hooks = with_capture(hooks, i, &seeds);
            let handle = wardens_node::run(config.clone())
                .await
                .expect("warden start");
            assert_eq!(handle.warden_id, warden_wid(i));
            wardens.push(WardenSlot {
                config,
                handle: Some(handle),
                fresh_validator: cfg.node_validator.is_none(),
            });
        }
        let client = HubClient::new(&hub_url, CLIENT_TIMEOUT).expect("client");
        let organizer = Arc::new(Organizer::new(organizer_sk(), client.clone()));
        let cluster = Cluster {
            hub_config,
            hub: Some(hub),
            wardens,
            trusted,
            seeds,
            client,
            organizer,
            complaint_verifier,
            fresh_hub_validator: cfg.hub_validator.is_none(),
        };
        let all: Vec<usize> = (1..=cfg.n_wardens).collect();
        cluster.wait_connected(&all, CONNECT_TIMEOUT).await;
        cluster
    }

    pub fn hub_url(&self) -> String {
        format!("http://{}", self.hub_config.listen)
    }

    /// The fetch token of warden `i`'s session.
    pub fn warden_fetch_token(&self, i: usize) -> [u8; 32] {
        self.wardens[i - 1]
            .handle
            .as_ref()
            .expect("warden running")
            .fetch_token()
    }

    /// Counters of warden `i`.
    pub fn warden_metrics(&self, i: usize) -> wardens_node::metrics::Snapshot {
        self.wardens[i - 1]
            .handle
            .as_ref()
            .expect("warden running")
            .metrics()
    }

    /// The hub's sqlite file (tests open it next to the running hub to play a dishonest one).
    pub fn hub_db_path(&self) -> PathBuf {
        self.hub_config.db_path()
    }

    pub fn hub_handle(&self) -> &HubHandle {
        self.hub.as_ref().expect("hub running")
    }

    pub fn hub_addr(&self) -> std::net::SocketAddr {
        self.hub_config.listen
    }

    /// The trusted warden set from local config, as a client would load it.
    pub fn trusted(&self) -> TrustedWardens {
        self.trusted.clone()
    }

    pub fn client(&self) -> HubClient {
        self.client.clone()
    }

    pub fn organizer(&self) -> Arc<Organizer> {
        self.organizer.clone()
    }

    pub fn sequencer(&self) -> Sequencer {
        Sequencer::new(self.client(), self.trusted())
    }

    pub fn warden_id(&self, i: usize) -> WardenId {
        warden_wid(i)
    }

    pub fn warden_key(&self, i: usize) -> &'static WardenSigningKey {
        warden_sk(i)
    }

    /// The hub's freeze request: its summary and each Ready, as a client fetches them.
    pub async fn freeze_request(
        &self,
        id: &ElectionId,
    ) -> Option<wardens_protocol::freeze::FreezeRequest> {
        let summary = self.client.freeze(id).await.ok()?.summary?;
        let mut readys = Vec::new();
        for &i in &summary.ready_indices {
            readys.push(self.client.ready(id, i).await.ok()?);
        }
        summary.with_readys(readys)
    }

    /// The freeze request as the hub stored it, read from its database (for tests whose hub
    /// does not serve it).
    pub fn stored_freeze_request(
        &self,
        id: &ElectionId,
    ) -> Option<wardens_protocol::freeze::FreezeRequest> {
        let conn = rusqlite::Connection::open(self.hub_db_path()).ok()?;
        conn.busy_timeout(Duration::from_secs(10)).ok()?;
        wardens_hub::store::freeze_request(&conn, id).ok()?
    }

    /// The test complaint verifier of the hub and every warden.
    pub fn complaint_verifier(&self) -> Arc<dyn ComplaintVerifier> {
        self.complaint_verifier.clone()
    }

    // ------------------------------------------------------------ hub lifecycle

    /// Simulated crash: aborts every hub task (committed sqlite state survives).
    pub async fn kill_hub(&mut self) {
        if let Some(h) = self.hub.take() {
            h.kill().await;
        }
    }

    /// Restarts the hub on the same port with `crash_at = None` and the other hooks unchanged.
    pub async fn restart_hub(&mut self) {
        let mut hooks = self.hub_config.hooks.clone();
        hooks.crash_at = None;
        self.restart_hub_with(hooks).await;
    }

    pub async fn restart_hub_with(&mut self, hooks: HubHooks) {
        assert!(self.hub.is_none(), "kill the hub before restarting it");
        self.hub_config.hooks = hooks;
        if self.fresh_hub_validator {
            self.hub_config.validator = Arc::new(DigestBoundProof::new());
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let hub = loop {
            match wardens_hub::run(self.hub_config.clone()).await {
                Ok(h) => break h,
                // The port may still be held briefly by the aborted listener.
                Err(e) if tokio::time::Instant::now() < deadline => {
                    tracing::warn!(error = %e, "hub restart failed; retrying");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => panic!("hub restart failed: {e}"),
            }
        };
        assert_eq!(hub.addr, self.hub_config.listen);
        self.hub = Some(hub);
        // Fresh HTTP clients: pooled connections to the dead hub are useless.
        self.client = HubClient::new(&self.hub_url(), CLIENT_TIMEOUT).expect("client");
        self.organizer = Arc::new(Organizer::new(organizer_sk(), self.client.clone()));
    }

    /// Tampered catch-up ciphertext answers the hub has served so far.
    pub fn tampered_served(&self) -> u64 {
        self.hub.as_ref().expect("hub running").tampered_served()
    }

    /// Resolves once a hub crash point fired.
    pub async fn wait_hub_crashed(&self, timeout: Duration) {
        let hub = self.hub.as_ref().expect("hub running");
        tokio::time::timeout(timeout, hub.crashed())
            .await
            .expect("hub crash point did not fire");
    }

    // ------------------------------------------------------------ warden lifecycle

    fn slot(&mut self, i: usize) -> &mut WardenSlot {
        assert!((1..=self.wardens.len()).contains(&i), "no warden {i}");
        &mut self.wardens[i - 1]
    }

    pub async fn kill_warden(&mut self, i: usize) {
        if let Some(h) = self.slot(i).handle.take() {
            h.kill().await;
        }
    }

    /// Restarts warden `i` with `crash_at = None` and its other hooks unchanged.
    pub async fn restart_warden(&mut self, i: usize) {
        let mut hooks = self.slot(i).config.hooks.clone();
        hooks.crash_at = None;
        self.restart_warden_with(i, hooks).await;
    }

    pub async fn restart_warden_with(&mut self, i: usize, hooks: NodeHooks) {
        let seeds = self.seeds.clone();
        let slot = self.slot(i);
        assert!(
            slot.handle.is_none(),
            "kill warden {i} before restarting it"
        );
        slot.config.hooks = with_capture(hooks, i, &seeds);
        if slot.fresh_validator {
            slot.config.proofs.validator = Arc::new(DigestBoundProof::new());
        }
        let handle = wardens_node::run(slot.config.clone())
            .await
            .expect("warden restart");
        slot.handle = Some(handle);
    }

    /// Resolves once a crash point of warden `i` fired.
    pub async fn wait_warden_crashed(&self, i: usize, timeout: Duration) {
        let h = self.wardens[i - 1].handle.as_ref().expect("warden running");
        tokio::time::timeout(timeout, h.crashed())
            .await
            .expect("warden crash point did not fire");
    }

    /// Runs a push through warden `i`'s election queue as if the hub had sent it.
    pub async fn inject_push(&self, i: usize, msg: HubToWarden) -> Option<WardenToHub> {
        let h = self.wardens[i - 1].handle.as_ref().expect("warden running");
        h.inject_push(msg).await
    }

    pub fn warden_data_dir(&self, i: usize) -> PathBuf {
        self.wardens[i - 1].config.data_dir.clone()
    }

    pub fn seed_path(&self, i: usize, id: &ElectionId) -> PathBuf {
        self.warden_data_dir(i)
            .join("secrets")
            .join(format!("{}.seed", hex32(id)))
    }

    /// Read-only connection to warden `i`'s DB.
    pub fn warden_db(&self, i: usize) -> rusqlite::Connection {
        let path = self.warden_data_dir(i).join(wardens_node::DB_FILE);
        rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .expect("open warden db")
    }

    /// Waits until the hub and every running warden purged the terminal election `id` (SPEC.md
    /// "Retention"), then checks that its deleted tables hold nothing of it.
    pub async fn wait_purged(&self, id: &ElectionId) {
        let running: Vec<usize> = (1..=self.wardens.len())
            .filter(|i| self.wardens[i - 1].handle.is_some())
            .collect();
        self.wait_purged_by(id, running).await;
    }

    /// [`Cluster::wait_purged`] for the hub only: wardens still busy may purge later.
    pub async fn wait_hub_purged(&self, id: &ElectionId) {
        self.wait_purged_by(id, Vec::new()).await;
    }

    async fn wait_purged_by(&self, id: &ElectionId, running: Vec<usize>) {
        let hub = self.hub_db_path();
        let e = hex32(id);
        wait_until("hub and wardens purged", Duration::from_secs(60), || {
            let (hub, e, running) = (hub.clone(), e.clone(), running.clone());
            async move {
                let sql = format!(
                    "SELECT count(*) FROM elections WHERE election_id = x'{e}' AND purged_at IS NOT NULL"
                );
                let wardens = running.iter().all(|i| {
                    let sql = format!(
                        "SELECT count(*) FROM elections WHERE election_id = x'{e}' AND purged = 1"
                    );
                    self.warden_db(*i)
                        .query_row(&sql, [], |r| r.get::<_, i64>(0))
                        .is_ok_and(|n| n == 1)
                });
                (hub_count(&hub, &sql) == 1 && wardens).then_some(())
            }
        })
        .await;
        for t in [
            "ingest_refused",
            "quarantine",
            "running_sums",
            "ingest_queue",
            "cts",
            "cts_keys",
        ] {
            let sql = format!("SELECT count(*) FROM {t} WHERE election_id = x'{e}'");
            assert_eq!(hub_count(&hub, &sql), 0, "hub {t}");
        }
        for i in running {
            for t in [
                "batches",
                "packages",
                "package_blobs",
                "package_bodies",
                "acks",
                "census",
                "own_cts",
            ] {
                let sql = format!("SELECT count(*) FROM {t} WHERE election_id = x'{e}'");
                let n: i64 = self.warden_db(i).query_row(&sql, [], |r| r.get(0)).unwrap();
                assert_eq!(n, 0, "warden {i} {t}");
            }
        }
    }

    /// Moves warden `i`'s election past `end + MAX_TALLY_DEADLINE`, after which a terminal state
    /// destroys its seed without a close the warden accepted.
    pub fn past_retention(&self, i: usize, id: &ElectionId) {
        let db = rusqlite::Connection::open(self.warden_data_dir(i).join(wardens_node::DB_FILE))
            .expect("open warden db");
        db.busy_timeout(Duration::from_secs(10))
            .expect("busy timeout");
        db.execute(
            "UPDATE elections SET end_time = 0 WHERE election_id = ?1",
            [id.as_slice()],
        )
        .expect("move end_time");
    }

    /// `ρ_i` as captured by the `on_seed_written` hook.
    pub fn captured_seed(&self, i: usize, id: &ElectionId) -> Option<[u8; 64]> {
        self.seeds
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&(i, *id))
            .copied()
    }

    // ------------------------------------------------------------ waiting

    /// Waits until the hub reports every warden in `ids` as connected.
    pub async fn wait_connected(&self, ids: &[usize], timeout: Duration) {
        let want: Vec<WardenId> = ids.iter().map(|i| warden_wid(*i)).collect();
        let client = self.client();
        wait_until("wardens connected", timeout, || {
            let client = client.clone();
            let want = want.clone();
            async move {
                let r = client.wardens().await.ok()?;
                want.iter()
                    .all(|w| r.wardens.iter().any(|x| x.warden_id == *w && x.connected))
                    .then_some(())
            }
        })
        .await;
    }

    /// Waits until the hub no longer reports any warden in `ids` as connected.
    pub async fn wait_until_disconnected(&self, ids: &[usize]) {
        let gone: Vec<WardenId> = ids.iter().map(|i| warden_wid(*i)).collect();
        let client = self.client();
        wait_until("wardens disconnected", CONNECT_TIMEOUT, || {
            let client = client.clone();
            let gone = gone.clone();
            async move {
                let r = client.wardens().await.ok()?;
                (!r.wardens
                    .iter()
                    .any(|x| x.connected && gone.contains(&x.warden_id)))
                .then_some(())
            }
        })
        .await;
    }

    /// Polls `GET /elections/{id}` until `want(state)`.
    pub async fn wait_state(
        &self,
        id: &ElectionId,
        want: impl Fn(ElectionState) -> bool,
        timeout: Duration,
    ) -> ElectionState {
        let client = self.client();
        let id = *id;
        let want = &want;
        wait_until("election state", timeout, || {
            let client = client.clone();
            async move {
                let s = client.election(&id).await.ok()?.state;
                want(s).then_some(s)
            }
        })
        .await
    }

    /// Polls `GET /result` until `want(result)`.
    pub async fn wait_result(
        &self,
        what: &str,
        id: &ElectionId,
        want: impl Fn(&ResultResponse) -> bool,
        timeout: Duration,
    ) -> ResultResponse {
        let client = self.client();
        let id = *id;
        let want = &want;
        wait_until(what, timeout, || {
            let client = client.clone();
            async move {
                let r = client.result(&id).await.ok()?;
                want(&r).then_some(r)
            }
        })
        .await
    }

    /// Waits for a terminal state and returns the result response.
    pub async fn wait_terminal(&self, id: &ElectionId, timeout: Duration) -> ResultResponse {
        self.wait_result("terminal state", id, |r| r.state.is_terminal(), timeout)
            .await
    }

    // ------------------------------------------------------------ elections

    /// Spec with the committee = cluster wardens `committee` in that order (committee index
    /// `k + 1` is `committee[k]`), `start = now`, `end = now + window_s`, and the test policy of
    /// `num_fields` (`test_mode`: one field per lane, any lane value under the fake proof).
    pub fn spec(
        &self,
        committee: &[usize],
        theta: u8,
        quorum_q: u8,
        num_fields: u8,
        window_s: u64,
    ) -> ElectionSpec {
        let now = now_s();
        ElectionSpec {
            nu: u8::try_from(committee.len()).expect("nu"),
            theta,
            quorum_q,
            mode: test_mode(num_fields),
            max_weight: TEST_MAX_WEIGHT,
            start: now,
            end: now + window_s,
            allow_theta_one: false,
            committee: Some(committee.iter().map(|i| warden_wid(*i)).collect()),
            organizer_nonce: None,
        }
    }

    /// Creates the election through the SDK organizer with the given voters as census and waits
    /// for the verified key set.
    pub async fn create(&self, spec: ElectionSpec, census: &[u32]) -> Election {
        let census: Vec<_> = census.iter().map(|n| (*n, 1)).collect();
        self.create_weighted(spec, &census).await
    }

    /// [`Cluster::create`] with a `(voter, weight)` census.
    pub async fn create_weighted(&self, spec: ElectionSpec, census: &[(u32, u64)]) -> Election {
        let census: Vec<_> = census
            .iter()
            .map(|(n, weight)| CensusEntry {
                voter_id: voter_vid(*n),
                weight: *weight,
            })
            .collect();
        let org = self.organizer();
        let policy = org
            .create_election(spec, census, &self.trusted)
            .await
            .expect("create election");
        self.ready(policy).await
    }

    /// Creates a CSP election (no census) through the SDK organizer and waits for the verified
    /// key set.
    pub async fn create_csp(
        &self,
        spec: ElectionSpec,
        csp_pk: wardens_protocol::credential::CspPublicKey,
        max_voters: u32,
    ) -> Election {
        let policy = (self.organizer())
            .create_csp_election(spec, csp_pk, max_voters, &self.trusted)
            .await
            .expect("create CSP election");
        self.ready(policy).await
    }

    /// Waits for the key set of the created election of `policy` and verifies it.
    pub async fn ready(&self, policy: StarkElectionParams) -> Election {
        let params = policy.wardens.clone();
        let keys = (self.organizer())
            .wait_ready(&params.election_id, &self.trusted, CONNECT_TIMEOUT)
            .await
            .expect("key ceremony");
        assert_eq!(keys.params, params);
        Election {
            id: params.election_id,
            params,
            policy,
            keys,
        }
    }

    /// Queues one request through the SDK sequencer (one try), waits until each envelope left
    /// the queue and returns the certified batch, see [`Committed::of`].
    pub async fn try_submit(
        &self,
        e: &Election,
        envelopes: Vec<BallotEnvelope>,
    ) -> Result<Committed, SdkError> {
        let digests = (envelopes.iter())
            .map(|x| wardens_sdk::receipt(&e.params, x))
            .collect::<Result<Vec<_>, _>>()?;
        let once = RetryPolicy {
            attempts: 1,
            backoff: Duration::ZERO,
        };
        let fates = self
            .sequencer()
            .submit_and_wait(&e.keys, envelopes, once, CLIENT_TIMEOUT)
            .await?;
        Committed::of(&digests, fates)
    }

    pub async fn submit(&self, e: &Election, envelopes: Vec<BallotEnvelope>) -> Committed {
        self.try_submit(e, envelopes).await.expect("submit batch")
    }

    /// [`Self::try_submit`] under the SDK's default retry policy.
    pub async fn submit_retrying(
        &self,
        e: &Election,
        envelopes: Vec<BallotEnvelope>,
    ) -> Result<Committed, SdkError> {
        let digests = (envelopes.iter())
            .map(|x| wardens_sdk::receipt(&e.params, x))
            .collect::<Result<Vec<_>, _>>()?;
        let fates = self
            .sequencer()
            .submit_and_wait(&e.keys, envelopes, RetryPolicy::default(), CLIENT_TIMEOUT)
            .await?;
        Committed::of(&digests, fates)
    }

    /// Queues `envelopes` and waits until the committee refused an offer of them (SPEC.md
    /// "Ingest queue": the hub keeps them queued and offers them again, split).
    pub async fn refused_by_custody(&self, e: &Election, envelopes: Vec<BallotEnvelope>) {
        let once = RetryPolicy {
            attempts: 1,
            backoff: Duration::ZERO,
        };
        let out = (self.sequencer().enqueue(&e.keys, envelopes, once).await).expect("queued");
        assert!(
            out.iter().all(|o| matches!(
                o,
                wardens_protocol::wire::SubmitOutcome::Queued { .. }
                    | wardens_protocol::wire::SubmitOutcome::AlreadyQueued { .. }
            )),
            "{out:?}"
        );
        let client = self.client();
        wait_until("a refused offer", Duration::from_secs(120), || {
            let client = client.clone();
            let id = e.id;
            async move {
                let q = client.queue(&id).await.ok()?;
                (q.failed_offers >= 1).then_some(())
            }
        })
        .await;
    }

    /// Queues `envelopes` and waits for each one's fate (SPEC.md "Batches": a row that more
    /// than ν − q members found failing its checks is refused `CustodyRefused` with no offer).
    pub async fn settle(&self, e: &Election, envelopes: Vec<BallotEnvelope>) -> Vec<Fate> {
        let digests = (envelopes.iter())
            .map(|x| wardens_sdk::receipt(&e.params, x))
            .collect::<Result<Vec<_>, _>>()
            .expect("digests");
        let once = RetryPolicy {
            attempts: 1,
            backoff: Duration::ZERO,
        };
        (self.sequencer().enqueue(&e.keys, envelopes, once).await).expect("queued");
        (self.sequencer())
            .wait_logged(&e.params, &digests, Duration::from_secs(120))
            .await
            .expect("fates")
    }

    /// Whether warden `i` stored a package of digest `digest`.
    pub fn warden_holds(&self, i: usize, digest: &wardens_protocol::Digest) -> bool {
        self.warden_db(i)
            .query_row(
                "SELECT COUNT(*) FROM packages WHERE pkg_digest = ?1",
                [digest.as_slice()],
                |r| r.get::<_, i64>(0),
            )
            .expect("packages")
            > 0
    }

    pub async fn close(&self, e: &Election) -> ElectionState {
        self.organizer().close(&e.id).await.expect("close")
    }

    /// Runs the SDK's independent verification (D7.7) with the local trusted set, every ballot
    /// proof checked by an auditor's own fake, and checks the verified tally.
    pub async fn assert_verified(
        &self,
        e: &Election,
        expected: &[u64],
    ) -> wardens_sdk::VerifiedOutcome {
        let out = self.verify(e).await.expect("verify_verified_election");
        assert_eq!(out.tally, expected, "verified tally");
        out
    }

    /// The SDK's verification of `e` with proof checking, by an auditor that registers the
    /// election's policy in a fake of its own.
    pub async fn verify(&self, e: &Election) -> Result<wardens_sdk::VerifiedOutcome, SdkError> {
        self.verify_with(e, &DigestBoundProof::new()).await
    }

    /// [`Cluster::verify`] with the auditor's proof check `auditor`.
    pub async fn verify_with(
        &self,
        e: &Election,
        auditor: &dyn PolicyValidator,
    ) -> Result<wardens_sdk::VerifiedOutcome, SdkError> {
        auditor.register(&e.policy).expect("register the policy");
        wardens_sdk::verify_verified_election(
            &self.client(),
            &e.id,
            &self.trusted,
            self.complaint_verifier().as_ref(),
            Some(auditor),
        )
        .await
    }

    /// Stops every warden (graceful, bounded) and then the hub.
    pub async fn shutdown(mut self) {
        for slot in &mut self.wardens {
            if let Some(h) = slot.handle.take() {
                // On timeout the dropped handle aborts its tasks.
                let _ = tokio::time::timeout(Duration::from_secs(10), h.shutdown()).await;
            }
        }
        if let Some(h) = self.hub.take() {
            let _ = tokio::time::timeout(Duration::from_secs(15), h.shutdown()).await;
        }
    }
}
