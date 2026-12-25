//! Wardens hub (spec D5-D9): registry, HTTP API, warden WebSocket sessions, sqlite batch log,
//! the D7.0 election state machine, custody quorum, publish-once persistence and results.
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

pub mod admission;
pub mod api;
pub mod bodies;
pub mod config;
pub mod custody;
pub mod error;
pub mod explorer;
#[cfg(feature = "test-hooks")]
pub mod hooks;
pub mod ingest;
pub mod metrics;
pub mod registry;
pub mod retention;
pub mod scheduler;
pub mod sessions;
pub mod startup;
pub mod store;
pub mod tally;
pub mod worker;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::watch;
use tokio::task::JoinHandle;
use wardens_ballot::validator::PolicyValidator;
use wardens_protocol::ElectionId;
use wardens_protocol::params::{ElectionParams, MAX_TALLY_DEADLINE};

pub use config::{HubConfig, HubTimeouts, RegisteredWarden};
pub use error::HubError;

use crate::registry::Registry;
use crate::sessions::Sessions;
use crate::store::Db;
use crate::worker::{ElectionCmd, WorkerHandle, spawn_worker};

/// Unix time in milliseconds (every `*_at` column and store `now`).
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Unix time in seconds (`params.start` / `params.end` comparisons).
pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Request bodies and WebSocket frames at least this large are decoded on the blocking pool;
/// a 64 MiB postcard decode would otherwise hold an executor thread for its whole run.
pub(crate) const BLOCKING_DECODE_BYTES: usize = 256 * 1024;

/// Strict postcard decode, on the blocking pool from [`BLOCKING_DECODE_BYTES`] up. The outer
/// error is a failed blocking task (runtime shutdown), the inner one a bad encoding.
pub(crate) async fn decode_off_executor<T>(
    bytes: axum::body::Bytes,
) -> Result<Result<T, wardens_protocol::error::DecodeError>, tokio::task::JoinError>
where
    T: serde::de::DeserializeOwned + serde::Serialize + Send + 'static,
{
    if bytes.len() < BLOCKING_DECODE_BYTES {
        return Ok(wardens_protocol::wire::decode(&bytes));
    }
    tokio::task::spawn_blocking(move || wardens_protocol::wire::decode(&bytes)).await
}

/// The dead flag: set by `kill`, `shutdown` and crash points. Every ws handler, worker and the
/// scheduler select on it; the store refuses writes once it is set.
#[derive(Clone)]
pub struct Dead {
    flag: Arc<AtomicBool>,
    tx: Arc<watch::Sender<bool>>,
}

impl Dead {
    fn new() -> Dead {
        Dead {
            flag: Arc::new(AtomicBool::new(false)),
            tx: Arc::new(watch::channel(false).0),
        }
    }

    pub fn is_dead(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    pub fn set(&self) {
        self.flag.store(true, Ordering::SeqCst);
        self.tx.send_replace(true);
    }

    /// Resolves once the flag is set.
    pub async fn wait(&self) {
        let mut rx = self.tx.subscribe();
        let _ = rx.wait_for(|d| *d).await;
    }
}

/// Params and, in census mode, the census of a non-terminal election, cached for admission.
pub struct ElectionCtx {
    pub params: Arc<ElectionParams>,
    pub census: Option<Arc<wardens_protocol::params::Census>>,
}

pub struct AppInner {
    pub config: HubConfig,
    pub registry: Registry,
    pub db: Db,
    /// Every body read goes through it (SPEC.md "Admission rules").
    pub bodies: Arc<dyn bodies::BodyStore>,
    /// The writer's WAL as its hook saw it, for the checkpoint task and the metrics route.
    pub wal: Arc<store::WalWatch>,
    pub sessions: Sessions,
    /// From `HubConfig::validator`: every live election's policy is registered with it.
    pub validator: Arc<dyn PolicyValidator>,
    pub dead: Dead,
    /// The hub-wide budget of open chunked transfers, in KiB (`HubConfig::transfer_budget`).
    pub transfers: Arc<tokio::sync::Semaphore>,
    /// Complaint proofs checked at once, hub-wide, off the election workers.
    pub complaint_checks: Arc<tokio::sync::Semaphore>,
    /// Complaints being checked, so the same one is not checked twice at once.
    pub complaints_in_flight: sessions::ComplaintsInFlight,
    /// Catch-up fetches of own ciphertexts being answered, one per session and election.
    pub fetches_in_flight: sessions::FetchesInFlight,
    /// Request bodies being read or admitted, hub-wide, in KiB (`HubConfig::body_budget`).
    pub body_budget: Arc<tokio::sync::Semaphore>,
    /// Permits for background drains of refused request bodies (`HubConfig::refusal_drains`).
    pub refusal_drains: Arc<tokio::sync::Semaphore>,
    /// Close and deadline-extension bodies being read, in KiB: apart from `body_budget`, so large
    /// uploads never keep an organizer from closing.
    pub control_budget: Arc<tokio::sync::Semaphore>,
    /// KiB of complaint and Ready answers being written ([`api::ANSWER_BUDGET_KIB`]).
    pub answer_budget: Arc<tokio::sync::Semaphore>,
    /// Seats for the HTTP reads that build large responses (census, log, batches).
    pub heavy_reads: api::HeavySeats,
    /// Seats and rate of the body route, apart from every database reader.
    pub body_seats: api::BodySeats,
    /// Submissions whose envelopes are being checked at once, hub-wide: one per core.
    pub admissions: Arc<tokio::sync::Semaphore>,
    /// The enqueue writer's inbox and the queue counts the API checks first.
    pub ingest: ingest::Ingest,
    pub gauge: ingest::QueueGauge,
    /// Batch phases and per-member offer pushes (SPEC.md "Sizing under load").
    pub metrics: metrics::Metrics,
    /// Woken after each terminal transaction: the purge starts at once (SPEC.md "Retention").
    pub purge_wake: tokio::sync::Notify,
    /// Elections with a batch offered or being committed; the vacuum waits while any is.
    pub(crate) offers_in_flight: Arc<std::sync::atomic::AtomicUsize>,
    /// Held by `POST /elections` around the policy registration, the insert and its undo.
    pub(crate) creating: tokio::sync::Mutex<()>,
    /// The explorer API's own read-only connections and admission.
    pub explorer: explorer::reader::Readers,
    /// Organizer keys that may create elections; `None`: any (`allow_any_organizer`).
    organizers: Option<std::collections::HashSet<Vec<u8>>>,
    workers: Mutex<HashMap<ElectionId, WorkerHandle>>,
    /// One load per election: concurrent first submissions wait for the same census read.
    contexts: Mutex<HashMap<ElectionId, Arc<tokio::sync::OnceCell<Arc<ElectionCtx>>>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    #[cfg(feature = "test-hooks")]
    crashed: watch::Sender<bool>,
    /// Commitment sums built by every worker of this hub instance.
    #[cfg(feature = "test-hooks")]
    pub(crate) sums_built: std::sync::atomic::AtomicU64,
    /// Tampered catch-up ciphertext answers served (`tamper_catch_up_cts`).
    #[cfg(feature = "test-hooks")]
    pub(crate) tampered_served: std::sync::atomic::AtomicU64,
}

/// Shared state of the axum router, sessions and workers.
#[derive(Clone)]
pub struct AppState(Arc<AppInner>);

impl Deref for AppState {
    type Target = AppInner;
    fn deref(&self) -> &AppInner {
        &self.0
    }
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl AppState {
    /// True if `organizer_pk` may create elections on this hub.
    pub fn organizer_allowed(&self, organizer_pk: &[u8]) -> bool {
        self.organizers
            .as_ref()
            .is_none_or(|keys| keys.contains(organizer_pk))
    }

    /// The worker of a non-terminal election.
    pub fn worker(&self, eid: &ElectionId) -> Option<WorkerHandle> {
        locked(&self.workers).get(eid).cloned()
    }

    /// True if any election is between its `start` and the end of its close drain at `now` (ms).
    pub(crate) fn any_voting(&self, now: i64) -> bool {
        locked(&self.workers).values().any(|h| h.body.voting(now))
    }

    /// True if an election is voting and custody needs the link: ballots queued or in custody,
    /// or a member read a body lately. Public body reads are throttled only then.
    pub(crate) fn custody_demand(&self, now: i64) -> bool {
        self.any_voting(now)
            && (self.body_seats.member_read_since(now)
                || locked(&self.workers).values().any(|h| h.body.queue_busy()))
    }

    fn worker_handles(&self) -> Vec<WorkerHandle> {
        locked(&self.workers).values().cloned().collect()
    }

    pub(crate) fn insert_worker(&self, eid: ElectionId, h: WorkerHandle) {
        locked(&self.workers).insert(eid, h);
    }

    pub(crate) fn remove_worker(&self, eid: &ElectionId) {
        locked(&self.workers).remove(eid);
        locked(&self.contexts).remove(eid);
    }

    pub(crate) fn track(&self, task: JoinHandle<()>) {
        let mut tasks = locked(&self.tasks);
        tasks.retain(|t| !t.is_finished());
        tasks.push(task);
    }

    /// Tells every worker that a warden (re)connected; non-members ignore it.
    pub(crate) fn notify_connected(&self, id: &wardens_protocol::WardenId) {
        for h in self.worker_handles() {
            let _ = h.cmds.try_send(ElectionCmd::WardenConnected { id: *id });
        }
    }

    /// Params and census of a non-terminal election (loaded once, then cached).
    pub async fn ctx(&self, eid: &ElectionId) -> Result<Option<Arc<ElectionCtx>>, HubError> {
        if self.worker(eid).is_none() {
            return Ok(None);
        }
        let cell = locked(&self.contexts).entry(*eid).or_default().clone();
        let id = *eid;
        let ctx = cell
            .get_or_try_init(|| async {
                let loaded = self
                    .db
                    .query(move |c| {
                        let Some(e) = store::load_election(c, &id)? else {
                            return Err(store::HubStoreError::NotFound);
                        };
                        let census = match e.params.csp_key() {
                            Some(_) => None,
                            None => Some(Arc::new(store::load_census(c, &id)?)),
                        };
                        Ok((e.params, census))
                    })
                    .await?;
                Ok::<_, HubError>(Arc::new(ElectionCtx {
                    params: Arc::new(loaded.0),
                    census: loaded.1,
                }))
            })
            .await;
        let ctx = match ctx {
            Ok(c) => c.clone(),
            Err(HubError::Store(store::HubStoreError::NotFound)) => return Ok(None),
            Err(e) => return Err(e),
        };
        // A worker that ended meanwhile does not leave its context behind.
        if self.worker(eid).is_none() {
            locked(&self.contexts).remove(eid);
        }
        Ok(Some(ctx))
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn crash(&self) {
        self.dead.set();
        self.crashed.send_replace(true);
    }
}

/// Creates the data dir (and any missing parent) with mode 0700, and sets an existing one to
/// 0700, before the database opens: it holds private delivery ciphertexts (SPEC.md "Secrets and
/// backups").
pub fn create_data_dir(data_dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)?;
    std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))
}

/// [`start`], then waits until the hub is ready.
pub async fn run(config: HubConfig) -> Result<HubHandle, HubError> {
    start(config).await?.ready().await
}

/// A hub that listens and answers `/v1/health` while it opens, migrates and sweeps its store
/// and resumes its elections; every other route answers `Unavailable` meanwhile.
pub struct Starting {
    pub addr: SocketAddr,
    progress: startup::Progress,
    task: JoinHandle<Result<HubHandle, HubError>>,
}

impl Starting {
    /// What the start-up is doing now, as `/v1/health` reports it.
    pub fn progress(&self) -> startup::Step {
        self.progress.snapshot()
    }

    /// The running hub, once every route is served.
    pub async fn ready(self) -> Result<HubHandle, HubError> {
        self.task.await.map_err(|e| HubError::Join(e.to_string()))?
    }
}

/// Checks the config, takes the data directory's lock and binds `config.listen` (port 0 allowed),
/// serving the start-up's health at once (SPEC.md "Signals, timeouts and versions"); its own task
/// then opens the DB, resumes every non-terminal election and serves every route.
pub async fn start(config: HubConfig) -> Result<Starting, HubError> {
    // Wardens refuse larger custody offers, so a larger limit would only produce failed batches.
    if config.max_batch == 0 || config.max_batch > wardens_protocol::wire::MAX_BATCH_PACKAGES {
        return Err(HubError::Config(format!(
            "max_batch must be 1..={}",
            wardens_protocol::wire::MAX_BATCH_PACKAGES
        )));
    }
    // SPEC.md "Secret lifecycle": no tally runs past the wardens' seed destruction.
    if config.timeouts.tally_deadline > std::time::Duration::from_secs(MAX_TALLY_DEADLINE) {
        return Err(HubError::Config(format!(
            "tally_deadline must be at most MAX_TALLY_DEADLINE ({MAX_TALLY_DEADLINE} s)"
        )));
    }
    if config.heavy_reads == 0 {
        return Err(HubError::Config("heavy_reads must be at least 1".into()));
    }
    // SPEC.md "Ingest queue": the wardens accept the drain's offers only this long after `end`.
    if config.close_drain > config::MAX_CLOSE_DRAIN {
        return Err(HubError::Config(format!(
            "close_drain must be at most {} s",
            config::MAX_CLOSE_DRAIN.as_secs()
        )));
    }
    if config.max_queued_per_voter == 0 {
        return Err(HubError::Config(
            "max_queued_per_voter must be at least 1".into(),
        ));
    }
    if config.voter_burst > 0 && config.voter_refill.is_zero() {
        return Err(HubError::Config(
            "voter_refill must be above 0 while voter_burst is".into(),
        ));
    }
    let cors = api::cors_layer(&config.cors_origins).map_err(HubError::Config)?;
    let write_cors = api::cors_write_layer(&config.cors_write_origins).map_err(HubError::Config)?;
    let organizers = organizers(&config)?;
    create_data_dir(&config.data_dir).map_err(|e| {
        HubError::Config(format!(
            "data dir {} cannot be made private (mode 0700): {e}",
            config.data_dir.display()
        ))
    })?;
    let lock = store::lock_data_dir(&config.data_dir)?;
    let registry = Registry::new(&config.wardens)?;
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let addr = listener.local_addr()?;
    #[cfg_attr(not(feature = "test-hooks"), allow(unused_mut))]
    let mut progress = startup::Progress::default();
    #[cfg(feature = "test-hooks")]
    {
        progress.migration_delay = config.migration_delay;
    }
    let gate = startup::Gate::new(progress.clone(), cors.clone(), write_cors.clone());
    let ready = gate.ready.clone();
    let dead = Dead::new();
    let stop = dead.clone();
    let serve = tokio::spawn(async move {
        let r = axum::serve(listener, gate.router())
            .with_graceful_shutdown(async move { stop.wait().await })
            .await;
        if let Err(e) = r {
            tracing::error!(error = %e, "http server failed");
        }
    });
    tracing::info!(%addr, "hub listening; starting");
    let logger = tokio::spawn(startup::log_progress(progress.clone()));
    let opened = Opened {
        config,
        registry,
        organizers,
        dead: dead.clone(),
        progress: progress.clone(),
    };
    let task = tokio::spawn(async move {
        let r = finish_start(opened, cors, write_cors, &ready).await;
        logger.abort();
        match r {
            Ok((app, scheduler)) => {
                tracing::info!(%addr, "hub ready");
                Ok(HubHandle {
                    addr,
                    app,
                    serve: Some(serve),
                    scheduler: Some(scheduler),
                    _lock: lock,
                })
            }
            Err(e) => {
                dead.set();
                // A client stalled in a request must not keep the error (and the lock) back.
                let abort = serve.abort_handle();
                if tokio::time::timeout(FAILED_START_DRAIN, serve)
                    .await
                    .is_err()
                {
                    abort.abort();
                }
                Err(e)
            }
        }
    });
    Ok(Starting {
        addr,
        progress,
        task,
    })
}

/// Longest wait for open requests to finish after a failed start-up.
pub const FAILED_START_DRAIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Registers the stored policy of each live election before any route or session is served.
/// One that fails to register (another proof suite after an upgrade) is logged and its election
/// refuses every ballot (`InvalidProof`); the hub still starts.
async fn register_policies(app: &AppState, eids: &[ElectionId]) -> Result<(), HubError> {
    for &eid in eids {
        let (params, bytes) = app
            .db
            .read(move |c| {
                let params = store::load_election(c, &eid)?.map(|e| e.params);
                Ok((params, store::stored_policy(c, &eid)?))
            })
            .await?;
        // Registering builds the election circuit, so it runs off the executor.
        let validator = app.validator.clone();
        let checked = tokio::task::spawn_blocking(move || match (params, bytes) {
            (Some(params), Some(bytes)) => wardens_ballot::validator::policy_of(&params, &bytes)
                .map_err(|e| e.to_string())
                .and_then(|p| validator.register(&p).map_err(|e| e.to_string())),
            _ => Err("no stored policy".into()),
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        if let Err(e) = checked {
            tracing::error!(election = %wardens_protocol::wire::hex32(&eid), error = %e,
                "ballot policy does not register: every ballot of this election is refused");
        }
    }
    Ok(())
}

/// What [`start`] hands to the start-up task.
struct Opened {
    config: HubConfig,
    registry: Registry,
    organizers: Option<std::collections::HashSet<Vec<u8>>>,
    dead: Dead,
    progress: startup::Progress,
}

/// Opens (and migrates) the store, resumes the elections, then installs the router in `ready`.
async fn finish_start(
    opened: Opened,
    cors: Option<tower_http::cors::CorsLayer>,
    write_cors: Option<tower_http::cors::CorsLayer>,
    ready: &std::sync::OnceLock<axum::Router>,
) -> Result<(AppState, JoinHandle<()>), HubError> {
    let Opened {
        config,
        registry,
        organizers,
        dead,
        progress,
    } = opened;
    let path = config.db_path();
    let rows: Vec<_> = config
        .wardens
        .iter()
        .map(|w| {
            (
                wardens_protocol::params::warden_id(&w.slh_pk),
                w.slh_pk.as_bytes().to_vec(),
                w.display_name.clone(),
            )
        })
        .collect();
    let budget = config.explorer_work_budget;
    #[cfg(feature = "test-hooks")]
    let explorer_delay = config.explorer_query_delay;
    let wal = Arc::new(store::WalWatch::default());
    let watch = wal.clone();
    let opening = progress.clone();
    let (conn, readers, explorer, checkpointer) = tokio::task::spawn_blocking(move || {
        let mut conn = store::open_reporting(&path, &opening)?;
        conn.busy_timeout(store::WRITER_BUSY_TIMEOUT)?;
        store::install_wal_hook(&mut conn, watch)?;
        let checkpointer = store::open_checkpointer(&path)?;
        store::sync_wardens(&mut conn, &rows)?;
        let readers = (0..store::READ_CONNECTIONS)
            .map(|_| store::open_reader(&path))
            .collect::<Result<Vec<_>, _>>()?;
        let explorer = explorer::reader::Readers::open(&path, budget)?;
        #[cfg(feature = "test-hooks")]
        let explorer = explorer.with_delay(explorer_delay);
        Ok::<_, store::HubStoreError>((conn, readers, explorer, checkpointer))
    })
    .await
    .map_err(|e| HubError::Join(e.to_string()))??;
    let db = Db::with_readers(conn, readers, dead.flag.clone()).with_wal(wal.clone());
    let bodies = bodies::open_store(&config, &db)?;
    let validator = config.validator.clone();
    let transfers = Arc::new(tokio::sync::Semaphore::new(config.transfer_budget / 1024));
    let complaint_checks = Arc::new(tokio::sync::Semaphore::new(
        wardens_protocol::parallel::threads(wardens_protocol::validator::MAX_PROOF_THREADS),
    ));
    let body_budget = Arc::new(tokio::sync::Semaphore::new(
        (config.body_budget / 1024).max(wardens_protocol::wire::MAX_BODY_BYTES / 1024),
    ));
    let admissions = Arc::new(tokio::sync::Semaphore::new(
        std::thread::available_parallelism().map_or(1, |n| n.get()),
    ));
    let app = AppState(Arc::new(AppInner {
        admissions,
        ingest: Default::default(),
        gauge: Default::default(),
        metrics: Default::default(),
        purge_wake: tokio::sync::Notify::new(),
        offers_in_flight: Default::default(),
        creating: Default::default(),
        body_budget,
        refusal_drains: Arc::new(tokio::sync::Semaphore::new(config.refusal_drains)),
        control_budget: Arc::new(tokio::sync::Semaphore::new(api::CONTROL_BUDGET_KIB)),
        answer_budget: Arc::new(tokio::sync::Semaphore::new(api::ANSWER_BUDGET_KIB)),
        heavy_reads: api::HeavySeats::new(config.heavy_reads),
        body_seats: api::BodySeats::new(config.body_reads),
        explorer,
        transfers,
        complaint_checks,
        complaints_in_flight: Default::default(),
        fetches_in_flight: Default::default(),
        organizers,
        config,
        registry,
        db,
        bodies,
        wal,
        sessions: Sessions::default(),
        validator,
        dead,
        workers: Mutex::new(HashMap::new()),
        contexts: Mutex::new(HashMap::new()),
        tasks: Mutex::new(Vec::new()),
        #[cfg(feature = "test-hooks")]
        crashed: watch::channel(false).0,
        #[cfg(feature = "test-hooks")]
        sums_built: std::sync::atomic::AtomicU64::new(0),
        #[cfg(feature = "test-hooks")]
        tampered_served: std::sync::atomic::AtomicU64::new(0),
    }));
    // Register every recovered worker before the router serves a session: a warden that
    // connects is then announced to its elections (`notify_connected`), so a `KeyCeremony`
    // election resends its key request instead of waiting for a reconnect.
    #[cfg(feature = "test-hooks")]
    if let Some(d) = app.config.recovery_delay {
        tokio::time::sleep(d).await;
    }
    progress.step(startup::Phase::Starting, "reading the ingest queue", None);
    // The queue caps hold from the first request on.
    ingest::refresh(&app).await;
    ingest::read_disk(&app).await;
    app.track(tokio::spawn(ingest::run(app.clone())));
    app.track(tokio::spawn(metrics_minutes(app.clone())));
    app.track(tokio::spawn(checkpoints(app.clone(), checkpointer)));
    let eids = app.db.read(store::non_terminal_elections).await?;
    progress.step(
        startup::Phase::Starting,
        "registering ballot policies",
        None,
    );
    register_policies(&app, &eids).await?;
    let total = u64::try_from(eids.len()).unwrap_or(u64::MAX);
    progress.step(startup::Phase::Starting, "resuming elections", Some(total));
    for (n, eid) in (1u64..).zip(eids) {
        let h = spawn_worker(app.clone(), eid);
        let _ = h.cmds.try_send(ElectionCmd::Tick);
        progress.done(n);
    }
    let _ = ready.set(api::router(app.clone(), cors, write_cors));
    let scheduler = tokio::spawn(scheduler::run(app.clone()));
    // After the server: a start-up purge never delays serving.
    app.track(tokio::spawn(retention::run(app.clone())));
    Ok((app, scheduler))
}

/// The checkpoint task (SPEC.md "Ingest queue", Storage): every 100 ms, a PASSIVE checkpoint on
/// its own connection once 64 MiB of WAL wait; once the WAL holds 256 MiB, a RESTART after it.
async fn checkpoints(app: AppState, conn: rusqlite::Connection) {
    let conn = Arc::new(Mutex::new(conn));
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(100));
    let mut restart_at = tokio::time::Instant::now();
    loop {
        tokio::select! {
            biased;
            _ = app.dead.wait() => return,
            _ = tick.tick() => {}
        }
        if !app.wal.due(store::WAL_POLICY) {
            continue;
        }
        let (c, w) = (conn.clone(), app.wal.clone());
        let r = tokio::task::spawn_blocking(move || {
            let c = c.lock().unwrap_or_else(|p| p.into_inner());
            store::passive_checkpoint(&c, &w, store::WAL_POLICY)
        })
        .await;
        match r {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "WAL checkpoint failed"),
            Err(e) => tracing::warn!(error = %e, "WAL checkpoint task failed"),
        }
        if store::restart_due(&app.wal, store::WAL_POLICY)
            && tokio::time::Instant::now() >= restart_at
        {
            let w = app.wal.clone();
            match app.db.write(move |c| store::restart_wal(c, &w)).await {
                Ok(true) => {}
                // A reader holds the WAL: try again later, not at every tick.
                Ok(false) => restart_at = tokio::time::Instant::now() + store::RESTART_BACKOFF,
                Err(e) => tracing::warn!(error = %e, "WAL restart failed"),
            }
        }
    }
}

/// Logs the ingest metrics of each minute.
async fn metrics_minutes(app: AppState) {
    let mut minute = tokio::time::interval(std::time::Duration::from_secs(60));
    minute.tick().await;
    loop {
        tokio::select! {
            biased;
            _ = app.dead.wait() => return,
            _ = minute.tick() => {
                app.metrics.roll_minute();
                app.db.log_writer_minute();
            }
        }
    }
}

/// The organizer allowlist of `config` (SPEC.md "Limits"); `None` lets any key create.
fn organizers(config: &HubConfig) -> Result<Option<std::collections::HashSet<Vec<u8>>>, HubError> {
    match (&config.organizers, config.allow_any_organizer) {
        (Some(_), true) => Err(HubError::Config(
            "an organizer list and allow_any_organizer exclude each other".into(),
        )),
        (Some(path), false) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| HubError::Config(format!("organizer list {}: {e}", path.display())))?;
            let keys = config::parse_organizer_list(&text)
                .map_err(|e| HubError::Config(format!("organizer list {}: {e}", path.display())))?;
            tracing::info!(organizers = keys.len(), "organizer allowlist loaded");
            Ok(Some(keys.into_iter().collect()))
        }
        (None, true) => {
            tracing::warn!(
                "any organizer key may create elections (allow_any_organizer): development and tests only"
            );
            Ok(None)
        }
        (None, false) => {
            tracing::warn!("no organizer list: this hub refuses every election creation");
            Ok(Some(Default::default()))
        }
    }
}

pub struct HubHandle {
    pub addr: SocketAddr,
    app: AppState,
    serve: Option<JoinHandle<()>>,
    scheduler: Option<JoinHandle<()>>,
    /// The data directory's lock, released with the handle.
    _lock: std::fs::File,
}

impl HubHandle {
    fn take_tasks(&self) -> Vec<JoinHandle<()>> {
        std::mem::take(&mut *locked(&self.app.tasks))
    }

    /// Graceful: stop accepting, finish in-flight DB writes, close sessions, join.
    pub async fn shutdown(mut self) {
        self.app.dead.set();
        if let Some(s) = self.scheduler.take() {
            let _ = s.await;
        }
        for t in self.take_tasks() {
            let _ = t.await;
        }
        if let Some(s) = self.serve.take() {
            // Connections finish their current request; idle ones close at once.
            if tokio::time::timeout(std::time::Duration::from_secs(10), s)
                .await
                .is_err()
            {
                tracing::warn!("http connections did not close in time");
            }
        }
        self.app.db.quiesce().await;
    }

    /// Simulated crash: abort every task immediately (no graceful close). Committed sqlite
    /// state survives (WAL, synchronous=FULL).
    pub async fn kill(mut self) {
        self.app.dead.set();
        let mut all = self.take_tasks();
        all.extend(self.serve.take());
        all.extend(self.scheduler.take());
        for t in &all {
            t.abort();
        }
        for t in all {
            let _ = t.await;
        }
        self.app.db.quiesce().await;
    }

    /// Resolves when a test-hooks crash point fired (the hub then behaves as after `kill`).
    #[cfg(feature = "test-hooks")]
    pub async fn crashed(&self) {
        let mut rx = self.app.crashed.subscribe();
        let _ = rx.wait_for(|c| *c).await;
    }

    /// How many times this hub built an election's commitment sums.
    #[cfg(feature = "test-hooks")]
    pub fn sums_built(&self) -> u64 {
        self.app.sums_built.load(Ordering::SeqCst)
    }

    /// Turns of the run loop of `eid`'s worker so far, while it runs.
    #[cfg(feature = "test-hooks")]
    pub fn worker_steps(&self, eid: &ElectionId) -> Option<u64> {
        self.app.worker(eid).map(|h| h.stats().steps)
    }

    /// Elections with a batch offered or being committed (the vacuum waits for none).
    #[cfg(feature = "test-hooks")]
    pub fn offers_in_flight(&self) -> usize {
        self.app.offers_in_flight.load(Ordering::SeqCst)
    }

    /// Starts a purge and vacuum pass now, as a terminal transaction does.
    #[cfg(feature = "test-hooks")]
    pub fn wake_purge(&self) {
        self.app.purge_wake.notify_one();
    }

    /// Takes every database reader until the guard drops (`Db::hold_readers`).
    #[cfg(feature = "test-hooks")]
    pub async fn hold_readers(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.app.db.hold_readers().await
    }

    /// Takes the whole complaint and Ready answer budget until the guard drops.
    #[cfg(feature = "test-hooks")]
    pub async fn hold_answer_budget(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let kib = u32::try_from(api::ANSWER_BUDGET_KIB).ok()?;
        self.app
            .answer_budget
            .clone()
            .acquire_many_owned(kib)
            .await
            .ok()
    }

    /// How many tampered catch-up ciphertext answers this hub served.
    #[cfg(feature = "test-hooks")]
    pub fn tampered_served(&self) -> u64 {
        self.app.tampered_served.load(Ordering::SeqCst)
    }
}

impl Drop for HubHandle {
    fn drop(&mut self) {
        // A dropped handle must not leave sessions or workers running.
        self.app.dead.set();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardens_protocol::wire::{decode, encode};

    #[tokio::test]
    async fn decode_off_executor_matches_decode_on_both_sides_of_the_threshold() {
        for len in [10, BLOCKING_DECODE_BYTES + 1] {
            let v = vec![7u8; len];
            let bytes = encode(&v).unwrap();
            assert!((bytes.len() >= BLOCKING_DECODE_BYTES) == (len > 10));
            let got: Vec<u8> = decode_off_executor(bytes.clone().into())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, v);
            let mut trailing = bytes.clone();
            trailing.push(0);
            let off = decode_off_executor::<Vec<u8>>(trailing.clone().into())
                .await
                .unwrap();
            assert_eq!(off, decode::<Vec<u8>>(&trailing));
            assert!(off.is_err());
            let truncated = &bytes[..bytes.len() - 1];
            let off = decode_off_executor::<Vec<u8>>(axum::body::Bytes::copy_from_slice(truncated))
                .await
                .unwrap();
            assert_eq!(off, decode::<Vec<u8>>(truncated));
            assert!(off.is_err());
        }
    }
}
