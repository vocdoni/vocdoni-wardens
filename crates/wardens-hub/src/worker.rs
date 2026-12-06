//! One task per non-terminal election; every transition of that election goes through it
//! (D7.0). Every transition is one DB transaction and pushes happen only after the commit.
//! Verified elections admit in clocked epochs (README "Hidden revotes").
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, CustodyNack, batch_digest, log_head_next,
};
use wardens_protocol::ceremony::{
    ElectionKeySet, FlagKeyAck, VerifiedKeySet, WardenElectionKey, key_set_digest,
};
use wardens_protocol::complaint::{Ready, ReadyProgress};
use wardens_protocol::freeze::{FreezeAck, FreezeCertificate};
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::ElectionParams;
use wardens_protocol::selection::{SelectionOutput, SelectionStatement, SelectionWitness};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{
    Abstain, ExclusionReport, FinalManifest, PartialResult, listable_digests,
};
use wardens_protocol::tally_proof::TallyStatement;
use wardens_protocol::tally_proof::verify_tally_proof;
use wardens_protocol::wire::{
    AdmissionError, ApiError, BatchCommittedResponse, CommittedBatch, ErrorCode, HubToWarden,
    MAX_VERIFIED_BATCH_BYTES, hex32,
};
use wardens_protocol::zero::ZeroPackage;
use wardens_protocol::{Digest, ElectionId, WardenId};

use crate::admission::{AdmittedBatch, Slot};
use crate::custody::{AckOutcome, InFlight};
use crate::error::{HubError, api_error, batch_rejected};
use crate::sessions::EncodedPush;
use crate::store::{self, HubStoreError};
use crate::{AppState, epoch, now_ms, now_secs};

pub enum ElectionCmd {
    WardenKey {
        from: WardenId,
        key: WardenElectionKey,
        reply: oneshot::Sender<HubToWarden>,
    },
    /// Verified elections: a warden's signed flag-key tag (answer to `FlagKey`).
    FlagKeyAck {
        from: WardenId,
        ack: FlagKeyAck,
    },
    /// Verified elections: a dealer's zero package (answer to `ZeroDeal`).
    ZeroPackage {
        from: WardenId,
        zero: ZeroPackage,
    },
    /// Verified elections: the selection prover finished (`generation`: which attempt).
    SelectionDone {
        generation: u64,
        result: Result<Proved, String>,
    },
    SubmitBatch {
        batch: AdmittedBatch,
        reply: oneshot::Sender<Result<BatchCommittedResponse, ApiError>>,
    },
    Ack {
        from: WardenId,
        ack: CustodyAck,
    },
    /// Verified elections: a warden's NACK of the batch in flight.
    Nack {
        from: WardenId,
        nack: CustodyNack,
    },
    /// Verified elections: an organizer-signed later tally deadline (signature checked).
    Extend {
        deadline_ms: i64,
        reply: oneshot::Sender<Result<i64, ApiError>>,
    },
    Close {
        reply: oneshot::Sender<Result<ElectionState, ApiError>>,
    },
    Report {
        from: WardenId,
        report: ExclusionReport,
        reply: oneshot::Sender<HubToWarden>,
    },
    Partial {
        from: WardenId,
        partial: PartialResult,
        reply: oneshot::Sender<HubToWarden>,
    },
    Abstain {
        from: WardenId,
        abstain: Abstain,
        reply: oneshot::Sender<HubToWarden>,
    },
    FreezeAck {
        from: WardenId,
        ack: FreezeAck,
        reply: oneshot::Sender<HubToWarden>,
    },
    ProvenPartial {
        from: WardenId,
        partial: PartialResult,
        proof: Vec<u8>,
        reply: oneshot::Sender<HubToWarden>,
    },
    Ready {
        from: WardenId,
        ready: Ready,
        reply: oneshot::Sender<HubToWarden>,
    },
    /// A complaint already checked off the worker (`sessions::check_complaint`).
    Complaint {
        from: WardenId,
        index: u8,
        digest: Digest,
        proof: Vec<u8>,
        valid: Result<(), String>,
        reply: oneshot::Sender<HubToWarden>,
    },
    Progress {
        from: WardenId,
        progress: ReadyProgress,
        reply: oneshot::Sender<HubToWarden>,
    },
    WardenConnected {
        id: WardenId,
    },
    Tick,
}

/// Commands queued for one worker besides batches. Senders never wait (`try_send`): a full queue
/// answers `Busy` to a warden, drops a tick, and makes a close wait (backpressure).
pub const WORKER_QUEUE: usize = 1024;

/// A selection prover's output and, under a test hook, what a dishonest hub publishes instead.
pub struct Proved {
    output: SelectionOutput,
    publish: Option<SelectionOutput>,
}

/// The two inboxes of a worker. The batch queue is bounded (`max_queued_batches`: the API reserves
/// a slot before admission, see `api::reserve_slot`); every other command uses the second
/// channel, so a full batch queue never blocks acks, ticks or close.
#[derive(Clone)]
pub struct WorkerHandle {
    pub batches: mpsc::Sender<ElectionCmd>,
    pub cmds: mpsc::Sender<ElectionCmd>,
    /// Seats for submissions waiting on a full batch queue (`max_batch_waiters`).
    pub batch_waiters: Arc<Semaphore>,
}

/// Spawns the worker of `eid` and registers its handle in the app.
pub fn spawn_worker(app: AppState, eid: ElectionId) -> WorkerHandle {
    let (btx, brx) = mpsc::channel(app.config.max_queued_batches.max(1));
    let (ctx, crx) = mpsc::channel(WORKER_QUEUE);
    let handle = WorkerHandle {
        batches: btx,
        cmds: ctx,
        batch_waiters: Arc::new(Semaphore::new(app.config.max_batch_waiters)),
    };
    app.insert_worker(eid, handle.clone());
    let task_app = app.clone();
    let task = tokio::spawn(async move {
        match Worker::load(task_app.clone(), eid, brx, crx).await {
            Ok(Some(mut w)) => w.run().await,
            Ok(None) => {}
            Err(e) => tracing::error!(election = %hex32(&eid), error = %e, "worker failed to load"),
        }
        task_app.remove_worker(&eid);
    });
    app.track(task);
    handle
}

/// Test-hooks crash point; compiled out entirely without the feature.
macro_rules! crash_point {
    ($w:expr, $p:ident) => {
        #[cfg(feature = "test-hooks")]
        $w.crash_point(crate::hooks::HubCrashPoint::$p)?;
    };
}

/// The worker stops: dead flag (kill, crash point, shutdown) or its inbox closed.
struct Stop;

type Step = Result<(), Stop>;

enum BatchEnd {
    Quorum,
    Timeout,
    /// More than `nu - q` members NACKed this offer and nothing could be removed: no quorum.
    NoQuorum,
    Failed,
    /// Verified elections: NACKed packages taken out of the offer; the rest is offered again.
    Removed(Vec<(Digest, Fate)>),
}

/// What became of a NACKed package taken out of an offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    /// Held in quarantine.
    Held,
    /// The quarantine had no room: refused to the submitter.
    Refused,
    /// A re-admitted package that keeps the offer from q: stays held, tried again later.
    Isolated,
    /// Listed only by NACKs that hold nothing while the offer could not reach q: held, due at
    /// the next epoch.
    Parked,
    /// Rejected by a complaint while in the offer: never logged.
    Rejected,
}

/// How one offer ended, and the packages taken out of it on the way.
struct Offered {
    end: OfferEnd,
    removed: Vec<(Digest, Fate)>,
}

enum OfferEnd {
    Committed(CommittedBatch),
    /// Every slot was taken out: nothing to commit.
    Empty,
    Failed(ApiError),
}

/// A submission refused at the end of its epoch, with its errors.
type Rejected = (Pending, Vec<(u32, AdmissionError)>);

/// A package digest with its `(handle, nonce)`.
type DigestAndNonce = (Digest, (Digest, [u8; 32]));

/// A verified submission waiting for the end of its epoch.
struct Pending {
    batch: AdmittedBatch,
    reply: oneshot::Sender<Result<BatchCommittedResponse, ApiError>>,
}

/// Who an epoch item belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    Submission(usize),
    Dummy,
    Readmit,
}

/// Verified elections: the epoch in progress.
#[derive(Default)]
struct Epoch {
    /// Submissions of this epoch in arrival order, carried-over ones first.
    pending: Vec<Pending>,
    pending_packages: usize,
    /// Package digests of `pending` (R2: a repeated envelope is refused at intake).
    pending_digests: HashSet<Digest>,
    /// The next boundary (unix ms).
    end_ms: i64,
    /// When the last epoch ran (unix ms).
    last_run_ms: i64,
    /// R3: the dummy ballots this epoch needs (drawn once), those admitted, those being proved.
    dummy_count: Option<u32>,
    dummies_ready: Vec<Slot>,
    dummies: Option<JoinHandle<Vec<Result<BallotEnvelope, String>>>>,
    /// The close flushed the epoch in progress.
    flushed: bool,
}

fn werr(code: ErrorCode, detail: impl Into<String>) -> HubToWarden {
    HubToWarden::Error {
        code,
        detail: detail.into(),
    }
}

fn ms(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// The batch without the packages of `out`; the others keep their order.
fn apply_removals(batch: AdmittedBatch, out: &[(Digest, Fate)]) -> AdmittedBatch {
    let gone: HashSet<Digest> = out.iter().map(|o| o.0).collect();
    let mut next = AdmittedBatch::empty();
    for slot in batch.into_slots() {
        if !gone.contains(&slot.digest) {
            next.push(slot);
        }
    }
    next
}

/// A submission's answer at the end of its epoch: an error of a batch that failed, else every
/// committed batch one of its packages was offered in, with the held and the refused.
fn epoch_answer(
    digests: &[Digest],
    fates: &HashMap<Digest, Result<(usize, Option<Fate>), ApiError>>,
    committed: &[Option<CommittedBatch>],
) -> Result<BatchCommittedResponse, ApiError> {
    let (mut windows, mut quarantined, mut refused) = (BTreeSet::new(), Vec::new(), Vec::new());
    let mut out_at = Vec::new();
    for (pos, d) in digests.iter().enumerate() {
        match fates.get(d) {
            Some(Err(e)) => return Err(e.clone()),
            None => return Err(api_error(ErrorCode::Internal, "package lost in its epoch")),
            Some(Ok((w, fate))) => match fate {
                None => {
                    windows.insert(*w);
                }
                Some(Fate::Held | Fate::Parked) => {
                    windows.insert(*w);
                    quarantined.push(*d);
                    out_at.push((
                        u32::try_from(pos).unwrap_or(u32::MAX),
                        AdmissionError::Quarantined,
                    ));
                }
                Some(_) => {
                    refused.push(*d);
                    out_at.push((
                        u32::try_from(pos).unwrap_or(u32::MAX),
                        AdmissionError::QuarantineFull,
                    ));
                }
            },
        }
    }
    let batches: Vec<CommittedBatch> = windows
        .into_iter()
        .filter_map(|w| committed.get(w).cloned().flatten())
        .collect();
    if batches.is_empty() {
        return Err(batch_rejected(out_at));
    }
    Ok(BatchCommittedResponse {
        batches,
        quarantined,
        refused,
        already_logged: Vec::new(),
    })
}

struct Worker {
    app: AppState,
    eid: ElectionId,
    params: Arc<ElectionParams>,
    params_digest: Digest,
    organizer_sig: Vec<u8>,
    state: ElectionState,
    created_at: i64,
    closing_at: Option<i64>,
    theta_reached_at: Option<i64>,
    inflight: Option<InFlight>,
    close_pending: bool,
    close_waiters: Vec<oneshot::Sender<Result<ElectionState, ApiError>>>,
    batches: mpsc::Receiver<ElectionCmd>,
    cmds: mpsc::Receiver<ElectionCmd>,
    /// Verified elections after the close: manifest, final packages and keys, loaded once.
    close_ctx: Option<Arc<CloseCtx>>,
    /// Last Ready, complaint or progress from each committee index (ms), for the freeze rule.
    last_heard: BTreeMap<u8, i64>,
    /// Last message of any kind (progress included) from each index (ms): the reconnect grace.
    last_seen: BTreeMap<u8, i64>,
    /// Indices whose signed Ready or uploaded complaint failed its check: refused from then on.
    banned: std::collections::BTreeSet<u8>,
    /// When this worker started: after a hub restart every warden counts as heard from then.
    started_at: i64,
    /// Last `remaining` of each warden's progress and when it last went down (ms).
    progress: BTreeMap<u8, (u32, i64)>,
    /// Organizer-extended tally deadline (unix ms).
    tally_deadline_at: Option<i64>,
    /// Per index: unreversed strikes (README "Admission-time complaints"; persisted).
    strikes: BTreeMap<u8, u32>,
    /// Re-admission per held package: failed epochs and the next try (unix ms).
    backoff: HashMap<Digest, (u32, i64)>,
    /// Per index: committed batches in a row it did not answer before commit.
    silent: BTreeMap<u8, u32>,
    /// A complaint just rejected this held package (it may be in the offer).
    just_rejected: Option<Digest>,
    /// Offers of the last `nack_grace` (batch number, `D_b`, when it reached q): a signed answer
    /// to one within `nack_grace` of that clears its warden's silent count, so a recovered warden
    /// is waited for again.
    recent: std::collections::VecDeque<(u32, Digest, Instant)>,
    /// When an organizer close was accepted (unix ms), if one was.
    close_requested_at: Option<i64>,
    /// Verified elections: the epoch in progress and the verified key set dummies are built on.
    epoch: Epoch,
    keys: Option<Arc<VerifiedKeySet>>,
    /// Verified elections: when the exclusion set was frozen (unix ms), and whether the
    /// selection prover is running.
    tallying_at: Option<i64>,
    selecting: bool,
    /// The selection attempt in flight, its cancel flag, failures so far and the next try (ms).
    selection_gen: u64,
    selection_cancel: Arc<std::sync::atomic::AtomicBool>,
    selection_failures: u32,
    selection_retry_at: i64,
    /// R4: the key openings, dummy secrets and flag keys are sealed under (verified only).
    secret: Option<crate::secrets::ElectionKey>,
    /// Every dummy identity proved an admissible ballot (checked once, before `Ready`).
    dummies_checked: bool,
    /// R1: the last intake sequence number given out.
    last_seq: u64,
    /// Submissions taken into an epoch queue by this worker (seeds the test-hook draws).
    #[cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
    intake_count: u64,
    /// Private randomness of the epochs (seeded under a test hook).
    draw: Box<dyn epoch::Draw + Send + Sync>,
}

/// What every Ready and complaint of a verified election is checked against.
struct CloseCtx {
    manifest: FinalManifest,
    finals: std::collections::BTreeSet<Digest>,
}

impl Worker {
    async fn load(
        app: AppState,
        eid: ElectionId,
        batches: mpsc::Receiver<ElectionCmd>,
        cmds: mpsc::Receiver<ElectionCmd>,
    ) -> Result<Option<Worker>, HubError> {
        let Some((e, flags)) = app
            .db
            .read(move |c| {
                let e = store::load_election(c, &eid)?;
                Ok(e.map(|e| {
                    let more = store::warden_flags(c, &eid)
                        .and_then(|f| Ok((f, store::close_requested_at(c, &eid)?)));
                    (e, more)
                }))
            })
            .await?
        else {
            return Ok(None);
        };
        let (flags, close_requested_at) = flags?;
        if e.state.is_terminal() {
            return Ok(None);
        }
        // A verified election of params version 1 has no revote params: it cannot run its epochs
        // or its selection (L5; upgrades happen between elections).
        if e.params.verified() && e.params.version < 2 {
            tracing::error!(election = %hex32(&eid), "verified election of params version 1: failed at load");
            app.db
                .write(move |c| store::fail(c, &eid, FailReason::SelectionFailed))
                .await?;
            return Ok(None);
        }
        if e.params.verified() && app.config.validator.is_none() {
            tracing::error!(election = %hex32(&eid), "verified election, but this hub has no ballot validator: every ballot will be refused");
        }
        if e.params.verified() && app.config.tally_verifier.is_none() {
            tracing::error!(election = %hex32(&eid), "verified election, but this hub has no tally verifier: no partial sum will be accepted");
        }
        if e.params.verified() && app.config.complaint_verifier.is_none() {
            tracing::error!(election = %hex32(&eid), "verified election, but this hub has no complaint verifier: no Ready with a complaint will be accepted");
        }
        if e.params.verified() && app.config.dummy_prover.is_none() {
            tracing::error!(election = %hex32(&eid), "verified election, but this hub has no dummy prover: epochs carry no dummy ballots");
        }
        let mut w = Worker {
            params_digest: e.params.digest(),
            params: Arc::new(e.params),
            organizer_sig: e.organizer_sig,
            state: e.state,
            created_at: e.created_at,
            closing_at: e.closing_at,
            theta_reached_at: e.theta_reached_at,
            app,
            eid,
            inflight: None,
            close_pending: close_requested_at.is_some() && e.state == ElectionState::Ready,
            close_waiters: Vec::new(),
            batches,
            cmds,
            close_ctx: None,
            last_heard: BTreeMap::new(),
            last_seen: BTreeMap::new(),
            banned: flags.iter().filter(|(_, f)| f.1).map(|(i, _)| *i).collect(),
            started_at: now_ms(),
            progress: BTreeMap::new(),
            tally_deadline_at: e.tally_deadline_at,
            strikes: flags.iter().map(|(i, f)| (*i, f.0)).collect(),
            backoff: Default::default(),
            silent: BTreeMap::new(),
            just_rejected: None,
            recent: Default::default(),
            close_requested_at,
            epoch: Epoch::default(),
            keys: None,
            tallying_at: e.tallying_at,
            selecting: false,
            selection_gen: 0,
            selection_cancel: Arc::default(),
            selection_failures: 0,
            selection_retry_at: 0,
            secret: None,
            dummies_checked: false,
            last_seq: 0,
            intake_count: 0,
            draw: Box::new(wardens_crypto::os_rng()),
        };
        #[cfg(feature = "test-hooks")]
        if let Some(seed) = w.app.config.hooks.epoch_seed {
            w.draw = Box::new(epoch::SeededDraw::new(seed));
        }
        if w.params.verified() {
            match w.app.keys.load(&eid) {
                Ok(k) => w.secret = k,
                Err(e) => {
                    tracing::error!(election = %hex32(&eid), error = %e, "election key unreadable")
                }
            }
            match &w.secret {
                None => {
                    tracing::error!(election = %hex32(&eid), "no election key: sealed secrets cannot be read")
                }
                Some(key) => {
                    // R1: the intake sequence resumes past every stored one.
                    let rows = w
                        .app
                        .db
                        .read(move |c| store::sealed_openings(c, &eid))
                        .await?;
                    w.last_seq = rows
                        .iter()
                        .filter_map(|(d, s)| crate::secrets::unseal_opening(key, &eid, d, s))
                        .map(|(_, seq)| seq)
                        .max()
                        .unwrap_or(0);
                }
            }
        }
        if w.state == ElectionState::Ready {
            w.became_ready().await;
        }
        Ok(Some(w))
    }

    async fn run(&mut self) {
        while !self.state.is_terminal() {
            let epochs = self.epochs_running();
            let wake = self.epoch_wake();
            let step = tokio::select! {
                biased;
                _ = self.app.dead.wait() => Err(Stop),
                cmd = self.cmds.recv() => match cmd {
                    Some(c) => self.handle(c).await,
                    None => Err(Stop),
                },
                _ = tokio::time::sleep_until(wake), if epochs => self.run_epoch().await.map(drop),
                cmd = self.batches.recv() => match cmd {
                    Some(ElectionCmd::SubmitBatch { batch, reply }) => self.submit(batch, reply).await,
                    Some(other) => self.handle(other).await,
                    None => Err(Stop),
                },
            };
            if step.is_err() {
                return;
            }
            if self.after_step().await.is_err() {
                return;
            }
        }
        // Terminal: answer whatever is still queued for this election.
        let closed = || Err(api_error(ErrorCode::NotOpen, "election is terminal"));
        for p in self.epoch.pending.drain(..) {
            let _ = p.reply.send(closed());
        }
        while let Ok(cmd) = self.batches.try_recv() {
            if let ElectionCmd::SubmitBatch { reply, .. } = cmd {
                let _ = reply.send(closed());
            }
        }
    }

    fn eid_hex(&self) -> String {
        hex32(&self.eid)
    }

    /// Fires a test-hooks crash point: the hub dies (as after `kill`).
    #[cfg(feature = "test-hooks")]
    fn crash_point(&self, point: crate::hooks::HubCrashPoint) -> Step {
        if self.app.config.hooks.crash_at == Some(point) {
            tracing::warn!(?point, "test hook: simulated crash");
            self.app.crash();
            return Err(Stop);
        }
        Ok(())
    }

    /// Pushes to every connected committee member; returns how many got it. The message is
    /// encoded once and its bytes shared by every session.
    fn push_committee(&self, msg: &HubToWarden) -> usize {
        let Some(push) = EncodedPush::new(msg) else {
            return 0;
        };
        self.params
            .committee
            .iter()
            .filter(|m| self.app.sessions.push_encoded(m, &push).is_some())
            .count()
    }

    /// DB failure inside a transition: stop if the hub is dead, else log and carry on.
    fn db_failed(&self, what: &str, e: &HubError) -> Step {
        if matches!(e, HubError::Stopped) || self.app.dead.is_dead() {
            return Err(Stop);
        }
        tracing::error!(election = %self.eid_hex(), error = %e, "{what} failed");
        Ok(())
    }

    async fn handle(&mut self, cmd: ElectionCmd) -> Step {
        match cmd {
            ElectionCmd::WardenKey { from, key, reply } => {
                let r = self.on_key(from, key).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::FlagKeyAck { from, ack } => self.on_flag_ack(from, ack).await?,
            ElectionCmd::ZeroPackage { from, zero } => self.on_zero_package(from, zero).await?,
            ElectionCmd::SelectionDone { generation, result } => {
                self.on_selection_done(generation, result).await?
            }
            ElectionCmd::SubmitBatch { reply, .. } => {
                let _ = reply.send(Err(api_error(
                    ErrorCode::Internal,
                    "batch on the command channel",
                )));
            }
            // No batch in flight: a late or stray ack or NACK.
            ElectionCmd::Ack { from, ack } => self.late_ack(&from, &ack).await,
            ElectionCmd::Nack { from, nack } => self.late_nack(&from, &nack).await,
            ElectionCmd::Extend { deadline_ms, reply } => {
                let r = self.on_extend(deadline_ms).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::Close { reply } => self.on_close(reply).await?,
            ElectionCmd::Report {
                from,
                report,
                reply,
            } => {
                let r = self.on_report(from, report).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::Partial {
                from,
                partial,
                reply,
            } => {
                let r = self.on_partial(from, partial).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::Abstain {
                from,
                abstain,
                reply,
            } => {
                let r = self.on_abstain(from, abstain).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::FreezeAck { from, ack, reply } => {
                let r = self.on_freeze_ack(from, ack).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::ProvenPartial {
                from,
                partial,
                proof,
                reply,
            } => {
                let r = self.on_proven_partial(from, partial, proof).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::Ready { from, ready, reply } => {
                let r = self.on_ready(from, ready).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::Complaint {
                from,
                index,
                digest,
                proof,
                valid,
                reply,
            } => {
                let r = self.on_complaint(from, index, digest, proof, valid).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::Progress {
                from,
                progress,
                reply,
            } => {
                let r = self.on_progress(from, progress).await;
                let _ = reply.send(r);
            }
            ElectionCmd::WardenConnected { id } => self.on_connected(id).await?,
            ElectionCmd::Tick => self.on_tick().await?,
        }
        Ok(())
    }

    // ------------------------------------------------------------ key ceremony

    async fn on_key(
        &mut self,
        from: WardenId,
        key: WardenElectionKey,
    ) -> Result<HubToWarden, Stop> {
        if self.state != ElectionState::KeyCeremony {
            return Ok(werr(
                ErrorCode::InvalidState,
                format!("election is {:?}", self.state),
            ));
        }
        if self.params.member(key.index) != Some(&from) {
            return Ok(werr(
                ErrorCode::InvalidParams,
                "signer is not committee[index-1]",
            ));
        }
        let (params, digest, app) = (self.params.clone(), self.params_digest, self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            key.verify(&params, &digest, &app.registry.trusted)
                .map(|ek| (key, ek))
        })
        .await;
        let (key, ek) = match checked {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => return Ok(werr(ErrorCode::InvalidParams, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let (eid, index) = (self.eid, key.index);
        // Verified elections: the hub draws Kf_i once, from an encapsulation to this key (RM2).
        let flag = match (self.params.verified(), &self.secret) {
            (false, _) => None,
            (true, Some(secret)) => {
                let (ct, ss) = ek.encaps(&mut wardens_crypto::os_rng());
                let kf = zeroize::Zeroizing::new(wardens_crypto::flag_key(index, &ss, &eid));
                let tag = wardens_crypto::flag_tag(index, &kf);
                let Some(sealed) = crate::secrets::seal_flag_key(secret, &eid, index, &kf) else {
                    return Ok(werr(ErrorCode::Internal, "flag key not sealed"));
                };
                Some((ct.as_bytes().to_vec(), tag, sealed))
            }
            (true, None) => return Ok(werr(ErrorCode::Internal, "no election key")),
        };
        let r = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                store::store_key(&tx, &eid, &key)?;
                if let Some((ct, tag, kf)) = &flag {
                    store::store_flag_key(&tx, &eid, index, ct, tag, kf)?;
                }
                let offer = store::flag_offer(&tx, &eid, index)?;
                tx.commit()?;
                Ok(offer)
            })
            .await;
        match r {
            Ok(offer) => {
                if let Some((ct, tag)) = offer.filter(|_| self.params.verified()) {
                    self.app.sessions.push(
                        &from,
                        HubToWarden::FlagKey {
                            election_id: eid,
                            index,
                            ct,
                            tag,
                        },
                    );
                }
                self.push_zero_deals(None).await?;
                self.try_ready().await?;
                Ok(HubToWarden::Ok)
            }
            Err(e) => {
                self.db_failed("store key", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    /// A warden's flag-key ack: signed by that member over a tag the hub drew for it.
    async fn on_flag_ack(&mut self, from: WardenId, ack: FlagKeyAck) -> Step {
        if self.state != ElectionState::KeyCeremony
            || !self.params.verified()
            || self.params.member(ack.index) != Some(&from)
        {
            return Ok(());
        }
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            ack.verify(&params, &app.registry.trusted).map(|()| ack)
        })
        .await;
        let Ok(Ok(ack)) = checked else {
            tracing::warn!(election = %self.eid_hex(), "invalid flag-key ack ignored");
            return Ok(());
        };
        match self
            .app
            .db
            .write(move |c| store::store_flag_ack(c, &ack))
            .await
        {
            Ok(true) => self.try_ready().await,
            Ok(false) => {
                tracing::warn!(election = %self.eid_hex(), "flag-key ack over another tag ignored");
                Ok(())
            }
            Err(e) => self.db_failed("store flag-key ack", &e),
        }
    }

    /// `KeyCeremony -> Ready` once all nu keys are in and, in a verified election, all nu
    /// flag-key acks and all nu zero packages (RC1).
    async fn try_ready(&mut self) -> Step {
        let (eid, nu, digest) = (self.eid, usize::from(self.params.nu), self.params_digest);
        let verified = self.params.verified();
        if verified && !self.dummies_checked {
            let all_in = self
                .app
                .db
                .read(move |c| {
                    let acks = store::flag_acks(c, &eid)?
                        .len()
                        .min(store::zero_digests(c, &eid)?.len());
                    Ok(store::keys(c, &eid)?.len() == nu && acks == nu)
                })
                .await;
            match all_in {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(e) => return self.db_failed("load key ceremony", &e),
            }
            if let Err(e) = self.check_dummies().await {
                tracing::error!(election = %self.eid_hex(), error = %e, "a dummy identity gives no admissible ballot");
                return self.fail(FailReason::DummiesUnprovable).await;
            }
            self.dummies_checked = true;
        }
        let r = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let keys = store::keys(&tx, &eid)?;
                let acks = if verified {
                    store::flag_acks(&tx, &eid)?
                        .len()
                        .min(store::zero_digests(&tx, &eid)?.len())
                } else {
                    nu
                };
                let ready = keys.len() == nu
                    && acks == nu
                    && store::election_state(&tx, &eid)? == Some(ElectionState::KeyCeremony);
                if ready {
                    let ksd = key_set_digest(&digest, &keys);
                    let genesis = wardens_protocol::batch::log_head_genesis(&eid, &digest, &ksd);
                    store::set_ready(&tx, &eid, &ksd, &genesis)?;
                }
                tx.commit()?;
                Ok(ready)
            })
            .await;
        match r {
            Ok(true) => {
                tracing::info!(election = %self.eid_hex(), "key ceremony complete: Ready");
                self.state = ElectionState::Ready;
                self.became_ready().await;
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(e) => self.db_failed("store key", &e),
        }
    }

    /// Proves one ballot per dummy identity and runs it through admission, so a dummy that cannot
    /// vote fails the election before `Ready` instead of holding an epoch later.
    async fn check_dummies(&self) -> Result<(), String> {
        let (Some(prover), Some(key)) = (self.app.config.dummy_prover.clone(), self.secret.clone())
        else {
            return Err("no dummy prover or election key".into());
        };
        let (eid, params) = (self.eid, (*self.params).clone());
        let (keys, secrets) = self
            .app
            .db
            .read(move |c| Ok((store::keys(c, &eid)?, store::dummy_secrets(c, &eid)?)))
            .await
            .map_err(|e| e.to_string())?;
        let vks = ElectionKeySet { params, keys }
            .verify(&self.app.registry.trusted, None)
            .map_err(|e| e.to_string())?;
        let census = match self.app.ctx(&eid).await {
            Ok(Some(c)) => c.census.clone(),
            Ok(None) => return Err("no election context".into()),
            Err(e) => return Err(e.to_string()),
        };
        let validator = self.app.validator.clone();
        tokio::task::spawn_blocking(move || {
            for (id, sealed) in &secrets {
                let material = crate::secrets::unseal_dummy(&key, &eid, id, sealed)
                    .ok_or("dummy secret does not open")?;
                let env = prover.prove(&vks, id, &material)?;
                crate::admission::admit_owned(&vks.params, &census, validator.as_ref(), vec![env])
                    .map_err(|e| format!("dummy ballot failed admission: {e:?}"))?;
            }
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// Verified elections entering (or resuming) `Ready`: the key set dummies are built on,
    /// the first epoch boundary and its dummy ballots.
    async fn became_ready(&mut self) {
        if !self.params.verified() {
            return;
        }
        let (eid, params) = (self.eid, (*self.params).clone());
        let keys = self.app.db.read(move |c| store::keys(c, &eid)).await;
        let trusted = self.app.registry.trusted.clone();
        match keys.map(|keys| ElectionKeySet { params, keys }.verify(&trusted, None)) {
            Ok(Ok(vks)) => self.keys = Some(Arc::new(vks)),
            Ok(Err(e)) => {
                tracing::error!(election = %self.eid_hex(), error = %e, "stored key set does not verify")
            }
            Err(e) => tracing::error!(election = %self.eid_hex(), error = %e, "load key set"),
        }
        self.epoch.end_ms = self.boundary_after(now_ms());
        self.start_dummies();
    }

    // ------------------------------------------------------------ batches

    fn is_open(&self, now_s: u64) -> bool {
        self.state == ElectionState::Ready
            && !self.close_pending
            && self.params.start <= now_s
            && now_s < self.params.end
    }

    async fn submit(
        &mut self,
        batch: AdmittedBatch,
        reply: oneshot::Sender<Result<BatchCommittedResponse, ApiError>>,
    ) -> Step {
        if !self.is_open(now_secs()) {
            let _ = reply.send(Err(api_error(ErrorCode::NotOpen, "election is not open")));
            return Ok(());
        }
        if self.params.verified() {
            self.enqueue(batch, reply);
            return Ok(());
        }
        let eid = self.eid;
        let digests = batch.digests.clone();
        let nonces: Vec<_> = batch
            .handles
            .iter()
            .copied()
            .zip(batch.nonces.iter().copied())
            .collect();
        let pre = self
            .app
            .db
            .read(move |c| store::digest_or_nonce_in_log(c, &eid, &digests, &nonces))
            .await;
        match pre {
            Ok(dups) if !dups.is_empty() => {
                let _ = reply.send(Err(batch_rejected(dups)));
                return Ok(());
            }
            Ok(_) => {}
            Err(e) => {
                self.db_failed("batch pre-check", &e)?;
                let _ = reply.send(Err(ApiError::from(&e)));
                return Ok(());
            }
        }
        let offered = self.offer(batch, BTreeSet::new()).await?;
        let _ = reply.send(match offered.end {
            OfferEnd::Committed(b) => Ok(BatchCommittedResponse {
                batches: vec![b],
                quarantined: Vec::new(),
                refused: Vec::new(),
                already_logged: Vec::new(),
            }),
            OfferEnd::Failed(e) => Err(e),
            OfferEnd::Empty => Err(api_error(ErrorCode::Internal, "batch emptied")),
        });
        Ok(())
    }

    /// Offers `batch` until it commits, times out, or is emptied. A NACKed first-offer package
    /// is held and leaves the batch; a NACKed package of `readmitted` stays in
    /// unless the offer cannot reach q (README "Admission-time complaints").
    async fn offer(
        &mut self,
        mut batch: AdmittedBatch,
        readmitted: BTreeSet<Digest>,
    ) -> Result<Offered, Stop> {
        let eid = self.eid;
        let (n, prev_head) = match self
            .app
            .db
            .read(move |c| store::log_len_and_head(c, &eid))
            .await
        {
            Ok(h) => h,
            Err(e) => {
                self.db_failed("load log head", &e)?;
                return Ok(Offered {
                    end: OfferEnd::Failed(ApiError::from(&e)),
                    removed: Vec::new(),
                });
            }
        };
        #[cfg(feature = "test-hooks")]
        if self.app.config.replay_logged && n > 0 {
            let r = self.app.db.read(move |c| store::batch(c, &eid, 0)).await;
            if let Ok(Some((_, packages, proofs))) = r
                && let Some(p) = packages.into_iter().next()
            {
                let header = |r: std::ops::Range<usize>| {
                    p.get(r)
                        .and_then(|s| <[u8; 32]>::try_from(s).ok())
                        .unwrap_or([0; 32])
                };
                batch.push(Slot {
                    digest: wardens_protocol::package::pkg_digest(&p),
                    handle: header(33..65),
                    nonce: header(65..97),
                    proof: proofs.into_iter().next(),
                    opening: None,
                    sealed: None,
                    package: p,
                });
            }
        }
        #[cfg(feature = "test-hooks")]
        if self.app.config.alter_offered_e
            && let (Some(p), Some(d)) = (batch.packages.first_mut(), batch.digests.first_mut())
            && let Some(b) = p.get_mut(wardens_protocol::package::HEADER_LEN)
        {
            *b ^= 1;
            *d = wardens_protocol::package::pkg_digest(p);
        }
        let mut removed: Vec<(Digest, Fate)> = Vec::new();
        let mut spent = std::collections::BTreeSet::new();
        loop {
            let Ok(k) = u32::try_from(batch.len()) else {
                return Ok(Offered {
                    end: OfferEnd::Failed(api_error(ErrorCode::BatchTooLarge, "too many packages")),
                    removed,
                });
            };
            if k == 0 {
                return Ok(Offered {
                    end: OfferEnd::Empty,
                    removed,
                });
            }
            let d_b = batch_digest(&self.eid, &batch.digests);
            // The offer owns the packages and proofs while it is encoded; they move back.
            let offer = HubToWarden::CustodyOffer {
                election_id: self.eid,
                batch_no: n,
                prev_head,
                d_b,
                packages: std::mem::take(&mut batch.packages),
                proofs: std::mem::take(&mut batch.proofs),
            };
            self.push_committee(&offer);
            if let HubToWarden::CustodyOffer {
                packages, proofs, ..
            } = offer
            {
                batch.packages = packages;
                batch.proofs = proofs;
            }
            self.inflight = Some(InFlight {
                batch_no: n,
                prev_head,
                d_b,
                k,
                batch: Arc::new(batch),
                acks: BTreeMap::new(),
                nacked: Default::default(),
                spent: std::mem::take(&mut spent),
                readmitted: readmitted.clone(),
                parked: BTreeMap::new(),
                deadline: Instant::now() + self.app.config.timeouts.ack_timeout,
            });
            crash_point!(self, AfterCustodyOffer);

            let end = self.await_quorum().await?;
            match end {
                BatchEnd::Quorum => {
                    let Some(inf) = self.inflight.take() else {
                        return Ok(Offered {
                            end: OfferEnd::Failed(api_error(ErrorCode::Internal, "batch lost")),
                            removed,
                        });
                    };
                    let end = match self.commit(inf).await? {
                        Ok(b) => OfferEnd::Committed(b),
                        Err(e) => OfferEnd::Failed(e),
                    };
                    return Ok(Offered { end, removed });
                }
                BatchEnd::Removed(out) => {
                    let Some(inf) = self.inflight.take() else {
                        return Ok(Offered {
                            end: OfferEnd::Failed(api_error(ErrorCode::Internal, "batch lost")),
                            removed,
                        });
                    };
                    spent = inf.spent;
                    let b = Arc::try_unwrap(inf.batch).unwrap_or_else(|a| (*a).clone());
                    self.park(&b, &inf.parked, &out).await?;
                    tracing::info!(election = %self.eid_hex(), batch_no = n, removed = out.len(), "NACKed packages taken out; offering the rest");
                    batch = apply_removals(b, &out);
                    removed.extend(out);
                }
                end @ (BatchEnd::Timeout | BatchEnd::NoQuorum) => {
                    self.inflight = None;
                    tracing::warn!(election = %self.eid_hex(), batch_no = n, no_quorum = matches!(end, BatchEnd::NoQuorum), "insufficient custody");
                    return Ok(Offered {
                        end: OfferEnd::Failed(api_error(
                            ErrorCode::InsufficientCustody,
                            "fewer than quorum_q custody acks before ack_timeout",
                        )),
                        removed,
                    });
                }
                BatchEnd::Failed => {
                    self.inflight = None;
                    return Ok(Offered {
                        end: OfferEnd::Failed(api_error(
                            ErrorCode::Internal,
                            "ack processing failed",
                        )),
                        removed,
                    });
                }
            }
        }
    }

    /// Holds the parked packages of `out` (README "Admission-time complaints"), due at the
    /// next epoch, with their openings.
    async fn park(
        &mut self,
        batch: &AdmittedBatch,
        parked: &BTreeMap<Digest, i64>,
        out: &[(Digest, Fate)],
    ) -> Step {
        let rows: Vec<(Slot, i64)> = batch
            .clone()
            .into_slots()
            .into_iter()
            .filter(|s| out.contains(&(s.digest, Fate::Parked)))
            .map(|s| {
                let bits = parked.get(&s.digest).copied().unwrap_or(0);
                (s, bits)
            })
            .collect();
        if rows.is_empty() {
            return Ok(());
        }
        let (eid, due) = (self.eid, now_ms().saturating_sub(self.quarantine_ms()));
        let r = self
            .app
            .db
            .write(move |c| {
                for (s, bits) in &rows {
                    let q = store::QuarantineIn {
                        digest: s.digest,
                        handle: s.handle,
                        nonce: s.nonce,
                        package: &s.package,
                        proof: s.proof.as_deref().unwrap_or_default(),
                        opening: s.sealed.as_deref(),
                    };
                    store::park(c, &eid, &q, *bits, due)?;
                }
                Ok(())
            })
            .await;
        match r {
            Ok(()) => Ok(()),
            Err(e) => self.db_failed("park packages", &e),
        }
    }

    fn quarantine_ms(&self) -> i64 {
        ms(self.app.config.timeouts.quarantine_timeout)
    }

    /// After every command of the run loop, once no batch is in flight: run a pending close.
    /// A verified election first flushes the epoch in progress, then waits (running epochs)
    /// until no package is held.
    async fn after_step(&mut self) -> Step {
        if self.state != ElectionState::Ready || self.inflight.is_some() {
            return Ok(());
        }
        #[cfg(feature = "test-hooks")]
        if self.app.config.hooks.epoch_per_submission
            && !self.close_pending
            && !self.epoch.pending.is_empty()
        {
            self.run_epoch().await?;
        }
        if !self.close_pending {
            return Ok(());
        }
        if self.params.verified() {
            let end_ms = i64::try_from(self.params.end.saturating_mul(1000)).unwrap_or(i64::MAX);
            let from = self.close_requested_at.map_or(end_ms, |r| r.min(end_ms));
            let bound = from.saturating_add(ms(self.app.config.timeouts.tally_deadline));
            // The submissions accepted before the close, in as many epochs as the intake needs.
            if !self.epoch.flushed {
                let mut held_epoch = false;
                if self.epoch.pending.is_empty()
                    && now_ms() < self.epoch.last_run_ms.saturating_add(1000)
                {
                    // An epoch just ended at this instant: nothing new to flush.
                } else {
                    held_epoch = !self.run_epoch().await?;
                }
                while !held_epoch && !self.epoch.pending.is_empty() && !self.app.dead.is_dead() {
                    held_epoch = !self.run_epoch().await?;
                }
                if held_epoch && now_ms() < bound {
                    // R3: held for its dummies; retried at the next step or tick.
                    return Ok(());
                }
                if held_epoch {
                    tracing::error!(election = %self.eid_hex(), "closing with an epoch held for its dummies: its submissions are refused");
                    for p in self.epoch.pending.drain(..) {
                        let _ = p.reply.send(Err(api_error(
                            ErrorCode::NotOpen,
                            "epoch held at the close",
                        )));
                    }
                    self.epoch.pending_packages = 0;
                    self.epoch.pending_digests.clear();
                }
                self.epoch.flushed = true;
            }
            let eid = self.eid;
            let held = match self.app.db.read(move |c| store::any_held(c, &eid)).await {
                Ok(h) => h,
                Err(e) => return self.db_failed("count held packages", &e),
            };
            if held && now_ms() < bound {
                // Answered now; the close runs once nothing is held, epochs re-admitting.
                for w in self.close_waiters.drain(..) {
                    let _ = w.send(Ok(self.state));
                }
                return Ok(());
            }
            if held {
                tracing::error!(election = %self.eid_hex(), "closing with packages still held in quarantine (tally_deadline after the close request passed)");
            }
        }
        self.close_pending = false;
        self.do_close().await?;
        for w in self.close_waiters.drain(..) {
            let _ = w.send(Ok(self.state));
        }
        Ok(())
    }

    // ------------------------------------------------------------ epochs

    /// Epochs run in a verified election from `Ready` on, also while a close waits for held
    /// packages.
    fn epochs_running(&self) -> bool {
        self.params.verified() && self.state == ElectionState::Ready && self.inflight.is_none()
    }

    fn boundary_after(&self, now: i64) -> i64 {
        let ms_of = |s: u64| i64::try_from(s.saturating_mul(1000)).unwrap_or(i64::MAX);
        epoch::next_boundary(
            ms_of(self.params.start),
            ms_of(self.params.end),
            i64::from(self.params.revotes.epoch_secs).saturating_mul(1000),
            now,
        )
    }

    fn epoch_wake(&self) -> Instant {
        let left = self.epoch.end_ms.saturating_sub(now_ms()).max(0);
        Instant::now() + std::time::Duration::from_millis(u64::try_from(left).unwrap_or(0))
    }

    /// R1: the next private intake sequence number; monotonic across restarts (wall-clock
    /// microseconds or one more than the last).
    fn next_seq(&mut self) -> u64 {
        let now = u64::try_from(now_ms()).unwrap_or(0).saturating_mul(1000);
        self.last_seq = self.last_seq.saturating_add(1).max(now);
        self.last_seq
    }

    /// Gives every admitted package of `batch` its intake sequence number and seals its opening
    /// record under the election key (R1, R4); the plaintext opening is dropped. False without
    /// a key or when an opening does not seal.
    fn seal_batch(&mut self, batch: &mut AdmittedBatch) -> bool {
        let Some(key) = self.secret.clone() else {
            return false;
        };
        let n = batch.len();
        batch.sealed.resize(n, None);
        for i in 0..n {
            let (Some(Some(o)), Some(d)) = (
                batch.openings.get_mut(i).map(Option::take),
                batch.digests.get(i).copied(),
            ) else {
                continue;
            };
            let seq = self.next_seq();
            let Some(sealed) = crate::secrets::seal_opening(&key, &self.eid, &d, &o, seq) else {
                return false;
            };
            if let Some(s) = batch.sealed.get_mut(i) {
                *s = Some(sealed);
            }
        }
        true
    }

    /// R3: proves the dummy ballots the epoch in progress still lacks (its drawn count minus
    /// those admitted), each for a uniformly drawn dummy voter, on a blocking thread.
    fn start_dummies(&mut self) {
        let r = self.params.revotes;
        if self.epoch.dummy_count.is_none() {
            self.epoch.dummy_count = Some(epoch::draw_count(
                r.dummies_min,
                r.dummies_max,
                self.draw.as_mut(),
            ));
        }
        let want = self.epoch.dummy_count.unwrap_or(0) as usize;
        let missing = want.saturating_sub(self.epoch.dummies_ready.len());
        if missing == 0 || self.epoch.dummies.is_some() {
            return;
        }
        let (Some(prover), Some(keys), Some(key)) = (
            self.app.config.dummy_prover.clone(),
            self.keys.clone(),
            self.secret.clone(),
        ) else {
            tracing::error!(election = %self.eid_hex(), "no dummy prover, key set or election key: epochs are held");
            return;
        };
        let picks: Vec<usize> = (0..missing)
            .map(|_| self.draw.below(r.dummy_count as usize))
            .collect();
        let (eid, db) = (self.eid, self.app.db.clone());
        let task = tokio::spawn(async move {
            let Ok(secrets) = db.read(move |c| store::dummy_secrets(c, &eid)).await else {
                return vec![Err("dummy secrets not readable".to_string())];
            };
            tokio::task::spawn_blocking(move || {
                picks
                    .iter()
                    .map(|i| {
                        let (id, sealed) = secrets.get(*i).ok_or("dummy voter missing")?;
                        let material = crate::secrets::unseal_dummy(&key, &eid, id, sealed)
                            .ok_or("dummy secret does not open")?;
                        prover.prove(&keys, id, &material)
                    })
                    .collect::<Vec<Result<BallotEnvelope, String>>>()
            })
            .await
            .unwrap_or_default()
        });
        self.epoch.dummies = Some(task);
    }

    /// Admits proved dummy ballots like any ballot and seals them; failures are logged and
    /// proved again (R3).
    async fn admit_dummies(
        &mut self,
        proved: Vec<Result<BallotEnvelope, String>>,
    ) -> Result<Vec<Slot>, Stop> {
        let (params, census) = match self.app.ctx(&self.eid).await {
            Ok(Some(c)) => (c.params.clone(), c.census.clone()),
            Ok(None) => return Err(Stop),
            Err(e) => {
                self.db_failed("load election context", &e)?;
                return Ok(Vec::new());
            }
        };
        let validator = self.app.validator.clone();
        let eid = self.eid_hex();
        let admitted = tokio::task::spawn_blocking(move || {
            let mut out = AdmittedBatch::empty();
            for env in proved {
                let env = match env {
                    Ok(env) => env,
                    Err(e) => {
                        tracing::error!(election = %eid, error = %e, "dummy ballot not proved");
                        continue;
                    }
                };
                match crate::admission::admit_owned(&params, &census, validator.as_ref(), vec![env]) {
                    Ok(b) => b.into_slots().into_iter().for_each(|s| out.push(s)),
                    Err(e) => tracing::error!(election = %eid, errors = ?e, "dummy ballot failed admission"),
                }
            }
            out
        })
        .await
        .unwrap_or_else(|_| AdmittedBatch::empty());
        let mut admitted = admitted;
        if !self.seal_batch(&mut admitted) {
            return Ok(Vec::new());
        }
        Ok(admitted.into_slots())
    }

    /// A verified submission joins the epoch in progress; it is answered when the epoch ends.
    /// The queue bound is traffic-independent (R2): 16 epochs' intake.
    fn enqueue(
        &mut self,
        mut batch: AdmittedBatch,
        reply: oneshot::Sender<Result<BatchCommittedResponse, ApiError>>,
    ) {
        let intake = self.params.revotes.max_epoch_intake as usize;
        if batch.len() > intake {
            let _ = reply.send(Err(api_error(
                ErrorCode::BatchTooLarge,
                format!("an epoch takes at most {intake} packages"),
            )));
            return;
        }
        // Same envelope sent again while it waits: refused at once (it says nothing about
        // anyone else's packages), so repeats cannot fill the queue.
        let mut seen = HashSet::new();
        let repeats: Vec<(u32, AdmissionError)> = (0u32..)
            .zip(&batch.digests)
            .filter(|(_, d)| self.epoch.pending_digests.contains(*d) || !seen.insert(**d))
            .map(|(pos, _)| (pos, AdmissionError::DuplicatePackage))
            .collect();
        if !repeats.is_empty() {
            let _ = reply.send(Err(batch_rejected(repeats)));
            return;
        }
        // R2: occupancy counts this epoch's drawn dummies too, so `Busy` carries the same noise
        // as the batch sizes; the bound reserves room for the most dummies.
        let r = self.params.revotes;
        let drawn = self.epoch.dummy_count.unwrap_or(r.dummies_max) as usize;
        let bound = intake.saturating_mul(16) + r.dummies_max as usize;
        if self.epoch.pending_packages + drawn + batch.len() > bound {
            let _ = reply.send(Err(api_error(ErrorCode::Busy, "epoch intake is full")));
            return;
        }
        if !self.seal_batch(&mut batch) {
            tracing::error!(election = %self.eid_hex(), "openings not sealed (no election key?): submission refused");
            let _ = reply.send(Err(api_error(ErrorCode::Internal, "openings not sealed")));
            return;
        }
        self.epoch.pending_packages += batch.len();
        self.epoch
            .pending_digests
            .extend(batch.digests.iter().copied());
        self.intake_count += 1;
        self.epoch.pending.push(Pending { batch, reply });
    }

    /// The end of an epoch (README "Hidden revotes"): held until all its drawn dummies are in
    /// (R3), then its intake, due re-admissions and dummies in a uniformly random order, offered
    /// in byte-capped batches and answered at once. Returns whether it ran.
    async fn run_epoch(&mut self) -> Result<bool, Stop> {
        #[cfg(feature = "test-hooks")]
        if let Some(seed) = self.app.config.hooks.epoch_seed {
            // Seeded by the submissions taken in so far, so two runs with the same traffic line
            // up whatever their idle epochs.
            self.draw = Box::new(epoch::SeededDraw::new(seed.wrapping_add(self.intake_count)));
        }
        let now = now_ms();
        self.epoch.last_run_ms = now;
        self.epoch.end_ms = self.boundary_after(now);
        if let Some(t) = self.epoch.dummies.take() {
            let proved = t.await.unwrap_or_default();
            let slots = self.admit_dummies(proved).await?;
            self.epoch.dummies_ready.extend(slots);
        }
        if self.epoch.dummy_count.is_none() {
            self.start_dummies();
        }
        let want = self.epoch.dummy_count.unwrap_or(0) as usize;
        if self.epoch.dummies_ready.len() < want {
            // No counts: they would give the epoch's dummy count away (M1).
            tracing::error!(election = %self.eid_hex(), "epoch held: dummy ballots missing; submissions wait");
            self.start_dummies();
            return Ok(false);
        }
        let dummies = std::mem::take(&mut self.epoch.dummies_ready);
        self.epoch.dummy_count = None;
        if self.state == ElectionState::Ready {
            self.start_dummies();
        }
        let pending = std::mem::take(&mut self.epoch.pending);
        self.epoch.pending_packages = 0;

        // History-dependent checks, answered with one code at the end of the epoch.
        let (keep, mut rejected) = self.drop_duplicates(pending).await?;
        let sizes: Vec<usize> = keep.iter().map(|p| p.batch.len()).collect();
        let intake = self.params.revotes.max_epoch_intake as usize;
        // A full epoch has a fixed total, real plus drawn, so a flooder learns only
        // `others + drawn` from its own share (N1).
        let fill =
            (intake + self.params.revotes.dummies_max as usize).saturating_sub(dummies.len());
        let take = epoch::take_for_epoch(&sizes, fill, self.draw.as_mut());
        let mut now_subs = Vec::new();
        for (p, t) in keep.into_iter().zip(take) {
            if t {
                now_subs.push(p);
            } else {
                self.epoch.pending_packages += p.batch.len();
                self.epoch.pending.push(p);
            }
        }
        self.epoch.pending_digests = self
            .epoch
            .pending
            .iter()
            .flat_map(|p| p.batch.digests.iter().copied())
            .collect();
        // R6: the election's entries, held ones included, stay within the selection cap. The
        // drawn dummies come first; when they do not fit, the epoch offers nothing at all, not
        // even re-admissions (RA3; the params rule keeps this unreachable).
        let eid = self.eid;
        let used = match self
            .app
            .db
            .read(move |c| store::selection_budget_used(c, &eid))
            .await
        {
            Ok(u) => u as usize,
            Err(e) => {
                self.db_failed("count entries", &e)?;
                usize::MAX
            }
        };
        #[allow(unused_mut)]
        let mut cap = wardens_protocol::params::MAX_SELECTION_ENTRIES as usize;
        #[cfg(feature = "test-hooks")]
        if let Some(c) = self.app.config.hooks.entry_cap {
            cap = c;
        }
        let room = cap.saturating_sub(used);
        let mut dummies = dummies;
        let fits = room >= dummies.len();
        let admit = match room.checked_sub(dummies.len()) {
            Some(left) => {
                let sizes: Vec<usize> = now_subs.iter().map(|p| p.batch.len()).collect();
                epoch::take_for_epoch(&sizes, left, self.draw.as_mut())
            }
            None => {
                dummies.clear();
                vec![false; now_subs.len()]
            }
        };
        let mut subs = Vec::new();
        for (p, a) in now_subs.into_iter().zip(admit) {
            if a {
                subs.push(p);
            } else {
                let errors = (0..u32::try_from(p.batch.len()).unwrap_or(u32::MAX))
                    .map(|pos| (pos, AdmissionError::DuplicatePackage))
                    .collect();
                tracing::warn!(election = %self.eid_hex(), "selection cap reached: submission refused");
                rejected.push((p, errors));
            }
        }
        let readmits = if fits {
            self.due_readmissions(intake).await?
        } else {
            Vec::new()
        };

        let mut items: Vec<(Slot, Owner)> = Vec::new();
        for (i, p) in subs.iter().enumerate() {
            for s in p.batch.clone().into_slots() {
                items.push((s, Owner::Submission(i)));
            }
        }
        items.extend(readmits.into_iter().map(|s| (s, Owner::Readmit)));
        items.extend(dummies.into_iter().map(|s| (s, Owner::Dummy)));
        let order = epoch::arrange(items.len(), self.draw.as_mut());
        let mut slots: Vec<Option<(Slot, Owner)>> = items.into_iter().map(Some).collect();
        let items: Vec<(Slot, Owner)> = order
            .into_iter()
            .filter_map(|i| slots.get_mut(i).and_then(Option::take))
            .collect();
        let sizes: Vec<(usize, usize)> = items
            .iter()
            .map(|(s, _)| (s.package.len(), s.proof.as_ref().map_or(0, Vec::len)))
            .collect();
        let windows = epoch::windows(
            &sizes,
            self.app.config.max_batch as usize,
            MAX_VERIFIED_BATCH_BYTES,
        );
        // Only the batch count: real and dummy counts would undo the noise (M1).
        tracing::info!(election = %self.eid_hex(), batches = windows.len(), "epoch ends");

        // Offer each batch; stop at the first failure (the rest fails with it).
        let mut fates: HashMap<Digest, Result<(usize, Option<Fate>), ApiError>> = HashMap::new();
        let mut committed: Vec<Option<CommittedBatch>> = Vec::new();
        let mut items = items.into_iter();
        let mut failed: Option<ApiError> = None;
        for w in &windows {
            let part: Vec<(Slot, Owner)> = items.by_ref().take(w.len()).collect();
            let digests: Vec<Digest> = part.iter().map(|(s, _)| s.digest).collect();
            if let Some(e) = &failed {
                for d in digests {
                    fates.insert(d, Err(e.clone()));
                }
                committed.push(None);
                continue;
            }
            let readmitted: BTreeSet<Digest> = part
                .iter()
                .filter(|(_, o)| *o == Owner::Readmit)
                .map(|(s, _)| s.digest)
                .collect();
            let mut batch = AdmittedBatch::empty();
            for (s, _) in part {
                batch.push(s);
            }
            let offered = self.offer(batch, readmitted).await?;
            let fate: HashMap<Digest, Fate> = offered.removed.iter().copied().collect();
            let wi = committed.len();
            match offered.end {
                OfferEnd::Failed(e) => {
                    for d in digests {
                        fates.insert(d, Err(e.clone()));
                    }
                    committed.push(None);
                    failed = Some(e);
                }
                end => {
                    for d in digests {
                        fates.insert(d, Ok((wi, fate.get(&d).copied())));
                    }
                    committed.push(match end {
                        OfferEnd::Committed(b) => Some(b),
                        _ => None,
                    });
                }
            }
        }
        self.settle_readmissions(&fates);

        // Every answer of this epoch goes out now, in one shape whatever the history.
        for (p, errors) in rejected {
            let _ = p.reply.send(Err(batch_rejected(errors)));
        }
        for p in subs {
            let _ = p
                .reply
                .send(epoch_answer(&p.batch.digests, &fates, &committed));
        }
        Ok(true)
    }

    /// Splits the epoch's submissions into those to admit and those with a package digest or
    /// `(handle, nonce)` already logged, held, rejected or earlier in this epoch (R5): refused
    /// whole, every such position `DuplicatePackage` (one code for every history refusal).
    async fn drop_duplicates(
        &self,
        pending: Vec<Pending>,
    ) -> Result<(Vec<Pending>, Vec<Rejected>), Stop> {
        let eid = self.eid;
        let rows: Vec<Vec<DigestAndNonce>> = pending
            .iter()
            .map(|p| {
                p.batch
                    .digests
                    .iter()
                    .copied()
                    .zip(
                        p.batch
                            .handles
                            .iter()
                            .copied()
                            .zip(p.batch.nonces.iter().copied()),
                    )
                    .collect()
            })
            .collect();
        let found = self
            .app
            .db
            .read(move |c| {
                let mut out = Vec::with_capacity(rows.len());
                for sub in &rows {
                    let (d, n): (Vec<_>, Vec<_>) = sub.iter().copied().unzip();
                    let mut dups: BTreeSet<u32> = store::digest_or_nonce_in_log(c, &eid, &d, &n)?
                        .into_iter()
                        .map(|(p, _)| p)
                        .collect();
                    for (pos, (digest, (h, nonce))) in sub.iter().enumerate() {
                        if store::in_quarantine(c, &eid, digest)?
                            || store::nonce_reserved(c, &eid, h, nonce)?
                        {
                            dups.insert(u32::try_from(pos).unwrap_or(u32::MAX));
                        }
                    }
                    out.push(dups);
                }
                Ok(out)
            })
            .await;
        let found = match found {
            Ok(f) => f,
            Err(e) => {
                self.db_failed("epoch duplicate check", &e)?;
                vec![BTreeSet::new(); pending.len()]
            }
        };
        let (mut seen_d, mut seen_n) = (HashSet::new(), HashSet::new());
        let (mut keep, mut rejected) = (Vec::new(), Vec::new());
        for (p, mut dups) in pending.into_iter().zip(found) {
            for (pos, (d, hn)) in p
                .batch
                .digests
                .iter()
                .zip(p.batch.handles.iter().zip(&p.batch.nonces))
                .enumerate()
            {
                if seen_d.contains(d) || seen_n.contains(&(*hn.0, *hn.1)) {
                    dups.insert(u32::try_from(pos).unwrap_or(u32::MAX));
                }
            }
            if dups.is_empty() {
                for (d, hn) in p
                    .batch
                    .digests
                    .iter()
                    .zip(p.batch.handles.iter().zip(&p.batch.nonces))
                {
                    seen_d.insert(*d);
                    seen_n.insert((*hn.0, *hn.1));
                }
                keep.push(p);
            } else {
                let errors = dups
                    .into_iter()
                    .map(|pos| (pos, AdmissionError::DuplicatePackage))
                    .collect();
                rejected.push((p, errors));
            }
        }
        Ok((keep, rejected))
    }

    /// Held packages due again (held for `quarantine_timeout`, backoff passed), oldest first,
    /// at most `limit`. Held packages a logged package conflicts with are dropped first (R5).
    async fn due_readmissions(&mut self, limit: usize) -> Result<Vec<Slot>, Stop> {
        let (eid, now, timeout) = (self.eid, now_ms(), self.quarantine_ms());
        let held = match self
            .app
            .db
            .write(move |c| {
                let dropped = store::drop_conflicting_held(c, &eid)?;
                Ok((
                    dropped,
                    store::held_since(c, &eid, now.saturating_sub(timeout))?,
                ))
            })
            .await
        {
            Ok((dropped, h)) => {
                if !dropped.is_empty() {
                    tracing::warn!(election = %self.eid_hex(), count = dropped.len(), "held packages dropped: a logged package took their digest or (handle, nonce)");
                }
                h
            }
            Err(e) => {
                self.db_failed("load held packages", &e)?;
                return Ok(Vec::new());
            }
        };
        let live: HashSet<Digest> = held.iter().copied().collect();
        self.backoff.retain(|d, _| live.contains(d));
        let due: Vec<Digest> = held
            .into_iter()
            .filter(|d| self.backoff.get(d).is_none_or(|(_, next)| *next <= now))
            .take(limit)
            .collect();
        if due.is_empty() {
            return Ok(Vec::new());
        }
        let r = self
            .app
            .db
            .write(move |c| {
                store::mark_offered(c, &eid, &due)?;
                store::load_held(c, &eid, &due, usize::MAX)
            })
            .await;
        match r {
            Ok(rows) => Ok(rows
                .into_iter()
                .map(|h| Slot {
                    package: h.package,
                    digest: h.digest,
                    handle: h.handle,
                    nonce: h.nonce,
                    proof: Some(h.proof),
                    opening: None,
                    sealed: None,
                })
                .collect()),
            Err(e) => {
                self.db_failed("load held packages", &e)?;
                Ok(Vec::new())
            }
        }
    }

    /// Re-admitted packages not logged back off, doubling from `quarantine_timeout` up to 16
    /// times it; logged ones leave the backoff.
    fn settle_readmissions(
        &mut self,
        fates: &HashMap<Digest, Result<(usize, Option<Fate>), ApiError>>,
    ) {
        let (now, base) = (now_ms(), self.quarantine_ms());
        for (d, f) in fates {
            let logged = matches!(f, Ok((_, None)));
            let isolated = matches!(f, Ok((_, Some(Fate::Isolated))) | Err(_));
            if logged {
                self.backoff.remove(d);
            } else if isolated {
                let e = self.backoff.entry(*d).or_insert((0, 0));
                e.0 = e.0.saturating_add(1);
                e.1 = now.saturating_add(base.saturating_mul(1 << (e.0 - 1).min(4)));
            }
        }
    }

    /// True while the offer in flight can still reach q acks: members that acked, plus those
    /// that have not NACKed it and are connected or away for less than `reconnect_grace` (a
    /// reconnect gets the offer again). Ticks re-check it, so an offer ends soon after the grace.
    fn quorum_possible(&self, inf: &InFlight) -> bool {
        self.possible_acks(inf, &BTreeSet::new()) >= usize::from(self.params.quorum_q)
    }

    /// Members that could still ack once `out` is taken out: acked ones, and reachable ones that
    /// NACKed nothing or only packages of `out`. While a NACK keeps a re-admitted package in, a
    /// member flagged silent is not counted, so the offer does not wait `ack_timeout` for it.
    fn possible_acks(&self, inf: &InFlight, out: &BTreeSet<Digest>) -> usize {
        let grace = self.app.config.timeouts.reconnect_grace;
        let silent_max = self.app.config.silent_batches;
        let readmit_nacked = inf.parked.keys().any(|d| inf.readmitted.contains(d));
        self.params
            .committee
            .iter()
            .enumerate()
            .filter(|(pos, m)| {
                let i = u8::try_from(pos + 1).unwrap_or(0);
                if inf.acks.contains_key(&i) {
                    return true;
                }
                let mute = readmit_nacked && self.silent.get(&i).is_some_and(|n| *n >= silent_max);
                if mute || !self.app.sessions.connected_within(m, grace) {
                    return false;
                }
                let mine: Vec<&Digest> = inf
                    .parked
                    .iter()
                    .filter(|(d, bits)| {
                        **bits & store::bit(i) != 0 && inf.batch.digests.contains(d)
                    })
                    .map(|(d, _)| d)
                    .collect();
                !inf.nacked.contains(&i)
                    || (!mine.is_empty() && mine.iter().all(|d| out.contains(*d)))
            })
            .count()
    }

    /// An offer that cannot reach q: the parked packages come out, most NACKed first, until q
    /// is in reach again (re-admitted ones stay held, first-offer ones are parked), so one
    /// unloggable package never keeps honest ones out; with none to take out it ends.
    fn no_quorum(&self) -> BatchEnd {
        let Some(inf) = self.inflight.as_ref() else {
            return BatchEnd::NoQuorum;
        };
        let mut parked: Vec<(Digest, u32)> = inf
            .parked
            .iter()
            .filter(|(d, _)| inf.batch.digests.contains(d))
            .map(|(d, bits)| (*d, bits.count_ones()))
            .collect();
        parked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let q = usize::from(self.params.quorum_q);
        let mut out = BTreeSet::new();
        for (d, _) in parked {
            out.insert(d);
            if self.possible_acks(inf, &out) >= q {
                break;
            }
        }
        if out.is_empty() {
            return BatchEnd::NoQuorum;
        }
        BatchEnd::Removed(
            out.into_iter()
                .map(|d| {
                    let fate = if inf.readmitted.contains(&d) {
                        Fate::Isolated
                    } else {
                        Fate::Parked
                    };
                    (d, fate)
                })
                .collect(),
        )
    }

    /// Remembers an offer for late answers, dropping those older than `nack_grace`.
    fn note_offer(&mut self, batch_no: u32, d_b: Digest, at: Instant) {
        let grace = self.app.config.timeouts.nack_grace;
        self.recent.retain(|(_, _, t)| t.elapsed() < grace);
        self.recent.push_back((batch_no, d_b, at));
    }

    /// True if member `index` (as `from`) has a silent count and this answers a recent offer
    /// within `nack_grace`: had the hub waited for it, it would have counted.
    fn late_candidate(&self, from: &WardenId, index: u8, batch_no: u32, d_b: &Digest) -> bool {
        let grace = self.app.config.timeouts.nack_grace;
        self.params.member(index) == Some(from)
            && self.silent.contains_key(&index)
            && self
                .recent
                .iter()
                .any(|(n, d, at)| (*n, *d) == (batch_no, *d_b) && at.elapsed() < grace)
    }

    /// A late ack: once its signature checks, its warden's silent count is cleared.
    async fn late_ack(&mut self, from: &WardenId, ack: &CustodyAck) {
        if !self.late_candidate(from, ack.index, ack.batch_no, &ack.d_b) {
            return;
        }
        let (params, app, a) = (self.params.clone(), self.app.clone(), ack.clone());
        let ok =
            tokio::task::spawn_blocking(move || a.verify(&params, &app.registry.trusted).is_ok());
        if matches!(ok.await, Ok(true)) {
            self.silent.remove(&ack.index);
        }
    }

    /// A late NACK, as [`Worker::late_ack`].
    async fn late_nack(&mut self, from: &WardenId, nack: &CustodyNack) {
        if !self.late_candidate(from, nack.index, nack.batch_no, &nack.d_b) {
            return;
        }
        let (params, app, n) = (self.params.clone(), self.app.clone(), nack.clone());
        let ok =
            tokio::task::spawn_blocking(move || n.verify(&params, &app.registry.trusted).is_ok());
        if matches!(ok.await, Ok(true)) {
            self.silent.remove(&nack.index);
        }
    }

    /// At a commit: members that answered reset their silent count, connected ones that did not
    /// (and whose NACKs count) add one.
    fn count_silence(&mut self) {
        let Some(inf) = self.inflight.as_ref() else {
            return;
        };
        for (pos, m) in self.params.committee.iter().enumerate() {
            let i = u8::try_from(pos + 1).unwrap_or(0);
            if inf.acks.contains_key(&i) || inf.nacked.contains(&i) {
                self.silent.remove(&i);
            } else if self.app.sessions.is_connected(m) && !self.nacks_ignored(i) {
                *self.silent.entry(i).or_insert(0) += 1;
            }
        }
    }

    /// Ack loop of the batch in flight; acks and NACKs are verified off the executor, `Close`
    /// and a closing tick set `close_pending`. It ends once q acks cannot come, and after the
    /// quorum waits `nack_grace` for members that still answer (README).
    async fn await_quorum(&mut self) -> Result<BatchEnd, Stop> {
        let mut quorum_at: Option<Instant> = None;
        self.just_rejected = None;
        let silent_max = self.app.config.silent_batches;
        let grace = self.app.config.timeouts.nack_grace;
        loop {
            let Some(deadline) = self.inflight.as_ref().map(|i| i.deadline) else {
                return Ok(BatchEnd::Failed);
            };
            if let Some(q) = quorum_at {
                let all = self.inflight.as_ref().is_some_and(|inf| {
                    self.params.committee.iter().enumerate().all(|(pos, m)| {
                        let i = u8::try_from(pos + 1).unwrap_or(0);
                        inf.acks.contains_key(&i)
                            || inf.nacked.contains(&i)
                            || self.nacks_ignored(i)
                            || self.silent.get(&i).is_some_and(|n| *n >= silent_max)
                            || !self.app.sessions.is_connected(m)
                    })
                });
                if all || Instant::now() >= q + grace {
                    if let Some((n, d)) = self.inflight.as_ref().map(|i| (i.batch_no, i.d_b)) {
                        self.note_offer(n, d, q);
                        self.count_silence();
                    }
                    return Ok(BatchEnd::Quorum);
                }
            }
            // After the quorum only the grace counts: a passed deadline would spin the loop.
            let wake = match quorum_at {
                Some(q) => q + grace,
                None => deadline,
            };
            tokio::select! {
                biased;
                _ = self.app.dead.wait() => return Err(Stop),
                _ = tokio::time::sleep_until(wake) => {
                    if quorum_at.is_none() {
                        return Ok(BatchEnd::Timeout);
                    }
                }
                cmd = self.cmds.recv() => match cmd {
                    None => return Err(Stop),
                    Some(ElectionCmd::Ack { from, ack }) => {
                        self.late_ack(&from, &ack).await;
                        let Some(mut inf) = self.inflight.take() else {
                            return Ok(BatchEnd::Failed);
                        };
                        let (params, app) = (self.params.clone(), self.app.clone());
                        let r = tokio::task::spawn_blocking(move || {
                            let o = inf.on_ack(&params, &app.registry.trusted, &from, ack);
                            (inf, o)
                        })
                        .await;
                        match r {
                            Ok((inf, outcome)) => {
                                self.inflight = Some(inf);
                                if outcome == AckOutcome::QuorumReached && quorum_at.is_none() {
                                    quorum_at = Some(Instant::now());
                                }
                            }
                            Err(_) => return Ok(BatchEnd::Failed),
                        }
                    }
                    Some(ElectionCmd::Nack { from, nack }) => {
                        self.late_nack(&from, &nack).await;
                        if let Some(out) = self.on_nack(from, nack).await? {
                            return Ok(BatchEnd::Removed(out));
                        }
                        // Checked after a NACK or a tick, never before the first answers are read.
                        if quorum_at.is_none() && self.inflight.as_ref().is_some_and(|i| !self.quorum_possible(i)) {
                            return Ok(self.no_quorum());
                        }
                    }
                    Some(ElectionCmd::Close { reply }) => {
                        if self.state == ElectionState::Ready && now_secs() >= self.params.start {
                            self.accept_close(reply).await?;
                        } else {
                            self.on_close(reply).await?;
                        }
                    }
                    Some(ElectionCmd::Tick) => {
                        if self.state == ElectionState::Ready && now_secs() >= self.params.end {
                            self.close_pending = true;
                        }
                        if quorum_at.is_none() && self.inflight.as_ref().is_some_and(|i| !self.quorum_possible(i)) {
                            return Ok(self.no_quorum());
                        }
                    }
                    Some(other) => {
                        self.handle(other).await?;
                        // The rejection wins: a package rejected while offered is never logged.
                        if let Some(d) = self.just_rejected.take()
                            && self.inflight.as_ref().is_some_and(|i| i.batch.digests.contains(&d))
                        {
                            return Ok(BatchEnd::Removed(vec![(d, Fate::Rejected)]));
                        }
                    }
                },
            }
        }
    }

    /// A NACK of the batch in flight; a valid one of the current offer means its warden will not
    /// ack it. One NACK per warden and batch holds packages, none of a warden whose NACKs are
    /// ignored; a NACKed re-admitted package is only parked. Returns the packages taken out.
    async fn on_nack(
        &mut self,
        from: WardenId,
        nack: CustodyNack,
    ) -> Result<Option<Vec<(Digest, Fate)>>, Stop> {
        let Some(inf) = self.inflight.as_ref() else {
            return Ok(None);
        };
        // A NACK of an earlier offer of this batch still acts on its packages that remain.
        if !self.params.verified()
            || self.params.member(nack.index) != Some(&from)
            || (nack.batch_no, nack.prev_head) != (inf.batch_no, inf.prev_head)
        {
            return Ok(None);
        }
        let current = nack.d_b == inf.d_b;
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            nack.verify(&params, &app.registry.trusted).map(|()| nack)
        })
        .await;
        let Ok(Ok(nack)) = checked else {
            tracing::warn!(election = %self.eid_hex(), "invalid custody NACK ignored");
            return Ok(None);
        };
        let index = nack.index;
        let ignored = self.nacks_ignored(index);
        let Some(inf) = self.inflight.as_mut() else {
            return Ok(None);
        };
        if current {
            inf.nacked.insert(index);
        }
        let batch = inf.batch.clone();
        let listed: Vec<usize> = nack
            .bad
            .iter()
            .filter_map(|d| batch.digests.iter().position(|x| x == d))
            .collect();
        let holds = !ignored && inf.spent.insert(index);
        let mut first = Vec::new();
        for p in listed {
            let Some(d) = batch.digests.get(p) else {
                continue;
            };
            if holds && !inf.readmitted.contains(d) {
                first.push(p);
            } else {
                // Holds nothing; taken out only if the offer can no longer reach q.
                *inf.parked.entry(*d).or_insert(0) |= store::bit(index);
            }
        }
        if first.is_empty() {
            return Ok(None);
        }
        let (eid, now) = (self.eid, now_ms());
        let (max, per_warden) = (
            self.app.config.max_quarantine,
            self.app.config.max_held_per_warden,
        );
        let r = self
            .app
            .db
            .write(move |c| {
                let (mut out, mut capped) = (Vec::new(), Vec::new());
                for pos in first {
                    let (Some(d), Some(package), Some(proof), Some(handle), Some(nonce)) = (
                        batch.digests.get(pos),
                        batch.packages.get(pos),
                        batch.proofs.get(pos),
                        batch.handles.get(pos),
                        batch.nonces.get(pos),
                    ) else {
                        continue;
                    };
                    let q = store::QuarantineIn {
                        digest: *d,
                        handle: *handle,
                        nonce: *nonce,
                        package,
                        proof,
                        opening: batch.sealed.get(pos).and_then(Option::as_deref),
                    };
                    match store::hold(c, &eid, &q, index, now, max, per_warden)? {
                        store::Hold::Held => out.push((*d, Fate::Held)),
                        store::Hold::Full => out.push((*d, Fate::Refused)),
                        store::Hold::WardenCap => capped.push(*d),
                    }
                }
                Ok((out, capped))
            })
            .await;
        match r {
            Ok((out, capped)) => {
                if let Some(inf) = self.inflight.as_mut() {
                    for d in capped {
                        *inf.parked.entry(d).or_insert(0) |= store::bit(index);
                    }
                }
                Ok((!out.is_empty()).then_some(out))
            }
            Err(e) => {
                self.db_failed("hold NACKed packages", &e)?;
                Ok(None)
            }
        }
    }

    /// A refused warden's NACKs, or those of one with `max_unproven_nacks` unreversed strikes,
    /// hold nothing.
    fn nacks_ignored(&self, index: u8) -> bool {
        self.banned.contains(&index)
            || self.strikes.get(&index).copied().unwrap_or(0) >= self.app.config.max_unproven_nacks
    }

    /// Tells the committee that these held packages were rejected by a valid complaint.
    fn push_resolved(&self, digests: Vec<Digest>) {
        if !digests.is_empty() {
            self.push_committee(&HubToWarden::QuarantineResolved {
                election_id: self.eid,
                digests,
            });
        }
    }

    /// Appends the batch in flight to the log; returns it as committed.
    async fn commit(&mut self, inf: InFlight) -> Result<Result<CommittedBatch, ApiError>, Stop> {
        let cert = CustodyCertificate {
            election_id: self.eid,
            batch_no: inf.batch_no,
            prev_head: inf.prev_head,
            d_b: inf.d_b,
            k: inf.k,
            acks: inf.acks.values().cloned().collect(),
        };
        let log_head = log_head_next(&inf.prev_head, inf.batch_no, &inf.d_b);
        let (eid, now) = (self.eid, now_ms());
        let (batch_no, d_b) = (inf.batch_no, inf.d_b);
        let digests = inf.batch.digests.clone();
        let c2 = cert.clone();
        let r = self
            .app
            .db
            .write(move |c| {
                store::commit_batch(c, &eid, &inf, &c2, &log_head, now)?;
                store::warden_flags(c, &eid)
            })
            .await;
        match r {
            Ok(flags) => {
                self.strikes = flags.into_iter().map(|(i, f)| (i, f.0)).collect();
                tracing::info!(election = %self.eid_hex(), batch_no, k = cert.k, "batch committed");
                self.push_committee(&HubToWarden::BatchCommitted {
                    election_id: self.eid,
                    batch_no,
                    d_b,
                    log_head,
                });
                Ok(Ok(CommittedBatch {
                    certificate: cert,
                    log_head,
                    digests,
                }))
            }
            Err(HubError::Store(HubStoreError::InvalidState(_))) => {
                Ok(Err(api_error(ErrorCode::NotOpen, "election is not open")))
            }
            Err(e) => {
                self.db_failed("commit batch", &e)?;
                Ok(Err(ApiError::from(&e)))
            }
        }
    }

    // ------------------------------------------------------------ close and freeze

    async fn on_close(&mut self, reply: oneshot::Sender<Result<ElectionState, ApiError>>) -> Step {
        match self.state {
            // Run by `after_step`, once nothing is in flight.
            ElectionState::Ready if now_secs() >= self.params.start => {
                self.accept_close(reply).await?;
            }
            ElectionState::Ready | ElectionState::KeyCeremony => {
                let _ = reply.send(Err(api_error(
                    ErrorCode::InvalidState,
                    format!("cannot close in {:?} before start", self.state),
                )));
            }
            s => {
                let _ = reply.send(Ok(s));
            }
        }
        Ok(())
    }

    /// An organizer close of an open election: persisted, so a restart during the close wait
    /// resumes it; run by `after_step`.
    async fn accept_close(
        &mut self,
        reply: oneshot::Sender<Result<ElectionState, ApiError>>,
    ) -> Step {
        let (eid, now) = (self.eid, now_ms());
        if let Err(e) = self
            .app
            .db
            .write(move |c| store::request_close(c, &eid, now))
            .await
        {
            self.db_failed("store close request", &e)?;
        }
        self.close_requested_at.get_or_insert(now);
        self.close_pending = true;
        self.close_waiters.push(reply);
        Ok(())
    }

    /// `Ready -> Closing`: reject queued batches, store the manifest, push `TallyStart` from the
    /// stored bytes.
    async fn do_close(&mut self) -> Step {
        let (eid, now) = (self.eid, now_ms());
        let r = self
            .app
            .db
            .write(move |c| {
                store::close_and_store_manifest(c, &eid, now)?;
                store::stored_manifest(c, &eid)?.ok_or(HubStoreError::NotFound)
            })
            .await;
        let manifest = match r {
            Ok(m) => m,
            Err(e) => return self.db_failed("close", &e),
        };
        self.state = ElectionState::Closing;
        self.closing_at = Some(now);
        tracing::info!(election = %self.eid_hex(), batch_count = manifest.batch_count, "Closing");
        while let Ok(cmd) = self.batches.try_recv() {
            if let ElectionCmd::SubmitBatch { reply, .. } = cmd {
                let _ = reply.send(Err(api_error(ErrorCode::NotOpen, "election is closing")));
            }
        }
        self.push_committee(&HubToWarden::TallyStart { manifest });
        crash_point!(self, AfterTallyStart);
        Ok(())
    }

    async fn on_report(&mut self, from: WardenId, r: ExclusionReport) -> Result<HubToWarden, Stop> {
        if !matches!(self.state, ElectionState::Closing | ElectionState::Tallying) {
            return Ok(werr(
                ErrorCode::InvalidState,
                format!("election is {:?}", self.state),
            ));
        }
        if self.params.member(r.index) != Some(&from) {
            return Ok(werr(
                ErrorCode::Unauthorized,
                "signer is not committee[index-1]",
            ));
        }
        if self.params.verified() {
            return Ok(werr(
                ErrorCode::BadRequest,
                "a verified election excludes only with Ready messages and complaints",
            ));
        }
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            r.verify(&params, &app.registry.trusted).map(|_| r)
        })
        .await;
        let r = match checked {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Ok(werr(ErrorCode::BadSignature, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let (eid, now) = (self.eid, now_ms());
        let res = self
            .app
            .db
            .write(move |c| {
                let m = store::stored_manifest(c, &eid)?.ok_or(HubStoreError::NotFound)?;
                if m.manifest_head != r.manifest_head {
                    return Ok(None);
                }
                // Stored before and after the freeze; only the freeze marks reports `frozen`.
                store::insert_report(c, &r, now)?;
                Ok(Some(store::report_count(c, &eid)?))
            })
            .await;
        let count = match res {
            Ok(Some(n)) => n,
            Ok(None) => return Ok(werr(ErrorCode::BadRequest, "manifest_head does not match")),
            Err(e) => {
                self.db_failed("store report", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        };
        if self.state == ElectionState::Closing && count >= u32::from(self.params.nu) {
            self.do_freeze().await?;
        }
        Ok(HubToWarden::Ok)
    }

    /// Checks shared by Ready, complaint and progress: state, signer position, verified mode,
    /// not refused earlier. Records the sender as heard from.
    fn ready_precheck(&mut self, from: &WardenId, index: u8) -> Option<HubToWarden> {
        self.precheck(from, index, false, true)
    }

    /// `voting`: also accepted while voting (complaints); `heard`: counts as a sign of life.
    fn precheck(
        &mut self,
        from: &WardenId,
        index: u8,
        voting: bool,
        heard: bool,
    ) -> Option<HubToWarden> {
        let open = matches!(self.state, ElectionState::Closing | ElectionState::Tallying)
            || (voting && self.state == ElectionState::Ready);
        if !open {
            return Some(werr(
                ErrorCode::InvalidState,
                format!("election is {:?}", self.state),
            ));
        }
        if self.params.member(index) != Some(from) {
            return Some(werr(
                ErrorCode::Unauthorized,
                "signer is not committee[index-1]",
            ));
        }
        if !self.params.verified() {
            return Some(werr(ErrorCode::BadRequest, "not a verified election"));
        }
        if self.banned.contains(&index) {
            return Some(werr(
                ErrorCode::BadRequest,
                "an earlier Ready or complaint of this warden failed its check",
            ));
        }
        let now = now_ms();
        self.last_seen.insert(index, now);
        if heard {
            self.last_heard.insert(index, now);
        }
        None
    }

    /// The close context, loaded from the store once.
    async fn close_ctx(&mut self) -> Result<Option<Arc<CloseCtx>>, Stop> {
        if let Some(c) = &self.close_ctx {
            return Ok(Some(c.clone()));
        }
        let eid = self.eid;
        let r = self
            .app
            .db
            .read(move |c| {
                let Some(manifest) = store::stored_manifest(c, &eid)? else {
                    return Ok(None);
                };
                let mut finals = listable_digests(&store::logged_packages(c, &eid)?);
                finals.extend(store::zero_digests(c, &eid)?.into_iter().map(|(_, d)| d));
                Ok(Some(CloseCtx { manifest, finals }))
            })
            .await;
        match r {
            Ok(c) => {
                self.close_ctx = c.map(Arc::new);
                Ok(self.close_ctx.clone())
            }
            Err(e) => {
                self.db_failed("load close context", &e)?;
                Ok(None)
            }
        }
    }

    /// A verified election's Ready, alone: signed over the stored manifest, final packages only;
    /// it counts once every listed complaint is stored with the signed proof digest. An
    /// identical re-send is answered at once, another Ready of the same warden is refused.
    async fn on_ready(&mut self, from: WardenId, ready: Ready) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.ready_precheck(&from, ready.index) {
            return Ok(e);
        }
        let (eid, index) = (self.eid, ready.index);
        match self
            .app
            .db
            .read(move |c| store::stored_ready(c, &eid, index))
            .await
        {
            Ok(Some((stored, _, _))) if stored == ready => return Ok(HubToWarden::Ok),
            Ok(Some(_)) => {
                return Ok(werr(
                    ErrorCode::Conflict,
                    "this warden already sent another Ready",
                ));
            }
            Ok(None) => {}
            Err(e) => {
                self.db_failed("load Ready", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        }
        let Some(cx) = self.close_ctx().await? else {
            return Ok(werr(ErrorCode::InvalidState, "no manifest stored"));
        };
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            let r = ready.verify(&params, &app.registry.trusted, &cx.manifest, &cx.finals);
            (ready, r)
        })
        .await;
        let ready = match checked {
            Ok((r, Ok(()))) => r,
            Ok((_, Err(why))) => {
                // A forged signature says nothing about the warden; a signed bad list does.
                if !matches!(why, wardens_protocol::error::TallyError::Signature(_)) {
                    self.ban(index).await?;
                }
                tracing::warn!(election = %self.eid_hex(), index, %why, "Ready refused");
                return Ok(werr(ErrorCode::BadRequest, format!("Ready refused: {why}")));
            }
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let now = now_ms();
        match self
            .app
            .db
            .write(move |c| store::insert_ready(c, &ready, now))
            .await
        {
            Ok((_, true)) => self.maybe_freeze_verified().await?,
            Ok((_, false)) => {}
            Err(e) => {
                self.db_failed("store Ready", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        }
        Ok(HubToWarden::Ok)
    }

    /// A complaint uploaded at any time from voting on, checked off the worker
    /// (`sessions::check_complaint`): stored once, it rejects a held package for good and may
    /// complete a stored Ready. One that failed its check refuses its warden from then on.
    async fn on_complaint(
        &mut self,
        from: WardenId,
        index: u8,
        digest: Digest,
        proof: Vec<u8>,
        valid: Result<(), String>,
    ) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.precheck(&from, index, true, true) {
            return Ok(e);
        }
        if let Err(why) = valid {
            self.ban(index).await?;
            tracing::warn!(election = %self.eid_hex(), index, %why, "complaint refused; warden refused from now on");
            return Ok(werr(
                ErrorCode::BadRequest,
                format!("complaint refused: {why}"),
            ));
        }
        let eid = self.eid;
        let r = self
            .app
            .db
            .write(move |c| {
                if store::stored_ready(c, &eid, index)?.is_some_and(|(_, _, f)| f) {
                    return Ok(Err(werr(ErrorCode::InvalidState, "Ready already frozen")));
                }
                // One complaint per rejected package; none for one that left quarantine. A
                // zero package's complaint takes it out of the zero set at the freeze.
                let logged = store::package_by_digest(c, &eid, &digest)?.is_some()
                    || store::zero_package_bytes(c, &eid, &digest)?.is_some();
                if !logged && store::held_package(c, &eid, &digest)?.is_none() {
                    return Ok(Err(werr(
                        ErrorCode::InvalidState,
                        "package is neither logged nor held: complaint no longer needed",
                    )));
                }
                let new = store::insert_complaint(c, &eid, index, &digest, &proof)?;
                let rejected = store::reject_held(c, &eid, &digest, index)?;
                // A late proof of a re-admitted package clears that strike (README).
                if new {
                    store::reverse_strike(c, &eid, index, &digest)?;
                }
                let flags = store::warden_flags(c, &eid)?;
                Ok(Ok((
                    rejected,
                    store::complete_if_ready(c, &eid, index)?,
                    flags,
                )))
            })
            .await;
        match r {
            Ok(Err(e)) => Ok(e),
            Ok(Ok((rejected, complete, flags))) => {
                self.strikes = flags.into_iter().map(|(i, f)| (i, f.0)).collect();
                if rejected {
                    tracing::info!(election = %self.eid_hex(), index, "quarantined package rejected by a valid complaint");
                    self.push_resolved(vec![digest]);
                    self.just_rejected = Some(digest);
                }
                if complete.is_some_and(|(_, c)| c) {
                    self.maybe_freeze_verified().await?;
                }
                Ok(HubToWarden::Ok)
            }
            Err(e) => {
                self.db_failed("store complaint", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    /// An organizer-signed later tally deadline (signature checked by the API): after the
    /// close, before the current deadline, later than it, at most `max_tally_deadline` after the
    /// close.
    async fn on_extend(&mut self, deadline_ms: i64) -> Result<Result<i64, ApiError>, Stop> {
        let Some(closing_at) = self.closing_at else {
            return Ok(Err(api_error(
                ErrorCode::InvalidState,
                "election is not closed",
            )));
        };
        if !matches!(self.state, ElectionState::Closing | ElectionState::Tallying) {
            return Ok(Err(api_error(
                ErrorCode::InvalidState,
                format!("election is {:?}", self.state),
            )));
        }
        let t = self.app.config.timeouts;
        let current = self.tally_deadline(closing_at);
        let cap = closing_at.saturating_add(ms(t.max_tally_deadline));
        if now_ms() >= current || deadline_ms <= current || deadline_ms > cap {
            return Ok(Err(api_error(
                ErrorCode::BadRequest,
                "the new deadline must be later than the current one, set before it, within max_tally_deadline of the close",
            )));
        }
        let eid = self.eid;
        match self
            .app
            .db
            .write(move |c| store::set_tally_deadline(c, &eid, deadline_ms))
            .await
        {
            Ok(()) => {
                self.tally_deadline_at = Some(deadline_ms);
                tracing::info!(election = %self.eid_hex(), deadline_ms, "tally deadline extended");
                Ok(Ok(deadline_ms))
            }
            Err(e) => {
                self.db_failed("extend tally deadline", &e)?;
                Ok(Err(api_error(ErrorCode::Internal, e.to_string())))
            }
        }
    }

    /// Refuses warden `index` from now on (persisted).
    async fn ban(&mut self, index: u8) -> Step {
        if self.banned.insert(index) {
            let eid = self.eid;
            if let Err(e) = self.app.db.write(move |c| store::ban(c, &eid, index)).await {
                self.db_failed("store refused warden", &e)?;
            }
        }
        Ok(())
    }

    /// The tally deadline (unix ms): extended by the organizer, or `tally_deadline` after close.
    fn tally_deadline(&self, closing_at: i64) -> i64 {
        self.tally_deadline_at.unwrap_or_else(|| {
            closing_at.saturating_add(ms(self.app.config.timeouts.tally_deadline))
        })
    }

    /// A warden still proving: keeps the freeze waiting for it, up to `ready_deadline`.
    async fn on_progress(&mut self, from: WardenId, p: ReadyProgress) -> HubToWarden {
        if let Some(e) = self.precheck(&from, p.index, false, false) {
            return e;
        }
        // Progress counts only while `remaining` goes down (README "Freeze certificate").
        let now = now_ms();
        let down = self
            .progress
            .get(&p.index)
            .is_none_or(|(prev, _)| p.remaining < *prev);
        if down {
            self.progress.insert(p.index, (p.remaining, now));
        }
        tracing::debug!(election = %self.eid_hex(), index = p.index, remaining = p.remaining, "proving progress");
        HubToWarden::Ok
    }

    /// Verified freeze rule (README "Freeze certificate"): every member complete; or a quorum
    /// after `report_timeout` once the others are down, refused or silent for that long; or a
    /// quorum at `ready_deadline`. The freeze holds every complete Ready.
    async fn maybe_freeze_verified(&mut self) -> Step {
        if self.state != ElectionState::Closing {
            return Ok(());
        }
        let eid = self.eid;
        let complete = match self
            .app
            .db
            .read(move |c| store::complete_readys(c, &eid))
            .await
        {
            Ok(v) => v,
            Err(e) => return self.db_failed("count Ready messages", &e),
        };
        let (now, t) = (now_ms(), self.app.config.timeouts);
        let closing_at = self.closing_at.unwrap_or(now);
        let quorum = complete.len() >= self.params.freeze_quorum();
        let freeze = if complete.len() == usize::from(self.params.nu) {
            true
        } else if !quorum || now < closing_at.saturating_add(ms(t.report_timeout)) {
            false
        } else if now >= closing_at.saturating_add(ms(t.ready_deadline)) {
            true
        } else {
            // Waiting only for members alive: connected (or within reconnect_grace) and either
            // heard within report_timeout or with progress going down within progress_stall.
            (1..=self.params.nu)
                .filter(|i| !complete.contains(i))
                .all(|i| {
                    let connected = self
                        .params
                        .member(i)
                        .is_some_and(|m| self.app.sessions.is_connected(m));
                    let heard = self
                        .last_heard
                        .get(&i)
                        .copied()
                        .unwrap_or(closing_at.max(self.started_at));
                    let seen = self.last_seen.get(&i).copied().unwrap_or(heard).max(heard);
                    let down = !connected && now >= seen.saturating_add(ms(t.reconnect_grace));
                    let progressing = self
                        .progress
                        .get(&i)
                        .is_some_and(|(_, at)| now < at.saturating_add(ms(t.progress_stall)));
                    let silent = now >= heard.saturating_add(ms(t.report_timeout)) && !progressing;
                    down || silent || self.banned.contains(&i)
                })
        };
        if freeze {
            self.do_freeze().await?;
        }
        Ok(())
    }

    /// `Closing -> Tallying`: freeze `X`, push the stored `ExclusionSet`, or in a verified
    /// election store the counted-set digest and push the freeze request instead.
    async fn do_freeze(&mut self) -> Step {
        let (eid, now) = (self.eid, now_ms());
        let verified = self.params.verified();
        let r = self
            .app
            .db
            .write(move |c| {
                if verified {
                    store::freeze_readys(c, &eid, now)?;
                } else {
                    store::freeze_exclusion_set(c, &eid, now)?;
                }
                store::stored_exclusion_set(c, &eid)?.ok_or(HubStoreError::NotFound)
            })
            .await;
        let set = match r {
            Ok(s) => s,
            Err(e) => return self.db_failed("freeze", &e),
        };
        self.state = ElectionState::Tallying;
        self.tallying_at = Some(now);
        tracing::info!(election = %self.eid_hex(), excluded = set.excluded.len(), "Tallying");
        if verified {
            return self.start_selection().await;
        }
        let mut pushed = 0usize;
        let push = EncodedPush::new(&HubToWarden::ExclusionSet { set });
        for m in &self.params.committee {
            if let Some(push) = &push
                && self.app.sessions.push_encoded(m, push).is_some()
            {
                pushed += 1;
                if pushed == 1 {
                    crash_point!(self, AfterFirstExclusionPush);
                }
            }
        }
        crash_point!(self, AfterExclusionSetPush);
        Ok(())
    }

    // ------------------------------------------------------------ zero packages (RC1)

    /// Verified elections with all nu keys in: every dealer still missing its zero package (or
    /// only `to`) is asked to deal one.
    async fn push_zero_deals(&self, to: Option<&WardenId>) -> Step {
        if !self.params.verified() || self.state != ElectionState::KeyCeremony {
            return Ok(());
        }
        let eid = self.eid;
        let r = self
            .app
            .db
            .read(move |c| Ok((store::keys(c, &eid)?, store::zero_digests(c, &eid)?)))
            .await;
        let (keys, zeros) = match r {
            Ok(v) => v,
            Err(e) => return self.db_failed("load keys", &e),
        };
        if keys.len() != usize::from(self.params.nu) {
            return Ok(());
        }
        let msg = HubToWarden::ZeroDeal {
            key_set: ElectionKeySet {
                params: (*self.params).clone(),
                keys,
            },
        };
        for (i, m) in (1..=self.params.nu).zip(&self.params.committee) {
            if !zeros.iter().any(|(d, _)| *d == i) && to.is_none_or(|t| t == m) {
                self.app.sessions.push(m, msg.clone());
            }
        }
        Ok(())
    }

    /// A dealer's zero package: signed by that member, under its zero handle, with a zero proof
    /// the injected verifier accepts over the stored keys. The first valid one is kept.
    async fn on_zero_package(&mut self, from: WardenId, zero: ZeroPackage) -> Step {
        if self.state != ElectionState::KeyCeremony
            || !self.params.verified()
            || self.params.member(zero.dealer) != Some(&from)
        {
            return Ok(());
        }
        let Some(verifier) = self.app.config.zero_verifier.clone() else {
            tracing::error!(election = %self.eid_hex(), "no zero verifier: zero package ignored");
            return Ok(());
        };
        let (eid, dealer) = (self.eid, zero.dealer);
        // A dealer's stored package ends its turn before any (costly) check (L3).
        let loaded = self
            .app
            .db
            .read(move |c| {
                let dealt = store::zero_digests(c, &eid)?
                    .iter()
                    .any(|(d, _)| *d == dealer);
                Ok((dealt, store::keys(c, &eid)?))
            })
            .await;
        let keys = match loaded {
            Ok((false, k)) => k,
            Ok((true, _)) => return Ok(()),
            Err(e) => return self.db_failed("load keys", &e),
        };
        if keys.len() != usize::from(self.params.nu) {
            return Ok(());
        }
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            zero.check(&params, &app.registry.trusted)
                .map_err(|e| e.to_string())?;
            let eks: Vec<Vec<u8>> = keys.into_iter().map(|k| k.ek).collect();
            verifier
                .verify(&params, zero.dealer, &eks, &zero.package, &zero.proof)
                .map_err(|e| e.to_string())?;
            Ok::<_, String>(zero)
        })
        .await;
        let zero = match checked {
            Ok(Ok(z)) => z,
            Ok(Err(why)) => {
                tracing::warn!(election = %self.eid_hex(), %why, "invalid zero package ignored");
                return Ok(());
            }
            Err(e) => {
                tracing::error!(election = %self.eid_hex(), error = %e, "zero package check failed");
                return Ok(());
            }
        };
        match self
            .app
            .db
            .write(move |c| store::insert_zero_package(c, &zero))
            .await
        {
            Ok(_) => self.try_ready().await,
            Err(e) => self.db_failed("store zero package", &e),
        }
    }

    // ------------------------------------------------------------ selection (RC2)

    /// Verified `Tallying` without a stored freeze: runs the selection prover off the worker over
    /// the frozen `X` (not before a failed attempt's backoff); the output comes back as
    /// `SelectionDone`. With a freeze stored, pushes it.
    async fn start_selection(&mut self) -> Step {
        if self.selecting
            || self.state != ElectionState::Tallying
            || now_ms() < self.selection_retry_at
        {
            return Ok(());
        }
        let eid = self.eid;
        match self
            .app
            .db
            .read(move |c| store::stored_freeze(c, &eid))
            .await
        {
            Ok(Some(_)) => {
                for m in self.params.committee.clone() {
                    self.push_freeze_request(&m).await?;
                }
                return Ok(());
            }
            Ok(None) => {}
            Err(e) => return self.db_failed("load freeze", &e),
        }
        let (Some(prover), Some(key), Some(cmds)) = (
            self.app.config.selection_prover.clone(),
            self.secret.clone(),
            self.app.worker(&eid).map(|h| h.cmds),
        ) else {
            tracing::error!(election = %self.eid_hex(), "no selection prover or election key: no freeze before selection_deadline");
            return Ok(());
        };
        let params = self.params.clone();
        let p = params.clone();
        let inputs = match self
            .app
            .db
            .read(move |c| store::selection_inputs(c, &p, true))
            .await
        {
            Ok(Some(i)) => i,
            Ok(None) => {
                tracing::error!(election = %self.eid_hex(), "selection inputs incomplete");
                return Ok(());
            }
            Err(e) => return self.db_failed("load selection inputs", &e),
        };
        self.selecting = true;
        self.selection_gen += 1;
        let generation = self.selection_gen;
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.selection_cancel = cancel.clone();
        #[cfg(feature = "test-hooks")]
        let attack = self.app.config.freeze_attack;
        let task = tokio::spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let (entries, sealed, census, dummies, tags, kfs) = inputs;
                // Zeroized when this task ends, also when a cancelled prover returns.
                let mut openings = Vec::with_capacity(sealed.len());
                let mut seqs = zeroize::Zeroizing::new(Vec::with_capacity(sealed.len()));
                for (d, s) in &sealed {
                    let (o, seq) = crate::secrets::unseal_opening(&key, &eid, d, s)
                        .ok_or("an opening record does not unseal")?;
                    openings.push(o);
                    seqs.push(seq);
                }
                let mut flag_keys = zeroize::Zeroizing::new(Vec::with_capacity(kfs.len()));
                for (i, s) in (1..=params.nu).zip(&kfs) {
                    let kf = crate::secrets::unseal_flag_key(&key, &eid, i, s)
                        .ok_or("a flag key does not unseal")?;
                    flag_keys.push(*kf);
                }
                let seed = zeroize::Zeroizing::new(wardens_crypto::random_bytes::<32>());
                let st = SelectionStatement {
                    params: &params,
                    entries: &entries,
                    census: &census,
                    dummies: &dummies,
                    flag_tags: &tags,
                };
                let w = SelectionWitness {
                    openings: &openings,
                    seqs: &seqs,
                    flag_keys: &flag_keys,
                    seed: &seed,
                    cancel: &cancel,
                };
                let output = prover.prove(&st, &w).map_err(|e| e.to_string())?;
                #[cfg(feature = "test-hooks")]
                let publish =
                    attack.map(|a| crate::hooks::attack_selection(a, &st, &w, output.clone()));
                #[cfg(not(feature = "test-hooks"))]
                let publish = None;
                Ok::<_, String>(Proved { output, publish })
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            let _ = cmds
                .send(ElectionCmd::SelectionDone { generation, result })
                .await;
        });
        self.app.track(task);
        Ok(())
    }

    /// When the selection must be ready by: `selection_deadline` after the freeze of X.
    fn selection_deadline_at(&self) -> i64 {
        // Without the Tallying stamp there is nothing to count from: already passed (L5).
        self.tallying_at.map_or(i64::MIN, |t| {
            t.saturating_add(ms(self.app.config.timeouts.selection_deadline))
        })
    }

    /// The selection prover's output (M5, Astra M): a stale or late one is dropped; an error, or
    /// an output the hub's own `SelectionVerifier` refuses over a statement rebuilt from its
    /// tables, is retried with backoff until `selection_deadline`. Below `min_selected` the
    /// election fails; else the selection and its freeze are stored once and pushed.
    async fn on_selection_done(&mut self, generation: u64, result: Result<Proved, String>) -> Step {
        if generation != self.selection_gen {
            return Ok(());
        }
        self.selecting = false;
        if self.state != ElectionState::Tallying || now_ms() >= self.selection_deadline_at() {
            return Ok(());
        }
        let checked = match result {
            Ok(p) => self
                .check_selection(p.output)
                .await?
                .map(|o| (o, p.publish)),
            Err(why) => Err(why),
        };
        let (output, publish) = match checked {
            Ok(v) => v,
            Err(why) => {
                self.selection_failures = self.selection_failures.saturating_add(1);
                let backoff = 500i64 << self.selection_failures.min(7);
                self.selection_retry_at = now_ms().saturating_add(backoff);
                tracing::error!(election = %self.eid_hex(), %why, retry_in_ms = backoff, "selection failed; retrying");
                return Ok(());
            }
        };
        if output.n_selected < self.params.revotes.min_selected {
            tracing::warn!(election = %self.eid_hex(), "below min_selected");
            return self.fail(FailReason::BelowMinSelected).await;
        }
        let output = publish.unwrap_or(output);
        let (eid, nu) = (self.eid, self.params.nu);
        let r = self
            .app
            .db
            .write(move |c| store::ensure_freeze(c, &eid, nu, &output))
            .await;
        match r {
            Ok(_) => {
                tracing::info!(election = %self.eid_hex(), "selection proved, freeze stored");
                for m in self.params.committee.clone() {
                    self.push_freeze_request(&m).await?;
                }
                Ok(())
            }
            Err(e) => self.db_failed("store selection", &e),
        }
    }

    /// The hub's own check of a selection before it stores anything: the statement rebuilt from
    /// its tables (rolls against their roots and disjoint), then `verify_selection` (size, count,
    /// canonical flags, the injected verifier). `Ok(Err)` is a refused output.
    async fn check_selection(
        &mut self,
        output: SelectionOutput,
    ) -> Result<Result<SelectionOutput, String>, Stop> {
        let Some(verifier) = self.app.config.selection_verifier.clone() else {
            return Ok(Err("this hub has no selection verifier".into()));
        };
        let params = self.params.clone();
        let p = params.clone();
        let inputs = match self
            .app
            .db
            .read(move |c| store::selection_inputs(c, &p, false))
            .await
        {
            Ok(Some(i)) => i,
            Ok(None) => return Ok(Err("selection inputs incomplete".into())),
            Err(e) => {
                self.db_failed("load selection inputs", &e)?;
                return Ok(Err(e.to_string()));
            }
        };
        let r = tokio::task::spawn_blocking(move || {
            let (entries, _, census, dummies, tags, _) = inputs;
            params
                .check_rolls(&census, &dummies)
                .map_err(|e| e.to_string())?;
            let st = SelectionStatement {
                params: &params,
                entries: &entries,
                census: &census,
                dummies: &dummies,
                flag_tags: &tags,
            };
            wardens_protocol::selection::verify_selection(verifier.as_ref(), &st, &output)
                .map_err(|e| e.to_string())?;
            Ok(output)
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        Ok(r)
    }

    /// R4, after the terminal transaction deleted the sealed rows: truncates the WAL (retried
    /// while a reader holds it), then destroys the election key.
    async fn destroy_secrets(&self) {
        // A prover still running drops (and zeroizes) its witness once it sees this.
        self.selection_cancel
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut truncated = false;
        for _ in 0..10 {
            match self.app.db.read(store::checkpoint_truncate).await {
                Ok(true) => {
                    truncated = true;
                    break;
                }
                Ok(false) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                Err(e) => {
                    tracing::warn!(error = %e, "wal checkpoint failed");
                    break;
                }
            }
        }
        if !truncated {
            tracing::warn!(election = %self.eid_hex(), "wal not truncated after the terminal cleanup");
        }
        if let Err(e) = self.app.keys.destroy(&self.eid) {
            tracing::error!(election = %self.eid_hex(), error = %e, "election key not destroyed");
        }
    }

    // ------------------------------------------------------------ partials

    /// Checks shared by `PartialResult` and `Abstain`: state, signer position, tally inputs.
    fn tally_msg_precheck(&self, from: &WardenId, index: u8) -> Option<HubToWarden> {
        if self.state != ElectionState::Tallying {
            return Some(werr(
                ErrorCode::InvalidState,
                format!("election is {:?}", self.state),
            ));
        }
        if self.params.member(index) != Some(from) {
            return Some(werr(
                ErrorCode::Unauthorized,
                "signer is not committee[index-1]",
            ));
        }
        None
    }

    async fn on_partial(&mut self, from: WardenId, p: PartialResult) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.tally_msg_precheck(&from, p.index) {
            return Ok(e);
        }
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            p.verify(&params, &app.registry.trusted).map(|_| p)
        })
        .await;
        let p = match checked {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => return Ok(werr(ErrorCode::BadSignature, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        if self.params.verified() {
            return self.reject_partial(p, "no tally proof".into()).await;
        }
        let (eid, now, theta) = (self.eid, now_ms(), usize::from(self.params.theta));
        let res = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let set = store::stored_exclusion_set(&tx, &eid)?.ok_or(HubStoreError::NotFound)?;
                if set.manifest_head != p.manifest_head
                    || set.exclusion_digest != p.exclusion_digest
                {
                    return Ok(None);
                }
                store::insert_partial(&tx, &p, now)?;
                let reached = if store::partials(&tx, &eid)?.len() >= theta {
                    store::set_theta_reached(&tx, &eid, now)?
                } else {
                    None
                };
                tx.commit()?;
                Ok(Some(reached))
            })
            .await;
        match res {
            Ok(Some(reached)) => {
                if reached.is_some() {
                    self.theta_reached_at = reached;
                }
                Ok(HubToWarden::Ok)
            }
            Ok(None) => Ok(werr(
                ErrorCode::BadRequest,
                "(manifest_head, exclusion_digest) differ from the stored set",
            )),
            Err(HubError::Store(HubStoreError::InvalidState(s))) => {
                Ok(werr(ErrorCode::InvalidState, format!("election is {s:?}")))
            }
            Err(e) => {
                self.db_failed("store partial", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    async fn on_abstain(&mut self, from: WardenId, a: Abstain) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.tally_msg_precheck(&from, a.index) {
            return Ok(e);
        }
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            a.verify(&params, &app.registry.trusted).map(|_| a)
        })
        .await;
        let a = match checked {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => return Ok(werr(ErrorCode::BadSignature, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let (eid, verified) = (self.eid, self.params.verified());
        let res = self
            .app
            .db
            .write(move |c| {
                let set = store::stored_exclusion_set(c, &eid)?.ok_or(HubStoreError::NotFound)?;
                if set.manifest_head != a.manifest_head
                    || set.exclusion_digest != a.exclusion_digest
                    || (verified && store::freeze_certificate(c, &eid)?.is_none())
                {
                    return Ok(false);
                }
                store::insert_abstain(c, &a)?;
                Ok(true)
            })
            .await;
        match res {
            Ok(true) => Ok(HubToWarden::Ok),
            Ok(false) => Ok(werr(
                ErrorCode::BadRequest,
                "(manifest_head, exclusion_digest) differ from the stored set, or no freeze certificate",
            )),
            Err(HubError::Store(HubStoreError::InvalidState(s))) => {
                Ok(werr(ErrorCode::InvalidState, format!("election is {s:?}")))
            }
            Err(e) => {
                self.db_failed("store abstain", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    // ------------------------------------------------------------ verified tally

    /// Pushes the stored freeze request to `member` (in chunks if large).
    async fn push_freeze_request(&self, member: &WardenId) -> Step {
        let eid = self.eid;
        let req = match self
            .app
            .db
            .read(move |c| store::freeze_request(c, &eid))
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(()),
            Err(e) => return self.db_failed("load freeze request", &e),
        };
        #[cfg(feature = "test-hooks")]
        let req = match self.app.config.freeze_attack {
            Some(attack) => {
                let index = self.params.index_of(member).unwrap_or(0);
                crate::hooks::attack_freeze(attack, &self.params, index, req)
            }
            None => req,
        };
        // `None` only over MAX_TRANSFER_BYTES (logged there): no certificate can form.
        if let Some(push) = EncodedPush::new(&HubToWarden::FreezeRequest { request: req }) {
            self.app.sessions.push_encoded(member, &push);
        }
        Ok(())
    }

    /// Reconnect of a member in a verified `Tallying` election: the freeze request if its ack
    /// is missing, and the certificate once it exists.
    async fn resend_freeze(&self, id: &WardenId, index: u8) -> Step {
        let eid = self.eid;
        let r = self
            .app
            .db
            .read(move |c| {
                let acked = store::freeze_acks(c, &eid)?
                    .iter()
                    .any(|a| a.index == index);
                Ok((acked, store::freeze_certificate(c, &eid)?))
            })
            .await;
        let (acked, cert) = match r {
            Ok(v) => v,
            Err(e) => return self.db_failed("load freeze", &e),
        };
        if !acked {
            self.push_freeze_request(id).await?;
        }
        if let Some(certificate) = cert {
            self.app
                .sessions
                .push(id, HubToWarden::FreezeCertificate { certificate });
        }
        Ok(())
    }

    async fn on_freeze_ack(&mut self, from: WardenId, ack: FreezeAck) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.tally_msg_precheck(&from, ack.index) {
            return Ok(e);
        }
        if !self.params.verified() {
            return Ok(werr(ErrorCode::BadRequest, "not a verified election"));
        }
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            ack.verify(&params, &app.registry.trusted).map(|_| ack)
        })
        .await;
        let ack = match checked {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => return Ok(werr(ErrorCode::BadSignature, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let (eid, quorum) = (self.eid, self.params.freeze_quorum());
        let res = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let Some(freeze) = store::stored_freeze(&tx, &eid)? else {
                    return Ok(Err("no freeze stored"));
                };
                if ack.freeze != freeze {
                    return Ok(Err("ack is over another freeze"));
                }
                store::insert_freeze_ack(&tx, &ack)?;
                let acks = store::freeze_acks(&tx, &eid)?;
                if acks.len() < quorum || store::freeze_certificate(&tx, &eid)?.is_some() {
                    tx.commit()?;
                    return Ok(Ok(None));
                }
                let cert = FreezeCertificate { freeze, acks };
                store::store_certificate(&tx, &eid, &cert)?;
                tx.commit()?;
                Ok(Ok(Some(cert)))
            })
            .await;
        match res {
            Ok(Ok(Some(certificate))) => {
                tracing::info!(election = %self.eid_hex(), "freeze certificate complete");
                self.push_committee(&HubToWarden::FreezeCertificate { certificate });
                Ok(HubToWarden::Ok)
            }
            Ok(Ok(None)) => Ok(HubToWarden::Ok),
            Ok(Err(why)) => Ok(werr(ErrorCode::BadRequest, why)),
            Err(e) => {
                self.db_failed("store freeze ack", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    /// Records a partial without a valid tally proof; it counts as absent.
    async fn reject_partial(&self, p: PartialResult, reason: String) -> Result<HubToWarden, Stop> {
        tracing::warn!(election = %self.eid_hex(), index = p.index, %reason, "partial rejected");
        let (now, why) = (now_ms(), reason.clone());
        if let Err(e) = self
            .app
            .db
            .write(move |c| store::insert_rejected(c, &p, &why, now))
            .await
        {
            self.db_failed("store rejected partial", &e)?;
        }
        Ok(werr(
            ErrorCode::BadRequest,
            format!("partial rejected: {reason}"),
        ))
    }

    /// A verified election's partial: signed over the certificate's counted set and the proof,
    /// and the proof checked against entries the hub rebuilds from its own log.
    async fn on_proven_partial(
        &mut self,
        from: WardenId,
        p: PartialResult,
        proof: Vec<u8>,
    ) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.tally_msg_precheck(&from, p.index) {
            return Ok(e);
        }
        if !self.params.verified() {
            return Ok(werr(ErrorCode::BadRequest, "not a verified election"));
        }
        let Some(verifier) = self.app.config.tally_verifier.clone() else {
            return Ok(werr(
                ErrorCode::InvalidState,
                "this hub has no tally verifier",
            ));
        };
        let (eid, index) = (self.eid, p.index);
        let pre = self
            .app
            .db
            .read(move |c| {
                Ok((
                    store::freeze_certificate(c, &eid)?,
                    store::stored_exclusion_set(c, &eid)?,
                    store::has_partial(c, &eid, index)?,
                    store::is_rejected(c, &eid, index)?,
                ))
            })
            .await;
        let (cert, set) = match pre {
            // A re-send of an accepted partial, as for plain partials.
            Ok((_, _, true, _)) => return Ok(HubToWarden::Ok),
            Ok((_, _, _, true)) => {
                return Ok(werr(ErrorCode::BadRequest, "partial rejected earlier"));
            }
            Ok((Some(cert), Some(set), _, _)) => (cert, set),
            Ok(_) => return Ok(werr(ErrorCode::InvalidState, "no freeze certificate yet")),
            Err(e) => {
                self.db_failed("load freeze", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        };
        if set.manifest_head != p.manifest_head || set.exclusion_digest != p.exclusion_digest {
            return Ok(werr(
                ErrorCode::BadRequest,
                "(manifest_head, exclusion_digest) differ from the stored set",
            ));
        }
        let fd = cert.freeze.digest();
        let (params, app) = (self.params.clone(), self.app.clone());
        let r = tokio::task::spawn_blocking(move || {
            let r = p.verify_proven(&params, &app.registry.trusted, &fd, &proof);
            (p, proof, r)
        })
        .await;
        let (p, proof) = match r {
            Ok((p, proof, Ok(()))) => (p, proof),
            Ok((_, _, Err(e))) => return Ok(werr(ErrorCode::BadSignature, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let params = self.params.clone();
        let inputs = match self
            .app
            .db
            .read(move |c| store::tally_inputs(c, &params, index))
            .await
        {
            Ok(inputs) if inputs.0 == cert.freeze => inputs,
            Ok(_) => {
                tracing::error!(election = %self.eid_hex(), "stored freeze differs from the certificate");
                return Ok(werr(
                    ErrorCode::Internal,
                    "stored freeze differs from the certificate",
                ));
            }
            Err(e) => {
                self.db_failed("rebuild tally entries", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        };
        let params = self.params.clone();
        let r = tokio::task::spawn_blocking(move || {
            let r = p
                .field_sums(&params)
                .map_err(|e| e.to_string())
                .and_then(|sums| {
                    let (freeze, entries, zero_entries, flag_tag) = &inputs;
                    let st = TallyStatement {
                        params: &params,
                        index,
                        freeze_digest: &freeze.digest(),
                        entries,
                        zero_entries,
                        flag_tag,
                    };
                    verify_tally_proof(verifier.as_ref(), &st, &sums, &proof)
                        .map_err(|e| e.to_string())
                });
            (p, proof, r)
        })
        .await;
        let (p, proof) = match r {
            Ok((p, proof, Ok(()))) => (p, proof),
            Ok((p, _, Err(why))) => return self.reject_partial(p, why).await,
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let (now, theta) = (now_ms(), usize::from(self.params.tally_points()));
        let res = self
            .app
            .db
            .write(move |c| {
                store::insert_proven_partial(c, &p, &proof, now)?;
                if store::partials(c, &eid)?.len() >= theta {
                    store::set_theta_reached(c, &eid, now)
                } else {
                    Ok(None)
                }
            })
            .await;
        match res {
            Ok(reached) => {
                if reached.is_some() {
                    self.theta_reached_at = reached;
                }
                Ok(HubToWarden::Ok)
            }
            Err(HubError::Store(HubStoreError::InvalidState(s))) => {
                Ok(werr(ErrorCode::InvalidState, format!("election is {s:?}")))
            }
            Err(e) => {
                self.db_failed("store partial", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    // ------------------------------------------------------------ scheduler

    async fn on_tick(&mut self) -> Step {
        let (now, now_s) = (now_ms(), now_secs());
        let t = self.app.config.timeouts;
        match self.state {
            ElectionState::KeyCeremony => {
                if now >= self.created_at.saturating_add(ms(t.ceremony_timeout))
                    || now_s >= self.params.end
                {
                    return self.fail(FailReason::CeremonyTimeout).await;
                }
            }
            ElectionState::Ready if now_s >= self.params.end => self.close_pending = true,
            _ => {}
        }
        let closing_at = self.closing_at.unwrap_or(now);
        if self.state == ElectionState::Closing && self.params.verified() {
            self.maybe_freeze_verified().await?;
        } else if self.state == ElectionState::Closing
            && now >= closing_at.saturating_add(ms(t.report_timeout))
        {
            let eid = self.eid;
            match self
                .app
                .db
                .read(move |c| store::report_count(c, &eid))
                .await
            {
                Ok(n) if n >= u32::from(self.params.theta) => self.do_freeze().await?,
                Ok(_) => {}
                Err(e) => self.db_failed("report count", &e)?,
            }
        }
        if matches!(self.state, ElectionState::Closing | ElectionState::Tallying)
            && now >= self.tally_deadline(closing_at)
        {
            return self.fail(FailReason::TallyTimeout).await;
        }
        // The deadline holds whether or not a prover is still running; a restart resumes the
        // selection while time remains.
        if self.state == ElectionState::Tallying && self.params.verified() {
            let eid = self.eid;
            match self
                .app
                .db
                .read(move |c| store::stored_freeze(c, &eid))
                .await
            {
                Ok(Some(_)) => {}
                Ok(None) if now >= self.selection_deadline_at() => {
                    self.selection_cancel
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    return self.fail(FailReason::SelectionFailed).await;
                }
                Ok(None) => self.start_selection().await?,
                Err(e) => self.db_failed("load freeze", &e)?,
            }
        }
        if self.state == ElectionState::Tallying {
            self.maybe_finish(now).await?;
        }
        Ok(())
    }

    async fn maybe_finish(&mut self, now: i64) -> Step {
        let eid = self.eid;
        let partials = match self.app.db.read(move |c| store::partials(c, &eid)).await {
            Ok(p) => p,
            Err(e) => return self.db_failed("load partials", &e),
        };
        if partials.len() < usize::from(self.params.tally_points()) {
            return Ok(());
        }
        let reached = match self.theta_reached_at {
            Some(t) => t,
            None => {
                // Recovered after a restart: the theta-th partial is in, the stamp is not.
                match self
                    .app
                    .db
                    .write(move |c| store::set_theta_reached(c, &eid, now))
                    .await
                {
                    Ok(t) => {
                        self.theta_reached_at = t;
                        t.unwrap_or(now)
                    }
                    Err(e) => return self.db_failed("theta stamp", &e),
                }
            }
        };
        if now < reached.saturating_add(ms(self.app.config.timeouts.partial_grace)) {
            return Ok(());
        }
        match crate::tally::compute_result(&self.params, &partials) {
            Ok(result) => {
                let r = self
                    .app
                    .db
                    .write(move |c| store::finish(c, &eid, &result))
                    .await;
                match r {
                    Ok(()) => {
                        tracing::info!(election = %self.eid_hex(), partials = partials.len(), "Finished");
                        self.state = ElectionState::Finished;
                        self.destroy_secrets().await;
                        self.push_committee(&HubToWarden::Finished {
                            election_id: self.eid,
                        });
                        Ok(())
                    }
                    Err(e) => self.db_failed("finish", &e),
                }
            }
            Err(reason) => self.fail(reason).await,
        }
    }

    async fn fail(&mut self, reason: FailReason) -> Step {
        let eid = self.eid;
        match self
            .app
            .db
            .write(move |c| store::fail(c, &eid, reason))
            .await
        {
            Ok(state) => {
                tracing::warn!(election = %self.eid_hex(), ?state, "election failed");
                self.state = state;
                self.destroy_secrets().await;
                if let ElectionState::Failed(reason) = state {
                    self.push_committee(&HubToWarden::ElectionFailed {
                        election_id: self.eid,
                        reason,
                    });
                }
                Ok(())
            }
            Err(e) => self.db_failed("fail", &e),
        }
    }

    // ------------------------------------------------------------ reconnects

    /// Re-sends by state, from stored bytes only.
    async fn on_connected(&mut self, id: WardenId) -> Step {
        let Some(index) = self.params.index_of(&id) else {
            return Ok(());
        };
        let eid = self.eid;
        match self.state {
            ElectionState::KeyCeremony => {
                let r = self
                    .app
                    .db
                    .read(move |c| {
                        let has_key = store::keys(c, &eid)?.iter().any(|k| k.index == index);
                        let acked = store::flag_acks(c, &eid)?.iter().any(|a| a.index == index);
                        Ok((has_key, acked, store::flag_offer(c, &eid, index)?))
                    })
                    .await;
                match r {
                    Ok((false, _, _)) => {
                        self.app.sessions.push(
                            &id,
                            HubToWarden::KeyCeremonyRequest {
                                params: (*self.params).clone(),
                                organizer_sig: self.organizer_sig.clone(),
                            },
                        );
                    }
                    Ok((true, acked, offer)) if self.params.verified() => {
                        if let (false, Some((ct, tag))) = (acked, offer) {
                            self.app.sessions.push(
                                &id,
                                HubToWarden::FlagKey {
                                    election_id: eid,
                                    index,
                                    ct,
                                    tag,
                                },
                            );
                        }
                        self.push_zero_deals(Some(&id)).await?;
                    }
                    Ok(_) => {}
                    Err(e) => self.db_failed("load keys", &e)?,
                }
            }
            ElectionState::Ready => {
                if let Some(inf) = &self.inflight
                    && !inf.acks.contains_key(&index)
                {
                    self.app.sessions.push(
                        &id,
                        HubToWarden::CustodyOffer {
                            election_id: self.eid,
                            batch_no: inf.batch_no,
                            prev_head: inf.prev_head,
                            d_b: inf.d_b,
                            packages: inf.batch.packages.clone(),
                            proofs: inf.batch.proofs.clone(),
                        },
                    );
                }
            }
            ElectionState::Closing | ElectionState::Tallying => {
                let r = self
                    .app
                    .db
                    .read(move |c| {
                        Ok((
                            store::stored_manifest(c, &eid)?,
                            store::stored_exclusion_set(c, &eid)?,
                        ))
                    })
                    .await;
                match r {
                    Ok((m, s)) => {
                        if let Some(manifest) = m {
                            self.app
                                .sessions
                                .push(&id, HubToWarden::TallyStart { manifest });
                        }
                        if self.state == ElectionState::Tallying && self.params.verified() {
                            self.resend_freeze(&id, index).await?;
                        } else if self.state == ElectionState::Tallying
                            && let Some(set) = s
                        {
                            self.app
                                .sessions
                                .push(&id, HubToWarden::ExclusionSet { set });
                        }
                    }
                    Err(e) => self.db_failed("load tally inputs", &e)?,
                }
            }
            ElectionState::Finished | ElectionState::Failed(_) => {}
        }
        Ok(())
    }
}
