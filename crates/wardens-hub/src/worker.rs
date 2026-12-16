//! One task per non-terminal election; every transition of that election goes through it
//! (D7.0). Every transition is one DB transaction and pushes happen only after the commit.
use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::Instant;
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, CustodyNack, batch_digest, log_head_next,
};
use wardens_protocol::ceremony::{WardenElectionKey, key_set_digest};
use wardens_protocol::complaint::{Ready, ReadyProgress, ReadyRefusal};
use wardens_protocol::counted::CountedTree;
use wardens_protocol::crypto::lattice::Matrix;
use wardens_protocol::freeze::{FreezeAck, FreezeCertificate, counted_set_digest};
use wardens_protocol::package::{CLOCK_SKEW, header_cast_at};
use wardens_protocol::params::{ElectionParams, MAX_TALLY_DEADLINE, SignedClose};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{
    Abstain, CommitmentSums, Consistency, ElectionResult, ExclusionReport, FinalManifest,
    LoggedPackage, PartialResult, final_digests,
};
use wardens_protocol::wire::{
    AdmissionError, ApiError, BatchCommittedResponse, ErrorCode, HubToWarden, hex32,
};
use wardens_protocol::{Digest, ElectionId, WardenId};

use crate::admission::AdmittedBatch;
use crate::custody::{AckOutcome, InFlight};
use crate::error::{HubError, api_error, batch_rejected};
use crate::sessions::{EncodedOffer, EncodedPush};
use crate::store::{self, HubStoreError};
use crate::{AppState, now_ms, now_secs};

pub enum ElectionCmd {
    WardenKey {
        from: WardenId,
        key: WardenElectionKey,
        reply: oneshot::Sender<HubToWarden>,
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
    /// The organizer's close request; `sig` is already checked.
    Close {
        sig: SignedClose,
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
    /// Re-admission: offered again alone, so it cannot keep the others from a quorum.
    Isolated,
    /// Listed only by NACKs that hold nothing while the offer could not reach q: held, due at
    /// once and offered alone.
    Parked,
    /// Rejected by a complaint while in the offer: never logged.
    Rejected,
}

fn werr(code: ErrorCode, detail: impl Into<String>) -> HubToWarden {
    HubToWarden::Error {
        code,
        detail: detail.into(),
    }
}

fn isolated(removed: &[(Digest, Fate)]) -> Vec<Digest> {
    removed
        .iter()
        .filter(|r| r.1 == Fate::Isolated)
        .map(|r| r.0)
        .collect()
}

/// Each of the `nu` committee indices' own ciphertexts out of a batch's per-package `ct`s, in
/// position order: what that member's offer carries besides the envelopes (SPEC.md "Custody").
/// A package without one gives an empty entry, which its warden refuses.
fn own_cts(nu: u8, batch_cts: &[Vec<Vec<u8>>]) -> Vec<Vec<Vec<u8>>> {
    (0..usize::from(nu))
        .map(|i| {
            (batch_cts.iter())
                .map(|cts| cts.get(i).cloned().unwrap_or_default())
                .collect()
        })
        .collect()
}

fn ms(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// The latest close of an election still holding quarantined packages: `tally_deadline` after
/// `from` (the close request or `end`, whichever is first), never past `MAX_TALLY_DEADLINE`,
/// when the wardens destroy their seeds (SPEC.md "Admission-time complaints").
fn drain_bound(from: i64, tally_deadline: std::time::Duration) -> i64 {
    let max = std::time::Duration::from_secs(MAX_TALLY_DEADLINE);
    from.saturating_add(ms(tally_deadline.min(max)))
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
    /// The signed `issued_at` of each warden's last progress taken (ms).
    progress_issued: BTreeMap<u8, i64>,
    /// Organizer-extended tally deadline (unix ms).
    tally_deadline_at: Option<i64>,
    /// A quarantine timeout may have passed: re-admit from the run loop.
    readmit_due: bool,
    /// Per index: unreversed strikes (SPEC.md "Admission-time complaints"; persisted).
    strikes: BTreeMap<u8, u32>,
    /// Re-admission per held package: failed offers, next try (unix ms), offered alone only.
    backoff: std::collections::HashMap<Digest, (u32, i64, bool)>,
    /// Held packages due for re-admission, offered in windows; and those offered alone.
    readmit_queue: std::collections::VecDeque<Digest>,
    solo_queue: std::collections::VecDeque<Digest>,
    /// The last step offered held packages: the next one serves a queued batch first.
    readmit_turn: bool,
    /// Per index: committed batches in a row it did not answer before commit.
    silent: BTreeMap<u8, u32>,
    /// A complaint just rejected this held package (it may be in the offer).
    just_rejected: Option<Digest>,
    /// Offers of the last `nack_grace` (batch number, `D_b`, when a first offer reached q or a
    /// re-admission offer ended): a signed answer to one within `nack_grace` of that clears its
    /// warden's silent count, so a recovered warden is waited for again.
    recent: std::collections::VecDeque<(u32, Digest, Instant)>,
    /// The next re-admission step serves the alone queue first (the two alternate).
    solo_turn: bool,
    /// The accepted organizer close, if any: when (unix ms) and its signature.
    close_request: Option<(i64, SignedClose)>,
    /// The election's lattice matrix, expanded at the first partial.
    matrix: Option<Arc<Matrix>>,
    /// `Tallying`: the hub's counted-set digest and commitment sums, built at the verified
    /// freeze or at the first partial.
    sums: Option<(Digest, Arc<CommitmentSums>)>,
    /// A verified election's freeze is stored.
    freeze_stored: bool,
    /// The counted set computed at the freeze, until the commitment sums use it.
    counted: Option<Arc<Vec<LoggedPackage>>>,
    /// The commitment sums of every logged package, as last committed; `None` until loaded, and
    /// after a failed commit, whose outcome only the store knows.
    running: Option<CommitmentSums>,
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
                        .and_then(|f| Ok((f, store::close_request(c, &eid)?)));
                    (e, more)
                }))
            })
            .await?
        else {
            return Ok(None);
        };
        let (flags, close_request) = flags?;
        if e.state.is_terminal() {
            return Ok(None);
        }
        if e.params.verified() && app.config.validator.is_none() {
            tracing::error!(election = %hex32(&eid), "verified election, but this hub has no ballot validator: every ballot will be refused");
        }
        if e.params.verified() && app.config.complaint_verifier.is_none() {
            tracing::error!(election = %hex32(&eid), "verified election, but this hub has no complaint verifier: no Ready with a complaint will be accepted");
        }
        Ok(Some(Worker {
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
            close_pending: close_request.is_some() && e.state == ElectionState::Ready,
            close_waiters: Vec::new(),
            batches,
            cmds,
            close_ctx: None,
            last_heard: BTreeMap::new(),
            last_seen: BTreeMap::new(),
            banned: flags.iter().filter(|(_, f)| f.1).map(|(i, _)| *i).collect(),
            started_at: now_ms(),
            progress: BTreeMap::new(),
            progress_issued: BTreeMap::new(),
            tally_deadline_at: e.tally_deadline_at,
            readmit_due: true,
            strikes: flags.iter().map(|(i, f)| (*i, f.0)).collect(),
            backoff: Default::default(),
            readmit_queue: Default::default(),
            solo_queue: Default::default(),
            readmit_turn: false,
            silent: BTreeMap::new(),
            just_rejected: None,
            recent: Default::default(),
            solo_turn: false,
            close_request,
            matrix: None,
            sums: None,
            freeze_stored: false,
            counted: None,
            running: None,
        }))
    }

    async fn run(&mut self) {
        while !self.state.is_terminal() {
            let step = tokio::select! {
                biased;
                _ = self.app.dead.wait() => Err(Stop),
                cmd = self.cmds.recv() => match cmd {
                    Some(c) => self.handle(c).await,
                    None => Err(Stop),
                },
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
        while let Ok(cmd) = self.batches.try_recv() {
            if let ElectionCmd::SubmitBatch { reply, .. } = cmd {
                let _ = reply.send(Err(api_error(ErrorCode::NotOpen, "election is terminal")));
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
            ElectionCmd::Close { sig, reply } => self.on_close(sig, reply).await?,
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
                .map(|_| key)
        })
        .await;
        let key = match checked {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => return Ok(werr(ErrorCode::InvalidParams, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let (eid, nu, digest) = (self.eid, usize::from(self.params.nu), self.params_digest);
        let r = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                store::store_key(&tx, &eid, &key)?;
                let keys = store::keys(&tx, &eid)?;
                let ready = if keys.len() == nu {
                    let ksd = key_set_digest(&digest, &keys);
                    let genesis = wardens_protocol::batch::log_head_genesis(&eid, &digest, &ksd);
                    store::set_ready(&tx, &eid, &ksd, &genesis)?;
                    true
                } else {
                    false
                };
                tx.commit()?;
                Ok(ready)
            })
            .await;
        match r {
            Ok(true) => {
                tracing::info!(election = %self.eid_hex(), "key ceremony complete: Ready");
                self.state = ElectionState::Ready;
                Ok(HubToWarden::Ok)
            }
            Ok(false) => Ok(HubToWarden::Ok),
            Err(e) => {
                self.db_failed("store key", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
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
        self.readmit_turn = false;
        self.submit_inner(batch, reply, false).await.map(drop)
    }

    /// Offers `batch` until it commits, times out, or is emptied by NACKs; NACKed packages are
    /// taken out (SPEC.md "Admission-time complaints"). Returns the packages of a re-admission
    /// batch NACKed again, which stay held and are offered alone.
    async fn submit_inner(
        &mut self,
        mut batch: AdmittedBatch,
        reply: oneshot::Sender<Result<BatchCommittedResponse, ApiError>>,
        readmission: bool,
    ) -> Result<Vec<Digest>, Stop> {
        let eid = self.eid;
        let digests = batch.digests.clone();
        let voter_nonces: Vec<_> = batch
            .voter_ids
            .iter()
            .copied()
            .zip(batch.nonces.iter().copied())
            .collect();
        let verified = self.params.verified() && !readmission;
        let (voters, max_rejected, cap) = (
            batch.voter_ids.clone(),
            self.app.config.max_rejected_per_voter,
            self.params.voter_cap(),
        );
        let cast_ats: Vec<u64> = batch
            .envelopes
            .iter()
            .map(|e| header_cast_at(&e.package).unwrap_or(0))
            .collect();
        let held_bound = verified.then(|| {
            let c = &self.app.config;
            (
                c.max_quarantine.saturating_add(c.max_parked),
                c.max_held_bytes,
            )
        });
        let pre = self
            .app
            .db
            .read(move |c| {
                // SPEC.md "Admission-time complaints": parked packages pass every hold cap, so
                // what the quarantine retains is bounded here, before anything is offered.
                if let Some((count, bytes)) = held_bound {
                    let (n, b) = store::held_retained(c, &eid)?;
                    if n >= count as u64 || b >= bytes {
                        return Ok(Err(()));
                    }
                }
                let mut dups = store::digest_or_nonce_in_log(c, &eid, &digests, &voter_nonces)?;
                // Nor is a package reusing the nonce of one ever quarantined (SPEC.md "Seed and
                // malformed claims").
                for (pos, (d, (v, n))) in digests.iter().zip(&voter_nonces).enumerate() {
                    let p = u32::try_from(pos).unwrap_or(u32::MAX);
                    if !dups.iter().any(|(q, _)| *q == p)
                        && store::nonce_in_quarantine(c, &eid, v, n, d)?
                    {
                        dups.push((p, AdmissionError::ReusedNonce));
                    }
                }
                // A package ever quarantined is not submitted again (re-admission is the hub's).
                if verified {
                    for (pos, d) in digests.iter().enumerate() {
                        let p = u32::try_from(pos).unwrap_or(u32::MAX);
                        if dups.iter().any(|(q, _)| *q == p) {
                            continue;
                        }
                        if store::in_quarantine(c, &eid, d)? {
                            dups.push((p, AdmissionError::DuplicatePackage));
                        } else if let Some(v) = voters.get(pos)
                            && store::rejected_count(c, &eid, v)? >= max_rejected
                        {
                            dups.push((p, AdmissionError::TooManyRejected));
                        }
                    }
                }
                // SPEC.md "Ballot order": no package its voter's logged or held ones outrank.
                // Re-admission offers held packages, which no logged package outranks.
                if !readmission {
                    for r in store::cast_at_refusals(c, &eid, &voters, &cast_ats)? {
                        if !dups.iter().any(|(q, _)| *q == r.0) {
                            dups.push(r);
                        }
                    }
                }
                // The voter cap, here only: this worker offers one batch at a time, so the log
                // and the held packages it counts cannot change under it.
                dups.sort_by_key(|(p, _)| *p);
                if dups.is_empty() {
                    dups = store::cap_refusals(c, &eid, &voters, cap)?;
                }
                let head = store::log_len_and_head(c, &eid)?;
                Ok(Ok((dups, head)))
            })
            .await;
        let (n, prev_head) = match pre {
            Ok(Err(())) => {
                let _ = reply.send(Err(api_error(
                    ErrorCode::Busy,
                    "the quarantine retains its bound of held packages",
                )));
                return Ok(Vec::new());
            }
            Ok(Ok((dups, _))) if !dups.is_empty() => {
                let _ = reply.send(Err(batch_rejected(dups)));
                return Ok(Vec::new());
            }
            Ok(Ok((_, head))) => head,
            Err(e) => {
                self.db_failed("batch pre-check", &e)?;
                let _ = reply.send(Err(ApiError::from(&e)));
                return Ok(Vec::new());
            }
        };
        #[cfg(feature = "test-hooks")]
        if self.app.config.replay_logged && n > 0 {
            let nu = self.params.nu;
            let r = self
                .app
                .db
                .read(move |c| {
                    let Some((_, envelopes)) = store::batch(c, &eid, 0)? else {
                        return Ok(None);
                    };
                    let Some(env) = envelopes.into_iter().next() else {
                        return Ok(None);
                    };
                    let d = wardens_protocol::package::pkg_digest(&env.package);
                    Ok(Some((env, d, store::package_cts(c, &eid, &d, nu)?)))
                })
                .await;
            if let Ok(Some((env, d, cts))) = r {
                let field = |at: usize| -> [u8; 32] {
                    let b = env.package.get(at..at + 32).unwrap_or_default();
                    b.try_into().unwrap_or([0; 32])
                };
                let (vid, nonce) = (field(33), field(65));
                batch.push(env, d, vid, nonce, cts);
            }
        }
        #[cfg(feature = "test-hooks")]
        if self.app.config.alter_offered_cd
            && let (Some(e), Some(d)) = (batch.envelopes.first_mut(), batch.digests.first_mut())
            && let Some(b) = e.package.get_mut(wardens_protocol::package::HEADER_LEN)
        {
            *b ^= 1;
            *d = wardens_protocol::package::pkg_digest(&e.package);
        }
        let submitted = batch.digests.clone();
        let mut removed: Vec<(Digest, Fate)> = Vec::new();
        let mut spent = std::collections::BTreeSet::new();
        loop {
            let Ok(k) = u32::try_from(batch.len()) else {
                let _ = reply.send(Err(api_error(
                    ErrorCode::BatchTooLarge,
                    "too many packages",
                )));
                return Ok(Vec::new());
            };
            if k == 0 {
                let errors = removed
                    .iter()
                    .filter_map(|(d, f)| {
                        let pos = u32::try_from(submitted.iter().position(|x| x == d)?).ok()?;
                        let e = match f {
                            Fate::Refused => AdmissionError::QuarantineFull,
                            _ => AdmissionError::Quarantined,
                        };
                        Some((pos, e))
                    })
                    .collect();
                let _ = reply.send(Err(batch_rejected(errors)));
                return Ok(isolated(&removed));
            }
            let d_b = batch_digest(&self.eid, &batch.digests);
            // The offer owns the envelopes and ciphertexts while they are split per member and
            // encoded off the executor (up to 48 MiB); they move back, and the encoding is kept
            // for members that reconnect.
            let offer = HubToWarden::CustodyOffer {
                election_id: self.eid,
                batch_no: n,
                prev_head,
                d_b,
                envelopes: std::mem::take(&mut batch.envelopes),
                cts: Vec::new(),
            };
            let (nu, batch_cts) = (self.params.nu, std::mem::take(&mut batch.cts));
            #[cfg(feature = "test-hooks")]
            let alter = self.app.config.alter_offered_ct;
            let Ok((offer, batch_cts, push)) = tokio::task::spawn_blocking(move || {
                #[allow(unused_mut)]
                let mut cts = own_cts(nu, &batch_cts);
                #[cfg(feature = "test-hooks")]
                if alter {
                    cts.iter_mut()
                        .for_each(|own| crate::hooks::flip_first(own.iter_mut()));
                }
                let push = EncodedOffer::new(&offer, &cts);
                (offer, batch_cts, push)
            })
            .await
            else {
                let _ = reply.send(Err(api_error(ErrorCode::Internal, "offer encoding failed")));
                return Ok(Vec::new());
            };
            batch.cts = batch_cts;
            if let HubToWarden::CustodyOffer { envelopes, .. } = offer {
                batch.envelopes = envelopes;
            }
            if let Some(push) = &push {
                for (i, m) in (1..=self.params.nu).zip(&self.params.committee) {
                    self.app.sessions.push_offer(m, push, i);
                }
            }
            let t = self.app.config.timeouts;
            self.inflight = Some(InFlight {
                batch_no: n,
                prev_head,
                d_b,
                k,
                batch: Arc::new(batch),
                acks: BTreeMap::new(),
                nacked: Default::default(),
                spent: std::mem::take(&mut spent),
                readmission,
                parked: BTreeMap::new(),
                offer: push,
                // An alone re-admission offer waits at most nack_grace
                // (SPEC.md "Admission-time complaints").
                deadline: Instant::now()
                    + if readmission && k == 1 {
                        t.ack_timeout.min(t.nack_grace)
                    } else {
                        t.ack_timeout
                    },
            });
            crash_point!(self, AfterCustodyOffer);

            let end = self.await_quorum().await?;
            if readmission {
                self.note_offer(n, d_b, Instant::now());
            }
            match end {
                BatchEnd::Quorum => {
                    if let Some(inf) = self.inflight.take() {
                        let pick = |f: Fate| removed.iter().filter(move |r| r.1 == f).map(|r| r.0);
                        let held = pick(Fate::Held).chain(pick(Fate::Parked)).collect();
                        let refused = pick(Fate::Refused).collect();
                        self.commit(inf, reply, held, refused, &submitted).await?;
                    } else {
                        let _ = reply.send(Err(api_error(ErrorCode::Internal, "batch lost")));
                    }
                    return Ok(isolated(&removed));
                }
                BatchEnd::Removed(out) => {
                    let Some(inf) = self.inflight.take() else {
                        let _ = reply.send(Err(api_error(ErrorCode::Internal, "batch lost")));
                        return Ok(isolated(&removed));
                    };
                    spent = inf.spent;
                    let mut b = Arc::try_unwrap(inf.batch).unwrap_or_else(|a| (*a).clone());
                    self.park(&b, &inf.parked, &out).await?;
                    let gone: Vec<Digest> = out.iter().map(|r| r.0).collect();
                    b.retain(|d| !gone.contains(d));
                    tracing::info!(election = %self.eid_hex(), batch_no = n, removed = gone.len(), "NACKed packages taken out; offering the rest");
                    removed.extend(out);
                    batch = b;
                }
                end @ (BatchEnd::Timeout | BatchEnd::NoQuorum) => {
                    self.inflight = None;
                    tracing::warn!(election = %self.eid_hex(), batch_no = n, no_quorum = matches!(end, BatchEnd::NoQuorum), "insufficient custody");
                    let _ = reply.send(Err(api_error(
                        ErrorCode::InsufficientCustody,
                        "fewer than quorum_q custody acks before ack_timeout",
                    )));
                    return Ok(isolated(&removed));
                }
                BatchEnd::Failed => {
                    self.inflight = None;
                    let _ =
                        reply.send(Err(api_error(ErrorCode::Internal, "ack processing failed")));
                    return Ok(isolated(&removed));
                }
            }
        }
    }

    /// Holds the parked packages of `out` (SPEC.md "Admission-time complaints"), due at once and
    /// offered alone.
    async fn park(
        &mut self,
        batch: &AdmittedBatch,
        parked: &BTreeMap<Digest, i64>,
        out: &[(Digest, Fate)],
    ) -> Step {
        let rows: Vec<(store::Held, i64)> = out
            .iter()
            .filter(|r| r.1 == Fate::Parked)
            .filter_map(|(d, _)| {
                let pos = batch.digests.iter().position(|x| x == d)?;
                let held = store::Held {
                    digest: *d,
                    voter_id: *batch.voter_ids.get(pos)?,
                    nonce: *batch.nonces.get(pos)?,
                    envelope: batch.envelopes.get(pos)?.clone(),
                    cts: batch.cts.get(pos)?.clone(),
                };
                Some((held, parked.get(d).copied().unwrap_or(0)))
            })
            .collect();
        if rows.is_empty() {
            return Ok(());
        }
        let (eid, due) = (self.eid, now_ms().saturating_sub(self.quarantine_ms()));
        let digests: Vec<Digest> = rows.iter().map(|r| r.0.digest).collect();
        let r = self
            .app
            .db
            .write(move |c| {
                let mut cancelled = Vec::new();
                for (h, bits) in &rows {
                    let q = store::QuarantineIn {
                        digest: h.digest,
                        voter_id: h.voter_id,
                        nonce: h.nonce,
                        envelope: &h.envelope,
                        cts: &h.cts,
                    };
                    cancelled.extend(store::park(c, &eid, &q, *bits, due)?);
                }
                Ok(cancelled)
            })
            .await;
        match r {
            Ok(cancelled) => {
                self.push_resolved(cancelled);
                for d in digests {
                    self.backoff.insert(d, (0, 0, true));
                    self.solo_queue.push_back(d);
                }
                Ok(())
            }
            Err(e) => self.db_failed("park packages", &e),
        }
    }

    fn quarantine_ms(&self) -> i64 {
        ms(self.app.config.timeouts.quarantine_timeout)
    }

    /// After every command of the run loop, once no batch is in flight: on a tick, queue the
    /// held packages due for re-admission; offer one window or one package of that queue,
    /// time-shared with queued batches; run a pending close once no package is held.
    async fn after_step(&mut self) -> Step {
        if self.state != ElectionState::Ready || self.inflight.is_some() {
            return Ok(());
        }
        if self.params.verified() {
            if self.readmit_due {
                self.readmit_due = false;
                self.queue_due().await?;
            }
            let queued = !self.readmit_queue.is_empty() || !self.solo_queue.is_empty();
            if queued && (self.batches.is_empty() || !self.readmit_turn) {
                self.readmit_turn = true;
                self.readmit_step().await?;
            }
        }
        if !self.close_pending || self.state != ElectionState::Ready {
            return Ok(());
        }
        if self.params.verified() {
            let eid = self.eid;
            let held = match self.app.db.read(move |c| store::any_held(c, &eid)).await {
                Ok(h) => h,
                Err(e) => return self.db_failed("count held packages", &e),
            };
            let end_ms = i64::try_from(self.params.end.saturating_mul(1000)).unwrap_or(i64::MAX);
            let from = self
                .close_request
                .as_ref()
                .map_or(end_ms, |(r, _)| (*r).min(end_ms));
            let bound = drain_bound(from, self.app.config.timeouts.tally_deadline);
            if held && now_ms() < bound {
                // Answered now; the close runs from a later tick.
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

    /// Queues the packages held for `quarantine_timeout` whose backoff has passed and that are
    /// not queued yet.
    async fn queue_due(&mut self) -> Step {
        let (eid, now, timeout) = (self.eid, now_ms(), self.quarantine_ms());
        let held = match self
            .app
            .db
            .read(move |c| store::held_since(c, &eid, now.saturating_sub(timeout)))
            .await
        {
            Ok(h) => h,
            Err(e) => return self.db_failed("load held packages", &e),
        };
        let live: std::collections::HashSet<Digest> = held.iter().copied().collect();
        self.backoff.retain(|d, _| live.contains(d));
        let queued: std::collections::HashSet<Digest> = self
            .readmit_queue
            .iter()
            .chain(&self.solo_queue)
            .copied()
            .collect();
        for d in held.into_iter().filter(|d| !queued.contains(d)) {
            match self.backoff.get(&d) {
                Some((_, next, _)) if *next > now => {}
                Some((_, _, true)) => self.solo_queue.push_back(d),
                _ => self.readmit_queue.push_back(d),
            }
        }
        Ok(())
    }

    /// One re-admission offer, from the alone queue and the window queue in turn, so neither
    /// starves the other. Packages not logged back off (SPEC.md "Admission-time complaints").
    async fn readmit_step(&mut self) -> Step {
        self.solo_turn = !self.solo_turn;
        if self.solo_turn {
            if !self.readmit_alone().await? {
                self.readmit_window().await?;
            }
        } else if !self.readmit_window().await? {
            self.readmit_alone().await?;
        }
        Ok(())
    }

    /// Offers the next held package of the alone queue; false if none was left.
    async fn readmit_alone(&mut self) -> Result<bool, Stop> {
        let (eid, nu) = (self.eid, self.params.nu);
        while let Some(d) = self.solo_queue.pop_front() {
            let one = match self
                .app
                .db
                .read(move |c| store::load_held(c, &eid, &[d], usize::MAX, nu))
                .await
            {
                Ok(h) => h,
                Err(e) => return self.db_failed("load held package", &e).map(|()| false),
            };
            if !one.is_empty() {
                self.offer_held(one, true).await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Offers the next window of the queue, cut by count and bytes; false if none was left.
    async fn readmit_window(&mut self) -> Result<bool, Stop> {
        let (eid, nu, max) = (
            self.eid,
            self.params.nu,
            (self.app.config.max_batch as usize).max(1),
        );
        while !self.readmit_queue.is_empty() {
            let window: Vec<Digest> = self.readmit_queue.iter().take(max).copied().collect();
            let w2 = window.clone();
            let held = match self
                .app
                .db
                .read(move |c| {
                    store::load_held(c, &eid, &w2, wardens_protocol::wire::MAX_BATCH_BYTES, nu)
                })
                .await
            {
                Ok(h) => h,
                Err(e) => return self.db_failed("load held packages", &e).map(|()| false),
            };
            // Everything up to the last loaded digest leaves the queue (gone ones included).
            let upto = held
                .last()
                .and_then(|l| window.iter().position(|d| *d == l.digest))
                .map_or(window.len(), |p| p + 1);
            self.readmit_queue.drain(..upto);
            if !held.is_empty() {
                tracing::info!(election = %self.eid_hex(), count = held.len(), "re-admitting quarantined packages without a valid complaint");
                self.offer_held(held, false).await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// One re-admission offer of held packages, marked offered first. Packages not logged
    /// back off, doubling from `quarantine_timeout` up to 16 times it; the isolated ones are
    /// offered alone from then on.
    async fn offer_held(&mut self, held: Vec<store::Held>, alone: bool) -> Step {
        let eid = self.eid;
        let digests: Vec<Digest> = held.iter().map(|h| h.digest).collect();
        let d2 = digests.clone();
        if let Err(e) = self
            .app
            .db
            .write(move |c| store::mark_offered(c, &eid, &d2))
            .await
        {
            return self.db_failed("mark offered", &e);
        }
        let mut batch = AdmittedBatch::with_capacity(held.len());
        for h in held {
            batch.push(h.envelope, h.digest, h.voter_id, h.nonce, h.cts);
        }
        let (tx, rx) = oneshot::channel();
        let isolated = self.submit_inner(batch, tx, true).await?;
        let logged = matches!(rx.await, Ok(Ok(_)));
        let (now, base) = (now_ms(), self.quarantine_ms());
        for d in &digests {
            if isolated.contains(d) {
                self.backoff.insert(*d, (0, 0, true));
                self.solo_queue.push_back(*d);
            } else if logged {
                self.backoff.remove(d);
            } else {
                let e = self.backoff.entry(*d).or_insert((0, 0, alone));
                e.0 = e.0.saturating_add(1);
                e.1 = now.saturating_add(base.saturating_mul(1 << (e.0 - 1).min(4)));
                e.2 |= alone;
            }
        }
        if !logged {
            tracing::warn!(election = %self.eid_hex(), count = digests.len() - isolated.len(), "re-admission offer not logged; packages stay held and back off");
        }
        Ok(())
    }

    /// True while the offer in flight can still reach q acks: members that acked, plus those
    /// that have not NACKed it and are connected or away for less than `reconnect_grace` (a
    /// reconnect gets the offer again). Ticks re-check it, so an offer ends soon after the grace.
    fn quorum_possible(&self, inf: &InFlight) -> bool {
        let grace = self.app.config.timeouts.reconnect_grace;
        let silent_max = self.app.config.silent_batches;
        // A re-admission offer does not wait for a member flagged silent.
        let mute = |i: u8| inf.readmission && self.silent.get(&i).is_some_and(|n| *n >= silent_max);
        let possible = self
            .params
            .committee
            .iter()
            .enumerate()
            .filter(|(pos, m)| {
                let i = u8::try_from(pos + 1).unwrap_or(0);
                inf.acks.contains_key(&i)
                    || (!inf.nacked.contains(&i)
                        && !mute(i)
                        && self.app.sessions.connected_within(m, grace))
            })
            .count();
        possible >= usize::from(self.params.quorum_q)
    }

    /// An offer that cannot reach q: its parked packages come out (alone in a re-admission
    /// window), or it ends.
    fn no_quorum(&self) -> BatchEnd {
        let parked: Vec<(Digest, Fate)> = self.inflight.as_ref().map_or(Vec::new(), |inf| {
            let fate = if inf.readmission {
                Fate::Isolated
            } else {
                Fate::Parked
            };
            if inf.readmission && inf.batch.digests.len() < 2 {
                return Vec::new();
            }
            inf.parked
                .keys()
                .filter(|d| inf.batch.digests.contains(d))
                .map(|d| (*d, fate))
                .collect()
        });
        if parked.is_empty() {
            BatchEnd::NoQuorum
        } else {
            BatchEnd::Removed(parked)
        }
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
    /// quorum of a first offer waits `nack_grace` for members that still answer
    /// (SPEC.md "Admission-time complaints").
    async fn await_quorum(&mut self) -> Result<BatchEnd, Stop> {
        let mut quorum_at: Option<Instant> = None;
        self.just_rejected = None;
        let silent_max = self.app.config.silent_batches;
        let grace = match self.inflight.as_ref() {
            Some(inf) if inf.readmission => std::time::Duration::ZERO,
            _ => self.app.config.timeouts.nack_grace,
        };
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
                    // A re-admission offer has no grace: its commit says nothing of silence.
                    if let Some((n, d)) = self
                        .inflight
                        .as_ref()
                        .filter(|i| !i.readmission)
                        .map(|i| (i.batch_no, i.d_b))
                    {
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
                    Some(ElectionCmd::Close { sig, reply }) => {
                        if self.state == ElectionState::Ready && now_secs() >= self.params.start {
                            self.accept_close(sig, reply).await?;
                        } else {
                            self.on_close(sig, reply).await?;
                        }
                    }
                    Some(ElectionCmd::Tick) => {
                        if self.state == ElectionState::Ready && now_secs() >= self.params.end {
                            self.close_pending = true;
                        }
                        self.readmit_due = true;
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
    /// ack it. One NACK per warden and batch acts, none of a warden whose NACKs are ignored.
    /// Returns the packages taken out, or `None`.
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
        // An honest NACK lists distinct packages of its offer; an earlier offer of this batch
        // held at most `max_batch`. Refused before its signature is checked.
        let most = if current {
            inf.batch.digests.len()
        } else {
            self.app.config.max_batch as usize
        };
        if nack.bad.len() > most {
            tracing::warn!(election = %self.eid_hex(), index = nack.index, listed = nack.bad.len(), "custody NACK lists more packages than its offer; ignored");
            return Ok(None);
        }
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
        let positions: std::collections::HashMap<&Digest, usize> = batch
            .digests
            .iter()
            .enumerate()
            .map(|(p, d)| (d, p))
            .collect();
        if ignored || !inf.spent.insert(index) {
            // Holds nothing; taken out only if the offer can no longer reach q.
            for d in nack.bad.iter().filter(|d| positions.contains_key(d)) {
                *inf.parked.entry(*d).or_insert(0) |= store::bit(index);
            }
            return Ok(None);
        }
        let listed: Vec<usize> = nack
            .bad
            .iter()
            .filter_map(|d| positions.get(d).copied())
            .collect();
        drop(positions);
        if inf.readmission {
            // Already held: taken out to be offered alone, unless it is alone already.
            if batch.digests.len() < 2 || listed.is_empty() {
                return Ok(None);
            }
            return Ok(Some(
                listed
                    .iter()
                    .filter_map(|p| batch.digests.get(*p).map(|d| (*d, Fate::Isolated)))
                    .collect(),
            ));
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
                let (mut out, mut cancelled, mut capped) = (Vec::new(), Vec::new(), Vec::new());
                for pos in listed {
                    let (Some(d), Some(envelope), Some(voter_id), Some(nonce), Some(cts)) = (
                        batch.digests.get(pos),
                        batch.envelopes.get(pos),
                        batch.voter_ids.get(pos),
                        batch.nonces.get(pos),
                        batch.cts.get(pos),
                    ) else {
                        continue;
                    };
                    let q = store::QuarantineIn {
                        digest: *d,
                        voter_id: *voter_id,
                        nonce: *nonce,
                        envelope,
                        cts,
                    };
                    match store::hold(c, &eid, &q, index, now, max, per_warden)? {
                        store::Hold::Held { cancelled: c } => {
                            out.push((*d, Fate::Held));
                            cancelled.extend(c);
                        }
                        store::Hold::Full => out.push((*d, Fate::Refused)),
                        store::Hold::WardenCap => capped.push(*d),
                    }
                }
                Ok((out, cancelled, capped))
            })
            .await;
        match r {
            Ok((out, cancelled, capped)) => {
                self.push_resolved(cancelled);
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

    /// Tells the committee that these packages left quarantine without being logged.
    fn push_resolved(&self, digests: Vec<Digest>) {
        if !digests.is_empty() {
            self.push_committee(&HubToWarden::QuarantineResolved {
                election_id: self.eid,
                digests,
            });
        }
    }

    /// The running commitment sums with `batch`'s packages added, for its commit to store
    /// (SPEC.md "Commitment sums"); loaded from the store the first time.
    async fn running_with(
        &mut self,
        batch: Arc<AdmittedBatch>,
    ) -> Result<CommitmentSums, HubError> {
        let base = match &self.running {
            Some(s) => s.clone(),
            None => {
                let params = self.params.clone();
                self.app
                    .db
                    .query(move |c| store::running_sums(c, &params))
                    .await?
            }
        };
        let params = self.params.clone();
        tokio::task::spawn_blocking(move || {
            let mut sums = base;
            for env in &batch.envelopes {
                let pkg = wardens_protocol::package::parse_package(&params, &env.package)
                    .map_err(|_| HubStoreError::Corrupt("admitted package"))?;
                sums.add(&pkg)
                    .map_err(|_| HubStoreError::Corrupt("admitted package"))?;
            }
            Ok::<_, HubStoreError>(sums)
        })
        .await
        .map_err(|e| HubError::Join(e.to_string()))?
        .map_err(HubError::from)
    }

    async fn commit(
        &mut self,
        inf: InFlight,
        reply: oneshot::Sender<Result<BatchCommittedResponse, ApiError>>,
        quarantined: Vec<Digest>,
        refused: Vec<Digest>,
        submitted: &[Digest],
    ) -> Step {
        let cert = CustodyCertificate {
            election_id: self.eid,
            batch_no: inf.batch_no,
            prev_head: inf.prev_head,
            d_b: inf.d_b,
            k: inf.k,
            acks: inf.acks.values().cloned().collect(),
        };
        let log_head = log_head_next(&inf.prev_head, inf.batch_no, &inf.d_b);
        let (eid, now, cap) = (self.eid, now_ms(), self.params.voter_cap());
        let (batch_no, d_b) = (inf.batch_no, inf.d_b);
        let c2 = cert.clone();
        let r = match self.running_with(inf.batch.clone()).await {
            Ok(running) => {
                let sums = running.encode();
                self.app
                    .db
                    .write(move |c| {
                        let dropped =
                            store::commit_batch(c, &eid, &inf, &c2, &log_head, now, cap, &sums)?;
                        Ok((dropped, store::warden_flags(c, &eid)?))
                    })
                    .await
                    .map(|r| (r, running))
            }
            Err(e) => Err(e),
        };
        if r.is_err() {
            self.running = None;
        }
        match r {
            Ok(((dropped, flags), running)) => {
                self.running = Some(running);
                self.strikes = flags.into_iter().map(|(i, f)| (i, f.0)).collect();
                tracing::info!(election = %self.eid_hex(), batch_no, k = cert.k, "batch committed");
                let _ = reply.send(Ok(BatchCommittedResponse {
                    certificate: cert,
                    log_head,
                    quarantined,
                    refused,
                    already_logged: Vec::new(),
                }));
                self.push_committee(&HubToWarden::BatchCommitted {
                    election_id: self.eid,
                    batch_no,
                    d_b,
                    log_head,
                });
                self.push_resolved(dropped);
            }
            Err(HubError::Store(HubStoreError::InvalidState(_))) => {
                let _ = reply.send(Err(api_error(ErrorCode::NotOpen, "election is not open")));
            }
            // Unreachable while `cast_at_refusals` holds (one batch in flight per election).
            Err(HubError::Store(HubStoreError::CastAtBehind { digest, min })) => {
                tracing::error!(election = %self.eid_hex(), "package cast before its voter's logged one at commit");
                let pos = submitted.iter().position(|x| *x == digest).unwrap_or(0);
                let pos = u32::try_from(pos).unwrap_or(u32::MAX);
                let _ = reply.send(Err(batch_rejected(vec![(
                    pos,
                    AdmissionError::CastAtBehind { min },
                )])));
            }
            // Unreachable while `cap_refusals` holds (one batch in flight per election).
            Err(HubError::Store(HubStoreError::VoterCap(d))) => {
                tracing::error!(election = %self.eid_hex(), "voter cap reached at commit");
                let pos = submitted.iter().position(|x| *x == d).unwrap_or(0);
                let pos = u32::try_from(pos).unwrap_or(u32::MAX);
                let _ = reply.send(Err(batch_rejected(vec![(
                    pos,
                    AdmissionError::VoterCapReached,
                )])));
            }
            Err(e) => {
                self.db_failed("commit batch", &e)?;
                let _ = reply.send(Err(ApiError::from(&e)));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ close and freeze

    async fn on_close(
        &mut self,
        sig: SignedClose,
        reply: oneshot::Sender<Result<ElectionState, ApiError>>,
    ) -> Step {
        match self.state {
            // Run by `after_step`, once nothing is in flight.
            ElectionState::Ready if now_secs() >= self.params.start => {
                self.accept_close(sig, reply).await?;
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
        sig: SignedClose,
        reply: oneshot::Sender<Result<ElectionState, ApiError>>,
    ) -> Step {
        let (eid, now, s) = (self.eid, now_ms(), sig.clone());
        if let Err(e) = self
            .app
            .db
            .write(move |c| store::request_close(c, &eid, now, &s))
            .await
        {
            self.db_failed("store close request", &e)?;
        }
        self.close_request.get_or_insert((now, sig));
        self.close_pending = true;
        self.close_waiters.push(reply);
        Ok(())
    }

    /// The organizer's close signature that `TallyStart` carries, if the organizer closed.
    fn close_sig(&self) -> Option<SignedClose> {
        self.close_request.as_ref().map(|(_, sig)| sig.clone())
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
        self.push_committee(&HubToWarden::TallyStart {
            manifest,
            close_sig: self.close_sig(),
        });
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

    /// [`Self::precheck`] of a Ready. It marks nobody heard from: only a Ready stored as new does,
    /// so an unsigned or repeated one keeps no member waited for (SPEC.md "Freeze certificate").
    fn ready_precheck(&mut self, from: &WardenId, index: u8) -> Option<HubToWarden> {
        self.precheck(from, index, false, None)
    }

    /// Checks shared by Ready, complaint and progress: state, signer position, verified mode, not
    /// refused earlier. `voting`: also while voting (complaints); `heard`: a sign of life
    /// (`Some(true)` also for the silence rule), `None` when the caller marks it after its checks.
    fn precheck(
        &mut self,
        from: &WardenId,
        index: u8,
        voting: bool,
        heard: Option<bool>,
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
        if let Some(heard) = heard {
            self.last_seen.insert(index, now);
            if heard {
                self.last_heard.insert(index, now);
            }
        }
        None
    }

    /// The close context, loaded from the store once.
    async fn close_ctx(&mut self) -> Result<Option<Arc<CloseCtx>>, Stop> {
        if let Some(c) = &self.close_ctx {
            return Ok(Some(c.clone()));
        }
        let (eid, params) = (self.eid, self.params.clone());
        let r = self
            .app
            .db
            .read(move |c| {
                let Some(manifest) = store::stored_manifest(c, &eid)? else {
                    return Ok(None);
                };
                let finals = final_digests(&params, &store::logged_packages(c, &eid)?)?;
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
            let r = ready.check(&params, &app.registry.trusted, &cx.manifest, &cx.finals);
            (ready, r)
        })
        .await;
        let ready = match checked {
            Ok((r, Ok(()))) => r,
            Ok((_, Err(why))) => {
                // An unsigned Ready says nothing about the warden; a signed bad list does.
                if matches!(why, ReadyRefusal::SignedInvalid(_)) {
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
            .write(move |c| {
                store::insert_ready(c, &ready, now).map(|(kept, done)| (kept == ready, done))
            })
            .await
        {
            Ok((ours, complete)) => {
                if ours {
                    self.last_seen.insert(index, now);
                    self.last_heard.insert(index, now);
                }
                if complete {
                    self.maybe_freeze_verified().await?;
                }
            }
            Err(e) => {
                self.db_failed("store Ready", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        }
        Ok(HubToWarden::Ok)
    }

    /// A complaint uploaded at any time from voting on, checked off the worker
    /// (`sessions::check_complaint`): stored, it rejects a held package for good and may
    /// complete a stored Ready. One the verifier found invalid refuses its warden from then on.
    async fn on_complaint(
        &mut self,
        from: WardenId,
        index: u8,
        digest: Digest,
        proof: Vec<u8>,
        valid: Result<(), String>,
    ) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.precheck(&from, index, true, Some(true)) {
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
        // The complaint and its effects are one transaction: a crash in between would leave a
        // stored complaint whose resend is answered without them.
        let r = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                if store::ready_flags(&tx, &eid, index)?.is_some_and(|(_, f)| f) {
                    return Ok(Err(werr(ErrorCode::InvalidState, "Ready already frozen")));
                }
                // One complaint per rejected package; none for one that left quarantine.
                let logged = store::package_by_digest(&tx, &eid, &digest)?.is_some();
                if !logged && store::held_package(&tx, &eid, &digest)?.is_none() {
                    return Ok(Err(werr(
                        ErrorCode::InvalidState,
                        "package is neither logged nor held: complaint no longer needed",
                    )));
                }
                let put = store::put_complaint(&tx, &eid, index, &digest, &proof)?;
                let rejected = store::reject_held(&tx, &eid, &digest, index)?;
                // A late proof of a re-admitted package clears that strike
                // (SPEC.md "Admission-time complaints").
                if put == store::Put::New {
                    store::reverse_strike(&tx, &eid, index, &digest)?;
                }
                let flags = store::warden_flags(&tx, &eid)?;
                let ready = store::ready_flags(&tx, &eid, index)?;
                tx.commit()?;
                Ok(Ok((rejected, ready, flags)))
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
                if complete.is_some_and(|(c, _)| c) {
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
    /// close, before the current deadline, later than it, at most `MAX_TALLY_DEADLINE` after the
    /// close or `end`, whichever is first. Wardens keep the seed that long without being told.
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
        let current = self.tally_deadline(closing_at);
        if now_ms() >= current || deadline_ms <= current || deadline_ms > self.retention(closing_at)
        {
            return Ok(Err(api_error(
                ErrorCode::BadRequest,
                "the new deadline must be later than the current one, set before it, within MAX_TALLY_DEADLINE of the close or end",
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
        let d = self.tally_deadline_at.unwrap_or_else(|| {
            closing_at.saturating_add(ms(self.app.config.timeouts.tally_deadline))
        });
        d.min(self.retention(closing_at))
    }

    /// `MAX_TALLY_DEADLINE` after the close or `end`, whichever is first (unix ms): the wardens
    /// keep their seeds at least that long, so no tally deadline runs past it.
    fn retention(&self, closing_at: i64) -> i64 {
        let end_ms = i64::try_from(self.params.end.saturating_mul(1000)).unwrap_or(i64::MAX);
        let max = i64::try_from(MAX_TALLY_DEADLINE.saturating_mul(1000)).unwrap_or(i64::MAX);
        closing_at.min(end_ms).saturating_add(max)
    }

    /// A warden still proving: keeps the freeze waiting for it, up to `ready_deadline`.
    async fn on_progress(&mut self, from: WardenId, p: ReadyProgress) -> HubToWarden {
        if let Some(e) = self.precheck(&from, p.index, false, None) {
            return e;
        }
        // Only the warden's own signed word keeps the freeze waiting (ADV-10).
        let (params, app, p2) = (self.params.clone(), self.app.clone(), p.clone());
        let signed = tokio::task::spawn_blocking(move || p2.verify(&params, &app.registry.trusted));
        if !matches!(signed.await, Ok(Ok(()))) {
            return werr(
                ErrorCode::BadSignature,
                "progress not signed by this warden",
            );
        }
        // A replay is refused (SPEC.md "Freeze certificate"): each progress is newer than the
        // last one taken from its warden, and not older than `progress_stall` plus the clock
        // skew, so one captured before a hub restart soon stops counting too.
        let now = now_ms();
        let skew = i64::try_from(CLOCK_SKEW.saturating_mul(1000)).unwrap_or(i64::MAX);
        let at = i64::try_from(p.issued_at).unwrap_or(i64::MAX);
        let oldest = now
            .saturating_sub(ms(self.app.config.timeouts.progress_stall))
            .saturating_sub(skew);
        let stale = at < oldest
            || at > now.saturating_add(skew)
            || self.progress_issued.get(&p.index).is_some_and(|t| at <= *t);
        if stale {
            return werr(ErrorCode::BadRequest, "stale or replayed progress");
        }
        self.progress_issued.insert(p.index, at);
        self.last_seen.insert(p.index, now);
        // Progress counts only while `remaining` goes down (SPEC.md "Freeze certificate").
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

    /// Verified freeze rule (SPEC.md "Freeze certificate"): every member complete; or a quorum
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
    /// election store the freeze ([`Self::ensure_freeze`]) and push the freeze request instead.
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
        tracing::info!(election = %self.eid_hex(), excluded = set.excluded.len(), "Tallying");
        if verified {
            crash_point!(self, AfterFreezeReadys);
            return self.push_freeze_requests().await;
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

    /// A partial, in both modes: signed over the stored set and the hub's own counted set (in a
    /// verified election also the certificate's), and opening the hub's commitment sums. A
    /// partial that fails the opening is recorded and counts as absent.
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
        let (eid, index, verified) = (self.eid, p.index, self.params.verified());
        let bytes = match wardens_protocol::wire::encode(&p) {
            Ok(b) => b,
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let pre = self
            .app
            .db
            .read(move |c| {
                let cert = if verified {
                    store::freeze_certificate(c, &eid)?
                } else {
                    None
                };
                Ok((
                    store::stored_exclusion_set(c, &eid)?,
                    cert,
                    store::partial_bytes(c, &eid, index)?,
                    store::is_rejected(c, &eid, index)?,
                    store::has_abstain(c, &eid, index)?,
                ))
            })
            .await;
        let (set, cert) = match pre {
            // A re-send of the accepted partial.
            Ok((_, _, Some(stored), _, _)) if stored == bytes => return Ok(HubToWarden::Ok),
            // Two signed partials of one index: a restored or rolled-back warden (SPEC.md
            // "Secrets and backups").
            Ok((_, _, Some(_), _, _)) => {
                tracing::error!(election = %self.eid_hex(), index, "a second, different partial; the first is kept");
                return Ok(werr(
                    ErrorCode::Conflict,
                    "this warden already published another partial",
                ));
            }
            Ok((_, _, _, true, _)) => {
                return Ok(werr(ErrorCode::BadRequest, "partial rejected earlier"));
            }
            Ok((_, _, _, _, true)) => {
                tracing::error!(election = %self.eid_hex(), index, "a partial after this warden's abstain; refused");
                return Ok(werr(ErrorCode::Conflict, "this warden already abstained"));
            }
            Ok((Some(set), cert, ..)) => (set, cert),
            Ok((None, ..)) => return Ok(werr(ErrorCode::InvalidState, "no exclusion set stored")),
            Err(e) => {
                self.db_failed("load tally inputs", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        };
        if set.manifest_head != p.manifest_head || set.exclusion_digest != p.exclusion_digest {
            return Ok(werr(
                ErrorCode::BadRequest,
                "(manifest_head, exclusion_digest) differ from the stored set",
            ));
        }
        let certified = match (verified, cert) {
            (true, Some(c)) => Some(c.freeze),
            (true, None) => return Ok(werr(ErrorCode::InvalidState, "no freeze certificate yet")),
            (false, _) => None,
        };
        let (digest, sums) = match self.commitment_sums().await {
            Ok(s) => s,
            Err(e) => {
                self.db_failed("build commitment sums", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        };
        // Rebuilt after a restart: the sums must be the certified ones too, or the hub would
        // finish an election the light check refuses (SPEC.md "Light receipt check").
        if let Some(f) = &certified
            && (f.counted_set_digest != digest || f.check_sums(&sums).is_err())
        {
            tracing::error!(election = %self.eid_hex(), "counted set or sums differ from the certificate");
            return Ok(werr(
                ErrorCode::Internal,
                "counted set or commitment sums differ from the certificate",
            ));
        }
        let matrix = match self.matrix().await {
            Ok(m) => m,
            Err(e) => return Ok(werr(ErrorCode::Internal, format!("lattice matrix: {e}"))),
        };
        let params = self.params.clone();
        let r = tokio::task::spawn_blocking(move || {
            let r = p.check_aggregate(&params, &matrix, &digest, &sums);
            (p, r)
        })
        .await;
        let p = match r {
            Ok((p, Ok(()))) => p,
            Ok((p, Err(e))) => return self.reject_partial(p, e.to_string()).await,
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let (now, theta) = (now_ms(), usize::from(self.params.theta));
        let res = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                store::insert_partial(&tx, &p, now)?;
                let reached = if store::partials(&tx, &eid)?.len() >= theta {
                    store::set_theta_reached(&tx, &eid, now)?
                } else {
                    None
                };
                tx.commit()?;
                Ok(reached)
            })
            .await;
        match res {
            Ok(reached) => {
                if reached.is_some() {
                    self.theta_reached_at = reached;
                    crash_point!(self, AfterThetaValidPartial);
                }
                // Finished now, not at the next tick, which may come after the deadline.
                self.maybe_finish(now).await?;
                Ok(HubToWarden::Ok)
            }
            Err(HubError::Store(HubStoreError::InvalidState(s))) => {
                Ok(werr(ErrorCode::InvalidState, format!("election is {s:?}")))
            }
            Err(HubError::Store(HubStoreError::Conflict(why))) => {
                Ok(werr(ErrorCode::Conflict, why))
            }
            Err(e) => {
                self.db_failed("store partial", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    /// The election's matrix, expanded once on the blocking pool.
    async fn matrix(&mut self) -> Result<Arc<Matrix>, String> {
        if let Some(m) = &self.matrix {
            return Ok(m.clone());
        }
        let eid = self.eid;
        let m = tokio::task::spawn_blocking(move || Matrix::for_election(&eid))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let m = Arc::new(m);
        self.matrix = Some(m.clone());
        Ok(m)
    }

    /// The counted set of the hub's own log and the frozen `X`, its digest and its commitment
    /// sums: built once per election, from the counted set of the freeze when this worker froze,
    /// as the running sums minus the logged packages outside the counted set.
    async fn commitment_sums(&mut self) -> Result<(Digest, Arc<CommitmentSums>), HubError> {
        if let Some(s) = &self.sums {
            return Ok(s.clone());
        }
        let (eid, params) = (self.eid, self.params.clone());
        let counted = match self.counted.take() {
            Some(c) => c,
            None => Arc::new(
                self.app
                    .db
                    .query(move |c| store::counted(c, &params))
                    .await?,
            ),
        };
        let digest = counted_set_digest(&eid, &counted);
        let params = self.params.clone();
        let sums = self
            .app
            .db
            .query(move |c| store::counted_sums(c, &params, &counted))
            .await?;
        #[cfg(feature = "test-hooks")]
        self.app
            .sums_built
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let built = (digest, Arc::new(sums));
        self.sums = Some(built.clone());
        Ok(built)
    }

    /// Stores a verified election's freeze once, after its Ready messages are frozen: the
    /// counted set of the hub's log and `X`, its Merkle tree and its commitment sums, which
    /// every acking warden checks against its own (SPEC.md "Light receipt check").
    async fn ensure_freeze(&mut self) -> Result<(), HubError> {
        if self.freeze_stored {
            return Ok(());
        }
        let eid = self.eid;
        if self
            .app
            .db
            .read(move |c| store::has_freeze(c, &eid))
            .await?
        {
            self.freeze_stored = true;
            return Ok(());
        }
        let counted = match &self.counted {
            Some(c) => c.clone(),
            None => {
                let params = self.params.clone();
                let c = Arc::new(
                    self.app
                        .db
                        .query(move |c| store::counted(c, &params))
                        .await?,
                );
                self.counted = Some(c.clone());
                c
            }
        };
        let tree =
            tokio::task::spawn_blocking(move || CountedTree::new(counted.iter().map(|p| p.digest)))
                .await
                .map_err(|e| HubError::Join(e.to_string()))?;
        let (digest, sums) = self.commitment_sums().await?;
        if digest != tree.digest(&eid) {
            return Err(HubStoreError::Corrupt("counted set changed during the freeze").into());
        }
        #[cfg(feature = "test-hooks")]
        if self
            .app
            .config
            .freeze_store_failures
            .try_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |n| n.checked_sub(1),
            )
            .is_ok()
        {
            return Err(HubStoreError::Corrupt("injected freeze store failure").into());
        }
        self.app
            .db
            .write(move |c| store::insert_freeze(c, &eid, &tree, &sums))
            .await?;
        self.freeze_stored = true;
        Ok(())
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
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let set = store::stored_exclusion_set(&tx, &eid)?.ok_or(HubStoreError::NotFound)?;
                if set.manifest_head != a.manifest_head
                    || set.exclusion_digest != a.exclusion_digest
                    || (verified && store::freeze_certificate(&tx, &eid)?.is_none())
                {
                    return Ok(false);
                }
                store::insert_abstain(&tx, &a)?;
                tx.commit()?;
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
            Err(HubError::Store(HubStoreError::Conflict(why))) => {
                Ok(werr(ErrorCode::Conflict, why))
            }
            Err(e) => {
                self.db_failed("store abstain", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    // ------------------------------------------------------------ verified tally

    /// Pushes the stored freeze request to every committee member, encoded once off the
    /// executor (each member's own under a test-hooks freeze attack).
    async fn push_freeze_requests(&mut self) -> Step {
        if let Err(e) = self.ensure_freeze().await {
            return self.db_failed("store the freeze", &e);
        }
        #[cfg(feature = "test-hooks")]
        if self.app.config.freeze_attack.is_some() {
            for m in self.params.committee.clone() {
                self.push_freeze_request(&m).await?;
            }
            return Ok(());
        }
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
        let msg = HubToWarden::FreezeRequest { request: req };
        let Ok(Some(push)) = tokio::task::spawn_blocking(move || EncodedPush::new(&msg)).await
        else {
            return Ok(());
        };
        for m in &self.params.committee {
            self.app.sessions.push_encoded(m, &push);
        }
        Ok(())
    }

    /// Pushes the stored freeze request to `member` (in chunks if large); stores the freeze
    /// first after a crash right after the Ready messages were frozen.
    async fn push_freeze_request(&mut self, member: &WardenId) -> Step {
        if let Err(e) = self.ensure_freeze().await {
            return self.db_failed("store the freeze", &e);
        }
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
                let log = match self
                    .app
                    .db
                    .read(move |c| {
                        let log = store::logged_packages(c, &eid)?;
                        let mut bytes = Vec::with_capacity(log.len());
                        store::counted_package_bytes(c, &eid, &log, |b| {
                            bytes.push(b.to_vec());
                            Ok(())
                        })?;
                        Ok(log.into_iter().zip(bytes).collect::<Vec<_>>())
                    })
                    .await
                {
                    Ok(l) => l,
                    Err(e) => return self.db_failed("load log", &e),
                };
                let index = self.params.index_of(member).unwrap_or(0);
                crate::hooks::attack_freeze(attack, &self.params, index, req, &log)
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
    async fn resend_freeze(&mut self, id: &WardenId, index: u8) -> Step {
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
        if let Err(e) = self.ensure_freeze().await {
            self.db_failed("store the freeze", &e)?;
            return Ok(werr(ErrorCode::Internal, e.to_string()));
        }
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

    /// Records a partial whose aggregate failed its check; it counts as absent.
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
        if self.state == ElectionState::Ready {
            self.readmit_due = true;
        }
        // A quorum of partials stored before the deadline (its stamp is written with the theta-th)
        // still finishes after it, as after a restart.
        let deadline = self.tally_deadline(closing_at);
        let quorum_in_time = self.theta_reached_at.is_some_and(|t| t < deadline);
        if matches!(self.state, ElectionState::Closing | ElectionState::Tallying)
            && now >= deadline
            && !quorum_in_time
        {
            return self.fail(FailReason::TallyTimeout).await;
        }
        // A freeze whose store failed after the Ready messages were frozen is stored and pushed
        // from the tick, so connected wardens that never reconnect still get it.
        if self.state == ElectionState::Tallying && self.params.verified() && !self.freeze_stored {
            self.push_freeze_requests().await?;
        }
        if self.state == ElectionState::Tallying {
            self.maybe_finish(now).await?;
        }
        Ok(())
    }

    async fn maybe_finish(&mut self, now: i64) -> Step {
        let eid = self.eid;
        if self.params.verified() {
            match self
                .app
                .db
                .read(move |c| {
                    let cert = store::freeze_certificate(c, &eid)?;
                    Ok(cert.is_some_and(|c| {
                        c.freeze.counted_set_digest == counted_set_digest(&eid, &[])
                    }))
                })
                .await
            {
                Ok(true) => return self.finish_empty().await,
                Ok(false) => {}
                Err(e) => return self.db_failed("load freeze certificate", &e),
            }
        }
        let partials = match self.app.db.read(move |c| store::partials(c, &eid)).await {
            Ok(p) => p,
            Err(e) => return self.db_failed("load partials", &e),
        };
        if partials.len() < usize::from(self.params.theta) {
            return Ok(());
        }
        // In a verified election the ballot proofs put every share on one polynomial and each
        // partial opens its commitment sum, so an extra one to cross-check adds nothing.
        if !self.params.verified() {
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

    /// A verified election whose certified counted set is empty: a zero tally, no partial
    /// needed.
    async fn finish_empty(&mut self) -> Step {
        let eid = self.eid;
        let result = ElectionResult {
            election_id: eid,
            tally: vec![0; usize::from(self.params.num_fields)],
            consistency: Consistency::Consistent,
        };
        match self
            .app
            .db
            .write(move |c| store::finish(c, &eid, &result))
            .await
        {
            Ok(()) => {
                tracing::info!(election = %self.eid_hex(), "Finished: empty counted set");
                self.state = ElectionState::Finished;
                self.push_committee(&HubToWarden::Finished {
                    election_id: self.eid,
                });
                Ok(())
            }
            Err(e) => self.db_failed("finish", &e),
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
                match self.app.db.read(move |c| store::keys(c, &eid)).await {
                    Ok(keys) if !keys.iter().any(|k| k.index == index) => {
                        self.app.sessions.push(
                            &id,
                            HubToWarden::KeyCeremonyRequest {
                                params: (*self.params).clone(),
                                organizer_sig: self.organizer_sig.clone(),
                            },
                        );
                    }
                    Ok(_) => {}
                    Err(e) => self.db_failed("load keys", &e)?,
                }
            }
            ElectionState::Ready => {
                if let Some(push) = self
                    .inflight
                    .as_ref()
                    .filter(|inf| !inf.acks.contains_key(&index))
                    .and_then(|inf| inf.offer.as_ref())
                {
                    self.app.sessions.push_offer(&id, push, index);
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
                            let close_sig = self.close_sig();
                            self.app.sessions.push(
                                &id,
                                HubToWarden::TallyStart {
                                    manifest,
                                    close_sig,
                                },
                            );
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_drain_never_outlives_the_seeds() {
        let max = i64::try_from(MAX_TALLY_DEADLINE * 1000).unwrap();
        assert_eq!(drain_bound(5, Duration::from_secs(60)), 60_005);
        assert_eq!(
            drain_bound(5, Duration::from_secs(MAX_TALLY_DEADLINE + 1)),
            5 + max
        );
        assert_eq!(drain_bound(5, Duration::MAX), 5 + max);
    }
}
