//! One task per non-terminal election; every transition of that election goes through it
//! (D7.0). Every transition is one DB transaction and pushes happen only after the commit.
use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::Instant;
use wardens_protocol::batch::{CustodyAck, CustodyCertificate, batch_digest, log_head_next};
use wardens_protocol::ceremony::{WardenElectionKey, key_set_digest};
use wardens_protocol::complaint::{Ready, ReadyProgress, check_entry};
use wardens_protocol::freeze::{FreezeAck, FreezeCertificate, counted_set_digest};
use wardens_protocol::package::parse_package;
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{
    Abstain, Consistency, ElectionResult, ExclusionReport, FinalManifest, PartialResult,
    final_digests,
};
use wardens_protocol::tally_proof::verify_tally_proof;
use wardens_protocol::wire::MAX_COMPLAINT_PROOF_BYTES;
use wardens_protocol::wire::{ApiError, BatchCommittedResponse, ErrorCode, HubToWarden, hex32};
use wardens_protocol::{Digest, ElectionId, WardenId};

use crate::admission::AdmittedBatch;
use crate::custody::{AckOutcome, InFlight};
use crate::error::{HubError, api_error, batch_rejected};
use crate::sessions::EncodedPush;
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
    Complaint {
        from: WardenId,
        index: u8,
        digest: Digest,
        proof: Vec<u8>,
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
    Failed,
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
    /// Indices whose signed Ready or uploaded complaint failed its check: refused from then on.
    banned: std::collections::BTreeSet<u8>,
    /// When this worker started: after a hub restart every warden counts as heard from then.
    started_at: i64,
}

/// What every Ready and complaint of a verified election is checked against.
struct CloseCtx {
    manifest: FinalManifest,
    finals: std::collections::BTreeSet<Digest>,
    eks: Vec<Vec<u8>>,
}

impl Worker {
    async fn load(
        app: AppState,
        eid: ElectionId,
        batches: mpsc::Receiver<ElectionCmd>,
        cmds: mpsc::Receiver<ElectionCmd>,
    ) -> Result<Option<Worker>, HubError> {
        let Some(e) = app.db.read(move |c| store::load_election(c, &eid)).await? else {
            return Ok(None);
        };
        if e.state.is_terminal() {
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
            close_pending: false,
            close_waiters: Vec::new(),
            batches,
            cmds,
            close_ctx: None,
            last_heard: BTreeMap::new(),
            banned: Default::default(),
            started_at: now_ms(),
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
            // No batch in flight: a late or stray ack.
            ElectionCmd::Ack { .. } => {}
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
                reply,
            } => {
                let r = self.on_complaint(from, index, digest, proof).await?;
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
        mut batch: AdmittedBatch,
        reply: oneshot::Sender<Result<BatchCommittedResponse, ApiError>>,
    ) -> Step {
        if !self.is_open(now_secs()) {
            let _ = reply.send(Err(api_error(ErrorCode::NotOpen, "election is not open")));
            return Ok(());
        }
        let eid = self.eid;
        let digests = batch.digests.clone();
        let voter_nonces: Vec<_> = batch
            .voter_ids
            .iter()
            .copied()
            .zip(batch.nonces.iter().copied())
            .collect();
        let pre = self
            .app
            .db
            .read(move |c| {
                let dups = store::digest_or_nonce_in_log(c, &eid, &digests, &voter_nonces)?;
                let head = store::log_len_and_head(c, &eid)?;
                Ok((dups, head))
            })
            .await;
        let (n, prev_head) = match pre {
            Ok((dups, _)) if !dups.is_empty() => {
                let _ = reply.send(Err(batch_rejected(dups)));
                return Ok(());
            }
            Ok((_, head)) => head,
            Err(e) => {
                self.db_failed("batch pre-check", &e)?;
                let _ = reply.send(Err(ApiError::from(&e)));
                return Ok(());
            }
        };
        let Ok(k) = u32::try_from(batch.packages.len()) else {
            let _ = reply.send(Err(api_error(
                ErrorCode::BatchTooLarge,
                "too many packages",
            )));
            return Ok(());
        };
        #[cfg(feature = "test-hooks")]
        if self.app.config.replay_logged && n > 0 {
            let r = self.app.db.read(move |c| store::batch(c, &eid, 0)).await;
            if let Ok(Some((_, packages, proofs))) = r
                && let Some(p) = packages.into_iter().next()
            {
                batch
                    .digests
                    .push(wardens_protocol::package::pkg_digest(&p));
                batch.voter_ids.push(
                    p.get(33..65)
                        .and_then(|s| s.try_into().ok())
                        .unwrap_or([0; 32]),
                );
                batch.nonces.push(
                    p.get(65..97)
                        .and_then(|s| s.try_into().ok())
                        .unwrap_or([0; 32]),
                );
                batch.packages.push(p);
                if let Some(proof) = proofs.into_iter().next() {
                    batch.proofs.push(proof);
                }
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
        let d_b = batch_digest(&self.eid, &batch.digests);
        // The offer owns the packages and proofs while it is encoded; they move back unchanged.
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
            deadline: Instant::now() + self.app.config.timeouts.ack_timeout,
        });
        crash_point!(self, AfterCustodyOffer);

        match self.await_quorum().await? {
            BatchEnd::Quorum => {
                if let Some(inf) = self.inflight.take() {
                    self.commit(inf, reply).await?;
                } else {
                    let _ = reply.send(Err(api_error(ErrorCode::Internal, "batch lost")));
                }
            }
            BatchEnd::Timeout => {
                self.inflight = None;
                tracing::warn!(election = %self.eid_hex(), batch_no = n, "insufficient custody");
                let _ = reply.send(Err(api_error(
                    ErrorCode::InsufficientCustody,
                    "fewer than quorum_q custody acks before ack_timeout",
                )));
            }
            BatchEnd::Failed => {
                self.inflight = None;
                let _ = reply.send(Err(api_error(ErrorCode::Internal, "ack processing failed")));
            }
        }
        // A close requested (or due) during the batch runs right after it ends (D7.0).
        if self.close_pending {
            self.close_pending = false;
            if self.state == ElectionState::Ready {
                self.do_close().await?;
            }
            for w in self.close_waiters.drain(..) {
                let _ = w.send(Ok(self.state));
            }
        }
        Ok(())
    }

    /// Ack loop of the batch in flight. Acks are verified off the executor; `Close` (and a tick
    /// whose only effect would be the close) set `close_pending`; every other command is
    /// handled normally.
    async fn await_quorum(&mut self) -> Result<BatchEnd, Stop> {
        loop {
            let Some(deadline) = self.inflight.as_ref().map(|i| i.deadline) else {
                return Ok(BatchEnd::Failed);
            };
            tokio::select! {
                biased;
                _ = self.app.dead.wait() => return Err(Stop),
                _ = tokio::time::sleep_until(deadline) => return Ok(BatchEnd::Timeout),
                cmd = self.cmds.recv() => match cmd {
                    None => return Err(Stop),
                    Some(ElectionCmd::Ack { from, ack }) => {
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
                                if outcome == AckOutcome::QuorumReached {
                                    return Ok(BatchEnd::Quorum);
                                }
                            }
                            Err(_) => return Ok(BatchEnd::Failed),
                        }
                    }
                    Some(ElectionCmd::Close { reply }) => {
                        if self.state == ElectionState::Ready && now_secs() >= self.params.start {
                            self.close_pending = true;
                            self.close_waiters.push(reply);
                        } else {
                            self.on_close(reply).await?;
                        }
                    }
                    Some(ElectionCmd::Tick) => {
                        if self.state == ElectionState::Ready && now_secs() >= self.params.end {
                            self.close_pending = true;
                        }
                    }
                    Some(other) => self.handle(other).await?,
                },
            }
        }
    }

    async fn commit(
        &mut self,
        inf: InFlight,
        reply: oneshot::Sender<Result<BatchCommittedResponse, ApiError>>,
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
        let (eid, now) = (self.eid, now_ms());
        let (batch_no, d_b) = (inf.batch_no, inf.d_b);
        let c2 = cert.clone();
        let r = self
            .app
            .db
            .write(move |c| store::commit_batch(c, &eid, &inf, &c2, &log_head, now))
            .await;
        match r {
            Ok(()) => {
                tracing::info!(election = %self.eid_hex(), batch_no, k = cert.k, "batch committed");
                let _ = reply.send(Ok(BatchCommittedResponse {
                    certificate: cert,
                    log_head,
                }));
                self.push_committee(&HubToWarden::BatchCommitted {
                    election_id: self.eid,
                    batch_no,
                    d_b,
                    log_head,
                });
            }
            Err(HubError::Store(HubStoreError::InvalidState(_))) => {
                let _ = reply.send(Err(api_error(ErrorCode::NotOpen, "election is not open")));
            }
            Err(e) => {
                self.db_failed("commit batch", &e)?;
                let _ = reply.send(Err(ApiError::from(&e)));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ close and freeze

    async fn on_close(&mut self, reply: oneshot::Sender<Result<ElectionState, ApiError>>) -> Step {
        match self.state {
            ElectionState::Ready if now_secs() >= self.params.start => {
                self.do_close().await?;
                let r = if self.state == ElectionState::Ready {
                    Err(api_error(ErrorCode::Internal, "close failed"))
                } else {
                    Ok(self.state)
                };
                let _ = reply.send(r);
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
        if !matches!(self.state, ElectionState::Closing | ElectionState::Tallying) {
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
        self.last_heard.insert(index, now_ms());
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
                let finals = final_digests(&store::logged_packages(c, &eid)?);
                let eks = store::keys(c, &eid)?.into_iter().map(|k| k.ek).collect();
                Ok(Some(CloseCtx {
                    manifest,
                    finals,
                    eks,
                }))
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
                    self.banned.insert(index);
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

    /// One complaint proof, uploaded on its own: against a final package of the manifest log,
    /// checked once and stored; a complaint that fails its check refuses that warden from then
    /// on. Completes a stored Ready of that warden when it was the last one missing.
    async fn on_complaint(
        &mut self,
        from: WardenId,
        index: u8,
        digest: Digest,
        proof: Vec<u8>,
    ) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.ready_precheck(&from, index) {
            return Ok(e);
        }
        if proof.len() > MAX_COMPLAINT_PROOF_BYTES {
            return Ok(werr(ErrorCode::BadRequest, "complaint proof over the cap"));
        }
        let Some(cx) = self.close_ctx().await? else {
            return Ok(werr(ErrorCode::InvalidState, "no manifest stored"));
        };
        if !cx.finals.contains(&digest) {
            return Ok(werr(
                ErrorCode::BadRequest,
                "not a final package of the log",
            ));
        }
        let eid = self.eid;
        let pre = self
            .app
            .db
            .read(move |c| {
                let have = store::has_complaint(c, &eid, index, &digest)?;
                let frozen = store::stored_ready(c, &eid, index)?.is_some_and(|(_, _, f)| f);
                let bytes = if have || frozen {
                    None
                } else {
                    store::package_by_digest(c, &eid, &digest)?
                };
                Ok((have, frozen, bytes))
            })
            .await;
        let bytes = match pre {
            Ok((true, _, _)) => return Ok(HubToWarden::Ok),
            Ok((_, true, _)) => return Ok(werr(ErrorCode::InvalidState, "Ready already frozen")),
            Ok((_, _, Some(b))) => b,
            Ok((_, _, None)) => return Ok(werr(ErrorCode::Internal, "final package not stored")),
            Err(e) => {
                self.db_failed("load complaint inputs", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        };
        let Some(ek) = usize::from(index)
            .checked_sub(1)
            .and_then(|i| cx.eks.get(i))
            .cloned()
        else {
            return Ok(werr(ErrorCode::Internal, "no key stored for this index"));
        };
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            let pkg = parse_package(&params, &bytes).map_err(|e| e.to_string())?;
            let entry = wardens_protocol::complaint::ReadyEntry {
                digest,
                proof_digest: wardens_protocol::complaint::complaint_digest(&proof),
            };
            let verifier = app.config.complaint_verifier.as_deref();
            check_entry(&params, index, &entry, &ek, &pkg, &proof, verifier)
                .map(|()| proof)
                .map_err(|e| e.to_string())
        })
        .await;
        let proof = match checked {
            Ok(Ok(p)) => p,
            Ok(Err(why)) => {
                self.banned.insert(index);
                tracing::warn!(election = %self.eid_hex(), index, %why, "complaint refused; warden refused from now on");
                return Ok(werr(
                    ErrorCode::BadRequest,
                    format!("complaint refused: {why}"),
                ));
            }
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let r = self
            .app
            .db
            .write(move |c| {
                store::insert_complaint(c, &eid, index, &digest, &proof)?;
                store::complete_if_ready(c, &eid, index)
            })
            .await;
        match r {
            Ok(Some((_, true))) => self.maybe_freeze_verified().await?,
            Ok(_) => {}
            Err(e) => {
                self.db_failed("store complaint", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        }
        Ok(HubToWarden::Ok)
    }

    /// A warden still proving: keeps the freeze waiting for it, up to `ready_deadline`.
    async fn on_progress(&mut self, from: WardenId, p: ReadyProgress) -> HubToWarden {
        if let Some(e) = self.ready_precheck(&from, p.index) {
            return e;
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
            // Waiting only for members that are connected and spoke within report_timeout.
            let silent_after = ms(t.report_timeout);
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
                    !connected
                        || self.banned.contains(&i)
                        || now >= heard.saturating_add(silent_after)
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
                    store::ensure_freeze(c, &eid)?;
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
            for m in self.params.committee.clone() {
                self.push_freeze_request(&m).await?;
            }
            return Ok(());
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
            .write(move |c| {
                // Idempotent: also stores the freeze after a crash right after the set's freeze.
                store::ensure_freeze(c, &eid)?;
                store::freeze_request(c, &eid)
            })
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
                    .read(move |c| store::logged_packages(c, &eid))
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
                store::ensure_freeze(c, &eid)?;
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
        let csd = cert.freeze.counted_set_digest;
        let (params, app) = (self.params.clone(), self.app.clone());
        let r = tokio::task::spawn_blocking(move || {
            let r = p.verify_proven(&params, &app.registry.trusted, &csd, &proof);
            (p, proof, r)
        })
        .await;
        let (p, proof) = match r {
            Ok((p, proof, Ok(()))) => (p, proof),
            Ok((_, _, Err(e))) => return Ok(werr(ErrorCode::BadSignature, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let params = self.params.clone();
        let entries = match self
            .app
            .db
            .read(move |c| store::counted_entries(c, &params, index))
            .await
        {
            Ok((digest, entries)) if digest == csd => entries,
            Ok(_) => {
                tracing::error!(election = %self.eid_hex(), "counted set differs from the certificate");
                return Ok(werr(
                    ErrorCode::Internal,
                    "counted set differs from the certificate",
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
                    verify_tally_proof(
                        verifier.as_ref(),
                        &params,
                        index,
                        &csd,
                        &entries,
                        &sums,
                        &proof,
                    )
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
        let (now, theta) = (now_ms(), usize::from(self.params.theta));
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
            ElectionState::Ready if now_s >= self.params.end => self.do_close().await?,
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
            && now >= closing_at.saturating_add(ms(t.tally_deadline))
        {
            return self.fail(FailReason::TallyTimeout).await;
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

    /// A verified election whose certified counted set is empty: a zero tally, no partial and
    /// no tally proof needed.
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
