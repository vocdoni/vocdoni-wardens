//! D9 warden session: WebSocket client with challenge auth and reconnect with backoff, the
//! per-election queues that serialize pushes and reconciliation, the reconciliation timer and
//! the handle that stops or kills it all.
//!
//! Frame id rules (preflight F1, normative): hub ids are 1, 2, 3, ... without bit 63; every
//! warden-initiated frame has bit 63 set; a reply to a push repeats the push id; `Challenge`,
//! `SessionAuth` and `SessionAccepted` use id 0; the hub's `Ok`/`Error` replies to
//! warden-initiated frames are never waited for and never answered.
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use wardens_crypto::os_rng;
use wardens_protocol::session::answer_challenge;
use wardens_protocol::transfer::{Reassembler, chunks, finish, needs_chunks, transfer_digest};
use wardens_protocol::wire::{
    ErrorCode, Frame, HubToWarden, MAX_TRANSFER_BYTES, MAX_WS_MESSAGE_BYTES, PROTOCOL_VERSION,
    WardenToHub, decode, encode, hex32,
};
use wardens_protocol::{Digest, ElectionId, WardenId};

use crate::config::{NodeTimeouts, WardenConfig};
use crate::error::NodeError;
use crate::hub_api::{HttpHubApi, HubApi};
use crate::metrics::Snapshot;
use crate::reconcile::{CatchUpOutcome, FailureStreak, LiveHint};
use crate::{Node, blocking, election_of, identity, store};

/// Bit 63 marks warden-initiated frame ids (preflight F1 rule 2).
pub const INITIATED_BIT: u64 = 1 << 63;
/// Largest accepted WebSocket message and frame; larger messages travel in chunks.
pub const MAX_WS_MESSAGE: usize = MAX_WS_MESSAGE_BYTES;
/// Jobs one election's queue holds. A push that finds it full is dropped with a warning (the
/// hub re-sends, and reconciliation and catch-up recover): the session reader never blocks and
/// a flooding hub cannot grow the warden's memory without bound.
pub const ELECTION_QUEUE_CAPACITY: usize = 256;
/// Complaint proofs uploaded at once, each awaiting the hub's answer before the next window.
pub const UPLOAD_WINDOW: usize = 8;
/// Uploads answered `NotFound` before the complaint is marked as not needed.
const UPLOAD_NOT_FOUND_TRIES: u32 = 5;
/// Encoded warden frames waiting for the socket. A frame that would pass it (unless the queue is
/// empty) ends the session as stalled: a hub that stops reading cannot grow the warden's memory.
pub const MAX_OUTBOUND_BYTES: usize = 64 * 1024 * 1024;
/// Wire bytes of hub pushes held in all election queues together. A push that would pass it
/// (unless none is held) is dropped like one that finds its queue full (SPEC.md "Limits").
pub const MAX_INBOUND_BYTES: usize = 512 * 1024 * 1024;

/// Reserves `len` bytes of `budget` if they fit, or if nothing is reserved (so no single
/// message is refused for its size alone); `false` otherwise.
fn reserve(budget: &AtomicUsize, len: usize, max: usize) -> bool {
    budget
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            (cur == 0 || cur.saturating_add(len) <= max).then(|| cur.saturating_add(len))
        })
        .is_ok()
}

/// Id of the `counter`-th warden-initiated frame.
pub fn initiated_id(counter: u64) -> u64 {
    INITIATED_BIT | (counter & !INITIATED_BIT)
}

/// One frame for the socket: its id and its encoded message.
struct Outgoing {
    id: u64,
    msg: Vec<u8>,
}

/// The sending side of one session: a queue bounded in bytes. Overflow wakes the session, which
/// then ends.
#[derive(Clone)]
struct Out {
    tx: mpsc::UnboundedSender<Outgoing>,
    queued: Arc<AtomicUsize>,
    overflow: Arc<Notify>,
}

impl Out {
    fn new() -> (Out, mpsc::UnboundedReceiver<Outgoing>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let out = Out {
            tx,
            queued: Arc::new(AtomicUsize::new(0)),
            overflow: Arc::new(Notify::new()),
        };
        (out, rx)
    }

    /// Queues `frame`; `false` if it was dropped (session gone, or over `MAX_OUTBOUND_BYTES`,
    /// which also ends the session).
    fn send(&self, frame: Frame<WardenToHub>) -> bool {
        let msg = match encode(&frame.msg) {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(error = %e, "warden frame does not encode; dropped");
                return false;
            }
        };
        let len = msg.len();
        if !reserve(&self.queued, len, MAX_OUTBOUND_BYTES) {
            tracing::warn!(
                queued = self.queued.load(Ordering::Acquire),
                "hub is not reading its session; dropping it"
            );
            self.overflow.notify_one();
            return false;
        }
        if self.tx.send(Outgoing { id: frame.id, msg }).is_err() {
            self.queued.fetch_sub(len, Ordering::AcqRel);
            return false;
        }
        true
    }
}

/// The live session's sending side, shared by the session loop and [`HttpHubApi`]: the
/// warden-initiated frames and the answers awaited for them. A new or lost session cancels every
/// awaited answer.
pub struct SessionLink {
    outbound: Mutex<Option<Out>>,
    next_id: AtomicU64,
    awaited: Mutex<HashMap<u64, oneshot::Sender<HubToWarden>>>,
    /// The last session's fetch token, sent on complaint and Ready reads (SPEC.md "Limits").
    token: Mutex<Option<[u8; 32]>>,
}

impl Default for SessionLink {
    fn default() -> Self {
        SessionLink {
            outbound: Mutex::default(),
            next_id: AtomicU64::new(1),
            awaited: Mutex::default(),
            token: Mutex::default(),
        }
    }
}

impl SessionLink {
    pub(crate) fn token(&self) -> Option<[u8; 32]> {
        *lock(&self.token)
    }

    fn set_outbound(&self, out: Option<Out>) {
        *lock(&self.outbound) = out;
        lock(&self.awaited).clear();
    }

    fn is_live(&self) -> bool {
        lock(&self.outbound).is_some()
    }

    /// Sends a warden-initiated frame on the live session; dropped without one (the next
    /// reconciliation re-sends stored bytes).
    pub(crate) fn send_initiated(&self, msg: WardenToHub) {
        if let Some(out) = lock(&self.outbound).as_ref() {
            let id = initiated_id(self.next_id.fetch_add(1, Ordering::Relaxed));
            out.send(Frame { id, msg });
        }
    }

    /// Sends a warden-initiated frame and waits for the hub's answer (`None`: no session, the
    /// session ended, or no answer within `timeout`).
    pub(crate) async fn send_awaited(
        &self,
        msg: WardenToHub,
        timeout: Duration,
    ) -> Option<HubToWarden> {
        let id = initiated_id(self.next_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel();
        lock(&self.awaited).insert(id, tx);
        let out = lock(&self.outbound).clone();
        let sent = out.is_some_and(|out| out.send(Frame { id, msg }));
        let answer = if sent {
            tokio::time::timeout(timeout, rx)
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            None
        };
        lock(&self.awaited).remove(&id);
        answer
    }
}

/// Bytes of a queued push, given back to the inbound budget when the job is dropped.
struct InboundBytes {
    budget: Arc<AtomicUsize>,
    len: usize,
}

impl Drop for InboundBytes {
    fn drop(&mut self) {
        self.budget.fetch_sub(self.len, Ordering::AcqRel);
    }
}

enum Reply {
    /// Answer on the session the push came from, repeating its id.
    Socket { id: u64, out: Out },
    /// Test injection (`WardenHandle::inject_push`).
    #[cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
    Direct(oneshot::Sender<Option<WardenToHub>>),
}

enum Job {
    Push {
        msg: Box<HubToWarden>,
        reply: Reply,
        /// `None` for an injected push, which is not counted.
        bytes: Option<InboundBytes>,
        /// A routed custody offer's batch and routing number (`Shared::latest_offers`).
        offer: Option<(u32, u64)>,
    },
    Reconcile,
    /// Upload the proved complaints the hub has not accepted yet.
    Upload,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Shared<A: HubApi> {
    node: Node<A>,
    ws_url: String,
    timeouts: NodeTimeouts,
    /// Graceful stop; `node.core.dead` is the hard stop (preflight F11).
    stop: watch::Sender<bool>,
    queues: Mutex<HashMap<ElectionId, mpsc::Sender<Job>>>,
    reconcile_queued: Mutex<HashSet<ElectionId>>,
    /// Elections whose catch-up ran on the current session; cleared when the session changes.
    synced: Mutex<HashSet<ElectionId>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    /// The live session's sender and the warden-initiated frames awaiting an answer (complaint
    /// uploads, catch-up fetches), shared with the hub API.
    link: Arc<SessionLink>,
    /// Complaint uploads answered `NotFound`: tries so far and the next try.
    upload_retry: Mutex<HashMap<(ElectionId, Digest), (u32, tokio::time::Instant)>>,
    /// Wire bytes of the pushes held in election queues (`MAX_INBOUND_BYTES`).
    inbound: Arc<AtomicUsize>,
    /// Per election, the batch and routing number of the newest custody offer queued: an older
    /// offer of that batch still queued is skipped (SPEC.md "Custody", superseded offers).
    latest_offers: Mutex<HashMap<ElectionId, (u32, u64)>>,
    offer_seq: AtomicU64,
}

impl<A: HubApi + 'static> Shared<A> {
    fn is_halted(&self) -> bool {
        *self.stop.borrow() || self.node.is_dead()
    }

    /// Resolves once a graceful stop or the dead flag is set.
    async fn halted(&self) {
        let mut stop = self.stop.subscribe();
        let mut dead = self.node.core.dead.subscribe();
        tokio::select! {
            _ = stop.wait_for(|v| *v) => {}
            _ = dead.wait_for(|v| *v) => {}
        }
    }

    fn set_outbound(&self, out: Option<Out>) {
        lock(&self.synced).clear();
        self.link.set_outbound(out);
    }

    /// Drops the session's entries of an election that has no more work (SPEC.md "Retention").
    fn forget(&self, eid: &ElectionId) {
        lock(&self.synced).remove(eid);
        lock(&self.latest_offers).remove(eid);
        lock(&self.upload_retry).retain(|(e, _), _| e != eid);
        lock(&self.node.core.upload_sigs).retain(|(e, _), _| e != eid);
    }

    fn send_initiated(&self, msg: WardenToHub) {
        self.link.send_initiated(msg);
    }

    async fn send_awaited(&self, msg: WardenToHub) -> Option<HubToWarden> {
        self.link
            .send_awaited(msg, self.timeouts.http_timeout)
            .await
    }

    /// Queues one reconciliation of `eid` unless one is pending.
    fn queue_reconcile(self: &Arc<Self>, eid: ElectionId) {
        if lock(&self.reconcile_queued).insert(eid) && !self.enqueue(eid, Job::Reconcile) {
            lock(&self.reconcile_queued).remove(&eid);
        }
    }

    /// Uploads, a window at a time, every proved complaint the hub has not accepted (during
    /// voting too), then those of this warden's Ready the hub still lacks. Stops at an answer
    /// that may change (`Busy`, no answer); the next pass resumes.
    async fn upload_complaints(&self, eid: ElectionId) {
        // One pass over everything unsent; what the hub cannot take yet waits for the next.
        if let Ok(todo) = self.node.unsent_complaints(&eid, u32::MAX).await
            && !self.upload_window(eid, &todo, true).await
        {
            return;
        }
        match self.node.missing_uploads(&eid).await {
            Ok(todo) => {
                self.upload_window(eid, &todo, false).await;
            }
            Err(e) => {
                tracing::debug!(election = %hex32(&eid), error = %e, "complaint upload plan failed");
            }
        }
    }

    /// Sends `todo` a window at a time; `mark`: record accepted or no longer needed uploads.
    /// A package the hub does not know yet (its NACK may still be queued) is tried again with
    /// backoff, `UPLOAD_NOT_FOUND_TRIES` times; any other final answer is never re-sent.
    async fn upload_window(&self, eid: ElectionId, todo: &[Digest], mark: bool) -> bool {
        let now = tokio::time::Instant::now();
        let todo: Vec<Digest> = {
            let retry = lock(&self.upload_retry);
            todo.iter()
                .filter(|d| !mark || retry.get(&(eid, **d)).is_none_or(|(_, at)| *at <= now))
                .copied()
                .collect()
        };
        for window in todo.chunks(UPLOAD_WINDOW) {
            let sends = window.iter().map(|d| async move {
                let answer = match self.node.complaint_message(&eid, *d).await {
                    Ok(Some(msg)) => self.send_awaited(msg).await,
                    _ => None,
                };
                // Busy, no answer or a stopping hub: pause the pass.
                let pause = match &answer {
                    Some(HubToWarden::Ok) => false,
                    Some(HubToWarden::Error { code, .. }) => matches!(
                        code,
                        ErrorCode::Busy | ErrorCode::Unavailable | ErrorCode::Internal
                    ),
                    _ => true,
                };
                // A paused upload and a `NotFound` tried again keep their signature.
                let mut settled = !pause;
                if mark && !pause {
                    let not_found = matches!(
                        &answer,
                        Some(HubToWarden::Error {
                            code: ErrorCode::NotFound,
                            ..
                        })
                    );
                    let give_up = not_found && {
                        let mut retry = lock(&self.upload_retry);
                        let e = retry.entry((eid, *d)).or_insert((0, now));
                        e.0 += 1;
                        e.1 = tokio::time::Instant::now() + Duration::from_secs(1 << e.0.min(8));
                        e.0 >= UPLOAD_NOT_FOUND_TRIES
                    };
                    settled = !not_found || give_up;
                    if settled {
                        lock(&self.upload_retry).remove(&(eid, *d));
                        let ok = matches!(answer, Some(HubToWarden::Ok));
                        let _ = self.node.complaint_uploaded(&eid, *d, !ok).await;
                    }
                }
                if settled {
                    self.node.upload_settled(&eid, d);
                }
                (answer, pause)
            });
            let answers = futures_util::future::join_all(sends).await;
            if let Some((a, _)) = answers.iter().find(|(_, retry)| *retry) {
                tracing::debug!(election = %hex32(&eid), answer = ?a, "complaint upload paused");
                return false;
            }
        }
        true
    }

    /// Queues `job` on the election's worker without ever waiting; `false` if it was dropped
    /// (halted, or the queue holds `ELECTION_QUEUE_CAPACITY` jobs).
    fn enqueue(self: &Arc<Self>, eid: ElectionId, job: Job) -> bool {
        if self.is_halted() {
            return false;
        }
        let mut queues = lock(&self.queues);
        let tx = queues.entry(eid).or_insert_with(|| {
            let (tx, rx) = mpsc::channel(ELECTION_QUEUE_CAPACITY);
            let handle = tokio::spawn(worker(self.clone(), eid, rx));
            let mut workers = lock(&self.workers);
            // Workers of released elections have returned: drop their handles.
            workers.retain(|h| !h.is_finished());
            workers.push(handle);
            tx
        });
        let offer = match &job {
            Job::Push { offer, .. } => *offer,
            _ => None,
        };
        // Sent under the `queues` lock: a worker releasing its queue relies on it.
        match tx.try_send(job) {
            Ok(()) => {
                // Recorded once queued, so a dropped offer never makes an older one skipped.
                if let Some(o) = offer {
                    let mut latest = lock(&self.latest_offers);
                    let e = latest.entry(eid).or_insert(o);
                    if o.1 > e.1 {
                        *e = o;
                    }
                }
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(
                    election = %hex32(&eid),
                    capacity = ELECTION_QUEUE_CAPACITY,
                    "election queue full; push dropped (reconciliation recovers)"
                );
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Queues hub push `msg` on its election's worker as the session reader does, a custody offer
    /// numbered as the newest of its batch; `false` if it was dropped.
    fn enqueue_push(
        self: &Arc<Self>,
        eid: ElectionId,
        msg: HubToWarden,
        reply: Reply,
        bytes: Option<InboundBytes>,
    ) -> bool {
        let offer = match &msg {
            HubToWarden::CustodyOffer { batch_no, .. } => Some((
                *batch_no,
                self.offer_seq.fetch_add(1, Ordering::Relaxed) + 1,
            )),
            _ => None,
        };
        let msg = Box::new(msg);
        self.enqueue(
            eid,
            Job::Push {
                msg,
                reply,
                bytes,
                offer,
            },
        )
    }

    /// True if a custody offer of batch `n` routed after number `seq` is queued for `eid`.
    fn superseded(&self, eid: &ElectionId, n: u32, seq: u64) -> bool {
        lock(&self.latest_offers)
            .get(eid)
            .is_some_and(|&(b, s)| b == n && s > seq)
    }

    /// Queues one reconciliation per non-terminal election (at most one pending each).
    async fn reconcile_all_queued(self: &Arc<Self>) {
        let ids = match self.node.core.db(|c| store::non_terminal(c)).await {
            Ok(ids) => ids,
            Err(e) => {
                tracing::warn!(error = %e, "reconciliation: cannot list elections");
                return;
            }
        };
        for eid in ids {
            // A dropped job must not leave the marker behind, or the election would never be
            // queued for reconciliation again.
            if lock(&self.reconcile_queued).insert(eid) && !self.enqueue(eid, Job::Reconcile) {
                lock(&self.reconcile_queued).remove(&eid);
            }
        }
    }

    /// Routes one hub frame (after the handshake) of `len` wire bytes.
    fn route(self: &Arc<Self>, frame: Frame<HubToWarden>, len: usize, out: &Out) {
        // An awaited answer goes straight to its waiter from the reader, so a job blocked on a
        // catch-up fetch never waits behind its own election's queue (SPEC.md "Custody").
        let answer = matches!(
            frame.msg,
            HubToWarden::Ok | HubToWarden::Error { .. } | HubToWarden::Ciphertexts { .. }
        );
        let frame = if answer {
            let Frame { id, msg } = frame;
            match lock(&self.link.awaited).remove(&id) {
                Some(tx) => {
                    let _ = tx.send(msg);
                    return;
                }
                None => Frame { id, msg },
            }
        } else {
            frame
        };
        if matches!(frame.msg, HubToWarden::Ciphertexts { .. }) {
            tracing::warn!(
                id = frame.id,
                "ciphertexts nobody awaits on this session; dropped"
            );
            return;
        }
        if matches!(frame.msg, HubToWarden::Ok | HubToWarden::Error { .. }) {
            // A reply to a warden-initiated frame: not waited for, never answered (F1 rule 7).
            if let HubToWarden::Error { code, detail } = &frame.msg {
                tracing::debug!(id = frame.id, ?code, %detail, "hub refused a warden-initiated frame");
            }
            return;
        }
        if frame.id == 0 || frame.id & INITIATED_BIT != 0 {
            tracing::warn!(
                id = frame.id,
                "push with an id outside the hub id space; dropped"
            );
            return;
        }
        // A hint: recorded and handed to the fetcher at once, never behind the election's
        // queue, and never answered.
        if let HubToWarden::EnvelopesAvailable {
            election_id,
            first_seq,
            items,
        } = frame.msg
        {
            self.node.on_announce(election_id, first_seq, items);
            return;
        }
        if let Some(e) = crate::custody::oversized_offer(&frame.msg) {
            out.send(Frame {
                id: frame.id,
                msg: WardenToHub::Error {
                    code: e.code(),
                    detail: e.to_string(),
                },
            });
            return;
        }
        match election_of(&frame.msg) {
            Some(eid) => {
                if !reserve(&self.inbound, len, MAX_INBOUND_BYTES) {
                    tracing::warn!(
                        election = %hex32(&eid),
                        bytes = len,
                        "inbound byte budget full; push dropped (reconciliation recovers)"
                    );
                    return;
                }
                let bytes = InboundBytes {
                    budget: self.inbound.clone(),
                    len,
                };
                let reply = Reply::Socket {
                    id: frame.id,
                    out: out.clone(),
                };
                self.enqueue_push(eid, frame.msg, reply, Some(bytes));
            }
            None => {
                out.send(Frame {
                    id: frame.id,
                    msg: WardenToHub::Error {
                        code: ErrorCode::BadRequest,
                        detail: "handshake frame after the handshake".into(),
                    },
                });
            }
        }
    }

    fn abort_workers(&self) {
        for h in lock(&self.workers).drain(..) {
            h.abort();
        }
        lock(&self.queues).clear();
    }
}

/// One task per election: pushes and reconciliation of that election run strictly in order.
async fn worker<A: HubApi + 'static>(
    sh: Arc<Shared<A>>,
    eid: ElectionId,
    mut rx: mpsc::Receiver<Job>,
) {
    // Goes with the worker: a released election starts the count over.
    let mut streak = FailureStreak::default();
    loop {
        let job = tokio::select! {
            j = rx.recv() => match j {
                Some(j) => j,
                None => return,
            },
            _ = sh.halted() => return,
        };
        match job {
            // Safe unanswered: the hub counts acks of the current `D_b` and silence on the current
            // offer only, and the newer offer holds every package left that a NACK would name.
            Job::Push {
                offer: Some((n, seq)),
                ..
            } if sh.superseded(&eid, n, seq) => {
                tracing::debug!(election = %hex32(&eid), batch_no = n, "custody offer superseded by a queued one; skipped");
            }
            Job::Push {
                msg, reply, bytes, ..
            } => {
                // After the close, a reconciliation sends the Ready or progress and uploads
                // the complaints the hub lacks.
                let follow = matches!(
                    *msg,
                    HubToWarden::TallyStart { .. } | HubToWarden::FreezeRequest { .. }
                );
                sh.node
                    .handle_push_then(*msg, |r| match reply {
                        Reply::Socket { id, out } => {
                            if let Some(msg) = r {
                                out.send(Frame { id, msg });
                            }
                        }
                        Reply::Direct(tx) => {
                            let _ = tx.send(r);
                        }
                    })
                    .await;
                drop(bytes);
                if follow {
                    sh.queue_reconcile(eid);
                }
            }
            Job::Upload => sh.upload_complaints(eid).await,
            Job::Reconcile => {
                lock(&sh.reconcile_queued).remove(&eid);
                let hint = sh.link.is_live().then(|| LiveHint {
                    synced: lock(&sh.synced).contains(&eid),
                    queued: rx.len(),
                });
                let (msgs, outcome) = sh.node.reconcile_counted(&eid, hint, &mut streak).await;
                {
                    let mut synced = lock(&sh.synced);
                    match outcome {
                        CatchUpOutcome::Synced => {
                            synced.insert(eid);
                        }
                        CatchUpOutcome::DeferredLag | CatchUpOutcome::Unsynced => {
                            synced.remove(&eid);
                        }
                        CatchUpOutcome::DeferredBusy => {}
                    }
                }
                if outcome == CatchUpOutcome::DeferredLag {
                    // The push may be lost: the log entry is fetched `commit_wait` from now at
                    // the latest (SPEC.md "Custody").
                    let s = sh.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            _ = tokio::time::sleep(s.timeouts.commit_wait) => s.queue_reconcile(eid),
                            _ = s.halted() => {}
                        }
                    });
                }
                for msg in msgs {
                    sh.send_initiated(msg);
                }
                sh.upload_complaints(eid).await;
            }
        }
        if !rx.is_empty() {
            continue;
        }
        // An election with no row or with destroyed secrets has no more work: release this
        // task and its queue. A later push goes through `enqueue`, which starts a fresh worker.
        let done = sh
            .node
            .core
            .db(move |c| Ok(store::election(c, &eid)?.is_none_or(|r| r.secrets_destroyed)))
            .await
            .unwrap_or(false);
        if done {
            // `enqueue` sends while holding this lock, so an inbox seen empty here stays empty
            // until the entry is gone. The map holds the only sender, so an open channel means
            // the entry for `eid` is still this worker's own.
            let mut queues = lock(&sh.queues);
            if rx.is_empty() && !rx.is_closed() {
                queues.remove(&eid);
                drop(queues);
                sh.forget(&eid);
                return;
            }
        }
    }
}

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
type WsRead = futures_util::stream::SplitStream<WsStream>;
type WsWrite = futures_util::stream::SplitSink<WsStream, Message>;

fn ws_err(e: impl std::fmt::Display) -> NodeError {
    NodeError::Http(format!("websocket: {e}"))
}

/// Next binary frame from the hub and its wire length (pings and pongs are skipped).
async fn read_frame(stream: &mut WsRead) -> Result<(Frame<HubToWarden>, usize), NodeError> {
    loop {
        match stream.next().await {
            Some(Ok(Message::Binary(b))) => return Ok((decode(&b)?, b.len())),
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
            Some(Ok(Message::Text(_))) => return Err(ws_err("unexpected text frame")),
            Some(Ok(Message::Close(_))) | None => return Err(ws_err("closed")),
            Some(Err(e)) => return Err(ws_err(e)),
        }
    }
}

/// One WebSocket message, refused if the socket does not take it within `deadline`.
async fn send_message(
    sink: &mut WsWrite,
    bytes: Vec<u8>,
    deadline: Duration,
) -> Result<(), NodeError> {
    tokio::time::timeout(deadline, sink.send(Message::Binary(bytes.into())))
        .await
        .map_err(|_| ws_err("write deadline passed; the hub is not reading"))?
        .map_err(ws_err)
}

/// `Frame { id, msg }` as postcard writes it: the fields in order, so the encoded message is
/// appended to the encoded id unchanged.
fn frame_bytes(id: u64, msg: &[u8]) -> Result<Vec<u8>, NodeError> {
    let mut bytes = encode(&id)?;
    bytes.extend_from_slice(msg);
    Ok(bytes)
}

/// Sends one encoded message under `id`, in chunks when it is larger than one chunk, each
/// WebSocket message within `deadline`. A message over `MAX_TRANSFER_BYTES` is dropped
/// (logged); the session stays up.
async fn send_frame(
    sink: &mut WsWrite,
    id: u64,
    msg: Vec<u8>,
    deadline: Duration,
) -> Result<(), NodeError> {
    if !needs_chunks(&msg) {
        return send_message(sink, frame_bytes(id, &msg)?, deadline).await;
    }
    if msg.len() > MAX_TRANSFER_BYTES {
        tracing::error!(
            bytes = msg.len(),
            "message over MAX_TRANSFER_BYTES; not sent"
        );
        return Ok(());
    }
    let (msg, digest) = blocking(move || {
        let d = transfer_digest(&msg);
        Ok((msg, d))
    })
    .await?;
    for c in chunks(&msg, digest) {
        let bytes = encode(&Frame {
            id,
            msg: WardenToHub::Chunk(c),
        })?;
        send_message(sink, bytes, deadline).await?;
    }
    Ok(())
}

/// A whole hub frame: a chunk is added to `reassembler` and yields the message once complete.
/// `Ok(None)` while a transfer is open; an error ends the session.
async fn reassemble(
    reassembler: &mut Reassembler,
    (frame, len): (Frame<HubToWarden>, usize),
) -> Result<Option<(Frame<HubToWarden>, usize)>, NodeError> {
    let Frame {
        id,
        msg: HubToWarden::Chunk(c),
    } = frame
    else {
        return Ok(Some((frame, len)));
    };
    let Some((whole, digest)) = reassembler.push(id, c).map_err(ws_err)? else {
        return Ok(None);
    };
    let len = whole.len();
    let msg = blocking(move || finish::<HubToWarden>(&whole, &digest).map_err(ws_err)).await?;
    if matches!(msg, HubToWarden::Chunk(_)) {
        return Err(ws_err("chunk inside a chunked message"));
    }
    Ok(Some((Frame { id, msg }, len)))
}

/// Connects and authenticates: `Challenge` -> `SessionAuth` -> `SessionAccepted` (all id 0).
async fn connect_and_auth<A: HubApi + 'static>(
    sh: &Arc<Shared<A>>,
) -> Result<(WsWrite, WsRead), NodeError> {
    let t = sh.timeouts.http_timeout;
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_MESSAGE))
        .max_frame_size(Some(MAX_WS_MESSAGE));
    let (ws, _) = tokio::time::timeout(
        t,
        tokio_tungstenite::connect_async_with_config(sh.ws_url.as_str(), Some(cfg), true),
    )
    .await
    .map_err(|_| ws_err("connect timed out"))?
    .map_err(ws_err)?;
    let (mut sink, mut stream) = ws.split();
    let (first, _) = tokio::time::timeout(t, read_frame(&mut stream))
        .await
        .map_err(|_| ws_err("no challenge"))??;
    let challenge = match first {
        Frame {
            id: 0,
            msg:
                HubToWarden::Challenge {
                    challenge,
                    protocol,
                },
        } if protocol == PROTOCOL_VERSION => challenge,
        Frame {
            id: 0,
            msg: HubToWarden::Challenge { protocol, .. },
        } => {
            tracing::error!(
                protocol,
                ours = PROTOCOL_VERSION,
                "hub speaks another session protocol; upgrade the hub and wardens together"
            );
            return Err(ws_err("session protocol version mismatch"));
        }
        _ => return Err(ws_err("expected Challenge with id 0")),
    };
    let core = sh.node.core.clone();
    let (slh_pk, sig) =
        blocking(move || Ok(answer_challenge(&challenge, &core.sk, &mut os_rng())?)).await?;
    let auth = encode(&WardenToHub::SessionAuth {
        slh_pk,
        sig,
        protocol: PROTOCOL_VERSION,
    })?;
    send_frame(&mut sink, 0, auth, t).await?;
    let (accepted, _) = tokio::time::timeout(t, read_frame(&mut stream))
        .await
        .map_err(|_| ws_err("no SessionAccepted"))??;
    match accepted {
        Frame {
            id: 0,
            msg:
                HubToWarden::SessionAccepted {
                    warden_id,
                    fetch_token,
                },
        } if warden_id == sh.node.warden_id() => {
            sh.node.core.session_accepted(fetch_token);
            *lock(&sh.link.token) = Some(fetch_token);
            Ok((sink, stream))
        }
        Frame {
            msg: HubToWarden::Error { code, detail },
            ..
        } => {
            tracing::error!(?code, %detail, "hub refused the session");
            Err(ws_err(format!("hub refused the session: {detail}")))
        }
        _ => Err(ws_err("expected SessionAccepted for this warden with id 0")),
    }
}

/// Runs one authenticated session until the socket closes or the node stops.
async fn run_session<A: HubApi + 'static>(
    sh: &Arc<Shared<A>>,
    mut sink: WsWrite,
    mut stream: WsRead,
) {
    let (tx, mut rx) = Out::new();
    sh.set_outbound(Some(tx.clone()));
    tracing::info!("session accepted");
    sh.reconcile_all_queued().await;
    let deadline = sh.timeouts.http_timeout;
    let (queued, overflow) = (tx.queued.clone(), tx.overflow.clone());
    let writer = async {
        while let Some(Outgoing { id, msg }) = rx.recv().await {
            let len = msg.len();
            let sent = send_frame(&mut sink, id, msg, deadline).await;
            queued.fetch_sub(len, Ordering::AcqRel);
            if let Err(e) = sent {
                tracing::warn!(error = %e, "session write failed");
                return;
            }
        }
    };
    let reader = async {
        let mut reassembler = Reassembler::default();
        loop {
            let frame = match read_frame(&mut stream).await {
                Ok(frame) => reassemble(&mut reassembler, frame).await,
                Err(e) => Err(e),
            };
            match frame {
                Ok(Some((frame, len))) => sh.route(frame, len, &tx),
                Ok(None) => {}
                Err(e) => {
                    tracing::info!(error = %e, "session ended");
                    return;
                }
            }
        }
    };
    tokio::select! {
        _ = writer => {}
        _ = reader => {}
        _ = overflow.notified() => {}
        _ = sh.halted() => {}
    }
    sh.set_outbound(None);
}

/// `d` with +-20% jitter from the OS RNG.
fn jitter(d: Duration) -> Duration {
    let r = f64::from(os_rng().next_u32()) / f64::from(u32::MAX); // 0..=1
    d.mul_f64(0.8 + 0.4 * r)
}

/// The reconnect delay after `cur`: doubled, at most `max`.
fn next_backoff(cur: Duration, max: Duration) -> Duration {
    cur.saturating_mul(2).min(max)
}

async fn session_loop<A: HubApi + 'static>(sh: Arc<Shared<A>>) {
    let mut backoff = sh.timeouts.backoff_min;
    // Warn once per distinct failure so a hub that stays down does not spam every retry.
    let mut last_err: Option<String> = None;
    while !sh.is_halted() {
        let attempt = async {
            match connect_and_auth(&sh).await {
                Ok((sink, stream)) => {
                    last_err = None;
                    run_session(&sh, sink, stream).await;
                    true
                }
                Err(e) => {
                    let msg = e.to_string();
                    if last_err.as_deref() == Some(msg.as_str()) {
                        tracing::debug!(error = %msg, "hub session not established");
                    } else {
                        tracing::warn!(error = %msg, "hub session not established");
                        last_err = Some(msg);
                    }
                    false
                }
            }
        };
        // Dropping the attempt on stop drops the socket (preflight F11).
        let accepted = tokio::select! {
            a = attempt => a,
            _ = sh.halted() => break,
        };
        sh.set_outbound(None);
        if accepted {
            backoff = sh.timeouts.backoff_min;
        }
        tokio::select! {
            _ = tokio::time::sleep(jitter(backoff)) => {}
            _ = sh.halted() => break,
        }
        backoff = next_backoff(backoff, sh.timeouts.backoff_max);
    }
    sh.set_outbound(None);
}

/// Verified elections: after each prover pass and every `progress_interval`, an upload of the
/// proved complaints the hub lacks; every `progress_interval`, a reconciliation of the
/// elections still proving or uploading after the close (progress, or the Ready).
async fn progress_ticker<A: HubApi + 'static>(sh: Arc<Shared<A>>) {
    let mut events = sh.node.core.prover_events.subscribe();
    let mut next_tick = tokio::time::Instant::now() + sh.timeouts.progress_interval;
    loop {
        let tick = tokio::select! {
            _ = tokio::time::sleep_until(next_tick) => true,
            r = events.changed() => if r.is_err() { return } else { false },
            _ = sh.halted() => return,
        };
        if let Ok(ids) = sh.node.core.db(|c| store::elections_with_uploads(c)).await {
            for eid in ids {
                sh.enqueue(eid, Job::Upload);
            }
        }
        // Reconciliations (three hub GETs each) at most once per progress_interval.
        if tick {
            next_tick = tokio::time::Instant::now() + sh.timeouts.progress_interval;
            let proving: Vec<ElectionId> = crate::locked(&sh.node.core.proving_at_close)
                .iter()
                .copied()
                .collect();
            for eid in proving {
                sh.queue_reconcile(eid);
            }
        }
    }
}

/// D7.0 / preflight F10: runs whether or not a session is up, so the 24 h rule fires while the
/// hub is unreachable.
async fn reconcile_timer<A: HubApi + 'static>(sh: Arc<Shared<A>>) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(sh.timeouts.reconcile_interval) => {}
            _ = sh.halted() => return,
        }
        sh.reconcile_all_queued().await;
    }
}

/// Longest sleep of the purge task between passes.
pub const PURGE_POLL: Duration = Duration::from_secs(60);

/// Wait before the next pass of a vacuum cut short.
pub const VACUUM_RETRY: Duration = Duration::from_secs(1);

/// Purges destroyed elections on its own task (SPEC.md "Retention"): at start-up, after each
/// destruction and every [`PURGE_POLL`], or [`VACUUM_RETRY`] while a vacuum is unfinished; then
/// drops their session entries, whether or not they still have a worker.
async fn purge_timer<A: HubApi + 'static>(sh: Arc<Shared<A>>) {
    loop {
        let s = sh.clone();
        let mut wait = PURGE_POLL;
        match blocking(move || s.node.core.purge_destroyed(&|| !s.is_halted())).await {
            Ok((done, vacuum_left)) => {
                done.iter().for_each(|eid| sh.forget(eid));
                if vacuum_left {
                    wait = VACUUM_RETRY;
                }
            }
            Err(NodeError::Stopped) => return,
            Err(e) => tracing::warn!(error = %e, "purge failed; retrying"),
        }
        tokio::select! {
            _ = sh.node.core.purge_wake.notified() => {}
            _ = tokio::time::sleep(wait) => {}
            _ = sh.halted() => return,
        }
    }
}

/// Longest sleep of the expiry timer, so a new election's deadline is seen in time.
pub const EXPIRY_POLL: Duration = Duration::from_secs(5);

/// D8 hard expiry on its own task: it never waits behind an election queue, so a busy or
/// flooded election cannot keep a seed past `end + MAX_TALLY_DEADLINE` (SPEC.md "Secret
/// lifecycle").
async fn expiry_timer<A: HubApi + 'static>(sh: Arc<Shared<A>>) {
    loop {
        let s = sh.clone();
        let next = blocking(move || {
            if let Err(e) = s.node.expire_due() {
                tracing::error!(error = %e, "seed expiry failed; retrying");
            }
            s.node.next_expiry()
        })
        .await;
        let now = crate::now_secs();
        let wait = match next {
            Ok(Some(at)) => Duration::from_secs(at.saturating_sub(now)).min(EXPIRY_POLL),
            _ => EXPIRY_POLL,
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = sh.halted() => return,
        }
    }
}

/// Loads the identity key, opens the DB and secret store, retries destruction for terminal
/// elections, then runs the session loop (connect, auth, reconcile, handle pushes, reconnect
/// with backoff) until shutdown.
pub async fn run(config: WardenConfig) -> Result<WardenHandle, NodeError> {
    config.validate()?;
    let ws_url = config.ws_url()?;
    // wss needs a process default provider; an already installed one is kept.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    identity::create_data_dir(&config.data_dir)?;
    let lock = store::lock_data_dir(&config.data_dir)?;
    let sk = identity::load_or_create(&config.data_dir)?;
    let api = HttpHubApi::new(&config.hub_url, config.timeouts.http_timeout)?;
    let link = api.link();
    let node = Node::open(
        &config.data_dir,
        sk,
        api,
        config.trusted.clone(),
        config.timeouts.clone(),
        config.proofs.clone(),
    )?
    .with_proving_slots(config.proving_slots)
    .with_body_mirrors(config.body_mirrors.clone());
    #[cfg(feature = "test-hooks")]
    let node = node.with_hooks(config.hooks.clone());
    let node = blocking(move || {
        node.destroy_terminal_on_startup()?;
        Ok(node)
    })
    .await?;
    let warden_id = node.warden_id();
    let sh = Arc::new(Shared {
        node,
        ws_url,
        timeouts: config.timeouts.clone(),
        stop: watch::Sender::new(false),
        queues: Mutex::default(),
        reconcile_queued: Mutex::default(),
        synced: Mutex::default(),
        workers: Mutex::default(),
        link,
        upload_retry: Mutex::default(),
        inbound: Arc::default(),
        latest_offers: Mutex::default(),
        offer_seq: AtomicU64::new(0),
    });
    let main = vec![
        tokio::spawn(session_loop(sh.clone())),
        tokio::spawn(reconcile_timer(sh.clone())),
        tokio::spawn(progress_ticker(sh.clone())),
        tokio::spawn(expiry_timer(sh.clone())),
        tokio::spawn(purge_timer(sh.clone())),
    ];
    Ok(WardenHandle {
        warden_id,
        data_dir: config.data_dir,
        shared: sh,
        main,
        _lock: lock,
    })
}

pub struct WardenHandle {
    pub warden_id: WardenId,
    pub data_dir: PathBuf,
    shared: Arc<Shared<HttpHubApi>>,
    main: Vec<JoinHandle<()>>,
    /// The data directory's lock, released with the handle.
    _lock: std::fs::File,
}

impl WardenHandle {
    /// Graceful: stop the session and timers, let queued work finish, wait for background
    /// opens, then mark the node dead.
    pub async fn shutdown(mut self) {
        let sh = self.shared.clone();
        sh.stop.send_replace(true);
        for h in std::mem::take(&mut self.main) {
            let _ = h.await;
        }
        let workers: Vec<_> = lock(&sh.workers).drain(..).collect();
        for h in workers {
            let _ = h.await;
        }
        sh.node.idle().await;
        sh.node.core.dead.send_replace(true);
        sh.abort_workers();
    }

    /// Simulated crash: set the dead flag (every loop drops its socket, the store refuses
    /// writes), then abort every task (preflight F11).
    pub async fn kill(mut self) {
        let sh = self.shared.clone();
        sh.node.core.dead.send_replace(true);
        let mut handles = std::mem::take(&mut self.main);
        handles.extend(lock(&sh.workers).drain(..));
        for h in &handles {
            h.abort();
        }
        for h in handles {
            let _ = h.await;
        }
        sh.abort_workers();
    }

    pub fn metrics(&self) -> Snapshot {
        self.shared.node.metrics()
    }

    /// Resolves when a test-hooks crash point fired (the node then behaves as after `kill`).
    #[cfg(feature = "test-hooks")]
    pub async fn crashed(&self) {
        let mut rx = self.shared.node.core.crashed.subscribe();
        let _ = rx.wait_for(|v| *v).await;
    }

    /// The fetch token of the current (or last) session.
    #[cfg(feature = "test-hooks")]
    pub fn fetch_token(&self) -> [u8; 32] {
        self.shared.node.core.fetch_token()
    }

    /// Elections with body state ([`Node::body_state_elections`]).
    #[cfg(feature = "test-hooks")]
    pub fn body_state_elections(&self) -> [usize; 4] {
        self.shared.node.body_state_elections()
    }

    /// Store reads of announced elections not known live ([`Node::announce_lookups`]).
    #[cfg(feature = "test-hooks")]
    pub fn announce_lookups(&self) -> u64 {
        self.shared.node.announce_lookups()
    }

    /// Elections that currently hold a worker task and a queue.
    #[cfg(feature = "test-hooks")]
    pub fn election_queues(&self) -> usize {
        lock(&self.shared.queues).len()
    }

    /// Marks `eid` synced and gives it a complaint upload retry, as a live session would.
    #[cfg(feature = "test-hooks")]
    pub fn mark_session_state(&self, eid: ElectionId) {
        lock(&self.shared.synced).insert(eid);
        let at = tokio::time::Instant::now();
        lock(&self.shared.upload_retry).insert((eid, [0; 32]), (1, at));
    }

    /// The session's `synced` and upload retry entries of `eid`.
    #[cfg(feature = "test-hooks")]
    pub fn session_entries(&self, eid: &ElectionId) -> usize {
        let synced = usize::from(lock(&self.shared.synced).contains(eid));
        synced
            + (lock(&self.shared.upload_retry).keys())
                .filter(|(e, _)| e == eid)
                .count()
    }

    /// Queues a push on its election's queue as the session reader does (never waits, the
    /// reply is discarded); `false` if it was dropped. `None` for a push without an election.
    #[cfg(feature = "test-hooks")]
    pub fn enqueue_push_nowait(&self, msg: HubToWarden) -> Option<bool> {
        let eid = election_of(&msg)?;
        let (tx, _) = oneshot::channel();
        Some(self.shared.enqueue(
            eid,
            Job::Push {
                msg: Box::new(msg),
                reply: Reply::Direct(tx),
                bytes: None,
                offer: None,
            },
        ))
    }

    /// Runs `Node::handle_push` through the election's queue as if the hub had sent it.
    #[cfg(feature = "test-hooks")]
    pub async fn inject_push(&self, msg: HubToWarden) -> Option<WardenToHub> {
        let Some(eid) = election_of(&msg) else {
            return self.shared.node.handle_push(msg).await;
        };
        let (tx, rx) = oneshot::channel();
        self.shared.enqueue(
            eid,
            Job::Push {
                msg: Box::new(msg),
                reply: Reply::Direct(tx),
                bytes: None,
                offer: None,
            },
        );
        rx.await.unwrap_or(None)
    }
}

/// Test hook: the per-election queues of a session over `node`, with no socket and no timers.
#[cfg(feature = "test-hooks")]
pub struct ElectionQueues<A: HubApi + 'static> {
    shared: Arc<Shared<A>>,
}

#[cfg(feature = "test-hooks")]
impl<A: HubApi + 'static> ElectionQueues<A> {
    pub fn new(node: Node<A>, timeouts: NodeTimeouts) -> Self {
        let shared = Arc::new(Shared {
            node,
            ws_url: String::new(),
            timeouts,
            stop: watch::Sender::new(false),
            queues: Mutex::default(),
            reconcile_queued: Mutex::default(),
            synced: Mutex::default(),
            workers: Mutex::default(),
            link: Arc::default(),
            upload_retry: Mutex::default(),
            inbound: Arc::default(),
            latest_offers: Mutex::default(),
            offer_seq: AtomicU64::new(0),
        });
        ElectionQueues { shared }
    }

    /// Queues `msg` as the session reader queues a hub push; the answer's receiver, which errs
    /// if the push is dropped or skipped unanswered. `None` for a push without an election.
    pub fn push(&self, msg: HubToWarden) -> Option<oneshot::Receiver<Option<WardenToHub>>> {
        let eid = election_of(&msg)?;
        let (tx, rx) = oneshot::channel();
        (self.shared).enqueue_push(eid, msg, Reply::Direct(tx), None);
        Some(rx)
    }

    pub fn node(&self) -> &Node<A> {
        &self.shared.node
    }
}

#[cfg(feature = "test-hooks")]
impl<A: HubApi + 'static> Drop for ElectionQueues<A> {
    fn drop(&mut self) {
        self.shared.stop.send_replace(true);
        self.shared.abort_workers();
    }
}

impl Drop for WardenHandle {
    fn drop(&mut self) {
        // A handle dropped without shutdown/kill must not leave tasks behind.
        self.shared.stop.send_replace(true);
        if !self.main.is_empty() {
            self.shared.node.core.dead.send_replace(true);
        }
        for h in self.main.drain(..) {
            h.abort();
        }
        self.shared.abort_workers();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initiated_ids_have_bit_63_and_hub_ids_do_not() {
        for c in [0u64, 1, 2, 1 << 40, u64::MAX] {
            assert_ne!(initiated_id(c) & INITIATED_BIT, 0);
        }
        assert_ne!(initiated_id(1), initiated_id(2));
    }

    #[test]
    fn frame_bytes_equal_the_encoded_frame() {
        let msgs = [
            WardenToHub::Ok,
            WardenToHub::Error {
                code: ErrorCode::Busy,
                detail: "x".repeat(300),
            },
        ];
        for id in [0u64, 1, 127, 128, 1 << 40, initiated_id(5)] {
            for msg in &msgs {
                let want = encode(&Frame {
                    id,
                    msg: msg.clone(),
                })
                .unwrap();
                assert_eq!(frame_bytes(id, &encode(msg).unwrap()).unwrap(), want);
            }
        }
    }

    #[test]
    fn a_budget_takes_one_message_of_any_size_and_then_only_what_fits() {
        let b = AtomicUsize::new(0);
        assert!(reserve(&b, 1000, 100), "an empty budget takes anything");
        assert!(!reserve(&b, 1, 100));
        b.store(60, Ordering::Release);
        assert!(reserve(&b, 40, 100));
        assert!(!reserve(&b, 1, 100));
        assert_eq!(b.load(Ordering::Acquire), 100);
    }

    #[test]
    fn reconnect_delays_double_up_to_the_cap_of_5_s() {
        let t = NodeTimeouts::default();
        assert_eq!(t.backoff_max, Duration::from_secs(5));
        let mut d = t.backoff_min;
        // However long the hub is away, a warden sleeps at most about 6 s between attempts.
        for _ in 0..1000 {
            assert!(jitter(d) <= t.backoff_max.mul_f64(1.2));
            d = next_backoff(d, t.backoff_max);
        }
        assert_eq!(d, t.backoff_max);
        assert_eq!(next_backoff(Duration::MAX, t.backoff_max), t.backoff_max);
    }

    #[test]
    fn jitter_stays_within_20_percent() {
        for _ in 0..100 {
            let d = jitter(Duration::from_millis(1000));
            assert!(d >= Duration::from_millis(800) && d <= Duration::from_millis(1200));
        }
    }
}
