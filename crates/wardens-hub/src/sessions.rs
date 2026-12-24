//! Warden WebSocket sessions (D9): challenge auth, one live session per warden, request ids.
//!
//! Frame id rules (normative). (1) Hub-chosen ids are 1, 2, 3, ... per connection and never
//! have bit 63 set. (2) Warden-chosen ids always have bit 63 set. (3) A warden frame without
//! bit 63 is a response to the hub push with that id; a warden frame with bit 63 is
//! warden-initiated. The hub never classifies by message type. (4) The hub sends a frame back
//! only for warden-initiated frames (`Ok` or `Error`, same id); it sends nothing in reply to a
//! response. (6) `Challenge`, `SessionAuth` and `SessionAccepted` all use id 0. (8) The hub
//! routes `ElectionKey`/`CustodyAck`/`PartialResult`/`Abstain` by the
//! `election_id` in the payload and `Ok`/`Error` by the election recorded for the push id.
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinSet;
use wardens_protocol::session::verify_session;
use wardens_protocol::transfer::{
    Reassembler, chunks_of_parts, finish, needs_chunks, transfer_digest,
};
use wardens_protocol::wire::{
    ErrorCode, Frame, HubToWarden, MAX_TRANSFER_BYTES, MAX_WS_MESSAGE_BYTES, PROTOCOL_VERSION,
    WardenToHub, decode, encode, hex32,
};
use wardens_protocol::{Digest, ElectionId, WardenId};

use crate::AppState;
use crate::worker::ElectionCmd;

/// Builds the worker command for a warden-initiated frame once the reply channel exists.
type MakeCmd = Box<dyn FnOnce(oneshot::Sender<HubToWarden>) -> ElectionCmd + Send>;

/// Bit 63 marks warden-initiated frame ids.
pub const WARDEN_ID_BIT: u64 = 1 << 63;
/// Upper bound for flushing already-queued frames once the hub is dead.
const FLUSH_ON_DEATH: std::time::Duration = std::time::Duration::from_secs(2);
/// Outstanding push ids kept per session; the oldest are forgotten beyond this.
const MAX_OUTSTANDING: usize = 4096;
/// Largest accepted `SessionAuth` frame: a 32-byte key, a 7,856-byte signature and postcard
/// framing. Anything larger is dropped before it is decoded.
const MAX_AUTH_FRAME: usize = 16 * 1024;
/// Frames queued per session. A warden that falls this far behind is disconnected rather than
/// buffered without bound; it reconnects and catches up (D6.8), and pushes never block.
pub const SESSION_QUEUE: usize = 64;
/// Slots of a session's outbound queue an announcement never takes, so a hint never displaces
/// an offer or a commit, nor closes the session (SPEC.md "Batches").
pub const HINT_RESERVE: usize = 8;
/// Warden-initiated frames of one session being handled at once; more get `Busy` at once, so
/// a warden cannot queue unbounded work (each frame may hold a proof) on the hub.
pub const MAX_PENDING_FRAMES: usize = 32;
/// Largest message a warden sends in chunks: a Ready listing one 64-byte entry per census voter.
pub const MAX_WARDEN_TRANSFER: usize =
    64 * wardens_protocol::params::MAX_CENSUS as usize + (1 << 20);

/// A push encoded once and shared by every session it goes to. postcard encodes
/// `Frame { id, msg }` as `varint(id) || msg`, so only the id prefix is per session.
#[derive(Clone)]
pub struct EncodedPush {
    election: Option<ElectionId>,
    msg: Bytes,
    /// Transfer digest of a message sent in chunks.
    digest: Option<Digest>,
}

impl EncodedPush {
    /// `None` if the message does not encode or exceeds `MAX_TRANSFER_BYTES` (logged).
    pub fn new(msg: &HubToWarden) -> Option<EncodedPush> {
        let bytes = encode(msg).ok()?;
        if bytes.len() > MAX_TRANSFER_BYTES {
            tracing::error!(
                bytes = bytes.len(),
                "push over MAX_TRANSFER_BYTES; not sent"
            );
            return None;
        }
        Some(EncodedPush {
            election: push_election(msg),
            digest: needs_chunks(&bytes).then(|| transfer_digest(&bytes)),
            msg: Bytes::from(bytes),
        })
    }

    /// Encoded size of the message (the frame adds only its id).
    pub fn byte_len(&self) -> usize {
        self.msg.len()
    }
}

/// A custody offer encoded for the whole committee at once: the fields before `cts` once, shared
/// by every session, and per committee index only its own encoded `cts` suffix (SPEC.md
/// "Custody"). No session is given another member's ciphertexts.
#[derive(Clone)]
pub struct EncodedOffer {
    election: Option<ElectionId>,
    batch_no: u32,
    head: Bytes,
    /// Per index - 1: the encoded `cts` and the transfer digest of `head || tail` if chunked.
    tails: Vec<(Bytes, Option<Digest>)>,
}

impl EncodedOffer {
    /// `offer` must be a `CustodyOffer` with empty `cts`; `cts[i - 1]` are committee index `i`'s
    /// own ciphertexts. `None` if it does not encode or exceeds `MAX_TRANSFER_BYTES` (logged).
    pub fn new(offer: &HubToWarden, cts: &[Vec<Vec<u8>>]) -> Option<EncodedOffer> {
        if !matches!(offer, HubToWarden::CustodyOffer { cts, .. } if cts.is_empty()) {
            return None;
        }
        let mut head = encode(offer).ok()?;
        // postcard writes the empty `cts` last, as the single byte varint(0).
        if head.pop() != Some(0) {
            return None;
        }
        let mut prefix =
            wardens_crypto::hash::HashStream::new(wardens_protocol::tags::hash::TRANSFER);
        prefix.update(&head);
        let mut tails = Vec::with_capacity(cts.len());
        for own in cts {
            let tail = encode(own).ok()?;
            let len = head.len().saturating_add(tail.len());
            if len > MAX_TRANSFER_BYTES {
                tracing::error!(bytes = len, "offer over MAX_TRANSFER_BYTES; not sent");
                return None;
            }
            let digest = (len > wardens_protocol::wire::CHUNK_BYTES).then(|| {
                let mut h = prefix.clone();
                h.update(&tail);
                h.finalize()
            });
            tails.push((Bytes::from(tail), digest));
        }
        let HubToWarden::CustodyOffer { batch_no, .. } = offer else {
            return None;
        };
        Some(EncodedOffer {
            election: push_election(offer),
            batch_no: *batch_no,
            head: Bytes::from(head),
            tails,
        })
    }
}

impl std::fmt::Debug for EncodedOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncodedOffer")
            .field("bytes", &self.head.len())
            .field("members", &self.tails.len())
            .finish()
    }
}

impl std::fmt::Debug for EncodedPush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncodedPush")
            .field("bytes", &self.msg.len())
            .finish()
    }
}

/// One queued push; the session writes `varint(id) || msg || tail`, or its chunks. `tail` is a
/// custody offer's per-member suffix, empty for every other push.
struct Outbound {
    id: u64,
    msg: Bytes,
    tail: Bytes,
    digest: Option<Digest>,
    /// A custody offer's election and batch, measured when written (SPEC.md "Sizing under load").
    offer: Option<(ElectionId, u32)>,
    queued_at: tokio::time::Instant,
}

/// The WebSocket messages of one queued push: the frame itself, or one frame per chunk.
fn wire_frames(out: &Outbound) -> Box<dyn Iterator<Item = Vec<u8>> + Send + '_> {
    match out.digest {
        None => Box::new(frame_bytes(out.id, &out.msg, &out.tail).into_iter()),
        Some(digest) => Box::new(
            chunks_of_parts(&out.msg, &out.tail, digest).filter_map(|c| {
                encode(&Frame {
                    id: out.id,
                    msg: HubToWarden::Chunk(c),
                })
                .ok()
            }),
        ),
    }
}

/// The bytes of `Frame { id, msg }` from an already encoded `msg = head || tail`.
fn frame_bytes(id: u64, head: &[u8], tail: &[u8]) -> Option<Vec<u8>> {
    let mut out = encode(&id).ok()?;
    out.extend_from_slice(head);
    out.extend_from_slice(tail);
    Some(out)
}

struct SessionEntry {
    conn_id: u64,
    /// This connection's fetch token (`SessionAccepted`): the member's seats on the body route.
    fetch_token: [u8; 32],
    tx: mpsc::Sender<Outbound>,
    /// Wakes the session task to close the socket (outbound queue overflow).
    kick: Arc<Notify>,
    next_id: u64,
    outstanding: BTreeMap<u64, ElectionId>,
}

/// What [`Sessions::queue`] queues: a push, an offer (measured when written) or an
/// announcement.
enum Queued {
    Push,
    Offer(Option<(ElectionId, u32)>),
    Hint,
}

/// Live sessions by warden id.
pub struct Sessions {
    inner: Mutex<HashMap<WardenId, SessionEntry>>,
    next_conn: AtomicU64,
    /// When each warden's last session ended; one never seen counts from `started`.
    gone: Mutex<HashMap<WardenId, std::time::Instant>>,
    started: std::time::Instant,
    /// Announcements dropped for want of room in a session's queue, since start-up.
    hints_dropped: AtomicU64,
}

impl Default for Sessions {
    fn default() -> Self {
        Sessions {
            inner: Mutex::default(),
            next_conn: AtomicU64::new(0),
            gone: Mutex::default(),
            started: std::time::Instant::now(),
            hints_dropped: AtomicU64::new(0),
        }
    }
}

fn push_election(msg: &HubToWarden) -> Option<ElectionId> {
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

impl Sessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<WardenId, SessionEntry>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn is_connected(&self, id: &WardenId) -> bool {
        self.lock().contains_key(id)
    }

    /// The warden whose live session holds `token`, if any.
    pub fn member_of_token(&self, token: &[u8; 32]) -> Option<WardenId> {
        self.lock()
            .iter()
            .find(|(_, e)| e.fetch_token == *token)
            .map(|(id, _)| *id)
    }

    /// Sends a push with a fresh request id; records the id as outstanding for this session.
    pub fn push(&self, id: &WardenId, msg: HubToWarden) -> Option<u64> {
        self.push_encoded(id, &EncodedPush::new(&msg)?)
    }

    /// [`Sessions::push`] of an already encoded message (one encoding for a whole committee).
    /// Never waits: if the session's queue is full the session is dropped and closed.
    pub fn push_encoded(&self, id: &WardenId, push: &EncodedPush) -> Option<u64> {
        self.queue(
            id,
            push.election,
            push.msg.clone(),
            Bytes::new(),
            push.digest,
            Queued::Push,
        )
    }

    /// Queues an announcement only while the session's queue keeps [`HINT_RESERVE`] free slots;
    /// else drops it and counts it. Never closes the session; no answer is awaited.
    pub fn push_hint(&self, id: &WardenId, push: &EncodedPush) -> Option<u64> {
        let r = self.queue(
            id,
            None,
            push.msg.clone(),
            Bytes::new(),
            push.digest,
            Queued::Hint,
        );
        if r.is_none() && self.is_connected(id) {
            self.hints_dropped.fetch_add(1, Ordering::Relaxed);
        }
        r
    }

    /// Announcements dropped since start-up ([`Sessions::push_hint`]).
    pub fn hints_dropped(&self) -> u64 {
        self.hints_dropped.load(Ordering::Relaxed)
    }

    /// Pushes `offer` to member `id` at committee `index`, with that index's own ciphertexts only.
    pub fn push_offer(&self, id: &WardenId, offer: &EncodedOffer, index: u8) -> Option<u64> {
        let (tail, digest) = usize::from(index)
            .checked_sub(1)
            .and_then(|i| offer.tails.get(i))?;
        let measured = offer.election.map(|e| (e, offer.batch_no));
        self.queue(
            id,
            offer.election,
            offer.head.clone(),
            tail.clone(),
            *digest,
            Queued::Offer(measured),
        )
    }

    fn queue(
        &self,
        id: &WardenId,
        election: Option<ElectionId>,
        msg: Bytes,
        tail: Bytes,
        digest: Option<Digest>,
        kind: Queued,
    ) -> Option<u64> {
        let hint = matches!(kind, Queued::Hint);
        let offer = match kind {
            Queued::Offer(o) => o,
            Queued::Push | Queued::Hint => None,
        };
        let mut map = self.lock();
        let e = map.get_mut(id)?;
        if hint && e.tx.capacity() <= HINT_RESERVE {
            return None;
        }
        let frame_id = e.next_id;
        e.next_id = if e.next_id + 1 >= WARDEN_ID_BIT {
            1
        } else {
            e.next_id + 1
        };
        let out = Outbound {
            id: frame_id,
            msg,
            tail,
            digest,
            offer,
            queued_at: tokio::time::Instant::now(),
        };
        match e.tx.try_send(out) {
            Ok(()) => {
                if let Some(eid) = election {
                    e.outstanding.insert(frame_id, eid);
                    while e.outstanding.len() > MAX_OUTSTANDING {
                        e.outstanding.pop_first();
                    }
                }
                Some(frame_id)
            }
            Err(TrySendError::Full(_)) if hint => None,
            Err(TrySendError::Full(_)) => {
                tracing::warn!(warden = %hex32(id), "outbound queue full; closing the session");
                if let Some(e) = map.remove(id) {
                    self.mark_gone(id);
                    e.kick.notify_one();
                }
                None
            }
            Err(TrySendError::Closed(_)) => None,
        }
    }

    /// Registers a new session, replacing (and so closing) any older one for this warden.
    /// `SessionAccepted` is queued first so no push can precede it.
    fn register(&self, id: WardenId) -> Option<(u64, mpsc::Receiver<Outbound>, Arc<Notify>)> {
        let (tx, rx) = mpsc::channel(SESSION_QUEUE);
        let mut fetch_token = [0u8; 32];
        wardens_crypto::os_rng().fill_bytes(&mut fetch_token);
        let accepted = encode(&HubToWarden::SessionAccepted {
            warden_id: id,
            fetch_token,
        })
        .ok()?;
        tx.try_send(Outbound {
            id: 0,
            msg: Bytes::from(accepted),
            tail: Bytes::new(),
            digest: None,
            offer: None,
            queued_at: tokio::time::Instant::now(),
        })
        .ok()?;
        let conn_id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let kick = Arc::new(Notify::new());
        self.lock().insert(
            id,
            SessionEntry {
                conn_id,
                fetch_token,
                tx,
                kick: kick.clone(),
                next_id: 1,
                outstanding: BTreeMap::new(),
            },
        );
        Some((conn_id, rx, kick))
    }

    fn unregister(&self, id: &WardenId, conn_id: u64) {
        let mut map = self.lock();
        if map.get(id).is_some_and(|e| e.conn_id == conn_id) {
            map.remove(id);
            self.mark_gone(id);
        }
    }

    fn mark_gone(&self, id: &WardenId) {
        self.gone
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(*id, std::time::Instant::now());
    }

    /// Connected, or disconnected (or not seen since the hub started) for less than `grace`.
    pub fn connected_within(&self, id: &WardenId, grace: std::time::Duration) -> bool {
        if self.is_connected(id) {
            return true;
        }
        let since = self
            .gone
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .copied()
            .unwrap_or(self.started);
        since.elapsed() < grace
    }

    /// Removes and returns the election of an outstanding push of this connection.
    fn take_outstanding(&self, id: &WardenId, conn_id: u64, frame_id: u64) -> Option<ElectionId> {
        let mut map = self.lock();
        let e = map.get_mut(id).filter(|e| e.conn_id == conn_id)?;
        e.outstanding.remove(&frame_id)
    }
}

/// `GET /v1/wardens/session`.
pub async fn ws_handler(ws: WebSocketUpgrade, State(app): State<AppState>) -> Response {
    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, app))
}

fn binary(frame: &Frame<HubToWarden>) -> Option<Message> {
    encode(frame).ok().map(|b| Message::Binary(b.into()))
}

/// Sends `m`, giving up when the session is kicked (a stalled socket must not pin it).
async fn send_or_kicked<S>(sink: &mut S, kick: &Notify, m: Message) -> bool
where
    S: futures_util::Sink<Message> + Unpin,
{
    tokio::select! {
        biased;
        _ = kick.notified() => false,
        r = sink.send(m) => r.is_ok(),
    }
}

async fn handle_socket(socket: WebSocket, app: AppState) {
    if app.dead.is_dead() {
        return;
    }
    let (mut sink, mut stream) = socket.split();
    let mut challenge = [0u8; 32];
    wardens_crypto::os_rng().fill_bytes(&mut challenge);
    let Some(first) = binary(&Frame {
        id: 0,
        msg: HubToWarden::Challenge {
            challenge,
            protocol: PROTOCOL_VERSION,
        },
    }) else {
        return;
    };
    if sink.send(first).await.is_err() {
        return;
    }
    // Authentication: the first warden frame must be a valid SessionAuth; on any failure the
    // socket is dropped without sending anything else (AC-E17).
    let first = tokio::select! {
        biased;
        _ = app.dead.wait() => return,
        r = tokio::time::timeout(app.config.timeouts.auth_timeout, stream.next()) => r,
    };
    let Ok(Some(Ok(Message::Binary(bytes)))) = first else {
        return;
    };
    if bytes.len() > MAX_AUTH_FRAME {
        return;
    }
    let Ok(Frame {
        msg:
            WardenToHub::SessionAuth {
                slh_pk,
                sig,
                protocol,
            },
        ..
    }) = decode::<Frame<WardenToHub>>(&bytes)
    else {
        return;
    };
    if protocol != PROTOCOL_VERSION {
        tracing::warn!(protocol, "warden speaks another session protocol; refused");
        let refusal = binary(&Frame {
            id: 0,
            msg: HubToWarden::Error {
                code: ErrorCode::ProtocolVersion,
                detail: format!(
                    "warden speaks session protocol {protocol}, this hub {PROTOCOL_VERSION}; upgrade both together"
                ),
            },
        });
        if let Some(m) = refusal {
            let _ = sink.send(m).await;
        }
        return;
    }
    let verify_app = app.clone();
    let verified = tokio::task::spawn_blocking(move || {
        verify_session(&challenge, &slh_pk, &sig, &verify_app.registry.trusted)
    })
    .await;
    let warden = match verified {
        Ok(Ok(id)) => id,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "session authentication failed");
            return;
        }
        Err(_) => return,
    };
    if app.dead.is_dead() {
        return;
    }
    let Some((conn_id, mut rx, kick)) = app.sessions.register(warden) else {
        return;
    };
    tracing::info!(warden = %hex32(&warden), "warden session accepted");
    let since = crate::now_ms();
    if let Err(e) = app
        .db
        .write(move |c| crate::store::session_opened(c, &warden, since))
        .await
    {
        tracing::warn!(error = %e, "warden session time not stored");
    }
    app.notify_connected(&warden);

    let mut pending: JoinSet<(u64, HubToWarden)> = JoinSet::new();
    let mut reassembler = Reassembler::with_limit(MAX_WARDEN_TRANSFER);
    // The share of the hub-wide transfer budget held by this session's open transfer, and when
    // that transfer is dropped if no chunk arrives.
    let mut held: Option<tokio::sync::OwnedSemaphorePermit> = None;
    let idle = app.config.timeouts.transfer_idle;
    let mut idle_at = tokio::time::Instant::now();
    let mut transfer_until = tokio::time::Instant::now();
    // A transfer answered `Busy`: its remaining chunks are dropped, the session stays.
    let mut discard: Option<u64> = None;
    // One session holds at most a third of the budget, so any two leave room for a third.
    let share_kib = u32::try_from(app.config.transfer_budget / 3 / 1024).unwrap_or(u32::MAX);
    loop {
        tokio::select! {
            biased;
            _ = app.dead.wait() => {
                // Frames handed to this session before the hub died still go out (as bytes
                // already in a crashed process's socket buffer would), then the socket closes.
                let flush = async {
                    while let Ok(out) = rx.try_recv() {
                        for bytes in wire_frames(&out) {
                            if sink.send(Message::Binary(bytes.into())).await.is_err() {
                                return;
                            }
                        }
                    }
                };
                let _ = tokio::time::timeout(FLUSH_ON_DEATH, flush).await;
                break;
            }
            _ = kick.notified() => break,
            _ = tokio::time::sleep_until(idle_at), if held.is_some() => {
                tracing::warn!(warden = %hex32(&warden), "chunked transfer idle; closing");
                break;
            }
            out = rx.recv() => match out {
                Some(out) => {
                    let started = tokio::time::Instant::now();
                    let mut sent = true;
                    for bytes in wire_frames(&out) {
                        if !send_or_kicked(&mut sink, &kick, Message::Binary(bytes.into())).await {
                            sent = false;
                            break;
                        }
                    }
                    if !sent {
                        break;
                    }
                    if let Some((eid, n)) = out.offer {
                        let times = crate::metrics::PushTimes {
                            bytes: (out.msg.len() + out.tail.len()) as u64,
                            queued: started.saturating_duration_since(out.queued_at),
                            writing: started.elapsed(),
                        };
                        app.metrics.push(&warden, &eid, n, times);
                    }
                }
                // Replaced by a newer session (or the hub dropped it).
                None => break,
            },
            Some(Ok((id, reply))) = pending.join_next() => {
                let Some(m) = binary(&Frame { id, msg: reply }) else { continue };
                if !send_or_kicked(&mut sink, &kick, m).await {
                    break;
                }
            }
            incoming = stream.next() => match incoming {
                Some(Ok(Message::Binary(bytes))) => {
                    let Ok(Ok(frame)) = crate::decode_off_executor::<Frame<WardenToHub>>(bytes).await
                    else {
                        tracing::warn!(warden = %hex32(&warden), "undecodable frame; closing");
                        break;
                    };
                    let frame = match frame {
                        Frame { id, msg: WardenToHub::Chunk(c) } => {
                            let last = c.offset.saturating_add(c.data.len() as u64) >= c.total;
                            if discard == Some(id) {
                                if last {
                                    discard = None;
                                }
                                continue;
                            }
                            let now = tokio::time::Instant::now();
                            if !reassembler.is_open() {
                                transfer_until = now + app.config.timeouts.transfer_deadline;
                            }
                            if now >= transfer_until {
                                tracing::warn!(warden = %hex32(&warden), "chunked transfer too slow; closing");
                                break;
                            }
                            // The budget is charged on bytes received (KiB), not on the declared
                            // total. A chunk over this session's share, or that finds no room
                            // within transfer_idle (FIFO), drops its transfer with `Busy`.
                            let kib = u32::try_from(c.data.len().div_ceil(1024)).unwrap_or(u32::MAX);
                            let mine = held.as_ref().map_or(0, |h| h.num_permits());
                            let room = if mine.saturating_add(kib as usize) > share_kib as usize {
                                None
                            } else {
                                tokio::time::timeout(idle, app.transfers.clone().acquire_many_owned(kib))
                                    .await
                                    .ok()
                                    .and_then(Result::ok)
                            };
                            match (room, held.as_mut()) {
                                (Some(p), Some(h)) => h.merge(p),
                                (Some(p), None) => held = Some(p),
                                (None, _) => {
                                    tracing::warn!(warden = %hex32(&warden),
                                        "no room for a chunked transfer in this session's share of the budget; Busy");
                                    held = None;
                                    reassembler = Reassembler::with_limit(MAX_WARDEN_TRANSFER);
                                    discard = (!last).then_some(id);
                                    let busy = HubToWarden::Error {
                                        code: ErrorCode::Busy,
                                        detail: "no room in the hub transfer budget; send again later".into(),
                                    };
                                    if let Some(m) = binary(&Frame { id, msg: busy })
                                        && !send_or_kicked(&mut sink, &kick, m).await
                                    {
                                        break;
                                    }
                                    continue;
                                }
                            }
                            idle_at = tokio::time::Instant::now() + idle;
                            match reassembler.push(id, c) {
                            Ok(None) => continue,
                            Ok(Some((whole, digest))) => {
                                held = None;
                                let msg = tokio::task::spawn_blocking(move || {
                                    finish::<WardenToHub>(&whole, &digest)
                                })
                                .await;
                                match msg {
                                    Ok(Ok(msg)) if !matches!(msg, WardenToHub::Chunk(_)) => {
                                        Frame { id, msg }
                                    }
                                    _ => {
                                        tracing::warn!(warden = %hex32(&warden), "bad chunked message; closing");
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::warn!(warden = %hex32(&warden), error = %e, "bad chunk; closing");
                                break;
                            }
                            }
                        }
                        f => f,
                    };
                    on_frame(&app, &warden, conn_id, frame, &mut pending);
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Text(_))) | Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
            },
        }
    }
    app.sessions.unregister(&warden, conn_id);
    tracing::info!(warden = %hex32(&warden), "warden session closed");
    let now = crate::now_ms();
    if let Err(e) = app
        .db
        .write(move |c| crate::store::session_closed(c, &warden, since, now))
        .await
    {
        tracing::warn!(error = %e, "warden session time not stored");
    }
}

fn on_frame(
    app: &AppState,
    from: &WardenId,
    conn_id: u64,
    frame: Frame<WardenToHub>,
    pending: &mut JoinSet<(u64, HubToWarden)>,
) {
    let Frame { id, msg } = frame;
    if id & WARDEN_ID_BIT == 0 {
        on_response(app, from, conn_id, id, msg);
        return;
    }
    if pending.len() >= MAX_PENDING_FRAMES {
        pending.spawn(async move {
            (
                id,
                HubToWarden::Error {
                    code: ErrorCode::Busy,
                    detail: "too many frames in progress on this session".into(),
                },
            )
        });
        return;
    }
    // Warden-initiated: only tally messages; answered with Ok/Error under the same id.
    let (eid, make): (ElectionId, MakeCmd) = match msg {
        WardenToHub::PartialResult(partial) => {
            let from = *from;
            (
                partial.election_id,
                Box::new(move |reply| ElectionCmd::Partial {
                    from,
                    partial,
                    reply,
                }),
            )
        }
        WardenToHub::Abstain(abstain) => {
            let from = *from;
            (
                abstain.election_id,
                Box::new(move |reply| ElectionCmd::Abstain {
                    from,
                    abstain,
                    reply,
                }),
            )
        }
        WardenToHub::FreezeAck(ack) => {
            let from = *from;
            (
                ack.freeze.election_id,
                Box::new(move |reply| ElectionCmd::FreezeAck { from, ack, reply }),
            )
        }
        WardenToHub::Ready(ready) => {
            let from = *from;
            (
                ready.election_id,
                Box::new(move |reply| ElectionCmd::Ready { from, ready, reply }),
            )
        }
        WardenToHub::Complaint {
            election_id,
            index,
            digest,
            proof,
            sig,
        } => {
            let (app, from) = (app.clone(), *from);
            pending.spawn(async move {
                let upload = Upload {
                    index,
                    digest,
                    proof,
                    sig,
                };
                let r = check_complaint(app, from, election_id, upload).await;
                (id, r)
            });
            return;
        }
        WardenToHub::Progress(progress) => {
            let from = *from;
            (
                progress.election_id,
                Box::new(move |reply| ElectionCmd::Progress {
                    from,
                    progress,
                    reply,
                }),
            )
        }
        WardenToHub::FetchCiphertexts {
            election_id,
            batch_no,
            d_b,
        } => {
            let (app, from) = (app.clone(), *from);
            pending.spawn(async move {
                let r = fetch_ciphertexts(app, from, conn_id, election_id, batch_no, d_b).await;
                (id, r)
            });
            return;
        }
        WardenToHub::EnvelopesChecked {
            election_id,
            verified,
            failed,
        } => {
            let r = checked(app, *from, election_id, verified, failed);
            let app = app.clone();
            pending.spawn(async move {
                let r = match r {
                    Some(r) => r,
                    None => terminal_or_missing(&app, &election_id).await,
                };
                (id, r)
            });
            return;
        }
        // Reassembled before this point; a NACK and `BodiesMissing` answer an offer.
        WardenToHub::Ok
        | WardenToHub::Error { .. }
        | WardenToHub::Chunk(_)
        | WardenToHub::CustodyNack(_)
        | WardenToHub::BodiesMissing { .. } => return,
        WardenToHub::SessionAuth { .. }
        | WardenToHub::ElectionKey(_)
        | WardenToHub::CustodyAck(_) => {
            pending.spawn(async move {
                (
                    id,
                    HubToWarden::Error {
                        code: ErrorCode::BadRequest,
                        detail: "not a warden-initiated message".into(),
                    },
                )
            });
            return;
        }
    };
    let app = app.clone();
    pending.spawn(async move {
        let reply = match app.worker(&eid) {
            Some(handle) => {
                let (tx, rx) = oneshot::channel();
                match handle.cmds.try_send(make(tx)) {
                    Ok(()) => match rx.await {
                        Ok(r) => r,
                        Err(_) => terminal_or_missing(&app, &eid).await,
                    },
                    Err(TrySendError::Full(_)) => HubToWarden::Error {
                        code: ErrorCode::Busy,
                        detail: "election worker queue full".into(),
                    },
                    Err(TrySendError::Closed(_)) => terminal_or_missing(&app, &eid).await,
                }
            }
            None => terminal_or_missing(&app, &eid).await,
        };
        (id, reply)
    });
}

/// A member's report of announced bodies, handed to its election's worker; `None` when the
/// election has no worker. Answered at once: the report is a hint.
fn checked(
    app: &AppState,
    from: WardenId,
    eid: ElectionId,
    verified: Vec<Digest>,
    failed: Vec<(Digest, ErrorCode)>,
) -> Option<HubToWarden> {
    if verified.len().saturating_add(failed.len()) > wardens_protocol::wire::MAX_CHECKED_ITEMS {
        return Some(hub_err(
            ErrorCode::BadRequest,
            "over MAX_CHECKED_ITEMS digests",
        ));
    }
    let handle = app.worker(&eid)?;
    match handle.cmds.try_send(ElectionCmd::Checked {
        from,
        verified,
        failed,
    }) {
        Ok(()) => Some(HubToWarden::Ok),
        Err(TrySendError::Full(_)) => Some(hub_err(ErrorCode::Busy, "election worker queue full")),
        Err(TrySendError::Closed(_)) => None,
    }
}

fn hub_err(code: ErrorCode, detail: impl Into<String>) -> HubToWarden {
    HubToWarden::Error {
        code,
        detail: detail.into(),
    }
}

/// Complaints being checked, by `(election, index, package)`: one check of each at a time.
#[derive(Default)]
pub struct ComplaintsInFlight(Mutex<std::collections::HashSet<(ElectionId, u8, Digest)>>);

/// A claimed [`ComplaintsInFlight`] key, released on drop.
struct InFlightComplaint<'a> {
    set: &'a ComplaintsInFlight,
    key: (ElectionId, u8, Digest),
}

impl ComplaintsInFlight {
    fn claim(&self, key: (ElectionId, u8, Digest)) -> Option<InFlightComplaint<'_>> {
        let new = self.0.lock().unwrap_or_else(|p| p.into_inner()).insert(key);
        // Built only when claimed: a dropped guard releases its key.
        new.then(|| InFlightComplaint { set: self, key })
    }
}

impl Drop for InFlightComplaint<'_> {
    fn drop(&mut self) {
        let mut set = self.set.0.lock().unwrap_or_else(|p| p.into_inner());
        set.remove(&self.key);
    }
}

/// What the store says of an uploaded complaint before it is checked.
enum Loaded {
    /// This warden's complaints are refused (an earlier one failed its check).
    Banned,
    /// Nothing to check: this proof is stored, or the stored one stays (signed by the warden's
    /// Ready, or the Ready is frozen).
    Settled,
    /// Check it against the package: the warden's key, the package bytes.
    Check(Vec<u8>, Vec<u8>),
    NoKey,
    /// The package left quarantine without being logged.
    Gone,
    Unknown,
}

/// A complaint upload as the warden sent it.
struct Upload {
    index: u8,
    digest: wardens_protocol::Digest,
    proof: Vec<u8>,
    sig: Vec<u8>,
}

/// An uploaded complaint, checked off the election worker on the hub-wide pool, then handed to
/// the worker, which stores it (rejecting a held package) or refuses the warden. Every cheap
/// refusal comes before a check permit; only a proof the verifier finds invalid, in an upload
/// the warden signed, refuses its warden, never a failure of the hub's own or an unsigned
/// upload (SPEC.md "Admission-time complaints").
async fn check_complaint(
    app: AppState,
    from: WardenId,
    eid: ElectionId,
    up: Upload,
) -> HubToWarden {
    use wardens_protocol::complaint::{
        ComplaintError, complaint_digest, verify_complaint, verify_upload,
    };
    let Upload {
        index,
        digest,
        proof,
        sig,
    } = up;
    use wardens_protocol::crypto::lattice::Matrix;
    let Some(handle) = app.worker(&eid) else {
        return terminal_or_missing(&app, &eid).await;
    };
    let params = match app.ctx(&eid).await {
        Ok(Some(ctx)) => ctx.params.clone(),
        _ => return terminal_or_missing(&app, &eid).await,
    };
    if params.member(index) != Some(&from) {
        return hub_err(ErrorCode::Unauthorized, "signer is not committee[index-1]");
    }
    if proof.len() > wardens_protocol::wire::MAX_COMPLAINT_PROOF_BYTES {
        return hub_err(ErrorCode::BadRequest, "complaint proof over the cap");
    }
    // ADV-05: an upload the warden did not sign is refused and bans nobody.
    let (p2, a2) = (params.clone(), app.clone());
    let signed = tokio::task::spawn_blocking(move || {
        let ok = verify_upload(&p2, &a2.registry.trusted, index, &digest, &proof, &sig).is_ok();
        (ok, proof)
    })
    .await;
    let proof = match signed {
        Ok((true, proof)) => proof,
        _ => {
            return hub_err(
                ErrorCode::BadSignature,
                "complaint upload not signed by this warden",
            );
        }
    };
    let Some(_claim) = app.complaints_in_flight.claim((eid, index, digest)) else {
        return hub_err(ErrorCode::Busy, "this complaint is being checked");
    };
    let bodies = app.bodies.clone();
    let (proof, loaded) = match app
        .db
        .query(move |c| {
            let loaded = (|| -> Result<Loaded, crate::store::HubStoreError> {
                if crate::store::is_banned(c, &eid, index)? {
                    return Ok(Loaded::Banned);
                }
                if let Some(stored) = crate::store::complaint_proof_digest(c, &eid, index, &digest)?
                {
                    let signed = crate::store::ready_entry_proof(c, &eid, index, &digest)?;
                    let frozen = crate::store::ready_flags(c, &eid, index)?.is_some_and(|f| f.1);
                    if stored == complaint_digest(&proof) || signed == Some(stored) || frozen {
                        return Ok(Loaded::Settled);
                    }
                }
                let ek = crate::store::keys(c, &eid)?
                    .into_iter()
                    .find(|k| k.index == index)
                    .map(|k| k.ek);
                let bytes = match crate::store::package_by_digest(c, &*bodies, &eid, &digest)? {
                    Some(b) => Some(b),
                    None => crate::store::held_package(c, &*bodies, &eid, &digest)?,
                };
                Ok(match (ek, bytes) {
                    (None, _) => Loaded::NoKey,
                    (Some(ek), Some(bytes)) => Loaded::Check(ek, bytes),
                    (_, None) if crate::store::in_quarantine(c, &eid, &digest)? => Loaded::Gone,
                    (_, None) => Loaded::Unknown,
                })
            })();
            Ok((proof, loaded))
        })
        .await
    {
        Ok((proof, Ok(l))) => (proof, l),
        Ok((_, Err(e))) => return hub_err(ErrorCode::Internal, e.to_string()),
        Err(e) => return hub_err(ErrorCode::Internal, e.to_string()),
    };
    let (ek, bytes) = match loaded {
        Loaded::Banned => {
            return hub_err(
                ErrorCode::BadRequest,
                "an earlier Ready or complaint of this warden failed its check",
            );
        }
        Loaded::Settled => return HubToWarden::Ok,
        Loaded::Check(ek, bytes) => (ek, bytes),
        Loaded::NoKey => return hub_err(ErrorCode::Internal, "no key stored for this index"),
        // Rejected or superseded: the warden drops it. Unknown: it may still be held soon.
        Loaded::Gone => {
            return hub_err(
                ErrorCode::InvalidState,
                "package left quarantine: complaint no longer needed",
            );
        }
        Loaded::Unknown => return hub_err(ErrorCode::NotFound, "unknown package"),
    };
    let Ok(permit) = app.complaint_checks.clone().acquire_owned().await else {
        return hub_err(ErrorCode::Unavailable, "hub is stopping");
    };
    let verifier = app.config.complaint_verifier.clone();
    let p2 = proof.clone();
    // `Err(None)`: the hub could not check (its matrix, its stored package, the verifier's own
    // failure); `Err(Some(why))`: the proof is invalid.
    let checked = tokio::task::spawn_blocking(move || -> Result<(), Option<String>> {
        let matrix = Matrix::for_election(&params.election_id).map_err(|_| None)?;
        let pkg = crate::store::parse_logged(&params, &bytes).map_err(|_| None)?;
        match verify_complaint(Some(&*verifier), &params, &matrix, index, &ek, &pkg, &p2) {
            Ok(()) => Ok(()),
            Err(ComplaintError::Internal(_) | ComplaintError::NoVerifier) => Err(None),
            Err(e) => Err(Some(e.to_string())),
        }
    })
    .await;
    drop(permit);
    let valid = match checked {
        Ok(Ok(())) => Ok(()),
        Ok(Err(Some(why))) => Err(why),
        // A failed check task (a panicking verifier) or a hub-side failure refuses nobody.
        Ok(Err(None)) | Err(_) => {
            tracing::error!(election = %hex32(&eid), index, "complaint could not be checked");
            return hub_err(ErrorCode::Internal, "complaint check failed");
        }
    };
    let (tx, rx) = oneshot::channel();
    match handle.cmds.try_send(ElectionCmd::Complaint {
        from,
        index,
        digest,
        proof,
        valid,
        reply: tx,
    }) {
        Ok(()) => match rx.await {
            Ok(r) => r,
            Err(_) => terminal_or_missing(&app, &eid).await,
        },
        Err(TrySendError::Full(_)) => hub_err(ErrorCode::Busy, "election worker queue full"),
        Err(TrySendError::Closed(_)) => terminal_or_missing(&app, &eid).await,
    }
}

/// Catch-up fetches being answered, by `(connection, election)`: one at a time each.
#[derive(Default)]
pub struct FetchesInFlight(Mutex<std::collections::HashSet<(u64, ElectionId)>>);

/// A claimed [`FetchesInFlight`] key, released on drop.
struct InFlightFetch<'a> {
    set: &'a FetchesInFlight,
    key: (u64, ElectionId),
}

impl FetchesInFlight {
    fn claim(&self, key: (u64, ElectionId)) -> Option<InFlightFetch<'_>> {
        let new = self.0.lock().unwrap_or_else(|p| p.into_inner()).insert(key);
        new.then(|| InFlightFetch { set: self, key })
    }
}

impl Drop for InFlightFetch<'_> {
    fn drop(&mut self) {
        let mut set = self.set.0.lock().unwrap_or_else(|p| p.into_inner());
        set.remove(&self.key);
    }
}

/// A member's catch-up fetch of its own ciphertexts of logged batch `n`, with its index taken
/// from its session identity, never from the request. Refusals and their codes are in SPEC.md
/// "Custody"; there is no partial answer.
async fn fetch_ciphertexts(
    app: AppState,
    from: WardenId,
    conn_id: u64,
    eid: ElectionId,
    n: u32,
    d_b: Digest,
) -> HubToWarden {
    let Some(_claim) = app.fetches_in_flight.claim((conn_id, eid)) else {
        return hub_err(ErrorCode::Busy, "a fetch of this election is in progress");
    };
    let params = match app.ctx(&eid).await {
        Ok(Some(ctx)) => ctx.params.clone(),
        _ => return terminal_or_missing(&app, &eid).await,
    };
    let Some(index) = params.index_of(&from) else {
        return hub_err(ErrorCode::Unauthorized, "not a member of this committee");
    };
    let found = app
        .db
        .query(move |c| crate::store::own_cts_of_batch(c, &params, n, &d_b, index))
        .await;
    use crate::store::OwnCts;
    match found {
        Ok(OwnCts::Found(cts)) => {
            #[cfg(feature = "test-hooks")]
            let cts = match app.config.tamper_catch_up_cts {
                Some(t) => {
                    app.tampered_served.fetch_add(1, Ordering::SeqCst);
                    crate::hooks::tamper_catch_up(t, cts)
                }
                None => cts,
            };
            HubToWarden::Ciphertexts {
                election_id: eid,
                batch_no: n,
                d_b,
                index,
                cts,
            }
        }
        Ok(OwnCts::NotFound) => hub_err(ErrorCode::NotFound, "no such logged batch"),
        Ok(OwnCts::Terminal(s)) => hub_err(ErrorCode::InvalidState, format!("election is {s:?}")),
        Ok(OwnCts::OtherBatch) => hub_err(ErrorCode::Conflict, "batch is logged with another D_b"),
        Ok(OwnCts::Missing) => hub_err(ErrorCode::NotFound, "ciphertexts of this batch not held"),
        Err(e) => hub_err(ErrorCode::Internal, e.to_string()),
    }
}

/// Answer for an election without a worker: terminal -> `InvalidState`, unknown -> `NotFound`.
async fn terminal_or_missing(app: &AppState, eid: &ElectionId) -> HubToWarden {
    let eid = *eid;
    match app
        .db
        .query(move |c| crate::store::election_state(c, &eid))
        .await
    {
        Ok(Some(state)) => HubToWarden::Error {
            code: ErrorCode::InvalidState,
            detail: format!("election is {state:?}"),
        },
        Ok(None) => HubToWarden::Error {
            code: ErrorCode::NotFound,
            detail: "election not found".into(),
        },
        Err(e) => HubToWarden::Error {
            code: ErrorCode::Internal,
            detail: e.to_string(),
        },
    }
}

fn on_response(app: &AppState, from: &WardenId, conn_id: u64, id: u64, msg: WardenToHub) {
    let Some(push_eid) = app.sessions.take_outstanding(from, conn_id, id) else {
        tracing::debug!(warden = %hex32(from), id, "response to an unknown push id dropped");
        return;
    };
    let from = *from;
    let route = |eid: &ElectionId, cmd: ElectionCmd| {
        // A full queue drops the response, counted and warned of: a reconnect re-pushes and a
        // reconciliation re-sends stored messages, but a connected member's ack waits for the
        // offer's timeout and its NACK is missed.
        let Some(h) = app.worker(eid) else { return };
        let kind = match &cmd {
            ElectionCmd::Ack { .. } => "ack",
            ElectionCmd::Nack { .. } => "NACK",
            _ => "response",
        };
        if let Err(TrySendError::Full(_)) = h.cmds.try_send(cmd)
            && let Some(n) = app.metrics.response_dropped(std::time::Instant::now())
        {
            tracing::warn!(election = %hex32(eid), warden = %hex32(&from), kind, dropped = n, "election worker queue full: warden responses dropped");
        }
    };
    match msg {
        WardenToHub::ElectionKey(key) => {
            let (reply, _) = oneshot::channel();
            route(
                &key.election_id.clone(),
                ElectionCmd::WardenKey { from, key, reply },
            );
        }
        WardenToHub::CustodyAck(ack) => {
            route(&ack.election_id.clone(), ElectionCmd::Ack { from, ack });
        }
        WardenToHub::PartialResult(partial) => {
            let (reply, _) = oneshot::channel();
            route(
                &partial.election_id.clone(),
                ElectionCmd::Partial {
                    from,
                    partial,
                    reply,
                },
            );
        }
        WardenToHub::Abstain(abstain) => {
            let (reply, _) = oneshot::channel();
            route(
                &abstain.election_id.clone(),
                ElectionCmd::Abstain {
                    from,
                    abstain,
                    reply,
                },
            );
        }
        WardenToHub::FreezeAck(ack) => {
            let (reply, _) = oneshot::channel();
            route(
                &ack.freeze.election_id.clone(),
                ElectionCmd::FreezeAck { from, ack, reply },
            );
        }
        WardenToHub::Ready(ready) => {
            let (reply, _) = oneshot::channel();
            route(
                &ready.election_id.clone(),
                ElectionCmd::Ready { from, ready, reply },
            );
        }
        WardenToHub::Progress(progress) => {
            let (reply, _) = oneshot::channel();
            route(
                &progress.election_id.clone(),
                ElectionCmd::Progress {
                    from,
                    progress,
                    reply,
                },
            );
        }
        WardenToHub::CustodyNack(nack) => {
            route(&nack.election_id.clone(), ElectionCmd::Nack { from, nack });
        }
        WardenToHub::BodiesMissing {
            election_id,
            batch_no,
            d_b,
            digests,
        } => {
            route(
                &election_id,
                ElectionCmd::Missing {
                    from,
                    frame: id,
                    batch_no,
                    d_b,
                    digests,
                },
            );
        }
        // Complaints, catch-up fetches and body reports are warden-initiated only.
        WardenToHub::Ok
        | WardenToHub::Chunk(_)
        | WardenToHub::Complaint { .. }
        | WardenToHub::FetchCiphertexts { .. }
        | WardenToHub::EnvelopesChecked { .. } => {}
        WardenToHub::Error { code, detail } => {
            match code {
                ErrorCode::ConflictingTallyInput => tracing::error!(
                    warden = %hex32(&from), election = %hex32(&push_eid), ?code, %detail,
                    "warden refused a push"
                ),
                _ => tracing::warn!(
                    warden = %hex32(&from), election = %hex32(&push_eid), ?code, %detail,
                    "warden refused a push"
                ),
            }
            // A refused custody offer ends early once no quorum can ack it (SPEC.md "Ingest queue").
            route(
                &push_eid,
                ElectionCmd::Refusal {
                    from,
                    frame: id,
                    code,
                    detail,
                },
            );
        }
        WardenToHub::SessionAuth { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardens_crypto::{WARDEN_PK_LEN, WARDEN_SIG_LEN, WardenSigningKey, os_rng};
    use wardens_protocol::session::answer_challenge;

    fn finished(eid: u8) -> HubToWarden {
        HubToWarden::Finished {
            election_id: [eid; 32],
        }
    }

    #[test]
    fn shared_push_bytes_equal_the_encoded_frame() {
        let msgs = [
            HubToWarden::SessionAccepted {
                warden_id: [3; 32],
                fetch_token: [5; 32],
            },
            finished(7),
            HubToWarden::CustodyOffer {
                election_id: [1; 32],
                batch_no: 9,
                prev_head: [2; 32],
                d_b: [4; 32],
                digests: vec![[5; 32], [6; 32]],
                body_hashes: vec![[7; 32], [8; 32]],
                cts: vec![vec![1; 1088]; 2],
            },
            HubToWarden::EnvelopesAvailable {
                election_id: [1; 32],
                first_seq: 300,
                items: vec![([5; 32], [7; 32], 70_000, 300); 3],
            },
        ];
        for msg in msgs {
            let push = EncodedPush::new(&msg).unwrap();
            for id in [0, 1, 127, 128, 300, 1 << 40, WARDEN_ID_BIT - 1] {
                let frame = Frame {
                    id,
                    msg: msg.clone(),
                };
                assert_eq!(
                    frame_bytes(id, &push.msg, &[]).unwrap(),
                    encode(&frame).unwrap()
                );
            }
        }
    }

    /// Each member's offer is the shared head and its own `cts` suffix: byte for byte the
    /// encoding of the offer with that member's ciphertexts, chunked under its own digest.
    #[test]
    fn offer_bytes_per_member_equal_the_encoded_offer() {
        let offer = |k: usize, cts: Vec<Vec<u8>>| HubToWarden::CustodyOffer {
            election_id: [1; 32],
            batch_no: 300,
            prev_head: [2; 32],
            d_b: [4; 32],
            digests: vec![[5; 32]; k],
            body_hashes: vec![[6; 32]; k],
            cts,
        };
        // 4,096 packages pass CHUNK_BYTES: the chunked digest is checked too.
        for k in [1usize, 3, 4096] {
            let cts: Vec<Vec<Vec<u8>>> = (1..=4u8).map(|i| vec![vec![i; 1088]; k]).collect();
            let shared = EncodedOffer::new(&offer(k, vec![]), &cts).unwrap();
            assert!(EncodedOffer::new(&offer(k, cts[0].clone()), &cts).is_none());
            for (i, own) in cts.iter().enumerate() {
                let whole = encode(&offer(k, own.clone())).unwrap();
                let (tail, digest) = &shared.tails[i];
                assert_eq!([&shared.head[..], &tail[..]].concat(), whole);
                assert_eq!(digest.is_some(), needs_chunks(&whole), "k = {k}");
                if let Some(d) = digest {
                    assert_eq!(*d, transfer_digest(&whole));
                }
            }
        }
    }

    /// Each connect gets its own token, and a token names its session's warden only while that
    /// session is live.
    #[test]
    fn fetch_tokens_are_fresh_per_connect_and_die_with_their_session() {
        let sessions = Sessions::default();
        let token_of = |rx: &mut mpsc::Receiver<Outbound>| match decode::<HubToWarden>(
            &rx.try_recv().unwrap().msg,
        )
        .unwrap()
        {
            HubToWarden::SessionAccepted { fetch_token, .. } => fetch_token,
            other => panic!("{other:?}"),
        };
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let (conn_a, mut rx_a, _) = sessions.register(a).unwrap();
        let (_, mut rx_b, _) = sessions.register(b).unwrap();
        let (ta, tb) = (token_of(&mut rx_a), token_of(&mut rx_b));
        assert_ne!(ta, tb);
        assert_eq!(sessions.member_of_token(&ta), Some(a));
        assert_eq!(sessions.member_of_token(&tb), Some(b));
        let (_, mut rx_a2, _) = sessions.register(a).unwrap();
        let ta2 = token_of(&mut rx_a2);
        assert_ne!(ta2, ta);
        assert_eq!(
            sessions.member_of_token(&ta),
            None,
            "the replaced session's token"
        );
        assert_eq!(sessions.member_of_token(&ta2), Some(a));
        sessions.unregister(&a, conn_a);
        assert_eq!(
            sessions.member_of_token(&ta2),
            Some(a),
            "an older conn id leaves it"
        );
        assert_eq!(sessions.member_of_token(&[0; 32]), None);
    }

    #[tokio::test]
    async fn full_session_queue_closes_only_that_session() {
        use futures_util::FutureExt;
        let sessions = Sessions::default();
        let (slow, fast) = ([1u8; 32], [2u8; 32]);
        let (_, mut slow_rx, kick) = sessions.register(slow).unwrap();
        let (_, mut fast_rx, _) = sessions.register(fast).unwrap();
        let push = EncodedPush::new(&finished(9)).unwrap();
        // `SessionAccepted` holds one slot; the rest fill up without blocking.
        for n in 1..SESSION_QUEUE {
            assert_eq!(sessions.push_encoded(&slow, &push), Some(n as u64));
            assert!(sessions.push_encoded(&fast, &push).is_some());
            fast_rx.try_recv().unwrap();
        }
        assert!(kick.notified().now_or_never().is_none());
        // The next push overflows: the session is dropped and its task kicked.
        assert_eq!(sessions.push_encoded(&slow, &push), None);
        assert!(!sessions.is_connected(&slow));
        assert!(kick.notified().now_or_never().is_some());
        assert_eq!(sessions.push(&slow, finished(9)), None);
        // The queued frames are still readable, then the channel ends.
        let first = slow_rx.try_recv().unwrap();
        assert_eq!(first.id, 0);
        let mut n = 1;
        while slow_rx.try_recv().is_ok() {
            n += 1;
        }
        assert_eq!(n, SESSION_QUEUE);
        assert!(slow_rx.recv().await.is_none());
        // The other warden is unaffected.
        assert!(sessions.is_connected(&fast));
        assert!(sessions.push_encoded(&fast, &push).is_some());
    }

    /// SPEC.md "Batches": announcements stop at the reserve, are dropped and counted, and leave
    /// the session open with room for offers and commits.
    #[tokio::test]
    async fn an_announcement_never_displaces_an_offer_or_closes_the_session() {
        use futures_util::FutureExt;
        let sessions = Sessions::default();
        let w = [1u8; 32];
        let (conn, mut rx, kick) = sessions.register(w).unwrap();
        let hint = EncodedPush::new(&HubToWarden::EnvelopesAvailable {
            election_id: [1; 32],
            first_seq: 0,
            items: vec![([2; 32], [3; 32], 100, 0)],
        })
        .unwrap();
        // `SessionAccepted` holds one slot; hints fill the queue down to the reserve.
        let mut sent = 0;
        while sessions.push_hint(&w, &hint).is_some() {
            sent += 1;
        }
        assert_eq!(sent, SESSION_QUEUE - 1 - HINT_RESERVE);
        assert_eq!(sessions.hints_dropped(), 1);
        assert!(sessions.push_hint(&w, &hint).is_none());
        assert_eq!(sessions.hints_dropped(), 2);
        assert!(sessions.is_connected(&w));
        assert!(kick.notified().now_or_never().is_none());
        // The reserve still takes every offer and commit.
        let push = EncodedPush::new(&finished(9)).unwrap();
        for _ in 0..HINT_RESERVE {
            assert!(sessions.push_encoded(&w, &push).is_some());
        }
        assert!(sessions.is_connected(&w));
        // Hints are not outstanding: no answer is awaited for them.
        let first = rx.try_recv().unwrap();
        assert_eq!(first.id, 0);
        let hinted = rx.try_recv().unwrap().id;
        assert!(sessions.take_outstanding(&w, conn, hinted).is_none());
        // A queue drained below the reserve takes hints again.
        while rx.try_recv().is_ok() {}
        assert!(sessions.push_hint(&w, &hint).is_some());
        assert_eq!(sessions.push_hint(&[9; 32], &hint), None);
        assert_eq!(
            sessions.hints_dropped(),
            2,
            "an absent session drops nothing"
        );
    }

    /// One catch-up fetch per session and election at a time (`Busy` otherwise), released when
    /// it is answered.
    #[test]
    fn one_fetch_per_session_and_election_at_a_time() {
        let f = FetchesInFlight::default();
        let first = f.claim((1, [1; 32])).unwrap();
        assert!(f.claim((1, [1; 32])).is_none());
        assert!(f.claim((2, [1; 32])).is_some());
        assert!(f.claim((1, [2; 32])).is_some());
        drop(first);
        assert!(f.claim((1, [1; 32])).is_some());
    }

    #[test]
    fn real_session_auth_frame_fits_the_auth_limit() {
        let sk = WardenSigningKey::generate(&mut os_rng());
        let (slh_pk, sig) = answer_challenge(&[7u8; 32], &sk, &mut os_rng()).unwrap();
        assert_eq!((slh_pk.len(), sig.len()), (WARDEN_PK_LEN, WARDEN_SIG_LEN));
        let frame = Frame {
            id: 0,
            msg: WardenToHub::SessionAuth {
                slh_pk,
                sig,
                protocol: wardens_protocol::wire::PROTOCOL_VERSION,
            },
        };
        let len = encode(&frame).unwrap().len();
        // id, variant and two length prefixes add a handful of bytes to 32 + 7,856.
        assert!(len < WARDEN_PK_LEN + WARDEN_SIG_LEN + 16, "{len}");
        assert!(len <= MAX_AUTH_FRAME / 2, "{len}");
    }
}
