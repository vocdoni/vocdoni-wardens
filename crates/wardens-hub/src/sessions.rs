//! Warden WebSocket sessions (D9): challenge auth, one live session per warden, request ids.
//!
//! Frame id rules (normative). (1) Hub-chosen ids are 1, 2, 3, ... per connection and never
//! have bit 63 set. (2) Warden-chosen ids always have bit 63 set. (3) A warden frame without
//! bit 63 is a response to the hub push with that id; a warden frame with bit 63 is
//! warden-initiated. The hub never classifies by message type. (4) The hub sends a frame back
//! only for warden-initiated frames (`Ok` or `Error`, same id); it sends nothing in reply to a
//! response. (6) `Challenge`, `SessionAuth` and `SessionAccepted` all use id 0. (8) The hub
//! routes `ElectionKey`/`CustodyAck`/`ExclusionReport`/`PartialResult`/`Abstain` by the
//! `election_id` in the payload and `Ok`/`Error` by the election recorded for the push id.
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use wardens_protocol::session::verify_session;
use wardens_protocol::wire::{
    ErrorCode, Frame, HubToWarden, MAX_BODY_BYTES, WardenToHub, decode, encode, hex32,
};
use wardens_protocol::{ElectionId, WardenId};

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

struct SessionEntry {
    conn_id: u64,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    next_id: u64,
    outstanding: BTreeMap<u64, ElectionId>,
}

/// Live sessions by warden id.
#[derive(Default)]
pub struct Sessions {
    inner: Mutex<HashMap<WardenId, SessionEntry>>,
    next_conn: AtomicU64,
}

fn push_election(msg: &HubToWarden) -> Option<ElectionId> {
    match msg {
        HubToWarden::KeyCeremonyRequest { params, .. } => Some(params.election_id),
        HubToWarden::CustodyOffer { election_id, .. }
        | HubToWarden::BatchCommitted { election_id, .. }
        | HubToWarden::Finished { election_id }
        | HubToWarden::ElectionFailed { election_id, .. } => Some(*election_id),
        HubToWarden::TallyStart { manifest } => Some(manifest.election_id),
        HubToWarden::ExclusionSet { set } => Some(set.election_id),
        HubToWarden::Challenge { .. }
        | HubToWarden::SessionAccepted { .. }
        | HubToWarden::Ok
        | HubToWarden::Error { .. } => None,
    }
}

impl Sessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<WardenId, SessionEntry>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn is_connected(&self, id: &WardenId) -> bool {
        self.lock().contains_key(id)
    }

    /// Sends a push with a fresh request id; records the id as outstanding for this session.
    pub fn push(&self, id: &WardenId, msg: HubToWarden) -> Option<u64> {
        let eid = push_election(&msg);
        let (frame_id, tx, conn_id) = {
            let mut map = self.lock();
            let e = map.get_mut(id)?;
            let frame_id = e.next_id;
            e.next_id = if e.next_id + 1 >= WARDEN_ID_BIT {
                1
            } else {
                e.next_id + 1
            };
            if let Some(eid) = eid {
                e.outstanding.insert(frame_id, eid);
                while e.outstanding.len() > MAX_OUTSTANDING {
                    e.outstanding.pop_first();
                }
            }
            (frame_id, e.tx.clone(), e.conn_id)
        };
        let sent = encode(&Frame { id: frame_id, msg })
            .ok()
            .is_some_and(|bytes| tx.send(bytes).is_ok());
        if sent {
            Some(frame_id)
        } else {
            let mut map = self.lock();
            if let Some(e) = map.get_mut(id)
                && e.conn_id == conn_id
            {
                e.outstanding.remove(&frame_id);
            }
            None
        }
    }

    /// Registers a new session, replacing (and so closing) any older one for this warden.
    /// `SessionAccepted` is queued first so no push can precede it.
    fn register(&self, id: WardenId) -> Option<(u64, mpsc::UnboundedReceiver<Vec<u8>>)> {
        let (tx, rx) = mpsc::unbounded_channel();
        let accepted = encode(&Frame {
            id: 0,
            msg: HubToWarden::SessionAccepted { warden_id: id },
        })
        .ok()?;
        tx.send(accepted).ok()?;
        let conn_id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        self.lock().insert(
            id,
            SessionEntry {
                conn_id,
                tx,
                next_id: 1,
                outstanding: BTreeMap::new(),
            },
        );
        Some((conn_id, rx))
    }

    fn unregister(&self, id: &WardenId, conn_id: u64) {
        let mut map = self.lock();
        if map.get(id).is_some_and(|e| e.conn_id == conn_id) {
            map.remove(id);
        }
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
    ws.max_message_size(MAX_BODY_BYTES + (1 << 20))
        .max_frame_size(MAX_BODY_BYTES + (1 << 20))
        .on_upgrade(move |socket| handle_socket(socket, app))
}

fn binary(frame: &Frame<HubToWarden>) -> Option<Message> {
    encode(frame).ok().map(|b| Message::Binary(b.into()))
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
        msg: HubToWarden::Challenge { challenge },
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
        msg: WardenToHub::SessionAuth { slh_pk, sig },
        ..
    }) = decode::<Frame<WardenToHub>>(&bytes)
    else {
        return;
    };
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
    let Some((conn_id, mut rx)) = app.sessions.register(warden) else {
        return;
    };
    tracing::info!(warden = %hex32(&warden), "warden session accepted");
    app.notify_connected(&warden);

    let mut pending: JoinSet<(u64, HubToWarden)> = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = app.dead.wait() => {
                // Frames handed to this session before the hub died still go out (as bytes
                // already in a crashed process's socket buffer would), then the socket closes.
                let flush = async {
                    while let Ok(bytes) = rx.try_recv() {
                        if sink.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                };
                let _ = tokio::time::timeout(FLUSH_ON_DEATH, flush).await;
                break;
            }
            out = rx.recv() => match out {
                Some(bytes) => {
                    if sink.send(Message::Binary(bytes.into())).await.is_err() {
                        break;
                    }
                }
                // Replaced by a newer session (or the hub dropped it).
                None => break,
            },
            Some(Ok((id, reply))) = pending.join_next() => {
                let Some(m) = binary(&Frame { id, msg: reply }) else { continue };
                if sink.send(m).await.is_err() {
                    break;
                }
            }
            incoming = stream.next() => match incoming {
                Some(Ok(Message::Binary(bytes))) => {
                    let Ok(frame) = decode::<Frame<WardenToHub>>(&bytes) else {
                        tracing::warn!(warden = %hex32(&warden), "undecodable frame; closing");
                        break;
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
    // Warden-initiated: only tally messages; answered with Ok/Error under the same id.
    let (eid, make): (ElectionId, MakeCmd) = match msg {
        WardenToHub::ExclusionReport(report) => {
            let from = *from;
            (
                report.election_id,
                Box::new(move |reply| ElectionCmd::Report {
                    from,
                    report,
                    reply,
                }),
            )
        }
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
        WardenToHub::Ok | WardenToHub::Error { .. } => return,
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
                if handle.cmds.send(make(tx)).is_ok() {
                    match rx.await {
                        Ok(r) => r,
                        Err(_) => terminal_or_missing(&app, &eid).await,
                    }
                } else {
                    terminal_or_missing(&app, &eid).await
                }
            }
            None => terminal_or_missing(&app, &eid).await,
        };
        (id, reply)
    });
}

/// Answer for an election without a worker: terminal -> `InvalidState`, unknown -> `NotFound`.
async fn terminal_or_missing(app: &AppState, eid: &ElectionId) -> HubToWarden {
    let eid = *eid;
    match app
        .db
        .read(move |c| crate::store::election_state(c, &eid))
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
        if let Some(h) = app.worker(eid) {
            let _ = h.cmds.send(cmd);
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
        WardenToHub::ExclusionReport(report) => {
            let (reply, _) = oneshot::channel();
            route(
                &report.election_id.clone(),
                ElectionCmd::Report {
                    from,
                    report,
                    reply,
                },
            );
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
        WardenToHub::Ok => {}
        WardenToHub::Error { code, detail } => match code {
            ErrorCode::ConflictingTallyInput => tracing::error!(
                warden = %hex32(&from), election = %hex32(&push_eid), ?code, %detail,
                "warden refused a push"
            ),
            _ => tracing::warn!(
                warden = %hex32(&from), election = %hex32(&push_eid), ?code, %detail,
                "warden refused a push"
            ),
        },
        WardenToHub::SessionAuth { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardens_crypto::{WARDEN_PK_LEN, WARDEN_SIG_LEN, WardenSigningKey, os_rng};
    use wardens_protocol::session::answer_challenge;

    #[test]
    fn real_session_auth_frame_fits_the_auth_limit() {
        let sk = WardenSigningKey::generate(&mut os_rng());
        let (slh_pk, sig) = answer_challenge(&[7u8; 32], &sk, &mut os_rng()).unwrap();
        assert_eq!((slh_pk.len(), sig.len()), (WARDEN_PK_LEN, WARDEN_SIG_LEN));
        let frame = Frame {
            id: 0,
            msg: WardenToHub::SessionAuth { slh_pk, sig },
        };
        let len = encode(&frame).unwrap().len();
        // id, variant and two length prefixes add a handful of bytes to 32 + 7,856.
        assert!(len < WARDEN_PK_LEN + WARDEN_SIG_LEN + 16, "{len}");
        assert!(len <= MAX_AUTH_FRAME / 2, "{len}");
    }
}
