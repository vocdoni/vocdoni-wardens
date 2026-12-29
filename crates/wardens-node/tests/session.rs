//! Session layer against a fake hub over real localhost sockets: challenge auth, frame ids
//! (preflight F1), reconnect, kill/shutdown closing the socket (preflight F11), and the HTTP
//! client used for catch-up.
mod common;

use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use wardens_node::hub_api::{HttpHubApi, HubApi};
use wardens_node::{NodeError, NodeTimeouts, WardenConfig, WardenHandle, run};
use wardens_protocol::params::TrustedWardens;
use wardens_protocol::session::verify_session;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    ApiError, ElectionInfo, ErrorCode, Frame, HubToWarden, WardenToHub, decode, encode, hex32,
};
use wardens_protocol::{ElectionId, WardenId};

type Ws = WebSocketStream<TcpStream>;
const WAIT: Duration = Duration::from_secs(15);

/// WebSocket upgrades go to [`FakeWsHub::accept`]; any other request is the census GET of the
/// key ceremony, answered with [`census_route`].
struct FakeWsHub {
    sessions: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<TcpStream>>,
    registry: TrustedWardens,
}

impl FakeWsHub {
    async fn bind() -> (FakeWsHub, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut head = [0u8; 2048];
                    let n = loop {
                        let n = tcp.peek(&mut head).await.unwrap_or(0);
                        if n == 0 || head[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                            break n;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    };
                    let text = String::from_utf8_lossy(&head[..n]).to_lowercase();
                    if text.contains("upgrade: websocket") {
                        let _ = tx.send(tcp);
                    } else {
                        answer_http(tcp, census_route).await;
                    }
                });
            }
        });
        (
            FakeWsHub {
                sessions: tokio::sync::Mutex::new(rx),
                registry: trusted_all(),
            },
            url,
        )
    }

    /// Accepts the next warden connection and runs the hub side of the handshake.
    async fn accept(&self) -> (Ws, WardenId) {
        let tcp = timeout(WAIT, self.sessions.lock().await.recv())
            .await
            .expect("warden connected")
            .unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let challenge = [0x5A; 32];
        let protocol = wardens_protocol::wire::PROTOCOL_VERSION;
        send(
            &mut ws,
            0,
            HubToWarden::Challenge {
                challenge,
                protocol,
            },
        )
        .await;
        let auth = recv(&mut ws).await;
        assert_eq!(auth.id, 0, "SessionAuth uses id 0");
        let WardenToHub::SessionAuth {
            slh_pk,
            sig,
            protocol: p,
        } = auth.msg
        else {
            panic!("expected SessionAuth, got {:?}", auth.msg);
        };
        assert_eq!(p, protocol, "the warden sends its protocol version");
        let id = verify_session(&challenge, &slh_pk, &sig, &self.registry).unwrap();
        send(
            &mut ws,
            0,
            HubToWarden::SessionAccepted {
                warden_id: id,
                fetch_token: [0x5A; 32],
            },
        )
        .await;
        (ws, id)
    }
}

impl FakeWsHub {
    /// Accepts the next warden connection without the handshake.
    async fn accept_raw(&self) -> Ws {
        let tcp = timeout(WAIT, self.sessions.lock().await.recv())
            .await
            .expect("warden connected")
            .unwrap();
        tokio_tungstenite::accept_async(tcp).await.unwrap()
    }
}

async fn send(ws: &mut Ws, id: u64, msg: HubToWarden) {
    let bytes = encode(&Frame { id, msg }).unwrap();
    ws.send(Message::Binary(bytes.into())).await.unwrap();
}

async fn recv(ws: &mut Ws) -> Frame<WardenToHub> {
    loop {
        match timeout(WAIT, ws.next()).await.expect("frame in time") {
            Some(Ok(Message::Binary(b))) => return decode(&b).unwrap(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            other => panic!("expected a binary frame, got {other:?}"),
        }
    }
}

/// True once the warden side closed the socket.
async fn closed(ws: &mut Ws) -> bool {
    loop {
        match timeout(Duration::from_secs(5), ws.next()).await {
            Err(_) => return false,
            Ok(None | Some(Err(_)) | Some(Ok(Message::Close(_)))) => return true,
            Ok(Some(Ok(_))) => continue,
        }
    }
}

fn config(name: &str, hub_url: String) -> WardenConfig {
    let dir = tmpdir(name);
    // The node under test is warden 0 of the common fixtures.
    let key = dir.join(wardens_node::identity::IDENTITY_FILE);
    std::fs::write(&key, warden_sk(0).to_bytes().as_slice()).unwrap();
    std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let mut c = WardenConfig::with_defaults(hub_url, dir, trusted_all(), plain_proofs());
    c.timeouts = NodeTimeouts {
        backoff_min: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
        reconcile_interval: Duration::from_secs(3600),
        http_timeout: Duration::from_secs(5),
        ..NodeTimeouts::default()
    };
    c
}

async fn start(name: &str) -> (FakeWsHub, WardenHandle) {
    let (hub, url) = FakeWsHub::bind().await;
    let handle = run(config(name, url)).await.unwrap();
    (hub, handle)
}

/// Spec "Warden: fetch, verify, record": a body mirror is `https` unless its host is loopback;
/// the warden refuses to start with any other, before it touches its data directory.
#[tokio::test]
async fn a_plain_http_mirror_is_refused_unless_loopback() {
    let url = |u: &str| wardens_node::config::Url::parse(u).unwrap();
    let mut c = config("mirror_refused", "http://127.0.0.1:9".into());
    for ok in [
        "https://mirror.example/",
        "http://127.0.0.1:8800/",
        "http://127.8.0.1/",
        "http://[::1]:8800/",
        "http://localhost:8800/",
    ] {
        c.body_mirrors = vec![url(ok)];
        assert!(c.validate().is_ok(), "{ok}");
    }
    for bad in [
        "http://mirror.example/",
        "http://10.0.0.1/",
        "http://[::2]/",
        "ftp://localhost/",
    ] {
        c.body_mirrors = vec![url("https://mirror.example/"), url(bad)];
        assert!(
            matches!(c.validate(), Err(NodeError::Config(m)) if m.contains("https")),
            "{bad}"
        );
    }
    std::fs::remove_dir_all(&c.data_dir).unwrap();
    let dir = c.data_dir.clone();
    assert!(matches!(run(c).await, Err(NodeError::Config(_))));
    assert!(!dir.exists(), "refused before the data directory");
}

#[test]
fn ws_url_is_derived_from_the_hub_url() {
    let c = WardenConfig::with_defaults(
        "http://127.0.0.1:8700/".into(),
        "x".into(),
        TrustedWardens::default(),
        plain_proofs(),
    );
    assert_eq!(
        c.ws_url().unwrap(),
        "ws://127.0.0.1:8700/v1/wardens/session"
    );
    let c = WardenConfig::with_defaults(
        "https://hub.example/".into(),
        "x".into(),
        TrustedWardens::default(),
        plain_proofs(),
    );
    assert_eq!(c.ws_url().unwrap(), "wss://hub.example/v1/wardens/session");
    let c = WardenConfig::with_defaults(
        "ftp://h".into(),
        "x".into(),
        TrustedWardens::default(),
        plain_proofs(),
    );
    assert!(c.ws_url().is_err());
}

/// A `wss` dial reaches the TCP connect (refused here); without TLS it fails earlier with
/// "TLS support not compiled in".
#[tokio::test]
async fn wss_is_dialed_with_tls_compiled_in() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let err = tokio_tungstenite::connect_async(format!("wss://127.0.0.1:{port}/"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, tokio_tungstenite::tungstenite::Error::Io(_)),
        "{err}"
    );
}

#[tokio::test]
async fn session_authenticates_and_answers_pushes_with_the_push_id() {
    let (hub, handle) = start("session_ids").await;
    let (mut ws, id) = hub.accept().await;
    assert_eq!(id, handle.warden_id);
    let e = election(&[0, 1, 2], 2, 2, 1, 2, 40);
    send(&mut ws, 7, e.ceremony_request()).await;
    let r = recv(&mut ws).await;
    assert_eq!(r.id, 7);
    let WardenToHub::ElectionKey(key) = r.msg else {
        panic!("expected ElectionKey, got {:?}", r.msg);
    };
    assert_eq!((key.election_id, key.index), (e.eid(), 1));
    // `Ok` is a reply to a warden-initiated frame: never answered. The next reply is for 9.
    send(&mut ws, 8, HubToWarden::Ok).await;
    send(
        &mut ws,
        9,
        HubToWarden::BatchCommitted {
            election_id: [0xEE; 32],
            batch_no: 0,
            d_b: [0; 32],
            log_head: [0; 32],
        },
    )
    .await;
    let r = recv(&mut ws).await;
    assert_eq!(r.id, 9);
    assert!(matches!(
        r.msg,
        WardenToHub::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
    // A handshake frame after the handshake is refused with the same id.
    let protocol = wardens_protocol::wire::PROTOCOL_VERSION;
    send(
        &mut ws,
        10,
        HubToWarden::Challenge {
            challenge: [1; 32],
            protocol,
        },
    )
    .await;
    let r = recv(&mut ws).await;
    assert_eq!(r.id, 10);
    assert!(matches!(
        r.msg,
        WardenToHub::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
    // A frame id with bit 63 is not a hub push: dropped, nothing answered.
    send(&mut ws, (1 << 63) | 3, e.ceremony_request()).await;
    send(&mut ws, 11, e.ceremony_request()).await;
    let r = recv(&mut ws).await;
    assert_eq!(r.id, 11);
    assert_eq!(r.msg, WardenToHub::ElectionKey(key), "stored key re-sent");
    handle.shutdown().await;
    assert!(closed(&mut ws).await, "shutdown closes the session");
}

/// A hub challenging at another protocol, the previous one (13) among them, gets no
/// `SessionAuth`: the warden closes the socket and tries again later.
#[tokio::test]
async fn a_hub_of_another_protocol_gets_no_session_auth() {
    let (hub, handle) = start("session_old_protocol").await;
    for protocol in [13, wardens_protocol::wire::PROTOCOL_VERSION + 1] {
        let mut ws = hub.accept_raw().await;
        let challenge = [0x5A; 32];
        send(
            &mut ws,
            0,
            HubToWarden::Challenge {
                challenge,
                protocol,
            },
        )
        .await;
        loop {
            match timeout(WAIT, ws.next()).await.expect("closed in time") {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                Some(Ok(Message::Binary(b))) => {
                    panic!("answered a protocol {protocol} hub: {b:?}")
                }
                Some(Ok(_)) => continue,
            }
        }
    }
    // A hub of its own protocol is still accepted.
    let (_ws, id) = hub.accept().await;
    assert_eq!(id, handle.warden_id);
    handle.kill().await;
}

#[tokio::test]
async fn reconnects_with_backoff_after_the_hub_drops_the_socket() {
    let (hub, handle) = start("session_reconnect").await;
    let (ws, _) = hub.accept().await;
    drop(ws);
    let (mut ws, id) = hub.accept().await;
    assert_eq!(id, handle.warden_id);
    // The new session works.
    let e = election(&[0, 1, 2], 2, 2, 1, 2, 41);
    send(&mut ws, 1, e.ceremony_request()).await;
    assert_eq!(recv(&mut ws).await.id, 1);
    handle.kill().await;
}

#[tokio::test]
async fn kill_closes_every_warden_socket() {
    let (hub, handle) = start("session_kill").await;
    let (mut ws, _) = hub.accept().await;
    let dir = handle.data_dir.clone();
    handle.kill().await;
    assert!(closed(&mut ws).await, "kill closes the session socket");
    // No reconnect after kill.
    assert!(
        timeout(Duration::from_millis(800), async {
            hub.sessions.lock().await.recv().await
        })
        .await
        .is_err()
    );
    // The store is closed for this handle: a new run on the same dir starts cleanly.
    let (hub2, url2) = FakeWsHub::bind().await;
    let mut c = config("session_kill_restart", url2);
    c.data_dir = dir;
    let handle = run(c).await.unwrap();
    let (_ws, id) = hub2.accept().await;
    assert_eq!(id, handle.warden_id);
    handle.kill().await;
}

/// Floods `ws` with handshake frames, each of which the warden answers with an error, without
/// ever reading; returns once the warden has dropped the connection.
async fn flood_without_reading(mut ws: Ws) {
    let frame = Frame {
        id: 5,
        msg: HubToWarden::Challenge {
            challenge: [1; 32],
            protocol: wardens_protocol::wire::PROTOCOL_VERSION,
        },
    };
    let bytes = encode(&frame).unwrap();
    loop {
        if ws
            .feed(Message::Binary(bytes.clone().into()))
            .await
            .is_err()
        {
            return;
        }
        if ws.flush().await.is_err() {
            return;
        }
    }
}

/// SPEC.md "Limits": a hub that stops reading while it sends frames that each get a reply is
/// disconnected, by the write deadline or by the outbound byte cap, and the warden reconnects.
#[tokio::test]
async fn a_hub_that_stops_reading_is_disconnected() {
    for (name, write_deadline) in [
        ("session_stalled_deadline", Duration::from_secs(3)),
        ("session_stalled_cap", Duration::from_secs(600)),
    ] {
        let (hub, url) = FakeWsHub::bind().await;
        let mut c = config(name, url);
        c.timeouts.http_timeout = write_deadline;
        let handle = run(c).await.unwrap();
        let (ws, _) = hub.accept().await;
        let flooder = tokio::spawn(flood_without_reading(ws));
        let next = timeout(Duration::from_secs(120), async {
            hub.sessions.lock().await.recv().await
        })
        .await;
        assert!(
            matches!(next, Ok(Some(_))),
            "{name}: the stalled session was not dropped"
        );
        flooder.abort();
        handle.kill().await;
    }
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn inject_push_runs_through_the_election_queue() {
    // No session (the hub refuses the WebSocket upgrade): the session loop keeps retrying
    // while pushes are injected; the ceremony fetches the census over HTTP.
    let url = http_server(census_route).await;
    let handle = run(config("session_inject", url)).await.unwrap();
    let e = election(&[0, 1, 2], 2, 2, 1, 2, 42);
    let r = handle.inject_push(e.ceremony_request()).await;
    assert!(matches!(r, Some(WardenToHub::ElectionKey(_))), "{r:?}");
    let finished = HubToWarden::Finished {
        election_id: e.eid(),
    };
    // No close accepted and the retention not over: the seed is kept.
    let r = handle.inject_push(finished.clone()).await;
    assert!(
        matches!(
            r,
            Some(WardenToHub::Error {
                code: ErrorCode::InvalidState,
                ..
            })
        ),
        "{r:?}"
    );
    assert!(read_node_seed(&handle.data_dir, &e.eid()).is_some());
    past_retention(&handle.data_dir);
    let r = handle.inject_push(finished).await;
    assert_eq!(r, Some(WardenToHub::Ok));
    assert!(read_node_seed(&handle.data_dir, &e.eid()).is_none());
    handle.kill().await;
}

/// Moves every election of the warden past `end + MAX_TALLY_DEADLINE`, so a terminal push
/// destroys its seed without a close accepted first.
#[cfg(feature = "test-hooks")]
fn past_retention(dir: &std::path::Path) {
    rusqlite::Connection::open(dir.join(wardens_node::DB_FILE))
        .unwrap()
        .execute("UPDATE elections SET end_time = 0", [])
        .unwrap();
}

/// Polls until the warden holds `n` election queues.
#[cfg(feature = "test-hooks")]
async fn wait_queues(handle: &WardenHandle, n: usize) {
    timeout(WAIT, async {
        while handle.election_queues() != n {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("expected {n} queues, have {}", handle.election_queues()));
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn terminal_election_releases_its_queue_and_a_later_push_is_still_handled() {
    let url = http_server(census_route).await;
    let handle = run(config("session_release", url)).await.unwrap();
    let e = election(&[0, 1, 2], 2, 2, 1, 2, 44);
    let r = handle.inject_push(e.ceremony_request()).await;
    assert!(matches!(r, Some(WardenToHub::ElectionKey(_))), "{r:?}");
    // A live election keeps its worker and queue.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(handle.election_queues(), 1);
    // Finished destroys the secrets; the worker then releases itself and its queue.
    past_retention(&handle.data_dir);
    let r = handle
        .inject_push(HubToWarden::Finished {
            election_id: e.eid(),
        })
        .await;
    assert_eq!(r, Some(WardenToHub::Ok));
    wait_queues(&handle, 0).await;
    // A later push for the same election starts a fresh worker and is answered.
    let r = handle.inject_push(e.ceremony_request()).await;
    assert!(r.is_some(), "a push after the release is handled");
    past_retention(&handle.data_dir);
    let r = handle
        .inject_push(HubToWarden::Finished {
            election_id: e.eid(),
        })
        .await;
    assert_eq!(r, Some(WardenToHub::Ok));
    wait_queues(&handle, 0).await;
    // A push naming an unknown election does not leave a queue behind either.
    let r = handle
        .inject_push(HubToWarden::BatchCommitted {
            election_id: [0xEE; 32],
            batch_no: 0,
            d_b: [0; 32],
            log_head: [0; 32],
        })
        .await;
    assert!(matches!(
        r,
        Some(WardenToHub::Error {
            code: ErrorCode::NotFound,
            ..
        })
    ));
    wait_queues(&handle, 0).await;
    handle.kill().await;
}

/// SPEC.md "Retention": the purge task deletes a destroyed election's data, and the session
/// keeps no entry of it once its worker is released.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn a_destroyed_election_is_purged_and_leaves_no_session_entry() {
    let url = http_server(census_route).await;
    let handle = run(config("session_purge", url)).await.unwrap();
    let e = election(&[0, 1, 2], 2, 2, 1, 2, 46);
    let r = handle.inject_push(e.ceremony_request()).await;
    assert!(matches!(r, Some(WardenToHub::ElectionKey(_))), "{r:?}");
    handle.mark_session_state(e.eid());
    assert_eq!(handle.session_entries(&e.eid()), 2);
    let db = rusqlite::Connection::open(handle.data_dir.join(wardens_node::DB_FILE)).unwrap();
    let census = |db: &rusqlite::Connection| -> i64 {
        db.query_row("SELECT COUNT(*) FROM census", [], |r| r.get(0))
            .unwrap()
    };
    assert!(census(&db) > 0);
    past_retention(&handle.data_dir);
    let r = handle
        .inject_push(HubToWarden::Finished {
            election_id: e.eid(),
        })
        .await;
    assert_eq!(r, Some(WardenToHub::Ok));
    wait_queues(&handle, 0).await;
    timeout(WAIT, async {
        while db
            .query_row("SELECT purged FROM elections", [], |r| r.get::<_, i64>(0))
            .unwrap()
            != 1
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("purged by the purge task");
    assert_eq!(census(&db), 0);
    assert_eq!(handle.session_entries(&e.eid()), 0);
    handle.kill().await;
}

/// SPEC.md "Secrets and backups": `warden vacuum` and `downgrade-schema` refuse a data
/// directory a running warden holds, and run once it is gone.
#[tokio::test]
async fn the_offline_commands_refuse_a_running_warden() {
    let url = http_server(census_route).await;
    let handle = run(config("session_lock", url)).await.unwrap();
    let dir = handle.data_dir.clone();
    for r in [
        wardens_node::vacuum(&dir).map(|_| ()),
        wardens_node::downgrade_schema(&dir, None).map(|_| ()),
    ] {
        assert!(
            matches!(
                r,
                Err(NodeError::Store(wardens_node::store::StoreError::InUse(_)))
            ),
            "{r:?}"
        );
    }
    handle.kill().await;
    wardens_node::vacuum(&dir).unwrap();
}

/// Ruling S7: a full election queue drops the incoming push without waiting (the session
/// reader never blocks) and memory stays bounded; once drained, pushes are handled again.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn full_election_queue_drops_pushes_without_blocking() {
    use wardens_node::session::ELECTION_QUEUE_CAPACITY;
    let url = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let handle = run(config("session_queue_full", url)).await.unwrap();
    let push = |n: u32| HubToWarden::BatchCommitted {
        election_id: [0xEF; 32],
        batch_no: n,
        d_b: [0; 32],
        log_head: [0; 32],
    };
    // No await in between: the worker cannot run, so the queue fills up and stays full.
    let accepted = (0..ELECTION_QUEUE_CAPACITY as u32 + 50)
        .filter(|&n| handle.enqueue_push_nowait(push(n)) == Some(true))
        .count();
    assert_eq!(accepted, ELECTION_QUEUE_CAPACITY);
    // The worker drains the queue and releases it (unknown election), then a push for the
    // same election is handled again.
    wait_queues(&handle, 0).await;
    let r = timeout(WAIT, handle.inject_push(push(0))).await.unwrap();
    assert!(matches!(
        r,
        Some(WardenToHub::Error {
            code: ErrorCode::NotFound,
            ..
        })
    ));
    handle.kill().await;
}

/// Answers the census route and holds every other request open, so a worker calling the hub
/// stays blocked until its HTTP timeout.
#[cfg(feature = "test-hooks")]
async fn hanging_http_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0u8; 2048];
                let n = tcp.peek(&mut head).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&head[..n]);
                if head.contains("/census") || head.contains("/policy") {
                    answer_http(tcp, census_route).await;
                } else {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    drop(tcp);
                }
            });
        }
    });
    url
}

/// SPEC.md "Secret lifecycle": the seed goes at `end + MAX_TALLY_DEADLINE` even while the
/// election's queue is stuck behind a hub call that does not answer.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn seed_expiry_does_not_wait_for_a_blocked_election_queue() {
    let url = hanging_http_server().await;
    let mut c = config("session_expiry_blocked", url);
    c.timeouts.http_timeout = Duration::from_secs(120);
    let handle = run(c).await.unwrap();
    let e = election(&[0, 1, 2], 2, 2, 1, 2, 45);
    let r = handle.inject_push(e.ceremony_request()).await;
    assert!(matches!(r, Some(WardenToHub::ElectionKey(_))), "{r:?}");
    // No genesis yet: this push catches up against the hub, which never answers.
    let blocking_push = HubToWarden::BatchCommitted {
        election_id: e.eid(),
        batch_no: 0,
        d_b: [0; 32],
        log_head: [0; 32],
    };
    assert_eq!(handle.enqueue_push_nowait(blocking_push), Some(true));
    tokio::time::sleep(Duration::from_millis(200)).await;
    past_retention(&handle.data_dir);
    timeout(WAIT, async {
        while read_node_seed(&handle.data_dir, &e.eid()).is_some() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("seed destroyed while the queue is blocked");
    assert_eq!(handle.election_queues(), 1, "the worker is still blocked");
    handle.kill().await;
}

// ---------------------------------------------------------------- HTTP client

/// Serves each request with `route(path) -> (status, body)` and closes the connection.
async fn http_server(route: fn(&str) -> (u16, Vec<u8>)) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            answer_http(tcp, route).await;
        }
    });
    url
}

/// Reads one request head, answers `route(path)` and closes the connection.
async fn answer_http(mut tcp: TcpStream, route: fn(&str) -> (u16, Vec<u8>)) {
    let mut req = Vec::new();
    let mut buf = [0u8; 1024];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tcp.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        req.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&req);
    let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
    let (status, body) = route(&path);
    let head = format!(
        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\ncontent-type: application/octet-stream\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = tcp.write_all(head.as_bytes()).await;
    let _ = tcp.write_all(&body).await;
}

/// Seeds of the elections whose ceremony these tests run; their censuses depend only on it.
const CEREMONY_SEEDS: [u64; 7] = [40, 41, 42, 44, 45, 46, 47];

/// `GET /census` and `GET /policy` of the elections of [`CEREMONY_SEEDS`]; anything else is
/// 404.
fn census_route(path: &str) -> (u16, Vec<u8>) {
    for seed in CEREMONY_SEEDS {
        let e = election(&[0, 1, 2], 2, 2, 1, 2, seed);
        if path == wardens_protocol::wire::routes::census(&e.eid()) {
            let body = wardens_protocol::wire::CensusResponse { census: e.census };
            return (200, encode(&body).unwrap());
        }
        if path == wardens_protocol::wire::routes::policy(&e.eid()) {
            return (200, e.policy_bytes());
        }
    }
    let e = ApiError {
        code: ErrorCode::NotFound,
        detail: "unknown election".into(),
        batch_errors: vec![],
    };
    (404, encode(&e).unwrap())
}

/// Built once: `election` reads the wall clock, so two builds can differ across a second.
fn info_fixture() -> ElectionInfo {
    static INFO: std::sync::LazyLock<ElectionInfo> = std::sync::LazyLock::new(|| {
        let e = election(&[0, 1, 2], 2, 2, 1, 2, 43);
        ElectionInfo {
            params: e.params.clone(),
            organizer_sig: e.organizer_sig.clone(),
            state: ElectionState::Ready,
            key_set: None,
            batch_count: 3,
            log_head: Some([4; 32]),
            close_sig: Some(e.close_sig.clone()),
        }
    });
    INFO.clone()
}

fn eid() -> ElectionId {
    info_fixture().params.election_id
}

#[tokio::test]
async fn http_hub_api_decodes_bodies_and_maps_errors() {
    let url = http_server(|path| {
        let base = format!("/v1/elections/{}", hex32(&eid()));
        if path == base {
            (200, encode(&info_fixture()).unwrap())
        } else if path == format!("{base}/manifest") {
            let e = ApiError {
                code: ErrorCode::NotFound,
                detail: "not closed".into(),
                batch_errors: vec![],
            };
            (404, encode(&e).unwrap())
        } else if path == format!("{base}/log?from=3") {
            let log = wardens_protocol::wire::LogResponse { entries: vec![] };
            (200, encode(&log).unwrap())
        } else if path == format!("{base}/policy") {
            let e = ApiError {
                code: ErrorCode::InvalidState,
                detail: "x".into(),
                batch_errors: vec![],
            };
            (409, encode(&e).unwrap())
        } else {
            (500, b"oops".to_vec())
        }
    })
    .await;
    let api = HttpHubApi::new(&url, Duration::from_secs(5)).unwrap();
    assert_eq!(api.election(&eid()).await.unwrap(), info_fixture());
    assert_eq!(api.manifest(&eid()).await.unwrap(), None);
    assert!(matches!(
        api.policy(&eid()).await,
        Err(NodeError::Hub {
            code: ErrorCode::InvalidState,
            ..
        })
    ));
    assert!(api.log(&eid(), 3).await.unwrap().entries.is_empty());
    assert!(matches!(api.log(&eid(), 0).await, Err(NodeError::Http(_))));
}

/// A hub that does not answer is `Unreachable` (an outage, logged once); an answer the warden
/// cannot use stays `Http` (the test above).
#[tokio::test]
async fn a_hub_that_does_not_answer_is_unreachable() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = closed.local_addr().unwrap();
    drop(closed);
    let api = HttpHubApi::new(&format!("http://{addr}"), Duration::from_secs(5)).unwrap();
    assert!(matches!(
        api.election(&eid()).await,
        Err(NodeError::Unreachable(_))
    ));
}

/// Spec "Warden: fetch, verify, record": `EnvelopesAvailable` is handled outside the election's
/// queue. A catch-up stalls that queue on a hub read; the announcement of the held election is
/// still handed to the fetcher, whose report (the hub has no body: `Unavailable`) comes back.
#[tokio::test]
async fn envelopes_available_bypasses_the_election_queue() {
    let e = election(&[0, 1, 2], 2, 2, 1, 2, 47);
    let (hub, url) = stalling_hub().await;
    let handle = run(config("announce_bypass", url)).await.unwrap();
    let (mut ws, _) = hub.accept().await;
    send(&mut ws, 1, e.ceremony_request()).await;
    assert!(matches!(
        recv(&mut ws).await.msg,
        WardenToHub::ElectionKey(_)
    ));
    let committed = HubToWarden::BatchCommitted {
        election_id: e.eid(),
        batch_no: 0,
        d_b: [0; 32],
        log_head: [0; 32],
    };
    send(&mut ws, 2, committed).await;
    let item = ([0xD1; 32], [0xB1; 32], 1000, 1);
    let announce = HubToWarden::EnvelopesAvailable {
        election_id: e.eid(),
        first_seq: 1,
        items: vec![item],
    };
    send(&mut ws, 3, announce).await;
    let r = timeout(Duration::from_secs(5), recv(&mut ws))
        .await
        .expect("a report while the catch-up is stalled");
    assert!(r.id & (1 << 63) != 0, "warden-initiated");
    assert_eq!(
        r.msg,
        WardenToHub::EnvelopesChecked {
            election_id: e.eid(),
            verified: vec![],
            failed: vec![(item.0, ErrorCode::Unavailable)],
        }
    );
    handle.kill().await;
}

/// A hub answering the ceremony's census and policy reads and the body route ([`census_route`])
/// and holding every other request until the warden goes away.
async fn stalling_hub() -> (FakeWsHub, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut head = [0u8; 2048];
                let n = tcp.peek(&mut head).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&head[..n]).to_lowercase();
                let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                if text.contains("upgrade: websocket") {
                    let _ = tx.send(tcp);
                } else if census_route(&path).0 == 200 || path.contains("/bodies/") {
                    answer_http(tcp, census_route).await;
                } else {
                    let mut buf = [0u8; 1024];
                    while tcp.read(&mut buf).await.is_ok_and(|n| n > 0) {}
                }
            });
        }
    });
    let hub = FakeWsHub {
        sessions: tokio::sync::Mutex::new(rx),
        registry: trusted_all(),
    };
    (hub, url)
}

/// SPEC.md "Limits": a hub flooding announcements leaves the warden bounded. 10^5 of elections
/// it does not hold cost at most the look-ups' rate in store reads and leave no state; 100 in a
/// second of a held one are taken at `MAX_PUSHES_PER_SEC`, after a burst of twice that.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_announcement_flood_leaves_the_warden_bounded() {
    let (hub, handle) = start("announce_flood").await;
    let (mut ws, _) = hub.accept().await;
    let e = election(&[0, 1, 2], 2, 2, 1, 2, 47);
    send(&mut ws, 1, e.ceremony_request()).await;
    assert!(matches!(
        recv(&mut ws).await.msg,
        WardenToHub::ElectionKey(_)
    ));
    let t0 = std::time::Instant::now();
    for i in 0..100_000u64 {
        let mut eid = [0xE7; 32];
        eid[..8].copy_from_slice(&i.to_be_bytes());
        let msg = HubToWarden::EnvelopesAvailable {
            election_id: eid,
            first_seq: 1,
            items: vec![(eid, eid, 1000, 1)],
        };
        let bytes = encode(&Frame { id: 10 + i, msg }).unwrap();
        ws.feed(Message::Binary(bytes.into())).await.unwrap();
    }
    ws.flush().await.unwrap();
    let start = std::time::Instant::now();
    for i in 0..100u32 {
        let mut d = [0xC3; 32];
        d[..4].copy_from_slice(&i.to_be_bytes());
        let msg = HubToWarden::EnvelopesAvailable {
            election_id: e.eid(),
            first_seq: 1,
            items: vec![(d, d, 1000, 1 + u64::from(i))],
        };
        send(&mut ws, 200_000 + u64::from(i), msg).await;
        tokio::time::sleep(Duration::from_millis(9)).await;
    }
    let span = start.elapsed().as_secs_f64();
    let mut taken = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while let Ok(Some(Ok(m))) = tokio::time::timeout_at(deadline, ws.next()).await {
        let Message::Binary(b) = m else { continue };
        let f: Frame<WardenToHub> = decode(&b).unwrap();
        if let WardenToHub::EnvelopesChecked {
            election_id,
            verified,
            failed,
        } = f.msg
        {
            assert_eq!(election_id, e.eid(), "only the held election is reported");
            taken += verified.len() + failed.len();
        }
    }
    let most = 8 + (4.0 * span).ceil() as usize + 1;
    assert!(
        (1..=most).contains(&taken),
        "{taken} of 100 taken in {span} s"
    );
    let lookups = handle.announce_lookups();
    let budget = 8 + 4 * (t0.elapsed().as_secs() + 1);
    assert!(
        lookups <= budget,
        "{lookups} store reads of unknown elections"
    );
    let [gate, offers, fetcher, sink] = handle.body_state_elections();
    assert_eq!(gate, 1, "only the held election");
    assert!(
        offers <= 1 && fetcher <= 1 && sink <= 1,
        "{offers} {fetcher} {sink}"
    );
    handle.kill().await;
}
