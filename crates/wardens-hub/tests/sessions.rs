//! Warden sessions (D9, AC-E17 hub level): challenge auth, no data before `SessionAccepted`,
//! one live session per warden, kill closes every socket.
mod common;

use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use wardens_crypto::os_rng;
use wardens_protocol::session::answer_challenge;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::PartialResult;
use wardens_protocol::wire::{
    CreateElectionResponse, Frame, HubToWarden, WardenToHub, WardensResponse, decode, encode,
    routes,
};

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn raw_connect(addr: std::net::SocketAddr) -> (Ws, [u8; 32]) {
    let url = format!("ws://{addr}{}", routes::SESSION);
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Binary(b) = m else {
        panic!("expected a binary challenge")
    };
    match decode::<Frame<HubToWarden>>(&b).unwrap() {
        Frame {
            id: 0,
            msg: HubToWarden::Challenge { challenge },
        } => (ws, challenge),
        other => panic!("expected challenge, got {other:?}"),
    }
}

async fn send_auth(ws: &mut Ws, slh_pk: Vec<u8>, sig: Vec<u8>) {
    let f = Frame {
        id: 0,
        msg: WardenToHub::SessionAuth { slh_pk, sig },
    };
    ws.send(Message::Binary(encode(&f).unwrap().into()))
        .await
        .unwrap();
}

/// The hub must drop the socket and send nothing (no data frame) after a failed auth.
async fn assert_closed_without_data(ws: &mut Ws) {
    loop {
        let r = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("hub must close the socket");
        match r {
            None | Some(Err(_)) => return,
            Some(Ok(Message::Close(_))) => continue,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(m)) => panic!("hub sent data after a failed auth: {m:?}"),
        }
    }
}

fn sign_challenge(i: usize, challenge: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    answer_challenge(&challenge, &warden_sk(i), &mut os_rng()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_wrong_signature_is_closed_without_data() {
    let dir = tmpdir("session_wrong_sig");
    let hub = start_hub(hub_config(&dir, 2)).await;
    let (mut ws, challenge) = raw_connect(hub.addr).await;
    // A valid signature of warden 0, but over another challenge.
    let mut other = challenge;
    other[0] ^= 1;
    let (pk, sig) = tokio::task::spawn_blocking(move || sign_challenge(0, other))
        .await
        .unwrap();
    send_auth(&mut ws, pk, sig).await;
    assert_closed_without_data(&mut ws).await;
    // A malformed signature is refused the same way.
    let (mut ws, _) = raw_connect(hub.addr).await;
    send_auth(&mut ws, warden_pk(0).as_bytes().to_vec(), vec![7u8; 100]).await;
    assert_closed_without_data(&mut ws).await;
    let w: WardensResponse = Http::new(hub.addr).get_ok(routes::WARDENS).await;
    assert!(w.wardens.iter().all(|w| !w.connected));
    hub.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_unregistered_key_is_closed_without_data() {
    let dir = tmpdir("session_unregistered");
    let hub = start_hub(hub_config(&dir, 2)).await;
    let (mut ws, challenge) = raw_connect(hub.addr).await;
    // Warden 5 signs correctly but is not in the registry.
    let (pk, sig) = tokio::task::spawn_blocking(move || sign_challenge(5, challenge))
        .await
        .unwrap();
    send_auth(&mut ws, pk, sig).await;
    assert_closed_without_data(&mut ws).await;
    // A first frame that is not SessionAuth is refused too.
    let (mut ws, _) = raw_connect(hub.addr).await;
    let f = Frame {
        id: 0,
        msg: WardenToHub::Ok,
    };
    ws.send(Message::Binary(encode(&f).unwrap().into()))
        .await
        .unwrap();
    assert_closed_without_data(&mut ws).await;
    hub.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_oversized_first_frame_is_closed_without_data() {
    let dir = tmpdir("session_oversized");
    let hub = start_hub(hub_config(&dir, 2)).await;
    let (mut ws, _) = raw_connect(hub.addr).await;
    // A 1 MiB unauthenticated frame whose one-byte varint sums would decode to 8 MB of heap:
    // it is dropped by size, before any decoding.
    let f = Frame {
        id: 0,
        msg: WardenToHub::PartialResult(PartialResult {
            election_id: [1u8; 32],
            index: 1,
            manifest_head: [2u8; 32],
            exclusion_digest: [3u8; 32],
            sums: vec![0u64; 1_000_000],
            sig: Vec::new(),
        }),
    };
    let bytes = encode(&f).unwrap();
    assert!(bytes.len() > 1_000_000);
    ws.send(Message::Binary(bytes.into())).await.unwrap();
    assert_closed_without_data(&mut ws).await;
    // The hub still accepts a legitimate session afterwards.
    let (mut ws, challenge) = raw_connect(hub.addr).await;
    let (pk, sig) = tokio::task::spawn_blocking(move || sign_challenge(0, challenge))
        .await
        .unwrap();
    send_auth(&mut ws, pk, sig).await;
    let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Binary(b) = m else {
        panic!("expected SessionAccepted")
    };
    assert_eq!(
        decode::<Frame<HubToWarden>>(&b).unwrap(),
        Frame {
            id: 0,
            msg: HubToWarden::SessionAccepted { warden_id: wid(0) }
        }
    );
    hub.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_replayed_response_is_closed() {
    let dir = tmpdir("session_replay");
    let hub = start_hub(hub_config(&dir, 2)).await;
    let (mut a, ca) = raw_connect(hub.addr).await;
    let (pk, sig) = tokio::task::spawn_blocking(move || sign_challenge(0, ca))
        .await
        .unwrap();
    send_auth(&mut a, pk.clone(), sig.clone()).await;
    let m = tokio::time::timeout(Duration::from_secs(5), a.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Binary(b) = m else {
        panic!("expected SessionAccepted")
    };
    assert_eq!(
        decode::<Frame<HubToWarden>>(&b).unwrap(),
        Frame {
            id: 0,
            msg: HubToWarden::SessionAccepted { warden_id: wid(0) }
        }
    );
    // Replaying connection A's answer on connection B (fresh challenge) fails.
    let (mut b, cb) = raw_connect(hub.addr).await;
    assert_ne!(ca, cb);
    send_auth(&mut b, pk, sig).await;
    assert_closed_without_data(&mut b).await;
    hub.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_session_replaces_old() {
    let dir = tmpdir("session_replace");
    let hub = start_hub(hub_config(&dir, 2)).await;
    let http = Http::new(hub.addr);
    let old = FakeWarden::connect(hub.addr, 0).await;
    let mut new = FakeWarden::connect(hub.addr, 0).await;
    let _w1 = FakeWarden::connect(hub.addr, 1).await;
    assert!(
        old.wait_closed(Duration::from_secs(5)).await,
        "old session must be closed"
    );
    assert!(!new.wait_closed(Duration::from_millis(200)).await);
    let w: WardensResponse = http.get_ok(routes::WARDENS).await;
    assert_eq!(w.wardens.len(), 2);
    assert!(w.wardens.iter().all(|w| w.connected));
    assert!(
        w.wardens
            .windows(2)
            .all(|p| p[0].warden_id < p[1].warden_id)
    );
    // Pushes go to the new session.
    let mut org = Org::new(1, &ElectionSpec::new(2, 2, 2, 1, 2));
    let r: CreateElectionResponse = http.post_ok(routes::ELECTIONS, &org.create()).await;
    assert_eq!(r.state, ElectionState::KeyCeremony);
    let push = new
        .wait_push(Duration::from_secs(5), |m| {
            matches!(m, HubToWarden::KeyCeremonyRequest { .. })
        })
        .await;
    assert!(push.is_some());
    hub.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kill_closes_every_warden_socket() {
    let dir = tmpdir("session_kill");
    let hub = start_hub(hub_config(&dir, 3)).await;
    let mut ws = Vec::new();
    for i in 0..3 {
        ws.push(FakeWarden::connect(hub.addr, i).await);
    }
    hub.kill().await;
    for w in &ws {
        assert!(
            w.wait_closed(Duration::from_secs(5)).await,
            "warden {} still connected after kill",
            w.i
        );
    }
}
