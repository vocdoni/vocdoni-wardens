//! AC-E17: WebSocket sessions with a wrong signature, an unregistered key or a replayed
//! challenge response are closed and receive no election data (raw tokio-tungstenite clients).
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use wardens_crypto::os_rng;
use wardens_hub::HubTimeouts;
use wardens_node::hooks::NodeHooks;
use wardens_protocol::params::CensusEntry;
use wardens_protocol::session::answer_challenge;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{Frame, HubToWarden, WardenToHub, decode, encode, routes};

use crate::harness::*;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(c: &Cluster) -> (Ws, [u8; 32]) {
    let url = format!("ws://{}{}", c.hub_addr(), routes::SESSION);
    let (mut ws, _) = tokio_tungstenite::connect_async(url)
        .await
        .expect("ws connect");
    let first = ws.next().await.expect("challenge").expect("ws frame");
    let Message::Binary(b) = first else {
        panic!("expected a binary frame, got {first:?}")
    };
    match decode::<Frame<HubToWarden>>(&b).expect("frame") {
        Frame {
            id: 0,
            msg: HubToWarden::Challenge { challenge, .. },
        } => (ws, challenge),
        other => panic!("expected Challenge, got {other:?}"),
    }
}

async fn send_auth(ws: &mut Ws, slh_pk: Vec<u8>, sig: Vec<u8>) {
    let frame = Frame {
        id: 0,
        msg: WardenToHub::SessionAuth {
            slh_pk,
            sig,
            protocol: wardens_protocol::wire::PROTOCOL_VERSION,
        },
    };
    ws.send(Message::Binary(encode(&frame).unwrap().into()))
        .await
        .expect("send auth");
}

/// Every hub frame received until the socket closes (panics if it stays open for 15 s).
async fn drain_until_closed(ws: &mut Ws) -> Vec<HubToWarden> {
    let mut got = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(m) = ws.next().await {
            match m {
                Ok(Message::Binary(b)) => got.push(decode::<Frame<HubToWarden>>(&b).unwrap().msg),
                Ok(Message::Close(_)) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "hub kept the unauthenticated session open");
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e17_bad_sessions_get_no_election_data() {
    // Warden 3 never answers the ceremony, so the election stays in KeyCeremony and the hub
    // pushes KeyCeremonyRequest to warden 3 on every authenticated (re)connect.
    let mut hooks = vec![
        NodeHooks::default(),
        NodeHooks::default(),
        NodeHooks::default(),
    ];
    hooks[2].ignore_ceremony = true;
    let mut c = Cluster::start(
        "e17",
        ClusterConfig {
            node_hooks: hooks,
            ..ClusterConfig::new(
                3,
                HubTimeouts {
                    ack_timeout: Duration::from_secs(20),
                    ceremony_timeout: Duration::from_secs(120),
                    report_timeout: Duration::from_secs(10),
                    tally_deadline: Duration::from_secs(120),
                    partial_grace: Duration::from_millis(300),
                    tick: Duration::from_millis(200),
                    auth_timeout: Duration::from_secs(10),
                    ready_deadline: Duration::from_secs(60),
                    transfer_idle: Duration::from_secs(60),
                    transfer_deadline: Duration::from_secs(900),
                    quarantine_timeout: Duration::from_secs(120),
                    nack_grace: Duration::from_millis(300),
                    reconnect_grace: Duration::from_secs(2),
                    progress_stall: Duration::from_secs(60),
                    offer_backoff: Duration::from_millis(500),
                    offer_backoff_max: Duration::from_secs(5),
                },
            )
        },
    )
    .await;
    let params = c
        .organizer()
        .create_election(
            c.spec(&[1, 2, 3], 2, 2, 1, 600),
            vec![CensusEntry::unit(voter_vid(0))],
            &c.trusted(),
        )
        .await
        .unwrap()
        .wardens;
    c.kill_warden(3).await;
    c.wait_until_disconnected(&[3]).await;
    let sk3 = c.warden_key(3);

    // Wrong signature: warden 3's key, signature bytes altered.
    let (mut ws, ch) = connect(&c).await;
    let (pk, mut sig) = answer_challenge(&ch, sk3, &mut os_rng()).unwrap();
    sig[100] ^= 1;
    send_auth(&mut ws, pk, sig).await;
    assert_eq!(drain_until_closed(&mut ws).await, vec![], "wrong signature");

    // Unregistered key with a valid signature over this challenge.
    let (mut ws, ch) = connect(&c).await;
    let (pk, sig) = answer_challenge(&ch, &unregistered_warden_sk(), &mut os_rng()).unwrap();
    send_auth(&mut ws, pk, sig).await;
    assert_eq!(
        drain_until_closed(&mut ws).await,
        vec![],
        "unregistered key"
    );

    // Replayed response: valid for the challenge of an earlier connection, sent on a new one.
    let (mut old, old_ch) = connect(&c).await;
    let (pk, sig) = answer_challenge(&old_ch, sk3, &mut os_rng()).unwrap();
    let _ = old.close(None).await;
    let (mut ws, ch) = connect(&c).await;
    assert_ne!(ch, old_ch, "challenges must be fresh");
    send_auth(&mut ws, pk, sig).await;
    assert_eq!(
        drain_until_closed(&mut ws).await,
        vec![],
        "replayed response"
    );

    // Control: the correct response on a fresh connection is accepted and then gets the
    // election's KeyCeremonyRequest, so the sessions above really were refused data.
    let (mut ws, ch) = connect(&c).await;
    let (pk, sig) = answer_challenge(&ch, sk3, &mut os_rng()).unwrap();
    send_auth(&mut ws, pk, sig).await;
    let mut got = Vec::new();
    while got.len() < 2 {
        let m = tokio::time::timeout(Duration::from_secs(15), ws.next())
            .await
            .expect("frame after auth")
            .expect("open")
            .expect("ws");
        if let Message::Binary(b) = m {
            got.push(decode::<Frame<HubToWarden>>(&b).unwrap().msg);
        }
    }
    assert!(
        matches!(&got[0], HubToWarden::SessionAccepted { warden_id, .. } if *warden_id == c.warden_id(3)),
        "{:?}",
        got[0]
    );
    assert!(
        matches!(&got[1], HubToWarden::KeyCeremonyRequest { params: p, .. } if p.election_id == params.election_id),
        "{:?}",
        got[1]
    );
    let _ = ws.close(None).await;
    let s = c
        .client()
        .election(&params.election_id)
        .await
        .unwrap()
        .state;
    assert_eq!(s, ElectionState::KeyCeremony);
    c.shutdown().await;
}
