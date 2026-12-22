//! Complaint and Ready answers to committee members (SPEC.md "Limits"): a member's fetch token
//! takes a room of its own, so readers that never finish reading cannot keep it from the
//! complaints a freeze check fetches, and one member holds at most its own room.
mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wardens_crypto::{Ciphertext, Digest};
use wardens_protocol::complaint::{
    ComplaintClaim, ComplaintError, ComplaintVerifier, encode_complaint,
};
use wardens_protocol::package::{BallotEnvelope, Package};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::validator::ValidityError;
use wardens_protocol::wire::{
    CloseResponse, FETCH_TOKEN_HEADER, HubToWarden, PackageStatus, hex32, routes,
};

struct AnyProof;

impl ProofCheck for AnyProof {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        _: u64,
        _: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        Ok(())
    }
}

struct AnyComplaint;

impl ComplaintVerifier for AnyComplaint {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &Ciphertext,
        _: &Digest,
        _: &ComplaintClaim,
        _: &[u8],
    ) -> Result<(), ComplaintError> {
        Ok(())
    }
}

/// The size of a C7 complaint proof.
const PROOF_BYTES: usize = 1_700_000;

fn base(cfg: &mut wardens_hub::HubConfig) {
    cfg.validator = with_policies(AnyProof);
    cfg.complaint_verifier = std::sync::Arc::new(AnyComplaint);
    cfg.timeouts.ack_timeout = sc(Duration::from_secs(30));
    cfg.timeouts.nack_grace = sc(Duration::from_secs(20));
    cfg.timeouts.ceremony_timeout = sc(cfg.timeouts.ceremony_timeout);
}

/// A hub with 5 registered wardens, the committee 0..4 (warden 4 outside it), one logged ballot
/// and warden 0's complaint of [`PROOF_BYTES`] against it stored; returns its route.
async fn setup(
    name: &str,
    tweak: impl FnOnce(&mut wardens_hub::HubConfig),
) -> (Cluster, Org, String) {
    let c = Cluster::start(name, 5, |cfg| {
        base(cfg);
        tweak(cfg);
    })
    .await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ready = false);
    }
    let mut org = Org::new(21, &ElectionSpec::new(4, 2, 3, 1, 8));
    let vks = c.ready(&mut org).await;
    let mut b: BallotEnvelope = org.ballot(&vks, 0, &[1]);
    b.validity_proof = Some(vec![1]);
    let r = (c.http)
        .submit_settled(&org.params, &org.batch(vec![b.clone()]))
        .await;
    assert!(matches!(r.statuses[..], [PackageStatus::Logged { .. }]));
    let blob = encode_complaint(
        &ComplaintClaim::Malformed,
        &org.ct(&b, 1),
        &vec![7u8; PROOF_BYTES],
    );
    let up = upload(org.eid(), 1, org.digest(&b), blob);
    assert_eq!(c.wardens[0].send_initiated(up).await, Some(HubToWarden::Ok));
    let path = routes::complaint(&org.eid(), 1, &org.digest(&b));
    (c, org, path)
}

/// GET `path` with `token`, read to the end: the status and the body.
async fn get(addr: SocketAddr, path: &str, token: Option<[u8; 32]>) -> (u16, Vec<u8>) {
    let mut r = reqwest::Client::new().get(format!("http://{addr}{path}"));
    if let Some(t) = token {
        r = r.header(FETCH_TOKEN_HEADER, hex32(&t));
    }
    let r = r.send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.bytes().await.unwrap().to_vec())
}

/// A client on an internet-like path that sends a GET of `path` and reads only `peek` bytes:
/// loopback's 64 KiB segments would let the kernel absorb megabytes, a 1460-byte MSS and a
/// 4 KiB receive buffer do not.
async fn stalled(
    addr: SocketAddr,
    path: &str,
    token: Option<[u8; 32]>,
    peek: bool,
) -> (TcpStream, String) {
    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    sock.set_tcp_mss(1460).unwrap();
    sock.connect(&addr.into()).unwrap();
    sock.set_nonblocking(true).unwrap();
    let mut c = TcpStream::from_std(sock.into()).unwrap();
    let auth = token.map_or(String::new(), |t| {
        format!("{FETCH_TOKEN_HEADER}: {}\r\n", hex32(&t))
    });
    let req = format!("GET {path} HTTP/1.1\r\nHost: hub\r\n{auth}\r\n");
    c.write_all(req.as_bytes()).await.unwrap();
    let mut head = String::new();
    if peek {
        let mut buf = [0u8; 16];
        let n = c.read(&mut buf).await.unwrap();
        head = String::from_utf8_lossy(&buf[..n]).into_owned();
    }
    (c, head)
}

/// H1: 90 anonymous readers that never read fill the public budget with the default limits;
/// an anonymous read, an outsider's and an unknown token's are `Busy` meanwhile, a member's is
/// served at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_is_answered_while_slow_anonymous_readers_hold_the_budget() {
    let (c, _org, path) = setup("member-answers-slow", |_| {}).await;
    let addr = c.addr();
    let (status, answer) = get(addr, &path, None).await;
    assert_eq!(status, 200);
    assert!(answer.len() > PROOF_BYTES);
    // 128 MiB holds 78 answers of this size; the rest wait.
    let mut readers = Vec::new();
    for _ in 0..90 {
        readers.push(stalled(addr, &path, None, false).await.0);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (m1, outsider) = (c.wardens[1].fetch_token(), c.wardens[4].fetch_token());
    let t = Instant::now();
    let (member, others) = tokio::join!(
        get(addr, &path, Some(m1)),
        futures_util::future::join3(
            get(addr, &path, None),
            get(addr, &path, Some(outsider)),
            get(addr, &path, Some([9; 32])),
        ),
    );
    assert_eq!(member.0, 200, "member");
    assert_eq!(member.1, answer);
    let others = [others.0.0, others.1.0, others.2.0];
    assert_eq!(others, [503; 3], "anonymous, outsider, unknown token");
    // The readers held the budget throughout: their write deadline is 10 s + 1.7 s.
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    drop(readers);
    c.kill().await;
}

/// A member that stalls its reads holds at most `member_answer_bytes` (16 MiB): its next read
/// takes public room (here none), another member is served, and the write deadline frees it.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_member_holds_at_most_its_own_room() {
    let (c, _org, path) = setup("member-answers-room", |cfg| {
        cfg.admission_wait = Duration::from_millis(300);
        cfg.heavy_write_timeout = Duration::from_secs(3);
    })
    .await;
    let addr = c.addr();
    let len = get(addr, &path, None).await.1.len();
    let held = c.hub.as_ref().unwrap().hold_answer_budget().await;
    assert!(held.is_some());
    let (m1, m2) = (c.wardens[0].fetch_token(), c.wardens[1].fetch_token());
    let fit = (16 << 10) / (len + 64).div_ceil(1024);
    let mut stalls = Vec::new();
    for i in 0..fit {
        let (s, head) = stalled(addr, &path, Some(m1), true).await;
        assert!(head.starts_with("HTTP/1.1 200"), "read {i}: {head}");
        stalls.push(s);
    }
    let (_s, head) = stalled(addr, &path, Some(m1), true).await;
    assert!(head.starts_with("HTTP/1.1 503"), "over the room: {head}");
    assert_eq!(get(addr, &path, Some(m2)).await.0, 200, "member 2");
    // 3 s + 1.7 MB at 1 MiB/s.
    let freed = wait_for(Duration::from_secs(15), || async {
        (get(addr, &path, Some(m1)).await.0 == 200).then_some(())
    })
    .await;
    assert!(freed.is_some());
    drop((stalls, held));
    c.kill().await;
}

/// An answer larger than a member's whole room is served alone, and holds all of it.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_larger_than_the_room_takes_it_alone() {
    let (c, _org, path) = setup("member-answers-clamp", |cfg| {
        cfg.admission_wait = Duration::from_millis(300);
        cfg.member_answer_bytes = 1 << 20;
    })
    .await;
    let addr = c.addr();
    let held = c.hub.as_ref().unwrap().hold_answer_budget().await;
    let m1 = c.wardens[0].fetch_token();
    let (_s, head) = stalled(addr, &path, Some(m1), true).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(get(addr, &path, Some(m1)).await.0, 503);
    drop(held);
    c.kill().await;
}

/// A hub restarted in `Closing`, before the freeze, knows the committee again: members keep
/// their rooms with the public budget full.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_keep_their_rooms_after_a_restart_before_the_freeze() {
    let (mut c, mut org, path) = setup("member-answers-restart", |cfg| {
        cfg.admission_wait = Duration::from_millis(300);
    })
    .await;
    let eid = org.eid();
    let _: CloseResponse = c.http.post_ok(&routes::close(&eid), &org.close()).await;
    let closing = |s| s == ElectionState::Closing;
    c.http
        .wait_state(&eid, sc(Duration::from_secs(30)), closing)
        .await;
    c.restart(|cfg| {
        base(cfg);
        cfg.admission_wait = Duration::from_millis(300);
    })
    .await;
    c.http
        .wait_state(&eid, sc(Duration::from_secs(30)), closing)
        .await;
    let held = c.hub.as_ref().unwrap().hold_answer_budget().await;
    assert!(held.is_some());
    let addr = c.addr();
    assert_eq!(get(addr, &path, None).await.0, 503, "anonymous");
    let m1 = c.wardens[1].fetch_token();
    let served = wait_for(sc(Duration::from_secs(10)), || async {
        (get(addr, &path, Some(m1)).await.0 == 200).then_some(())
    })
    .await;
    assert!(served.is_some(), "member after the restart");
    drop(held);
    c.kill().await;
}
