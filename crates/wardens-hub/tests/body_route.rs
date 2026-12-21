//! The ballot body route (SPEC.md "Body route"): statuses, cache headers, no ciphertext in the
//! bytes, member and public seats, the public rate and its idle default.
// Without `test-hooks` there is no store double: only the first-hand tests run.
#![cfg_attr(not(feature = "test-hooks"), allow(unused_imports, dead_code))]
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::body_route::*;
use common::*;
use wardens_hub::bodies::BodyRead;
use wardens_protocol::body::{body_bytes, body_hash};
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::wire::routes;
use wardens_protocol::{Digest, ElectionId};

/// A body of `n` bytes that is not a ballot: the route serves bytes by address, it never
/// decodes them.
#[cfg(feature = "test-hooks")]
fn blob(n: usize, seed: u8) -> (Digest, Vec<u8>) {
    let bytes = vec![seed; n];
    (body_hash(&bytes), bytes)
}

/// A cluster of five wardens (the first four are the committee) serving bodies from `store`, and its ready election (`open`: it
/// takes ballots now; else it starts in an hour).
#[cfg(feature = "test-hooks")]
async fn with_store(
    name: &str,
    store: &Arc<Double>,
    open: bool,
    tweak: impl FnOnce(&mut wardens_hub::HubConfig),
) -> (Cluster, Org) {
    let s: Arc<dyn wardens_hub::bodies::BodyStore> = store.clone();
    let c = Cluster::start(name, 5, |cfg| {
        cfg.bodies_override = Some(s);
        tweak(cfg);
    })
    .await;
    let mut spec = ElectionSpec::new(4, 2, 3, 1, 3);
    if !open {
        spec.start = now_s() + 3600;
        spec.end = now_s() + 7200;
    }
    let mut org = Org::new(7, &spec);
    c.ready(&mut org).await;
    (c, org)
}

/// Waits until `n` reads of blocked bodies are inside the store.
#[cfg(feature = "test-hooks")]
async fn wait_entered(store: &Double, n: usize) {
    let ok = wait_for(sc(Duration::from_secs(20)), || async {
        (store.entered() >= n).then_some(())
    })
    .await;
    assert!(ok.is_some(), "{} of {n} reads entered", store.entered());
}

/// SPEC.md "Body route": the bytes with their length, 410 once the proof is purged, 404 for a
/// missing body and an unknown election, 400 for a malformed address.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serves_200_410_404_from_the_store() {
    let store = Arc::new(Double::default());
    let (present, bytes) = blob(1000, 3);
    store.put(present, BodyRead::Present(bytes.clone()));
    store.put([9; 32], BodyRead::Purged);
    let (c, org) = with_store("body_route_statuses", &store, true, |_| {}).await;
    let eid = org.eid();
    let a = c.addr();
    let got = get_body(a, &eid, &present, None).await;
    assert_eq!(got.status, 200);
    assert_eq!(got.bytes, bytes);
    assert_eq!(got.content_length.as_deref(), Some("1000"));
    assert_eq!(
        got.content_type.as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(get_body(a, &eid, &[9; 32], None).await.status, 410);
    assert_eq!(get_body(a, &eid, &[8; 32], None).await.status, 404);
    // An unknown election, and an election the hash is not stored under, answer as a miss.
    let unknown: ElectionId = [0x77; 32];
    assert_eq!(get_body(a, &unknown, &[8; 32], None).await.status, 404);
    let bad_hash = format!("{}/bodies/zz", routes::election(&eid));
    assert_eq!(get_path(a, &bad_hash, None).await.status, 400);
    let bad_id = format!(
        "/v1/elections/zz/bodies/{}",
        wardens_protocol::wire::hex32(&present)
    );
    assert_eq!(get_path(a, &bad_id, None).await.status, 400);
    c.kill().await;
}

/// SPEC.md "Body route", headers: an unlogged body is cached for an hour, a logged one for a
/// year; a miss, a purge, a bad address and a refusal are `no-store`.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_headers_unlogged_logged_and_misses() {
    let store = Arc::new(Double::default());
    let ((unlogged, ub), (logged, lb)) = (blob(100, 1), blob(100, 2));
    store.put(unlogged, BodyRead::Present(ub));
    store.put(logged, BodyRead::Present(lb));
    store.unlogged.lock().unwrap().insert(unlogged);
    store.put([9; 32], BodyRead::Purged);
    let (c, org) = with_store("body_route_cache", &store, true, |cfg| cfg.body_reads = 1).await;
    let (a, eid) = (c.addr(), org.eid());
    let cc = |g: &Got| g.cache_control.clone().unwrap();
    assert_eq!(
        cc(&get_body(a, &eid, &unlogged, None).await),
        "public, max-age=3600"
    );
    assert_eq!(
        cc(&get_body(a, &eid, &logged, None).await),
        "public, max-age=31536000, immutable"
    );
    for (what, got) in [
        ("miss", get_body(a, &eid, &[8; 32], None).await),
        ("purged", get_body(a, &eid, &[9; 32], None).await),
        (
            "bad address",
            get_path(a, &format!("{}/bodies/zz", routes::election(&eid)), None).await,
        ),
    ] {
        assert_eq!(cc(&got), "no-store", "{what}: {}", got.status);
    }
    // A 503 is `no-store` too: one public seat, held, then refused.
    store.block([7; 32]);
    store.put([7; 32], BodyRead::Missing);
    let held = tokio::spawn(async move { get_body(a, &eid, &[7; 32], None).await });
    wait_entered(&store, 1).await;
    let refused = get_body(a, &eid, &logged, None).await;
    assert_eq!(refused.status, 503);
    assert_eq!(cc(&refused), "no-store");
    store.release();
    held.await.unwrap();
    c.kill().await;
}

/// AC15 first half: what the route serves for a submitted ballot holds none of its ν
/// ciphertexts, whatever the package's state, and is the body the batch route names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_route_bytes_hold_none_of_the_ballots_ciphertexts() {
    let c = Cluster::start("body_route_private", 4, |_| {}).await;
    let mut org = Org::new(11, &ElectionSpec::new(4, 2, 3, 2, 3));
    let vks = c.ready(&mut org).await;
    let envs: Vec<BallotEnvelope> = (0..3).map(|v| org.ballot(&vks, v, &[1, 1])).collect();
    c.http
        .submit_logged(&org.params, &batch_of(org.eid(), envs.clone()))
        .await;
    let eid = org.eid();
    for e in &envs {
        let public = BallotEnvelope {
            validity_proof: e.validity_proof.clone(),
            ..org.public(e)
        };
        let hash = body_hash(&body_bytes(&public).unwrap());
        let got = get_body(c.addr(), &eid, &hash, None).await;
        assert_eq!(got.status, 200);
        assert_eq!(
            body_hash(&got.bytes),
            hash,
            "the bytes are at their address"
        );
        for i in 1..=4u8 {
            let ct = org.ct(e, i);
            let ct = ct.as_bytes();
            assert!(
                !got.bytes.windows(ct.len()).any(|w| w == ct),
                "ciphertext {i} in a body"
            );
        }
    }
    c.kill().await;
}

/// SPEC.md "Body route", seats: a member's token holds at most 16 seats of an election; the
/// 17th read takes a public seat and, with none free, is refused.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_takes_at_most_16_member_seats_then_public() {
    let store = Arc::new(Double::default());
    let (slow, bytes) = blob(100, 5);
    store.put(slow, BodyRead::Present(bytes));
    store.block(slow);
    let (c, org) = with_store("body_route_16", &store, true, |cfg| cfg.body_reads = 1).await;
    let (a, eid) = (c.addr(), org.eid());
    let token = c.wardens[0].fetch_token();
    let mut held = Vec::new();
    for _ in 0..16 {
        held.push(tokio::spawn(async move {
            get_body(a, &eid, &slow, Some(token)).await
        }));
    }
    wait_entered(&store, 16).await;
    // The 17th takes the one public seat.
    held.push(tokio::spawn(async move {
        get_body(a, &eid, &slow, Some(token)).await
    }));
    wait_entered(&store, 17).await;
    // The 18th finds both full.
    let refused = get_body(a, &eid, &slow, Some(token)).await;
    assert_eq!(refused.status, 503);
    assert!(refused.retry_after.is_some());
    // 16 member seats are not 17: the public one was counted as public.
    let m = body_metrics(a).await;
    assert_eq!(m["bodyReadsRejectedMember"], 1, "{m}");
    assert_eq!(m["bodyReadsRejectedPublic"], 0, "{m}");
    store.release();
    for h in held {
        assert_eq!(h.await.unwrap().status, 200);
    }
    // Every member seat is back: the next read is served as the member's again.
    let before = member_egress(a, 0).await;
    assert_eq!(get_body(a, &eid, &slow, Some(token)).await.status, 200);
    assert_eq!(member_egress(a, 0).await, before + 100);
    c.kill().await;
}

/// AC15, pool isolation: one member's token holding its 16 seats, and the public seats full,
/// the other members' reads still answer at once. A token that is not a member's takes public
/// seats only.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leaked_token_cannot_starve_the_other_members() {
    let store = Arc::new(Double::default());
    let (slow, sb) = blob(100, 5);
    let (fast, fb) = blob(100, 6);
    store.put(slow, BodyRead::Present(sb));
    store.put(fast, BodyRead::Present(fb.clone()));
    store.block(slow);
    let (c, org) = with_store("body_route_leak", &store, true, |cfg| cfg.body_reads = 1).await;
    let (a, eid) = (c.addr(), org.eid());
    let leaked = c.wardens[0].fetch_token();
    let mut held = Vec::new();
    for _ in 0..17 {
        held.push(tokio::spawn(async move {
            get_body(a, &eid, &slow, Some(leaked)).await
        }));
    }
    wait_entered(&store, 17).await;
    assert_eq!(get_body(a, &eid, &fast, Some(leaked)).await.status, 503);
    assert_eq!(get_body(a, &eid, &fast, None).await.status, 503);
    // A token no session holds is no member's.
    assert_eq!(get_body(a, &eid, &fast, Some([0x44; 32])).await.status, 503);
    // A connected warden outside the committee has no member seats either.
    let outsider = c.wardens[4].fetch_token();
    assert_eq!(get_body(a, &eid, &fast, Some(outsider)).await.status, 503);
    for w in &c.wardens[1..4] {
        let got = get_body(a, &eid, &fast, Some(w.fetch_token())).await;
        assert_eq!((got.status, got.bytes), (200, fb.clone()));
    }
    // Served bytes show as that member's egress, not as public bytes.
    assert_eq!(member_egress(a, 1).await, 100);
    assert_eq!(member_egress(a, 0).await, 0);
    store.release();
    for h in held {
        h.await.unwrap();
    }
    c.kill().await;
}

/// Public reads over the seats, or over the rate while ballots are taken, are refused 503 with
/// `Retry-After` and counted; served bytes are counted as public egress.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_seats_and_rate_answer_503_with_retry_after() {
    let store = Arc::new(Double::default());
    let (big, bytes) = blob(10_000, 4);
    store.put(big, BodyRead::Present(bytes));
    store.put([7; 32], BodyRead::Missing);
    store.block([7; 32]);
    let (c, org) = with_store("body_route_public", &store, true, |cfg| {
        cfg.body_reads = 1;
        cfg.body_read_rate = 1_000;
    })
    .await;
    let (a, eid) = (c.addr(), org.eid());
    // A member's read is custody demand: the rate applies. The first public read passes and
    // leaves the bucket in debt.
    let token = c.wardens[0].fetch_token();
    assert_eq!(get_body(a, &eid, &big, Some(token)).await.status, 200);
    assert_eq!(get_body(a, &eid, &big, None).await.status, 200);
    let refused = get_body(a, &eid, &big, None).await;
    assert_eq!(refused.status, 503);
    let secs: u64 = refused.retry_after.unwrap().parse().unwrap();
    assert!((1..=30).contains(&secs), "{secs}");
    let m = body_metrics(a).await;
    assert_eq!(m["bodyReadsRejectedPublic"], 1, "{m}");
    assert_eq!(m["egressPublicBytes"], 10_000, "{m}");
    c.kill().await;

    // The seats, with the rate out of the way.
    let (c, org) = with_store("body_route_seats", &store, true, |cfg| {
        cfg.body_reads = 1;
        cfg.body_read_rate = 1 << 30;
    })
    .await;
    let (a, eid) = (c.addr(), org.eid());
    let held = tokio::spawn(async move { get_body(a, &eid, &[7; 32], None).await });
    wait_entered(&store, 1).await;
    let refused = get_body(a, &eid, &big, None).await;
    assert_eq!(
        (refused.status, refused.retry_after.as_deref()),
        (503, Some("1"))
    );
    store.release();
    held.await.unwrap();
    assert_eq!(get_body(a, &eid, &big, None).await.status, 200);
    c.kill().await;
}

/// With an election open but no ballot queued and no member reading, public reads are not
/// limited by `body_read_rate`; a member's read turns the rate on for the next few seconds.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_voting_rate_applies_only_under_custody_demand() {
    let store = Arc::new(Double::default());
    let (big, bytes) = blob(10_000, 4);
    store.put(big, BodyRead::Present(bytes));
    let (c, org) = with_store("body_route_demand", &store, true, |cfg| {
        cfg.body_read_rate = 1
    })
    .await;
    let (a, eid) = (c.addr(), org.eid());
    for _ in 0..12 {
        assert_eq!(get_body(a, &eid, &big, None).await.status, 200);
    }
    let token = c.wardens[0].fetch_token();
    assert_eq!(get_body(a, &eid, &big, Some(token)).await.status, 200);
    assert_eq!(get_body(a, &eid, &big, None).await.status, 200);
    let refused = get_body(a, &eid, &big, None).await;
    assert_eq!(refused.status, 503);
    assert!(refused.retry_after.is_some());
    c.kill().await;
}

/// Owner decision 3: while no election is between its start and the end of its close drain, the
/// public rate is the idle one, unlimited unless `--body-read-rate-idle` is set.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_idle_rate_is_unlimited_by_default() {
    let store = Arc::new(Double::default());
    let (big, bytes) = blob(10_000, 4);
    store.put(big, BodyRead::Present(bytes));
    // The election starts in an hour: nothing takes ballots, so the 1 B/s voting rate is unused.
    let (mut c, org) = with_store("body_route_idle", &store, false, |cfg| {
        cfg.body_read_rate = 1
    })
    .await;
    let eid = org.eid();
    assert!(hub_config(&c.dir, 4).body_read_rate_idle.is_none());
    for _ in 0..12 {
        assert_eq!(get_body(c.addr(), &eid, &big, None).await.status, 200);
    }
    // The same hub with an idle rate set refuses once in debt.
    let s: Arc<dyn wardens_hub::bodies::BodyStore> = store.clone();
    c.restart(|cfg| {
        cfg.bodies_override = Some(s);
        cfg.body_read_rate_idle = Some(1_000);
    })
    .await;
    assert_eq!(get_body(c.addr(), &eid, &big, None).await.status, 200);
    assert_eq!(get_body(c.addr(), &eid, &big, None).await.status, 503);
    c.kill().await;
}

/// A body the hub deleted (a refused, dropped or rejected envelope) answers 404 at once: no
/// `Retry-After`, no wait, nothing cacheable.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_body_answers_404_at_once() {
    let store = Arc::new(Double::default());
    let (c, org) = with_store("body_route_404", &store, true, |_| {}).await;
    let t = std::time::Instant::now();
    let got = get_body(c.addr(), &org.eid(), &[0xde; 32], None).await;
    assert_eq!(got.status, 404);
    assert!(got.retry_after.is_none());
    assert_eq!(got.cache_control.as_deref(), Some("no-store"));
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    c.kill().await;
}

/// SPEC.md "Body route": a read takes no seat of the heavy reads nor a database reader. With
/// one heavy seat, eight body reads are all inside the store at the same time.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_route_takes_no_reader_seat_of_its_own() {
    let store = Arc::new(Double::default());
    store.put([7; 32], BodyRead::Missing);
    store.block([7; 32]);
    let (c, org) = with_store("body_route_seats_own", &store, true, |cfg| {
        cfg.heavy_reads = 1;
        cfg.admission_wait = Duration::from_millis(50);
        cfg.body_reads = 8;
    })
    .await;
    let (a, eid) = (c.addr(), org.eid());
    let reads: Vec<_> = (0..8)
        .map(|_| tokio::spawn(async move { get_body(a, &eid, &[7; 32], None).await }))
        .collect();
    wait_entered(&store, 8).await;
    // The heavy seat is free and the database answers while the eight reads are open.
    let (s, _) = c.http.get(&routes::log(&eid)).await;
    assert_eq!(s, 200);
    store.release();
    for r in reads {
        assert_eq!(r.await.unwrap().status, 404);
    }
    assert_eq!(store.reads.load(std::sync::atomic::Ordering::SeqCst), 8);
    c.kill().await;
}

/// A GET of a body that sends its request and never reads the answer.
#[cfg(feature = "test-hooks")]
async fn stalled_get(
    addr: std::net::SocketAddr,
    eid: &ElectionId,
    hash: &Digest,
) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let path = routes::body(eid, hash);
    let head = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    stream
}

/// R16, slowloris: a reader that stops reading holds its seat only until the write deadline of
/// the body's size (`heavy_write_timeout` plus its size at `heavy_write_rate`), not until it
/// disconnects; the seat comes back while it stays connected.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_that_stops_reading_loses_its_seat_at_the_write_deadline() {
    let store = Arc::new(Double::default());
    // Larger than what loopback sockets buffer, so the stalled response cannot finish.
    let (big, bytes) = blob(48 << 20, 9);
    store.put(big, BodyRead::Present(bytes));
    let (small, sb) = blob(100, 10);
    store.put(small, BodyRead::Present(sb));
    let (c, org) = with_store("body_route_slowloris", &store, false, |cfg| {
        cfg.body_reads = 1;
        cfg.heavy_write_timeout = Duration::from_secs(3);
        cfg.heavy_write_rate = u64::MAX;
    })
    .await;
    let (a, eid) = (c.addr(), org.eid());
    let stalled = stalled_get(a, &eid, &big).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        get_body(a, &eid, &small, None).await.status,
        503,
        "the stalled reader holds the one public seat"
    );
    let served = wait_for(Duration::from_secs(15), || async {
        (get_body(a, &eid, &small, None).await.status == 200).then_some(())
    })
    .await;
    assert!(served.is_some(), "the seat comes back at the deadline");
    drop(stalled);
    c.kill().await;
}

/// SPEC.md "Body route" (pre-flight F3): with every database reader taken, the route still
/// serves a logged body from its file, while a route that reads the database waits.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_body_route_answers_with_the_reader_pool_exhausted() {
    let c = Cluster::start("body_route_no_readers", 4, |_| {}).await;
    let mut org = Org::new(12, &ElectionSpec::new(4, 2, 3, 2, 3));
    let vks = c.ready(&mut org).await;
    let envs: Vec<BallotEnvelope> = (0..3).map(|v| org.ballot(&vks, v, &[1, 1])).collect();
    c.http
        .submit_logged(&org.params, &batch_of(org.eid(), envs.clone()))
        .await;
    let eid = org.eid();
    let held = c.hub.as_ref().unwrap().hold_readers().await;
    assert!(held.is_some(), "the hub has a reader pool");
    // The log is read on a reader: it cannot answer now.
    let http = c.http.clone();
    let log = tokio::spawn(async move { http.get(&routes::log(&eid)).await.0 });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !log.is_finished(),
        "a database read answered without a reader"
    );
    for e in &envs {
        let public = BallotEnvelope {
            validity_proof: e.validity_proof.clone(),
            ..org.public(e)
        };
        let hash = body_hash(&body_bytes(&public).unwrap());
        let got = tokio::time::timeout(
            Duration::from_secs(5),
            get_body(c.addr(), &eid, &hash, None),
        )
        .await
        .expect("the body route answers without a reader");
        assert_eq!(got.status, 200);
        assert_eq!(body_hash(&got.bytes), hash);
    }
    drop(held);
    assert_eq!(
        log.await.unwrap(),
        200,
        "the log answers once a reader is back"
    );
    c.kill().await;
}

/// A ballot queued and not yet in custody is custody demand: public reads are limited by
/// `body_read_rate` while it waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_ballots_turn_the_voting_rate_on() {
    let mut s = common::readiness::Setup::new("body_route_queued", 2, |cfg| {
        cfg.body_read_rate = 1;
    })
    .await;
    for w in &s.c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    let envs = s.ballots(0..1);
    let hash = s.body_hash(&envs[0]);
    s.submit(&envs).await;
    let (a, eid) = (s.c.addr(), s.eid());
    let limited = wait_for(sc(Duration::from_secs(20)), || async {
        let got = get_body(a, &eid, &hash, None).await;
        (got.status == 503).then_some(got)
    })
    .await
    .expect("reads are limited while the ballot waits");
    assert!(limited.retry_after.is_some());
    s.c.kill().await;
}
