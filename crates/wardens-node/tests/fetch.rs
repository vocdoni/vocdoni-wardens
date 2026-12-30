//! Body fetcher (SPEC.md "Warden: fetch, verify, record" and "Limits"): mirrors first and the
//! hub last, against a local HTTP mirror, within the per-fetch and concurrency bounds.
mod common;

use std::time::{Duration, Instant};

use common::fetch::*;
use common::*;
use wardens_node::NodeError;
use wardens_node::hub_api::{HttpHubApi, HubApi};
use wardens_node::metrics::{FetchFailure, FetchSource};
use wardens_protocol::Digest;
use wardens_protocol::package::{BallotEnvelope, pkg_digest};
use wardens_protocol::wire::{ANNOUNCE_WINDOW, ErrorCode, HubToWarden, WardenToHub, hex32};

const WAIT: Duration = Duration::from_secs(10);

async fn ready(name: &str, seed: u64) -> Harness {
    let mut h = Harness::new(name, election(&[0, 1, 2], 2, 2, 1, 6, seed));
    h.ready().await;
    h
}

/// Full envelopes of fresh ballots of voters `voters`, with their packages.
fn ballots(h: &mut Harness, voters: std::ops::Range<usize>) -> (Vec<Vec<u8>>, Vec<BallotEnvelope>) {
    let pkgs: Vec<Vec<u8>> = voters.map(|v| h.ballot(v, &[1])).collect();
    let envs = pkgs.iter().map(|p| h.e.envelope(p)).collect();
    (pkgs, envs)
}

/// Announces `envs` (first_seq 1), their bodies now held by the hub; returns their addresses.
async fn announce(h: &Harness, envs: &[BallotEnvelope]) -> Vec<Digest> {
    let push = h.hub.announce(h.e.eid(), 1, envs);
    let HubToWarden::EnvelopesAvailable { items, .. } = &push else {
        unreachable!()
    };
    let hashes = items.iter().map(|i| i.1).collect();
    assert_eq!(h.node.handle_push(push).await, None);
    hashes
}

fn digests(envs: &[BallotEnvelope]) -> Vec<Digest> {
    envs.iter().map(|e| pkg_digest(&e.package)).collect()
}

/// An announcement of made-up items of `len` bytes, which no source holds.
fn made_up(h: &Harness, first: u32, n: u32, len: u32) -> HubToWarden {
    let item = |i: u32| {
        let mut d = [0xA5; 32];
        d[..4].copy_from_slice(&i.to_be_bytes());
        (d, d, len, 1 + u64::from(i))
    };
    HubToWarden::EnvelopesAvailable {
        election_id: h.e.eid(),
        first_seq: 1,
        items: (first..first + n).map(item).collect(),
    }
}

/// AC2: a mirror serving a forged body (right length, wrong bytes) is skipped and the hub
/// serves it; the next body does not ask the mirror, and the batch is acked.
#[tokio::test]
async fn a_forging_mirror_is_skipped_and_the_hub_serves_the_body_and_the_batch_is_acked() {
    let mut h = ready("fetch_forging", 300).await;
    let hub = h.hub.clone();
    let forger = Mirror::start(move |path| {
        let mut b = body_in(&hub, path).unwrap();
        *b.last_mut().unwrap() ^= 1;
        Serve::Bytes(b)
    })
    .await;
    mirrored(&mut h, &[&forger]);
    let (pkgs, envs) = ballots(&mut h, 0..2);
    let hashes = announce(&h, &envs[..1]).await;
    let (v, f) = reported_n(&h.hub, 1, WAIT).await;
    assert_eq!((v, f), (digests(&envs[..1]), vec![]));
    assert_eq!(forger.requests(), 1);
    assert_eq!(hub_reads(&h.hub, &hashes[0]), 1);

    let later = announce(&h, &envs[1..]).await;
    let (v, _) = reported_n(&h.hub, 2, WAIT).await;
    assert_eq!(v, digests(&envs));
    assert_eq!(forger.requests(), 1, "skipped");
    assert_eq!(hub_reads(&h.hub, &later[0]), 1);
    let m = h.node.metrics();
    assert_eq!(
        (m.bodies_fetched_total, m.body_fetch_failures_total),
        (2, 1)
    );
    // By label: the forged body is the mirror's wrong address, both bodies came from the hub.
    assert_eq!(
        (
            m.bodies_fetched(FetchSource::Hub),
            m.bodies_fetched(FetchSource::Mirror),
            m.body_fetch_failures(FetchSource::Mirror, FetchFailure::Address),
        ),
        (2, 0, 1)
    );

    let r = h.node.handle_push(h.offer(0, h.head, &pkgs)).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
}

/// AC2: a mirror that never answers is dropped after 10 s and the hub serves the body; it is
/// then skipped, so the next body comes from the hub at once.
#[tokio::test]
async fn a_withholding_mirror_times_out_and_the_hub_serves_it() {
    let mut h = ready("fetch_withholding", 301).await;
    let silent = Mirror::start(|_| Serve::Silent).await;
    mirrored(&mut h, &[&silent]);
    let (pkgs, envs) = ballots(&mut h, 0..2);
    let t0 = Instant::now();
    announce(&h, &envs[..1]).await;
    let (v, _) = reported_n(&h.hub, 1, Duration::from_secs(30)).await;
    assert_eq!(v, digests(&envs[..1]));
    let took = t0.elapsed();
    assert!(
        took >= Duration::from_secs(10) && took < Duration::from_secs(20),
        "{took:?}"
    );
    assert!(
        silent.wait(WAIT, |l| l.open == 0).await,
        "the request ended"
    );

    let t1 = Instant::now();
    announce(&h, &envs[1..]).await;
    let (v, _) = reported_n(&h.hub, 2, WAIT).await;
    assert_eq!(v, digests(&envs));
    assert!(t1.elapsed() < Duration::from_secs(5), "{:?}", t1.elapsed());
    assert_eq!(silent.requests(), 1, "skipped");
    let r = h.node.handle_push(h.offer(0, h.head, &pkgs)).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
}

/// AC13: a source streaming 1 GiB is cut just past the announced length; an item announced
/// longer than the election allows is refused without a request.
#[tokio::test]
async fn a_1_gib_body_is_cut_at_the_announced_length() {
    let mut h = ready("fetch_1gib", 302).await;
    let endless = Mirror::start(|_| Serve::Endless(1 << 30)).await;
    mirrored(&mut h, &[&endless]);
    let (_, envs) = ballots(&mut h, 0..2);
    announce(&h, &envs[..1]).await;
    let (v, _) = reported_n(&h.hub, 1, WAIT).await;
    assert_eq!(v, digests(&envs[..1]), "served by the hub");
    assert!(endless.wait(WAIT, |l| l.open == 0).await);
    let written = endless.with(|l| l.written);
    assert!(written < 64 << 20, "{written} bytes written");

    let mut push = h.hub.announce(h.e.eid(), 1, &envs[1..]);
    let HubToWarden::EnvelopesAvailable { items, .. } = &mut push else {
        unreachable!()
    };
    items[0].2 = 1 << 30;
    let hash = items[0].1;
    assert_eq!(h.node.handle_push(push).await, None);
    let (_, f) = reported_n(&h.hub, 2, WAIT).await;
    assert_eq!(f, vec![(digests(&envs[1..])[0], ErrorCode::Unavailable)]);
    assert_eq!(endless.requests(), 1);
    assert_eq!(hub_reads(&h.hub, &hash), 0);
}

/// AC13: a source that sends part of a body and then nothing is dropped after 10 s.
#[tokio::test]
async fn a_stalled_source_is_dropped_after_10_s() {
    let mut h = ready("fetch_stalled", 303).await;
    let hub = h.hub.clone();
    let staller = Mirror::start(move |path| Serve::Stall(body_in(&hub, path).unwrap(), 100)).await;
    mirrored(&mut h, &[&staller]);
    let (_, envs) = ballots(&mut h, 0..1);
    let t0 = Instant::now();
    announce(&h, &envs).await;
    let (v, _) = reported_n(&h.hub, 1, Duration::from_secs(30)).await;
    assert_eq!(v, digests(&envs));
    let took = t0.elapsed();
    assert!(
        took >= Duration::from_secs(10) && took < Duration::from_secs(20),
        "{took:?}"
    );
    assert!(
        staller.wait(WAIT, |l| l.open == 0).await,
        "connection closed"
    );
    assert_eq!(staller.with(|l| l.written), 100);
    let m = h.node.metrics();
    assert_eq!(
        m.body_fetch_failures(FetchSource::Mirror, FetchFailure::Stalled),
        1
    );
}

/// SPEC.md "Limits": a `Content-Length` other than the announced length is refused before the
/// body is read, longer or shorter, and the mirror is skipped.
#[tokio::test]
async fn a_differing_content_length_is_refused() {
    let mut h = ready("fetch_content_length", 304).await;
    let (hub1, hub2) = (h.hub.clone(), h.hub.clone());
    let longer = Mirror::start(move |path| {
        let b = body_in(&hub1, path).unwrap();
        Serve::Length(b.len() as u64 + 1, b)
    })
    .await;
    let shorter = Mirror::start(move |path| {
        let mut b = body_in(&hub2, path).unwrap();
        b.pop();
        Serve::Bytes(b)
    })
    .await;
    mirrored(&mut h, &[&longer, &shorter]);
    let (_, envs) = ballots(&mut h, 0..2);
    let hashes = announce(&h, &envs[..1]).await;
    let (v, _) = reported_n(&h.hub, 1, WAIT).await;
    assert_eq!(v, digests(&envs[..1]));
    assert_eq!((longer.requests(), shorter.requests()), (1, 1));
    assert_eq!(hub_reads(&h.hub, &hashes[0]), 1);
    announce(&h, &envs[1..]).await;
    let (v, _) = reported_n(&h.hub, 2, WAIT).await;
    assert_eq!(v, digests(&envs));
    assert_eq!((longer.requests(), shorter.requests()), (1, 1), "skipped");
    // A differing `Content-Length` and a short body are both the wrong length.
    let m = h.node.metrics();
    assert_eq!(
        m.body_fetch_failures(FetchSource::Mirror, FetchFailure::Length),
        2
    );
}

/// SPEC.md "Limits": the hub's `Content-Length` other than the announced length is refused
/// before the body is read, as a mirror's is.
#[tokio::test]
async fn the_hubs_differing_content_length_is_refused() {
    let mut h = ready("fetch_hub_length", 309).await;
    let hub = h.hub.clone();
    let longer = Mirror::start(move |path| {
        let b = body_in(&hub, path).unwrap();
        Serve::Length(b.len() as u64 + 1, b)
    })
    .await;
    let (_, envs) = ballots(&mut h, 0..1);
    let hash = h.hub.put_body(&envs[0]);
    let len = h.hub.with(|s| s.bodies[&hash].len());
    let api = HttpHubApi::new(longer.url.as_str(), WAIT).unwrap();
    let r = api
        .body(&h.e.eid(), &hash, 1 << 22, Some(len), &[7; 32])
        .await;
    let Err(NodeError::Http(m)) = r else {
        panic!("{r:?}")
    };
    assert!(m.starts_with("wrong body length"), "{m}");
}

/// The bodies of one announcement are reported together and in queue order, so the hub sees its
/// rows ready at once and does not cut a batch at the first one reported.
#[tokio::test]
async fn one_announcement_is_reported_in_one_envelopes_checked() {
    let mut h = Harness::new("fetch_one_report", election(&[0, 1, 2], 2, 2, 1, 30, 310));
    h.ready().await;
    for round in 0..3 {
        let (_, envs) = ballots(&mut h, round * 10..round * 10 + 10);
        h.hub.with(|s| s.sent.clear());
        announce(&h, &envs).await;
        let (v, _) = reported_n(&h.hub, 10, WAIT).await;
        assert_eq!(v, digests(&envs), "round {round}: in queue order");
        assert_eq!(h.hub.checked().len(), 1, "round {round}: one report");
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
}

/// SPEC.md "Custody": a flush over `RECORD_GROUP_BODIES` is recorded in one transaction and
/// reported in one `EnvelopesChecked`, so the hub offers the whole request in one batch.
#[tokio::test]
async fn a_flush_of_40_bodies_is_reported_in_one_envelopes_checked() {
    let mut h = Harness::new("fetch_one_flush", election(&[0, 1, 2], 2, 2, 1, 40, 317));
    h.ready().await;
    let (_, envs) = ballots(&mut h, 0..40);
    announce(&h, &envs).await;
    let (v, f) = reported_n(&h.hub, 40, WAIT).await;
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(v, digests(&envs), "in queue order");
    assert_eq!(h.hub.checked().len(), 1, "one report");
    assert_eq!(h.count("SELECT COUNT(*) FROM validated"), 40);
}

/// Crash safety of the record: a warden killed after a record commit and before its report
/// sends nothing; after a restart the recorded bodies are reported without a second read.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn a_crash_after_the_record_commit_reports_nothing_and_the_restart_reports_without_a_read() {
    use wardens_node::hooks::{NodeCrashPoint, NodeHooks};
    let mut h = Harness::new("fetch_crash_record", election(&[0, 1, 2], 2, 2, 1, 40, 318));
    h.ready().await;
    h.node = open_node(&h.dir, &h.hub, &h.e).with_hooks(NodeHooks {
        crash_at: Some(NodeCrashPoint::AfterBodiesRecorded),
        ..NodeHooks::default()
    });
    let (_, envs) = ballots(&mut h, 0..40);
    announce(&h, &envs).await;
    let deadline = Instant::now() + WAIT;
    while !h.node.is_dead() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(h.node.is_dead());
    assert!(h.hub.checked().is_empty(), "reported before the restart");
    let recorded: Vec<Digest> = {
        let db = h.db();
        let mut st = db.prepare("SELECT body_hash FROM validated").unwrap();
        st.query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .map(|b| b.unwrap().try_into().unwrap())
            .collect()
    };
    assert!(!recorded.is_empty(), "the group is durable");
    h.node = open_node(&h.dir, &h.hub, &h.e);
    announce(&h, &envs).await;
    let (v, f) = reported_n(&h.hub, 40, WAIT).await;
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(v.len(), 40);
    for hash in &recorded {
        assert_eq!(hub_reads(&h.hub, hash), 1, "a recorded body read again");
    }
}

/// SPEC.md "Limits": no redirect is followed, from a mirror or the hub, so the fetch token
/// goes to the configured sources only.
#[tokio::test]
async fn redirects_are_not_followed() {
    let mut h = ready("fetch_redirect", 305).await;
    let target = Mirror::of(&h.hub).await;
    let to = target.url.clone();
    let redirect = Mirror::start(move |path| {
        Serve::Redirect(format!("{}{}", to.as_str().trim_end_matches('/'), path))
    })
    .await;
    mirrored(&mut h, &[&redirect]);
    let (_, envs) = ballots(&mut h, 0..1);
    let hashes = announce(&h, &envs).await;
    let (v, _) = reported_n(&h.hub, 1, WAIT).await;
    assert_eq!(v, digests(&envs));
    assert_eq!(redirect.requests(), 1);
    assert_eq!(hub_reads(&h.hub, &hashes[0]), 1, "served by the hub");

    let api = HttpHubApi::new(redirect.url.as_str(), WAIT).unwrap();
    let r = api
        .body(&h.e.eid(), &hashes[0], 1 << 22, None, &[7; 32])
        .await;
    assert!(r.is_err(), "{r:?}");
    assert_eq!(target.requests(), 0, "the redirect target is never asked");
}

/// SPEC.md "Warden: fetch, verify, record": the hub's 404 drops the item at once, with no
/// retry; a mirror's 404 moves on to the hub.
#[tokio::test]
async fn a_404_drops_the_item_without_retry() {
    use wardens_node::hub_api::BodyAnswer;
    let mut h = ready("fetch_404", 306).await;
    let missing = Mirror::start(|_| Serve::Status(404)).await;
    mirrored(&mut h, &[&missing]);
    let (_, envs) = ballots(&mut h, 0..2);
    announce(&h, &envs[..1]).await;
    let (v, _) = reported_n(&h.hub, 1, WAIT).await;
    assert_eq!(
        v,
        digests(&envs[..1]),
        "the hub serves what the mirror lacks"
    );

    h.hub.put_body(&envs[1]);
    let hash = h.hub.with(|s| s.body_of[&digests(&envs[1..])[0]]);
    h.hub
        .with(|s| s.body_answers.insert(hash, BodyAnswer::NotFound));
    announce(&h, &envs[1..]).await;
    let (_, f) = reported_n(&h.hub, 2, WAIT).await;
    assert_eq!(f, vec![(digests(&envs[1..])[0], ErrorCode::Unavailable)]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(hub_reads(&h.hub, &hash), 1);
    assert_eq!(missing.requests(), 2);
    let m = h.node.metrics();
    assert_eq!(
        (
            m.body_fetch_failures(FetchSource::Mirror, FetchFailure::Missing),
            m.body_fetch_failures(FetchSource::Hub, FetchFailure::Missing),
        ),
        (2, 1)
    );
}

/// SPEC.md "Limits": the hub is never skipped; a wrong body from it is read once more, then
/// that digest alone is `Unavailable`.
#[tokio::test]
async fn a_wrong_hub_body_is_retried_once_then_unavailable() {
    use wardens_node::hub_api::BodyAnswer;
    let mut h = ready("fetch_wrong_hub", 307).await;
    let (_, envs) = ballots(&mut h, 0..2);
    h.hub.put_body(&envs[0]);
    let hash = h.hub.with(|s| s.body_of[&digests(&envs[..1])[0]]);
    let mut wrong = h.hub.with(|s| s.bodies[&hash].clone());
    wrong[0] ^= 1;
    h.hub
        .with(|s| s.body_answers.insert(hash, BodyAnswer::Bytes(wrong)));
    announce(&h, &envs).await;
    let (v, f) = reported_n(&h.hub, 2, WAIT).await;
    assert_eq!(v, digests(&envs[1..]));
    assert_eq!(f, vec![(digests(&envs[..1])[0], ErrorCode::Unavailable)]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(hub_reads(&h.hub, &hash), 2);
    // R19: a body at the wrong address is a fetch failure each time, labeled so.
    let m = h.node.metrics();
    assert_eq!(
        m.body_fetch_failures(FetchSource::Hub, FetchFailure::Address),
        2
    );
    assert_eq!(m.body_fetch_failures_total, 2);
    assert_eq!(m.bodies_fetched(FetchSource::Hub), 1);
    assert!(
        m.labeled_bodies()
            .contains("body_fetch_failures_total{source=hub,reason=address}=2"),
        "{}",
        m.labeled_bodies()
    );
}

/// SPEC.md "Limits": at most `ANNOUNCE_WINDOW` announced items per election wait or run; the
/// rest are reported `Unavailable` at once.
#[tokio::test]
async fn items_over_the_window_are_unavailable_at_once() {
    let mut h = ready("fetch_window", 308).await;
    let silent = Mirror::start(|_| Serve::Silent).await;
    mirrored(&mut h, &[&silent]);
    let per = wardens_protocol::wire::MAX_ANNOUNCE_ITEMS as u32;
    let full = (ANNOUNCE_WINDOW as u32).div_ceil(per);
    for k in 0..full {
        let push = made_up(&h, k * per, per, 1000);
        assert_eq!(h.node.handle_push(push).await, None);
    }
    let over = full * per - ANNOUNCE_WINDOW as u32 + 5;
    let push = made_up(&h, full * per, 5, 1000);
    assert_eq!(h.node.handle_push(push).await, None);
    let (v, f) = reported_n(&h.hub, over as usize, WAIT).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        reported(&h.hub),
        (v.clone(), f.clone()),
        "nothing else ended"
    );
    assert!(v.is_empty());
    assert_eq!(f.len(), over as usize);
    assert!(f.iter().all(|(_, c)| *c == ErrorCode::Unavailable));
    assert!(silent.with(|l| l.open) <= 16);
}

/// SPEC.md "Limits": under 2 GiB free the warden pre-fetches nothing and reports the announced
/// items `Unavailable` at once.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn no_prefetch_under_2_gib_free() {
    use wardens_node::hooks::set_free_bytes;
    let mut h = ready("fetch_low_disk", 309).await;
    let (_, envs) = ballots(&mut h, 0..2);
    set_free_bytes(Some((2 << 30) - 1));
    announce(&h, &envs[..1]).await;
    let (v, f) = reported_n(&h.hub, 1, WAIT).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        (v, f),
        (
            vec![],
            vec![(digests(&envs[..1])[0], ErrorCode::Unavailable)]
        )
    );
    assert!(h.hub.with(|s| s.body_calls.is_empty()), "nothing read");

    set_free_bytes(Some(2 << 30));
    announce(&h, &envs[1..]).await;
    let (v, _) = reported_n(&h.hub, 2, WAIT).await;
    set_free_bytes(None);
    assert_eq!(v, digests(&envs[1..]));
}

/// SPEC.md "Warden: fetch, verify, record": every body read carries the member's fetch token,
/// hex, in the `wardens-fetch` header, to a mirror and to the hub.
#[tokio::test]
async fn the_token_is_sent_in_the_wardens_fetch_header() {
    let mut h = ready("fetch_token", 310).await;
    let mirror = Mirror::of(&h.hub).await;
    mirrored(&mut h, &[&mirror]);
    let (_, envs) = ballots(&mut h, 0..1);
    let hashes = announce(&h, &envs).await;
    let (v, _) = reported_n(&h.hub, 1, WAIT).await;
    assert_eq!(v, digests(&envs));
    let sent = mirror.with(|l| l.requests[0].1.clone());
    assert_eq!(
        sent,
        Some(hex32(&[0; 32])),
        "no session yet: the zero token"
    );
    assert_eq!(hub_reads(&h.hub, &hashes[0]), 0, "the mirror served it");

    let api = HttpHubApi::new(mirror.url.as_str(), WAIT).unwrap();
    let r = api
        .body(&h.e.eid(), &hashes[0], 1 << 22, None, &[7; 32])
        .await;
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(
        mirror.with(|l| l.requests[1].1.clone()),
        Some(hex32(&[7; 32]))
    );
}

/// SPEC.md "Limits": at most 16 fetches run per election and 64 on the warden.
#[tokio::test]
async fn at_most_16_per_election_and_64_per_warden() {
    let mut h = ready("fetch_bounds", 311).await;
    let silent = Mirror::start(|_| Serve::Silent).await;
    mirrored(&mut h, &[&silent]);
    let push = made_up(&h, 0, 40, 1000);
    assert_eq!(h.node.handle_push(push).await, None);
    assert!(silent.wait(WAIT, |l| l.open == 16).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(silent.with(|l| l.max_open), 16);

    for seed in 312..316 {
        let e = election(&[0, 1, 2], 2, 2, 1, 6, seed);
        h.hub.with(|s| {
            s.censuses.insert(e.eid(), e.census.clone());
            s.policies.insert(e.eid(), e.policy_bytes());
        });
        let r = h.node.handle_push(e.ceremony_request()).await;
        assert!(matches!(r, Some(WardenToHub::ElectionKey(_))), "{r:?}");
        let mut push = made_up(&h, 0, 40, 1000);
        let HubToWarden::EnvelopesAvailable { election_id, .. } = &mut push else {
            unreachable!()
        };
        *election_id = e.eid();
        assert_eq!(h.node.handle_push(push).await, None);
    }
    assert!(silent.wait(WAIT, |l| l.open == 64).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (max, by) = silent.with(|l| (l.max_open, l.max_by_election.clone()));
    assert_eq!(max, 64);
    assert!(by.values().all(|n| *n <= 16), "{by:?}");
}

/// SPEC.md "Warden: fetch, verify, record": fetches in flight do not survive a restart; the
/// restarted warden fetches the bodies on the offer and acks.
#[tokio::test]
async fn a_restart_mid_prefetch_drops_the_fetches_and_the_offer_fetches_them() {
    let mut h = ready("fetch_restart", 316).await;
    let silent = Mirror::start(|_| Serve::Silent).await;
    mirrored(&mut h, &[&silent]);
    let (pkgs, envs) = ballots(&mut h, 0..2);
    announce(&h, &envs).await;
    assert!(silent.wait(WAIT, |l| l.open == 2).await);

    h.node = open_node(&h.dir, &h.hub, &h.e);
    assert!(
        silent.wait(Duration::from_secs(5), |l| l.open == 0).await,
        "the old node's fetches end with it"
    );
    let r = h.node.handle_push(h.offer(0, h.head, &pkgs)).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
    assert_eq!(silent.requests(), 2);
    assert!(
        reported(&h.hub).0.is_empty(),
        "nothing was verified before the restart"
    );
}
