//! Announcements a warden takes (SPEC.md "Limits"): only for an election it holds that has not
//! ended, and an election that ends leaves no body state behind.
#![cfg(feature = "test-hooks")]
mod common;

use std::time::Duration;

use common::verified_set::*;
use common::*;
use wardens_protocol::package::pkg_digest;
use wardens_protocol::wire::{HubToWarden, WardenToHub};

/// Moves the election's end past `CLOSE_SKEW`, then sends `Finished`: the seed goes.
async fn finish<A: wardens_node::hub_api::HubApi + Clone + 'static>(
    h: &Harness,
    node: &wardens_node::Node<A>,
) {
    h.db()
        .execute("UPDATE elections SET end_time = ?1", [now() as i64 - 600])
        .unwrap();
    let push = HubToWarden::Finished {
        election_id: h.e.eid(),
    };
    assert_eq!(node.handle_push(push).await, Some(WardenToHub::Ok));
}

/// An announcement of an election not held here leaves no state: each is one store read.
#[tokio::test]
async fn announcements_of_unknown_elections_leave_no_state() {
    let mut h = Harness::new("ann_unknown", election(&[0, 1, 2], 2, 2, 1, 3, 171));
    h.ready().await;
    let n = 10_000u64;
    for i in 0..n {
        let eid = tagged(i, 0xE1);
        let push = HubToWarden::EnvelopesAvailable {
            election_id: eid,
            first_seq: 1,
            items: vec![(eid, eid, 1000, 1)],
        };
        assert_eq!(h.node.handle_push(push).await, None);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(h.node.body_state_elections(), [1, 0, 0, 0]);
    assert_eq!(h.node.announce_lookups(), n);
    assert!(h.hub.checked().is_empty(), "nothing reported");
    assert!(body_calls(&h.hub).is_empty(), "nothing fetched");
}

/// An election that ends drops its body state, and a later announcement of it is dropped: no
/// fetch, no report, no state.
#[tokio::test]
async fn an_ended_election_keeps_no_body_state_and_takes_no_announcement() {
    let mut h = Harness::new("ann_ended", election(&[0, 1, 2], 2, 2, 1, 3, 172));
    h.ready().await;
    let a = h.ballot(0, &[1]);
    let push = h.hub.announce(h.e.eid(), 1, &[h.e.envelope(&a)]);
    assert_eq!(h.node.handle_push(push).await, None);
    assert_eq!(wait_reported(&h.hub, 1).await.0, vec![h.digest(&a)]);
    let [gate, _, fetcher, sink] = h.node.body_state_elections();
    assert_eq!(
        (gate, fetcher, sink),
        (1, 1, 1),
        "the election's state while live"
    );
    finish(&h, &h.node).await;
    assert_eq!(h.node.body_state_elections(), [0, 0, 0, 0]);

    let b = h.ballot(1, &[1]);
    let push = h.hub.announce(h.e.eid(), 2, &[h.e.envelope(&b)]);
    assert_eq!(h.node.handle_push(push).await, None);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        body_calls(&h.hub).len(),
        1,
        "the ended election's body is not read"
    );
    assert_eq!(h.hub.checked().len(), 1, "nor reported");
    assert_eq!(h.node.body_state_elections(), [0, 0, 0, 0]);
}

/// A body whose fetch ends after its election ended leaves no state: its result is dropped.
#[tokio::test]
async fn a_fetch_ending_after_the_election_ended_leaves_no_state() {
    let mut h = Harness::new("ann_late_fetch", election(&[0, 1, 2], 2, 2, 1, 3, 173));
    h.ready().await;
    let hub = CheckingHub::new(&h.hub, &h.dir, Duration::from_millis(800));
    let node = wardens_node::Node::open(
        &h.dir,
        warden_sk(0),
        hub.clone(),
        trusted_all(),
        test_timeouts(),
        proofs(&h.dir, &h.e),
    )
    .unwrap();
    let packages = [h.ballot(0, &[1]), h.ballot(1, &[1])];
    let envs = h.e.envelopes(&packages);
    // One body is missing at the hub: its failure comes after the end too.
    h.hub.with(|s| s.bodies.clear());
    let push = h.hub.announce(h.e.eid(), 1, &envs);
    let lost = pkg_digest(&envs[1].package);
    h.hub.with(|s| {
        let hash = s.body_of[&lost];
        s.bodies.remove(&hash);
    });
    assert_eq!(node.handle_push(push).await, None);
    tokio::time::sleep(Duration::from_millis(100)).await;
    finish(&h, &node).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(body_calls(&h.hub).len(), 2, "both fetches ran");
    assert!(h.hub.checked().is_empty(), "nothing reported after the end");
    assert_eq!(node.body_state_elections(), [0, 0, 0, 0]);
}
