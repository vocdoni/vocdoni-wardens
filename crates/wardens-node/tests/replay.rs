//! D6.2 at the warden: a batch whose package digest or `(voter_id, nonce)` is already in the
//! stored log is refused on custody and on catch-up, so a hub cannot replay a voter's earlier
//! package after a re-vote.
mod common;

use common::*;
use wardens_protocol::package::HEADER_LEN;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub};

/// Batch 0 holds voter 0's first package and voter 1's; batch 1 voter 0's re-vote. Returns the
/// harness and voter 0's first package.
async fn revoted(name: &str) -> (Harness, Vec<u8>) {
    let e = election(&[0, 1, 2], 2, 2, 1, 3, 41);
    let mut h = Harness::new(name, e);
    h.ready().await;
    let first = h.ballot(0, &[1]);
    let other = h.ballot(1, &[1]);
    h.commit(vec![first.clone(), other]).await;
    let revote = h.ballot(0, &[0]);
    h.commit(vec![revote]).await;
    (h, first)
}

fn rejected(reply: Option<WardenToHub>) {
    match reply {
        Some(WardenToHub::Error { code, .. }) => assert_eq!(code, ErrorCode::BatchRejected),
        other => panic!("expected BatchRejected, got {other:?}"),
    }
}

#[tokio::test]
async fn custody_refuses_a_replayed_package() {
    let (mut h, first) = revoted("replay_custody").await;
    let packages = "SELECT COUNT(*) FROM packages";
    assert_eq!(h.count(packages), 3);
    rejected(
        h.node
            .handle_push(h.offer(2, h.head, std::slice::from_ref(&first)))
            .await,
    );
    // Other bytes under the same (voter_id, nonce).
    let mut altered = first;
    altered[HEADER_LEN] ^= 1;
    rejected(h.node.handle_push(h.offer(2, h.head, &[altered])).await);
    // A package twice in one batch.
    let fresh = h.ballot(2, &[1]);
    rejected(
        h.node
            .handle_push(h.offer(2, h.head, &[fresh.clone(), fresh.clone()]))
            .await,
    );
    assert_eq!(h.count(packages), 3);
    assert!(h.node.metrics().batches_refused >= 1);
    // A replacement offer at the same position is not a repeat of its own pending entry.
    let reply = h
        .node
        .handle_push(h.offer(2, h.head, std::slice::from_ref(&fresh)))
        .await;
    assert!(
        matches!(reply, Some(WardenToHub::CustodyAck(_))),
        "{reply:?}"
    );
    let more = h.ballot(1, &[0]);
    let reply = h.node.handle_push(h.offer(2, h.head, &[fresh, more])).await;
    assert!(
        matches!(reply, Some(WardenToHub::CustodyAck(_))),
        "{reply:?}"
    );
}

#[tokio::test]
async fn catch_up_refuses_a_replayed_package() {
    let (mut h, first) = revoted("replay_catch_up").await;
    // The hub's log gains batch 2 = voter 0's first package, certified by wardens 2 and 3.
    let entry = h.hub_commit(vec![first], vec![], &[2, 3]);
    rejected(
        h.node
            .handle_push(HubToWarden::BatchCommitted {
                election_id: h.e.eid(),
                batch_no: 2,
                d_b: entry.d_b,
                log_head: entry.log_head,
            })
            .await,
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 3);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        2
    );
}
