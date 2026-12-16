//! CMP-01 at the warden: an offer whose package reuses the `(voter_id, nonce)` and ciphertexts
//! of a package already in this warden's log is refused as a replay before it is opened, so no
//! NACK and no complaint (whose seed claim would open the logged package) ever follows.
mod common;

use std::time::Duration;

use common::*;
use wardens_protocol::package::{PackageLayout, parse_full_package};
use wardens_protocol::wire::{ErrorCode, WardenToHub};

/// `victim` with the commitments of `other`: same header and ciphertexts, another digest.
fn reuse_header(h: &Harness, victim: &[u8], other: &[u8]) -> Vec<u8> {
    let layout = PackageLayout::new(&h.e.params);
    let mut bad = victim.to_vec();
    for i in 1..=h.e.params.nu {
        for range in [layout.t0_range(i).unwrap(), layout.t1_range(i).unwrap()] {
            bad[range.clone()].copy_from_slice(&other[range]);
        }
    }
    bad
}

async fn assert_replay_refused(h: &Harness, n: u32, bad: &[u8]) {
    let offer = h.offer(n, h.head, &[bad.to_vec()]);
    match h.node.handle_push(offer).await {
        Some(WardenToHub::Error { code, detail }) => {
            assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
            assert!(detail.contains("nonce"), "{detail}");
        }
        other => panic!("expected a replay refusal, got {other:?}"),
    }
    // Nothing opened, kept or queued: no complaint can carry the logged package's seed.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(h.count("SELECT COUNT(*) FROM quarantine"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM complaints"), 0);
    assert!(h.node_proof(&h.digest(bad)).is_none());
}

#[tokio::test]
async fn reused_nonce_offer_is_refused_before_it_is_opened() {
    let e = verified_election(&[0, 1, 2], 2, 2, 1, 5, 41);
    let mut h = Harness::new("cmp01_nonce_reuse", e);
    h.node = open_verified_node(&h.dir, &h.hub, &h.e).with_proving_slots(2);
    h.ready().await;
    // The victim's honest package is logged and committed at this warden.
    let victim = h.ballot(0, &[1]);
    h.commit(vec![victim.clone()]).await;
    let other = h.ballot(0, &[0]);
    let bad = reuse_header(&h, &victim, &other);
    let (pv, pb) = (
        parse_full_package(&h.e.params, &victim).unwrap(),
        parse_full_package(&h.e.params, &bad).unwrap(),
    );
    assert_eq!((pv.voter_id, pv.nonce), (pb.voter_id, pb.nonce));
    assert_replay_refused(&h, 1, &bad).await;
}

/// The same with the victim still pending in the batch the hub re-offers: a replacement offer
/// of that batch may not swap it for a package with its nonce.
#[tokio::test]
async fn reused_nonce_in_a_replacement_of_the_pending_batch_is_refused() {
    let e = verified_election(&[0, 1, 2], 2, 2, 1, 5, 42);
    let mut h = Harness::new("cmp01_pending", e);
    h.node = open_verified_node(&h.dir, &h.hub, &h.e).with_proving_slots(2);
    h.ready().await;
    let victim = h.ballot(0, &[1]);
    let r = h
        .node
        .handle_push(h.offer(0, h.head, std::slice::from_ref(&victim)))
        .await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
    let other = h.ballot(0, &[0]);
    let bad = reuse_header(&h, &victim, &other);
    assert_replay_refused(&h, 0, &bad).await;
}
