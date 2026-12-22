//! The warden's side of CSP mode and the voter cap (SPEC.md "Voter cap"): no census at the
//! ceremony, credentials checked on every offer, and at most `N` distinct voter ids over the
//! committed prefix plus the offered or caught-up batch.
mod common;

use common::*;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub};

fn refusal(r: Option<WardenToHub>) -> (ErrorCode, String) {
    match r {
        Some(WardenToHub::Error { code, detail }) => (code, detail),
        other => panic!("expected an Error reply, got {other:?}"),
    }
}

fn acked(r: &Option<WardenToHub>) -> bool {
    matches!(r, Some(WardenToHub::CustodyAck(_)))
}

/// `N = 2`, CSP mode: the ceremony runs although the hub serves no census; the warden acks the
/// two voters and a revote at the cap, and refuses a new voter, alone or after a revote in one
/// batch, whatever the hub admitted.
#[tokio::test]
async fn an_honest_warden_refuses_the_voter_over_the_cap() {
    let mut h = Harness::new("cap_offer", csp_election(&[0, 1, 2], 4, 40, 2));
    h.ready().await;
    let b = vec![h.ballot(0, &[1]), h.ballot(1, &[1])];
    h.commit(b).await;
    let new = h.ballot(2, &[1]);
    let (code, detail) = refusal(
        h.node
            .handle_push(h.offer(1, h.head, std::slice::from_ref(&new)))
            .await,
    );
    assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
    assert!(detail.contains("voter cap"), "{detail}");
    let revote = h.ballot(0, &[0]);
    let offer = h.offer(1, h.head, &[revote.clone(), new]);
    let (code, detail) = refusal(h.node.handle_push(offer).await);
    assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
    assert!(detail.contains("package 1"), "{detail}");
    h.commit(vec![revote]).await;
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        2
    );
}

/// A pending batch does not count: a replacement offer at the same position is judged on the
/// committed prefix alone, so the replaced batch's voter takes no slot.
#[tokio::test]
async fn a_pending_replacement_at_the_cap_does_not_count_the_replaced_batch() {
    let mut h = Harness::new("cap_replace", csp_election(&[0, 1, 2], 4, 41, 2));
    h.ready().await;
    let b = vec![h.ballot(0, &[1])];
    h.commit(b).await;
    let first = h.ballot(1, &[1]);
    assert!(acked(
        &h.node.handle_push(h.offer(1, h.head, &[first])).await
    ));
    let other = h.ballot(2, &[1]);
    let r = h.node.handle_push(h.offer(1, h.head, &[other])).await;
    assert!(acked(&r), "{r:?}");
}

/// A caught-up batch over the cap is not stored.
#[tokio::test]
async fn a_caught_up_batch_over_the_cap_is_refused() {
    let mut h = Harness::new("cap_catch_up", csp_election(&[0, 1, 2], 4, 42, 1));
    h.ready().await;
    let b = vec![h.ballot(0, &[1])];
    h.commit(b).await;
    let over = vec![h.ballot(1, &[1])];
    let entry = h.hub_commit(over, vec![], &[2, 3]);
    let r = h
        .node
        .handle_push(HubToWarden::BatchCommitted {
            election_id: h.e.eid(),
            batch_no: 1,
            d_b: entry.d_b,
            log_head: entry.log_head,
        })
        .await;
    let (code, detail) = refusal(r);
    assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
    assert!(detail.contains("voter cap"), "{detail}");
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        1
    );
}

/// A census weight above the policy's `max_weight` is refused at the ceremony, before any key
/// or seed exists.
#[tokio::test]
async fn the_ceremony_refuses_a_census_weight_above_max_weight() {
    let heavy = wardens_ballot::testing::TEST_MAX_WEIGHT + 1;
    let h = Harness::new(
        "cap_max_weight",
        weighted_election(&[0, 1, 2], 3, 43, &[(1, heavy)]),
    );
    let (code, detail) = refusal(h.node.handle_push(h.e.ceremony_request()).await);
    assert_eq!(code, ErrorCode::CensusMismatch, "{detail}");
    assert!(detail.contains("max_weight"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM elections"), 0);
}

/// Verified mode: a log over the cap, written into the store past every custody check, gets no
/// Ready from the warden, so it acks no freeze and publishes nothing.
#[tokio::test]
async fn a_log_over_the_voter_cap_gets_no_ready() {
    let e = election(&[0, 1, 2], 2, 2, 1, 3, 44);
    let mut h = Harness::new("cap_no_ready", e);
    h.node = open_node(&h.dir, &h.hub, &h.e);
    h.ready().await;
    let over: Vec<Vec<u8>> = (0..3).map(|v| h.ballot(v, &[1])).collect();
    // Three census voters, so `N = 3`; a fourth voter id, an outsider's package, goes in the
    // same batch straight into the store.
    let outsider = wardens_crypto::UserSigningKey::from_seed(&[0x78; 32]);
    let vid = wardens_protocol::params::voter_id(outsider.public_key().as_bytes());
    let vks = h.vks.clone().unwrap();
    let extra = wardens_protocol::package::build_package(
        &vks,
        &h.e.matrix,
        &vid,
        1,
        vks.params.start,
        &[1],
        &mut h.rng,
    )
    .unwrap();
    let mut all = over;
    all.push(extra);
    let entry = h.hub_commit(all.clone(), vec![], &[2, 3]);
    let rows: Vec<_> = all.iter().map(|bytes| h.row(bytes)).collect();
    wardens_node::store::store_committed(&mut h.db(), &h.e.eid(), &entry, &rows, u32::MAX).unwrap();
    let m = h.manifest();
    h.hub.with(|s| {
        s.manifest = Some(m.clone());
        s.info.as_mut().unwrap().state = wardens_protocol::state::ElectionState::Closing;
    });
    let (code, detail) = refusal(h.node.handle_push(h.close_push(m)).await);
    assert!(detail.contains("voter cap"), "{code:?} {detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM exclusion_report"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
}

/// The voter cap is checked in the store transaction, after the ack is signed alongside the
/// open: the refused offer stores no ack and sends none.
#[tokio::test]
async fn a_refusal_in_the_store_leaves_no_ack() {
    let mut h = Harness::new("cap_no_ack", csp_election(&[0, 1, 2], 4, 43, 1));
    h.ready().await;
    let b = vec![h.ballot(0, &[1])];
    h.commit(b).await;
    let acks = h.count("SELECT COUNT(*) FROM acks");
    let new = h.ballot(1, &[1]);
    let (code, detail) = refusal(h.node.handle_push(h.offer(1, h.head, &[new])).await);
    assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
    assert!(detail.contains("voter cap"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM acks"), acks);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 0"),
        0
    );
    assert_eq!(
        h.node.metrics().acks_signed,
        2,
        "signed, then dropped unsent"
    );
}
