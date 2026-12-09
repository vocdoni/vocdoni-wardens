//! The warden's side of CSP mode and the voter cap (README "Voter cap"): no census at the
//! ceremony, credentials checked on every offer, and at most `N` distinct voter ids over the
//! committed prefix plus the offered or caught-up batch.
mod common;

use std::sync::Arc;

use common::*;
use wardens_protocol::package::Package;
use wardens_protocol::params::ElectionParams;
use wardens_protocol::validator::{BallotValidator, ValidityError};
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
    let mut h = Harness::new("cap_offer", csp_election(&[0, 1, 2], 4, 40, 0, 2));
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
    let mut h = Harness::new("cap_replace", csp_election(&[0, 1, 2], 4, 41, 0, 2));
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
    let mut h = Harness::new("cap_catch_up", csp_election(&[0, 1, 2], 4, 42, 0, 1));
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

/// Bounds every weight at 2.
struct MaxWeightTwo;

impl BallotValidator for MaxWeightTwo {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        _: u64,
        _: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        Ok(())
    }

    fn max_weight(&self, _: &ElectionParams) -> Option<u64> {
        Some(2)
    }
}

/// A census weight above the validator's `max_weight` is refused at the ceremony, before any
/// key or seed exists.
#[tokio::test]
async fn the_ceremony_refuses_a_census_weight_above_max_weight() {
    let mut h = Harness::new(
        "cap_max_weight",
        weighted_election(&[0, 1, 2], 3, 43, &[(1, 3)]),
    );
    h.node = open_node(&h.dir, &h.hub, trusted_all()).with_validator(Some(Arc::new(MaxWeightTwo)));
    let (code, detail) = refusal(h.node.handle_push(h.e.ceremony_request()).await);
    assert_eq!(code, ErrorCode::CensusMismatch, "{detail}");
    assert!(detail.contains("max_weight"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM elections"), 0);
}
