//! AC3 (SPEC.md "Ballot policy"): a warden keys an election only after it fetched the policy
//! from the hub and checked it against the signed params; it stores the policy with the
//! election, registers it again after a restart and never fetches it again.
mod common;

use common::*;
use wardens_ballot::testing::test_policy;
use wardens_protocol::wire::{ErrorCode, WardenToHub};

fn refused(r: Option<WardenToHub>) -> (ErrorCode, String) {
    match r {
        Some(WardenToHub::Error { code, detail }) => (code, detail),
        other => panic!("expected an error, got {other:?}"),
    }
}

fn nothing_keyed(h: &Harness, what: &str) {
    assert!(read_node_seed(&h.dir, &h.e.eid()).is_none(), "{what}: seed");
    assert_eq!(h.count("SELECT COUNT(*) FROM elections"), 0, "{what}");
    assert_eq!(
        h.count("SELECT COUNT(*) FROM election_policies"),
        0,
        "{what}"
    );
}

#[tokio::test]
async fn a_warden_keys_only_after_checking_the_hub_served_policy() {
    let mut h = Harness::new("policy_checked", election(&[0, 1, 2], 2, 2, 2, 3, 50));
    let eid = h.e.eid();
    // Another election's policy, and one of these params with another field count: the
    // signed `ballot_rules` and params bind exactly one policy.
    let other = election(&[0, 1, 2], 2, 2, 2, 3, 51).policy_bytes();
    let mut wider = h.e.params.clone();
    wider.num_fields += 1;
    let other_rules = test_policy(&mut wider).encode();
    for (what, served) in [
        ("none", None),
        ("garbage", Some(vec![0xAB; 64])),
        ("oversized", Some(vec![0; 8193])),
        ("another election's", Some(other)),
        ("other rules", Some(other_rules)),
    ] {
        h.hub.with(|s| match &served {
            Some(p) => drop(s.policies.insert(eid, p.clone())),
            None => drop(s.policies.remove(&eid)),
        });
        let (code, detail) = refused(h.node.handle_push(h.e.ceremony_request()).await);
        // A failed fetch is the hub's fault, answered as such; a policy that fails a check is
        // refused as invalid params.
        let want = if served.is_none() {
            ErrorCode::Internal
        } else {
            ErrorCode::InvalidParams
        };
        assert_eq!(code, want, "{what}: {detail}");
        nothing_keyed(&h, what);
    }
    // The signed one: keyed, stored with the election and registered (a ballot with its fake
    // proof is acked).
    h.hub.with(|s| s.policies.insert(eid, h.e.policy_bytes()));
    h.ready().await;
    let stored: Vec<u8> = h
        .db()
        .query_row("SELECT policy FROM election_policies", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stored, h.e.policy_bytes());
    let b = h.ballot(0, &[1, 0]);
    h.commit(vec![b]).await;
}

#[tokio::test]
async fn a_restarted_warden_uses_its_stored_policy_and_fetches_none() {
    let mut h = Harness::new("policy_restart", election(&[0, 1, 2], 2, 2, 1, 3, 52));
    h.ready().await;
    let calls = h.hub.with(|s| s.policy_calls);
    assert_eq!(calls, 1);
    // The hub now serves another policy, or none: a restart registers the stored one.
    h.hub.with(|s| s.policies.clear());
    h.node = open_node(&h.dir, &h.hub, &h.e);
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    // A repeated ceremony request returns the stored key without a fetch.
    let again = h.node.handle_push(h.e.ceremony_request()).await;
    assert_eq!(
        again,
        Some(WardenToHub::ElectionKey(h.node_key.clone().unwrap()))
    );
    assert_eq!(h.hub.with(|s| s.policy_calls), calls);
}

/// A stored policy that no longer registers (here: one of other params written in its place)
/// is logged at start and its election gets no ack; the warden still starts.
#[tokio::test]
async fn a_stored_policy_that_no_longer_registers_gets_no_ack() {
    let mut h = Harness::new("policy_unregistered", election(&[0, 1, 2], 2, 2, 1, 3, 53));
    h.ready().await;
    let other = election(&[0, 1, 2], 2, 2, 1, 3, 54).policy_bytes();
    let db = h.db();
    db.execute_batch("DROP TRIGGER election_policies_written_once")
        .unwrap();
    db.execute("UPDATE election_policies SET policy = ?1", [other])
        .unwrap();
    h.node = open_node(&h.dir, &h.hub, &h.e);
    let b = vec![h.ballot(0, &[1])];
    let (code, detail) = refused(h.node.handle_push(h.offer(0, h.head, &b)).await);
    assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
    // The body's proof check fails here ("not registered"), named as the admission reason.
    assert!(
        detail.contains("package 0: its body fails its check here (BatchRejected): InvalidProof"),
        "{detail}"
    );
}

/// SPEC.md "Retention": the purge of a destroyed election deletes its stored policy and the
/// validator forgets it.
#[tokio::test]
async fn the_purge_deletes_the_policy_and_unregisters_it() {
    use std::sync::Arc;
    let mut h = Harness::new("policy_purge", election(&[0, 1, 2], 2, 2, 1, 3, 55));
    let validator = Arc::new(wardens_ballot::testing::DigestBoundProof::new());
    let proofs = proofs_with(
        &h.dir,
        &h.e,
        validator.clone(),
        Arc::new(wardens_protocol::complaint_testing::TagComplaintProver),
    );
    h.node = wardens_node::Node::open(
        &h.dir,
        warden_sk(0),
        h.hub.clone(),
        trusted_all(),
        test_timeouts(),
        proofs,
    )
    .unwrap();
    h.ready().await;
    let eid = h.e.eid();
    assert!(validator.is_registered(&eid));
    h.db()
        .execute("UPDATE elections SET end_time = ?1", [expired_end(10)])
        .unwrap();
    assert_eq!(h.node.expire_due().unwrap(), vec![eid]);
    assert_eq!(h.node.purge_destroyed().unwrap(), vec![eid]);
    assert_eq!(h.count("SELECT COUNT(*) FROM election_policies"), 0);
    assert!(!validator.is_registered(&eid));
}

/// A ceremony that fails after registering the policy and before the election row (here the
/// seed write) unregisters it, so no policy outlives its failed ceremony until a restart.
#[tokio::test]
async fn a_ceremony_that_fails_after_registering_unregisters_the_policy() {
    use std::sync::Arc;
    let mut h = Harness::new(
        "policy_failed_ceremony",
        election(&[0, 1, 2], 2, 2, 1, 3, 56),
    );
    let validator = Arc::new(wardens_ballot::testing::DigestBoundProof::new());
    let proofs = proofs_with(
        &h.dir,
        &h.e,
        validator.clone(),
        Arc::new(wardens_protocol::complaint_testing::TagComplaintProver),
    );
    h.node = wardens_node::Node::open(
        &h.dir,
        warden_sk(0),
        h.hub.clone(),
        trusted_all(),
        test_timeouts(),
        proofs,
    )
    .unwrap();
    let eid = h.e.eid();
    // A directory where the seed's temporary file goes: the seed write fails.
    let tmp =
        (h.dir.join("secrets")).join(format!("{}.seed.tmp", wardens_protocol::wire::hex32(&eid)));
    std::fs::create_dir(&tmp).unwrap();
    let (code, detail) = refused(h.node.handle_push(h.e.ceremony_request()).await);
    assert_eq!(code, ErrorCode::Internal, "{detail}");
    assert!(!validator.is_registered(&eid));
    std::fs::remove_dir(&tmp).unwrap();
    nothing_keyed(&h, "seed write failed");
    h.ready().await;
    assert!(validator.is_registered(&eid));
}
