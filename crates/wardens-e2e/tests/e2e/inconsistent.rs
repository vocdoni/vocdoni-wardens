//! Aggregates and shares at ν = 3: a warden whose partial does not open its commitment sum is
//! refused and the election finishes on the honest pair (AC-E21); shares that lie on no
//! polynomial need a proof of their own package, so they are refused at admission.
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_node::hooks::{NodeCrashPoint, NodeHooks};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{AdmissionError, ErrorCode};
use wardens_sdk::SdkError;

use crate::harness::*;

fn timeouts() -> HubTimeouts {
    HubTimeouts {
        ack_timeout: Duration::from_secs(20),
        ceremony_timeout: Duration::from_secs(30),
        report_timeout: Duration::from_secs(10),
        tally_deadline: Duration::from_secs(120),
        partial_grace: Duration::from_millis(300),
        tick: Duration::from_millis(200),
        auth_timeout: Duration::from_secs(60),
        ready_deadline: Duration::from_secs(60),
        transfer_idle: Duration::from_secs(60),
        transfer_deadline: Duration::from_secs(900),
        quarantine_timeout: Duration::from_secs(120),
        nack_grace: Duration::from_millis(300),
        reconnect_grace: Duration::from_secs(2),
        progress_stall: Duration::from_secs(60),
        offer_backoff: Duration::from_millis(500),
        offer_backoff_max: Duration::from_secs(5),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lying_warden_partial_is_refused() {
    // Warden 2 adds 1 to S[0] of its aggregate and signs it: the hub checks the aggregate
    // against its own commitment sum, refuses it and finishes on the other two. Warden 3
    // commits its partial and dies before sending it, so the honest pair forms only after the
    // refusal is recorded (every Ready is needed for the freeze at nu = 3).
    let mut hooks = vec![NodeHooks::default(); 3];
    hooks[1].tamper_partial = true;
    hooks[2].crash_at = Some(NodeCrashPoint::AfterOutputCommit);
    let mut c = Cluster::start(
        "e21",
        ClusterConfig {
            node_hooks: hooks,
            // The refused partial is read after Finished (SPEC.md "Retention").
            hold_purge: true,
            ..ClusterConfig::new(3, timeouts())
        },
    )
    .await;
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 2, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 4), 2]))
        .collect();
    c.submit(&e, build_ballots(&e.keys, &votes).await).await;
    c.close(&e).await;
    let hub = c.hub_db_path();
    wait_until(
        "the lying partial rejected",
        Duration::from_secs(60),
        || async { (hub_count(&hub, "SELECT COUNT(*) FROM rejected_partials") == 1).then_some(()) },
    )
    .await;
    assert_eq!(
        c.client().election(&e.id).await.unwrap().state,
        ElectionState::Tallying,
        "one valid aggregate is not a quorum"
    );
    c.wait_warden_crashed(3, Duration::from_secs(60)).await;
    c.kill_warden(3).await;
    c.restart_warden(3).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let mut partials: Vec<u8> = r.partials.iter().map(|p| p.index).collect();
    partials.sort_unstable();
    assert_eq!(partials, vec![1, 3], "the lying partial is not attached");
    let expected = expected_tally(2, &votes, &[]);
    assert_eq!(r.result.unwrap().tally, expected);
    let db = rusqlite::Connection::open(c.hub_db_path()).unwrap();
    let reasons: Vec<String> = db
        .prepare("SELECT reason FROM rejected_partials WHERE idx = 2")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(reasons[0].contains("does not open"), "{reasons:?}");
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn off_polynomial_shares_are_refused_at_admission() {
    // Voter 9 shifts warden 1's shares, so its commitments still open but the shares lie on no
    // polynomial of degree 1. No proof of that package exists (the circuit's statement tests);
    // the proof of the voter's honest package does not cover it.
    let c = Cluster::start("e21-off", ClusterConfig::new(3, timeouts())).await;
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 2, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 4), 2]))
        .collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    let mut off = build_ballot_off_polynomial(&e.keys, 9, votes[9].1.clone(), vec![1]).await;
    off.validity_proof = ballots[9].validity_proof.clone();
    match c.try_submit(&e, vec![off]).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.code, ErrorCode::BatchRejected, "{a:?}");
            assert_eq!(a.batch_errors, vec![(0, AdmissionError::InvalidProof)]);
        }
        other => panic!("expected InvalidProof, got {other:?}"),
    }
    c.submit(&e, ballots).await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let expected = expected_tally(2, &votes, &[]);
    assert_eq!(r.result.unwrap().tally, expected);
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}
