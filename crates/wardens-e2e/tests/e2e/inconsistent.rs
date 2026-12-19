//! Aggregates and the cross-check in unverified elections: a warden whose partial does not open
//! its commitment sum is refused (AC-E21), while shares that lie on no polynomial, each opening
//! its own commitment, end the election `Failed{Inconsistent}` with no tally.
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_node::hooks::NodeHooks;
use wardens_protocol::state::{ElectionState, FailReason};

use crate::harness::*;

fn timeouts() -> HubTimeouts {
    HubTimeouts {
        ack_timeout: Duration::from_secs(20),
        ceremony_timeout: Duration::from_secs(30),
        report_timeout: Duration::from_secs(10),
        tally_deadline: Duration::from_secs(120),
        // All three partials must be in before the hub decides.
        partial_grace: Duration::from_secs(10),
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
async fn unverified_lying_warden_partial_is_refused() {
    // Warden 2 adds 1 to S[0] of its aggregate and signs it: the hub checks the aggregate
    // against its own commitment sum, refuses it and finishes on the other two.
    let mut hooks = vec![NodeHooks::default(); 3];
    hooks[1].tamper_partial = true;
    let c = Cluster::start(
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
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 2, 3, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 4), 2]))
        .collect();
    c.submit(&e, build_ballots(&e.keys, &votes).await).await;
    c.close(&e).await;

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
async fn unverified_off_polynomial_shares_fail_the_cross_check() {
    // Voter 9 shifts warden 1's shares: its commitment still opens and its aggregate is valid,
    // but the three partials lie on no polynomial of degree 1.
    let c = Cluster::start("e21-off", ClusterConfig::new(3, timeouts())).await;
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 2, 3, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 4), 2]))
        .collect();
    let mut ballots = build_ballots(&e.keys, &votes[..9]).await;
    ballots.push(build_ballot_off_polynomial(&e.keys, 9, votes[9].1.clone(), vec![1]).await);
    c.submit(&e, ballots).await;
    c.close(&e).await;

    c.wait_result(
        "three partials",
        &e.id,
        |r| r.partials.len() == 3,
        Duration::from_secs(60),
    )
    .await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Failed(FailReason::Inconsistent));
    assert!(r.result.is_none(), "a tally was published");
    assert_eq!(r.partials.len(), 3, "all partials are attached");
    // An independent verifier confirms the partials open their sums and are inconsistent.
    let out = wardens_sdk::verify_election(&c.client(), &e.id, &c.trusted())
        .await
        .unwrap();
    assert_eq!(out.state, ElectionState::Failed(FailReason::Inconsistent));
    assert!(out.tally.is_empty());
    c.shutdown().await;
}
