//! AC-E21: a warden adds 1 to a field of its partial (test hook); with nu > theta partials the
//! election ends Failed{Inconsistent} and no tally is published.
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_node::hooks::NodeHooks;
use wardens_protocol::state::{ElectionState, FailReason};

use crate::harness::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e21_inconsistent_partial_fails_without_tally() {
    let mut hooks = vec![
        NodeHooks::default(),
        NodeHooks::default(),
        NodeHooks::default(),
    ];
    hooks[1].tamper_partial = true;
    let c = Cluster::start(
        "e21",
        ClusterConfig {
            node_hooks: hooks,
            ..ClusterConfig::new(
                3,
                HubTimeouts {
                    ack_timeout: Duration::from_secs(20),
                    ceremony_timeout: Duration::from_secs(30),
                    report_timeout: Duration::from_secs(10),
                    tally_deadline: Duration::from_secs(120),
                    // F8: all three partials must be in before the hub decides.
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
                    max_tally_deadline: Duration::from_secs(24 * 3600),
                    selection_deadline: Duration::from_secs(600),
                },
            )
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
    // An independent verifier confirms the partials really are inconsistent.
    let out = wardens_sdk::verify_election(&c.client(), &e.id, &c.trusted())
        .await
        .unwrap();
    assert_eq!(out.state, ElectionState::Failed(FailReason::Inconsistent));
    assert!(out.tally.is_empty());
    c.shutdown().await;
}
