//! AC-E3: close by the organizer before `end`, and by the scheduler at `end`.
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::ErrorCode;
use wardens_sdk::SdkError;

use crate::harness::*;

fn assert_not_open(r: Result<crate::harness::cluster::Committed, SdkError>) {
    match r {
        Err(SdkError::Api(e)) => assert_eq!(e.code, ErrorCode::NotOpen, "{e:?}"),
        other => panic!("expected NotOpen, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e03_close_by_organizer_and_by_scheduler() {
    let c = Cluster::start(
        "e03",
        ClusterConfig::new(
            3,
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
            },
        ),
    )
    .await;
    let voters: Vec<u32> = (0..12).collect();
    // A: closed by the organizer long before its end. B: closed by the scheduler at its end.
    let a = c.create(c.spec(&[1, 2, 3], 2, 2, 2, 3, 600), &voters).await;
    let b = c.create(c.spec(&[1, 2, 3], 2, 2, 2, 3, 20), &voters).await;
    let votes_a: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 4), 1]))
        .collect();
    let votes_b: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![2, u64::from(n % 2)]))
        .collect();
    let (ba, bb) = (
        build_ballots(&a.keys, &votes_a).await,
        build_ballots(&b.keys, &votes_b).await,
    );
    c.submit(&a, ba[..10].to_vec()).await;
    c.submit(&b, bb[..10].to_vec()).await;

    // Organizer close before end.
    assert!(now_s() < a.params.end);
    assert_eq!(c.close(&a).await, ElectionState::Closing);
    assert_not_open(c.try_submit(&a, ba[10..].to_vec()).await);
    // Close is idempotent in Closing or later.
    assert!(c.close(&a).await != ElectionState::Ready);
    let ra = c.wait_terminal(&a.id, Duration::from_secs(60)).await;
    assert_eq!(ra.state, ElectionState::Finished);
    let expected_a = expected_tally(2, &votes_a[..10], &[]);
    assert_eq!(ra.result.unwrap().tally, expected_a);
    assert_not_open(c.try_submit(&a, ba[10..].to_vec()).await);
    c.assert_verified(&a, &expected_a).await;

    // Scheduler close at end: nobody calls close on B.
    let s = c
        .wait_state(
            &b.id,
            |s| s != ElectionState::Ready,
            Duration::from_secs(60),
        )
        .await;
    assert!(now_s() >= b.params.end, "closed before end");
    assert!(matches!(
        s,
        ElectionState::Closing | ElectionState::Tallying | ElectionState::Finished
    ));
    assert_not_open(c.try_submit(&b, bb[10..].to_vec()).await);
    let rb = c.wait_terminal(&b.id, Duration::from_secs(60)).await;
    assert_eq!(rb.state, ElectionState::Finished);
    let expected_b = expected_tally(2, &votes_b[..10], &[]);
    assert_eq!(rb.result.unwrap().tally, expected_b);
    let manifest = c.client().manifest(&b.id).await.unwrap().unwrap();
    assert_eq!(manifest.batch_count, 1);
    c.assert_verified(&b, &expected_b).await;
    c.shutdown().await;
}

/// The hub's longest close drain ends 10 s before the wardens stop acking ballots received after
/// `end` (SPEC.md "Ingest queue"), so a drained batch is never refused for lateness.
#[test]
fn the_close_drain_ends_inside_the_wardens_close_skew() {
    assert_eq!(
        wardens_hub::config::MAX_CLOSE_DRAIN.as_secs() + 10,
        wardens_node::tally::CLOSE_SKEW
    );
}
