//! AC-E4 (offline warden catches up), AC-E5 (nu - theta offline at tally), AC-E6 (fewer than q
//! online: InsufficientCustody, log unchanged).
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_node::hooks::{NodeCrashPoint, NodeHooks};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::Consistency;
use wardens_protocol::wire::{QueueBlock, SubmitOutcome};
use wardens_sdk::RetryPolicy;

use crate::harness::*;

/// `(batches committed, log_head of the last one)` in warden `i`'s DB.
fn committed_in_db(c: &Cluster, i: usize, e: &Election) -> (u32, Option<Vec<u8>>) {
    let db = c.warden_db(i);
    let n: u32 = db
        .query_row(
            "SELECT COUNT(*) FROM batches WHERE election_id = ?1 AND committed = 1",
            [e.id.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    let head = db
        .query_row(
            "SELECT log_head FROM batches WHERE election_id = ?1 AND committed = 1 \
             ORDER BY batch_no DESC LIMIT 1",
            [e.id.as_slice()],
            |r| r.get(0),
        )
        .ok();
    (n, head)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e04_offline_warden_catches_up_and_contributes() {
    // Warden 2 commits its partial and dies before sending it: the tally needs the caught-up
    // warden 3 (the freeze needs every Ready at nu = 3).
    let mut hooks = vec![NodeHooks::default(); 3];
    hooks[1].crash_at = Some(NodeCrashPoint::AfterOutputCommit);
    let mut c = Cluster::start(
        "e04",
        ClusterConfig {
            node_hooks: hooks,
            ..ClusterConfig::new(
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
            )
        },
    )
    .await;
    let voters: Vec<u32> = (0..30).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 2)]))
        .collect();
    let ballots = build_ballots(&e.keys, &votes).await;

    let first = c.submit(&e, ballots[0..10].to_vec()).await;
    let head0 = first.log_head.to_vec();
    wait_until("warden 3 commits batch 0", Duration::from_secs(30), || {
        let done = committed_in_db(&c, 3, &e) == (1, Some(head0.clone()));
        async move { done.then_some(()) }
    })
    .await;
    // Warden 3 misses batches 1 and 2 (offers and BatchCommitted pushes).
    c.kill_warden(3).await;
    c.submit(&e, ballots[10..20].to_vec()).await;
    let last = c.submit(&e, ballots[20..30].to_vec()).await;
    assert!(last.certificate.acks.iter().all(|a| a.index != 3));

    c.restart_warden(3).await;
    c.wait_connected(&[3], CONNECT_TIMEOUT).await;
    // Catch-up over HTTP (D_b, certificate and head chain verified before storing).
    let head = last.log_head.to_vec();
    wait_until("warden 3 catches up", Duration::from_secs(30), || {
        let done = committed_in_db(&c, 3, &e) == (3, Some(head.clone()));
        async move { done.then_some(()) }
    })
    .await;
    // Its own ciphertexts came over its session (SPEC.md "Custody").
    let own: i64 = (c
        .warden_db(3)
        .query_row("SELECT COUNT(*) FROM own_cts", [], |r| r.get(0)))
    .unwrap();
    assert_eq!(own, 30);

    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let mut idx: Vec<u8> = r.partials.iter().map(|p| p.index).collect();
    idx.sort_unstable();
    assert_eq!(idx, vec![1, 3]);
    let result = r.result.unwrap();
    assert_eq!(result.consistency, Consistency::NoCrossCheck);
    let expected = expected_tally(1, &votes, &[]);
    assert_eq!(result.tally, expected);
    let out = c.assert_verified(&e, &expected).await;
    assert_eq!(
        (out.partials, out.consistency),
        (2, Consistency::NoCrossCheck)
    );
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e05_nu_minus_theta_offline_during_tally() {
    // nu = 5, theta = 3: wardens 2 and 5 take part in the freeze (it needs four Readys), commit
    // their partials and die before sending them.
    let mut hooks = vec![NodeHooks::default(); 5];
    for i in [1, 4] {
        hooks[i].crash_at = Some(NodeCrashPoint::AfterOutputCommit);
    }
    let c = Cluster::start(
        "e05",
        ClusterConfig {
            node_hooks: hooks,
            ..ClusterConfig::new(
                5,
                HubTimeouts {
                    ack_timeout: Duration::from_secs(20),
                    ceremony_timeout: Duration::from_secs(30),
                    report_timeout: Duration::from_secs(2),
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
            )
        },
    )
    .await;
    let voters: Vec<u32> = (0..20).collect();
    let e = c
        .create(c.spec(&[1, 2, 3, 4, 5], 3, 3, 2, 600), &voters)
        .await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 6), 5 - u64::from(n % 6)]))
        .collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    c.submit(&e, ballots[..10].to_vec()).await;
    c.submit(&e, ballots[10..].to_vec()).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let mut idx: Vec<u8> = r.partials.iter().map(|p| p.index).collect();
    idx.sort_unstable();
    assert_eq!(idx, vec![1, 3, 4]);
    let result = r.result.unwrap();
    assert_eq!(result.consistency, Consistency::NoCrossCheck);
    let expected = expected_tally(2, &votes, &[]);
    assert_eq!(result.tally, expected);
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e06_insufficient_custody_log_unchanged() {
    let mut c = Cluster::start(
        "e06",
        ClusterConfig::new(
            3,
            HubTimeouts {
                // Paid once when custody fails; generous so loaded machines still ack in time.
                ack_timeout: Duration::from_secs(15),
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
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    let votes: Vec<Vote> = voters.iter().map(|n| (*n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    c.submit(&e, ballots[..5].to_vec()).await;
    let log_before = c.client().log(&e.id).await.unwrap();
    let info_before = c.client().election(&e.id).await.unwrap();

    // q = 2, only warden 1 online.
    c.kill_warden(2).await;
    c.kill_warden(3).await;
    c.wait_until_disconnected(&[2, 3]).await;
    // Below q connected the hub keeps the ballots queued and offers nothing (SPEC.md "Ingest
    // queue").
    let seq = c.sequencer();
    let out = seq.enqueue(&e.keys, ballots[5..].to_vec(), RetryPolicy::default());
    assert!(
        out.await
            .unwrap()
            .iter()
            .all(|o| matches!(o, SubmitOutcome::Queued { .. }))
    );
    let client = c.client();
    let q = wait_until("a blocked queue", Duration::from_secs(30), || {
        let client = client.clone();
        let id = e.id;
        async move {
            let q = client.queue(&id).await.ok()?;
            (q.blocked == Some(QueueBlock::Committee)).then_some(q)
        }
    })
    .await;
    assert_eq!((q.queued, q.in_custody), (5, None), "{q:?}");
    assert_eq!(c.client().log(&e.id).await.unwrap(), log_before);
    let info_after = c.client().election(&e.id).await.unwrap();
    assert_eq!(
        (info_after.batch_count, info_after.log_head),
        (info_before.batch_count, info_before.log_head)
    );

    // The rejected batch consumed no log index: with custody back it commits as batch 1.
    c.restart_warden(2).await;
    c.restart_warden(3).await;
    c.wait_connected(&[2, 3], CONNECT_TIMEOUT).await;
    let r = c.submit(&e, ballots[5..].to_vec()).await;
    assert_eq!(r.certificate.batch_no, 1);
    assert_eq!(r.certificate.prev_head, info_before.log_head.unwrap());
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished);
    assert_eq!(r.result.unwrap().tally, vec![10]);
    c.shutdown().await;
}
