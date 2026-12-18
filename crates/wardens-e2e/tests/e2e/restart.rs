//! AC-E8 (hub and warden restarts mid-election, between batches and with a batch in flight) and
//! AC-E19 (hub killed in Closing and again in Tallying).
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_hub::hooks::{HubCrashPoint, HubHooks};
use wardens_node::hooks::{NodeCrashPoint, NodeHooks};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::Consistency;
use wardens_protocol::wire::ErrorCode;
use wardens_sdk::SdkError;

use crate::harness::*;

const CRASH_WAIT: Duration = Duration::from_secs(60);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e08_hub_and_warden_restart_mid_election() {
    let mut c = Cluster::start(
        "e08",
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
    let all = [1, 2, 3];
    let voters: Vec<u32> = (0..40).collect();
    // q = nu = 3: every batch needs every warden, so a crashed warden blocks custody.
    let e = c.create(c.spec(&all, 2, 3, 1, 1, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 3 != 0)]))
        .collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    let batch = |k: usize| ballots[k * 10..(k + 1) * 10].to_vec();

    let b0 = c.submit(&e, batch(0)).await;

    // Between batches: hub restart, then warden restart.
    c.kill_hub().await;
    c.restart_hub().await;
    c.wait_connected(&all, CONNECT_TIMEOUT).await;
    let info = c.client().election(&e.id).await.unwrap();
    assert_eq!(
        (info.state, info.batch_count, info.log_head),
        (ElectionState::Ready, 1, Some(b0.log_head))
    );
    c.kill_warden(2).await;
    c.restart_warden(2).await;
    c.wait_connected(&all, CONNECT_TIMEOUT).await;
    let b1 = c.submit(&e, batch(1)).await;
    assert_eq!(
        (b1.certificate.batch_no, b1.certificate.prev_head),
        (1, b0.log_head)
    );

    // Hub crash with a batch in flight: the offer reached the wardens, the hub died before
    // collecting the acks. The resubmitted batch takes the same log position.
    c.kill_hub().await;
    c.restart_hub_with(HubHooks {
        crash_at: Some(HubCrashPoint::AfterCustodyOffer),
    })
    .await;
    c.wait_connected(&all, CONNECT_TIMEOUT).await;
    let client = c.client();
    let (eid, kset, trusted, b2) = (e.id, e.keys.clone(), c.trusted(), batch(2));
    let inflight = tokio::spawn(async move {
        wardens_sdk::Sequencer::new(client, trusted)
            .submit_batch(
                &kset,
                b2,
                wardens_sdk::RetryPolicy {
                    attempts: 1,
                    backoff: Duration::ZERO,
                },
            )
            .await
    });
    c.wait_hub_crashed(CRASH_WAIT).await;
    let r = tokio::time::timeout(CRASH_WAIT, inflight)
        .await
        .unwrap()
        .unwrap();
    assert!(r.is_err(), "a crashed hub returned a certificate: {r:?}");
    // Every warden stored the offered packages as pending before the crash.
    for i in all {
        wait_until("pending batch 2 stored", Duration::from_secs(30), || {
            let n: u32 = c
                .warden_db(i)
                .query_row(
                    "SELECT COUNT(*) FROM packages WHERE election_id = ?1 AND batch_no = 2",
                    [eid.as_slice()],
                    |r| r.get(0),
                )
                .unwrap();
            async move { (n == 10).then_some(()) }
        })
        .await;
    }
    c.kill_hub().await;
    c.restart_hub().await;
    c.wait_connected(&all, CONNECT_TIMEOUT).await;
    assert_eq!(c.client().log(&e.id).await.unwrap().entries.len(), 2);
    let b2 = c.submit(&e, batch(2)).await;
    assert_eq!(
        (b2.certificate.batch_no, b2.certificate.prev_head),
        (2, b1.log_head)
    );

    // Warden crash with a batch in flight: warden 1 stores the packages and dies before acking,
    // so custody fails; after its restart the resubmitted batch commits.
    c.kill_warden(1).await;
    c.restart_warden_with(
        1,
        NodeHooks {
            crash_at: Some(NodeCrashPoint::AfterPackagesStored),
            ..NodeHooks::default()
        },
    )
    .await;
    c.wait_connected(&all, CONNECT_TIMEOUT).await;
    match c.try_submit(&e, batch(3)).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::InsufficientCustody, "{a:?}"),
        other => panic!("expected InsufficientCustody, got {other:?}"),
    }
    c.wait_warden_crashed(1, CRASH_WAIT).await;
    c.kill_warden(1).await;
    let stored: u32 = c
        .warden_db(1)
        .query_row(
            "SELECT COUNT(*) FROM packages WHERE election_id = ?1 AND batch_no = 3",
            [e.id.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, 10, "packages stored before the crash");
    c.restart_warden(1).await;
    c.wait_connected(&all, CONNECT_TIMEOUT).await;
    let b3 = c.submit(&e, batch(3)).await;
    assert_eq!(
        (b3.certificate.batch_no, b3.certificate.prev_head),
        (3, b2.log_head)
    );
    assert_eq!(b3.certificate.acks.len(), 3);

    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let expected = expected_tally(1, &votes, &[]);
    assert_eq!(r.result.unwrap().tally, expected);
    let m = c.client().manifest(&e.id).await.unwrap().unwrap();
    assert_eq!((m.batch_count, m.manifest_head), (4, b3.log_head));
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}

/// The manifest head and exclusion digest bound in warden `i`'s DB (D7.8 rule 2).
fn bound_inputs(c: &Cluster, i: usize, eid: &[u8; 32]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let db = c.warden_db(i);
    let m = db
        .query_row(
            "SELECT manifest_head FROM tally_manifest WHERE election_id = ?1",
            [eid.as_slice()],
            |r| r.get(0),
        )
        .ok();
    let x = db
        .query_row(
            "SELECT exclusion_digest FROM tally_exclusion WHERE election_id = ?1",
            [eid.as_slice()],
            |r| r.get(0),
        )
        .ok();
    (m, x)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e19_hub_killed_in_closing_and_tallying() {
    let mut c = Cluster::start(
        "e19",
        ClusterConfig {
            hub_hooks: HubHooks {
                crash_at: Some(HubCrashPoint::AfterTallyStart),
            },
            ..ClusterConfig::new(
                3,
                HubTimeouts {
                    ack_timeout: Duration::from_secs(20),
                    ceremony_timeout: Duration::from_secs(30),
                    report_timeout: Duration::from_secs(10),
                    tally_deadline: Duration::from_secs(120),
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
                },
            )
        },
    )
    .await;
    let all = [1, 2, 3];
    let voters: Vec<u32> = (0..20).collect();
    let e = c.create(c.spec(&all, 2, 2, 2, 4, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 5), 4 - u64::from(n % 5)]))
        .collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    c.submit(&e, ballots[..10].to_vec()).await;
    let last = c.submit(&e, ballots[10..].to_vec()).await;

    // Kill 1: in Closing, right after TallyStart was pushed.
    let org = c.organizer();
    let eid = e.id;
    let close = tokio::spawn(async move { org.close(&eid).await });
    c.wait_hub_crashed(CRASH_WAIT).await;
    let _ = tokio::time::timeout(CRASH_WAIT, close).await.unwrap();
    c.kill_hub().await;
    let mut manifest_head = None;
    for i in all {
        let m = wait_until(
            "manifest bound at the warden",
            Duration::from_secs(30),
            || {
                let m = bound_inputs(&c, i, &eid).0;
                async move { m }
            },
        )
        .await;
        assert_eq!(m, last.log_head.to_vec());
        manifest_head = Some(m);
    }

    // Kill 2: in Tallying, after the ExclusionSet was pushed to every connected member.
    c.restart_hub_with(HubHooks {
        crash_at: Some(HubCrashPoint::AfterExclusionSetPush),
    })
    .await;
    assert!(matches!(
        c.client().election(&eid).await.map(|i| i.state),
        Ok(ElectionState::Closing) | Err(_)
    ));
    c.wait_hub_crashed(CRASH_WAIT).await;
    c.kill_hub().await;
    let mut digest = None;
    for i in all {
        let x = wait_until(
            "exclusion set bound at the warden",
            Duration::from_secs(30),
            || {
                let x = bound_inputs(&c, i, &eid).1;
                async move { x }
            },
        )
        .await;
        assert!(digest.is_none() || digest.as_ref() == Some(&x));
        digest = Some(x);
    }

    c.restart_hub().await;
    c.wait_connected(&all, CONNECT_TIMEOUT).await;
    let r = c
        .wait_result(
            "three partials",
            &eid,
            |r| r.partials.len() == 3,
            Duration::from_secs(60),
        )
        .await;
    assert!(
        r.partials
            .iter()
            .all(|p| Some(p.exclusion_digest.to_vec()) == digest)
    );
    let r = c.wait_terminal(&eid, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let m = c.client().manifest(&eid).await.unwrap().unwrap();
    assert_eq!(Some(m.manifest_head.to_vec()), manifest_head);
    let set = c.client().exclusions(&eid).await.unwrap().set.unwrap();
    assert_eq!(Some(set.exclusion_digest.to_vec()), digest);
    let result = r.result.unwrap();
    let expected = expected_tally(2, &votes, &[]);
    assert_eq!(result.tally, expected);
    assert_eq!(result.consistency, Consistency::Consistent);
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_republishes_the_same_partial() {
    // A warden restarted after publishing keeps its committed aggregate: its stored output and
    // the partial the hub holds stay byte-identical, and the election still finishes.
    let mut c = Cluster::start(
        "restart-partial",
        ClusterConfig::new(
            3,
            HubTimeouts {
                ack_timeout: Duration::from_secs(20),
                ceremony_timeout: Duration::from_secs(30),
                report_timeout: Duration::from_secs(10),
                tally_deadline: Duration::from_secs(120),
                // The hub waits for the third partial, so the restart happens in Tallying.
                partial_grace: Duration::from_secs(15),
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
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 2)]))
        .collect();
    c.submit(&e, build_ballots(&e.keys, &votes).await).await;
    c.close(&e).await;

    let stored = |c: &Cluster| -> Vec<(String, Vec<u8>)> {
        c.warden_db(2)
            .prepare("SELECT kind, message FROM tally_output WHERE election_id = ?1")
            .unwrap()
            .query_map([e.id.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let before = wait_until("warden 2 publishes", CRASH_WAIT, || {
        let o = stored(&c);
        async move { (o.len() == 1).then_some(o) }
    })
    .await;
    let held = c
        .wait_result(
            "the hub holds it",
            &e.id,
            |r| r.partials.iter().any(|p| p.index == 2),
            CRASH_WAIT,
        )
        .await;
    let p2 = held.partials.iter().find(|p| p.index == 2).unwrap().clone();
    assert_eq!(held.state, ElectionState::Tallying);

    c.kill_warden(2).await;
    c.restart_warden(2).await;
    c.wait_connected(&[1, 2, 3], CONNECT_TIMEOUT).await;
    let r = c.wait_terminal(&e.id, CRASH_WAIT).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(stored(&c), before, "the stored output changed");
    assert_eq!(
        r.partials.iter().find(|p| p.index == 2),
        Some(&p2),
        "the hub's partial changed"
    );
    let expected = expected_tally(1, &votes, &[]);
    assert_eq!(r.result.unwrap().tally, expected);
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}
