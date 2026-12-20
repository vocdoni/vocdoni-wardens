//! AC-E13 publish-once: (a) a conflicting freeze after publication, (b) a warden killed
//! between commit and send re-sends identical bytes, (c) a hub killed after freezing the Ready
//! messages stores and serves the freeze every warden binds.
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_hub::hooks::{HubCrashPoint, HubHooks};
use wardens_node::hooks::{NodeCrashPoint, NodeHooks};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub, encode};

use crate::harness::*;
use crate::verified_tally::request_without;

fn timeouts(report_timeout: Duration) -> HubTimeouts {
    HubTimeouts {
        ack_timeout: Duration::from_secs(20),
        ceremony_timeout: Duration::from_secs(30),
        report_timeout,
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

/// `(kind, message)` rows of warden `i`'s `tally_output` for the election.
fn outputs(c: &Cluster, i: usize, eid: &[u8; 32]) -> Vec<(String, Vec<u8>)> {
    let db = c.warden_db(i);
    let mut st = db
        .prepare("SELECT kind, message FROM tally_output WHERE election_id = ?1")
        .unwrap();
    st.query_map([eid.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn bound_digest(c: &Cluster, i: usize, eid: &[u8; 32]) -> Option<Vec<u8>> {
    c.warden_db(i)
        .query_row(
            "SELECT exclusion_digest FROM tally_exclusion WHERE election_id = ?1",
            [eid.as_slice()],
            |r| r.get(0),
        )
        .ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e13a_conflicting_freeze_after_publish() {
    // nu = 4, freeze quorum 3. Warden 1 acks voter 9's package, bad toward it, unopened, so its
    // Ready lists it; without that Ready the log gives another valid freeze, offered to warden 2
    // after it published. Wardens 1, 3 and 4 die before sending: the hub stays in Tallying.
    let mut hooks = vec![NodeHooks::default(); 4];
    hooks[0].skip_custody_open = true;
    for i in [0, 2, 3] {
        hooks[i].crash_at = Some(NodeCrashPoint::AfterOutputCommit);
    }
    let mut c = Cluster::start(
        "e13a",
        ClusterConfig {
            node_hooks: hooks,
            ..ClusterConfig::new(4, timeouts(Duration::from_secs(10)))
        },
    )
    .await;
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3, 4], 2, 2, 1, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 2)]))
        .collect();
    let mut ballots = build_ballots(&e.keys, &votes[..9]).await;
    ballots.push(build_corrupt_ballot(&e.keys, 9, votes[9].1.clone(), vec![1]).await);
    c.submit(&e, ballots).await;
    c.close(&e).await;

    let published = wait_until("warden 2 publishes", Duration::from_secs(30), || {
        let o = outputs(&c, 2, &e.id);
        async move { (o.len() == 1).then_some(o) }
    })
    .await;
    assert_eq!(published[0].0, "partial");
    for i in [1, 3, 4] {
        c.wait_warden_crashed(i, Duration::from_secs(60)).await;
    }
    let bound = bound_digest(&c, 2, &e.id).expect("bound set");
    let conflicting = request_without(&c, &e, 1).await;
    assert_ne!(
        conflicting.set.exclusion_digest.to_vec(),
        bound,
        "another freeze"
    );
    let reply = c
        .inject_push(
            2,
            HubToWarden::FreezeRequest {
                request: conflicting,
            },
        )
        .await;
    match reply {
        Some(WardenToHub::Error { code, .. }) => assert_eq!(code, ErrorCode::ConflictingTallyInput),
        other => panic!("expected ConflictingTallyInput, got {other:?}"),
    }
    // Exactly one output, byte-identical; the binding still holds the real digest.
    assert_eq!(outputs(&c, 2, &e.id), published);
    assert_eq!(bound_digest(&c, 2, &e.id), Some(bound));
    assert_eq!(
        c.client().election(&e.id).await.unwrap().state,
        ElectionState::Tallying
    );

    for i in [1, 3, 4] {
        c.kill_warden(i).await;
        c.restart_warden(i).await;
    }
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let expected = expected_tally(1, &votes, &[9]);
    assert_eq!(r.result.unwrap().tally, expected);
    assert_eq!(outputs(&c, 2, &e.id), published);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e13b_warden_killed_after_commit_resends_identical() {
    let mut hooks = vec![
        NodeHooks::default(),
        NodeHooks::default(),
        NodeHooks::default(),
    ];
    // Wardens 2 and 3 commit their partials and die before sending them (the freeze needs every
    // Ready at nu = 3): the hub needs warden 3's re-sent partial.
    hooks[1].crash_at = Some(NodeCrashPoint::AfterOutputCommit);
    hooks[2].crash_at = Some(NodeCrashPoint::AfterOutputCommit);
    let mut c = Cluster::start(
        "e13b",
        ClusterConfig {
            node_hooks: hooks,
            ..ClusterConfig::new(3, timeouts(Duration::from_secs(10)))
        },
    )
    .await;
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 2, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 4), 1]))
        .collect();
    c.submit(&e, build_ballots(&e.keys, &votes).await).await;
    c.close(&e).await;

    c.wait_warden_crashed(3, Duration::from_secs(60)).await;
    c.kill_warden(3).await;
    let stored = outputs(&c, 3, &e.id);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].0, "partial");
    let hub_has_3 = c
        .client()
        .result(&e.id)
        .await
        .unwrap()
        .partials
        .iter()
        .any(|p| p.index == 3);
    assert!(!hub_has_3, "the partial was never sent");

    c.restart_warden(3).await;
    let r = c
        .wait_result(
            "partial of warden 3",
            &e.id,
            |r| r.partials.iter().any(|p| p.index == 3),
            Duration::from_secs(60),
        )
        .await;
    let p3 = r.partials.into_iter().find(|p| p.index == 3).unwrap();
    assert_eq!(
        encode(&WardenToHub::PartialResult(p3)).unwrap(),
        stored[0].1,
        "re-sent bytes differ"
    );
    assert_eq!(outputs(&c, 3, &e.id), stored);

    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished);
    let expected = expected_tally(2, &votes, &[]);
    assert_eq!(r.result.unwrap().tally, expected);
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e13c_hub_killed_after_freezing_readys_serves_the_bound_freeze() {
    let mut hooks = vec![NodeHooks::default(); 3];
    // Voter 9's package is bad toward warden 3 only, which acks without opening: logged, then
    // listed in warden 3's Ready with a proven complaint.
    hooks[2].skip_custody_open = true;
    let mut c = Cluster::start(
        "e13c",
        ClusterConfig {
            hub_hooks: HubHooks {
                crash_at: Some(HubCrashPoint::AfterFreezeReadys),
            },
            node_hooks: hooks,
            ..ClusterConfig::new(3, timeouts(Duration::from_secs(10)))
        },
    )
    .await;
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    let votes: Vec<Vote> = voters.iter().map(|n| (*n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &votes[..9]).await;
    let bad = build_corrupt_ballot(&e.keys, 9, vec![1], vec![3]).await;
    let bad_digest = digest_of(&bad.package);
    ballots.push(bad);
    c.submit(&e, ballots).await;

    c.close(&e).await;
    c.wait_hub_crashed(Duration::from_secs(60)).await;
    c.kill_hub().await;
    for i in 1..=3 {
        assert_eq!(
            bound_digest(&c, i, &e.id),
            None,
            "warden {i} bound before the freeze"
        );
    }

    c.restart_hub().await;
    c.wait_connected(&[1, 2, 3], CONNECT_TIMEOUT).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let set = c.client().exclusions(&e.id).await.unwrap().set.unwrap();
    assert_eq!(set.excluded, vec![bad_digest]);
    let digest = set.exclusion_digest.to_vec();
    assert!(
        (r.partials.iter()).all(|p| p.exclusion_digest.to_vec() == digest),
        "a partial over another set"
    );
    for i in 1..=3 {
        let bound = wait_until("the freeze bound", Duration::from_secs(30), || {
            let d = bound_digest(&c, i, &e.id);
            async move { d }
        })
        .await;
        assert_eq!(bound, digest, "warden {i}");
    }
    let expected = expected_tally(1, &votes, &[9]);
    assert_eq!(r.result.unwrap().tally, expected);
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}
