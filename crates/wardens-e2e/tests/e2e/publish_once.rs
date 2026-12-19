//! AC-E13 publish-once: (a) a conflicting ExclusionSet after publication, (b) a warden killed
//! between commit and send re-sends identical bytes, (c) a hub killed after the first
//! ExclusionSet push serves the same digest after restart despite a late report.
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_hub::hooks::{HubCrashPoint, HubHooks};
use wardens_node::hooks::{NodeCrashPoint, NodeHooks};
use wardens_protocol::package::pkg_digest;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{ExclusionSet, exclusion_digest};
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub, encode};

use crate::harness::*;

/// `partial_grace = 10 s` (F8): the hub stays in Tallying while the test acts.
fn timeouts(report_timeout: Duration) -> HubTimeouts {
    HubTimeouts {
        ack_timeout: Duration::from_secs(20),
        ceremony_timeout: Duration::from_secs(30),
        report_timeout,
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
async fn ac_e13a_conflicting_exclusion_set_after_publish() {
    // Every warden answers at once: the hub would finish without the held grace.
    let c = Cluster::start(
        "e13a",
        ClusterConfig {
            hold_partial_grace: true,
            ..ClusterConfig::new(3, timeouts(Duration::from_secs(10)))
        },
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

    // Warden 2 has published its partial; the hub still waits out partial_grace.
    let published = wait_until("warden 2 publishes", Duration::from_secs(30), || {
        let o = outputs(&c, 2, &e.id);
        async move { (o.len() == 1).then_some(o) }
    })
    .await;
    assert_eq!(published[0].0, "partial");
    let set = c.client().exclusions(&e.id).await.unwrap().set.unwrap();
    assert_eq!(
        c.client().result(&e.id).await.unwrap().state,
        ElectionState::Tallying
    );

    // X' = X plus one digest, with a correctly recomputed exclusion_digest.
    let mut excluded = set.excluded.clone();
    excluded.push(pkg_digest(b"not a package of this election"));
    excluded.sort_unstable();
    let conflicting = ExclusionSet {
        election_id: e.id,
        manifest_head: set.manifest_head,
        exclusion_digest: exclusion_digest(&e.id, &set.manifest_head, &excluded),
        excluded,
    };
    conflicting.check().unwrap();
    let reply = c
        .inject_push(2, HubToWarden::ExclusionSet { set: conflicting })
        .await;
    match reply {
        Some(WardenToHub::Error { code, .. }) => assert_eq!(code, ErrorCode::ConflictingTallyInput),
        other => panic!("expected ConflictingTallyInput, got {other:?}"),
    }
    // Exactly one output, byte-identical; the binding still holds the real digest.
    assert_eq!(outputs(&c, 2, &e.id), published);
    assert_eq!(
        bound_digest(&c, 2, &e.id),
        Some(set.exclusion_digest.to_vec())
    );

    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished);
    assert_eq!(r.result.unwrap().tally, expected_tally(1, &votes, &[]));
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
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 2, 3, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 4), 1]))
        .collect();
    c.submit(&e, build_ballots(&e.keys, &votes).await).await;
    c.close(&e).await;

    // Warden 3 commits its partial and dies before sending it.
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
async fn ac_e13c_hub_killed_after_first_exclusion_push_serves_same_digest() {
    let mut c = Cluster::start(
        "e13c",
        ClusterConfig {
            hub_hooks: HubHooks {
                crash_at: Some(HubCrashPoint::AfterFirstExclusionPush),
            },
            ..ClusterConfig::new(3, timeouts(Duration::from_secs(2)))
        },
    )
    .await;
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &voters).await;
    let votes: Vec<Vote> = voters.iter().map(|n| (*n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &votes[..9]).await;
    // Voter 9's ciphertext is corrupted toward warden 3 only: its late report names it.
    let bad = build_corrupt_ballot(&e.keys, 9, vec![1], vec![3]).await;
    let bad_digest = digest_of(&bad.package);
    ballots.push(bad);
    c.submit(&e, ballots).await;

    // Warden 3 misses the close: X freezes at report_timeout from the reports of 1 and 2.
    c.kill_warden(3).await;
    c.close(&e).await;
    c.wait_hub_crashed(Duration::from_secs(60)).await;
    c.kill_hub().await;
    // The first push went to warden 1 (committee order) before the crash.
    let digest = wait_until("warden 1 binds the set", Duration::from_secs(30), || {
        let d = bound_digest(&c, 1, &e.id);
        async move { d }
    })
    .await;
    assert_eq!(bound_digest(&c, 2, &e.id), None, "only one push went out");

    c.restart_hub().await;
    c.restart_warden(3).await;
    c.wait_connected(&[1, 2, 3], CONNECT_TIMEOUT).await;
    // Warden 3 reports late (listing its bad package) and then sits out.
    let ex = wait_until("late report of warden 3", Duration::from_secs(60), || {
        let client = c.client();
        let id = e.id;
        async move {
            let ex = client.exclusions(&id).await.ok()?;
            ex.late_reports.iter().any(|r| r.index == 3).then_some(ex)
        }
    })
    .await;
    let late = ex.late_reports.iter().find(|r| r.index == 3).unwrap();
    assert_eq!(late.bad, vec![bad_digest]);
    let set = ex.set.unwrap();
    assert_eq!(
        set.exclusion_digest.to_vec(),
        digest,
        "digest changed after restart"
    );
    assert!(set.excluded.is_empty(), "the late report changed X");
    let r = c
        .wait_result(
            "partials of 1, 2 and the abstain of 3",
            &e.id,
            |r| r.partials.len() == 2 && r.abstains.iter().any(|a| a.index == 3),
            Duration::from_secs(60),
        )
        .await;
    assert!(
        r.partials
            .iter()
            .all(|p| p.exclusion_digest.to_vec() == digest)
    );
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    // The package bad only at warden 3 counts (wardens 1 and 2 opened it).
    let expected = expected_tally(1, &votes, &[]);
    assert_eq!(r.result.unwrap().tally, expected);
    assert_eq!(bound_digest(&c, 2, &e.id), Some(digest.clone()));
    assert_eq!(bound_digest(&c, 3, &e.id), Some(digest));
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}
