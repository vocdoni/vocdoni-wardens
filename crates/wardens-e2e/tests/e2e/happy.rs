//! AC-E1, AC-E2: happy paths, the largest package at ν = 16, and every θ-subset of ν = 5.
use std::time::Duration;

use wardens_ballot::testing::{TEST_MAX_WEIGHT, test_mode};
use wardens_hub::HubTimeouts;
use wardens_hub::hooks::{HubCrashPoint, HubHooks};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{Consistency, PartialResult};
use wardens_protocol::wire::WardenToHub;
use wardens_sdk::ElectionSpec;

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
async fn ac_e01_happy_path_nu3_theta2_50_voters() {
    let c = Cluster::start("e01", ClusterConfig::new(3, timeouts()).batches_of(10)).await;
    // The SDK fills the committee: connected trusted wardens in ascending WardenId order.
    let now = now_s();
    let spec = ElectionSpec {
        nu: 3,
        theta: 2,
        quorum_q: 2,
        mode: test_mode(1),
        max_weight: TEST_MAX_WEIGHT,
        start: now,
        end: now + 600,
        allow_theta_one: false,
        committee: None,
        organizer_nonce: None,
    };
    let voters: Vec<u32> = (0..50).collect();
    let e = c.create(spec, &voters).await;
    let mut expected_committee: Vec<_> = (1..=3).map(|i| c.warden_id(i)).collect();
    expected_committee.sort_unstable();
    assert_eq!(e.params.committee, expected_committee);

    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 3 == 0)]))
        .collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    for (b, chunk) in ballots.chunks(10).enumerate() {
        let r = c.submit(&e, chunk.to_vec()).await;
        assert_eq!(r.certificate.batch_no, u32::try_from(b).unwrap());
    }
    assert_eq!(c.close(&e).await, ElectionState::Closing);
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    let expected = expected_tally(1, &votes, &[]);
    assert_eq!(r.state, ElectionState::Finished);
    assert_eq!(r.result.as_ref().unwrap().tally, expected);
    assert_eq!(expected, vec![17]);
    // SPEC.md "Retention": the audit reads the purged hub.
    c.wait_purged(&e.id).await;
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e02_nu5_theta3_q4_nf16_500_voters_20pct_revotes() {
    let c = Cluster::start("e02", ClusterConfig::new(5, timeouts())).await;
    let voters: Vec<u32> = (0..500).collect();
    let e = c
        .create(c.spec(&[1, 2, 3, 4, 5], 3, 4, 16, 600), &voters)
        .await;

    let vote = |n: u32, round: u32| -> Vec<u64> {
        (0..16u32)
            .map(|f| u64::from((n * 7 + f * 3 + round * 5) % 11))
            .collect()
    };
    let mut votes: Vec<Vote> = voters.iter().map(|n| (*n, vote(*n, 0))).collect();
    // 20% revote (every fifth voter), in later batches.
    votes.extend(
        voters
            .iter()
            .filter(|n| *n % 5 == 2)
            .map(|n| (*n, vote(*n, 1))),
    );
    assert_eq!(votes.len(), 600);
    let ballots = build_ballots(&e.keys, &votes).await;
    for chunk in ballots.chunks(100) {
        c.submit(&e, chunk.to_vec()).await;
    }
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(120)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let expected = expected_tally(16, &votes, &[]);
    // The first-round votes differ from the revotes: last votes really are what counts.
    assert_ne!(expected, expected_tally(16, &votes[..500], &[]));
    assert_eq!(r.result.as_ref().unwrap().tally, expected);
    let out = c.assert_verified(&e, &expected).await;
    assert!(out.partials >= 3);
    if out.partials > 3 {
        assert_eq!(out.consistency, Consistency::Consistent);
    }
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sixteen_fields_sixteen_wardens() {
    // nu = 16, theta = 9, nf = 16: the largest package (about 183 KB) and aggregate.
    let c = Cluster::start("e-sixteen", ClusterConfig::new(16, timeouts())).await;
    let committee: Vec<usize> = (1..=16).collect();
    let voters: Vec<u32> = (0..12).collect();
    let e = c.create(c.spec(&committee, 9, 12, 16, 600), &voters).await;
    let vote = |n: u32, round: u32| -> Vec<u64> {
        (0..16u32)
            .map(|f| u64::from((n * 5 + f * 3 + round * 7) % 11))
            .collect()
    };
    let mut votes: Vec<Vote> = voters.iter().map(|n| (*n, vote(*n, 0))).collect();
    votes.extend([2, 7].map(|n| (n, vote(n, 1))));
    let ballots = build_ballots(&e.keys, &votes).await;
    for chunk in ballots.chunks(7) {
        c.submit(&e, chunk.to_vec()).await;
    }
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(120)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let expected = expected_tally(16, &votes, &[]);
    assert_eq!(r.result.as_ref().unwrap().tally, expected);
    let out = c.assert_verified(&e, &expected).await;
    assert!(out.partials >= 9);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_theta_subset_gives_the_same_result() {
    // nu = 5, theta = 3 with revotes. The hub stops at the theta-th valid partial, so the five
    // partials come from the wardens' publish-once rows; each of the ten 3-subsets interpolates
    // to the tally, and the restarted hub finishes on the stored ones.
    let mut c = Cluster::start(
        "e-subsets",
        ClusterConfig {
            hub_hooks: HubHooks {
                crash_at: Some(HubCrashPoint::AfterThetaValidPartial),
            },
            ..ClusterConfig::new(5, timeouts())
        },
    )
    .await;
    let voters: Vec<u32> = (0..20).collect();
    let e = c
        .create(c.spec(&[1, 2, 3, 4, 5], 3, 4, 2, 600), &voters)
        .await;
    let mut votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 10), u64::from((n * 3) % 10)]))
        .collect();
    votes.extend(
        (0..20)
            .step_by(4)
            .map(|n| (n, vec![9, 9 - u64::from(n % 10)])),
    );
    let ballots = build_ballots(&e.keys, &votes).await;
    for chunk in ballots.chunks(12) {
        c.submit(&e, chunk.to_vec()).await;
    }
    c.close(&e).await;
    let read = |i: usize| -> Option<PartialResult> {
        let row: Vec<u8> = (c.warden_db(i))
            .query_row(
                "SELECT message FROM tally_output WHERE election_id = ?1 AND kind = 'partial'",
                [e.id.as_slice()],
                |r| r.get(0),
            )
            .ok()?;
        match wardens_protocol::wire::decode::<WardenToHub>(&row).expect("stored message") {
            WardenToHub::PartialResult(p) => Some(p),
            other => panic!("warden {i}: {other:?}"),
        }
    };
    let partials = wait_until("every warden's partial", Duration::from_secs(60), || {
        let got: Vec<_> = (1..=5).filter_map(read).collect();
        async move { (got.len() == 5).then_some(got) }
    })
    .await;
    c.wait_hub_crashed(Duration::from_secs(60)).await;
    let expected = expected_tally(2, &votes, &[]);
    let mut subsets = 0;
    for a in 0..5 {
        for b in a + 1..5 {
            for d in b + 1..5 {
                let subset = [&partials[a], &partials[b], &partials[d]].map(Clone::clone);
                let out = wardens_protocol::tally::tally_partials(&e.params, &subset).unwrap();
                assert_eq!(out.tally, expected, "subset {a} {b} {d}");
                subsets += 1;
            }
        }
    }
    assert_eq!(subsets, 10);
    c.kill_hub().await;
    c.restart_hub().await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.unwrap().tally, expected);
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}
