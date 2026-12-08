//! AC-E14 sit-out rule (D7.5): a warden that cannot open a counted package abstains; with too
//! many such wardens no tally is published (preflight F2 / ruling R16).
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_protocol::package::pkg_digest;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::Consistency;

use crate::harness::*;

/// Statuses of warden `i` for the package with `digest`.
fn status(c: &Cluster, i: usize, digest: &[u8; 32]) -> Option<String> {
    c.warden_db(i)
        .query_row(
            "SELECT status FROM packages WHERE pkg_digest = ?1",
            [digest.as_slice()],
            |r| r.get(0),
        )
        .ok()
        .flatten()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e14_sit_out_abstains_result_correct() {
    let mut c = Cluster::start(
        "e14a",
        ClusterConfig::new(
            3,
            HubTimeouts {
                ack_timeout: Duration::from_secs(20),
                ceremony_timeout: Duration::from_secs(30),
                report_timeout: Duration::from_secs(2),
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
                max_tally_deadline: Duration::from_secs(24 * 3600),
            },
        ),
    )
    .await;
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 2, 2, 600), &voters).await;
    // Warden 3 is offline from the first batch until after X is frozen.
    c.kill_warden(3).await;
    c.wait_until_disconnected(&[3]).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 3), 1]))
        .collect();
    let mut ballots = build_ballots(&e.keys, &votes[..9]).await;
    let bad = build_corrupt_ballot(&e.keys, 9, votes[9].1.clone(), vec![3]).await;
    let bad_digest = pkg_digest(&bad.package);
    ballots.push(bad);
    c.submit(&e, ballots).await;
    c.close(&e).await;

    // X is frozen at report_timeout from the reports of wardens 1 and 2; the bad-at-3 package
    // is not in X.
    c.wait_state(
        &e.id,
        |s| s != ElectionState::Closing,
        Duration::from_secs(60),
    )
    .await;
    let set = c.client().exclusions(&e.id).await.unwrap().set.unwrap();
    assert!(set.excluded.is_empty());

    c.restart_warden(3).await;
    let r = c
        .wait_result(
            "partials of 1, 2 and the abstain of 3",
            &e.id,
            |r| r.partials.len() == 2 && r.abstains.len() == 1,
            Duration::from_secs(60),
        )
        .await;
    assert_eq!(r.abstains[0].index, 3);
    assert_eq!(r.abstains[0].exclusion_digest, set.exclusion_digest);
    assert_eq!(status(&c, 3, &bad_digest).as_deref(), Some("bad_transport"));
    assert_eq!(status(&c, 1, &bad_digest).as_deref(), Some("ok"));
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let result = r.result.unwrap();
    // Every ballot counts, including the one warden 3 could not open.
    let expected = expected_tally(2, &votes, &[]);
    assert_eq!(result.tally, expected);
    assert_eq!(result.consistency, Consistency::NoCrossCheck);
    let out = c.assert_verified(&e, &expected).await;
    assert_eq!(out.excluded, 0);
    // Warden 3 published exactly one output: the abstain.
    let kind: String = c
        .warden_db(3)
        .query_row("SELECT kind FROM tally_output", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kind, "abstain");
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e14_too_many_sit_outs_fail_without_tally() {
    let mut c = Cluster::start(
        "e14b",
        ClusterConfig::new(
            3,
            HubTimeouts {
                ack_timeout: Duration::from_secs(20),
                ceremony_timeout: Duration::from_secs(30),
                report_timeout: Duration::from_secs(1),
                tally_deadline: Duration::from_secs(5),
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
            },
        ),
    )
    .await;
    let voters: Vec<u32> = (0..6).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &voters).await;
    let rhos: Vec<[u8; 64]> = (1..=3)
        .map(|i| c.captured_seed(i, &e.id).unwrap())
        .collect();
    let votes: Vec<Vote> = voters.iter().map(|n| (*n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &votes[..5]).await;
    // nu - theta + 1 = 2 wardens (2 and 3) cannot open this package.
    let bad = build_corrupt_ballot(&e.keys, 5, vec![1], vec![2, 3]).await;
    let bad_digest = pkg_digest(&bad.package);
    ballots.push(bad);
    c.submit(&e, ballots).await;
    for i in [2, 3] {
        wait_until("bad package opened", Duration::from_secs(30), || {
            let s = status(&c, i, &bad_digest);
            async move { (s.as_deref() == Some("bad_transport")).then_some(()) }
        })
        .await;
    }
    c.kill_warden(2).await;
    c.kill_warden(3).await;
    c.close(&e).await;

    // Only warden 1 reports: X is never frozen, the election times out with no tally.
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Failed(FailReason::TallyTimeout));
    assert!(r.result.is_none());
    assert!(r.partials.is_empty() && r.abstains.is_empty());
    let ex = c.client().exclusions(&e.id).await.unwrap();
    assert!(ex.set.is_none());
    // Wardens 2 and 3 never reported; warden 1's report (stored if it beat the deadline) was
    // never frozen.
    assert!(ex.frozen_reports.is_empty());
    assert!(
        ex.late_reports.iter().all(|r| r.index == 1),
        "{:?}",
        ex.late_reports
    );

    // Restarted, wardens 2 and 3 see the terminal state but accepted no close: they keep their
    // seeds until end + max_tally_deadline, then destroy them.
    c.restart_warden(2).await;
    c.restart_warden(3).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    for i in [2, 3] {
        assert!(
            c.seed_path(i, &e.id).exists(),
            "warden {i} accepted no close"
        );
        c.past_retention(i, &e.id);
    }
    for i in 1..=3 {
        let seed = c.seed_path(i, &e.id);
        wait_until("seed destroyed", Duration::from_secs(60), || {
            let gone = !seed.exists();
            async move { gone.then_some(()) }
        })
        .await;
        let hits = files_containing(&c.warden_data_dir(i), &rhos[i - 1]);
        assert!(hits.is_empty(), "warden {i}: rho found in {hits:?}");
    }
    c.shutdown().await;
}
