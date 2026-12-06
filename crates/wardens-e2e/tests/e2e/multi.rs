//! AC-E12: three elections with different committees and parameters, overlapping voting
//! periods and interleaved batches, on one hub with 8 wardens.
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_protocol::state::ElectionState;

use crate::harness::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e12_three_overlapping_elections_8_wardens() {
    let c = Cluster::start(
        "e12",
        ClusterConfig::new(
            8,
            HubTimeouts {
                ack_timeout: Duration::from_secs(20),
                ceremony_timeout: Duration::from_secs(30),
                report_timeout: Duration::from_secs(10),
                tally_deadline: Duration::from_secs(120),
                partial_grace: Duration::from_millis(300),
                tick: Duration::from_millis(200),
                // All 8 wardens sign their SLH-DSA challenge responses at once on this host. On
                // 4 vCPUs that can take over 10 s, and then every retry round times out together.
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
        ),
    )
    .await;
    let census: Vec<u32> = (0..30).collect();
    // (committee, theta, q, nf, max_value)
    let shapes: [(&[usize], u8, u8, u8, u64); 3] = [
        (&[1, 2, 3], 2, 2, 1, 1),
        (&[4, 5, 6, 7, 8], 3, 4, 4, 5),
        (&[8, 2, 6, 4], 3, 3, 2, 9),
    ];
    let mut elections = Vec::new();
    for (committee, theta, q, nf, max) in shapes {
        elections.push(
            c.create(c.spec(committee, theta, q, nf, max, 600), &census)
                .await,
        );
    }
    let mut all_votes = Vec::new();
    for (k, e) in elections.iter().enumerate() {
        let nf = usize::from(e.params.num_fields);
        let max = e.params.max_value;
        let votes: Vec<Vote> = census
            .iter()
            .map(|n| {
                (
                    *n,
                    (0..nf)
                        .map(|f| (u64::from(*n) + f as u64 + k as u64) % (max + 1))
                        .collect(),
                )
            })
            .chain((0..5).map(|n| (n, vec![max; nf])))
            .collect();
        all_votes.push(votes);
    }
    let mut ballots = Vec::new();
    for (e, votes) in elections.iter().zip(&all_votes) {
        ballots.push(build_ballots(&e.keys, votes).await);
    }
    // Interleaved: round r submits batch r of every election concurrently.
    for round in 0..5 {
        let subs = elections.iter().zip(&ballots).map(|(e, b)| {
            let chunk = b[round * 7..((round + 1) * 7).min(b.len())].to_vec();
            c.submit(e, chunk)
        });
        let rs = futures_util::future::join_all(subs).await;
        assert!(
            rs.iter()
                .all(|r| r.batches[0].certificate.batch_no == u32::try_from(round).unwrap())
        );
    }
    for e in &elections {
        assert_eq!(c.close(e).await, ElectionState::Closing);
    }
    for (e, votes) in elections.iter().zip(&all_votes) {
        let r = c.wait_terminal(&e.id, Duration::from_secs(90)).await;
        assert_eq!(r.state, ElectionState::Finished, "{r:?}");
        let expected = expected_tally(usize::from(e.params.num_fields), votes, &[]);
        assert_eq!(r.result.unwrap().tally, expected);
        // Partials come only from this election's committee.
        let out = c.assert_verified(e, &expected).await;
        assert!(out.partials >= usize::from(e.params.theta));
    }
    c.shutdown().await;
}
