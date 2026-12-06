//! AC-E22 copy attack: replaying another voter's package. Unchanged, admission refuses it
//! (`VoterIdMismatch`); rewritten with the attacker's voter_id and re-signed, it opens at no
//! warden (`h_i` and the masks bind voter_id), lands in X and counts nothing.
use std::time::Duration;

use wardens_crypto::os_rng;
use wardens_hub::HubTimeouts;
use wardens_protocol::package::{BallotEnvelope, pkg_digest};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{AdmissionError, ErrorCode};
use wardens_sdk::SdkError;

use crate::harness::*;

const VOTER_ID_AT: usize = 1 + 32;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e22_copy_attack() {
    let c = Cluster::start(
        "e22",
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
                max_tally_deadline: Duration::from_secs(24 * 3600),
                selection_deadline: Duration::from_secs(600),
            },
        ),
    )
    .await;
    // Voter 0 is the victim (votes 1), voter 9 the attacker (a census member who copies it).
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &voters).await;
    let honest: Vec<Vote> = (0..9).map(|n| (n, vec![u64::from(n % 3 == 0)])).collect();
    let ballots = build_ballots(&e.keys, &honest).await;
    let victim = ballots[0].clone();
    c.submit(&e, ballots).await;

    // Unchanged copy in the attacker's envelope.
    let copy = BallotEnvelope::sign(victim.package.clone(), &voter_sk(9), &mut os_rng()).unwrap();
    match c.try_submit(&e, vec![copy]).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.code, ErrorCode::BatchRejected);
            assert_eq!(a.batch_errors, vec![(0, AdmissionError::VoterIdMismatch)]);
        }
        other => panic!("expected VoterIdMismatch, got {other:?}"),
    }

    // Copy rewritten with the attacker's voter_id and re-signed: admitted (it is well-formed
    // and signed by a census member) ...
    let mut pkg = victim.package.clone();
    pkg[VOTER_ID_AT..VOTER_ID_AT + 32].copy_from_slice(&voter_vid(9));
    let rewritten = BallotEnvelope::sign(pkg, &voter_sk(9), &mut os_rng()).unwrap();
    let digest = pkg_digest(&rewritten.package);
    c.submit(&e, vec![rewritten]).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");

    // ... but bad_transport at every warden, so it is in X and does not count.
    for i in 1..=3 {
        let status: String = c
            .warden_db(i)
            .query_row(
                "SELECT status FROM packages WHERE pkg_digest = ?1",
                [digest.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status, "bad_transport", "warden {i}");
    }
    let ex = c.client().exclusions(&e.id).await.unwrap();
    assert_eq!(ex.frozen_reports.len(), 3);
    assert!(ex.frozen_reports.iter().all(|rep| rep.bad == vec![digest]));
    assert_eq!(ex.set.unwrap().excluded, vec![digest]);
    let expected = expected_tally(1, &honest, &[]);
    assert_eq!(expected, vec![3]);
    assert_eq!(r.result.unwrap().tally, expected, "the copy added a vote");
    let out = c.assert_verified(&e, &expected).await;
    assert_eq!(out.excluded, 1);
    c.shutdown().await;
}
