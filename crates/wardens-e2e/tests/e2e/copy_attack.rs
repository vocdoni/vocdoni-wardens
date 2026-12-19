//! AC-E22 copy attack: replaying another voter's package. Unchanged, admission refuses it
//! (`VoterIdMismatch`); rewritten with the attacker's voter_id and re-signed, it opens at no
//! warden (the seeds bind voter_id), lands in X and counts nothing.
use std::time::Duration;

use wardens_crypto::os_rng;
use wardens_hub::HubTimeouts;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::PackageStatus;
use wardens_protocol::wire::{AdmissionError, ErrorCode};
use wardens_sdk::SdkError;

use crate::harness::*;
use crate::verified::{verified_cluster, verified_election};

const VOTER_ID_AT: usize = 1 + 32;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e22_copy_attack() {
    let c = Cluster::start(
        "e22",
        ClusterConfig {
            // The wardens' package statuses are read after Finished (SPEC.md "Retention").
            hold_purge: true,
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
    // Voter 0 is the victim (votes 1), voter 9 the attacker (a census member who copies it).
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &voters).await;
    let honest: Vec<Vote> = (0..9).map(|n| (n, vec![u64::from(n % 3 == 0)])).collect();
    let ballots = build_ballots(&e.keys, &honest).await;
    let victim = ballots[0].clone();
    c.submit(&e, ballots).await;

    // Unchanged copy in the attacker's envelope.
    let copy = BallotEnvelope::sign(
        &e.params,
        victim.package.clone(),
        &voter_sk(9),
        &mut os_rng(),
    )
    .unwrap();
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
    let rewritten = BallotEnvelope::sign(&e.params, pkg, &voter_sk(9), &mut os_rng()).unwrap();
    let digest = digest_of(&rewritten.package);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copy_attack_complaint_is_upheld_and_victim_counted() {
    // Verified election: the attacker's rewritten copy carries a valid ballot proof for its own
    // package, but its seeds bind the voter id, so every warden NACKs it and proves a complaint
    // (a public seed mismatch). The hub rejects the package; the victim's vote counts once.
    let c = Cluster::start("e22-verified", verified_cluster(3, Duration::from_secs(20))).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let honest: Vec<Vote> = (0..9).map(|n| (n, vec![1])).collect();
    let ballots = with_proofs(build_ballots(&e.keys, &honest).await);
    let mut pkg = ballots[0].package.clone();
    pkg[VOTER_ID_AT..VOTER_ID_AT + 32].copy_from_slice(&voter_vid(9));
    let mut copy = BallotEnvelope::sign(&e.params, pkg, &voter_sk(9), &mut os_rng()).unwrap();
    copy.validity_proof = Some(test_proof(&copy.package));
    let copy_package = copy.package.clone();
    let digest = digest_of(&copy.package);
    let mut batch = ballots.clone();
    batch.push(copy);
    let r = c.submit(&e, batch).await;
    assert_eq!(r.quarantined, vec![digest]);

    let status = wait_until("the copy rejected", sc(Duration::from_secs(60)), || async {
        match c.client().package_status(&e.id, &digest).await.ok()? {
            s @ PackageStatus::Rejected { .. } => Some(s),
            _ => None,
        }
    })
    .await;
    let PackageStatus::Rejected { index, proof } = status else {
        unreachable!()
    };
    wardens_sdk::verify_rejection(
        &e.keys,
        &copy_package,
        index,
        &proof,
        c.complaint_verifier().as_ref(),
    )
    .expect("the rejection is checkable");
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let expected = expected_tally(1, &honest, &[]);
    assert_eq!(expected, vec![9]);
    assert_eq!(r.result.unwrap().tally, expected, "victim counted once");
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}
