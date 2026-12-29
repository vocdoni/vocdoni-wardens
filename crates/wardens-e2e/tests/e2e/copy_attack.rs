//! AC-E22 copy attack: replaying another voter's package. Unchanged, admission refuses it
//! (`VoterIdMismatch`); rewritten with the attacker's voter_id, re-signed and proven, it opens at
//! no warden (the seeds bind voter_id), a proven complaint rejects it and it counts nothing.
use std::time::Duration;

use wardens_crypto::os_rng;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::PackageStatus;
use wardens_protocol::wire::{AdmissionError, ErrorCode};
use wardens_sdk::SdkError;

use crate::harness::*;
use crate::verified::{verified_cluster, verified_election};

const VOTER_ID_AT: usize = 1 + 32;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copy_attack_complaint_is_upheld_and_victim_counted() {
    // Voter 9, a census member, copies voter 0's package. Rewritten and proven for itself, the
    // copy's seeds still bind voter 0's id: every warden NACKs it with a proven complaint (a
    // public seed mismatch), the hub rejects it and the victim's vote counts once.
    let c = Cluster::start("e22-verified", verified_cluster(3, Duration::from_secs(20))).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let honest: Vec<Vote> = (0..9).map(|n| (n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &honest).await;

    // The unchanged copy, with its proof, in the attacker's envelope.
    let mut copy = BallotEnvelope::sign(
        &e.params,
        ballots[0].package.clone(),
        &voter_sk(9),
        &mut os_rng(),
    )
    .unwrap();
    copy.validity_proof = ballots[0].validity_proof.clone();
    match c.try_submit(&e, vec![copy]).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.code, ErrorCode::BatchRejected);
            assert_eq!(a.batch_errors, vec![(0, AdmissionError::VoterIdMismatch)]);
        }
        other => panic!("expected VoterIdMismatch, got {other:?}"),
    }

    let mut pkg = ballots[0].package.clone();
    pkg[VOTER_ID_AT..VOTER_ID_AT + 32].copy_from_slice(&voter_vid(9));
    let mut copy = BallotEnvelope::sign(&e.params, pkg, &voter_sk(9), &mut os_rng()).unwrap();
    copy.validity_proof = Some(proof_for(&e.params, &copy.package, 1));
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
