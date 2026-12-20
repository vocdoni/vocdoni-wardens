//! Eligibility rests on the voter's signature and the census, and every warden checks both: a
//! hub that skips admission cannot get an unsigned ballot, or one proven for another weight,
//! into the log. Census weights reach the tally through the weight-bound ballot proof.
use std::time::Duration;

use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{AdmissionError, ErrorCode};
use wardens_sdk::{Fate, SdkError};

use crate::harness::*;
use crate::verified::verified_cluster;

/// `env` refused `CustodyRefused` and stored by none of the three wardens.
fn refused_everywhere(c: &Cluster, e: &Election, env: &BallotEnvelope, fate: &Fate) {
    assert_eq!(*fate, Fate::Refused(AdmissionError::CustodyRefused));
    let digest = wardens_sdk::receipt(&e.params, env).unwrap();
    for i in 1..=3 {
        assert!(
            !c.warden_holds(i, &digest),
            "warden {i} stored an ineligible ballot"
        );
    }
}

/// `env` with the fake proof of its package at census `weight`.
fn proven(e: &Election, env: &BallotEnvelope, weight: u64) -> BallotEnvelope {
    let mut env = env.clone();
    env.validity_proof = Some(proof_for(&e.params, &env.package, weight));
    env
}

/// A census voter's ballot with a valid proof, which the voter never signed.
fn unsigned(mut env: BallotEnvelope) -> BallotEnvelope {
    env.voter_sig.clear();
    env
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_skips_admission_gets_no_ack_for_an_unsigned_ballot() {
    let c = Cluster::start(
        "elig-skip-verified",
        ClusterConfig {
            skip_admission: true,
            ..verified_cluster(3, Duration::from_secs(5))
        },
    )
    .await;
    let spec = c.spec(&[1, 2, 3], 2, 2, 1, 600);
    let e = c.create(spec, &[0, 1, 2]).await;
    let mut ballots = build_ballots(&e.keys, &[(0, vec![1]), (1, vec![1])]).await;
    ballots[1] = unsigned(ballots[1].clone());
    // Every warden fails the unsigned body: the hub refuses it with no offer; the signed one is
    // logged alone.
    let fates = c.settle(&e, ballots.clone()).await;
    assert!(
        matches!(fates[0], Fate::Logged { batch_no: 0, .. }),
        "{fates:?}"
    );
    refused_everywhere(&c, &e, &ballots[1], &fates[1]);
    // A voter outside the census, signing its own proven ballot, is refused too.
    let outsider = build_ballots(&e.keys, &[(7, vec![1])]).await;
    let fates = c.settle(&e, outsider.clone()).await;
    refused_everywhere(&c, &e, &outsider[0], &fates[0]);
    assert_eq!(c.client().log(&e.id).await.unwrap().entries.len(), 1);
    c.shutdown().await;
}

/// Voters 0 and 1 weigh 1 and 3. Voter 1's ballot carries 3 (weight x choice) and a proof for
/// weight 3; the same ballot proven for weight 1 is refused by the hub and, past a hub that
/// skips admission, by every warden. The tally is the weighted sum.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn census_weights_bind_the_ballot_proofs_and_weigh_in_the_tally() {
    let c = Cluster::start("elig-weights", verified_cluster(3, Duration::from_secs(20))).await;
    let spec = c.spec(&[1, 2, 3], 2, 2, 1, 600);
    let e = c.create_weighted(spec, &[(0, 1), (1, 3)]).await;
    let ballots = build_weighted_ballots(&e.keys, &[(0, vec![1]), (1, vec![3])], &[(1, 3)]).await;
    let light = proven(&e, &ballots[1], 1);
    match c.try_submit(&e, vec![light.clone()]).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.code, ErrorCode::BatchRejected, "{a:?}");
            assert_eq!(a.batch_errors, vec![(0, AdmissionError::InvalidProof)]);
        }
        other => panic!("expected BatchRejected, got {other:?}"),
    }
    // The package of the weight-3 voter at weight 1, proven for 1: refused before the proof.
    let unweighted = build_ballots(&e.keys, &[(1, vec![3])]).await;
    match c.try_submit(&e, vec![proven(&e, &unweighted[0], 1)]).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.batch_errors, vec![(0, AdmissionError::WeightMismatch)]);
        }
        other => panic!("expected BatchRejected, got {other:?}"),
    }
    let honest = vec![proven(&e, &ballots[0], 1), proven(&e, &ballots[1], 3)];
    c.submit(&e, honest).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.unwrap().tally, vec![4]);
    c.shutdown().await;

    // Past a hub that skips admission, the wardens refuse the ballot proven for weight 1.
    let c = Cluster::start(
        "elig-weights-skip",
        ClusterConfig {
            skip_admission: true,
            ..verified_cluster(3, Duration::from_secs(5))
        },
    )
    .await;
    let spec = c.spec(&[1, 2, 3], 2, 2, 1, 600);
    let e = c.create_weighted(spec, &[(0, 1), (1, 3)]).await;
    let ballots = build_weighted_ballots(&e.keys, &[(1, vec![3])], &[(1, 3)]).await;
    let light = proven(&e, &ballots[0], 1);
    let fates = c.settle(&e, vec![light.clone()]).await;
    refused_everywhere(&c, &e, &light, &fates[0]);
    assert!(c.client().log(&e.id).await.unwrap().entries.is_empty());
    c.shutdown().await;
}
