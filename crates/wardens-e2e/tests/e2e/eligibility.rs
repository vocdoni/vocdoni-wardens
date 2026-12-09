//! Eligibility rests on the voter's signature and the census, and every warden checks both: a
//! hub that skips admission cannot get an unsigned ballot, or one proven for another weight,
//! into the log. Census weights reach the tally through the weight-bound ballot proof.
use std::time::Duration;

use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{AdmissionError, ErrorCode};
use wardens_sdk::SdkError;

use crate::harness::*;
use crate::verified::{timeouts, verified_cluster};

/// Nothing logged and nothing stored by any of the three wardens.
async fn nothing_logged(c: &Cluster, e: &Election) {
    assert!(c.client().log(&e.id).await.unwrap().entries.is_empty());
    for i in 1..=3 {
        let stored: i64 = c
            .warden_db(i)
            .query_row("SELECT COUNT(*) FROM packages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, 0, "warden {i} stored an ineligible ballot");
        assert!(c.warden_metrics(i).batches_refused >= 1, "warden {i}");
    }
}

fn insufficient_custody(r: Result<impl std::fmt::Debug, SdkError>) {
    match r {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::InsufficientCustody, "{a:?}"),
        other => panic!("expected InsufficientCustody, got {other:?}"),
    }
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
    let mut spec = c.spec(&[1, 2, 3], 2, 2, 1, 1, 600);
    spec.verified = true;
    let e = c.create(spec, &[0, 1, 2]).await;
    let mut ballots = with_proofs(build_ballots(&e.keys, &[(0, vec![1]), (1, vec![1])]).await);
    ballots[1] = unsigned(ballots[1].clone());
    insufficient_custody(c.try_submit(&e, ballots).await);
    nothing_logged(&c, &e).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unverified_election_is_checked_the_same_way() {
    let c = Cluster::start(
        "elig-skip-unverified",
        ClusterConfig {
            skip_admission: true,
            ..ClusterConfig::new(3, timeouts(Duration::from_secs(5)))
        },
    )
    .await;
    let e = c
        .create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &[0, 1, 2])
        .await;
    let mut ballots = build_ballots(&e.keys, &[(0, vec![1]), (2, vec![1])]).await;
    ballots[0] = unsigned(ballots[0].clone());
    insufficient_custody(c.try_submit(&e, ballots).await);
    nothing_logged(&c, &e).await;
    // A voter outside the census, signing its own ballot, is refused too.
    let outsider = build_ballots(&e.keys, &[(7, vec![1])]).await;
    insufficient_custody(c.try_submit(&e, outsider).await);
    assert!(c.client().log(&e.id).await.unwrap().entries.is_empty());
    c.shutdown().await;
}

/// Voters 0 and 1 weigh 1 and 3. Voter 1's ballot carries 3 (weight x choice) and a proof for
/// weight 3; the same ballot proven for weight 1 is refused by the hub and, past a hub that
/// skips admission, by every warden. The tally is the weighted sum.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn census_weights_bind_the_ballot_proofs_and_weigh_in_the_tally() {
    let c = Cluster::start("elig-weights", verified_cluster(3, Duration::from_secs(20))).await;
    let mut spec = c.spec(&[1, 2, 3], 2, 2, 1, 3, 600);
    spec.verified = true;
    let e = c.create_weighted(spec, &[(0, 1), (1, 3)]).await;
    let ballots = build_weighted_ballots(&e.keys, &[(0, vec![1]), (1, vec![3])], &[(1, 3)]).await;
    let proven = |env: &BallotEnvelope, weight| {
        let mut env = env.clone();
        env.validity_proof = Some(test_proof_for(&env.package, weight));
        env
    };
    let light = proven(&ballots[1], 1);
    match c.try_submit(&e, vec![light.clone()]).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.code, ErrorCode::BatchRejected, "{a:?}");
            assert_eq!(a.batch_errors, vec![(0, AdmissionError::InvalidProof)]);
        }
        other => panic!("expected BatchRejected, got {other:?}"),
    }
    // The package of the weight-3 voter at weight 1, proven for 1: refused before the proof.
    let unweighted = build_ballots(&e.keys, &[(1, vec![3])]).await;
    match c.try_submit(&e, vec![proven(&unweighted[0], 1)]).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.batch_errors, vec![(0, AdmissionError::WeightMismatch)]);
        }
        other => panic!("expected BatchRejected, got {other:?}"),
    }
    let honest = vec![proven(&ballots[0], 1), proven(&ballots[1], 3)];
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
    let mut spec = c.spec(&[1, 2, 3], 2, 2, 1, 3, 600);
    spec.verified = true;
    let e = c.create_weighted(spec, &[(0, 1), (1, 3)]).await;
    let ballots = build_weighted_ballots(&e.keys, &[(1, vec![3])], &[(1, 3)]).await;
    insufficient_custody(c.try_submit(&e, vec![proven(&ballots[0], 1)]).await);
    nothing_logged(&c, &e).await;
    c.shutdown().await;
}
