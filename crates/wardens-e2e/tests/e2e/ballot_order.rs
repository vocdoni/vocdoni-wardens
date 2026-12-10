//! SPEC.md "Ballot order": a voter's counted ballot is its highest `(cast_at, log position)`,
//! the same at the hub, every warden and the SDK verifier (ADV-04). The hub refuses a ballot
//! cast before its voter's logged one (`CastAtBehind`), and the SDK signs it again once.
use std::time::Duration;

use wardens_protocol::package::{BallotEnvelope, CLOCK_SKEW, pkg_digest};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::AdmissionError;
use wardens_sdk::{
    ReceiptError, SdkError, Voter, cast_ballot_at, fetch_verified_election_data,
    verify_ballot_counted,
};

use crate::harness::*;
use crate::verified::{timeouts, verified_cluster, verified_election};

/// Voter 0 signs `held` (votes 1) first, then `later` (votes 0, cast a second later); `later`
/// is logged first, and `held`, submitted after it, is refused as cast behind it. Voter 1 casts
/// twice in the same second: the later logged one counts. Voters 2 and 3 vote 1 once.
/// Expected tally: 0 + 1 + 1 + 1.
async fn held_ballot_scenario(c: &Cluster, e: &Election, proofs: bool) -> [BallotEnvelope; 2] {
    let s = e.params.start;
    let held = build_ballot_cast_at(&e.keys, 0, vec![1], s).await;
    let later = build_ballot_cast_at(&e.keys, 0, vec![0], s + 1).await;
    let tie_first = build_ballot_cast_at(&e.keys, 1, vec![0], s + 1).await;
    let tie_second = build_ballot_cast_at(&e.keys, 1, vec![1], s + 1).await;
    let mut b0 = vec![later.clone(), tie_first];
    b0.extend(build_ballots(&e.keys, &[(2, vec![1]), (3, vec![1])]).await);
    let mut b1 = vec![held.clone(), tie_second];
    if proofs {
        (b0, b1) = (with_proofs(b0), with_proofs(b1));
    }
    c.submit(e, b0).await;
    let refused = c.try_submit(e, b1.clone()).await.unwrap_err();
    assert_eq!(refused.cast_at_behind(), Some(s + 1), "{refused:?}");
    let SdkError::Api(api) = refused else {
        panic!("not an ApiError")
    };
    let behind = AdmissionError::CastAtBehind { min: s + 1 };
    assert_eq!(api.batch_errors, vec![(0, behind)]);
    c.submit(e, b1.split_off(1)).await;
    c.close(e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(
        r.result.unwrap().tally,
        vec![3],
        "the older ballot is not logged"
    );
    c.assert_verified(e, &[3]).await;
    [held, later]
}

/// SPEC.md "Ballot order": a revote dated before the voter's logged ballot (a device clock
/// behind) is refused with the logged `cast_at`; the SDK signs it again at that bound, and the
/// revote counts. A coerced ballot dated `CLOCK_SKEW` ahead does not outrank an immediate honest
/// revote either: the retry ties it and, logged later, counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdk_revote_behind_the_logged_ballot_is_signed_again_and_counted() {
    let cfg = ClusterConfig::new(3, timeouts(Duration::from_secs(20)));
    let c = Cluster::start("order-retry", cfg).await;
    let e = c
        .create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &[0, 1, 2])
        .await;
    let s = e.params.start;
    let first = build_ballot_cast_at(&e.keys, 0, vec![0], s + 20).await;
    let coerced = build_ballot_cast_at(&e.keys, 1, vec![0], now_s() + CLOCK_SKEW).await;
    let other = build_ballots(&e.keys, &[(2, vec![1])]).await;
    c.submit(&e, [vec![first, coerced], other].concat()).await;
    let client = c.client();
    // Voter 0 revotes from a device whose clock is at `start`: one refusal, one retry.
    let voter = Voter::new(voter_sk(0));
    let mut casts = Vec::new();
    cast_ballot_at(&client, &e.keys, s, |at| {
        casts.push(at);
        voter.build_ballot_at(&e.keys, &[1], at)
    })
    .await
    .expect("the retry is logged");
    assert_eq!(casts.len(), 2, "{casts:?}");
    assert_eq!(casts[0], s);
    assert!(casts[1] >= s + 20, "{casts:?}");
    // Voter 1 revotes at once with its clock: the coerced ballot dated ahead is tied, not beaten.
    Voter::new(voter_sk(1))
        .cast(&client, &e.keys, &[1])
        .await
        .expect("the honest revote is logged");
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.unwrap().tally, vec![3], "both revotes count");
    c.assert_verified(&e, &[3]).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_ballot_submitted_last_is_refused() {
    let cfg = ClusterConfig::new(3, timeouts(Duration::from_secs(20)));
    let c = Cluster::start("order-unverified", cfg).await;
    let e = c
        .create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &[0, 1, 2, 3])
        .await;
    held_ballot_scenario(&c, &e, false).await;
    c.shutdown().await;
}

/// The verified election also freezes one counted-set digest at the hub and every warden, and
/// the receipt check finds the refused older ballot in no batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_ballot_is_refused_in_a_verified_election() {
    let c = Cluster::start(
        "order-verified",
        verified_cluster(3, Duration::from_secs(20)),
    )
    .await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let [held, later] = held_ballot_scenario(&c, &e, true).await;
    let data = fetch_verified_election_data(&c.client(), &e.id, true)
        .await
        .unwrap();
    let (trusted, cv) = (c.trusted(), c.complaint_verifier());
    let check = |p: &BallotEnvelope| {
        verify_ballot_counted(
            &trusted,
            &e.params,
            &pkg_digest(&p.package),
            &data,
            cv.as_ref(),
            None,
        )
    };
    let counted = check(&later).expect("the later-cast ballot counts");
    assert_eq!(counted.batch_no, 0);
    assert_eq!(check(&held), Err(ReceiptError::NotFound));
    c.shutdown().await;
}
