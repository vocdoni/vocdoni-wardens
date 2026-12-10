//! SPEC.md "Ballot order": a voter's counted ballot is its highest `(cast_at, log position)`,
//! the same at the hub, every warden and the SDK verifier (ADV-04).
use std::time::Duration;

use wardens_protocol::package::{BallotEnvelope, pkg_digest};
use wardens_protocol::state::ElectionState;
use wardens_sdk::{NotCounted, ReceiptError, fetch_verified_election_data, verify_ballot_counted};

use crate::harness::*;
use crate::verified::{timeouts, verified_cluster, verified_election};

/// Voter 0 signs `held` (votes 1) first, then `later` (votes 0, cast a second later); `later`
/// is logged first and `held` submitted after it. Voter 1 casts twice in the same second: the
/// later logged one counts. Voters 2 and 3 vote 1 once. Expected tally: 0 + 1 + 1 + 1.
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
    c.submit(e, b1).await;
    c.close(e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(
        r.result.unwrap().tally,
        vec![3],
        "the held ballot logged last does not count"
    );
    c.assert_verified(e, &[3]).await;
    [held, later]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_older_ballot_logged_last_is_not_counted() {
    let cfg = ClusterConfig::new(3, timeouts(Duration::from_secs(20)));
    let c = Cluster::start("order-unverified", cfg).await;
    let e = c
        .create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &[0, 1, 2, 3])
        .await;
    held_ballot_scenario(&c, &e, false).await;
    c.shutdown().await;
}

/// The verified election also freezes one counted-set digest at the hub and every warden, and
/// the voter's receipt check names the held ballot superseded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_older_ballot_is_superseded_in_a_verified_election() {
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
    assert_eq!(
        check(&held),
        Err(ReceiptError::NotCounted(NotCounted::Superseded))
    );
    c.shutdown().await;
}
