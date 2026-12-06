//! Verified mode (`FLAG_VERIFIED`): proofs kept and forwarded by the hub, checked by every
//! warden on custody and catch-up, and exclusion by one valid complaint.
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_protocol::package::pkg_digest;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{AdmissionError, ErrorCode, SubmitBatch};
use wardens_sdk::{RetryPolicy, SdkError};

use crate::harness::*;

/// Every timer scales with signing speed (`harness::slowdown`).
pub fn timeouts(ack: Duration) -> HubTimeouts {
    HubTimeouts {
        ack_timeout: sc(ack),
        ceremony_timeout: sc(Duration::from_secs(30)),
        report_timeout: sc(Duration::from_secs(10)),
        tally_deadline: sc(Duration::from_secs(120)),
        partial_grace: sc(Duration::from_millis(300)),
        tick: Duration::from_millis(200),
        auth_timeout: sc(Duration::from_secs(60)),
        ready_deadline: sc(Duration::from_secs(60)),
        transfer_idle: sc(Duration::from_secs(60)),
        transfer_deadline: sc(Duration::from_secs(900)),
        quarantine_timeout: sc(Duration::from_secs(120)),
        nack_grace: sc(Duration::from_secs(10)),
        reconnect_grace: sc(Duration::from_secs(2)),
        progress_stall: sc(Duration::from_secs(60)),
        max_tally_deadline: sc(Duration::from_secs(24 * 3600)),
        selection_deadline: Duration::from_secs(600),
    }
}

/// Hub and wardens all check the test ballot proofs; wardens prove their sums and the hub
/// checks those proofs.
/// At least four wardens: a verified election needs nu >= 3 theta - 2 (theta = 2: nu >= 4).
/// Each submission ends its epoch at once and the clock's epochs are an hour long, so batches
/// follow submissions one to one, each with one dummy ballot ([`clocked`] undoes that).
pub fn verified_cluster(n: usize, ack: Duration) -> ClusterConfig {
    let n = n.max(4);
    ClusterConfig {
        hub_hooks: wardens_hub::hooks::HubHooks {
            epoch_per_submission: true,
            ..Default::default()
        },
        hub_validator: digest_validator(),
        node_validator: digest_validator(),
        hub_tally_verifier: witness_verifier(),
        node_prover: witness_prover(),
        complaints: true,
        ..ClusterConfig::new(n, timeouts(ack))
    }
}

/// `committee` grows by the next wardens up to nu = 3 theta - 2 when it is smaller.
pub async fn verified_election(c: &Cluster, committee: &[usize], theta: u8, q: u8) -> Election {
    verified_election_epochs(c, committee, theta, q, 3600).await
}

/// One-second epochs on the clock, without the one-epoch-per-submission hook: held packages
/// are re-admitted without new submissions.
pub fn clocked(mut cfg: ClusterConfig) -> ClusterConfig {
    cfg.hub_hooks.epoch_per_submission = false;
    cfg
}

pub async fn verified_election_epochs(
    c: &Cluster,
    committee: &[usize],
    theta: u8,
    q: u8,
    epoch_secs: u32,
) -> Election {
    let mut committee = committee.to_vec();
    while committee.len() + 2 < 3 * usize::from(theta) {
        committee.push((1..).find(|i| !committee.contains(i)).unwrap_or(1));
    }
    let mut spec = c.spec(&committee, theta, q, 1, 1, 600);
    spec.verified = true;
    spec.revotes = revote_spec();
    spec.revotes.epoch_secs = epoch_secs;
    // The most intake the 2^16 entry budget allows for this window and the hub's close wait
    // (H1, L7: close epochs past the margin add their dummies).
    let margin = wardens_protocol::params::CLOSE_MARGIN_EPOCHS;
    let epochs = 600u64.div_ceil(u64::from(epoch_secs)) + margin;
    let close = timeouts(Duration::ZERO)
        .tally_deadline
        .as_secs()
        .div_ceil(u64::from(epoch_secs))
        + 1;
    let extra = close.saturating_sub(margin) * u64::from(spec.revotes.dummies_max);
    let room = (u64::from(wardens_protocol::params::MAX_SELECTION_ENTRIES) - extra) / epochs;
    spec.revotes.max_epoch_intake = (room - u64::from(spec.revotes.dummies_max)).min(1000) as u32;
    let voters: Vec<u32> = (0..20).collect();
    c.create(spec, &voters).await
}

/// Hour-long epochs (the hook ends them per submission) with one or two dummy ballots each, two
/// dummy voters (hidden revotes).
pub fn revote_spec() -> wardens_sdk::RevoteSpec {
    wardens_sdk::RevoteSpec {
        epoch_secs: 3600,
        dummies_min: 1,
        dummies_max: 2,
        max_epoch_intake: 1000,
        min_selected: 1,
        dummies: (0..2).map(dummy_material).collect(),
    }
}

fn insufficient_custody(r: Result<impl std::fmt::Debug, SdkError>) {
    match r {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::InsufficientCustody, "{a:?}"),
        other => panic!("expected InsufficientCustody, got {other:?}"),
    }
}

/// A submission expected to commit, retried as the SDK does: the short ack timeouts of these
/// tests can expire under load, and a re-offer gets the stored acks back at once.
async fn submit_retrying(
    c: &Cluster,
    e: &Election,
    ballots: Vec<wardens_protocol::package::BallotEnvelope>,
) -> Result<wardens_protocol::wire::BatchCommittedResponse, SdkError> {
    c.sequencer()
        .submit_batch(&e.keys, ballots, RetryPolicy::default())
        .await
}

/// Rows in warden `i`'s `packages` table.
fn stored_packages(c: &Cluster, i: usize) -> i64 {
    c.warden_db(i)
        .query_row("SELECT COUNT(*) FROM packages", [], |r| r.get(0))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_happy_path_keeps_and_forwards_proofs() {
    let c = Cluster::start("v-happy", verified_cluster(3, Duration::from_secs(20))).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let votes: Vec<Vote> = (0..12).map(|n| (n, vec![u64::from(n % 2)])).collect();

    // A ballot without a proof never reaches the wardens.
    let bare = build_ballots(&e.keys, &votes[..1]).await;
    match c.try_submit(&e, bare).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.code, ErrorCode::BatchRejected, "{a:?}");
            assert_eq!(a.batch_errors, vec![(0, AdmissionError::InvalidProof)]);
        }
        other => panic!("expected BatchRejected, got {other:?}"),
    }

    // Over MAX_VERIFIED_BATCH_BYTES with its proofs (7 x 7 MiB): refused before admission.
    let mut big = build_ballots(&e.keys, &votes[..7]).await;
    for b in &mut big {
        b.validity_proof = Some(vec![0; 7 << 20]);
    }
    let req = SubmitBatch {
        election_id: e.id,
        envelopes: big,
    };
    match c.client().submit_batch(&req).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::BatchTooLarge, "{a:?}"),
        other => panic!("expected BatchTooLarge, got {other:?}"),
    }
    // The SDK splits the same envelopes instead of sending them as one batch.
    assert_eq!(
        wardens_sdk::split_for_submission(&e.params, req.envelopes).len(),
        2
    );

    let ballots = with_proofs(build_ballots(&e.keys, &votes).await);
    let certs = c
        .sequencer()
        .submit_batches(&e.keys, ballots.clone(), RetryPolicy::default())
        .await
        .expect("submit verified batches");
    assert_eq!(certs.len(), 1, "12 small ballots fit one verified batch");
    // Every warden checked every proof and acked.
    let batch = &certs[0].batches[0];
    assert_eq!(batch.certificate.acks.len(), 4);
    let served = c
        .client()
        .batch(&e.id, batch.certificate.batch_no)
        .await
        .unwrap();
    for b in &ballots {
        let at = served
            .packages
            .iter()
            .position(|p| *p == b.package)
            .unwrap();
        assert_eq!(
            served.proofs[at],
            b.validity_proof.clone().unwrap(),
            "the hub serves each package's proof"
        );
    }

    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let expected = expected_tally(1, &votes, &[]);
    assert_eq!(r.result.unwrap().tally, expected);
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_wrong_proof_is_acked_by_no_warden() {
    // The hub's own check is careless (any proof passes); the wardens still refuse.
    let c = Cluster::start(
        "v-wrong-proof",
        ClusterConfig {
            hub_validator: Some(std::sync::Arc::new(AcceptAllValidator)),
            ..verified_cluster(3, Duration::from_secs(5))
        },
    )
    .await;
    let e = verified_election(&c, &[1, 2, 3], 2, 2).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    // Verified mode itself makes the hub refuse a ballot without a proof.
    let bare = build_ballots(&e.keys, &votes[..1]).await;
    match c.try_submit(&e, bare).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.batch_errors, vec![(0, AdmissionError::InvalidProof)]);
        }
        other => panic!("expected BatchRejected, got {other:?}"),
    }
    let mut ballots = with_proofs(build_ballots(&e.keys, &votes).await);
    // A proof made for other bytes.
    ballots[2].validity_proof = ballots[1].validity_proof.clone();
    insufficient_custody(c.try_submit(&e, ballots.clone()).await);
    for i in 1..=3 {
        assert_eq!(
            stored_packages(&c, i),
            0,
            "warden {i} stored a refused batch"
        );
    }
    // Without the bad envelope the same ballots commit, as batch 0: the log did not move.
    ballots.remove(2);
    let r = submit_retrying(&c, &e, ballots).await.unwrap();
    assert_eq!(r.batches[0].certificate.batch_no, 0);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_altered_e_is_refused_by_the_wardens() {
    let c = Cluster::start(
        "v-altered-e",
        ClusterConfig {
            alter_offered_e: true,
            ..verified_cluster(3, Duration::from_secs(5))
        },
    )
    .await;
    let e = verified_election(&c, &[1, 2, 3], 2, 2).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let ballots = with_proofs(build_ballots(&e.keys, &votes).await);
    insufficient_custody(c.try_submit(&e, ballots).await);
    for i in 1..=3 {
        assert_eq!(
            stored_packages(&c, i),
            0,
            "warden {i} stored an altered package"
        );
    }
    // Without the flag the wardens check no proof and ack the altered batch, as before; only
    // the sequencer's own D_b check notices it.
    let plain = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &[0, 1]).await;
    let ballots = with_proofs(build_ballots(&plain.keys, &[(0, vec![1])]).await);
    assert!(matches!(
        submit_retrying(&c, &plain, ballots).await,
        Err(SdkError::Verify(_))
    ));
    assert_eq!(c.client().log(&plain.id).await.unwrap().entries.len(), 1);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_catch_up_refuses_a_tampered_proof() {
    let mut c = Cluster::start("v-catch-up", verified_cluster(3, Duration::from_secs(20))).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    c.kill_warden(3).await;
    c.wait_until_disconnected(&[3]).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let ballots = with_proofs(build_ballots(&e.keys, &votes).await);
    c.submit(&e, ballots).await;

    // A dishonest hub serves batch 0 with one proof replaced.
    let hub_db = rusqlite::Connection::open(c.hub_db_path()).unwrap();
    hub_db.busy_timeout(sc(Duration::from_secs(10))).unwrap();
    let original: Vec<u8> = hub_db
        .query_row(
            "SELECT proof FROM log_proofs WHERE batch_no = 0 AND position = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let set_proof = |p: &[u8]| {
        hub_db
            .execute(
                "UPDATE log_proofs SET proof = ?1 WHERE batch_no = 0 AND position = 1",
                [p],
            )
            .unwrap();
    };
    // A dishonest hub owns its database: the write-once trigger does not stop it.
    hub_db
        .execute_batch("DROP TRIGGER log_proofs_immutable")
        .unwrap();
    set_proof(&[0u8; 32]);
    c.restart_warden(3).await;
    c.wait_connected(&[3], CONNECT_TIMEOUT).await;
    // Reconcile rounds try the catch-up; wait until two were refused, and none stored the batch.
    wait_until(
        "two refused catch-ups",
        sc(Duration::from_secs(60)),
        || async { (c.warden_metrics(3).batches_refused >= 2).then_some(()) },
    )
    .await;
    assert_eq!(
        stored_packages(&c, 3),
        0,
        "warden 3 stored a batch with a bad proof"
    );

    // With the real proof back the same catch-up stores it: the proof was the only obstacle.
    set_proof(&original);
    wait_until(
        "warden 3 caught up",
        sc(Duration::from_secs(30)),
        // Every logged package: the four ballots and the epoch's dummies.
        || async {
            let log = c.client().log(&e.id).await.ok()?;
            let logged: u32 = log.entries.iter().map(|x| x.k).sum();
            (stored_packages(&c, 3) == i64::from(logged)).then_some(())
        },
    )
    .await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_one_valid_complaint_excludes() {
    // Wardens 1-5 ack without opening (as if offline at the admission), so the bad packages are
    // logged: voter 10's fails at wardens 1 and 2, voter 11's at 3, 4 and 5. Each targeted
    // warden proves its complaint, both packages are excluded, and no warden abstains.
    let mut cfg = verified_cluster(5, Duration::from_secs(20));
    cfg.node_hooks = (0..5)
        .map(|_| wardens_node::hooks::NodeHooks {
            skip_custody_open: true,
            ..Default::default()
        })
        .collect();
    let c = Cluster::start("v-complaint", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4, 5], 2, 4).await;
    let honest: Vec<Vote> = (0..10).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &honest).await;
    let two = build_corrupt_ballot(&e.keys, 10, vec![1], vec![1, 2]).await;
    let three = build_corrupt_ballot(&e.keys, 11, vec![1], vec![3, 4, 5]).await;
    let mut x = vec![pkg_digest(&two.package), pkg_digest(&three.package)];
    x.sort();
    ballots.push(two);
    ballots.push(three);
    c.submit(&e, with_proofs(ballots)).await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let ex = c.client().exclusions(&e.id).await.unwrap();
    assert!(
        ex.frozen_reports.is_empty(),
        "no unproven report in verified mode"
    );
    assert_eq!(ex.set.unwrap().excluded, x);
    assert!(r.abstains.is_empty(), "{r:?}");
    let expected = expected_tally(1, &honest, &[]);
    assert_eq!(expected, vec![10]);
    assert_eq!(r.result.unwrap().tally, expected);
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_warden_without_validator_refuses() {
    let c = Cluster::start(
        "v-no-validator",
        ClusterConfig {
            without_validator: vec![3],
            ..verified_cluster(3, Duration::from_secs(5))
        },
    )
    .await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 4).await;
    let ballots = with_proofs(build_ballots(&e.keys, &[(0, vec![1])]).await);
    // q = nu = 4 and warden 3 cannot check proofs: no quorum.
    insufficient_custody(c.try_submit(&e, ballots).await);
    assert_eq!(stored_packages(&c, 3), 0);
    // An election without the flag needs no warden validator: warden 3 acks it. (The proof is
    // for the hub's validator, which wants one in every election.)
    let plain = c.create(c.spec(&[1, 2, 3], 2, 3, 1, 1, 600), &[0]).await;
    let ballots = with_proofs(build_ballots(&plain.keys, &[(0, vec![1])]).await);
    let r = submit_retrying(&c, &plain, ballots).await.unwrap();
    assert_eq!(r.batches[0].certificate.acks.len(), 3);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_election_needs_a_hub_validator() {
    let c = Cluster::start(
        "v-hub-no-validator",
        ClusterConfig::new(4, timeouts(Duration::from_secs(20))),
    )
    .await;
    let mut spec = c.spec(&[1, 2, 3, 4], 2, 2, 1, 1, 600);
    spec.verified = true;
    spec.revotes = revote_spec();
    let census = vec![enrolled_vid(0)];
    match c
        .organizer()
        .create_election(spec, census, &c.trusted())
        .await
    {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::InvalidParams, "{a:?}"),
        other => panic!("expected InvalidParams, got {other:?}"),
    }
    c.shutdown().await;
}
