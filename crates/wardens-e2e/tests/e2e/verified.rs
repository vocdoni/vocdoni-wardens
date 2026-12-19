//! Verified mode (`FLAG_VERIFIED`): proofs kept and forwarded by the hub, checked by every
//! warden on custody and catch-up, and exclusion by one valid complaint.
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_protocol::params::CensusEntry;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{AdmissionError, ErrorCode, SubmitBatch};
use wardens_sdk::SdkError;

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
        offer_backoff: Duration::from_millis(500),
        offer_backoff_max: Duration::from_secs(5),
    }
}

/// Hub and wardens all check the test ballot proofs and the test complaint pair.
pub fn verified_cluster(n: usize, ack: Duration) -> ClusterConfig {
    ClusterConfig {
        hub_validator: digest_validator(),
        node_validator: digest_validator(),
        complaints: true,
        ..ClusterConfig::new(n, timeouts(ack))
    }
}

pub async fn verified_election(c: &Cluster, committee: &[usize], theta: u8, q: u8) -> Election {
    let mut spec = c.spec(committee, theta, q, 1, 1, 600);
    spec.verified = true;
    let voters: Vec<u32> = (0..20).collect();
    c.create(spec, &voters).await
}

/// A submission expected to commit, retried as the SDK does; the hub re-offers a batch whose
/// acks the short ack timeouts of these tests let expire, and gets the stored acks back.
async fn submit_retrying(
    c: &Cluster,
    e: &Election,
    ballots: Vec<wardens_protocol::package::BallotEnvelope>,
) -> Result<crate::harness::cluster::Committed, SdkError> {
    c.submit_retrying(e, ballots).await
}

/// Rows in warden `i`'s `packages` table.
pub fn stored_packages(c: &Cluster, i: usize) -> i64 {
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

    // Over MAX_BATCH_BYTES with its proofs (7 x 7 MiB): refused before admission.
    let mut big = build_ballots(&e.keys, &votes[..7]).await;
    for b in &mut big {
        b.validity_proof = Some(vec![0; 7 << 20]);
    }
    let req = SubmitBatch {
        election_id: e.id,
        envelopes: big,
    };
    match c.client().submit(&req).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::BatchTooLarge, "{a:?}"),
        other => panic!("expected BatchTooLarge, got {other:?}"),
    }
    // The SDK splits the same envelopes instead of sending them as one batch.
    assert_eq!(wardens_sdk::split_for_submission(req.envelopes).len(), 2);

    let ballots = with_proofs(build_ballots(&e.keys, &votes).await);
    let r = submit_retrying(&c, &e, ballots.clone())
        .await
        .expect("submit verified ballots");
    let batches: std::collections::BTreeSet<u32> = (r.fates.iter())
        .map(|f| match f {
            wardens_sdk::Fate::Logged { batch_no, .. } => *batch_no,
            f => panic!("{f:?}"),
        })
        .collect();
    assert_eq!(batches.len(), 1, "12 small ballots fit one verified batch");
    // q = nu: every warden checked every proof and acked.
    assert_eq!(r.certificate.acks.len(), 3);
    let served = c.client().batch(&e.id, 0).await.unwrap();
    let public: Vec<_> = (ballots.iter())
        .map(|b| {
            let mut b = b.clone();
            b.package = wardens_protocol::package::public_form(&e.params, &b.package).unwrap();
            b
        })
        .collect();
    assert_eq!(
        served.envelopes, public,
        "the hub serves each envelope: public package, voter key, signature and proof"
    );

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
    c.refused_by_custody(&e, ballots.clone()).await;
    for i in 1..=3 {
        assert_eq!(
            stored_packages(&c, i),
            0,
            "warden {i} stored a refused batch"
        );
    }
    // Split until the bad envelope is offered alone (SPEC.md "Ingest queue"): the others are
    // logged, the first of them in batch 0 (the log did not move), and it is refused.
    let bad = wardens_sdk::receipt(&e.params, &ballots[2]).unwrap();
    ballots.remove(2);
    let r = submit_retrying(&c, &e, ballots).await.unwrap();
    assert!(
        r.fates
            .iter()
            .any(|f| matches!(f, wardens_sdk::Fate::Logged { batch_no: 0, .. })),
        "{:?}",
        r.fates
    );
    let fate = c
        .sequencer()
        .wait_logged(&e.params, &[bad], Duration::from_secs(120))
        .await
        .unwrap();
    assert_eq!(
        fate,
        [wardens_sdk::Fate::Refused(AdmissionError::CustodyRefused)]
    );
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_altered_cd_is_refused_by_the_wardens() {
    let c = Cluster::start(
        "v-altered-cd",
        ClusterConfig {
            alter_offered_cd: true,
            ..verified_cluster(3, Duration::from_secs(5))
        },
    )
    .await;
    let e = verified_election(&c, &[1, 2, 3], 2, 2).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let ballots = with_proofs(build_ballots(&e.keys, &votes).await);
    c.refused_by_custody(&e, ballots).await;
    for i in 1..=3 {
        assert_eq!(
            stored_packages(&c, i),
            0,
            "warden {i} stored an altered package"
        );
    }
    // Without the flag the wardens check no proof, but the altered package no longer matches
    // its voter's signature: refused all the same.
    let plain = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &[0, 1]).await;
    let ballots = with_proofs(build_ballots(&plain.keys, &[(0, vec![1])]).await);
    c.refused_by_custody(&plain, ballots).await;
    assert!(c.client().log(&plain.id).await.unwrap().entries.is_empty());
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_catch_up_refuses_a_tampered_proof() {
    let mut c = Cluster::start("v-catch-up", verified_cluster(3, Duration::from_secs(20))).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 2).await;
    c.kill_warden(3).await;
    c.wait_until_disconnected(&[3]).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let ballots = with_proofs(build_ballots(&e.keys, &votes).await);
    c.submit(&e, ballots).await;

    // A dishonest hub serves batch 0 with one proof replaced.
    let hub_db = rusqlite::Connection::open(c.hub_db_path()).unwrap();
    hub_db.busy_timeout(sc(Duration::from_secs(10))).unwrap();
    let body: i64 = hub_db
        .query_row(
            "SELECT body_id FROM log_packages WHERE batch_no = 0 AND position = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let (envelope, original) = wardens_hub::store::read_body(&hub_db, body).unwrap();
    let original = original.unwrap();
    // A dishonest hub owns its database: the write-once triggers do not stop it.
    hub_db
        .execute_batch(
            "DROP TRIGGER ballot_bodies_written_once; DROP TRIGGER ballot_body_parts_written_once",
        )
        .unwrap();
    let set_proof = |p: &[u8]| {
        let all = [envelope.as_slice(), p].concat();
        hub_db
            .execute(
                "DELETE FROM ballot_body_parts WHERE id >= ?1 * 4096 AND id < (?1 + 1) * 4096",
                [body],
            )
            .unwrap();
        for (k, part) in (0i64..).zip(all.chunks(4064)) {
            hub_db
                .execute(
                    "INSERT INTO ballot_body_parts (id, bytes) VALUES (?1, ?2)",
                    rusqlite::params![body * 4096 + k, part],
                )
                .unwrap();
        }
        hub_db
            .execute(
                "UPDATE ballot_bodies SET len = ?2 WHERE id = ?1",
                rusqlite::params![body, all.len() as i64],
            )
            .unwrap();
    };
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
        || async { (stored_packages(&c, 3) == 4).then_some(()) },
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
    let e = verified_election(&c, &[1, 2, 3, 4, 5], 3, 4).await;
    let honest: Vec<Vote> = (0..10).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &honest).await;
    let two = build_corrupt_ballot(&e.keys, 10, vec![1], vec![1, 2]).await;
    let three = build_corrupt_ballot(&e.keys, 11, vec![1], vec![3, 4, 5]).await;
    let mut x = vec![digest_of(&two.package), digest_of(&three.package)];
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
    // Warden 3 cannot check proofs, so it does not key a verified election (SPEC.md "Verified
    // mode"): the ceremony never completes and no voter can start.
    let mut spec = c.spec(&[1, 2, 3], 2, 3, 1, 1, 600);
    spec.verified = true;
    let org = c.organizer();
    let params = org
        .create_election(spec, vec![CensusEntry::unit(voter_vid(0))], &c.trusted())
        .await
        .expect("the hub creates it");
    let ready = org
        .wait_ready(&params.election_id, &c.trusted(), Duration::from_secs(5))
        .await;
    assert!(ready.is_err(), "{ready:?}");
    // An election without the flag needs no warden validator: warden 3 acks it. (The proof is
    // for the hub's validator, which wants one in every election.)
    let plain = c.create(c.spec(&[1, 2, 3], 2, 3, 1, 1, 600), &[0]).await;
    let ballots = with_proofs(build_ballots(&plain.keys, &[(0, vec![1])]).await);
    let r = submit_retrying(&c, &plain, ballots).await.unwrap();
    assert_eq!(r.certificate.acks.len(), 3);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_election_needs_a_hub_validator() {
    let c = Cluster::start(
        "v-hub-no-validator",
        ClusterConfig::new(3, timeouts(Duration::from_secs(20))),
    )
    .await;
    let mut spec = c.spec(&[1, 2, 3], 2, 2, 1, 1, 600);
    spec.verified = true;
    let census = vec![CensusEntry::unit(voter_vid(0))];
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
