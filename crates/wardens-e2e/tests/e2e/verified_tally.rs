//! Verified tally (README "Verified tally"): the unanimous freeze certificate, proven partial
//! sums checked by the hub and by `verify_verified_election`, and the voter's receipt check.
use std::sync::Arc;
use std::time::Duration;

use wardens_hub::hooks::FreezeAttack;
use wardens_node::hooks::NodeHooks;
use wardens_protocol::freeze::{Freeze, FreezeAck, FreezeCertificate};
use wardens_protocol::package::{HEADER_LEN, pkg_digest};
use wardens_protocol::params::FLAG_ALLOW_THETA_ONE;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::Consistency;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub, decode};
use wardens_sdk::{
    NotCounted, ReceiptError, SdkError, VerifyError, fetch_verified_election_data,
    verify_ballot_counted,
};

use crate::harness::*;
use crate::verified::{verified_cluster, verified_election};

/// Rows of `table` in warden `i`'s DB.
fn warden_rows(c: &Cluster, i: usize, table: &str) -> i64 {
    c.warden_db(i)
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

fn hub_db(c: &Cluster) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(c.hub_db_path()).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    db
}

/// A cluster whose hub plays `attack` and fails the election after a short tally deadline. The
/// wardens' reconciliation is slowed down so only the hub's pushes reach them.
fn attacked_cluster(attack: FreezeAttack) -> ClusterConfig {
    let mut cfg = ClusterConfig {
        freeze_attack: Some(attack),
        ..verified_cluster(3, Duration::from_secs(20))
    };
    cfg.hub.tally_deadline = Duration::from_secs(15);
    cfg.node.reconcile_interval = Duration::from_secs(600);
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_tally_and_voter_receipts() {
    // A long grace so all three proven sums land before the result, which is then `Consistent`.
    let mut cfg = verified_cluster(3, Duration::from_secs(20));
    cfg.hub.partial_grace = Duration::from_secs(5);
    let c = Cluster::start("vt-happy", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    // Batch 0: voters 0-4 vote 1; voter 5's package fails at wardens 1 and 2, which is
    // nu - theta + 1 reports: excluded. Batch 1: voter 0 votes 0, superseding its first package.
    let first: Vec<Vote> = (0..5).map(|n| (n, vec![1])).collect();
    let mut b0 = build_ballots(&e.keys, &first).await;
    let excluded = build_corrupt_ballot(&e.keys, 5, vec![1], vec![1, 2]).await;
    b0.push(excluded);
    let b0 = with_proofs(b0);
    c.submit(&e, b0.clone()).await;
    let b1 = with_proofs(build_ballots(&e.keys, &[(0, vec![0])]).await);
    c.submit(&e, b1.clone()).await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let expected = vec![4];
    assert_eq!(
        r.result.unwrap().tally,
        expected,
        "voters 1-4 count; 0 votes 0, 5 is out"
    );
    assert_eq!(r.partials.len(), 3);
    let out = c.assert_verified(&e, &expected).await;
    assert_eq!(out.consistency, Consistency::Consistent);

    let f = c.client().freeze(&e.id).await.unwrap();
    let cert = f.certificate.expect("freeze certificate");
    assert_eq!(cert.acks.len(), 3);
    assert_eq!(f.request.unwrap().freeze(), cert.freeze);
    for i in 1..=3 {
        assert_eq!(warden_rows(&c, i, "freeze_ack"), 1);
    }
    match wardens_sdk::verify_election(&c.client(), &e.id, &c.trusted()).await {
        Err(SdkError::Verify(VerifyError::TallyVerifierRequired)) => {}
        other => panic!("expected TallyVerifierRequired, got {other:?}"),
    }

    let data = fetch_verified_election_data(&c.client(), &e.id)
        .await
        .unwrap();
    let trusted = c.trusted();
    let check = |d: &wardens_sdk::VerifiedElectionData, receipt: &[u8]| {
        verify_ballot_counted(
            &trusted,
            &e.params,
            &pkg_digest(receipt),
            d,
            &WitnessTallyVerifier,
        )
    };
    let counted = check(&data, &b0[1].package).expect("voter 1 is counted");
    assert_eq!((counted.batch_no, counted.position), (0, 1));
    assert_eq!(counted.tally, expected);
    assert_eq!(check(&data, &b1[0].package).unwrap().voter_id, voter_vid(0));
    assert_eq!(
        check(&data, &b0[0].package),
        Err(ReceiptError::NotCounted(NotCounted::Superseded))
    );
    assert_eq!(
        check(&data, &b0[5].package),
        Err(ReceiptError::NotCounted(NotCounted::Excluded))
    );
    assert_eq!(
        verify_ballot_counted(
            &trusted,
            &e.params,
            &[0x55; 32],
            &data,
            &WitnessTallyVerifier
        ),
        Err(ReceiptError::NotFound)
    );

    // A mirror serving one altered package byte is caught before any receipt answer.
    let mut tampered = data.clone();
    tampered.evidence.batches[0][2][HEADER_LEN] ^= 1;
    assert_eq!(
        check(&tampered, &b0[1].package),
        Err(ReceiptError::Verify(VerifyError::BatchDataMismatch(0)))
    );
    // A certificate short of one ack, or a partial without its proof, proves nothing.
    let mut short = data.clone();
    short.evidence.certificate.as_mut().unwrap().acks.pop();
    assert!(matches!(
        check(&short, &b0[1].package),
        Err(ReceiptError::Verify(VerifyError::Tally(_)))
    ));
    let mut unproven = data.clone();
    unproven.evidence.proofs.remove(0);
    assert!(matches!(
        check(&unproven, &b0[1].package),
        Err(ReceiptError::Verify(VerifyError::MissingTallyProof(_)))
    ));
    // The params are pinned: the same data under other flags is refused.
    let mut other = e.params.clone();
    other.flags ^= FLAG_ALLOW_THETA_ONE;
    assert_eq!(
        verify_ballot_counted(
            &trusted,
            &other,
            &pkg_digest(&b0[1].package),
            &data,
            &WitnessTallyVerifier
        ),
        Err(ReceiptError::Verify(VerifyError::ParamsMismatch))
    );
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_lying_wardens_are_rejected() {
    // Warden 1 signs a wrong sum with a proof over it; warden 2's prover returns garbage.
    let mut cfg = ClusterConfig {
        node_hooks: vec![NodeHooks {
            tamper_partial: true,
            ..NodeHooks::default()
        }],
        provers: vec![(2, Arc::new(GarbageTallyProver))],
        ..verified_cluster(4, Duration::from_secs(20))
    };
    // A long grace so both rejections land before the result.
    cfg.hub.partial_grace = Duration::from_secs(5);
    let c = Cluster::start("vt-lying", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 4).await;
    let votes: Vec<Vote> = (0..6).map(|n| (n, vec![u64::from(n % 2)])).collect();
    c.submit(&e, with_proofs(build_ballots(&e.keys, &votes).await))
        .await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let mut partials: Vec<u8> = r.partials.iter().map(|p| p.index).collect();
    partials.sort_unstable();
    assert_eq!(
        partials,
        vec![3, 4],
        "the tally comes from the honest wardens"
    );
    let expected = expected_tally(1, &votes, &[]);
    assert_eq!(r.result.unwrap().tally, expected);
    let mut rejected: Vec<(u8, String)> = hub_db(&c)
        .prepare("SELECT idx, reason FROM rejected_partials ORDER BY idx")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    rejected.sort();
    assert_eq!(
        rejected.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        vec![1, 2],
        "{rejected:?}"
    );
    assert!(rejected[0].1.contains("sum does not match"), "{rejected:?}");
    assert!(c.client().tally_proof(&e.id, 1).await.unwrap().is_none());
    assert!(c.client().tally_proof(&e.id, 3).await.unwrap().is_some());
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_warden_without_prover_publishes_nothing() {
    let mut cfg = ClusterConfig {
        without_prover: vec![3],
        ..verified_cluster(3, Duration::from_secs(20))
    };
    cfg.hub.partial_grace = Duration::from_secs(3);
    let c = Cluster::start("vt-no-prover", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    c.submit(&e, with_proofs(build_ballots(&e.keys, &votes).await))
        .await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let mut partials: Vec<u8> = r.partials.iter().map(|p| p.index).collect();
    partials.sort_unstable();
    assert_eq!(partials, vec![1, 2]);
    assert!(r.abstains.is_empty(), "no abstain either: {r:?}");
    // Warden 3 acked the freeze but published nothing.
    assert_eq!(warden_rows(&c, 3, "freeze_ack"), 1);
    assert_eq!(warden_rows(&c, 3, "tally_output"), 0);
    c.assert_verified(&e, &[4]).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_split_freeze_releases_nothing() {
    let c = Cluster::start("vt-split", attacked_cluster(FreezeAttack::Split)).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    // Voter 4's package fails at wardens 1 and 2: excluded with every report, kept without
    // report 2, which is the freeze warden 1 gets.
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &votes).await;
    ballots.push(build_corrupt_ballot(&e.keys, 4, vec![1], vec![1, 2]).await);
    c.submit(&e, with_proofs(ballots)).await;
    c.close(&e).await;

    wait_until("three freeze acks", Duration::from_secs(60), || async {
        (1..=3)
            .all(|i| warden_rows(&c, i, "freeze_ack") == 1)
            .then_some(())
    })
    .await;
    let acked = |i: usize| -> Freeze {
        let b: Vec<u8> = c
            .warden_db(i)
            .query_row("SELECT freeze FROM freeze_ack", [], |r| r.get(0))
            .unwrap();
        decode(&b).unwrap()
    };
    assert_ne!(acked(1), acked(2), "warden 1 acked the other freeze");
    assert_eq!(acked(2), acked(3));

    // The warden that acked one freeze refuses the other.
    let stored = c.client().freeze(&e.id).await.unwrap().request.unwrap();
    assert_eq!(stored.freeze(), acked(2));
    match c
        .inject_push(
            1,
            HubToWarden::FreezeRequest {
                request: stored.clone(),
            },
        )
        .await
    {
        Some(WardenToHub::Error { code, .. }) => {
            assert_eq!(code, ErrorCode::ConflictingTallyInput)
        }
        other => panic!("expected ConflictingTallyInput, got {other:?}"),
    }
    // A certificate completed with an ack moved to index 1 does not verify: no sum.
    let acks: Vec<FreezeAck> = hub_db(&c)
        .prepare("SELECT ack FROM freeze_acks ORDER BY idx")
        .unwrap()
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|b| decode(&b.unwrap()).unwrap())
        .collect();
    assert_eq!(
        acks.iter().map(|a| a.index).collect::<Vec<_>>(),
        vec![2, 3],
        "the hub stored only the acks over its own freeze"
    );
    let forged = FreezeCertificate {
        freeze: stored.freeze(),
        acks: vec![
            FreezeAck {
                index: 1,
                ..acks[0].clone()
            },
            acks[0].clone(),
            acks[1].clone(),
        ],
    };
    match c
        .inject_push(
            2,
            HubToWarden::FreezeCertificate {
                certificate: forged,
            },
        )
        .await
    {
        Some(WardenToHub::Error { code, .. }) => assert_eq!(code, ErrorCode::BadRequest),
        other => panic!("expected BadRequest, got {other:?}"),
    }

    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Failed(FailReason::TallyTimeout));
    assert!(r.partials.is_empty() && r.abstains.is_empty(), "{r:?}");
    assert!(
        c.client()
            .freeze(&e.id)
            .await
            .unwrap()
            .certificate
            .is_none()
    );
    for i in 1..=3 {
        assert_eq!(
            warden_rows(&c, i, "tally_output"),
            0,
            "warden {i} published"
        );
    }
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_resurrected_package_gets_no_freeze_ack() {
    let c = Cluster::start("vt-resurrect", attacked_cluster(FreezeAttack::Resurrect)).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    // Voter 3 votes, then votes again with a package wardens 1 and 2 cannot open: its last
    // package is excluded and the earlier one must stay uncounted.
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    c.submit(&e, with_proofs(build_ballots(&e.keys, &votes).await))
        .await;
    let again = build_corrupt_ballot(&e.keys, 3, vec![1], vec![1, 2]).await;
    c.submit(&e, with_proofs(vec![again])).await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Failed(FailReason::TallyTimeout));
    assert!(r.partials.is_empty() && r.abstains.is_empty(), "{r:?}");
    for i in 1..=3 {
        assert_eq!(warden_rows(&c, i, "exclusion_report"), 1);
        assert_eq!(warden_rows(&c, i, "freeze_ack"), 0, "warden {i} acked");
        assert_eq!(
            warden_rows(&c, i, "tally_output"),
            0,
            "warden {i} published"
        );
    }
    c.shutdown().await;
}
