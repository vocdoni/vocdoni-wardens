//! Verified tally (README "Verified tally"): proven complaints, the Ready quorum and the quorum
//! freeze certificate, proven partial sums checked by the hub and by
//! `verify_verified_election`, the voter's receipt check, and chunked transfer of large proofs.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use wardens_hub::hooks::FreezeAttack;
use wardens_node::hooks::NodeHooks;
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{Freeze, FreezeAck, FreezeCertificate, counted_set_digest};
use wardens_protocol::package::{HEADER_LEN, pkg_digest};
use wardens_protocol::params::FLAG_ALLOW_THETA_ONE;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{Consistency, LoggedPackage};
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
    cfg.hub.tally_deadline = Duration::from_secs(20);
    cfg.node.reconcile_interval = Duration::from_secs(600);
    cfg
}

/// Every logged package, in log order, from the hub's batches.
async fn logged(c: &Cluster, e: &Election) -> Vec<(LoggedPackage, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in c.client().log(&e.id).await.unwrap().entries {
        let b = c
            .client()
            .batch_packages(&e.id, entry.batch_no)
            .await
            .unwrap();
        for (pos, p) in b.packages.into_iter().enumerate() {
            let lp = LoggedPackage {
                batch_no: entry.batch_no,
                position: pos as u32,
                voter_id: p[33..65].try_into().unwrap(),
                digest: pkg_digest(&p),
            };
            out.push((lp, p));
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_tally_and_voter_receipts() {
    // All three proven sums must land before the result, which is then `Consistent`. The hub
    // waits a grace period after theta sums and nothing observable orders the third, so this
    // test keeps a long grace.
    let mut cfg = verified_cluster(3, Duration::from_secs(20));
    cfg.hub.partial_grace = Duration::from_secs(5);
    let c = Cluster::start("vt-happy", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    // Batch 0: voters 0-4 vote 1; voter 5's package fails at wardens 1 and 2, which prove it:
    // excluded. Batch 1: voter 0 votes 0, superseding its first package.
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
    assert_eq!(c.freeze_request(&e.id).await.unwrap().freeze(), cert.freeze);
    for i in 1..=3 {
        assert_eq!(warden_rows(&c, i, "freeze_ack"), 1);
    }
    match wardens_sdk::verify_election(&c.client(), &e.id, &c.trusted()).await {
        Err(SdkError::Verify(VerifyError::TallyVerifierRequired)) => {}
        other => panic!("expected TallyVerifierRequired, got {other:?}"),
    }

    let data =
        fetch_verified_election_data(&c.client(), &e.id, true, c.complaint_verifier().as_ref())
            .await
            .unwrap();
    let trusted = c.trusted();
    let cv = c.complaint_verifier();
    let check = |d: &wardens_sdk::VerifiedElectionData, receipt: &[u8]| {
        verify_ballot_counted(
            &trusted,
            &e.params,
            &pkg_digest(receipt),
            d,
            &WitnessTallyVerifier,
            cv.as_ref(),
            None,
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
            &WitnessTallyVerifier,
            cv.as_ref(),
            None
        ),
        Err(ReceiptError::NotFound)
    );
    // The exclusion rests on the complaints: the two wardens' Ready lists and valid proofs.
    let req = data.evidence.request.as_ref().unwrap();
    let excluded_digest = pkg_digest(&b0[5].package);
    assert_eq!(req.set.excluded, vec![excluded_digest]);
    // One complaint per excluded package was fetched, checked and dropped.
    assert_eq!(data.evidence.checked_complaints.len(), 1);
    assert!(data.evidence.complaints.is_empty());
    // Without it, a held proof that does not verify proves nothing.
    let mut forged = data.clone();
    let (i, d, _) = *forged.evidence.checked_complaints.iter().next().unwrap();
    forged.evidence.checked_complaints.clear();
    forged.evidence.complaints.insert((i, d), vec![0; 32]);
    assert!(matches!(
        check(&forged, &b0[1].package),
        Err(ReceiptError::Verify(VerifyError::Tally(
            TallyError::BadComplaint { .. }
        )))
    ));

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
            &WitnessTallyVerifier,
            cv.as_ref(),
            None
        ),
        Err(ReceiptError::Verify(VerifyError::ParamsMismatch))
    );
    // The client audits every ballot proof itself instead of trusting the wardens' checks.
    let audit = |d: &wardens_sdk::VerifiedElectionData| {
        wardens_sdk::verify_verified_election_data(
            d,
            &trusted,
            &WitnessTallyVerifier,
            cv.as_ref(),
            Some(&DigestProofValidator),
        )
    };
    assert_eq!(audit(&data).unwrap().tally, expected);
    let receipt = pkg_digest(&b0[1].package);
    let audited = verify_ballot_counted(
        &trusted,
        &e.params,
        &receipt,
        &data,
        &WitnessTallyVerifier,
        cv.as_ref(),
        Some(&DigestProofValidator),
    );
    assert_eq!(audited.unwrap().tally, expected);
    let mut bad_proof = data.clone();
    bad_proof.evidence.ballot_proofs.as_mut().unwrap()[0][1] = vec![0; 32];
    assert!(matches!(
        audit(&bad_proof),
        Err(VerifyError::BallotProof { batch_no: 0, .. })
    ));
    let mut no_proofs = data.clone();
    no_proofs.evidence.ballot_proofs = None;
    assert_eq!(audit(&no_proofs), Err(VerifyError::MissingBallotProofs));
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_lying_wardens_are_rejected() {
    // Warden 1 signs a wrong sum with a proof over it; warden 2's prover returns garbage. The
    // honest wardens 3 and 4 prove only once the hub has recorded both rejections.
    let hub = hub_db_path_of("vt-lying");
    let gate = move || hub_count(&hub, "SELECT COUNT(*) FROM rejected_partials") >= 2;
    let gated: Arc<GatedProver> = Arc::new(GatedProver::new(gate));
    let cfg = ClusterConfig {
        node_hooks: vec![NodeHooks {
            tamper_partial: true,
            ..NodeHooks::default()
        }],
        provers: vec![
            (2, Arc::new(GarbageTallyProver)),
            (3, gated.clone()),
            (4, gated),
        ],
        ..verified_cluster(4, Duration::from_secs(20))
    };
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
    // Only wardens 1 and 2 can sum, so the result waits for both: no grace is needed.
    let cfg = ClusterConfig {
        without_prover: vec![3],
        ..verified_cluster(3, Duration::from_secs(20))
    };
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
    // nu = 4, theta = 2, quorum 3. Voter 4's package fails at warden 1, voter 5's at warden 4.
    // The hub sends wardens 1 and 2 a freeze without warden 4's Ready (voter 5 counts) and
    // wardens 3 and 4 one without warden 1's (voter 4 counts). Both are valid; each gets 2 acks.
    let mut cfg = attacked_cluster(FreezeAttack::Split);
    cfg.n_wardens = 4;
    let c = Cluster::start("vt-split", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 3).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &votes).await;
    ballots.push(build_corrupt_ballot(&e.keys, 4, vec![1], vec![1]).await);
    ballots.push(build_corrupt_ballot(&e.keys, 5, vec![1], vec![4]).await);
    c.submit(&e, with_proofs(ballots)).await;
    c.close(&e).await;

    wait_until("four freeze acks", Duration::from_secs(60), || async {
        (1..=4)
            .all(|i| warden_rows(&c, i, "freeze_ack") == 1)
            .then_some(())
    })
    .await;
    let acked = |i: usize| -> (Freeze, FreezeAck) {
        let (f, m): (Vec<u8>, Vec<u8>) = c
            .warden_db(i)
            .query_row("SELECT freeze, message FROM freeze_ack", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        let WardenToHub::FreezeAck(ack) = decode(&m).unwrap() else {
            panic!("stored ack");
        };
        (decode(&f).unwrap(), ack)
    };
    let (fa, fb) = (acked(1).0, acked(3).0);
    assert_ne!(fa, fb, "two freezes");
    assert_eq!(acked(2).0, fa);
    assert_eq!(acked(4).0, fb);

    // Each freeze holds 2 acks; a third would need a warden that acked the other one, which
    // refuses: an honest warden acks once.
    match c
        .inject_push(
            3,
            HubToWarden::FreezeRequest {
                request: attacked_request(&c, &e, 1).await,
            },
        )
        .await
    {
        Some(WardenToHub::Error { code, .. }) => {
            assert_eq!(code, ErrorCode::ConflictingTallyInput)
        }
        other => panic!("expected ConflictingTallyInput, got {other:?}"),
    }
    let params = &e.params;
    let trusted = c.trusted();
    let cert = |freeze: &Freeze, acks: Vec<FreezeAck>| {
        FreezeCertificate {
            freeze: freeze.clone(),
            acks,
        }
        .verify(params, &trusted)
    };
    assert!(cert(&fa, vec![acked(1).1, acked(2).1]).is_err(), "2 acks");
    assert!(
        cert(&fa, vec![acked(1).1, acked(2).1, acked(3).1]).is_err(),
        "an ack over the other freeze"
    );
    // An ack moved to another index does not verify either: no sum.
    let moved = FreezeAck {
        index: 3,
        ..acked(1).1
    };
    let forged = FreezeCertificate {
        freeze: fa.clone(),
        acks: vec![acked(1).1, acked(2).1, moved],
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
    for i in 1..=4 {
        assert_eq!(
            warden_rows(&c, i, "tally_output"),
            0,
            "warden {i} published"
        );
    }
    c.shutdown().await;
}

/// The freeze request the split attack sends to committee index `index`, rebuilt here.
async fn attacked_request(
    c: &Cluster,
    e: &Election,
    index: u8,
) -> wardens_protocol::freeze::FreezeRequest {
    let mut req = c.stored_freeze_request(&e.id).unwrap();
    let drop = if index <= e.params.nu / 2 {
        e.params.nu
    } else {
        1
    };
    req.readys.retain(|r| r.index != drop);
    req.set = wardens_protocol::tally::ExclusionSet::from_digests(
        e.id,
        req.manifest.manifest_head,
        req.readys.iter().flat_map(|r| r.digests().copied()),
    );
    let log: Vec<LoggedPackage> = logged(c, e).await.into_iter().map(|(p, _)| p).collect();
    let counted = wardens_protocol::tally::select_counted(&log, &req.set.as_set());
    req.counted_set_digest = counted_set_digest(&e.id, &counted);
    req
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

    // The request the hub sends, rebuilt here: the stored `X`, a counted set that counts voter
    // 3's earlier package. Every warden refuses it, so the outcome below is not a timeout race.
    let stored = wait_until("stored freeze", Duration::from_secs(60), || async {
        c.stored_freeze_request(&e.id)
    })
    .await;
    let x = stored.set.as_set();
    let mut last = std::collections::BTreeMap::new();
    for (p, _) in logged(&c, &e).await {
        if !x.contains(&p.digest) {
            last.insert(p.voter_id, p);
        }
    }
    let mut resurrected: Vec<LoggedPackage> = last.into_values().collect();
    resurrected.sort_by_key(|p| (p.batch_no, p.position));
    let mut attacked = stored.clone();
    attacked.counted_set_digest = counted_set_digest(&e.id, &resurrected);
    assert_ne!(attacked.counted_set_digest, stored.counted_set_digest);
    for i in 1..=3 {
        match c
            .inject_push(
                i,
                HubToWarden::FreezeRequest {
                    request: attacked.clone(),
                },
            )
            .await
        {
            Some(WardenToHub::Error { code, detail }) => {
                assert_eq!(code, ErrorCode::BadRequest, "{detail}");
                assert!(detail.contains("counted set"), "{detail}");
            }
            other => panic!("warden {i}: expected BadRequest, got {other:?}"),
        }
    }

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_two_bad_voters_only_exclude_themselves() {
    // Gate audit H1: nu = 5, theta = 3. Voter 6 sends bad ciphertexts to wardens 1 and 2,
    // voter 7 to wardens 3 and 4: disjoint sets of nu - theta. Each targeted warden proves its
    // complaint, both packages are excluded, and every warden sums the rest.
    let c = Cluster::start("vt-two-bad", verified_cluster(5, Duration::from_secs(20))).await;
    let e = verified_election(&c, &[1, 2, 3, 4, 5], 3, 3).await;
    let votes: Vec<Vote> = (0..6).map(|n| (n, vec![1])).collect();
    let honest = with_proofs(build_ballots(&e.keys, &votes).await);
    let a = build_corrupt_ballot(&e.keys, 6, vec![1], vec![1, 2]).await;
    let b = build_corrupt_ballot(&e.keys, 7, vec![1], vec![3, 4]).await;
    let (da, db) = (pkg_digest(&a.package), pkg_digest(&b.package));
    let mut ballots = honest.clone();
    ballots.extend(with_proofs(vec![a.clone(), b.clone()]));
    c.submit(&e, ballots).await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(90)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(
        r.result.as_ref().unwrap().tally,
        vec![6],
        "the six honest votes"
    );
    assert!(r.abstains.is_empty(), "{r:?}");
    let req = c.freeze_request(&e.id).await.unwrap();
    let mut x = vec![da, db];
    x.sort();
    assert_eq!(req.set.excluded, x);
    let listed = |i: u8| {
        req.readys
            .iter()
            .find(|r| r.index == i)
            .map(|r| r.digests().copied().collect::<Vec<_>>())
            .unwrap()
    };
    assert_eq!((listed(1), listed(2)), (vec![da], vec![da]));
    assert_eq!((listed(3), listed(4)), (vec![db], vec![db]));
    assert!(listed(5).is_empty());
    c.assert_verified(&e, &[6]).await;

    let data =
        fetch_verified_election_data(&c.client(), &e.id, false, c.complaint_verifier().as_ref())
            .await
            .unwrap();
    let cv = c.complaint_verifier();
    let check = |receipt: &[u8]| {
        verify_ballot_counted(
            &c.trusted(),
            &e.params,
            &pkg_digest(receipt),
            &data,
            &WitnessTallyVerifier,
            cv.as_ref(),
            None,
        )
    };
    for bad in [&a, &b] {
        assert_eq!(
            check(&bad.package),
            Err(ReceiptError::NotCounted(NotCounted::Excluded))
        );
    }
    for h in &honest {
        assert_eq!(check(&h.package).unwrap().tally, vec![6]);
    }
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_false_complaint_invalidates_only_its_ready() {
    // nu = 4, quorum 3. Warden 1 lies: its Ready also lists voter 0's package, which opens. The
    // hub refuses that Ready and freezes from wardens 2-4 after report_timeout; voter 0 counts.
    let mut cfg = verified_cluster(4, Duration::from_secs(20));
    cfg.hub.report_timeout = Duration::from_secs(3);
    cfg.node_hooks = vec![NodeHooks {
        list_openable: true,
        ..NodeHooks::default()
    }];
    let c = Cluster::start("vt-false-complaint", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 3).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let ballots = with_proofs(build_ballots(&e.keys, &votes).await);
    c.submit(&e, ballots.clone()).await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(
        r.result.as_ref().unwrap().tally,
        vec![4],
        "voter 0 is counted"
    );
    let req = c.freeze_request(&e.id).await.unwrap();
    assert_eq!(
        req.readys.iter().map(|r| r.index).collect::<Vec<_>>(),
        vec![2, 3, 4]
    );
    assert!(req.set.excluded.is_empty());
    // Its Ready is stored but never completes: the false complaint was refused.
    assert_eq!(
        hub_count(
            &c.hub_db_path(),
            "SELECT COUNT(*) FROM readys WHERE idx = 1 AND (complete = 1 OR frozen = 1)"
        ),
        0,
        "the lying Ready never counts"
    );
    assert_eq!(
        hub_count(
            &c.hub_db_path(),
            "SELECT COUNT(*) FROM complaints WHERE idx = 1"
        ),
        0,
        "its false complaint is not stored"
    );
    // The liar can open every counted package, so it acked and summed like the others.
    assert_eq!(warden_rows(&c, 1, "freeze_ack"), 1);
    c.assert_verified(&e, &[4]).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_one_warden_down_at_close_still_finishes() {
    // nu = 4, quorum 3: warden 4 is down at the close, and voter 5's package fails at warden 4
    // only. Wardens 1-3 make the freeze (voter 5 counts) and its certificate. Warden 4 comes
    // back, cannot open voter 5's share, so it does not ack; it checks the certified freeze and
    // abstains under it. The others prove only once that abstain is in.
    let hub = hub_db_path_of("vt-down");
    let gate = move || hub_count(&hub, "SELECT COUNT(*) FROM abstains WHERE idx = 4") >= 1;
    let gated: Arc<GatedProver> = Arc::new(GatedProver::new(gate));
    let mut cfg = verified_cluster(4, Duration::from_secs(20));
    cfg.hub.report_timeout = Duration::from_secs(3);
    cfg.provers = vec![(1, gated.clone()), (2, gated.clone()), (3, gated)];
    let mut c = Cluster::start("vt-down", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 3).await;
    let votes: Vec<Vote> = (0..5).map(|n| (n, vec![1])).collect();
    let mut ballots = with_proofs(build_ballots(&e.keys, &votes).await);
    ballots.extend(with_proofs(vec![
        build_corrupt_ballot(&e.keys, 5, vec![1], vec![4]).await,
    ]));
    c.submit(&e, ballots).await;
    c.kill_warden(4).await;
    c.wait_until_disconnected(&[4]).await;
    c.close(&e).await;

    let hub = c.hub_db_path();
    wait_until("freeze certificate", Duration::from_secs(60), || async {
        (hub_count(
            &hub,
            "SELECT COUNT(*) FROM freezes WHERE certificate IS NOT NULL",
        ) == 1)
            .then_some(())
    })
    .await;
    let f = c.client().freeze(&e.id).await.unwrap();
    let mut signers: Vec<u8> = f
        .certificate
        .unwrap()
        .acks
        .iter()
        .map(|a| a.index)
        .collect();
    signers.sort_unstable();
    assert_eq!(signers, vec![1, 2, 3]);
    assert!(
        c.freeze_request(&e.id)
            .await
            .unwrap()
            .set
            .excluded
            .is_empty()
    );

    c.restart_warden(4).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(120)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![6], "voter 5 counts");
    assert_eq!(
        r.abstains.iter().map(|a| a.index).collect::<Vec<_>>(),
        vec![4]
    );
    assert_eq!(warden_rows(&c, 4, "freeze_ack"), 0, "warden 4 never acked");
    assert_eq!(warden_rows(&c, 4, "tally_output"), 1);
    c.assert_verified(&e, &[6]).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_six_hundred_complaints_still_finish() {
    // Gate audit 2 H1: 600 voters send a bad ciphertext to warden 1. Its Ready is signed alone
    // and each of the 600 proofs travels on its own; every warden checks them one at a time.
    let c = Cluster::start("vt-many", verified_cluster(3, Duration::from_secs(60))).await;
    let mut spec = c.spec(&[1, 2, 3], 2, 3, 1, 1, 600);
    spec.verified = true;
    let census: Vec<u32> = (0..610).collect();
    let e = c.create(spec, &census).await;
    let honest: Vec<Vote> = (600..610).map(|n| (n, vec![1])).collect();
    let mut ballots = with_proofs(build_ballots(&e.keys, &honest).await);
    for n in 0..600 {
        ballots.push(build_corrupt_ballot(&e.keys, n, vec![1], vec![1]).await);
    }
    let ballots = with_proofs(ballots);
    for chunk in ballots.chunks(305) {
        c.sequencer()
            .submit_batches(&e.keys, chunk.to_vec(), wardens_sdk::RetryPolicy::default())
            .await
            .expect("submit");
    }
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(240)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![10]);
    let req = c.freeze_request(&e.id).await.unwrap();
    assert_eq!(req.set.excluded.len(), 600);
    assert_eq!(
        hub_count(
            &c.hub_db_path(),
            "SELECT COUNT(*) FROM complaints WHERE idx = 1"
        ),
        600
    );
    c.assert_verified(&e, &[10]).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_slow_wardens_are_waited_for() {
    // Gate audit 2 H3: nu = 7, theta = 3, quorum 5. Voter 4 sends bad ciphertexts to wardens 1
    // and 2, whose proofs outlast report_timeout; warden 7 never acks a freeze. The hub waits
    // for the wardens reporting progress, so their Ready messages are in the freeze, they can
    // ack, and six acks make the certificate. Freezing without them would leave four acks.
    let mut cfg = verified_cluster(8, Duration::from_secs(20));
    cfg.hub.report_timeout = Duration::from_secs(2);
    let slow: Arc<dyn wardens_protocol::complaint::ComplaintProver> =
        Arc::new(SlowComplaintProver(Duration::from_secs(6)));
    cfg.complaint_provers = vec![(1, slow.clone()), (2, slow)];
    cfg.node_hooks = (1..=7)
        .map(|i| NodeHooks {
            withhold_freeze_ack: i == 7,
            ..NodeHooks::default()
        })
        .collect();
    let c = Cluster::start("vt-slow-wardens", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4, 5, 6, 7], 3, 5).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let mut ballots = with_proofs(build_ballots(&e.keys, &votes).await);
    ballots.extend(with_proofs(vec![
        build_corrupt_ballot(&e.keys, 4, vec![1], vec![1, 2]).await,
    ]));
    c.submit(&e, ballots).await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(90)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![4]);
    let req = c.freeze_request(&e.id).await.unwrap();
    assert_eq!(req.readys.len(), 7, "every Ready is in the freeze");
    assert_eq!(req.set.excluded.len(), 1);
    assert_eq!(warden_rows(&c, 7, "freeze_ack"), 0);
    c.assert_verified(&e, &[4]).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_empty_counted_set_finishes_with_zero() {
    let c = Cluster::start("vt-empty", verified_cluster(3, Duration::from_secs(20))).await;
    // No ballot at all, and one whose only ballot warden 1 proves bad.
    let none = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let bad = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let ballot = build_corrupt_ballot(&bad.keys, 0, vec![1], vec![1]).await;
    c.submit(&bad, with_proofs(vec![ballot])).await;
    for e in [&none, &bad] {
        c.close(e).await;
    }
    for e in [&none, &bad] {
        let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
        assert_eq!(r.state, ElectionState::Finished, "{r:?}");
        assert_eq!(r.result.as_ref().unwrap().tally, vec![0]);
        assert!(r.partials.is_empty() && r.abstains.is_empty(), "{r:?}");
        let out = c.assert_verified(e, &[0]).await;
        assert_eq!(out.partials, 0);
    }
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_large_messages_travel_in_chunks() {
    // Warden 1's tally proof is 100 MiB and the custody offer carries two 5 MiB ballot proofs:
    // both exceed one WebSocket message and travel in chunks. Wardens 2 and 3 prove only once
    // warden 1's partial is in, so it is part of the result.
    let hub = hub_db_path_of("vt-chunks");
    let gate = move || hub_count(&hub, "SELECT COUNT(*) FROM partials WHERE idx = 1") >= 1;
    let gated: Arc<GatedProver> = Arc::new(GatedProver::new(gate));
    let mut cfg = verified_cluster(3, Duration::from_secs(60));
    cfg.hub_validator = Some(Arc::new(PrefixProofValidator));
    cfg.node_validator = Some(Arc::new(PrefixProofValidator));
    cfg.hub_tally_verifier = Some(Arc::new(PaddedTallyVerifier));
    cfg.provers = vec![
        (1, Arc::new(PaddedTallyProver(100 << 20))),
        (2, gated.clone()),
        (3, gated),
    ];
    let c = Cluster::start("vt-chunks", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let mut ballots = with_proofs(build_ballots(&e.keys, &votes).await);
    for b in &mut ballots[..2] {
        b.validity_proof.as_mut().unwrap().resize(5 << 20, 0);
    }
    let r = c.submit(&e, ballots).await;
    assert_eq!(
        r.certificate.acks.len(),
        3,
        "every warden got the chunked offer"
    );
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(120)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![4]);
    assert!(r.partials.iter().any(|p| p.index == 1), "{r:?}");
    let proof = c.client().tally_proof(&e.id, 1).await.unwrap().unwrap();
    assert_eq!(proof.len(), (100 << 20) + 16);
    let out = wardens_sdk::verify_verified_election(
        &c.client(),
        &e.id,
        &c.trusted(),
        &PaddedTallyVerifier,
        c.complaint_verifier().as_ref(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(out.tally, vec![4]);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_replayed_package_is_refused_by_the_wardens() {
    // The hub appends voter 0's first package to the batch that carries its re-vote.
    let cfg = ClusterConfig {
        replay_logged: true,
        ..verified_cluster(3, Duration::from_secs(5))
    };
    let c = Cluster::start("vt-replay", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 2).await;
    let votes: Vec<Vote> = (0..3).map(|n| (n, vec![1])).collect();
    c.submit(&e, with_proofs(build_ballots(&e.keys, &votes).await))
        .await;
    let revote = with_proofs(build_ballots(&e.keys, &[(0, vec![0])]).await);
    match c.try_submit(&e, revote).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::InsufficientCustody, "{a:?}"),
        other => panic!("expected InsufficientCustody, got {other:?}"),
    }
    for i in 1..=3 {
        assert_eq!(
            warden_rows(&c, i, "packages"),
            3,
            "warden {i} stored the replay"
        );
        assert!(c.warden_metrics(i).batches_refused >= 1);
    }
    assert_eq!(c.client().log(&e.id).await.unwrap().entries.len(), 1);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_slow_prover_keeps_sessions_serving() {
    // Every prover holds for at least 5 s and until the test opens the gate. Meanwhile the same
    // wardens ack a batch of another election and stay connected.
    let open = Arc::new(AtomicBool::new(false));
    let since = Arc::new(std::sync::OnceLock::<Instant>::new());
    let (o, t) = (open.clone(), since.clone());
    let gate = move || {
        let started = *t.get_or_init(Instant::now);
        o.load(Ordering::SeqCst) && started.elapsed() >= Duration::from_secs(5)
    };
    let slow = Arc::new(GatedProver::new(gate));
    let entered = slow.entered.clone();
    let mut cfg = verified_cluster(3, Duration::from_secs(20));
    cfg.node_prover = Some(slow);
    let c = Cluster::start("vt-slow-prover", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let other = c.create(c.spec(&[1, 2, 3], 2, 3, 1, 1, 600), &[0, 1]).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    c.submit(&e, with_proofs(build_ballots(&e.keys, &votes).await))
        .await;
    c.close(&e).await;

    wait_until("three provers running", Duration::from_secs(60), || async {
        (entered.load(Ordering::SeqCst) >= 3).then_some(())
    })
    .await;
    let r = c
        .try_submit(
            &other,
            with_proofs(build_ballots(&other.keys, &[(0, vec![1])]).await),
        )
        .await
        .expect("a batch of another election commits while every warden proves");
    assert_eq!(r.certificate.acks.len(), 3);
    assert_eq!(
        c.client().election(&e.id).await.unwrap().state,
        ElectionState::Tallying
    );
    c.wait_connected(&[1, 2, 3], Duration::from_secs(5)).await;

    open.store(true, Ordering::SeqCst);
    let r = c.wait_terminal(&e.id, Duration::from_secs(120)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    c.assert_verified(&e, &[4]).await;
    c.shutdown().await;
}
