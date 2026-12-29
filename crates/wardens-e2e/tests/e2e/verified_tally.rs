//! Verified tally (SPEC.md "Verified tally"): proven complaints, the Ready quorum and the quorum
//! freeze certificate, aggregate openings checked by the hub and by `verify_verified_election`,
//! the voter's receipt check, and chunked transfer of large ballot proofs.
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use wardens_ballot::testing::DigestBoundProof;
use wardens_ballot::validator::PolicyValidator;
use wardens_hub::hooks::{FreezeAttack, HubCrashPoint, HubHooks};
use wardens_node::hooks::NodeHooks;
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{Freeze, FreezeAck, FreezeCertificate, counted_set_digest};
use wardens_protocol::package::{HEADER_LEN, header_cast_at};
use wardens_protocol::params::FLAG_ALLOW_THETA_ONE;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{Consistency, LoggedPackage};
use wardens_protocol::wire::{AdmissionError, ErrorCode, HubToWarden, WardenToHub, decode};
use wardens_sdk::{
    HubClient, NotCounted, ReceiptError, SdkError, VerifyError, fetch_verified_election_data,
    verify_ballot_counted, verify_ballot_counted_light, verify_ballot_counted_online,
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
    db.busy_timeout(sc(Duration::from_secs(10))).unwrap();
    db
}

/// A cluster whose hub plays `attack` and fails the election after a short tally deadline. The
/// wardens' reconciliation is slowed down so only the hub's pushes reach them.
fn attacked_cluster(attack: FreezeAttack) -> ClusterConfig {
    let mut cfg = ClusterConfig {
        freeze_attack: Some(attack),
        ..verified_cluster(3, Duration::from_secs(20))
    };
    cfg.hub.tally_deadline = sc(Duration::from_secs(20));
    cfg.node.reconcile_interval = sc(Duration::from_secs(600));
    cfg
}

/// Every logged package, in log order, from the hub's batches.
pub async fn logged(c: &Cluster, e: &Election) -> Vec<(LoggedPackage, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in c.client().log(&e.id).await.unwrap().entries {
        let b = c
            .client()
            .batch_packages(&e.id, entry.batch_no)
            .await
            .unwrap();
        for (pos, p) in b.envelopes.into_iter().map(|e| e.package).enumerate() {
            let lp = LoggedPackage {
                batch_no: entry.batch_no,
                position: pos as u32,
                voter_id: p[33..65].try_into().unwrap(),
                digest: wardens_protocol::package::pkg_digest(&p),
                cast_at: header_cast_at(&p).unwrap(),
            };
            out.push((lp, p));
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_tally_and_voter_receipts() {
    let c = Cluster::start("vt-happy", verified_cluster(3, Duration::from_secs(20))).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    // Batch 0: voters 0-4 vote 1; voter 5's package fails at wardens 1 and 2, which NACK it
    // at custody and prove it: rejected during voting, never logged. Batch 1: voter 0 votes 0,
    // superseding its first package.
    let first: Vec<Vote> = (0..5).map(|n| (n, vec![1])).collect();
    let mut b0 = build_ballots(&e.keys, &first).await;
    let rejected = build_corrupt_ballot(&e.keys, 5, vec![1], vec![1, 2]).await;
    b0.push(rejected);
    let b0 = b0;
    let r0 = c.submit(&e, b0.clone()).await;
    assert_eq!(r0.quarantined, vec![digest_of(&b0[5].package)]);
    assert_eq!(
        r0.certificate.k, 5,
        "the honest packages are logged at once"
    );
    let status = wait_until("voter 5 rejected", sc(Duration::from_secs(30)), || async {
        match c
            .client()
            .package_status(&e.id, &digest_of(&b0[5].package))
            .await
            .ok()?
        {
            s @ wardens_protocol::wire::PackageStatus::Rejected { .. } => Some(s),
            _ => None,
        }
    })
    .await;
    let wardens_protocol::wire::PackageStatus::Rejected { index, proof } = status else {
        unreachable!()
    };
    assert!(index == 1 || index == 2, "{index}");
    wardens_sdk::verify_rejection(
        &e.keys,
        &b0[5].package,
        index,
        &proof,
        c.complaint_verifier().as_ref(),
    )
    .expect("the rejection is checkable");
    let b1 = build_ballots(&e.keys, &[(0, vec![0])]).await;
    c.submit(&e, b1.clone()).await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    // SPEC.md "Retention": every check below, ballot proofs and both receipt checks included,
    // reads the purged hub.
    c.wait_purged(&e.id).await;
    let expected = vec![4];
    assert_eq!(
        r.result.unwrap().tally,
        expected,
        "voters 1-4 count; 0 votes 0, 5 is out"
    );
    let out = c.assert_verified(&e, &expected).await;
    let consistency = match r.partials.len() {
        2 => Consistency::NoCrossCheck,
        3 => Consistency::Consistent,
        n => panic!("{n} partials"),
    };
    assert_eq!(out.consistency, consistency);

    let f = c.client().freeze(&e.id).await.unwrap();
    let cert = f.certificate.expect("freeze certificate");
    assert_eq!(cert.acks.len(), 3);
    assert_eq!(c.freeze_request(&e.id).await.unwrap().freeze(), cert.freeze);
    for i in 1..=3 {
        assert_eq!(warden_rows(&c, i, "freeze_ack"), 1);
    }

    let data = fetch_verified_election_data(&c.client(), &e.id, true)
        .await
        .unwrap();
    let trusted = c.trusted();
    let cv = c.complaint_verifier();
    let check = |d: &wardens_sdk::VerifiedElectionData, receipt: &[u8]| {
        verify_ballot_counted(
            &trusted,
            &e.params,
            &digest_of(receipt),
            d,
            cv.as_ref(),
            None,
        )
    };
    let counted = check(&data, &b0[1].package).expect("voter 1 is counted");
    assert_eq!((counted.batch_no, counted.position), (0, 1));
    let online = verify_ballot_counted_online(
        &c.client(),
        &e.id,
        &trusted,
        &e.params,
        &digest_of(&b0[1].package),
        cv.as_ref(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(online, Ok(counted.clone()));
    assert_eq!(counted.tally, expected);

    // The light check agrees with the full one on every receipt, and downloads less.
    let fresh = || HubClient::new(&c.hub_url(), Duration::from_secs(30)).unwrap();
    let light = |receipt: [u8; 32]| {
        let (client, trusted) = (fresh(), trusted.clone());
        let (id, params) = (e.id, e.params.clone());
        async move {
            let r = verify_ballot_counted_light(&client, &id, &trusted, &params, &receipt)
                .await
                .unwrap();
            (r, client.bytes_received())
        }
    };
    let (mine, light_bytes) = light(digest_of(&b0[1].package)).await;
    let mine = mine.expect("voter 1 is counted, light");
    assert_eq!(
        (mine.tally.clone(), mine.consistency),
        (expected.clone(), consistency)
    );
    assert_eq!(mine.counted, 5, "voters 0 to 4");
    assert_eq!(
        light(digest_of(&b1[0].package)).await.0.unwrap().tally,
        expected
    );
    for out in [b0[0].package.clone(), b0[5].package.clone(), vec![0x55; 8]] {
        assert_eq!(
            light(digest_of(&out)).await.0,
            Err(ReceiptError::NotCounted(NotCounted::NotInCountedSet))
        );
    }
    let full = fresh();
    verify_ballot_counted_online(
        &full,
        &e.id,
        &trusted,
        &e.params,
        &digest_of(&b0[1].package),
        cv.as_ref(),
        None,
    )
    .await
    .unwrap()
    .unwrap();
    eprintln!(
        "receipt check download, 6 ballots: light {light_bytes} B, full {} B",
        full.bytes_received()
    );
    assert!(light_bytes < full.bytes_received());
    assert_eq!(check(&data, &b1[0].package).unwrap().voter_id, voter_vid(0));
    assert_eq!(
        check(&data, &b0[0].package),
        Err(ReceiptError::NotCounted(NotCounted::Superseded))
    );
    assert_eq!(
        check(&data, &b0[5].package),
        Err(ReceiptError::NotFound),
        "rejected at admission, never logged"
    );
    assert_eq!(
        verify_ballot_counted(&trusted, &e.params, &[0x55; 32], &data, cv.as_ref(), None),
        Err(ReceiptError::NotFound)
    );
    // Nothing is left to exclude at the close: no Ready lists a package.
    let req = data.evidence.request.as_ref().unwrap();
    assert!(req.set.excluded.is_empty());
    assert!(req.readys.iter().all(|r| r.unopenable.is_empty()));

    // A mirror serving one altered package byte is caught before any receipt answer.
    let mut tampered = data.clone();
    tampered.data.batches[0][2].package[HEADER_LEN] ^= 1;
    assert_eq!(
        check(&tampered, &b0[1].package),
        Err(ReceiptError::Verify(VerifyError::BatchDataMismatch(0)))
    );
    // A certificate short of one ack proves nothing.
    let mut short = data.clone();
    short.evidence.certificate.as_mut().unwrap().acks.pop();
    assert!(matches!(
        check(&short, &b0[1].package),
        Err(ReceiptError::Verify(VerifyError::Tally(_)))
    ));
    // A published aggregate altered after signing proves nothing.
    let mut altered = data.clone();
    altered.data.result.partials[0].randomness[0] ^= 1;
    assert!(matches!(
        check(&altered, &b0[1].package),
        Err(ReceiptError::Verify(VerifyError::Tally(_)))
    ));
    // The params are pinned: the same data under other flags is refused.
    let mut other = e.params.clone();
    other.flags ^= FLAG_ALLOW_THETA_ONE;
    assert_eq!(
        verify_ballot_counted(
            &trusted,
            &other,
            &digest_of(&b0[1].package),
            &data,
            cv.as_ref(),
            None
        ),
        Err(ReceiptError::Verify(VerifyError::ParamsMismatch))
    );
    // The client audits every ballot proof itself instead of trusting the wardens' checks.
    let auditor = DigestBoundProof::new();
    auditor.register(&e.policy).unwrap();
    let audit = |d: &wardens_sdk::VerifiedElectionData| {
        wardens_sdk::verify_verified_election_data(d, &e.id, &trusted, cv.as_ref(), Some(&auditor))
    };
    assert_eq!(audit(&data).unwrap().tally, expected);
    let receipt = digest_of(&b0[1].package);
    let audited = verify_ballot_counted(
        &trusted,
        &e.params,
        &receipt,
        &data,
        cv.as_ref(),
        Some(&auditor),
    );
    assert_eq!(audited.unwrap().tally, expected);
    let mut bad_proof = data.clone();
    bad_proof.data.batches[0][1].validity_proof = Some(vec![0; 32]);
    assert!(matches!(
        audit(&bad_proof),
        Err(VerifyError::BallotProof { batch_no: 0, .. })
    ));
    let mut no_proofs = data.clone();
    no_proofs.data.batches[0][1].validity_proof = None;
    // Proofs are bound by the freeze's body hashes: a stripped proof no longer matches its body.
    assert!(matches!(
        audit(&no_proofs),
        Err(VerifyError::BadBody { .. } | VerifyError::BodyMissing { .. })
    ));
    // Every logged ballot's voter signature is checked, with or without a validator.
    let mut forged = data.clone();
    forged.data.batches[0][1].voter_sig = data.data.batches[0][2].voter_sig.clone();
    assert!(matches!(
        check(&forged, &b0[1].package),
        Err(ReceiptError::Verify(VerifyError::Ineligible {
            batch_no: 0,
            position: 1,
            ..
        }))
    ));
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_lying_wardens_are_rejected() {
    // nu = 5, theta = 3. Warden 1 shifts S[0] of its aggregate and warden 2 shifts R[0]; both
    // sign. Warden 5 is down for the freeze (wardens 1-4 make the quorum of four) until the hub
    // has recorded both rejections, so the third valid aggregate is the last to arrive.
    let cfg = ClusterConfig {
        node_hooks: vec![
            NodeHooks {
                tamper_partial: true,
                ..NodeHooks::default()
            },
            NodeHooks {
                tamper_partial_r: true,
                ..NodeHooks::default()
            },
        ],
        // The refused partials are read after Finished (SPEC.md "Retention").
        hold_purge: true,
        ..verified_cluster(5, Duration::from_secs(20))
    };
    let mut c = Cluster::start("vt-lying", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4, 5], 3, 4).await;
    let votes: Vec<Vote> = (0..6).map(|n| (n, vec![u64::from(n % 2)])).collect();
    c.submit(&e, build_ballots(&e.keys, &votes).await).await;
    c.kill_warden(5).await;
    c.wait_until_disconnected(&[5]).await;
    c.close(&e).await;
    let hub = c.hub_db_path();
    wait_until(
        "both lying partials rejected",
        sc(Duration::from_secs(60)),
        || async { (hub_count(&hub, "SELECT COUNT(*) FROM rejected_partials") == 2).then_some(()) },
    )
    .await;
    assert_eq!(
        c.client().election(&e.id).await.unwrap().state,
        ElectionState::Tallying,
        "no aggregate is valid yet"
    );
    c.restart_warden(5).await;

    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let mut partials: Vec<u8> = r.partials.iter().map(|p| p.index).collect();
    partials.sort_unstable();
    assert_eq!(
        partials,
        vec![3, 4, 5],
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
    assert!(
        rejected
            .iter()
            .all(|(_, why)| why.contains("does not open")),
        "{rejected:?}"
    );
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_sixteen_wardens_theta_nine_weighted_with_revotes() {
    // nu = 16, theta = 9, quorum 12: ballot proofs bind each voter's census weight, three voters
    // revote, and the verifier accepts the aggregates of every published partial.
    let c = Cluster::start("vt-sixteen", verified_cluster(16, Duration::from_secs(60))).await;
    let committee: Vec<usize> = (1..=16).collect();
    let spec = c.spec(&committee, 9, 12, 4, 600);
    let weight = |n: u32| u64::from(n % 3) + 1;
    let census: Vec<(u32, u64)> = (0..10).map(|n| (n, weight(n))).collect();
    let e = c.create_weighted(spec, &census).await;
    let vote = |n: u32, round: u32| -> Vec<u64> {
        (0..4u32)
            .map(|f| u64::from((n + f * 2 + round * 3) % 6))
            .collect()
    };
    let mut votes: Vec<Vote> = (0..10).map(|n| (n, vote(n, 0))).collect();
    votes.extend([1, 4, 8].map(|n| (n, vote(n, 1))));
    // Each fake proof binds the package and the census weight.
    let ballots = build_weighted_ballots(&e.keys, &votes, &census).await;
    for chunk in ballots.chunks(5) {
        c.submit(&e, chunk.to_vec()).await;
    }
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(180))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let expected = expected_tally(4, &votes, &[]);
    assert_eq!(r.result.as_ref().unwrap().tally, expected);
    assert_ne!(
        expected,
        expected_tally(4, &votes[..10], &[]),
        "revotes count"
    );
    assert!(r.partials.len() >= 9, "{r:?}");
    let out = c.assert_verified(&e, &expected).await;
    assert!(out.partials >= 9);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_split_freeze_releases_nothing() {
    // nu = 4, theta = 2, quorum 3. Voter 4's package fails at warden 1, voter 5's at warden 4.
    // The hub sends wardens 1 and 2 a freeze without warden 4's Ready (voter 5 counts) and
    // wardens 3 and 4 one without warden 1's (voter 4 counts). Both are valid; each gets 2 acks.
    let mut cfg = attacked_cluster(FreezeAttack::Split);
    cfg.n_wardens = 4;
    // The bad packages must be logged (as for wardens offline at their admission).
    let skip = NodeHooks {
        skip_custody_open: true,
        ..NodeHooks::default()
    };
    cfg.node_hooks = vec![
        skip.clone(),
        NodeHooks::default(),
        NodeHooks::default(),
        skip,
    ];
    let c = Cluster::start("vt-split", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 3).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &votes).await;
    ballots.push(build_corrupt_ballot(&e.keys, 4, vec![1], vec![1]).await);
    ballots.push(build_corrupt_ballot(&e.keys, 5, vec![1], vec![4]).await);
    c.submit(&e, ballots).await;
    c.close(&e).await;

    wait_until("four freeze acks", sc(Duration::from_secs(60)), || async {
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

    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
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
    let drop = if index <= e.params.nu / 2 {
        e.params.nu
    } else {
        1
    };
    request_without(c, e, drop).await
}

/// The stored freeze request without warden `drop`'s Ready: its `X`, counted set and sums
/// recomputed, so it is a valid request of another freeze when that Ready listed a package.
pub async fn request_without(
    c: &Cluster,
    e: &Election,
    drop: u8,
) -> wardens_protocol::freeze::FreezeRequest {
    let mut req = c.stored_freeze_request(&e.id).unwrap();
    req.readys.retain(|r| r.index != drop);
    req.set = wardens_protocol::tally::ExclusionSet::from_digests(
        e.id,
        req.manifest.manifest_head,
        req.readys.iter().flat_map(|r| r.digests().copied()),
    );
    let log: Vec<LoggedPackage> = logged(c, e).await.iter().map(|(p, _)| *p).collect();
    let counted = wardens_protocol::tally::counted_set(&e.params, &log, &req.set.as_set()).unwrap();
    counting(c, e, req, &counted).await
}

/// `req` claiming `counted` as its counted set: its digest, commitment sums and proofs root all
/// recomputed over those packages, so only a check against the log and `X` can refuse it.
pub async fn counting(
    c: &Cluster,
    e: &Election,
    mut req: wardens_protocol::freeze::FreezeRequest,
    counted: &[LoggedPackage],
) -> wardens_protocol::freeze::FreezeRequest {
    let logged = logged(c, e).await;
    req.counted_set_digest = counted_set_digest(&e.id, counted);
    let mut sums = wardens_protocol::tally::CommitmentSums::new(&e.params);
    for (_, bytes) in logged.iter().filter(|(p, _)| counted.contains(p)) {
        let pkg = wardens_protocol::package::parse_package(&e.params, bytes).unwrap();
        sums.add(&pkg).unwrap();
    }
    req.sums_digest = sums.digest(&e.id);
    // The proofs root binds the counted packages' body hashes, read from the hub's database.
    let hub_db = rusqlite::Connection::open(c.hub_db_path()).unwrap();
    let mut hashes = std::collections::BTreeMap::new();
    for entry in c.client().log(&e.id).await.unwrap().entries {
        let hs = wardens_hub::store::batch_body_hashes(&hub_db, &e.id, entry.batch_no).unwrap();
        for (pos, h) in (0u32..).zip(hs) {
            hashes.insert((entry.batch_no, pos), h);
        }
    }
    let pairs = counted
        .iter()
        .map(|p| (p.digest, hashes[&(p.batch_no, p.position)]));
    req.proofs_root = wardens_protocol::proofs::ProofsTree::new(pairs).root();
    req
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_resurrected_package_gets_no_freeze_ack() {
    let mut cfg = attacked_cluster(FreezeAttack::Resurrect);
    // The bad re-vote must be logged (as for wardens offline at its admission).
    let skip = NodeHooks {
        skip_custody_open: true,
        ..NodeHooks::default()
    };
    cfg.node_hooks = vec![skip.clone(), skip];
    let c = Cluster::start("vt-resurrect", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    // Voter 3 votes, then votes again with a package wardens 1 and 2 cannot open: its last
    // package is excluded and the earlier one must stay uncounted.
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    c.submit(&e, build_ballots(&e.keys, &votes).await).await;
    let again = build_corrupt_ballot(&e.keys, 3, vec![1], vec![1, 2]).await;
    c.submit(&e, vec![again]).await;
    c.close(&e).await;

    // The request the hub sends, rebuilt here: the stored `X`, a counted set that counts voter
    // 3's earlier package. Every warden refuses it, so the outcome below is not a timeout race.
    let stored = wait_until("stored freeze", sc(Duration::from_secs(60)), || async {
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
    // Its sums and proofs root are those of the set it claims, as the hub's own attack sends
    // them: the refusal comes from the counted set alone.
    let attacked = counting(&c, &e, stored.clone(), &resurrected).await;
    assert_ne!(attacked.counted_set_digest, stored.counted_set_digest);
    assert_ne!(attacked.proofs_root, stored.proofs_root);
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

    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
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
async fn verified_bad_packages_are_rejected_at_admission() {
    // nu = 5, theta = 3. Voters 6-9 send bad ciphertexts to different warden sets (gate audit
    // H1's disjoint sets among them). Each targeted warden NACKs at custody, the honest
    // packages of the same batch are logged at once, each bad one is rejected by a complaint
    // during voting, and the close needs no complaint at all.
    let c = Cluster::start("vt-two-bad", verified_cluster(5, Duration::from_secs(20))).await;
    let e = verified_election(&c, &[1, 2, 3, 4, 5], 3, 3).await;
    let votes: Vec<Vote> = (0..6).map(|n| (n, vec![1])).collect();
    let honest = build_ballots(&e.keys, &votes).await;
    let mut bad = Vec::new();
    for (v, at) in [
        (6, vec![1, 2]),
        (7, vec![3, 4]),
        (8, vec![5]),
        (9, vec![1, 2, 3, 4, 5]),
    ] {
        bad.push(build_corrupt_ballot(&e.keys, v, vec![1], at).await);
    }
    let bad = bad;
    let mut ballots = honest.clone();
    ballots.extend(bad.clone());
    let r = c.submit(&e, ballots).await;
    assert_eq!(
        r.certificate.k, 6,
        "the honest packages are logged without delay"
    );
    let mut held = r.quarantined.clone();
    held.sort();
    let mut want: Vec<_> = bad.iter().map(|b| digest_of(&b.package)).collect();
    want.sort();
    assert_eq!(held, want);
    for b in &bad {
        let d = digest_of(&b.package);
        wait_until(
            "rejected during voting",
            sc(Duration::from_secs(30)),
            || async {
                matches!(
                    c.client().package_status(&e.id, &d).await.ok()?,
                    wardens_protocol::wire::PackageStatus::Rejected { .. }
                )
                .then_some(())
            },
        )
        .await;
    }
    // Rejected for good: submitting one again is refused as a duplicate.
    match c.try_submit(&e, vec![bad[0].clone()]).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::BatchRejected, "{a:?}"),
        other => panic!("expected BatchRejected, got {other:?}"),
    }
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(90))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(
        r.result.as_ref().unwrap().tally,
        vec![6],
        "the six honest votes"
    );
    assert!(r.abstains.is_empty(), "{r:?}");
    let req = c.freeze_request(&e.id).await.unwrap();
    assert!(req.set.excluded.is_empty());
    assert!(
        req.readys.iter().all(|r| r.unopenable.is_empty()),
        "no complaint at the close"
    );
    c.assert_verified(&e, &[6]).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_lying_nack_is_readmitted_after_the_quarantine_timeout() {
    // nu = 4, theta = 2, q = 3. Warden 1 NACKs the first package of every offer, which opens:
    // voter 0's package is held, its "complaint" fails at the hub (warden 1 is refused from
    // then on), and after quarantine_timeout the package is offered again and logged with
    // the acks of wardens 2-4. It counts.
    let mut cfg = verified_cluster(4, Duration::from_secs(20));
    cfg.hub.quarantine_timeout = sc(Duration::from_secs(3));
    cfg.node_hooks = vec![NodeHooks {
        nack_openable: true,
        ..NodeHooks::default()
    }];
    let c = Cluster::start("vt-lying-nack", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 3).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    let d0 = digest_of(&ballots[0].package);
    let r = c.submit(&e, ballots).await;
    assert_eq!(r.quarantined, vec![d0]);
    wait_until(
        "voter 0 logged after the timeout",
        sc(Duration::from_secs(30)),
        || async {
            matches!(
                c.client().package_status(&e.id, &d0).await.ok()?,
                wardens_protocol::wire::PackageStatus::Logged { .. }
            )
            .then_some(())
        },
    )
    .await;
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![4], "voter 0 counts");
    c.assert_verified(&e, &[4]).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_held_packages_are_readmitted_before_the_close() {
    // As above, but the close comes before quarantine_timeout: the close waits until the held
    // honest package is offered again and logged, so the lying NACK costs it only a delay.
    let mut cfg = verified_cluster(4, Duration::from_secs(20));
    cfg.hub.quarantine_timeout = sc(Duration::from_secs(5));
    cfg.node_hooks = vec![NodeHooks {
        nack_openable: true,
        ..NodeHooks::default()
    }];
    let c = Cluster::start("vt-readmit-close", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 3).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    let d0 = digest_of(&ballots[0].package);
    assert_eq!(c.submit(&e, ballots).await.quarantined, vec![d0]);
    assert_eq!(c.close(&e).await, ElectionState::Ready, "the close waits");
    c.wait_state(
        &e.id,
        |s| s != ElectionState::Ready,
        sc(Duration::from_secs(60)),
    )
    .await;
    assert!(matches!(
        c.client().package_status(&e.id, &d0).await.unwrap(),
        wardens_protocol::wire::PackageStatus::Logged { .. }
    ));
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![4], "voter 0 counts");
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_package_bad_for_an_offline_warden_is_excluded_by_its_catch_up_complaint() {
    // nu = 3, theta = 2, q = 2. Warden 3 is down when voter 4's package, bad only for it, is
    // logged with the acks of wardens 1 and 2. Back, warden 3 catches up, proves the complaint
    // and uploads it during voting; at the freeze its Ready excludes the package and the other
    // wardens check that one complaint.
    let mut c = Cluster::start("vt-residual", verified_cluster(3, Duration::from_secs(20))).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 2).await;
    c.kill_warden(3).await;
    c.wait_until_disconnected(&[3]).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &votes).await;
    let bad = vec![build_corrupt_ballot(&e.keys, 4, vec![1], vec![3]).await];
    ballots.extend(bad.clone());
    let r = c.submit(&e, ballots).await;
    assert!(r.quarantined.is_empty(), "wardens 1 and 2 open it");
    let d = digest_of(&bad[0].package);
    c.restart_warden(3).await;
    let hub = c.hub_db_path();
    wait_until(
        "the complaint uploaded during voting",
        sc(Duration::from_secs(60)),
        || async {
            (hub_count(&hub, "SELECT COUNT(*) FROM complaints WHERE idx = 3") == 1).then_some(())
        },
    )
    .await;
    assert_eq!(
        c.client().election(&e.id).await.unwrap().state,
        ElectionState::Ready
    );
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![4]);
    // SPEC.md "Retention": the audit below reads the purged hub, the excluded package's
    // complaint included.
    c.wait_hub_purged(&e.id).await;
    let req = c.freeze_request(&e.id).await.unwrap();
    assert_eq!(req.set.excluded, vec![d]);
    c.assert_verified(&e, &[4]).await;
    let data = fetch_verified_election_data(&c.client(), &e.id, false)
        .await
        .unwrap();
    // The fetch holds the complaint proof and vouches for nothing: with a checker that refuses
    // every complaint the exclusion is unproven, on fetched data and on fetch-and-verify alike.
    assert!(!data.evidence.complaints.is_empty());
    assert!(matches!(
        verify_ballot_counted(&c.trusted(), &e.params, &d, &data, &RefuseComplaints, None,),
        Err(ReceiptError::Verify(VerifyError::Tally(
            TallyError::BadComplaint { .. }
        )))
    ));
    assert!(matches!(
        wardens_sdk::verify_verified_election(
            &c.client(),
            &e.id,
            &c.trusted(),
            &RefuseComplaints,
            None,
        )
        .await,
        Err(SdkError::Verify(VerifyError::Tally(
            TallyError::BadComplaint { .. }
        )))
    ));
    // The streaming receipt check gives the same answers.
    for (checker, excluded) in [
        (c.complaint_verifier(), true),
        (
            Arc::new(RefuseComplaints) as Arc<dyn wardens_protocol::complaint::ComplaintVerifier>,
            false,
        ),
    ] {
        let r = verify_ballot_counted_online(
            &c.client(),
            &e.id,
            &c.trusted(),
            &e.params,
            &d,
            checker.as_ref(),
            None,
        )
        .await
        .unwrap();
        if excluded {
            assert_eq!(r, Err(ReceiptError::NotCounted(NotCounted::Excluded)));
        } else {
            assert!(matches!(
                r,
                Err(ReceiptError::Verify(VerifyError::Tally(
                    TallyError::BadComplaint { .. }
                )))
            ));
        }
    }
    assert_eq!(
        verify_ballot_counted(
            &c.trusted(),
            &e.params,
            &d,
            &data,
            c.complaint_verifier().as_ref(),
            None,
        ),
        Err(ReceiptError::NotCounted(NotCounted::Excluded))
    );
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_false_complaint_invalidates_only_its_ready() {
    // nu = 4, quorum 3. Warden 1 lies: its Ready also lists voter 0's package, which opens. The
    // hub refuses that Ready and freezes from wardens 2-4 after report_timeout; voter 0 counts.
    let mut cfg = verified_cluster(4, Duration::from_secs(20));
    cfg.hub.report_timeout = sc(Duration::from_secs(3));
    cfg.node_hooks = vec![NodeHooks {
        list_openable: true,
        ..NodeHooks::default()
    }];
    let c = Cluster::start("vt-false-complaint", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 3).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    c.submit(&e, ballots.clone()).await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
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
    // back, cannot open voter 5's share, so it does not ack and sums nothing; the election
    // finishes on the other wardens, possibly before its abstain arrives.
    let mut cfg = verified_cluster(4, Duration::from_secs(20));
    cfg.hub.report_timeout = sc(Duration::from_secs(3));
    let mut c = Cluster::start("vt-down", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 3).await;
    let votes: Vec<Vote> = (0..5).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &votes).await;
    ballots.extend(vec![
        build_corrupt_ballot(&e.keys, 5, vec![1], vec![4]).await,
    ]);
    // Down before the submission: nobody NACKs voter 5, so it is logged.
    c.kill_warden(4).await;
    c.wait_until_disconnected(&[4]).await;
    c.submit(&e, ballots).await;
    c.close(&e).await;

    let hub = c.hub_db_path();
    wait_until(
        "freeze certificate",
        sc(Duration::from_secs(60)),
        || async {
            (hub_count(
                &hub,
                "SELECT COUNT(*) FROM freezes WHERE certificate IS NOT NULL",
            ) == 1)
                .then_some(())
        },
    )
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
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(120))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![6], "voter 5 counts");
    assert!(r.partials.iter().all(|p| p.index != 4), "{r:?}");
    assert!(r.abstains.iter().all(|a| a.index == 4), "{r:?}");
    assert_eq!(warden_rows(&c, 4, "freeze_ack"), 0, "warden 4 never acked");
    c.assert_verified(&e, &[6]).await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_six_hundred_complaints_still_finish() {
    // Gate audit 2 H1: 600 voters send a bad ciphertext to warden 1. Warden 1 NACKs each at
    // custody, proves them from quarantine and uploads each proof on its own; the hub rejects
    // all 600 during voting, so the close carries none.
    // The rejected packages' complaints are counted after Finished (SPEC.md "Retention").
    let cfg = ClusterConfig {
        hold_purge: true,
        ..verified_cluster(3, Duration::from_secs(60))
    };
    let c = Cluster::start("vt-many", cfg).await;
    let spec = c.spec(&[1, 2, 3], 2, 3, 1, 600);
    let census: Vec<u32> = (0..610).collect();
    let e = c.create(spec, &census).await;
    let honest: Vec<Vote> = (600..610).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &honest).await;
    for n in 0..600 {
        ballots.push(build_corrupt_ballot(&e.keys, n, vec![1], vec![1]).await);
    }
    let ballots = ballots;
    for chunk in ballots.chunks(305) {
        // A batch of only bad packages is refused whole: every one is held in quarantine.
        match c.try_submit(&e, chunk.to_vec()).await {
            Ok(r) => assert_eq!(r.certificate.k, 10, "{} held", r.quarantined.len()),
            Err(SdkError::Api(a)) => assert!(
                a.batch_errors
                    .iter()
                    .all(|(_, x)| *x == wardens_protocol::wire::AdmissionError::Quarantined),
                "{a:?}"
            ),
            Err(other) => panic!("{other:?}"),
        }
    }
    let hub = c.hub_db_path();
    wait_until(
        "600 rejected during voting",
        sc(Duration::from_secs(180)),
        || async {
            (hub_count(
                &hub,
                "SELECT COUNT(*) FROM quarantine WHERE state = 'rejected'",
            ) == 600)
                .then_some(())
        },
    )
    .await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(240))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![10]);
    let req = c.freeze_request(&e.id).await.unwrap();
    assert!(req.set.excluded.is_empty(), "nothing left for the close");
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
    cfg.hub.report_timeout = sc(Duration::from_secs(2));
    let slow: Arc<dyn wardens_protocol::complaint::ComplaintProver> =
        Arc::new(SlowComplaintProver(sc(Duration::from_secs(6))));
    cfg.complaint_provers = vec![(1, slow.clone()), (2, slow)];
    // Wardens 1 and 2 ack without opening (as if offline at the admission), so the package is
    // logged and complained about at the close.
    cfg.node_hooks = (1..=7)
        .map(|i| NodeHooks {
            withhold_freeze_ack: i == 7,
            skip_custody_open: i <= 2,
            ..NodeHooks::default()
        })
        .collect();
    let c = Cluster::start("vt-slow-wardens", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4, 5, 6, 7], 3, 5).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &votes).await;
    ballots.extend(vec![
        build_corrupt_ballot(&e.keys, 4, vec![1], vec![1, 2]).await,
    ]);
    c.submit(&e, ballots).await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(90))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![4]);
    // SPEC.md "Retention": the audit below reads the purged hub, with one excluded package.
    c.wait_hub_purged(&e.id).await;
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
    // No ballot at all, and one whose only ballot warden 1 cannot open.
    let none = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let bad = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let ballot = build_corrupt_ballot(&bad.keys, 0, vec![1], vec![1]).await;
    // Held in quarantine, so the batch logs nothing.
    match c.try_submit(&bad, vec![ballot]).await {
        Err(SdkError::Api(a)) => assert_eq!(
            a.batch_errors,
            vec![(0, wardens_protocol::wire::AdmissionError::Quarantined)]
        ),
        other => panic!("expected a quarantined batch, got {other:?}"),
    }
    for e in [&none, &bad] {
        c.close(e).await;
    }
    for e in [&none, &bad] {
        let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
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
    // The custody offer carries three ballot proofs just under the proof cap: together they
    // exceed one WebSocket message and travel in chunks.
    let mut cfg = verified_cluster(3, Duration::from_secs(60));
    cfg.hub_validator = Some(special(ProofCheck::Prefix));
    cfg.node_validator = Some(special(ProofCheck::Prefix));
    let c = Cluster::start("vt-chunks", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &votes).await;
    let big = wardens_protocol::wire::MAX_PROOF_BYTES - (64 << 10);
    assert!(3 * big > wardens_protocol::wire::CHUNK_BYTES);
    for b in &mut ballots[..3] {
        b.validity_proof.as_mut().unwrap().resize(big, 0);
    }
    let r = c.submit(&e, ballots).await;
    assert_eq!(
        r.certificate.acks.len(),
        3,
        "every warden got the chunked offer"
    );
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(120))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![4]);
    // The auditor reads the padded proofs as the hub and the wardens did.
    let auditor = special(ProofCheck::Prefix);
    let out = c.verify_with(&e, auditor.as_ref()).await.expect("verify");
    assert_eq!(out.tally, [4]);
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
    c.submit(&e, build_ballots(&e.keys, &votes).await).await;
    // Every offer carrying the revote carries the replay too: the hub isolates the revote and
    // refuses it once it fails alone (SPEC.md "Ingest queue").
    let revote = build_ballots(&e.keys, &[(0, vec![0])]).await;
    match c.try_submit(&e, revote).await {
        Err(SdkError::Api(a)) => assert_eq!(
            a.batch_errors,
            vec![(0, AdmissionError::CustodyRefused)],
            "{a:?}"
        ),
        other => panic!("expected CustodyRefused, got {other:?}"),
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
async fn verified_retry_after_a_partial_quarantine_is_resolved_by_package_status() {
    // A sequencer that lost the answer to a batch with a held package sends it again: every
    // position is a duplicate, and the SDK resolves it by `GET /packages` into the committed
    // certificate with the held package left out, instead of surfacing DuplicatePackage.
    let mut cfg = verified_cluster(4, Duration::from_secs(20));
    cfg.hub.quarantine_timeout = sc(Duration::from_secs(600));
    cfg.node_hooks = vec![NodeHooks {
        nack_openable: true,
        ..NodeHooks::default()
    }];
    let c = Cluster::start("vt-retry-settled", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 3).await;
    let votes: Vec<Vote> = (0..3).map(|n| (n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    let d0 = digest_of(&ballots[0].package);
    let first = c.submit(&e, ballots.clone()).await;
    assert_eq!(first.quarantined, vec![d0]);
    let again = c.try_submit(&e, ballots).await.expect("resolved");
    assert_eq!(again.certificate, first.certificate);
    assert_eq!(again.quarantined, vec![d0]);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_partial_duplicate_retry_sends_the_rest_once() {
    // A batch holding one package already held in quarantine and one new package: the held
    // position is a duplicate; the SDK checks it with `GET /packages`, leaves it out and sends
    // the new package once more.
    let mut cfg = verified_cluster(4, Duration::from_secs(20));
    cfg.hub.quarantine_timeout = sc(Duration::from_secs(600));
    cfg.node_hooks = vec![NodeHooks {
        nack_openable: true,
        ..NodeHooks::default()
    }];
    let c = Cluster::start("vt-retry-partial", cfg).await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 3).await;
    let votes: Vec<Vote> = (0..3).map(|n| (n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    let d0 = digest_of(&ballots[0].package);
    let first = c.submit(&e, ballots[..2].to_vec()).await;
    assert_eq!(first.quarantined, vec![d0]);
    let r = c
        .try_submit(&e, vec![ballots[0].clone(), ballots[2].clone()])
        .await
        .expect("the rest is sent once more");
    assert_eq!(r.certificate.k, 1);
    assert_eq!(r.quarantined, vec![d0]);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_retry_of_a_logged_and_a_new_package_verifies_the_logged_one() {
    let c = Cluster::start(
        "vt-retry-logged",
        verified_cluster(4, Duration::from_secs(20)),
    )
    .await;
    let e = verified_election(&c, &[1, 2, 3, 4], 2, 3).await;
    let votes: Vec<Vote> = (0..2).map(|n| (n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    let d0 = digest_of(&ballots[0].package);
    c.submit(&e, ballots[..1].to_vec()).await;
    let r = c
        .try_submit(&e, ballots)
        .await
        .expect("the new one is sent");
    assert_eq!(r.certificate.k, 1);
    // The logged one is found logged, at its place in batch 0, and certified.
    assert!(
        matches!(&r.fates[0], wardens_sdk::Fate::Logged { batch_no: 0, .. }),
        "{:?} ({d0:?})",
        r.fates
    );
    c.shutdown().await;
}

/// Proving slots in use at one warden, over all its elections, weighted as its budget weighs
/// them.
#[derive(Clone, Default)]
struct Meter {
    now: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    jobs: Arc<AtomicUsize>,
}

impl Meter {
    fn run<T>(&self, weight: usize, f: impl FnOnce() -> T) -> T {
        let now = self.now.fetch_add(weight, Ordering::SeqCst) + weight;
        self.peak.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(sc(Duration::from_millis(300)));
        let out = f();
        self.now.fetch_sub(weight, Ordering::SeqCst);
        self.jobs.fetch_add(1, Ordering::SeqCst);
        out
    }
}

const BUDGET_SLOTS: usize = 2;

struct MeteredComplaints(Meter);

impl wardens_protocol::complaint::ComplaintProver for MeteredComplaints {
    fn prove(
        &self,
        params: &wardens_protocol::params::ElectionParams,
        index: u8,
        seed: &wardens_crypto::KemSeed,
        ek: &[u8],
        ct: &wardens_crypto::Ciphertext,
        ctx: &wardens_protocol::Digest,
    ) -> Result<
        (wardens_protocol::complaint::ComplaintClaim, Vec<u8>),
        wardens_protocol::complaint::ComplaintError,
    > {
        self.0.run(1, || {
            wardens_protocol::complaint_testing::TagComplaintProver
                .prove(params, index, seed, ek, ct, ctx)
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_elections_share_one_proving_budget() {
    // Warden 1 proves complaints for three elections at once on a budget of two slots: across
    // elections it never takes more, and every election finishes.
    let meter = Meter::default();
    let mut cfg = verified_cluster(3, Duration::from_secs(20));
    cfg.proving_slots = Some(BUDGET_SLOTS);
    cfg.complaint_provers = vec![(1, Arc::new(MeteredComplaints(meter.clone())))];
    let c = Cluster::start("vt-budget", cfg).await;
    let mut elections = Vec::new();
    for _ in 0..3 {
        elections.push(verified_election(&c, &[1, 2, 3], 2, 3).await);
    }
    // Per election: two good packages and two that warden 1 cannot open, so it NACKs and
    // proves them during voting.
    futures_util::future::join_all(elections.iter().map(|e| async {
        let mut ballots = build_ballots(&e.keys, &[(0, vec![1]), (1, vec![1])]).await;
        for v in [2, 3] {
            ballots.push(build_corrupt_ballot(&e.keys, v, vec![1], vec![1]).await);
        }
        c.submit(e, ballots).await
    }))
    .await;
    futures_util::future::join_all(elections.iter().map(|e| c.close(e))).await;
    for e in &elections {
        let r = c.wait_terminal(&e.id, sc(Duration::from_secs(90))).await;
        assert_eq!(r.state, ElectionState::Finished, "{r:?}");
        assert_eq!(r.result.as_ref().unwrap().tally, vec![2]);
    }
    let (jobs, peak) = (
        meter.jobs.load(Ordering::SeqCst),
        meter.peak.load(Ordering::SeqCst),
    );
    assert_eq!(jobs, 3 * 2, "one complaint per unopenable package");
    assert_eq!(peak, BUDGET_SLOTS);
}

/// A complaint checker that refuses every proof.
struct RefuseComplaints;

impl wardens_protocol::complaint::ComplaintVerifier for RefuseComplaints {
    fn verify(
        &self,
        _: &wardens_protocol::params::ElectionParams,
        _: u8,
        _: &[u8],
        _: &wardens_crypto::Ciphertext,
        _: &wardens_protocol::Digest,
        _: &wardens_protocol::complaint::ComplaintClaim,
        _: &[u8],
    ) -> Result<(), wardens_protocol::complaint::ComplaintError> {
        Err(wardens_protocol::complaint::ComplaintError::Prover(
            "refused".into(),
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_quorum_stored_before_the_deadline_finishes_after_it() {
    // The hub stores the theta-th valid partial before tally_deadline and crashes before it
    // finishes; it is back only after the deadline, and that quorum, not the timeout, decides.
    let mut cfg = verified_cluster(3, Duration::from_secs(20));
    let deadline = sc(Duration::from_secs(6));
    cfg.hub.tally_deadline = deadline;
    cfg.hub_hooks = HubHooks {
        crash_at: Some(HubCrashPoint::AfterThetaValidPartial),
    };
    let mut c = Cluster::start("vt-deadline", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let votes: Vec<Vote> = (0..3).map(|n| (n, vec![1])).collect();
    c.submit(&e, build_ballots(&e.keys, &votes).await).await;
    c.close(&e).await;
    c.wait_hub_crashed(sc(Duration::from_secs(60))).await;
    c.kill_hub().await;
    let (closing_at, reached): (i64, i64) = hub_db(&c)
        .query_row(
            "SELECT closing_at, theta_reached_at FROM elections WHERE election_id = ?1",
            [e.id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let deadline_ms = closing_at + i64::try_from(deadline.as_millis()).unwrap();
    assert!(
        reached < deadline_ms,
        "the quorum is stored before the deadline"
    );
    let now_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let wait = deadline_ms + 500 - now_ms;
    if wait > 0 {
        tokio::time::sleep(Duration::from_millis(wait as u64)).await;
    }
    c.restart_hub().await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![3]);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_election_finishes_on_the_theta_th_valid_aggregate_without_a_tick() {
    // With no tick in the test's lifetime, only the accepted aggregate itself can finish it.
    let mut cfg = verified_cluster(3, Duration::from_secs(20));
    cfg.hub.tick = Duration::from_secs(3600);
    let c = Cluster::start("vt-no-tick", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let votes: Vec<Vote> = (0..3).map(|n| (n, vec![1])).collect();
    c.submit(&e, build_ballots(&e.keys, &votes).await).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(30))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![3]);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_freeze_completes_while_anonymous_readers_hold_the_answer_budget() {
    // H1: readers that never finish reading keep the public complaint and Ready budget full
    // from before the close to the end. The members' fetch tokens take rooms of their own, so
    // the wardens still fetch warden 3's complaint, ack the freeze and sum.
    let mut cfg = verified_cluster(3, Duration::from_secs(20));
    cfg.hub.tally_deadline = Duration::from_secs(45);
    let mut c = Cluster::start("vt-answer-budget", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 2).await;
    c.kill_warden(3).await;
    c.wait_until_disconnected(&[3]).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &votes).await;
    let bad = build_corrupt_ballot(&e.keys, 4, vec![1], vec![3]).await;
    let path = wardens_protocol::wire::routes::complaint(&e.id, 3, &digest_of(&bad.package));
    ballots.push(bad);
    let r = c.submit(&e, ballots).await;
    assert!(r.quarantined.is_empty(), "wardens 1 and 2 open it");
    c.restart_warden(3).await;
    let hub = c.hub_db_path();
    wait_until(
        "complaint uploaded",
        sc(Duration::from_secs(60)),
        || async {
            (hub_count(&hub, "SELECT COUNT(*) FROM complaints WHERE idx = 3") == 1).then_some(())
        },
    )
    .await;
    let held = c.hub_handle().hold_answer_budget().await;
    assert!(held.is_some());
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(90)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(r.result.as_ref().unwrap().tally, vec![4]);
    // The budget was full all along: an anonymous read of the same complaint is still Busy.
    let anon = reqwest::get(format!("{}{path}", c.hub_url()))
        .await
        .unwrap();
    assert_eq!(anon.status().as_u16(), 503);
    drop(held);
    c.shutdown().await;
}
