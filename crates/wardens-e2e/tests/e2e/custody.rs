//! AC-E7 (corrupted ciphertext excluded, later revote counts) and AC-E10 (offline certificate
//! verification and its negative cases).
use std::time::Duration;

use wardens_crypto::os_rng;
use wardens_hub::HubTimeouts;
use wardens_node::hooks::NodeHooks;
use wardens_protocol::batch::{CustodyAck, CustodyCertificate, batch_digest};
use wardens_protocol::error::CustodyError;
use wardens_protocol::state::ElectionState;
use wardens_sdk::{VerifyError, verify_certificate_offline};

use crate::harness::*;

fn timeouts() -> HubTimeouts {
    HubTimeouts {
        ack_timeout: Duration::from_secs(20),
        ceremony_timeout: Duration::from_secs(30),
        report_timeout: Duration::from_secs(10),
        tally_deadline: Duration::from_secs(120),
        partial_grace: Duration::from_millis(300),
        tick: Duration::from_millis(200),
        auth_timeout: Duration::from_secs(60),
        ready_deadline: Duration::from_secs(60),
        transfer_idle: Duration::from_secs(60),
        transfer_deadline: Duration::from_secs(900),
        quarantine_timeout: Duration::from_secs(120),
        nack_grace: Duration::from_millis(300),
        reconnect_grace: Duration::from_secs(2),
        progress_stall: Duration::from_secs(60),
        offer_backoff: Duration::from_millis(500),
        offer_backoff_max: Duration::from_secs(5),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e07_corrupted_ct_excluded_revote_counts() {
    // Warden 2 acks without opening (as if offline at the admission), so the bad packages are
    // logged and its proven complaints exclude them at the freeze.
    let mut hooks = vec![NodeHooks::default(); 3];
    hooks[1].skip_custody_open = true;
    let c = Cluster::start(
        "e07",
        ClusterConfig {
            node_hooks: hooks,
            ..ClusterConfig::new(3, timeouts())
        },
    )
    .await;
    let voters: Vec<u32> = (0..12).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    // Voters 10 and 11 vote 1 with a ciphertext corrupted toward warden 2; voter 11 later
    // revotes 1 validly, voter 10 does not.
    let honest: Vec<Vote> = (0..10).map(|n| (n, vec![u64::from(n % 2)])).collect();
    let mut b1 = build_ballots(&e.keys, &honest).await;
    let bad10 = build_corrupt_ballot(&e.keys, 10, vec![1], vec![2]).await;
    let bad11 = build_corrupt_ballot(&e.keys, 11, vec![1], vec![2]).await;
    let bad = [digest_of(&bad10.package), digest_of(&bad11.package)];
    b1.push(bad10);
    b1.push(bad11);
    c.submit(&e, b1).await;
    let revote = build_ballots(&e.keys, &[(11, vec![1])]).await;
    let revote_digest = digest_of(&revote[0].package);
    c.submit(&e, revote).await;
    c.close(&e).await;

    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    // Only a voter's last package needs excluding: voter 11's revote supersedes its bad one.
    let ex = c.client().exclusions(&e.id).await.unwrap();
    assert_eq!(ex.set.as_ref().unwrap().excluded, [bad[0]]);
    assert!(!ex.set.unwrap().excluded.contains(&revote_digest));
    let mut all = honest.clone();
    all.push((11, vec![1]));
    let expected = expected_tally(1, &all, &[]);
    assert_eq!(
        expected,
        vec![6],
        "5 honest ones, voter 11's revote, nothing from voter 10"
    );
    assert_eq!(r.result.unwrap().tally, expected);
    let out = c.assert_verified(&e, &expected).await;
    assert_eq!(out.excluded, 1);
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e10_certificate_offline_verification() {
    let c = Cluster::start("e10", ClusterConfig::new(3, timeouts())).await;
    let voters: Vec<u32> = (0..20).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    let votes: Vec<Vote> = voters.iter().map(|n| (*n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    // As the log holds and serves them: the public form.
    let packages: Vec<Vec<u8>> = (ballots[..10].iter())
        .map(|b| wardens_protocol::package::public_form(&e.params, &b.package).unwrap())
        .collect();
    let resp = c.submit(&e, ballots[..10].to_vec()).await;
    let cert = resp.certificate;
    let log = c.client().log(&e.id).await.unwrap().entries;
    let (p, t) = (&e.params, c.trusted());
    let custody = |r: Result<(), VerifyError>| match r {
        Err(VerifyError::Custody(e)) => e,
        other => panic!("expected a custody error, got {other:?}"),
    };

    // Valid: verifies offline against the packages and the log.
    verify_certificate_offline(p, &t, &cert, &packages, &log).unwrap();

    // Tampered package.
    let mut tampered = packages.clone();
    tampered[3][200] ^= 1;
    assert_eq!(
        custody(verify_certificate_offline(p, &t, &cert, &tampered, &log)),
        CustodyError::DigestMismatch
    );

    // Forged ack: claims the position of one signer, signed with another warden's key.
    let mut forged = cert.clone();
    let victim = forged.acks[1].clone();
    let other = if victim.index == 1 { 2 } else { 1 };
    forged.acks[1] = CustodyAck::create(
        e.id,
        victim.batch_no,
        victim.prev_head,
        victim.d_b,
        victim.k,
        victim.index,
        c.warden_key(other),
        &mut os_rng(),
    )
    .unwrap();
    assert!(matches!(
        custody(verify_certificate_offline(p, &t, &forged, &packages, &log)),
        CustodyError::Signature(_)
    ));

    // Duplicated signer: q = 2 acks, but from one committee position.
    let mut dup = cert.clone();
    dup.acks = vec![cert.acks[0].clone(), cert.acks[0].clone()];
    assert_eq!(
        custody(verify_certificate_offline(p, &t, &dup, &packages, &log)),
        CustodyError::InsufficientQuorum { got: 1, quorum: 2 }
    );

    // A certificate with q valid committee acks over real packages, for a (batch_no, D_b) the
    // log does not hold.
    let other_packages: Vec<Vec<u8>> = ballots[10..].iter().map(|b| b.package.clone()).collect();
    let digests: Vec<_> = other_packages.iter().map(|p| digest_of(p)).collect();
    let d_b = batch_digest(&e.id, &digests);
    let (n, prev) = (1u32, resp.log_head);
    let acks = [1u8, 2]
        .iter()
        .map(|i| {
            CustodyAck::create(
                e.id,
                n,
                prev,
                d_b,
                10,
                *i,
                c.warden_key(usize::from(*i)),
                &mut os_rng(),
            )
            .unwrap()
        })
        .collect();
    let unlogged = CustodyCertificate {
        election_id: e.id,
        batch_no: n,
        prev_head: prev,
        d_b,
        k: 10,
        acks,
    };
    let public: Vec<Vec<u8>> = (other_packages.iter())
        .map(|x| wardens_protocol::package::public_form(p, x).unwrap())
        .collect();
    unlogged.verify_with_packages(p, &t, &public).unwrap();
    assert_eq!(
        custody(verify_certificate_offline(p, &t, &unlogged, &public, &log)),
        CustodyError::CertNotInLog(1)
    );
    // The genuine certificate of batch 0 presented for a different position is not in the log
    // either (its acks bind batch_no, so moving it breaks them).
    let mut moved = cert.clone();
    moved.batch_no = 1;
    assert!(verify_certificate_offline(p, &t, &moved, &packages, &log).is_err());
    c.shutdown().await;
}
