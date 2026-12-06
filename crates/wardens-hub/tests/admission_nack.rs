//! Admission-time NACKs at the hub, with scripted wardens (nu = 4, q = 3), in epochs (hidden
//! revotes): a NACKed package is held and leaves its batch, a refused hold never
//! times a batch out, more than nu - q NACKs end an offer at once, one NACK per warden and batch
//! acts, nothing depends on other packages of the same voter, a failed re-admission is retried,
//! the close waits for held packages, and a warden whose NACKs go unproven or exceed its cap is
//! ignored.
#![cfg(feature = "test-hooks")]
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::fake_warden::AckTamper;
use common::*;
use wardens_crypto::{Ciphertext, Digest, Fp};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::complaint::{
    ComplaintError, ComplaintVerifier, Ready, ReadyEntry, complaint_digest,
};
use wardens_protocol::package::{BallotEnvelope, Package, pkg_digest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally_proof::{TallyProofError, TallyVerifier};
use wardens_protocol::validator::{BallotValidator, ValidityError};
use wardens_protocol::wire::{
    AdmissionError, ApiError, BatchCommittedResponse, CloseResponse, ErrorCode, FreezeResponse,
    HubToWarden, ManifestResponse, PackageStatus, WardenToHub, decode, encode, routes,
};

/// Any validity proof passes; the fake wardens check none.
struct AnyProof;

impl BallotValidator for AnyProof {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        _: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        Ok(())
    }
}

/// Every complaint holds; no tally proof does (none is sent).
struct Verifiers;

impl ComplaintVerifier for Verifiers {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &Ciphertext,
        _: &Digest,
        _: &Digest,
        _: &[u8],
    ) -> Result<(), ComplaintError> {
        Ok(())
    }
}

impl TallyVerifier for Verifiers {
    fn verify(
        &self,
        _: &wardens_protocol::tally_proof::TallyStatement<'_>,
        _: &[Fp],
        _: &[u8],
    ) -> Result<(), TallyProofError> {
        Err(TallyProofError::Invalid("test".into()))
    }
}

struct Setup {
    c: Cluster,
    org: Org,
    vks: VerifiedKeySet,
}

/// The verifiers and timeouts of every test hub (also after a restart). `per_submission`: each
/// submission ends its epoch at once (test hook), so batches follow submissions one to one.
fn base(cfg: &mut wardens_hub::HubConfig, per_submission: bool) {
    cfg.validator = Some(Arc::new(AnyProof));
    cfg.complaint_verifier = Some(Arc::new(Verifiers));
    cfg.tally_verifier = Some(Arc::new(Verifiers));
    cfg.hooks.epoch_per_submission = per_submission;
    cfg.timeouts.ack_timeout = sc(Duration::from_secs(30));
    // Every warden answers, so the adaptive wait ends early; a slow NACK still counts.
    cfg.timeouts.nack_grace = sc(Duration::from_secs(20));
    // The rest of the shared fast timeouts this file relies on, scaled the same way.
    let t = &mut cfg.timeouts;
    t.ceremony_timeout = sc(t.ceremony_timeout);
    t.reconnect_grace = sc(t.reconnect_grace);
    t.quarantine_timeout = sc(t.quarantine_timeout);
}

impl Setup {
    /// Each submission is its own epoch, and the clock's epochs are an hour long.
    async fn new(name: &str, tweak: impl FnOnce(&mut wardens_hub::HubConfig)) -> Setup {
        Setup::with_epochs(name, 3600, true, tweak).await
    }

    /// One-second clock epochs: held packages are re-admitted without new submissions.
    async fn clocked(name: &str, tweak: impl FnOnce(&mut wardens_hub::HubConfig)) -> Setup {
        Setup::with_epochs(name, 1, false, tweak).await
    }

    async fn with_epochs(
        name: &str,
        epoch_secs: u32,
        per_submission: bool,
        tweak: impl FnOnce(&mut wardens_hub::HubConfig),
    ) -> Setup {
        let c = Cluster::start(name, 4, |cfg| {
            base(cfg, per_submission);
            tweak(cfg);
        })
        .await;
        let mut org = Org::verified(11, &ElectionSpec::new(4, 2, 3, 1, 40));
        org.params.revotes.epoch_secs = epoch_secs;
        let vks = c.ready(&mut org).await;
        Setup { c, org, vks }
    }

    /// A ballot of voter `v` under a fresh handle, with a (stand-in) validity proof.
    fn ballot(&mut self, v: usize) -> BallotEnvelope {
        self.org.ballot(&self.vks, v, &[1])
    }

    async fn submit(&self, envs: &[BallotEnvelope]) -> Result<BatchCommittedResponse, ApiError> {
        let body = encode(&self.org.batch(envs.to_vec())).unwrap();
        let (s, b) = self
            .c
            .http
            .post(&routes::batches(&self.org.eid()), body)
            .await;
        if s == 200 {
            Ok(decode(&b).unwrap())
        } else {
            Err(decode(&b).unwrap())
        }
    }

    async fn status(&self, e: &BallotEnvelope) -> PackageStatus {
        let path = routes::package(&self.org.eid(), &pkg_digest(&e.package));
        self.c.http.get_ok(&path).await
    }

    async fn wait_status(
        &self,
        e: &BallotEnvelope,
        what: &str,
        ok: impl Fn(&PackageStatus) -> bool,
    ) {
        let t = Instant::now();
        loop {
            let s = self.status(e).await;
            if ok(&s) {
                return;
            }
            assert!(
                t.elapsed() < sc(Duration::from_secs(30)),
                "{what}: still {s:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn nack(&self, w: usize, envs: &[&BallotEnvelope]) {
        let ds: Vec<Digest> = envs.iter().map(|e| pkg_digest(&e.package)).collect();
        self.c.wardens[w].set_behavior(|b| b.nack = ds);
    }
}

/// Well under the `ack_timeout` of these tests (half of it; both scale with signing speed).
fn prompt() -> Duration {
    sc(Duration::from_secs(15))
}

/// One custody round here: 5.7 s on the machine the timings were tuned on, scaled (see
/// `common::slowdown`).
async fn round() -> Duration {
    sc(Duration::from_millis(5700))
}

fn d(e: &BallotEnvelope) -> Digest {
    pkg_digest(&e.package)
}

fn logged(s: &PackageStatus) -> bool {
    matches!(s, PackageStatus::Logged { .. })
}

fn held(s: &PackageStatus) -> bool {
    matches!(s, PackageStatus::Quarantined { .. })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_package_two_wardens_nack_is_held_and_the_rest_commits_at_once() {
    let mut s = Setup::new("nack-held", |_| {}).await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    s.nack(0, &[&b[1]]);
    s.nack(1, &[&b[1]]);
    let t = Instant::now();
    let r = s.submit(&b).await.expect("the rest commits");
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    assert_eq!(r.quarantined, vec![d(&b[1])]);
    assert!(r.refused.is_empty());
    // Two packages and the epoch's dummy ballots; the held one leaves no trace in the batch.
    let [batch] = r.batches.as_slice() else {
        panic!("{:?}", r.batches)
    };
    assert!(
        (3..=4).contains(&batch.certificate.k),
        "{}",
        batch.certificate.k
    );
    assert!(!batch.digests.contains(&d(&b[1])));
    assert!(matches!(
        s.status(&b[1]).await,
        PackageStatus::Quarantined { .. }
    ));
    assert!(logged(&s.status(&b[2]).await));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_hold_takes_the_package_out_and_never_times_the_batch_out() {
    let mut s = Setup::new("nack-refused", |cfg| cfg.max_quarantine = 0).await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    s.nack(0, &[&b[1], &b[2]]);
    s.nack(1, &[&b[1], &b[2]]);
    let t = Instant::now();
    let r = s.submit(&b[..2]).await.expect("the rest commits");
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    assert_eq!((r.refused, r.quarantined), (vec![d(&b[1])], vec![]));
    assert_eq!(s.status(&b[1]).await, PackageStatus::Unknown);
    // Alone in its batch: refused to the submitter, at once.
    let e = s.submit(&b[2..]).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::BatchRejected);
    assert_eq!(e.batch_errors, vec![(0, AdmissionError::QuarantineFull)]);
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_than_nu_minus_q_nacks_end_the_offer_at_once() {
    let mut s = Setup::new("nack-no-quorum", |_| {}).await;
    for w in 0..2 {
        s.c.wardens[w].set_behavior(|b| b.nack_bogus = true);
    }
    let b = s.ballot(0);
    let t = Instant::now();
    let e = s.submit(&[b]).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::InsufficientCustody);
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_nack_per_warden_and_batch_acts() {
    let mut s = Setup::new("nack-once", |_| {}).await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    s.nack(0, &[&b[1], &b[2]]);
    s.c.wardens[0].set_behavior(|b| b.nack_one_at_a_time = true);
    let r = s.submit(&b).await.expect("commits");
    // The epoch's random order decides which of the two the first NACK lists.
    let [held] = r.quarantined.as_slice() else {
        panic!("the second NACK holds nothing: {:?}", r.quarantined)
    };
    let other = if *held == d(&b[1]) { &b[2] } else { &b[1] };
    assert!([d(&b[1]), d(&b[2])].contains(held));
    assert!(logged(&s.status(other).await));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voters_later_package_leaves_its_held_one_held() {
    // B1: holds are per package. A revote neither drops the held package nor tells anyone.
    let mut s = Setup::new("nack-per-package", |_| {}).await;
    let (p1, p2) = (s.ballot(0), s.ballot(0));
    s.nack(0, &[&p1, &p2]);
    s.nack(1, &[&p1, &p2]);
    assert_eq!(
        s.submit(std::slice::from_ref(&p1))
            .await
            .unwrap()
            .quarantined,
        vec![d(&p1)]
    );
    assert_eq!(
        s.submit(std::slice::from_ref(&p2))
            .await
            .unwrap()
            .quarantined,
        vec![d(&p2)]
    );
    assert!(held(&s.status(&p1).await), "p2 did not drop p1");
    let resolved = s.c.wardens[2]
        .wait_push(sc(Duration::from_secs(3)), |m| {
            matches!(m, HubToWarden::QuarantineResolved { .. })
        })
        .await;
    assert!(resolved.is_none(), "nothing is resolved by a revote");
    // A held package sent again is a duplicate and costs no offer.
    let e = s.submit(&[p1]).await.unwrap_err();
    assert_eq!(e.batch_errors, vec![(0, AdmissionError::DuplicatePackage)]);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_valid_complaint_rejects_once_and_later_ones_are_not_stored() {
    let mut s = Setup::new("nack-complaint", |_| {}).await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    s.nack(1, &[&b[1]]);
    s.submit(&b).await.expect("commits");
    let eid = s.org.eid();
    let complaint = |index: u8| WardenToHub::Complaint {
        election_id: eid,
        index,
        digest: d(&b[1]),
        proof: vec![index],
    };
    assert_eq!(
        s.c.wardens[0].send_initiated(complaint(1)).await,
        Some(HubToWarden::Ok)
    );
    assert!(matches!(
        s.status(&b[1]).await,
        PackageStatus::Rejected { index: 1, .. }
    ));
    assert!(
        matches!(
            s.c.wardens[1].send_initiated(complaint(2)).await,
            Some(HubToWarden::Error {
                code: ErrorCode::NotFound | ErrorCode::InvalidState,
                ..
            })
        ),
        "the package left quarantine"
    );
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_readmission_is_retried_and_not_lost() {
    let mut s = Setup::clocked("readmit-retry", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.timeouts.ack_timeout = sc(Duration::from_secs(10));
    })
    .await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    // The others do not ack it either: its re-admission times out and it stays held.
    let held = d(&b[1]);
    for w in 1..4 {
        s.c.wardens[w].set_behavior(|b| b.silent_for = vec![held]);
    }
    let r = s.submit(&b).await.expect("commits");
    assert_eq!(r.quarantined, vec![held]);
    tokio::time::sleep(sc(Duration::from_secs(14))).await;
    assert!(matches!(
        s.status(&b[1]).await,
        PackageStatus::Quarantined { .. }
    ));
    for w in 1..4 {
        s.c.wardens[w].set_behavior(|b| b.silent_for.clear());
    }
    s.wait_status(&b[1], "re-admitted", logged).await;
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_close_waits_until_no_package_is_held() {
    let mut s = Setup::clocked("close-waits", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.timeouts.ack_timeout = sc(Duration::from_secs(10));
    })
    .await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    let held = d(&b[1]);
    for w in 1..4 {
        s.c.wardens[w].set_behavior(|b| b.silent_for = vec![held]);
    }
    s.submit(&b).await.expect("commits");
    let eid = s.org.eid();
    let r: CloseResponse = s.c.http.post_ok(&routes::close(&eid), &s.org.close()).await;
    assert_eq!(
        r.state,
        ElectionState::Ready,
        "the close waits for the held package"
    );
    tokio::time::sleep(sc(Duration::from_secs(14))).await;
    assert_eq!(s.c.http.info(&eid).await.state, ElectionState::Ready);
    for w in 1..4 {
        s.c.wardens[w].set_behavior(|b| b.silent_for.clear());
    }
    s.c.http
        .wait_state(&eid, sc(Duration::from_secs(30)), |st| {
            st != ElectionState::Ready
        })
        .await;
    assert!(logged(&s.status(&b[1]).await), "logged before the close");
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warden_whose_nacks_go_unproven_is_ignored_for_good() {
    let mut s = Setup::clocked("nack-strikes", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.max_unproven_nacks = 1;
    })
    .await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    s.nack(0, &[&b[0], &b[1], &b[2]]);
    assert_eq!(s.submit(&b[..1]).await.unwrap().quarantined, vec![d(&b[0])]);
    s.wait_status(&b[0], "re-admitted", logged).await;
    // One unproven NACK: warden 1's NACKs hold nothing from now on, even after a restart.
    let r = s
        .submit(&b[1..2])
        .await
        .expect("logged with the others' acks");
    assert!(r.quarantined.is_empty());
    s.c.restart(|cfg| {
        base(cfg, false);
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.max_unproven_nacks = 1;
    })
    .await;
    let r = s
        .submit(&b[2..])
        .await
        .expect("logged with the others' acks");
    assert!(r.quarantined.is_empty());
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warden_at_its_hold_cap_holds_nothing_more() {
    let mut s = Setup::new("nack-cap", |cfg| cfg.max_held_per_warden = 1).await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[0], &b[1]]);
    assert_eq!(s.submit(&b[..1]).await.unwrap().quarantined, vec![d(&b[0])]);
    let r = s
        .submit(&b[1..])
        .await
        .expect("logged with the others' acks");
    assert!(r.quarantined.is_empty());
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unloggable_readmitted_package_never_keeps_an_honest_one_out() {
    let mut s = Setup::clocked("readmit-isolate", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
    })
    .await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    // Warden 1 lies about package 1; package 2 does not open for wardens 1 and 2, whose
    // complaints never come. Re-admitted in one batch, package 2 would keep package 1 out.
    s.nack(0, &[&b[1], &b[2]]);
    s.nack(1, &[&b[2]]);
    let r = s.submit(&b).await.expect("commits");
    assert_eq!(r.quarantined.len(), 2);
    s.wait_status(&b[1], "re-admitted", logged).await;
    assert!(held(&s.status(&b[2]).await));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hub_checks_an_uploaded_complaint_in_bounded_time() {
    // The hub's own share of a complaint check (session, load, parse, store), with a verifier
    // that accepts at once; a real one adds its verify time (README "Sizing").
    let mut s = Setup::new("complaint-time", |_| {}).await;
    let b: Vec<BallotEnvelope> = (0..32).map(|v| s.ballot(v)).collect();
    let refs: Vec<&BallotEnvelope> = b.iter().collect();
    s.nack(0, &refs);
    s.nack(1, &refs);
    assert_eq!(
        s.submit(&b).await.unwrap().quarantined.len(),
        32,
        "all held"
    );
    let eid = s.org.eid();
    let t = Instant::now();
    for e in &b {
        let up = WardenToHub::Complaint {
            election_id: eid,
            index: 1,
            digest: d(e),
            proof: vec![0; 1 << 20],
        };
        assert_eq!(
            s.c.wardens[0].send_initiated(up).await,
            Some(HubToWarden::Ok)
        );
    }
    let each = t.elapsed() / 32;
    eprintln!("hub complaint check with an instant verifier: {each:?} per 1 MiB complaint");
    assert!(each < sc(Duration::from_secs(1)), "{each:?}");
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_proofs_reverse_strikes_and_exclude_at_the_freeze_while_a_liar_stays_ignored() {
    let mut s = Setup::clocked("nack-reversal", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.max_unproven_nacks = 2;
    })
    .await;
    for w in &s.c.wardens {
        w.set_behavior(|b| b.report = false);
    }
    // Warden 1 is honest but behind on proving (a1, a2, x, y do not open for it); warden 2
    // lies about l1, l2 and z.
    let [a1, a2, x, y, l1, l2, z] = std::array::from_fn(|v| s.ballot(v));
    s.nack(0, &[&a1, &a2, &x, &y]);
    s.nack(1, &[&l1, &l2, &z]);
    for e in [&a1, &a2, &l1, &l2] {
        let r = s.submit(std::slice::from_ref(e)).await.unwrap();
        assert_eq!(r.quarantined, vec![d(e)]);
    }
    for e in [&a1, &a2, &l1, &l2] {
        s.wait_status(e, "re-admitted without a proof", logged)
            .await;
    }
    // Two strikes each: both are ignored, so x is logged with the others' acks.
    assert!(
        s.submit(std::slice::from_ref(&x))
            .await
            .unwrap()
            .quarantined
            .is_empty()
    );
    // Warden 1's proofs land: its strikes are reversed and its NACKs hold again.
    let eid = s.org.eid();
    let complaint = |e: &BallotEnvelope| WardenToHub::Complaint {
        election_id: eid,
        index: 1,
        digest: d(e),
        proof: d(e).to_vec(),
    };
    for e in [&a1, &a2, &x] {
        let r = s.c.wardens[0].send_initiated(complaint(e)).await;
        assert_eq!(r, Some(HubToWarden::Ok));
    }
    let r = s.submit(std::slice::from_ref(&y)).await.unwrap();
    assert_eq!(r.quarantined, vec![d(&y)], "held again");
    assert_eq!(
        s.c.wardens[0].send_initiated(complaint(&y)).await,
        Some(HubToWarden::Ok)
    );
    assert!(matches!(
        s.status(&y).await,
        PackageStatus::Rejected { index: 1, .. }
    ));
    // The liar proves nothing and stays ignored.
    assert!(
        s.submit(std::slice::from_ref(&z))
            .await
            .unwrap()
            .quarantined
            .is_empty()
    );
    // At the freeze warden 1's Ready excludes its three logged bad packages.
    let r: CloseResponse = s.c.http.post_ok(&routes::close(&eid), &s.org.close()).await;
    assert_eq!(r.state, ElectionState::Closing);
    let m =
        s.c.http
            .get_ok::<ManifestResponse>(&routes::manifest(&eid))
            .await
            .manifest;
    for w in 0..4 {
        let entries = if w == 0 {
            [&a1, &a2, &x]
                .iter()
                .map(|e| ReadyEntry {
                    digest: d(e),
                    proof_digest: complaint_digest(&d(e)),
                })
                .collect()
        } else {
            vec![]
        };
        let index = u8::try_from(w + 1).unwrap();
        let ready = Ready::create(
            &m,
            index,
            entries,
            s.c.wardens[w].sk(),
            &mut wardens_crypto::os_rng(),
        )
        .unwrap();
        let r = s.c.wardens[w]
            .send_initiated(WardenToHub::Ready(ready))
            .await;
        assert_eq!(r, Some(HubToWarden::Ok));
    }
    s.c.http
        .wait_state(&eid, sc(Duration::from_secs(30)), |st| {
            st == ElectionState::Tallying
        })
        .await;
    // The freeze is stored once the selection over X is proved.
    let t = Instant::now();
    let summary = loop {
        let f: FreezeResponse = s.c.http.get_ok(&routes::freeze(&eid)).await;
        if let Some(summary) = f.summary {
            break summary;
        }
        assert!(
            t.elapsed() < sc(Duration::from_secs(30)),
            "no freeze stored"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let mut want = vec![d(&a1), d(&a2), d(&x)];
    want.sort_unstable();
    assert_eq!(summary.set.excluded, want);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_early_close_survives_a_hub_restart() {
    let tweak = |cfg: &mut wardens_hub::HubConfig| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.timeouts.ack_timeout = sc(Duration::from_secs(10));
    };
    let mut s = Setup::clocked("close-restart", tweak).await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    let held = d(&b[1]);
    for w in 1..4 {
        s.c.wardens[w].set_behavior(|b| b.silent_for = vec![held]);
    }
    s.submit(&b).await.expect("commits");
    let eid = s.org.eid();
    let r: CloseResponse = s.c.http.post_ok(&routes::close(&eid), &s.org.close()).await;
    assert_eq!(r.state, ElectionState::Ready, "the close waits");
    s.c.restart(|cfg| {
        base(cfg, false);
        tweak(cfg);
    })
    .await;
    for w in 1..4 {
        s.c.wardens[w].set_behavior(|b| b.silent_for.clear());
    }
    s.c.http
        .wait_state(&eid, sc(Duration::from_secs(30)), |st| {
            st != ElectionState::Ready
        })
        .await;
    assert!(logged(&s.status(&b[1]).await), "logged before the close");
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unloggable_held_packages_do_not_delay_honest_batches() {
    // Sixteen held packages that warden 1 NACKs, and warden 4 down: none can reach q = 3 again.
    // Their re-admission offers end at once and take turns with honest batches.
    let mut s = Setup::clocked("readmit-flood", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
    })
    .await;
    let bad: Vec<BallotEnvelope> = (0..16).map(|v| s.ballot(v)).collect();
    let (h1, h2) = (s.ballot(20), s.ballot(21));
    s.nack(0, &bad.iter().collect::<Vec<_>>());
    let mut first = bad.clone();
    first.push(h1);
    let r = s.submit(&first).await.expect("the honest one commits");
    assert_eq!(r.quarantined.len(), 16);
    s.c.wardens[3].disconnect();
    tokio::time::sleep(sc(Duration::from_secs(3))).await;
    let t = Instant::now();
    s.submit(std::slice::from_ref(&h2)).await.expect("commits");
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    assert!(matches!(
        s.status(&bad[0]).await,
        PackageStatus::Quarantined { .. }
    ));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nacks_that_hold_nothing_take_a_package_out_once_q_is_out_of_reach() {
    // Wardens 1 and 2 are at their cap of one held package; both NACK the bad package of a
    // batch, so it cannot reach q = 3 with it: it is parked (held, out of the batch)
    // and the honest package commits.
    let mut s = Setup::new("nack-parked", |cfg| {
        cfg.max_held_per_warden = 1;
        // p0 stays unoffered, so both wardens stay at their cap.
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(600));
    })
    .await;
    let (p0, p1, bad, h, h2) = (
        s.ballot(0),
        s.ballot(4),
        s.ballot(1),
        s.ballot(2),
        s.ballot(3),
    );
    s.nack(0, &[&p0, &bad]);
    s.nack(1, &[&p1, &bad]);
    assert_eq!(
        s.submit(std::slice::from_ref(&p0))
            .await
            .unwrap()
            .quarantined,
        vec![d(&p0)]
    );
    assert_eq!(
        s.submit(std::slice::from_ref(&p1))
            .await
            .unwrap()
            .quarantined,
        vec![d(&p1)]
    );
    let t = Instant::now();
    let r = s
        .submit(&[h.clone(), bad.clone()])
        .await
        .expect("the honest one commits");
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    assert_eq!(r.quarantined, vec![d(&bad)]);
    assert!(logged(&s.status(&h).await));
    tokio::time::sleep(sc(Duration::from_secs(3))).await;
    assert!(matches!(
        s.status(&bad).await,
        PackageStatus::Quarantined { .. }
    ));
    let t = Instant::now();
    s.submit(std::slice::from_ref(&h2)).await.expect("commits");
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_complaint_during_readmission_takes_the_package_out_of_the_offer() {
    let mut s = Setup::clocked("readmit-complaint", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(6));
    })
    .await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    s.submit(&b).await.expect("commits");
    // The others ack the re-admission offer slowly; warden 1's proof lands meanwhile.
    for w in 1..4 {
        s.c.wardens[w].set_behavior(|b| b.ack_delay = sc(Duration::from_secs(6)));
    }
    s.c.wardens[0].drain_pushes();
    let bytes = b[1].package.clone();
    let offered = s.c.wardens[0]
        .wait_push(sc(Duration::from_secs(20)), |m| {
            matches!(m, HubToWarden::CustodyOffer { packages, .. } if packages.contains(&bytes))
        })
        .await;
    assert!(offered.is_some(), "re-admission offer");
    let up = WardenToHub::Complaint {
        election_id: s.org.eid(),
        index: 1,
        digest: d(&b[1]),
        proof: vec![1],
    };
    assert_eq!(
        s.c.wardens[0].send_initiated(up).await,
        Some(HubToWarden::Ok)
    );
    tokio::time::sleep(sc(Duration::from_secs(10))).await;
    assert!(
        matches!(
            s.status(&b[1]).await,
            PackageStatus::Rejected { index: 1, .. }
        ),
        "rejected and never logged"
    );
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_warden_stops_being_waited_for_until_it_answers_again() {
    let mut s = Setup::new("nack-silent", |cfg| {
        cfg.timeouts.nack_grace = sc(Duration::from_secs(8));
        cfg.silent_batches = 2;
    })
    .await;
    s.c.wardens[3].set_behavior(|b| b.ack = false);
    let mut took = Vec::new();
    for v in 0..4 {
        let e = s.ballot(v);
        let t = Instant::now();
        s.submit(std::slice::from_ref(&e)).await.expect("commits");
        took.push(t.elapsed());
    }
    assert!(
        took[..2].iter().all(|t| *t >= sc(Duration::from_secs(8))),
        "{took:?}"
    );
    assert!(
        took[2..].iter().all(|t| *t < sc(Duration::from_secs(7))),
        "{took:?}"
    );
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_with_rejected_packages_still_votes() {
    // B2: no per-voter rejection cap, so a coercer cannot lock a voter in.
    let mut s = Setup::new("nack-no-voter-cap", |_| {}).await;
    let (p1, p2) = (s.ballot(0), s.ballot(0));
    s.nack(0, &[&p1]);
    s.nack(1, &[&p1]);
    let r = s.submit(std::slice::from_ref(&p1)).await.expect("held");
    assert_eq!(r.quarantined, vec![d(&p1)]);
    let up = WardenToHub::Complaint {
        election_id: s.org.eid(),
        index: 1,
        digest: d(&p1),
        proof: vec![1],
    };
    assert_eq!(
        s.c.wardens[0].send_initiated(up).await,
        Some(HubToWarden::Ok)
    );
    s.wait_status(&p1, "rejected", |x| {
        matches!(x, PackageStatus::Rejected { .. })
    })
    .await;
    let r = s.submit(std::slice::from_ref(&p2)).await.expect("no cap");
    assert!(r.quarantined.is_empty() && r.refused.is_empty());
    assert!(logged(&s.status(&p2).await));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unloggable_package_backs_off_between_offers() {
    // Held, then unloggable (warden 1 NACKs it, warden 4 is down): offered again 3, 6, 12 s
    // apart, not at every step.
    let mut s = Setup::clocked("readmit-backoff", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(3));
    })
    .await;
    let (bad, h) = (s.ballot(0), s.ballot(1));
    s.nack(0, &[&bad]);
    s.submit(&[bad.clone(), h]).await.expect("commits");
    s.c.wardens[3].disconnect();
    tokio::time::sleep(sc(Duration::from_secs(5))).await;
    s.c.wardens[1].drain_pushes();
    tokio::time::sleep(sc(Duration::from_secs(12))).await;
    let offers = s.c.wardens[1]
        .drain_pushes()
        .iter()
        .filter(|m| matches!(m, HubToWarden::CustodyOffer { packages, .. } if packages.contains(&bad.package)))
        .count();
    assert!(offers <= 3, "{offers} offers in 12 s");
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warden_reconnecting_within_the_grace_still_acks_the_offer() {
    // Warden 1 NACKs every offer (nothing to take out), so q = 3 needs wardens 2-4; warden 4
    // is away when the batch is offered and back 2 s later, within reconnect_grace.
    let mut s = Setup::new("offer-reconnect", |cfg| {
        cfg.timeouts.reconnect_grace = sc(Duration::from_secs(10));
    })
    .await;
    s.c.wardens[0].set_behavior(|b| b.nack_bogus = true);
    let e = s.ballot(0);
    s.c.wardens[3].disconnect();
    tokio::time::sleep(sc(Duration::from_millis(500))).await;
    let (http, path) = (s.c.http.clone(), routes::batches(&s.org.eid()));
    let body = encode(&s.org.batch(vec![e.clone()])).unwrap();
    let addr = s.c.addr();
    let w4 = &mut s.c.wardens[3];
    let back = async {
        tokio::time::sleep(sc(Duration::from_secs(2))).await;
        w4.reconnect(addr).await;
    };
    let ((status, body), ()) = tokio::join!(http.post(&path, body), back);
    assert_eq!(status, 200, "{:?}", decode::<ApiError>(&body));
    assert!(logged(&s.status(&e).await));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_answer_within_the_grace_clears_the_silent_flag() {
    let mut s = Setup::new("silent-late", |cfg| {
        cfg.timeouts.nack_grace = sc(Duration::from_secs(8));
        cfg.silent_batches = 1;
    })
    .await;
    // One batch unanswered flags warden 4; it then answers, but after the other three.
    s.c.wardens[3].set_behavior(|b| b.ack = false);
    let a = s.ballot(0);
    s.submit(std::slice::from_ref(&a)).await.expect("commits");
    s.c.wardens[3].set_behavior(|b| {
        b.ack = true;
        b.ack_delay = sc(Duration::from_secs(2));
    });
    let b = s.ballot(1);
    s.submit(std::slice::from_ref(&b)).await.expect("commits");
    tokio::time::sleep(sc(Duration::from_secs(3))).await;
    // Its late answer cleared the flag: its NACK of the next batch is waited for and holds.
    let (bad, h) = (s.ballot(2), s.ballot(3));
    s.nack(3, &[&bad]);
    let r = s.submit(&[bad.clone(), h]).await.expect("commits");
    assert_eq!(r.quarantined, vec![d(&bad)]);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mute_member_does_not_hold_an_epoch_for_ack_timeout() {
    // Warden 4 is connected but never answers and is flagged silent. A held package warden 1
    // NACKs then cannot reach q = 3 at re-admission: it is taken out at once, and the epoch's
    // other packages commit instead of waiting ack_timeout (30 s).
    let mut s = Setup::clocked("readmit-mute", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.timeouts.nack_grace = sc(Duration::from_secs(1));
        cfg.silent_batches = 2;
    })
    .await;
    s.c.wardens[3].set_behavior(|b| b.ack = false);
    for v in 0..2 {
        let e = s.ballot(v);
        s.submit(std::slice::from_ref(&e)).await.expect("commits");
    }
    let (bad, h) = (s.ballot(5), s.ballot(6));
    s.nack(0, &[&bad]);
    s.submit(&[bad.clone(), h]).await.expect("commits");
    tokio::time::sleep(sc(Duration::from_secs(3))).await;
    let e = s.ballot(7);
    let t = Instant::now();
    s.submit(std::slice::from_ref(&e)).await.expect("commits");
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    assert!(matches!(
        s.status(&bad).await,
        PackageStatus::Quarantined { .. }
    ));
    s.c.kill().await;
}

/// Flags warden 4 (one silent batch), lets it answer the next batch with `then`, and returns
/// whether its NACK of a later batch is waited for (its flag was cleared).
async fn flag_cleared_by(
    name: &str,
    grace_s: u64,
    wait_before_c: bool,
    then: impl Fn(&mut Behavior),
) -> bool {
    let mut s = Setup::new(name, |cfg| {
        cfg.timeouts.nack_grace = sc(Duration::from_secs(grace_s));
        cfg.silent_batches = 1;
    })
    .await;
    s.c.wardens[3].set_behavior(|b| b.ack = false);
    let a = s.ballot(0);
    s.submit(std::slice::from_ref(&a)).await.expect("commits");
    s.c.wardens[3].set_behavior(|b| {
        b.ack = true;
        then(b);
    });
    let b = s.ballot(1);
    s.submit(std::slice::from_ref(&b)).await.expect("commits");
    if wait_before_c {
        tokio::time::sleep(sc(Duration::from_secs(7))).await;
        s.c.wardens[3].set_behavior(|b| {
            b.ack_tamper = AckTamper::None;
            b.ack_delay = sc(Duration::from_secs(1));
        });
    } else {
        // Batch C reaches q (about 4 s in) after warden 4's late answer to B (about 2.5 s in)
        // and before its NACK of C (about 6 s in): only a cleared flag waits for that NACK.
        s.c.wardens[1].set_behavior(|b| b.ack_delay = sc(Duration::from_secs(3)));
    }
    let (bad, h) = (s.ballot(2), s.ballot(3));
    s.nack(3, &[&bad]);
    let r = s.submit(&[bad.clone(), h]).await.expect("commits");
    s.c.kill().await;
    r.quarantined == vec![d(&bad)]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_answers_outside_the_grace_or_forged_do_not_clear_the_flag() {
    let late = |b: &mut Behavior| b.ack_delay = sc(Duration::from_secs(5));
    assert!(
        !flag_cleared_by("late-outside", 3, true, late).await,
        "outside nack_grace"
    );
    // Forged acks come late (after the commit, within the grace), as a real late answer does.
    let wrong = |b: &mut Behavior| {
        b.ack_tamper = AckTamper::WrongDb;
        b.ack_delay = sc(Duration::from_millis(1500));
    };
    assert!(
        !flag_cleared_by("late-wrong-db", 3, true, wrong).await,
        "another D_b"
    );
    let other = |b: &mut Behavior| {
        b.ack_tamper = AckTamper::OtherIndex;
        b.ack_delay = sc(Duration::from_millis(1500));
    };
    assert!(
        !flag_cleared_by("late-other-index", 3, true, other).await,
        "index is not its own"
    );
    let forged = |b: &mut Behavior| {
        b.ack_tamper = AckTamper::BadSig;
        b.ack_delay = sc(Duration::from_millis(1500));
    };
    assert!(
        !flag_cleared_by("late-bad-sig", 3, true, forged).await,
        "bad signature"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_answer_read_while_the_next_offer_waits_clears_the_flag() {
    // Its answer to batch B arrives while batch C is offered (the ack-loop path).
    let slow = |b: &mut Behavior| b.ack_delay = sc(Duration::from_millis(2500));
    assert!(flag_cleared_by("late-in-loop", 8, false, slow).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_after_ack_timeout_but_within_the_grace_is_read() {
    // The quorum comes well before ack_timeout (3 rounds); warden 4's NACK comes after it (its
    // delay is 4 rounds) but within nack_grace (8 rounds). The ack loop must keep reading
    // commands until the grace ends.
    let u = round().await;
    let mut s = Setup::new("grace-after-deadline", |cfg| {
        cfg.timeouts.ack_timeout = u * 3;
        cfg.timeouts.nack_grace = u * 8;
    })
    .await;
    let (bad, h) = (s.ballot(0), s.ballot(1));
    s.nack(3, &[&bad]);
    s.c.wardens[3].set_behavior(|b| b.ack_delay = u * 4);
    let r = s.submit(&[bad.clone(), h]).await.expect("commits");
    assert_eq!(r.quarantined, vec![d(&bad)]);
    s.c.kill().await;
}
