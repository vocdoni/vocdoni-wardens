//! Admission-time NACKs at the hub, with scripted wardens (nu = 4, q = 3): a NACKed package
//! never stays in an offer with others, a refused hold never times a batch out, more than
//! nu - q NACKs end an offer at once, one NACK per warden and batch acts, a resent package is
//! a duplicate, a failed re-admission is retried, the close waits for held packages, and a
//! warden whose NACKs go unproven or exceed its cap is ignored.
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use wardens_crypto::{Ciphertext, Digest, Fp};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::complaint::{
    ComplaintError, ComplaintVerifier, Ready, ReadyEntry, complaint_digest,
};
use wardens_protocol::package::{BallotEnvelope, Package, pkg_digest};
use wardens_protocol::params::{ElectionParams, FLAG_VERIFIED};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally_proof::{TallyEntry, TallyProofError, TallyVerifier};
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
        _: &ElectionParams,
        _: u8,
        _: &Digest,
        _: &[TallyEntry],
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

/// The verifiers and timeouts of every test hub (also after a restart).
fn base(cfg: &mut wardens_hub::HubConfig) {
    cfg.validator = Some(Arc::new(AnyProof));
    cfg.complaint_verifier = Some(Arc::new(Verifiers));
    cfg.tally_verifier = Some(Arc::new(Verifiers));
    cfg.timeouts.ack_timeout = Duration::from_secs(30);
    // Every warden answers, so the adaptive wait ends early; a slow NACK still counts.
    cfg.timeouts.nack_grace = Duration::from_secs(20);
}

impl Setup {
    async fn new(name: &str, tweak: impl FnOnce(&mut wardens_hub::HubConfig)) -> Setup {
        let c = Cluster::start(name, 4, |cfg| {
            base(cfg);
            tweak(cfg);
        })
        .await;
        let mut org = Org::new(11, &ElectionSpec::new(4, 2, 3, 1, 40));
        org.params.flags |= FLAG_VERIFIED;
        let vks = c.ready(&mut org).await;
        Setup { c, org, vks }
    }

    /// A ballot of voter `v` with a (dummy) validity proof.
    fn ballot(&mut self, v: usize) -> BallotEnvelope {
        let mut e = self.org.ballot(&self.vks, v, &[1]);
        e.validity_proof = Some(vec![1]);
        e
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
            assert!(t.elapsed() < Duration::from_secs(30), "{what}: still {s:?}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn nack(&self, w: usize, envs: &[&BallotEnvelope]) {
        let ds: Vec<Digest> = envs.iter().map(|e| pkg_digest(&e.package)).collect();
        self.c.wardens[w].set_behavior(|b| b.nack = ds);
    }
}

/// Well under the 30 s `ack_timeout` of these tests (signing is slow in debug builds).
const PROMPT: Duration = Duration::from_secs(15);

fn d(e: &BallotEnvelope) -> Digest {
    pkg_digest(&e.package)
}

fn logged(s: &PackageStatus) -> bool {
    matches!(s, PackageStatus::Logged { .. })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_package_two_wardens_nack_is_held_and_the_rest_commits_at_once() {
    let mut s = Setup::new("nack-held", |_| {}).await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    s.nack(0, &[&b[1]]);
    s.nack(1, &[&b[1]]);
    let t = Instant::now();
    let r = s.submit(&b).await.expect("the rest commits");
    assert!(t.elapsed() < PROMPT, "{:?}", t.elapsed());
    assert_eq!(r.quarantined, vec![d(&b[1])]);
    assert!(r.refused.is_empty());
    assert_eq!(r.certificate.k, 2);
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
    assert!(t.elapsed() < PROMPT, "{:?}", t.elapsed());
    assert_eq!((r.refused, r.quarantined), (vec![d(&b[1])], vec![]));
    assert_eq!(s.status(&b[1]).await, PackageStatus::Unknown);
    // Alone in its batch: refused to the submitter, at once.
    let e = s.submit(&b[2..]).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::BatchRejected);
    assert_eq!(e.batch_errors, vec![(0, AdmissionError::QuarantineFull)]);
    assert!(t.elapsed() < PROMPT, "{:?}", t.elapsed());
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
    assert!(t.elapsed() < PROMPT, "{:?}", t.elapsed());
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_nack_per_warden_and_batch_acts() {
    let mut s = Setup::new("nack-once", |_| {}).await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    s.nack(0, &[&b[1], &b[2]]);
    s.c.wardens[0].set_behavior(|b| b.nack_one_at_a_time = true);
    let r = s.submit(&b).await.expect("commits");
    assert_eq!(
        r.quarantined,
        vec![d(&b[1])],
        "the second NACK holds nothing"
    );
    assert!(logged(&s.status(&b[2]).await));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resending_a_superseded_package_is_a_duplicate() {
    let mut s = Setup::new("nack-resend", |_| {}).await;
    let (p1, p2) = (s.ballot(0), s.ballot(0));
    s.nack(0, &[&p1, &p2]);
    s.nack(1, &[&p1, &p2]);
    let held = vec![(0, AdmissionError::Quarantined)];
    assert_eq!(
        s.submit(std::slice::from_ref(&p1))
            .await
            .unwrap_err()
            .batch_errors,
        held
    );
    assert_eq!(
        s.submit(std::slice::from_ref(&p2))
            .await
            .unwrap_err()
            .batch_errors,
        held
    );
    // p2 cancelled p1 (the committee is told), and p1 sent again costs no offer.
    let resolved = s.c.wardens[2]
        .wait_push(Duration::from_secs(5), |m| {
            matches!(m, HubToWarden::QuarantineResolved { digests, .. } if digests == &[d(&p1)])
        })
        .await;
    assert!(resolved.is_some(), "QuarantineResolved pushed");
    assert_eq!(s.status(&p1).await, PackageStatus::Unknown);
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
    let mut s = Setup::new("readmit-retry", |cfg| {
        cfg.timeouts.quarantine_timeout = Duration::from_secs(1);
        cfg.timeouts.ack_timeout = Duration::from_secs(10);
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
    tokio::time::sleep(Duration::from_secs(14)).await;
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
    let mut s = Setup::new("close-waits", |cfg| {
        cfg.timeouts.quarantine_timeout = Duration::from_secs(1);
        cfg.timeouts.ack_timeout = Duration::from_secs(10);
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
    tokio::time::sleep(Duration::from_secs(14)).await;
    assert_eq!(s.c.http.info(&eid).await.state, ElectionState::Ready);
    for w in 1..4 {
        s.c.wardens[w].set_behavior(|b| b.silent_for.clear());
    }
    s.c.http
        .wait_state(&eid, Duration::from_secs(30), |st| {
            st != ElectionState::Ready
        })
        .await;
    assert!(logged(&s.status(&b[1]).await), "logged before the close");
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warden_whose_nacks_go_unproven_is_ignored_for_good() {
    let mut s = Setup::new("nack-strikes", |cfg| {
        cfg.timeouts.quarantine_timeout = Duration::from_secs(1);
        cfg.max_unproven_nacks = 1;
    })
    .await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    s.nack(0, &[&b[0], &b[1], &b[2]]);
    assert_eq!(
        s.submit(&b[..1]).await.unwrap_err().batch_errors[0].1,
        AdmissionError::Quarantined
    );
    s.wait_status(&b[0], "re-admitted", logged).await;
    // One unproven NACK: warden 1's NACKs hold nothing from now on, even after a restart.
    let r = s
        .submit(&b[1..2])
        .await
        .expect("logged with the others' acks");
    assert!(r.quarantined.is_empty());
    s.c.restart(|cfg| {
        cfg.validator = Some(Arc::new(AnyProof));
        cfg.complaint_verifier = Some(Arc::new(Verifiers));
        cfg.tally_verifier = Some(Arc::new(Verifiers));
        cfg.timeouts.nack_grace = Duration::from_secs(20);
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
    assert!(s.submit(&b[..1]).await.is_err(), "held");
    let r = s
        .submit(&b[1..])
        .await
        .expect("logged with the others' acks");
    assert!(r.quarantined.is_empty());
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_package_nacked_again_at_readmission_is_offered_alone() {
    let mut s = Setup::new("readmit-isolate", |cfg| {
        cfg.timeouts.quarantine_timeout = Duration::from_secs(1);
    })
    .await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    // Warden 1 lies about package 1; package 2 does not open for wardens 1 and 2, whose
    // complaints never come. Re-admitted together, package 2 would keep package 1 out.
    s.nack(0, &[&b[1], &b[2]]);
    s.nack(1, &[&b[2]]);
    let r = s.submit(&b).await.expect("commits");
    assert_eq!(r.quarantined.len(), 2);
    s.wait_status(&b[1], "re-admitted alone", logged).await;
    assert!(matches!(
        s.status(&b[2]).await,
        PackageStatus::Quarantined { .. }
    ));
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
    assert!(s.submit(&b).await.is_err(), "all held");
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
    assert!(each < Duration::from_secs(1), "{each:?}");
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_proofs_reverse_strikes_and_exclude_at_the_freeze_while_a_liar_stays_ignored() {
    let mut s = Setup::new("nack-reversal", |cfg| {
        cfg.timeouts.quarantine_timeout = Duration::from_secs(1);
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
        let r = s.submit(std::slice::from_ref(e)).await.unwrap_err();
        assert_eq!(r.batch_errors, vec![(0, AdmissionError::Quarantined)]);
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
    let r = s.submit(std::slice::from_ref(&y)).await.unwrap_err();
    assert_eq!(
        r.batch_errors,
        vec![(0, AdmissionError::Quarantined)],
        "held again"
    );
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
        .wait_state(&eid, Duration::from_secs(30), |st| {
            st == ElectionState::Tallying
        })
        .await;
    let f: FreezeResponse = s.c.http.get_ok(&routes::freeze(&eid)).await;
    let mut want = vec![d(&a1), d(&a2), d(&x)];
    want.sort_unstable();
    assert_eq!(f.summary.unwrap().set.excluded, want);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_early_close_survives_a_hub_restart() {
    let tweak = |cfg: &mut wardens_hub::HubConfig| {
        cfg.timeouts.quarantine_timeout = Duration::from_secs(1);
        cfg.timeouts.ack_timeout = Duration::from_secs(10);
    };
    let mut s = Setup::new("close-restart", tweak).await;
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
        base(cfg);
        tweak(cfg);
    })
    .await;
    for w in 1..4 {
        s.c.wardens[w].set_behavior(|b| b.silent_for.clear());
    }
    s.c.http
        .wait_state(&eid, Duration::from_secs(30), |st| {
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
    let mut s = Setup::new("readmit-flood", |cfg| {
        cfg.timeouts.quarantine_timeout = Duration::from_secs(1);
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
    tokio::time::sleep(Duration::from_secs(3)).await;
    let t = Instant::now();
    s.submit(std::slice::from_ref(&h2)).await.expect("commits");
    assert!(t.elapsed() < PROMPT, "{:?}", t.elapsed());
    assert!(matches!(
        s.status(&bad[0]).await,
        PackageStatus::Quarantined { .. }
    ));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nacks_that_hold_nothing_take_a_package_out_once_q_is_out_of_reach() {
    // Wardens 1 and 2 are at their cap of one held package; both NACK the bad package of a
    // batch, so it cannot reach q = 3 with it: it is parked (held, offered alone) and the
    // honest package commits. Its alone offer ends at once and blocks nobody.
    let mut s = Setup::new("nack-parked", |cfg| {
        cfg.max_held_per_warden = 1;
        // p0 stays unoffered, so both wardens stay at their cap.
        cfg.timeouts.quarantine_timeout = Duration::from_secs(600);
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
    assert!(s.submit(std::slice::from_ref(&p0)).await.is_err(), "held");
    assert!(s.submit(std::slice::from_ref(&p1)).await.is_err(), "held");
    let t = Instant::now();
    let r = s
        .submit(&[h.clone(), bad.clone()])
        .await
        .expect("the honest one commits");
    assert!(t.elapsed() < PROMPT, "{:?}", t.elapsed());
    assert_eq!(r.quarantined, vec![d(&bad)]);
    assert!(logged(&s.status(&h).await));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(matches!(
        s.status(&bad).await,
        PackageStatus::Quarantined { .. }
    ));
    let t = Instant::now();
    s.submit(std::slice::from_ref(&h2)).await.expect("commits");
    assert!(t.elapsed() < PROMPT, "{:?}", t.elapsed());
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_complaint_during_readmission_takes_the_package_out_of_the_offer() {
    let mut s = Setup::new("readmit-complaint", |cfg| {
        cfg.timeouts.quarantine_timeout = Duration::from_secs(6);
    })
    .await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    s.submit(&b).await.expect("commits");
    // The others ack the re-admission offer slowly; warden 1's proof lands meanwhile.
    for w in 1..4 {
        s.c.wardens[w].set_behavior(|b| b.ack_delay = Duration::from_secs(6));
    }
    s.c.wardens[0].drain_pushes();
    let bytes = b[1].package.clone();
    let offered = s.c.wardens[0]
        .wait_push(Duration::from_secs(20), |m| {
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
    tokio::time::sleep(Duration::from_secs(10)).await;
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
        cfg.timeouts.nack_grace = Duration::from_secs(8);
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
        took[..2].iter().all(|t| *t >= Duration::from_secs(8)),
        "{took:?}"
    );
    assert!(
        took[2..].iter().all(|t| *t < Duration::from_secs(7)),
        "{took:?}"
    );
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_with_rejected_packages_is_refused() {
    let mut s = Setup::new("nack-voter-cap", |cfg| cfg.max_rejected_per_voter = 1).await;
    let (p1, p2) = (s.ballot(0), s.ballot(0));
    s.nack(0, &[&p1]);
    s.nack(1, &[&p1]);
    assert!(s.submit(std::slice::from_ref(&p1)).await.is_err(), "held");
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
    let e = s.submit(std::slice::from_ref(&p2)).await.unwrap_err();
    assert_eq!(e.batch_errors, vec![(0, AdmissionError::TooManyRejected)]);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unloggable_package_backs_off_between_offers() {
    // Held, then unloggable (warden 1 NACKs it, warden 4 is down): offered again 3, 6, 12 s
    // apart, not at every step.
    let mut s = Setup::new("readmit-backoff", |cfg| {
        cfg.timeouts.quarantine_timeout = Duration::from_secs(3);
    })
    .await;
    let (bad, h) = (s.ballot(0), s.ballot(1));
    s.nack(0, &[&bad]);
    s.submit(&[bad.clone(), h]).await.expect("commits");
    s.c.wardens[3].disconnect();
    tokio::time::sleep(Duration::from_secs(5)).await;
    s.c.wardens[1].drain_pushes();
    tokio::time::sleep(Duration::from_secs(12)).await;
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
        cfg.timeouts.reconnect_grace = Duration::from_secs(10);
    })
    .await;
    s.c.wardens[0].set_behavior(|b| b.nack_bogus = true);
    let e = s.ballot(0);
    s.c.wardens[3].disconnect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (http, path) = (s.c.http.clone(), routes::batches(&s.org.eid()));
    let body = encode(&s.org.batch(vec![e.clone()])).unwrap();
    let addr = s.c.addr();
    let w4 = &mut s.c.wardens[3];
    let back = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        w4.reconnect(addr).await;
    };
    let ((status, body), ()) = tokio::join!(http.post(&path, body), back);
    assert_eq!(status, 200, "{:?}", decode::<ApiError>(&body));
    assert!(logged(&s.status(&e).await));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readmission_commits_do_not_flag_a_slow_warden_silent() {
    // Warden 4 is slow but answers within nack_grace. Two re-admission commits in a row (no
    // grace) go without it; it must still be waited for, so its later NACK holds.
    let mut s = Setup::new("silent-readmit", |cfg| {
        // Both packages are held before either is due, and due some seconds apart.
        cfg.timeouts.quarantine_timeout = Duration::from_secs(25);
        cfg.timeouts.nack_grace = Duration::from_secs(8);
        cfg.silent_batches = 2;
    })
    .await;
    // It never answers the re-admission offers, so no late answer clears anything.
    let held: Vec<BallotEnvelope> = (0..2).map(|v| s.ballot(v)).collect();
    let digests: Vec<Digest> = held.iter().map(d).collect();
    s.c.wardens[3].set_behavior(|b| {
        b.ack_delay = Duration::from_secs(3);
        b.silent_for = digests;
    });
    s.nack(0, &held.iter().collect::<Vec<_>>());
    for (v, p) in held.iter().enumerate() {
        let h = s.ballot(10 + v);
        s.submit(&[p.clone(), h]).await.expect("commits");
    }
    s.nack(0, &[]);
    for p in &held {
        s.wait_status(p, "re-admitted without warden 4", logged)
            .await;
    }
    let (bad, h) = (s.ballot(5), s.ballot(15));
    s.nack(3, &[&bad]);
    let r = s.submit(&[bad.clone(), h]).await.expect("commits");
    assert_eq!(r.quarantined, vec![d(&bad)], "warden 4 was waited for");
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_answer_within_the_grace_clears_the_silent_flag() {
    let mut s = Setup::new("silent-late", |cfg| {
        cfg.timeouts.nack_grace = Duration::from_secs(8);
        cfg.silent_batches = 1;
    })
    .await;
    // One batch unanswered flags warden 4; it then answers, but after the other three.
    s.c.wardens[3].set_behavior(|b| b.ack = false);
    let a = s.ballot(0);
    s.submit(std::slice::from_ref(&a)).await.expect("commits");
    s.c.wardens[3].set_behavior(|b| {
        b.ack = true;
        b.ack_delay = Duration::from_secs(2);
    });
    let b = s.ballot(1);
    s.submit(std::slice::from_ref(&b)).await.expect("commits");
    tokio::time::sleep(Duration::from_secs(3)).await;
    // Its late answer cleared the flag: its NACK of the next batch is waited for and holds.
    let (bad, h) = (s.ballot(2), s.ballot(3));
    s.nack(3, &[&bad]);
    let r = s.submit(&[bad.clone(), h]).await.expect("commits");
    assert_eq!(r.quarantined, vec![d(&bad)]);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_honest_packages_are_readmitted_while_alone_offers_are_queued() {
    // Sixteen packages that wardens 1 and 3 NACK go to the alone queue (isolated in their first
    // window); a package warden 2 lies about is held after them. The queues alternate, so it is
    // offered and logged without waiting for the sixteen alone offers.
    let mut s = Setup::new("readmit-alternate", |cfg| {
        cfg.timeouts.quarantine_timeout = Duration::from_secs(2);
    })
    .await;
    let bad: Vec<BallotEnvelope> = (0..16).map(|v| s.ballot(v)).collect();
    let honest = s.ballot(20);
    s.nack(0, &bad.iter().collect::<Vec<_>>());
    s.nack(2, &bad.iter().collect::<Vec<_>>());
    s.nack(1, &[&honest]);
    assert!(s.submit(&bad).await.is_err(), "all held");
    tokio::time::sleep(Duration::from_secs(5)).await;
    let t = Instant::now();
    assert!(
        s.submit(std::slice::from_ref(&honest)).await.is_err(),
        "held"
    );
    s.wait_status(&honest, "re-admitted", logged).await;
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mute_member_does_not_hold_alone_offers_for_ack_timeout() {
    // Warden 4 is connected but never answers; after two batches it is flagged silent. A held
    // package warden 1 NACKs then cannot reach q = 3 at re-admission, and its offers must end
    // at once instead of lasting ack_timeout (30 s) ahead of honest batches.
    let mut s = Setup::new("readmit-mute", |cfg| {
        cfg.timeouts.quarantine_timeout = Duration::from_secs(1);
        cfg.timeouts.nack_grace = Duration::from_secs(1);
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
    tokio::time::sleep(Duration::from_secs(3)).await;
    let e = s.ballot(7);
    let t = Instant::now();
    s.submit(std::slice::from_ref(&e)).await.expect("commits");
    assert!(t.elapsed() < PROMPT, "{:?}", t.elapsed());
    assert!(matches!(
        s.status(&bad).await,
        PackageStatus::Quarantined { .. }
    ));
    s.c.kill().await;
}
