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
use wardens_protocol::complaint::{ComplaintError, ComplaintVerifier};
use wardens_protocol::package::{BallotEnvelope, Package, pkg_digest};
use wardens_protocol::params::{ElectionParams, FLAG_VERIFIED};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally_proof::{TallyEntry, TallyProofError, TallyVerifier};
use wardens_protocol::validator::{BallotValidator, ValidityError};
use wardens_protocol::wire::{
    AdmissionError, ApiError, BatchCommittedResponse, CloseResponse, ErrorCode, HubToWarden,
    PackageStatus, WardenToHub, decode, encode, routes,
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

impl Setup {
    async fn new(name: &str, tweak: impl FnOnce(&mut wardens_hub::HubConfig)) -> Setup {
        let c = Cluster::start(name, 4, |cfg| {
            cfg.validator = Some(Arc::new(AnyProof));
            cfg.complaint_verifier = Some(Arc::new(Verifiers));
            cfg.tally_verifier = Some(Arc::new(Verifiers));
            cfg.timeouts.ack_timeout = Duration::from_secs(30);
            // Every warden answers, so the adaptive wait ends early; a slow NACK still counts.
            cfg.timeouts.nack_grace = Duration::from_secs(20);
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
