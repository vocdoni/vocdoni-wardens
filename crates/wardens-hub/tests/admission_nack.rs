//! Admission-time NACKs at the hub, with scripted wardens (nu = 4, q = 3): a NACKed package
//! never stays in an offer with others, a refused hold never times a batch out, more than
//! nu - q NACKs end an offer at once, one NACK per warden and batch acts, a resent package is
//! a duplicate, a failed re-admission is retried, the close waits for held packages, and a
//! warden whose NACKs go unproven or exceed its cap is ignored.
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::fake_warden::AckTamper;
use common::*;
use wardens_crypto::{Ciphertext, Digest};
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::complaint::{
    ComplaintClaim, ComplaintError, ComplaintVerifier, Ready, ReadyEntry, complaint_digest,
    encode_complaint,
};
use wardens_protocol::package::{BallotEnvelope, Package};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::validator::ValidityError;
use wardens_protocol::wire::{
    AdmissionError, BatchPackagesResponse, CloseResponse, ErrorCode, FreezeResponse, HubToWarden,
    ManifestResponse, PROTOCOL_VERSION, PackageStatus, QueueBlock, SubmitOutcome, WardenToHub,
    routes,
};

/// Any validity proof passes; the fake wardens check none.
struct AnyProof;

impl ProofCheck for AnyProof {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        _: u64,
        _: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        Ok(())
    }
}

/// Every complaint holds.
struct Verifiers;

impl ComplaintVerifier for Verifiers {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &Ciphertext,
        _: &Digest,
        _: &ComplaintClaim,
        _: &[u8],
    ) -> Result<(), ComplaintError> {
        Ok(())
    }
}

/// A complaint blob claiming a malformed ciphertext with `proof`: it excludes on the
/// (accepting) verifier alone.
fn blob(ct: &Ciphertext, proof: &[u8]) -> Vec<u8> {
    encode_complaint(&ComplaintClaim::Malformed, ct, proof)
}

struct Setup {
    c: Cluster,
    org: Org,
    vks: VerifiedKeySet,
}

/// A submission once its envelopes left the queue, some of them logged (in one batch): its
/// certificate, the envelopes held in quarantine (or dropped from it) and refused there for
/// lack of room, and each other envelope's refusal by position.
#[derive(Debug)]
struct Logged {
    certificate: CustodyCertificate,
    quarantined: Vec<Digest>,
    refused: Vec<Digest>,
    errors: Vec<(u32, AdmissionError)>,
}

/// The verifiers and timeouts of every test hub (also after a restart).
fn base(cfg: &mut wardens_hub::HubConfig) {
    cfg.validator = with_policies(AnyProof);
    cfg.complaint_verifier = Arc::new(Verifiers);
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
    async fn new(name: &str, tweak: impl FnOnce(&mut wardens_hub::HubConfig)) -> Setup {
        let c = Cluster::start(name, 4, |cfg| {
            base(cfg);
            tweak(cfg);
        })
        .await;
        let mut org = Org::new(11, &ElectionSpec::new(4, 2, 3, 1, 40));
        let vks = c.ready(&mut org).await;
        Setup { c, org, vks }
    }

    /// [`Setup::new`] in CSP mode with `max_voters`.
    async fn new_csp(
        name: &str,
        max_voters: u32,
        tweak: impl FnOnce(&mut wardens_hub::HubConfig),
    ) -> Setup {
        let c = Cluster::start(name, 4, |cfg| {
            base(cfg);
            tweak(cfg);
        })
        .await;
        let mut org = Org::new_csp(11, &ElectionSpec::new(4, 2, 3, 1, 40), max_voters);
        let vks = c.ready(&mut org).await;
        Setup { c, org, vks }
    }

    /// A ballot of voter `v` with a (dummy) validity proof.
    fn ballot(&mut self, v: usize) -> BallotEnvelope {
        let mut e = self.org.ballot(&self.vks, v, &[1]);
        e.validity_proof = Some(vec![1]);
        e
    }

    /// [`Setup::ballot`] cast `after` seconds after `start`.
    fn ballot_at(&mut self, v: usize, after: u64) -> BallotEnvelope {
        let at = self.vks.params.start + after;
        let mut e = self.org.ballot_at(&self.vks, v, &[1], at);
        e.validity_proof = Some(vec![1]);
        e
    }

    /// Submits `envs` and waits until each left the queue (SPEC.md "Ingest queue"): `Ok` if
    /// some were logged, else each envelope's error, `Quarantined` for one held.
    async fn submit(&self, envs: &[BallotEnvelope]) -> Result<Logged, Vec<(u32, AdmissionError)>> {
        let r = (self.c.http)
            .submit_settled(&self.org.params, &self.org.batch(envs.to_vec()))
            .await;
        let (mut quarantined, mut refused, mut errors) = (vec![], vec![], vec![]);
        for (pos, ((o, st), d)) in (r.outcomes.iter().zip(&r.statuses).zip(&r.digests)).enumerate()
        {
            let pos = u32::try_from(pos).unwrap();
            match (o, st) {
                (SubmitOutcome::Refused { error }, _) => errors.push((pos, *error)),
                (_, PackageStatus::Logged { .. }) => {}
                (_, PackageStatus::Refused { error, .. }) => {
                    if *error == AdmissionError::QuarantineFull {
                        refused.push(*d);
                    }
                    errors.push((pos, *error));
                }
                // Held, rejected, or dropped by a later held package of its voter.
                (_, _) => {
                    quarantined.push(*d);
                    errors.push((pos, AdmissionError::Quarantined));
                }
            }
        }
        assert!(r.batches.len() <= 1, "logged in one batch: {:?}", r.batches);
        match r.certificate {
            Some(certificate) => Ok(Logged {
                certificate,
                quarantined,
                refused,
                errors,
            }),
            None => Err(errors),
        }
    }

    fn d(&self, e: &BallotEnvelope) -> Digest {
        self.org.digest(e)
    }

    async fn status(&self, e: &BallotEnvelope) -> PackageStatus {
        let path = routes::package(&self.org.eid(), &self.d(e));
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
        let ds: Vec<Digest> = envs.iter().map(|e| self.d(e)).collect();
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
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    assert_eq!(r.quarantined, vec![s.d(&b[1])]);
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
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    assert_eq!((r.refused, r.quarantined), (vec![s.d(&b[1])], vec![]));
    // AC17: refused out of the queue, the reason in its status.
    assert!(matches!(
        s.status(&b[1]).await,
        PackageStatus::Refused {
            error: AdmissionError::QuarantineFull,
            ..
        }
    ));
    // Alone in its batch: refused, at once.
    let e = s.submit(&b[2..]).await.unwrap_err();
    assert_eq!(e, vec![(0, AdmissionError::QuarantineFull)]);
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    s.c.kill().await;
}

/// The offer ends at once and is made again after the election's backoff, well before
/// `ack_timeout`; the ballot stays queued meanwhile (SPEC.md "Ingest queue").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_than_nu_minus_q_nacks_end_the_offer_at_once() {
    let mut s = Setup::new("nack-no-quorum", |_| {}).await;
    for w in 0..2 {
        s.c.wardens[w].set_behavior(|b| b.nack_bogus = true);
    }
    let b = s.ballot(0);
    s.c.wardens[2].drain_pushes();
    let t = Instant::now();
    let out = s.c.http.submit(&s.org.batch(vec![b.clone()])).await;
    assert!(matches!(out[..], [SubmitOutcome::Queued { .. }]), "{out:?}");
    let offers = |m: &HubToWarden| matches!(m, HubToWarden::CustodyOffer { .. });
    for n in 1..=2 {
        let offer = s.c.wardens[2].wait_push(prompt(), offers).await;
        assert!(offer.is_some(), "offer {n}");
    }
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    assert!(matches!(s.status(&b).await, PackageStatus::Queued { .. }));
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
        vec![s.d(&b[1])],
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
    assert_eq!(s.submit(std::slice::from_ref(&p1)).await.unwrap_err(), held);
    assert_eq!(s.submit(std::slice::from_ref(&p2)).await.unwrap_err(), held);
    // p2 cancelled p1 (the committee is told), and p1 sent again costs no offer.
    let d1 = s.d(&p1);
    let resolved = s.c.wardens[2]
        .wait_push(
            sc(Duration::from_secs(5)),
            |m| matches!(m, HubToWarden::QuarantineResolved { digests, .. } if digests == &[d1]),
        )
        .await;
    assert!(resolved.is_some(), "QuarantineResolved pushed");
    assert_eq!(s.status(&p1).await, PackageStatus::Unknown);
    let e = s.submit(&[p1]).await.unwrap_err();
    assert_eq!(e, vec![(0, AdmissionError::DuplicatePackage)]);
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
    let complaint = |index: u8| {
        upload(
            eid,
            index,
            s.d(&b[1]),
            blob(&s.org.ct(&b[1], index), &[index]),
        )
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
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.timeouts.ack_timeout = sc(Duration::from_secs(10));
    })
    .await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    // The others do not ack it either: its re-admission times out and it stays held.
    let held = s.d(&b[1]);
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
    let mut s = Setup::new("close-waits", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.timeouts.ack_timeout = sc(Duration::from_secs(10));
    })
    .await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    let held = s.d(&b[1]);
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
    // The election is still `Ready` and inside its window, but takes no batch: refused before
    // its body is read.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (addr, path) = (s.c.addr(), routes::batches(&eid));
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nwardens-protocol: {PROTOCOL_VERSION}\r\nContent-Length: 1048576\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let mut status = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut status))
            .await
            .expect("answered before the body")
            .unwrap();
        assert_eq!(&status[9..12], b"409");
    }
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
    let mut s = Setup::new("nack-strikes", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.max_unproven_nacks = 1;
    })
    .await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    s.nack(0, &[&b[0], &b[1], &b[2]]);
    assert_eq!(
        s.submit(&b[..1]).await.unwrap_err()[0].1,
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
        cfg.validator = with_policies(AnyProof);
        cfg.complaint_verifier = Arc::new(Verifiers);
        cfg.timeouts.nack_grace = sc(Duration::from_secs(20));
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

/// One NACK of four packages: the readable ones are held in its order up to the warden's cap, the
/// one whose body cannot be read and the one over the cap are logged on the others' acks.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_nack_of_several_packages_holds_the_readable_ones_up_to_the_cap() {
    let mut store = None;
    let mut s = Setup::new("nack-several", |cfg| {
        cfg.max_held_per_warden = 2;
        let d = common::readiness::Damaging::new(cfg);
        cfg.bodies_override = Some(d.clone());
        store = Some(d);
    })
    .await;
    let mut b: Vec<_> = (0..5).map(|v| s.ballot(v)).collect();
    // A NACK lists its packages in digest order.
    b[..4].sort_by_key(|e| s.org.digest(e));
    s.nack(0, &b[..4].iter().collect::<Vec<_>>());
    s.c.wardens[0].set_behavior(|x| x.ack_delay = sc(Duration::from_secs(2)));
    offered(&mut s, &b).await;
    let unread = wardens_protocol::body::body_bytes(&BallotEnvelope {
        validity_proof: b[1].validity_proof.clone(),
        ..s.org.public(&b[1])
    });
    let unread = wardens_protocol::body::body_hash(&unread.unwrap());
    let store = store.unwrap();
    store.flaky.lock().unwrap().insert(unread);
    for logs in [1, 3, 4] {
        s.wait_status(&b[logs], "logged", logged).await;
    }
    assert!(store.flaky.lock().unwrap().is_empty(), "its read failed");
    for held in [0, 2] {
        let st = s.status(&b[held]).await;
        assert!(matches!(st, PackageStatus::Quarantined { .. }), "{st:?}");
    }
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_package_nacked_again_at_readmission_is_offered_alone() {
    let mut s = Setup::new("readmit-isolate", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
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
    // that accepts at once; a real one adds its verify time (SPEC.md "Limits", Sizing).
    let mut s = Setup::new("complaint-time", |_| {}).await;
    let b: Vec<BallotEnvelope> = (0..32).map(|v| s.ballot(v)).collect();
    let refs: Vec<&BallotEnvelope> = b.iter().collect();
    s.nack(0, &refs);
    s.nack(1, &refs);
    assert!(s.submit(&b).await.is_err(), "all held");
    let eid = s.org.eid();
    let t = Instant::now();
    for e in &b {
        let up = upload(eid, 1, s.d(e), blob(&s.org.ct(e, 1), &vec![0; 1 << 20]));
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
    let mut s = Setup::new("nack-reversal", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.max_unproven_nacks = 2;
    })
    .await;
    for w in &s.c.wardens {
        w.set_behavior(|b| b.ready = false);
    }
    // Warden 1 is honest but behind on proving (a1, a2, x, y do not open for it); warden 2
    // lies about l1, l2 and z.
    let [a1, a2, x, y, l1, l2, z] = std::array::from_fn(|v| s.ballot(v));
    s.nack(0, &[&a1, &a2, &x, &y]);
    s.nack(1, &[&l1, &l2, &z]);
    for e in [&a1, &a2, &l1, &l2] {
        let r = s.submit(std::slice::from_ref(e)).await.unwrap_err();
        assert_eq!(r, vec![(0, AdmissionError::Quarantined)]);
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
    let complaint = |e: &BallotEnvelope| upload(eid, 1, s.d(e), blob(&s.org.ct(e, 1), &s.d(e)));
    for e in [&a1, &a2, &x] {
        let r = s.c.wardens[0].send_initiated(complaint(e)).await;
        assert_eq!(r, Some(HubToWarden::Ok));
    }
    let r = s.submit(std::slice::from_ref(&y)).await.unwrap_err();
    assert_eq!(r, vec![(0, AdmissionError::Quarantined)], "held again");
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
                    digest: s.d(e),
                    proof_digest: complaint_digest(&blob(&s.org.ct(e, 1), &s.d(e))),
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
    let f: FreezeResponse = s.c.http.get_ok(&routes::freeze(&eid)).await;
    let mut want = vec![s.d(&a1), s.d(&a2), s.d(&x)];
    want.sort_unstable();
    assert_eq!(f.summary.unwrap().set.excluded, want);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_early_close_survives_a_hub_restart() {
    let tweak = |cfg: &mut wardens_hub::HubConfig| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.timeouts.ack_timeout = sc(Duration::from_secs(10));
    };
    let mut s = Setup::new("close-restart", tweak).await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    let held = s.d(&b[1]);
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
    let mut s = Setup::new("readmit-flood", |cfg| {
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
    // batch, so it cannot reach q = 3 with it: it is parked (held, offered alone) and the
    // honest package commits. Its alone offer ends at once and blocks nobody.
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
    assert!(s.submit(std::slice::from_ref(&p0)).await.is_err(), "held");
    assert!(s.submit(std::slice::from_ref(&p1)).await.is_err(), "held");
    let t = Instant::now();
    let r = s
        .submit(&[h.clone(), bad.clone()])
        .await
        .expect("the honest one commits");
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    assert_eq!(r.quarantined, vec![s.d(&bad)]);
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

/// CSP mode: a parked package keeps its credential, and its re-admission logs and serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parked_package_is_readmitted_with_its_credential() {
    let mut s = Setup::new_csp("parked-csp", 10, |cfg| {
        cfg.max_held_per_warden = 1;
        // A failed alone offer backs off this long; p0 and p1 stay held throughout.
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(2));
    })
    .await;
    let (p0, p1, bad, h) = (s.ballot(0), s.ballot(4), s.ballot(1), s.ballot(2));
    s.nack(0, &[&p0, &bad]);
    s.nack(1, &[&p1, &bad]);
    assert!(s.submit(std::slice::from_ref(&p0)).await.is_err(), "held");
    assert!(s.submit(std::slice::from_ref(&p1)).await.is_err(), "held");
    let r = s
        .submit(&[h.clone(), bad.clone()])
        .await
        .expect("the honest one commits");
    assert_eq!(r.quarantined, vec![s.d(&bad)]);
    s.nack(0, &[&p0]);
    s.nack(1, &[&p1]);
    s.wait_status(&bad, "re-admitted", logged).await;
    let PackageStatus::Logged { batch_no, position } = s.status(&bad).await else {
        unreachable!()
    };
    let served: BatchPackagesResponse =
        s.c.http
            .get_ok(&routes::batch_packages(&s.org.eid(), batch_no))
            .await;
    assert!(bad.csp_sig.is_some());
    assert_eq!(served.envelopes[position as usize].csp_sig, bad.csp_sig);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_complaint_during_readmission_takes_the_package_out_of_the_offer() {
    let mut s = Setup::new("readmit-complaint", |cfg| {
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
    // Re-offered by its digest and body, so each warden checks it again.
    let held = s.d(&b[1]);
    let offered = s.c.wardens[0]
        .wait_push(
            sc(Duration::from_secs(20)),
            |m| matches!(m, HubToWarden::CustodyOffer { digests, .. } if digests.contains(&held)),
        )
        .await;
    assert!(offered.is_some(), "re-admission offer");
    let up = upload(s.org.eid(), 1, s.d(&b[1]), blob(&s.org.ct(&b[1], 1), &[1]));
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
async fn a_voter_with_rejected_packages_is_refused() {
    let mut s = Setup::new("nack-voter-cap", |cfg| cfg.max_rejected_per_voter = 1).await;
    let (p1, p2) = (s.ballot(0), s.ballot(0));
    s.nack(0, &[&p1]);
    s.nack(1, &[&p1]);
    assert!(s.submit(std::slice::from_ref(&p1)).await.is_err(), "held");
    let up = upload(s.org.eid(), 1, s.d(&p1), blob(&s.org.ct(&p1, 1), &[1]));
    assert_eq!(
        s.c.wardens[0].send_initiated(up).await,
        Some(HubToWarden::Ok)
    );
    let e = s.submit(std::slice::from_ref(&p2)).await.unwrap_err();
    assert_eq!(e, vec![(0, AdmissionError::TooManyRejected)]);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unloggable_package_backs_off_between_offers() {
    // Held, then unloggable (warden 1 NACKs it, warden 4 is down): offered again 3, 6, 12 s
    // apart, not at every step.
    let mut s = Setup::new("readmit-backoff", |cfg| {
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
    let bad = s.d(&bad);
    let offers = s.c.wardens[1]
        .drain_pushes()
        .iter()
        .filter(
            |m| matches!(m, HubToWarden::CustodyOffer { digests, .. } if digests.contains(&bad)),
        )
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
    let out = s.c.http.submit(&s.org.batch(vec![e.clone()])).await;
    assert!(matches!(out[..], [SubmitOutcome::Queued { .. }]), "{out:?}");
    tokio::time::sleep(sc(Duration::from_secs(2))).await;
    let addr = s.c.addr();
    s.c.wardens[3].reconnect(addr).await;
    s.wait_status(&e, "logged", logged).await;
    s.c.kill().await;
}

/// SPEC.md "Custody": every offer a member receives carries its own `ct_i` of each package, in
/// position order: the first offer, the offer of the rest after a NACK took a package out, and
/// the re-push to a member that reconnects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_member_is_offered_only_its_own_ciphertexts() {
    let mut s = Setup::new("offer-own-cts", |cfg| {
        cfg.timeouts.reconnect_grace = sc(Duration::from_secs(10));
    })
    .await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    s.nack(0, &[&b[1]]);
    s.nack(1, &[&b[1]]);
    // Warden 3 stays silent, so the quorum waits for warden 4's answer to its re-push.
    s.c.wardens[2].set_behavior(|x| x.ack = false);
    for w in s.c.wardens.iter_mut() {
        w.drain_pushes();
    }
    s.c.wardens[3].disconnect();
    tokio::time::sleep(sc(Duration::from_millis(500))).await;
    s.c.http.submit(&s.org.batch(b.to_vec())).await;
    tokio::time::sleep(sc(Duration::from_secs(2))).await;
    let addr = s.c.addr();
    s.c.wardens[3].reconnect(addr).await;
    s.wait_status(&b[2], "logged", logged).await;
    // Each offered digest is that of one submitted envelope.
    let by_digest: Vec<(Digest, BallotEnvelope)> = b.iter().map(|e| (s.d(e), e.clone())).collect();
    let submitted = |offered: &Digest| {
        let e = by_digest.iter().find(|(d, _)| d == offered).map(|(_, e)| e);
        e.expect("an offered package was submitted").clone()
    };
    let mut shapes = Vec::new();
    for (k, w) in s.c.wardens.iter_mut().enumerate() {
        let index = u8::try_from(k + 1).unwrap();
        for m in w.drain_pushes() {
            let HubToWarden::CustodyOffer { digests, cts, .. } = m else {
                continue;
            };
            let want: Vec<Vec<u8>> = (digests.iter())
                .map(|d| s.org.ct(&submitted(d), index).as_bytes().to_vec())
                .collect();
            assert_eq!(cts, want, "warden {index}");
            shapes.push((index, digests.len()));
        }
    }
    // Wardens 1 to 3 got the offer of three and the rest of two; warden 4 the re-push.
    for index in 1..=3 {
        assert!(
            shapes.contains(&(index, 3)) && shapes.contains(&(index, 2)),
            "{shapes:?}"
        );
    }
    assert!(shapes.iter().any(|(i, _)| *i == 4), "{shapes:?}");
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readmission_commits_do_not_flag_a_slow_warden_silent() {
    // Warden 4 is slow but answers within nack_grace. Two re-admission commits in a row (no
    // grace) go without it; it must still be waited for, so its later NACK holds.
    let mut s = Setup::new("silent-readmit", |cfg| {
        // Both packages are held before either is due, and due some seconds apart.
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(25));
        cfg.timeouts.nack_grace = sc(Duration::from_secs(8));
        cfg.silent_batches = 2;
    })
    .await;
    // It never answers the re-admission offers, so no late answer clears anything. Its answers
    // come after the quorum but inside `late_after`, so it is slow without being marked late.
    let held: Vec<BallotEnvelope> = (0..2).map(|v| s.ballot(v)).collect();
    let digests: Vec<Digest> = held.iter().map(|e| s.d(e)).collect();
    s.c.wardens[3].set_behavior(|b| {
        b.ack_delay = sc(Duration::from_secs(1));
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
    assert_eq!(r.quarantined, vec![s.d(&bad)], "warden 4 was waited for");
    s.c.kill().await;
}

/// F3, ARCH-8: a warden that answers first offers long after the quorum, inside the grace, is
/// waited for in full until `silent_batches` such answers mark it late; then a batch commits
/// `late_after` past its quorum. One answer in time clears the mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_warden_is_waited_for_only_late_after_until_it_answers_in_time() {
    let mut s = Setup::new("late-mark", |cfg| {
        cfg.timeouts.nack_grace = sc(Duration::from_secs(40));
        cfg.silent_batches = 1;
    })
    .await;
    let delay = sc(Duration::from_secs(20));
    s.c.wardens[3].set_behavior(|b| b.ack_delay = delay);
    let mut took = Vec::new();
    for v in 0..2 {
        let e = s.ballot(v);
        let t = Instant::now();
        s.submit(std::slice::from_ref(&e)).await.expect("commits");
        took.push(t.elapsed());
    }
    assert!(took[0] >= delay, "waited for in full: {took:?}");
    assert!(
        took[1] < delay * 3 / 4,
        "waited for late_after only: {took:?}"
    );
    s.c.wardens[3].set_behavior(|b| b.ack_delay = Duration::ZERO);
    // The fake answers offers in order: let it send its late ack before the next offer.
    tokio::time::sleep(delay).await;
    let e = s.ballot(2);
    s.submit(std::slice::from_ref(&e)).await.expect("commits");
    s.c.wardens[3].set_behavior(|b| b.ack_delay = delay);
    let e = s.ballot(3);
    let t = Instant::now();
    s.submit(std::slice::from_ref(&e)).await.expect("commits");
    assert!(
        t.elapsed() >= delay,
        "waited for in full again: {:?}",
        t.elapsed()
    );
    s.c.kill().await;
}

/// ARCH-8: a late-marked warden is never muted. Its late answers come within the grace, so it
/// gains no silence, and a re-admission offer that needs its slow ack still reaches q.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_but_honest_warden_still_counts_on_readmission() {
    let mut s = Setup::new("late-readmit", |cfg| {
        cfg.timeouts.nack_grace = sc(Duration::from_secs(40));
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(5));
        cfg.silent_batches = 1;
    })
    .await;
    let delay = sc(Duration::from_secs(12));
    s.c.wardens[3].set_behavior(|b| b.ack_delay = delay);
    let e = s.ballot(0);
    s.submit(std::slice::from_ref(&e)).await.expect("commits");
    // Marked late now. Warden 1 holds a package; offered again, q = 3 needs warden 4's ack.
    let (held, h) = (s.ballot(1), s.ballot(2));
    s.nack(0, &[&held]);
    let r = s.submit(&[held.clone(), h]).await.expect("commits");
    assert_eq!(r.quarantined, vec![s.d(&held)]);
    s.nack(0, &[]);
    s.wait_status(&held, "re-admitted with warden 4's late ack", logged)
        .await;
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
    assert_eq!(r.quarantined, vec![s.d(&bad)]);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_honest_packages_are_readmitted_while_alone_offers_are_queued() {
    // Sixteen packages that wardens 1 and 3 NACK go to the alone queue (isolated in their first
    // window), each alone offer slowed by their NACK delay; a package warden 2 lies about is held
    // after them. The queues alternate: it is logged while most alone offers are still queued.
    let mut s = Setup::new("readmit-alternate", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(2));
    })
    .await;
    let bad: Vec<BallotEnvelope> = (0..16).map(|v| s.ballot(v)).collect();
    let honest = s.ballot(20);
    s.nack(0, &bad.iter().collect::<Vec<_>>());
    s.nack(2, &bad.iter().collect::<Vec<_>>());
    s.nack(1, &[&honest]);
    assert!(s.submit(&bad).await.is_err(), "all held");
    for w in [0, 2] {
        s.c.wardens[w].set_behavior(|b| b.ack_delay = sc(Duration::from_secs(1)));
    }
    tokio::time::sleep(sc(Duration::from_secs(5))).await;
    assert!(
        s.submit(std::slice::from_ref(&honest)).await.is_err(),
        "held"
    );
    s.c.wardens[3].drain_pushes();
    let mut alone = std::collections::BTreeSet::new();
    let t = Instant::now();
    loop {
        for m in s.c.wardens[3].drain_pushes() {
            if let HubToWarden::CustodyOffer { digests, .. } = m
                && digests.len() == 1
                && let Some(i) = bad.iter().position(|b| s.d(b) == digests[0])
            {
                alone.insert(i);
            }
        }
        if logged(&s.status(&honest).await) {
            break;
        }
        assert!(t.elapsed() < sc(Duration::from_secs(60)), "never logged");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        alone.len() < 8,
        "{} alone offers before the honest package",
        alone.len()
    );
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mute_member_does_not_hold_alone_offers_for_ack_timeout() {
    // Warden 4 is connected but never answers; after two batches it is flagged silent. A held
    // package warden 1 NACKs then cannot reach q = 3 at re-admission, and its offers must end
    // at once instead of lasting ack_timeout (30 s) ahead of honest batches.
    let mut s = Setup::new("readmit-mute", |cfg| {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovered_warden_clears_its_flag_on_readmission_offers() {
    // Warden 4 is flagged silent, then answers again; warden 1 holds P and NACKs it at
    // re-admission, and no first offer follows. Warden 4's answer to an ended re-admission
    // offer clears its flag, so P is logged within two backoff steps. Times scale with a round:
    // the grace fits an alone offer's acks, and P is due after both first offers.
    let u = round().await;
    let grace = (u * 3).max(sc(Duration::from_secs(4)));
    let qt = grace + u * 4;
    let mut s = Setup::new("flag-recovered", |cfg| {
        cfg.timeouts.quarantine_timeout = qt;
        cfg.timeouts.nack_grace = grace;
        cfg.silent_batches = 1;
    })
    .await;
    let (p, h, x) = (s.ballot(0), s.ballot(1), s.ballot(2));
    s.nack(0, &[&p]);
    s.submit(&[p.clone(), h]).await.expect("commits");
    s.c.wardens[3].set_behavior(|b| b.ack = false);
    s.submit(std::slice::from_ref(&x)).await.expect("commits");
    // Wardens 2-4 ack one round late, so warden 1's NACK ends each alone offer first: only a
    // cleared flag lets the next one wait for their acks.
    for w in 1..4 {
        s.c.wardens[w].set_behavior(|b| {
            b.ack = true;
            b.ack_delay = u;
        });
    }
    let t = Instant::now();
    loop {
        if logged(&s.status(&p).await) {
            break;
        }
        assert!(
            t.elapsed() < qt * 3 + grace * 2,
            "P kept out by a stale flag"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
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
    let want = vec![s.d(&bad)];
    s.c.kill().await;
    r.quarantined == want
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
    assert_eq!(r.quarantined, vec![s.d(&bad)]);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_alone_readmission_offer_waits_at_most_nack_grace() {
    // Warden 4 acks first offers but ignores re-admission offers of P (never flagged), and
    // warden 1 NACKs P: its alone offer ends at nack_grace, not ack_timeout (30 s).
    let mut s = Setup::new("alone-cap", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(1));
        cfg.timeouts.nack_grace = sc(Duration::from_secs(2));
    })
    .await;
    let (p, h) = (s.ballot(0), s.ballot(1));
    s.nack(0, &[&p]);
    let held = s.d(&p);
    s.c.wardens[3].set_behavior(|b| b.silent_for = vec![held]);
    s.submit(&[p.clone(), h]).await.expect("commits");
    tokio::time::sleep(sc(Duration::from_secs(3))).await;
    let e = s.ballot(2);
    let t = Instant::now();
    s.submit(std::slice::from_ref(&e)).await.expect("commits");
    assert!(t.elapsed() < prompt(), "{:?}", t.elapsed());
    s.c.kill().await;
}

/// CSP mode at `N = 2`: a held package keeps its voter's cap slot and its credential. While it
/// is held a new voter is refused at the cap; re-admission then logs it with its credential,
/// and the cap stays full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_package_keeps_its_slot_and_its_credential() {
    let mut s = Setup::new_csp("held-slot", 2, |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(2));
    })
    .await;
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    s.nack(0, &[&b[1]]);
    s.nack(1, &[&b[1]]);
    let r = s.submit(&b[..2]).await.expect("the rest commits");
    assert_eq!(r.quarantined, vec![s.d(&b[1])]);
    s.nack(0, &[]);
    s.nack(1, &[]);
    let cap = vec![(0, AdmissionError::VoterCapReached)];
    assert_eq!(s.submit(&b[2..]).await.unwrap_err(), cap);
    s.wait_status(&b[1], "re-admitted", logged).await;
    let PackageStatus::Logged { batch_no, position } = s.status(&b[1]).await else {
        unreachable!()
    };
    let served: BatchPackagesResponse =
        s.c.http
            .get_ok(&routes::batch_packages(&s.org.eid(), batch_no))
            .await;
    assert_eq!(served.envelopes[position as usize].csp_sig, b[1].csp_sig);
    assert!(b[1].csp_sig.is_some());
    assert_eq!(s.submit(&b[2..]).await.unwrap_err(), cap);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_nack_listing_more_packages_than_its_offer_is_ignored() {
    // Its NACK not counting, the quorum waits out nack_grace for warden 0.
    let mut s = Setup::new("nack-too-long", |cfg| {
        cfg.timeouts.nack_grace = Duration::from_secs(1);
    })
    .await;
    let b = s.ballot(0);
    s.nack(0, &[&b]);
    s.c.wardens[0].set_behavior(|w| w.nack_extra = vec![[0xEE; 32]]);
    let r = s.submit(std::slice::from_ref(&b)).await.expect("commits");
    assert!(r.quarantined.is_empty(), "{:?}", r.quarantined);
    assert!(logged(&s.status(&b).await));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_package_reusing_a_quarantined_nonce_is_refused() {
    let mut s = Setup::new("nack-nonce-reuse", |_| {}).await;
    let p1 = s.ballot(0);
    s.nack(0, &[&p1]);
    s.nack(1, &[&p1]);
    let held = s.submit(std::slice::from_ref(&p1)).await.unwrap_err();
    assert_eq!(held, vec![(0, AdmissionError::Quarantined)]);
    // Same voter and nonce, other ciphertexts: its seed claims would open p1's share.
    let mut pkg = p1.package.clone();
    pkg[wardens_protocol::package::HEADER_LEN] ^= 1;
    let mut p2 = BallotEnvelope::sign(&s.org.params, pkg, &s.org.voters[0], &mut rng(7)).unwrap();
    p2.validity_proof = Some(vec![1]);
    let reused = vec![(0, AdmissionError::ReusedNonce)];
    let e = s.submit(std::slice::from_ref(&p2)).await.unwrap_err();
    assert_eq!(e, reused);
    // Still refused once p1 is rejected by a complaint.
    let up = upload(s.org.eid(), 1, s.d(&p1), blob(&s.org.ct(&p1, 1), &[1]));
    assert_eq!(
        s.c.wardens[0].send_initiated(up).await,
        Some(HubToWarden::Ok)
    );
    assert!(matches!(
        s.status(&p1).await,
        PackageStatus::Rejected { .. }
    ));
    let e = s.submit(&[p2]).await.unwrap_err();
    assert_eq!(e, reused);
    s.c.kill().await;
}

/// SPEC.md "Ballot order": a ballot cast before its voter's logged or held one is refused with
/// that bound, both by the pre-check (logged) and by the worker (held); a tie passes and the
/// later one counts. A voter keeps at most one held package.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revote_cast_before_the_voters_logged_or_held_ballot_is_refused() {
    let mut s = Setup::new("cast-at-behind", |_| {}).await;
    let start = s.vks.params.start;
    let behind = |after: u64| AdmissionError::CastAtBehind { min: start + after };
    let first = s.ballot_at(0, 100);
    s.submit(std::slice::from_ref(&first))
        .await
        .expect("logged");
    let early = s.ballot_at(0, 50);
    let e = s.submit(std::slice::from_ref(&early)).await.unwrap_err();
    assert_eq!(e, vec![(0, behind(100))]);
    // Held: the worker refuses with the held package's cast_at.
    let held = s.ballot_at(1, 100);
    s.nack(0, &[&held]);
    s.nack(1, &[&held]);
    let e = s.submit(std::slice::from_ref(&held)).await.unwrap_err();
    assert_eq!(e, vec![(0, AdmissionError::Quarantined)]);
    let early = s.ballot_at(1, 99);
    let e = s.submit(std::slice::from_ref(&early)).await.unwrap_err();
    assert_eq!(e, vec![(0, behind(100))]);
    // Within one request: a position behind an earlier one of its voter, refused alone.
    let (a, b) = (s.ballot_at(2, 30), s.ballot_at(2, 20));
    let r = s
        .submit(&[a.clone(), b])
        .await
        .expect("the first is logged");
    assert_eq!(r.errors, vec![(1, behind(30))]);
    assert!(logged(&s.status(&a).await));
    // A tie passes, logs, and drops the held one.
    let tie = s.ballot_at(1, 100);
    s.submit(std::slice::from_ref(&tie))
        .await
        .expect("a tie passes");
    assert_eq!(s.status(&held).await, PackageStatus::Unknown);
    assert!(logged(&s.status(&tie).await));
    s.c.kill().await;
}

/// Parked packages pass every hold cap, yet a voter cannot pile up decreasing-cast_at packages
/// through the parked path (each is behind its held one), a later one supersedes the held one,
/// and once the quarantine retains its bound no batch is formed from the queue until it drains:
/// a new ballot waits queued, `blocked: HeldCaps`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_parked_path_is_bounded_per_voter_and_in_total() {
    let mut s = Setup::new("parked-bound", |cfg| {
        // Every NACK holds nothing, so two NACKs park the package.
        cfg.max_held_per_warden = 0;
        cfg.max_quarantine = 0;
        cfg.max_parked = 2;
        // A failed re-admission offer backs off this long.
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(2));
    })
    .await;
    let start = s.vks.params.start;
    let (p, q, r) = (
        s.ballot_at(0, 100),
        s.ballot_at(0, 110),
        s.ballot_at(1, 100),
    );
    s.nack(0, &[&p, &q, &r]);
    s.nack(1, &[&p, &q, &r]);
    let quarantined = vec![(0, AdmissionError::Quarantined)];
    let e = s.submit(std::slice::from_ref(&p)).await.unwrap_err();
    assert_eq!(e, quarantined);
    // The flood: every earlier package of voter 0 is refused before any offer.
    for after in [99, 60, 1] {
        let flood = s.ballot_at(0, after);
        let e = s.submit(std::slice::from_ref(&flood)).await.unwrap_err();
        let min = start + 100;
        assert_eq!(e, vec![(0, AdmissionError::CastAtBehind { min })]);
    }
    // A later one parks and supersedes p: one held package for voter 0.
    let e = s.submit(std::slice::from_ref(&q)).await.unwrap_err();
    assert_eq!(e, quarantined);
    assert_eq!(s.status(&p).await, PackageStatus::Unknown);
    assert!(matches!(
        s.status(&q).await,
        PackageStatus::Quarantined { .. }
    ));
    // Voter 1's parked package fills the bound of two: a new ballot waits in the queue.
    let e = s.submit(std::slice::from_ref(&r)).await.unwrap_err();
    assert_eq!(e, quarantined);
    let other = s.ballot(5);
    let out = s.c.http.submit(&s.org.batch(vec![other.clone()])).await;
    assert!(matches!(out[..], [SubmitOutcome::Queued { .. }]), "{out:?}");
    s.wait_status(&other, "blocked by the held caps", |st| {
        matches!(
            st,
            PackageStatus::Queued {
                blocked: Some(QueueBlock::HeldCaps),
                ..
            }
        )
    })
    .await;
    // Once the wardens stop lying, re-admission drains it and the queue moves again.
    s.nack(0, &[]);
    s.nack(1, &[]);
    s.wait_status(&q, "re-admitted", logged).await;
    s.wait_status(&r, "re-admitted", logged).await;
    s.wait_status(&other, "logged", logged).await;
    s.c.kill().await;
}

/// HUB-7: the worker keeps no envelope of a batch in custody. A whole batch commits with the
/// sums of its loaded window; one with a NACKed package taken out sums the rest again from their
/// bodies. Either way the stored running sums equal a recount of the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn running_sums_after_a_nack_removal_equal_a_recount_of_the_log() {
    use wardens_protocol::tally::CommitmentSums;
    let mut s = Setup::new("nack-sums", |_| {}).await;
    let whole = [s.ballot(3), s.ballot(4)];
    s.submit(&whole).await.expect("commits whole");
    let b = [s.ballot(0), s.ballot(1), s.ballot(2)];
    s.nack(0, &[&b[1]]);
    s.nack(1, &[&b[1]]);
    let r = s.submit(&b).await.expect("the rest commits");
    assert_eq!(r.certificate.k, 2);
    let path = s.c.dir.join("hub.db");
    let conn = wardens_hub::store::open_reader(&path).unwrap();
    let files = wardens_hub::bodies::FileBodies::open(&path);
    let params = s.org.params.clone();
    let mut recount = CommitmentSums::new(&params);
    for n in 0..=r.certificate.batch_no {
        let (_, envs) = wardens_hub::store::batch(&conn, &files, &params.election_id, n)
            .unwrap()
            .unwrap();
        for e in envs {
            let pkg = wardens_protocol::package::parse_package(&params, &e.package).unwrap();
            recount.add(&pkg).unwrap();
        }
    }
    assert_eq!(recount.count(), 4);
    let running = wardens_hub::store::running_sums(&conn, &params).unwrap();
    assert_eq!(running, recount);
    s.c.kill().await;
}

#[cfg(feature = "test-hooks")]
/// Holds `b[1]` in quarantine (warden 0 NACKs it) and returns its complaint upload by warden 0,
/// signed up front: stored with `complaint_store_delay`, it keeps the election worker busy.
async fn held_with_complaint(s: &mut Setup) -> WardenToHub {
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    s.submit(&b).await.expect("commits");
    for w in 0..4 {
        s.c.wardens[w].set_behavior(|x| x.nack.clear());
    }
    upload(s.org.eid(), 1, s.d(&b[1]), blob(&s.org.ct(&b[1], 1), &[1]))
}

#[cfg(feature = "test-hooks")]
/// Submits `envs` and waits until warden 0 is offered them (earlier pushes discarded).
async fn offered(s: &mut Setup, envs: &[BallotEnvelope]) -> u32 {
    s.c.wardens[0].drain_pushes();
    let out = s.c.http.submit(&s.org.batch(envs.to_vec())).await;
    assert!(
        out.iter()
            .all(|o| matches!(o, SubmitOutcome::Queued { .. })),
        "{out:?}"
    );
    let d = s.d(&envs[0]);
    match s.c.wardens[0]
        .wait_push(
            prompt(),
            |m| matches!(m, HubToWarden::CustodyOffer { digests, .. } if digests.contains(&d)),
        )
        .await
    {
        Some(HubToWarden::CustodyOffer { batch_no, .. }) => batch_no,
        other => panic!("no offer: {other:?}"),
    }
}

#[cfg(feature = "test-hooks")]
/// Offers of batch `n` pushed to warden 0 since the last look.
fn offers_of(s: &mut Setup, n: u32) -> usize {
    (s.c.wardens[0].drain_pushes().iter())
        .filter(|m| matches!(m, HubToWarden::CustodyOffer { batch_no, .. } if *batch_no == n))
        .count()
}

#[cfg(feature = "test-hooks")]
/// SPEC.md "Admission-time complaints": acks the hub received before `ack_timeout` ran out count,
/// though the worker reads them only after a complaint store that outlasts the timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acks_queued_behind_a_slow_complaint_commit_past_the_ack_timeout() {
    let mut s = Setup::new("queued-acks", |cfg| {
        cfg.timeouts.ack_timeout = sc(Duration::from_secs(10));
        cfg.complaint_store_delay = Some(sc(Duration::from_secs(14)));
    })
    .await;
    let complaint = held_with_complaint(&mut s).await;
    for w in 0..4 {
        s.c.wardens[w].set_behavior(|x| x.ack_delay = sc(Duration::from_secs(2)));
    }
    let e = s.ballot(2);
    let n = offered(&mut s, std::slice::from_ref(&e)).await;
    // Stored after `ack_timeout`; every ack came in meanwhile.
    let t = Instant::now();
    assert_eq!(
        s.c.wardens[0].send_initiated(complaint).await,
        Some(HubToWarden::Ok)
    );
    assert!(
        t.elapsed() > sc(Duration::from_secs(10)),
        "{:?}",
        t.elapsed()
    );
    s.wait_status(&e, "logged", logged).await;
    assert_eq!(offers_of(&mut s, n), 0, "committed on its first offer");
    s.c.kill().await;
}

#[cfg(feature = "test-hooks")]
/// An ack of another `D_b` queued behind the same slow complaint still counts for nothing: the
/// offer times out and is made again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_ack_queued_behind_a_slow_complaint_does_not_count() {
    let mut s = Setup::new("queued-stale-ack", |cfg| {
        cfg.timeouts.ack_timeout = sc(Duration::from_secs(10));
        cfg.complaint_store_delay = Some(sc(Duration::from_secs(14)));
    })
    .await;
    let complaint = held_with_complaint(&mut s).await;
    for w in 0..4 {
        s.c.wardens[w].set_behavior(|x| x.ack_delay = sc(Duration::from_secs(2)));
    }
    s.c.wardens[2].set_behavior(|x| x.ack_tamper = AckTamper::WrongDb);
    s.c.wardens[3].set_behavior(|x| x.ack = false);
    let e = s.ballot(2);
    let n = offered(&mut s, std::slice::from_ref(&e)).await;
    assert_eq!(
        s.c.wardens[0].send_initiated(complaint).await,
        Some(HubToWarden::Ok)
    );
    let again = s.c.wardens[0]
        .wait_push(
            sc(Duration::from_secs(10)),
            |m| matches!(m, HubToWarden::CustodyOffer { batch_no, .. } if *batch_no == n),
        )
        .await;
    assert!(again.is_some(), "timed out and offered again");
    assert!(matches!(s.status(&e).await, PackageStatus::Queued { .. }));
    s.c.wardens[2].set_behavior(|x| x.ack_tamper = AckTamper::None);
    s.wait_status(&e, "logged on the next offer", logged).await;
    s.c.kill().await;
}

#[cfg(feature = "test-hooks")]
/// A NACK the hub received before `nack_grace` ran out acts, though the worker reads it only
/// after a complaint store that outlasts the grace: its package is held, not logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_nack_queued_behind_a_slow_complaint_acts_before_the_grace_commit() {
    let mut s = Setup::new("queued-nack", |cfg| {
        cfg.timeouts.nack_grace = sc(Duration::from_secs(8));
        cfg.complaint_store_delay = Some(sc(Duration::from_secs(10)));
    })
    .await;
    let complaint = held_with_complaint(&mut s).await;
    let b = [s.ballot(2), s.ballot(3)];
    // Wardens 0-2 ack at once; warden 3 NACKs while the complaint is being stored.
    let bad = s.d(&b[1]);
    s.c.wardens[3].set_behavior(|x| {
        x.nack = vec![bad];
        x.ack_delay = sc(Duration::from_secs(5));
    });
    offered(&mut s, &b).await;
    tokio::time::sleep(sc(Duration::from_secs(4))).await;
    assert_eq!(
        s.c.wardens[0].send_initiated(complaint).await,
        Some(HubToWarden::Ok)
    );
    s.wait_status(&b[0], "logged", logged).await;
    assert!(
        matches!(s.status(&b[1]).await, PackageStatus::Quarantined { .. }),
        "{:?}",
        s.status(&b[1]).await
    );
    s.c.kill().await;
}

/// The hub's bodies, where each envelope read, once `on`, first makes the WAL start over: it can
/// only if no read of the hub keeps a snapshot open while it reads body files.
#[cfg(feature = "test-hooks")]
struct RestartingWal {
    inner: Arc<common::readiness::Damaging>,
    path: std::path::PathBuf,
    on: std::sync::atomic::AtomicBool,
    /// Whether the WAL started over, per read that found frames in it.
    over: std::sync::Mutex<Vec<bool>>,
}

#[cfg(feature = "test-hooks")]
impl RestartingWal {
    async fn setup(
        name: &str,
        tweak: impl FnOnce(&mut wardens_hub::HubConfig),
    ) -> (Setup, Arc<Self>) {
        let mut store = None;
        let s = Setup::new(name, |cfg| {
            tweak(cfg);
            let r = Arc::new(RestartingWal {
                inner: common::readiness::Damaging::new(cfg),
                path: cfg.db_path(),
                on: Default::default(),
                over: Default::default(),
            });
            cfg.bodies_override = Some(r.clone());
            store = Some(r);
        })
        .await;
        (s, store.unwrap())
    }

    fn start(&self) {
        self.on.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// The outcomes since the last call.
    fn outcomes(&self) -> Vec<bool> {
        std::mem::take(&mut *self.over.lock().unwrap())
    }

    fn restart(&self) {
        let c = rusqlite::Connection::open(&self.path).unwrap();
        c.busy_timeout(Duration::ZERO).unwrap();
        let (t, mut frames) = (Instant::now(), 0);
        while t.elapsed() < Duration::from_secs(3) {
            let r = c.query_row("PRAGMA wal_checkpoint(RESTART)", [], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            });
            if let Ok((busy, log)) = r {
                frames = frames.max(log);
                if busy == 0 {
                    if frames > 0 {
                        self.over.lock().unwrap().push(true);
                    }
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.over.lock().unwrap().push(false);
    }
}

#[cfg(feature = "test-hooks")]
impl wardens_hub::bodies::BodyStore for RestartingWal {
    fn read(
        &self,
        eid: &[u8; 32],
        hash: &Digest,
    ) -> std::io::Result<wardens_hub::bodies::BodyRead> {
        self.inner.read(eid, hash)
    }

    fn read_envelope(
        &self,
        eid: &[u8; 32],
        hash: &Digest,
        env_len: u64,
    ) -> std::io::Result<Option<Vec<u8>>> {
        if self.on.load(std::sync::atomic::Ordering::SeqCst) {
            self.restart();
        }
        self.inner.read_envelope(eid, hash, env_len)
    }

    fn intact(&self, eid: &[u8; 32], hash: &Digest, len: u64) -> std::io::Result<bool> {
        self.inner.intact(eid, hash, len)
    }

    fn unlogged(&self, eid: &[u8; 32], hash: &Digest) -> bool {
        self.inner.unlogged(eid, hash)
    }
}

/// SPEC.md "Sizing under load": the worker reads the bodies of held packages with no snapshot
/// open, so the WAL can start over while it does.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wal_starts_over_while_held_bodies_are_read() {
    let (mut s, store) = RestartingWal::setup("wal-held", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(2));
    })
    .await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    s.submit(&b).await.expect("the rest commits");
    s.c.wardens[0].set_behavior(|x| x.nack.clear());
    store.start();
    s.wait_status(&b[1], "re-admitted", logged).await;
    let over = store.outcomes();
    assert!(!over.is_empty() && over.iter().all(|o| *o), "{over:?}");
    s.c.kill().await;
}

/// The same for the bodies of the packages a NACK lists.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wal_starts_over_while_nacked_bodies_are_read() {
    let (mut s, store) = RestartingWal::setup("wal-nacked", |_| {}).await;
    let b = [s.ballot(0), s.ballot(1)];
    s.nack(0, &[&b[1]]);
    s.c.wardens[0].set_behavior(|x| x.ack_delay = sc(Duration::from_secs(2)));
    offered(&mut s, &b).await;
    store.start();
    let held = |p: &PackageStatus| matches!(p, PackageStatus::Quarantined { .. });
    s.wait_status(&b[1], "held", held).await;
    let over = store.outcomes();
    assert!(!over.is_empty() && over.iter().all(|o| *o), "{over:?}");
    s.c.kill().await;
}
