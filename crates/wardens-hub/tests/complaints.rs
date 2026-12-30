//! Complaint uploads and Ready messages at the hub, with a scripted complaint verifier: only a
//! proof the verifier finds invalid refuses its warden, a refused warden's uploads and repeats of
//! one in flight are not checked again, a re-proved complaint completes the Ready that signs it,
//! and a session outside the committee is `Unauthorized`.
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use wardens_crypto::{Ciphertext, Digest, os_rng};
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
    CloseResponse, ErrorCode, HubToWarden, ManifestResponse, PackageStatus, ReadyStatus,
    WardenToHub, routes,
};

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

/// Proof bytes the scripted verifier refuses as invalid.
const INVALID: &[u8] = &[0xBA];
/// Proof bytes on which the scripted verifier fails itself (a caught panic, a setup error).
const BROKEN: &[u8] = &[0x1E];
/// Proof bytes the scripted verifier accepts after a second.
const SLOW: &[u8] = &[0x51];

/// Accepts every proof but [`INVALID`] and [`BROKEN`], counting its calls.
struct Scripted(Arc<AtomicUsize>);

impl ComplaintVerifier for Scripted {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &Ciphertext,
        _: &Digest,
        _: &ComplaintClaim,
        proof: &[u8],
    ) -> Result<(), ComplaintError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        match proof {
            INVALID => Err(ComplaintError::Invalid("scripted".into())),
            BROKEN => Err(ComplaintError::Internal("scripted".into())),
            SLOW => {
                std::thread::sleep(Duration::from_secs(1));
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

struct Setup {
    c: Cluster,
    org: Org,
    vks: VerifiedKeySet,
    calls: Arc<AtomicUsize>,
}

impl Setup {
    /// `n` registered wardens; the committee is wardens 0..4 (nu = 4, q = 3).
    async fn new(name: &str, n: usize) -> Setup {
        Self::with(name, n, |_| {}).await
    }

    /// [`Setup::new`] with `tweak` applied to the hub config last.
    async fn with(name: &str, n: usize, tweak: impl FnOnce(&mut wardens_hub::HubConfig)) -> Setup {
        let calls = Arc::new(AtomicUsize::new(0));
        let v = calls.clone();
        let c = Cluster::start(name, n, move |cfg| {
            cfg.validator = with_policies(AnyProof);
            cfg.complaint_verifier = Arc::new(Scripted(v));
            cfg.timeouts.ack_timeout = sc(Duration::from_secs(30));
            cfg.timeouts.nack_grace = sc(Duration::from_secs(20));
            cfg.timeouts.ceremony_timeout = sc(cfg.timeouts.ceremony_timeout);
            tweak(cfg);
        })
        .await;
        for w in &c.wardens {
            w.set_behavior(|b| b.ready = false);
        }
        let mut org = Org::new(21, &ElectionSpec::new(4, 2, 3, 1, 8));
        let vks = c.ready(&mut org).await;
        Setup { c, org, vks, calls }
    }

    fn ballot(&mut self, v: usize) -> BallotEnvelope {
        let mut e = self.org.ballot(&self.vks, v, &[1]);
        e.validity_proof = Some(vec![1]);
        e
    }

    /// Submits `envs` and waits until each left the queue: `Ok` once all are logged, else the
    /// statuses (SPEC.md "Ingest queue").
    async fn submit(&self, envs: &[BallotEnvelope]) -> Result<(), Vec<PackageStatus>> {
        let r = (self.c.http)
            .submit_settled(&self.org.params, &self.org.batch(envs.to_vec()))
            .await;
        if r.statuses
            .iter()
            .all(|s| matches!(s, PackageStatus::Logged { .. }))
        {
            Ok(())
        } else {
            Err(r.statuses)
        }
    }

    /// Two held packages: wardens 0 and 1 NACK both.
    async fn two_held(&mut self) -> [BallotEnvelope; 2] {
        let b = [self.ballot(0), self.ballot(1)];
        let ds: Vec<Digest> = b.iter().map(|e| self.org.digest(e)).collect();
        for w in 0..2 {
            let ds = ds.clone();
            self.c.wardens[w].set_behavior(|x| x.nack = ds);
        }
        assert!(self.submit(&b).await.is_err(), "both held");
        for w in 0..2 {
            self.c.wardens[w].set_behavior(|x| x.nack = Vec::new());
        }
        b
    }

    fn complaint(&self, index: u8, e: &BallotEnvelope, proof: &[u8]) -> WardenToHub {
        let blob = encode_complaint(&ComplaintClaim::Malformed, &self.org.ct(e, index), proof);
        upload(self.org.eid(), index, self.org.digest(e), blob)
    }

    async fn status(&self, e: &BallotEnvelope) -> PackageStatus {
        let path = routes::package(&self.org.eid(), &self.org.digest(e));
        self.c.http.get_ok(&path).await
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn code(r: Option<HubToWarden>) -> ErrorCode {
    match r {
        Some(HubToWarden::Error { code, .. }) => code,
        other => panic!("expected an error, got {other:?}"),
    }
}

fn rejected(s: &PackageStatus) -> bool {
    matches!(s, PackageStatus::Rejected { .. })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_the_hub_cannot_complete_refuses_no_warden() {
    let mut s = Setup::new("complaint-internal", 4).await;
    let b = s.two_held().await;
    let w = &s.c.wardens[0];
    assert_eq!(
        code(w.send_initiated(s.complaint(1, &b[0], BROKEN)).await),
        ErrorCode::Internal
    );
    assert!(!rejected(&s.status(&b[0]).await));
    // Not refused: its next complaint is checked and stored.
    assert_eq!(
        w.send_initiated(s.complaint(1, &b[1], &[7])).await,
        Some(HubToWarden::Ok)
    );
    assert!(rejected(&s.status(&b[1]).await));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_wardens_complaints_are_not_checked_again() {
    let mut s = Setup::new("complaint-banned", 4).await;
    let b = s.two_held().await;
    let w = &s.c.wardens[0];
    assert_eq!(
        code(w.send_initiated(s.complaint(1, &b[0], INVALID)).await),
        ErrorCode::BadRequest
    );
    assert_eq!(s.calls(), 1);
    assert_eq!(
        code(w.send_initiated(s.complaint(1, &b[1], &[7])).await),
        ErrorCode::BadRequest
    );
    assert_eq!(s.calls(), 1, "refused before the check");
    assert!(!rejected(&s.status(&b[1]).await));
    s.c.kill().await;
}

/// ADV-05: an upload whose signature is not the warden's own over the upload body is refused
/// before any check and bans nobody: an on-path injector cannot ban a warden. A signed invalid
/// proof still bans (above).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsigned_complaint_upload_bans_nobody() {
    let mut s = Setup::new("complaint-unsigned", 4).await;
    let b = s.two_held().await;
    let w = &s.c.wardens[0];
    let forge = |up: WardenToHub, sig: Vec<u8>| match up {
        WardenToHub::Complaint {
            election_id,
            index,
            digest,
            proof,
            ..
        } => WardenToHub::Complaint {
            election_id,
            index,
            digest,
            proof,
            sig,
        },
        _ => unreachable!(),
    };
    let honest = s.complaint(1, &b[0], INVALID);
    let WardenToHub::Complaint { sig: good, .. } = &honest else {
        unreachable!()
    };
    let mut flipped = good.clone();
    flipped[100] ^= 1;
    // Warden 2's valid signature over the same body is not warden 1's.
    let WardenToHub::Complaint { sig: other, .. } = upload(
        s.org.eid(),
        2,
        s.org.digest(&b[0]),
        encode_complaint(&ComplaintClaim::Malformed, &s.org.ct(&b[0], 2), INVALID),
    ) else {
        unreachable!()
    };
    // A signature of another blob does not cover this one.
    let WardenToHub::Complaint { sig: elsewhere, .. } = s.complaint(1, &b[0], &[7]) else {
        unreachable!()
    };
    for sig in [Vec::new(), flipped, other, elsewhere] {
        assert_eq!(
            code(w.send_initiated(forge(honest.clone(), sig)).await),
            ErrorCode::BadSignature
        );
    }
    assert_eq!(s.calls(), 0, "refused before the check");
    // Not refused: its signed complaint is checked and stored.
    assert_eq!(
        w.send_initiated(s.complaint(1, &b[1], &[7])).await,
        Some(HubToWarden::Ok)
    );
    assert!(rejected(&s.status(&b[1]).await));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_complaint_is_checked_once_at_a_time() {
    let mut s = Setup::new("complaint-in-flight", 4).await;
    let b = s.two_held().await;
    let w = &s.c.wardens[0];
    let up = s.complaint(1, &b[0], SLOW);
    let (r1, r2) = tokio::join!(w.send_initiated(up.clone()), w.send_initiated(up.clone()));
    let answers = [r1, r2].map(|r| match r {
        Some(HubToWarden::Ok) => None,
        other => Some(code(other)),
    });
    assert!(
        answers == [None, Some(ErrorCode::Busy)] || answers == [Some(ErrorCode::Busy), None],
        "{answers:?}"
    );
    assert_eq!(s.calls(), 1);
    // Stored by then: a resend is answered without a check.
    assert_eq!(w.send_initiated(up).await, Some(HubToWarden::Ok));
    assert_eq!(s.calls(), 1);
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_proved_complaint_completes_the_ready_that_signs_it() {
    let mut s = Setup::new("complaint-reproved", 4).await;
    let b = s.ballot(0);
    s.submit(std::slice::from_ref(&b)).await.expect("logged");
    let eid = s.org.eid();
    let _: CloseResponse = s.c.http.post_ok(&routes::close(&eid), &s.org.close()).await;
    let m =
        s.c.http
            .get_ok::<ManifestResponse>(&routes::manifest(&eid))
            .await
            .manifest;
    let w = &s.c.wardens[0];
    // Proof A was uploaded before a restore; the warden re-proved B and its Ready signs B.
    let (a, bb) = (s.complaint(1, &b, &[0xA]), s.complaint(1, &b, &[0xB]));
    assert_eq!(w.send_initiated(a).await, Some(HubToWarden::Ok));
    let WardenToHub::Complaint { proof: blob_b, .. } = &bb else {
        unreachable!()
    };
    let entry = ReadyEntry {
        digest: s.org.digest(&b),
        proof_digest: complaint_digest(blob_b),
    };
    let ready = Ready::create(&m, 1, vec![entry], w.sk(), &mut os_rng()).unwrap();
    assert_eq!(
        w.send_initiated(WardenToHub::Ready(ready)).await,
        Some(HubToWarden::Ok)
    );
    let status = |s: &Setup| {
        let http = s.c.http.clone();
        async move {
            http.get_ok::<ReadyStatus>(&routes::ready_status(&eid, 1))
                .await
        }
    };
    let st = status(&s).await;
    assert!(st.stored && !st.complete, "{st:?}");
    assert_eq!(st.missing, vec![entry.digest]);
    assert_eq!(w.send_initiated(bb).await, Some(HubToWarden::Ok));
    let st = status(&s).await;
    assert!(st.complete && st.missing.is_empty(), "{st:?}");
    // The signed proof now stays: another one is not even checked.
    let before = s.calls();
    let c = s.complaint(1, &b, &[0xC]);
    assert_eq!(
        s.c.wardens[0].send_initiated(c).await,
        Some(HubToWarden::Ok)
    );
    assert_eq!(s.calls(), before);
    s.c.kill().await;
}

/// S1: complaint and Ready answers take room in a byte budget of their own, so with it full they
/// are `Busy` after `admission_wait`, and served once it frees.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn complaint_and_ready_answers_wait_for_their_budget() {
    let mut s = Setup::with("complaint-budget", 4, |cfg| {
        cfg.admission_wait = Duration::from_millis(200);
    })
    .await;
    let b = s.ballot(0);
    s.submit(std::slice::from_ref(&b)).await.expect("logged");
    let eid = s.org.eid();
    let _: CloseResponse = s.c.http.post_ok(&routes::close(&eid), &s.org.close()).await;
    let m =
        s.c.http
            .get_ok::<ManifestResponse>(&routes::manifest(&eid))
            .await
            .manifest;
    let w = &s.c.wardens[0];
    let upload = s.complaint(1, &b, &[0xB]);
    let WardenToHub::Complaint { proof: blob, .. } = &upload else {
        unreachable!()
    };
    let entry = ReadyEntry {
        digest: s.org.digest(&b),
        proof_digest: complaint_digest(blob),
    };
    let ready = Ready::create(&m, 1, vec![entry], w.sk(), &mut os_rng()).unwrap();
    assert_eq!(w.send_initiated(upload).await, Some(HubToWarden::Ok));
    assert_eq!(
        w.send_initiated(WardenToHub::Ready(ready)).await,
        Some(HubToWarden::Ok)
    );
    let paths = [
        routes::complaint(&eid, 1, &entry.digest),
        routes::ready(&eid, 1),
    ];
    let hub = s.c.hub.as_ref().unwrap();
    let held = hub.hold_answer_budget().await;
    for p in &paths {
        let (status, body) = s.c.http.get(p).await;
        assert_eq!(status, 503, "{p}");
        let e: wardens_protocol::wire::ApiError = wardens_protocol::wire::decode(&body).unwrap();
        assert_eq!(e.code, ErrorCode::Busy);
    }
    drop(held);
    let mut served = Vec::new();
    for p in &paths {
        served.push(s.c.http.get(p).await.0);
    }
    assert_eq!(served, [200, 200]);
    // Each answer gave its room back.
    let all = tokio::time::timeout(Duration::from_secs(5), hub.hold_answer_budget()).await;
    assert!(matches!(all, Ok(Some(_))));
    s.c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ready_and_a_complaint_from_outside_the_committee_are_unauthorized() {
    // Warden 4 is registered and connected but not in the committee.
    let mut s = Setup::new("complaint-outsider", 5).await;
    let b = s.ballot(0);
    s.submit(std::slice::from_ref(&b)).await.expect("logged");
    let outsider = &s.c.wardens[4];
    assert_eq!(
        code(outsider.send_initiated(s.complaint(1, &b, &[7])).await),
        ErrorCode::Unauthorized
    );
    assert_eq!(s.calls(), 0);
    let eid = s.org.eid();
    let path = routes::complaint(&eid, 1, &s.org.digest(&b));
    assert_eq!(s.c.http.get(&path).await.0, 404, "no complaint stored");
    let _: CloseResponse = s.c.http.post_ok(&routes::close(&eid), &s.org.close()).await;
    let m =
        s.c.http
            .get_ok::<ManifestResponse>(&routes::manifest(&eid))
            .await
            .manifest;
    let ready = Ready::create(&m, 1, vec![], outsider.sk(), &mut os_rng()).unwrap();
    assert_eq!(
        code(outsider.send_initiated(WardenToHub::Ready(ready)).await),
        ErrorCode::Unauthorized
    );
    let (st, _) = s.c.http.get(&routes::ready(&eid, 1)).await;
    assert_eq!(st, 404, "no Ready stored for index 1");
    s.c.kill().await;
}

/// SPEC.md "Freeze certificate": with a complete quorum and one member whose Ready lacks a
/// complaint, Readys in that member's session that are refused (unsigned) or repeat its stored
/// one do not reset its silence, so the hub freezes after `report_timeout`, not `ready_deadline`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsigned_or_repeated_readys_do_not_delay_the_freeze() {
    for repeat in [false, true] {
        let name = format!("ready-silence-{repeat}");
        let mut s = Setup::with(&name, 4, |cfg| {
            cfg.timeouts.report_timeout = Duration::from_secs(1);
            cfg.timeouts.ready_deadline = Duration::from_secs(40);
        })
        .await;
        let b = s.ballot(0);
        s.submit(std::slice::from_ref(&b)).await.expect("logged");
        let eid = s.org.eid();
        let _: CloseResponse = s.c.http.post_ok(&routes::close(&eid), &s.org.close()).await;
        let closed = std::time::Instant::now();
        let m =
            s.c.http
                .get_ok::<ManifestResponse>(&routes::manifest(&eid))
                .await
                .manifest;
        let ready = |w: usize, entries: Vec<ReadyEntry>| {
            let index = u8::try_from(w + 1).unwrap();
            Ready::create(&m, index, entries, s.c.wardens[w].sk(), &mut os_rng()).unwrap()
        };
        // Warden 4 lists a complaint it never uploads: its Ready stays incomplete.
        let entry = ReadyEntry {
            digest: s.org.digest(&b),
            proof_digest: [7; 32],
        };
        let incomplete = ready(3, vec![entry]);
        let w4 = &s.c.wardens[3];
        if repeat {
            let r = w4
                .send_initiated(WardenToHub::Ready(incomplete.clone()))
                .await;
            assert_eq!(r, Some(HubToWarden::Ok));
        }
        for w in 0..3 {
            let r = s.c.wardens[w].send_initiated(WardenToHub::Ready(ready(w, vec![])));
            assert_eq!(r.await, Some(HubToWarden::Ok));
        }
        let pump = async {
            loop {
                if repeat {
                    let r = w4.send_initiated(WardenToHub::Ready(incomplete.clone()));
                    assert_eq!(r.await, Some(HubToWarden::Ok), "a repeat is answered");
                } else {
                    let mut forged = incomplete.clone();
                    forged.sig.clear();
                    let r = w4.send_initiated(WardenToHub::Ready(forged)).await;
                    assert_eq!(code(r), ErrorCode::BadRequest);
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        };
        let frozen = async {
            loop {
                if s.c.http.info(&eid).await.state == ElectionState::Tallying {
                    return closed.elapsed();
                }
                assert!(closed.elapsed() < Duration::from_secs(30), "never frozen");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        let at = tokio::select! {
            _ = pump => unreachable!(),
            at = frozen => at,
        };
        assert!(
            at < Duration::from_secs(10),
            "repeat {repeat}: frozen after {at:?}, kept waiting by Readys that changed nothing"
        );
        let st: ReadyStatus = s.c.http.get_ok(&routes::ready_status(&eid, 4)).await;
        assert_eq!(st.stored, repeat);
        s.c.kill().await;
    }
}
