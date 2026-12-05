//! The verified Ready phase at the hub, over real sessions: an identical Ready re-sent is
//! answered at once, another Ready of the same warden is refused, a warden reporting proving
//! progress keeps the freeze waiting until `ready_deadline`, the freeze holds every complete
//! Ready, and a late Ready is stored without changing it.
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use wardens_crypto::{Ciphertext, Digest, Fp, os_rng};
use wardens_protocol::complaint::{ComplaintError, ComplaintVerifier, Ready, ReadyProgress};
use wardens_protocol::params::{ElectionParams, FLAG_VERIFIED};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::tally_proof::{TallyEntry, TallyProofError, TallyVerifier};
use wardens_protocol::validator::NoProofValidator;
use wardens_protocol::wire::{
    ErrorCode, FreezeResponse, HubToWarden, ManifestResponse, ReadyResponse, WardenToHub, routes,
};

/// The hub needs both verifiers to host a verified election; this test sends no proof.
struct RefuseAll;

impl ComplaintVerifier for RefuseAll {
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
        Err(ComplaintError::Invalid("test".into()))
    }
}

impl TallyVerifier for RefuseAll {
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

fn ok(r: Option<HubToWarden>) {
    assert_eq!(r, Some(HubToWarden::Ok));
}

fn refused(r: Option<HubToWarden>) -> ErrorCode {
    match r {
        Some(HubToWarden::Error { code, .. }) => code,
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hub_waits_for_progress_up_to_ready_deadline_and_keeps_late_readys() {
    // nu = 4, theta = 2: quorum 3. report_timeout 2 s, ready_deadline 6 s.
    let c = Cluster::start("verified-ready", 4, |cfg| {
        cfg.timeouts.report_timeout = Duration::from_secs(2);
        cfg.timeouts.ready_deadline = Duration::from_secs(6);
        cfg.validator = Some(Arc::new(NoProofValidator));
        cfg.tally_verifier = Some(Arc::new(RefuseAll));
        cfg.complaint_verifier = Some(Arc::new(RefuseAll));
    })
    .await;
    for w in &c.wardens {
        w.set_behavior(|b| b.report = false);
    }
    let mut org = Org::new(5, &ElectionSpec::new(4, 2, 2, 1, 2));
    org.params.flags |= FLAG_VERIFIED;
    c.ready(&mut org).await;
    let eid = org.eid();
    let _: wardens_protocol::wire::CloseResponse =
        c.http.post_ok(&routes::close(&eid), &org.close()).await;
    let closed = Instant::now();
    let m: FinalManifest = c
        .http
        .get_ok::<ManifestResponse>(&routes::manifest(&eid))
        .await
        .manifest;
    let ready = |w: usize| {
        let index = u8::try_from(w + 1).unwrap();
        Ready::create(&m, index, vec![], c.wardens[w].sk(), &mut os_rng()).unwrap()
    };
    let send = |w: usize, msg: WardenToHub| c.wardens[w].send_initiated(msg);

    // Warden 4 reports progress from the close on, and never stops.
    let progress = WardenToHub::Progress(ReadyProgress {
        election_id: eid,
        index: 4,
        manifest_head: m.manifest_head,
        remaining: 3,
    });
    let pump = async {
        loop {
            ok(send(3, progress.clone()).await);
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    let main = async {
        let first = ready(0);
        ok(send(0, WardenToHub::Ready(first.clone())).await);
        ok(send(0, WardenToHub::Ready(first.clone())).await);
        assert_eq!(
            refused(send(0, WardenToHub::Ready(ready(0))).await),
            ErrorCode::Conflict,
            "a warden signs one Ready"
        );
        ok(send(1, WardenToHub::Ready(ready(1))).await);
        ok(send(2, WardenToHub::Ready(ready(2))).await);
        // A quorum is complete and report_timeout passes; the hub waits for warden 4 until
        // the ready_deadline.
        loop {
            let state = c.http.info(&eid).await.state;
            if state == ElectionState::Tallying {
                return closed.elapsed();
            }
            assert!(closed.elapsed() < Duration::from_secs(12), "never frozen");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let at = tokio::select! {
        _ = pump => unreachable!(),
        at = main => at,
    };
    assert!(
        at >= Duration::from_millis(5800),
        "frozen after {at:?}, before the ready_deadline"
    );
    let f: FreezeResponse = c.http.get_ok(&routes::freeze(&eid)).await;
    assert_eq!(f.summary.unwrap().ready_indices, vec![1, 2, 3]);

    // A late Ready is stored and served, but does not change the freeze.
    ok(send(3, WardenToHub::Ready(ready(3))).await);
    let late: ReadyResponse = c.http.get_ok(&routes::ready(&eid, 4)).await;
    assert!(late.complete);
    let f: FreezeResponse = c.http.get_ok(&routes::freeze(&eid)).await;
    assert_eq!(f.summary.unwrap().ready_indices, vec![1, 2, 3]);
    let (status, _) = c.http.get(&routes::ready(&eid, 9)).await;
    assert_eq!(status, 404);
    c.kill().await;
}
