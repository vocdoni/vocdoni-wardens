//! The verified Ready phase at the hub, over real sessions: an identical Ready re-sent is
//! answered at once, another Ready of the same warden is refused, a warden whose progress goes
//! down keeps the freeze waiting until `ready_deadline` (stalled progress counts as silence), a
//! disconnected warden gets `reconnect_grace`, the freeze holds every complete Ready, a late
//! Ready is stored without changing it, and the organizer can extend the tally deadline.
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use wardens_crypto::{Ciphertext, Digest, os_rng};
use wardens_protocol::complaint::{
    ComplaintClaim, ComplaintError, ComplaintVerifier, Ready, ReadyEntry, ReadyProgress,
};
use wardens_protocol::params::{ElectionParams, FLAG_VERIFIED};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::validator::NoProofValidator;
use wardens_protocol::wire::{
    ErrorCode, FreezeResponse, HubToWarden, ManifestResponse, ReadyResponse, WardenToHub, routes,
};

/// The hub needs a complaint verifier to host a verified election; this test sends no proof.
struct RefuseAll;

impl ComplaintVerifier for RefuseAll {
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
        Err(ComplaintError::Invalid("test".into()))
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

    // Warden 4 reports progress from the close on, its count going down, and never ends.
    let pump = async {
        for remaining in (1..10_000u32).rev() {
            ok(send(3, progress(&m, 4, remaining)).await);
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

/// A verified election of 4 fake wardens (quorum 3), closed; returns the manifest.
async fn closed(
    name: &str,
    tweak: impl FnOnce(&mut wardens_hub::HubConfig),
) -> (Cluster, Org, FinalManifest) {
    let c = Cluster::start(name, 4, |cfg| {
        cfg.validator = Some(Arc::new(NoProofValidator));
        cfg.complaint_verifier = Some(Arc::new(RefuseAll));
        tweak(cfg);
    })
    .await;
    for w in &c.wardens {
        w.set_behavior(|b| b.report = false);
    }
    let mut org = Org::new(6, &ElectionSpec::new(4, 2, 2, 1, 2));
    org.params.flags |= FLAG_VERIFIED;
    c.ready(&mut org).await;
    let eid = org.eid();
    let _: wardens_protocol::wire::CloseResponse =
        c.http.post_ok(&routes::close(&eid), &org.close()).await;
    let m: FinalManifest = c
        .http
        .get_ok::<ManifestResponse>(&routes::manifest(&eid))
        .await
        .manifest;
    (c, org, m)
}

async fn readys_of_three(c: &Cluster, m: &FinalManifest) {
    for w in 0..3 {
        let index = u8::try_from(w + 1).unwrap();
        let r = Ready::create(m, index, vec![], c.wardens[w].sk(), &mut os_rng()).unwrap();
        ok(c.wardens[w].send_initiated(WardenToHub::Ready(r)).await);
    }
}

async fn frozen_after(c: &Cluster, eid: &wardens_protocol::ElectionId, since: Instant) -> Duration {
    loop {
        if c.http.info(eid).await.state == ElectionState::Tallying {
            return since.elapsed();
        }
        assert!(since.elapsed() < Duration::from_secs(20), "never frozen");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_progress_counts_as_silence() {
    // report_timeout 1 s, progress_stall 2 s, ready_deadline 20 s: a warden repeating the same
    // count is waited for no longer than progress_stall after its last decrease.
    let (c, org, m) = closed("verified-stall", |cfg| {
        cfg.timeouts.report_timeout = Duration::from_secs(1);
        cfg.timeouts.progress_stall = Duration::from_secs(2);
        cfg.timeouts.ready_deadline = Duration::from_secs(20);
    })
    .await;
    let eid = org.eid();
    // Warden 4 repeats the same count from the close on, while the others send their Ready.
    let start = Instant::now();
    let pump = async {
        loop {
            ok(c.wardens[3].send_initiated(progress(&m, 4, 5)).await);
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    let main = async {
        readys_of_three(&c, &m).await;
        frozen_after(&c, &eid, start).await
    };
    let at = tokio::select! {
        _ = pump => unreachable!(),
        at = main => at,
    };
    assert!(
        at < Duration::from_secs(8),
        "frozen after {at:?}, waited for a stalled warden"
    );
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disconnected_warden_gets_the_reconnect_grace() {
    // report_timeout 1 s, progress_stall 10 s, reconnect_grace 4 s: warden 4 drops its session
    // right after a progress message; the hub waits the grace, not the stall, before it treats
    // it as down.
    let (mut c, org, m) = closed("verified-grace", |cfg| {
        cfg.timeouts.report_timeout = Duration::from_secs(1);
        cfg.timeouts.reconnect_grace = Duration::from_secs(4);
        cfg.timeouts.progress_stall = Duration::from_secs(10);
    })
    .await;
    let eid = org.eid();
    // ADV-10: progress the warden did not sign is refused and keeps nobody waiting.
    let WardenToHub::Progress(mut forged) = progress(&m, 4, 1) else {
        unreachable!()
    };
    forged.remaining = 0;
    let r = c.wardens[3]
        .send_initiated(WardenToHub::Progress(forged))
        .await;
    assert_eq!(refused(r), ErrorCode::BadSignature);
    let p = progress(&m, 4, 1);
    ok(c.wardens[3].send_initiated(p).await);
    readys_of_three(&c, &m).await;
    let p = progress(&m, 4, 0);
    ok(c.wardens[3].send_initiated(p).await);
    let gone = Instant::now();
    c.wardens[3].disconnect();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(
        c.http.info(&eid).await.state,
        ElectionState::Closing,
        "within the reconnect grace"
    );
    let at = frozen_after(&c, &eid, gone).await;
    assert!(
        at >= Duration::from_millis(3500) && at < Duration::from_secs(9),
        "frozen after {at:?}"
    );
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_organizer_extends_the_tally_deadline_before_it_passes() {
    use wardens_protocol::params::{MAX_TALLY_DEADLINE, sign_extend};
    use wardens_protocol::wire::{ExtendResponse, ExtendTallyDeadline};
    let (c, mut org, _) = closed("verified-extend", |cfg| {
        cfg.timeouts.tally_deadline = Duration::from_secs(4);
    })
    .await;
    let eid = org.eid();
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let extend = |org: &mut Org, at: u64| ExtendTallyDeadline {
        election_id: eid,
        tally_deadline: at,
        organizer_sig: sign_extend(&eid, at, &org.sk, &mut org.rng).unwrap(),
    };
    let target = now() + 12;
    let r: ExtendResponse = c
        .http
        .post_ok(&routes::extend(&eid), &extend(&mut org, target))
        .await;
    assert_eq!(r.tally_deadline, target);
    // Not later than the current one, past the cap, or signed by someone else: refused.
    let (status, _) = c
        .http
        .post_err(&routes::extend(&eid), &extend(&mut org, target - 1))
        .await;
    assert_eq!(status, 400);
    let (status, _) = c
        .http
        .post_err(
            &routes::extend(&eid),
            &extend(&mut org, now() + MAX_TALLY_DEADLINE + 60),
        )
        .await;
    assert_eq!(status, 400);
    let mut forged = extend(&mut org, target + 5);
    forged.tally_deadline += 1;
    let (status, _) = c.http.post_err(&routes::extend(&eid), &forged).await;
    assert_eq!(status, 400);
    // Past the original 4 s deadline the election is still open, then fails at the new one.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let s = c.http.info(&eid).await.state;
    assert!(!s.is_terminal(), "{s:?}");
    let s = c
        .http
        .wait_state(&eid, Duration::from_secs(20), |s| s.is_terminal())
        .await
        .state;
    assert_eq!(
        s,
        ElectionState::Failed(wardens_protocol::state::FailReason::TallyTimeout)
    );
    c.kill().await;
}

/// A Ready that fails a check but does not verify under its warden's key (an on-path forgery
/// in that warden's session) refuses nobody; only a Ready its warden signed refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_signed_invalid_ready_refuses_its_warden() {
    let (c, _org, m) = closed("ready-attribution", |_| {}).await;
    let send = |w: usize, r: Ready| c.wardens[w].send_initiated(WardenToHub::Ready(r));
    let ready = |w: usize, entries: Vec<ReadyEntry>| {
        let index = u8::try_from(w + 1).unwrap();
        Ready::create(&m, index, entries, c.wardens[w].sk(), &mut os_rng()).unwrap()
    };
    let not_final = || {
        vec![ReadyEntry {
            digest: [9; 32],
            proof_digest: [0; 32],
        }]
    };
    // Unsigned: a wrong manifest, and a non-final package with an empty signature.
    let mut wrong = ready(0, vec![]);
    wrong.batch_count += 1;
    assert_eq!(refused(send(0, wrong).await), ErrorCode::BadRequest);
    let mut forged = ready(1, not_final());
    forged.sig.clear();
    assert_eq!(refused(send(1, forged).await), ErrorCode::BadRequest);
    // Neither warden is refused: their own Ready is taken.
    ok(send(0, ready(0, vec![])).await);
    ok(send(1, ready(1, vec![])).await);
    // Signed by warden 3 over a non-final package: it is refused from then on.
    assert_eq!(
        refused(send(2, ready(2, not_final())).await),
        ErrorCode::BadRequest
    );
    assert_eq!(
        refused(send(2, ready(2, vec![])).await),
        ErrorCode::BadRequest
    );
    let eid = m.election_id;
    assert_eq!(c.http.get(&routes::ready(&eid, 3)).await.0, 404);
    c.kill().await;
}

/// A signed progress is taken once: the same message again, or one older than `progress_stall`
/// plus the clock skew (captured before a hub restart), is refused and keeps nobody waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_or_stale_progress_is_refused() {
    let (c, _org, m) = closed("verified-replay", |cfg| {
        cfg.timeouts.progress_stall = Duration::from_secs(2);
    })
    .await;
    let send = |msg: WardenToHub| c.wardens[3].send_initiated(msg);
    let p = progress(&m, 4, 3);
    ok(send(p.clone()).await);
    assert_eq!(refused(send(p).await), ErrorCode::BadRequest, "replayed");
    let sk = c.wardens[3].sk();
    let skew = wardens_protocol::package::CLOCK_SKEW * 1000;
    for (why, at) in [
        (
            "older than progress_stall plus the skew",
            now_ms() - 2_000 - skew - 1_000,
        ),
        ("further ahead than the skew", now_ms() + skew + 60_000),
    ] {
        let old = ReadyProgress::create(&m, 4, 1, at, sk, &mut os_rng()).unwrap();
        assert_eq!(
            refused(send(WardenToHub::Progress(old)).await),
            ErrorCode::BadRequest,
            "{why}"
        );
    }
    ok(send(progress(&m, 4, 2)).await);
    c.kill().await;
}
