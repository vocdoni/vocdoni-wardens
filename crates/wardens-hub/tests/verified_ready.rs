//! The verified Ready phase at the hub, over real sessions: an identical Ready re-sent is
//! answered at once, another Ready of the same warden is refused, a warden whose progress goes
//! down keeps the freeze waiting until `ready_deadline` (stalled progress counts as silence), a
//! disconnected warden gets `reconnect_grace`, the freeze holds every complete Ready, a late
//! Ready is stored without changing it, and the organizer can extend the tally deadline.
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use wardens_crypto::{Ciphertext, Digest, Fp, os_rng};
use wardens_protocol::complaint::{ComplaintError, ComplaintVerifier, Ready, ReadyProgress};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::selection::{
    SelectionError, SelectionOutput, SelectionProver, SelectionStatement, SelectionWitness,
};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::tally_proof::{TallyProofError, TallyVerifier};
use wardens_protocol::testing::WitnessSelectionProver;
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
        _: &wardens_protocol::tally_proof::TallyStatement<'_>,
        _: &[Fp],
        _: &[u8],
    ) -> Result<(), TallyProofError> {
        Err(TallyProofError::Invalid("test".into()))
    }
}

/// Accepts every ballot proof (these tests are about the close).
struct AnyProof;

impl wardens_protocol::validator::BallotValidator for AnyProof {
    fn check(
        &self,
        _: &ElectionParams,
        _: &wardens_protocol::package::Package,
        _: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        Ok(())
    }
}

/// Creates the election and logs one ballot, so the selection reaches `min_selected` and the
/// election stays `Tallying` after the freeze.
async fn one_ballot(c: &Cluster, org: &mut Org) {
    let vks = c.ready(org).await;
    let e = org.ballot(&vks, 0, &[1]);
    let body = wardens_protocol::wire::encode(&org.batch(vec![e])).unwrap();
    assert_eq!(c.http.post(&routes::batches(&org.eid()), body).await.0, 200);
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
        cfg.validator = Some(Arc::new(AnyProof));
        cfg.tally_verifier = Some(Arc::new(RefuseAll));
        cfg.complaint_verifier = Some(Arc::new(RefuseAll));
    })
    .await;
    for w in &c.wardens {
        w.set_behavior(|b| b.report = false);
    }
    let mut org = Org::verified(5, &ElectionSpec::new(4, 2, 2, 1, 2));
    one_ballot(&c, &mut org).await;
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
    let progress = |remaining: u32| {
        WardenToHub::Progress(ReadyProgress {
            election_id: eid,
            index: 4,
            manifest_head: m.manifest_head,
            remaining,
        })
    };
    let pump = async {
        for remaining in (1..10_000u32).rev() {
            ok(send(3, progress(remaining)).await);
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
        cfg.validator = Some(Arc::new(AnyProof));
        cfg.tally_verifier = Some(Arc::new(RefuseAll));
        cfg.complaint_verifier = Some(Arc::new(RefuseAll));
        tweak(cfg);
    })
    .await;
    for w in &c.wardens {
        w.set_behavior(|b| b.report = false);
    }
    let mut org = Org::verified(6, &ElectionSpec::new(4, 2, 2, 1, 2));
    one_ballot(&c, &mut org).await;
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
    let stuck = WardenToHub::Progress(ReadyProgress {
        election_id: eid,
        index: 4,
        manifest_head: m.manifest_head,
        remaining: 5,
    });
    // Warden 4 repeats the same count from the close on, while the others send their Ready.
    let start = Instant::now();
    let pump = async {
        loop {
            ok(c.wardens[3].send_initiated(stuck.clone()).await);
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
    let p = WardenToHub::Progress(ReadyProgress {
        election_id: eid,
        index: 4,
        manifest_head: m.manifest_head,
        remaining: 1,
    });
    ok(c.wardens[3].send_initiated(p).await);
    readys_of_three(&c, &m).await;
    let p = WardenToHub::Progress(ReadyProgress {
        election_id: eid,
        index: 4,
        manifest_head: m.manifest_head,
        remaining: 0,
    });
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
    use wardens_protocol::params::sign_extend;
    use wardens_protocol::wire::{ExtendResponse, ExtendTallyDeadline};
    let (c, mut org, _) = closed("verified-extend", |cfg| {
        cfg.timeouts.tally_deadline = Duration::from_secs(4);
        cfg.timeouts.max_tally_deadline = Duration::from_secs(60);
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
        .post_err(&routes::extend(&eid), &extend(&mut org, now() + 3600))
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

/// Every warden's empty Ready: the hub freezes X at once and starts the selection.
async fn readys_of_all(c: &Cluster, m: &FinalManifest) {
    for w in 0..4 {
        let index = u8::try_from(w + 1).unwrap();
        let r = Ready::create(m, index, vec![], c.wardens[w].sk(), &mut os_rng()).unwrap();
        ok(c.wardens[w].send_initiated(WardenToHub::Ready(r)).await);
    }
}

/// Fails, then returns a short flag list, then a non-canonical flag, then proves honestly.
struct Scripted(std::sync::atomic::AtomicUsize);

impl SelectionProver for Scripted {
    fn prove(
        &self,
        st: &SelectionStatement<'_>,
        w: &SelectionWitness<'_>,
    ) -> Result<SelectionOutput, SelectionError> {
        let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut out = WitnessSelectionProver.prove(st, w)?;
        match n {
            0 => return Err(SelectionError::Prover("out of memory".into())),
            1 => {
                out.flags.pop();
            }
            2 => out.flags[0] = u64::MAX,
            _ => {}
        }
        Ok(out)
    }
}

/// Waits for its cancel flag, then gives up and records that it let go of the witness.
struct Stalled(Arc<std::sync::atomic::AtomicBool>);

impl SelectionProver for Stalled {
    fn prove(
        &self,
        _: &SelectionStatement<'_>,
        w: &SelectionWitness<'_>,
    ) -> Result<SelectionOutput, SelectionError> {
        // Gives up after a minute anyway, so a failing test still ends.
        let start = Instant::now();
        while !w.cancel.load(std::sync::atomic::Ordering::SeqCst) {
            if start.elapsed() > Duration::from_secs(60) {
                return Err(SelectionError::Prover("never cancelled".into()));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        Err(SelectionError::Cancelled)
    }
}

async fn wait_for_freeze(c: &Cluster, eid: &wardens_protocol::ElectionId, limit: Duration) {
    let t = Instant::now();
    loop {
        let f: FreezeResponse = c.http.get_ok(&routes::freeze(eid)).await;
        if f.summary.is_some() {
            return;
        }
        assert!(t.elapsed() < limit, "no freeze stored");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_or_malformed_selection_is_retried_until_it_verifies() {
    // M5 and Astra M: a prover error, a wrong flag count and a non-canonical flag are each
    // refused by the hub's own check and retried with backoff; nothing is stored before the
    // honest output, which is stored once.
    let prover = Arc::new(Scripted(Default::default()));
    let p = prover.clone();
    let (c, org, m) = closed("verified-selection-retry", move |cfg| {
        cfg.selection_prover = Some(p);
    })
    .await;
    let eid = org.eid();
    readys_of_all(&c, &m).await;
    wait_for_freeze(&c, &eid, Duration::from_secs(30)).await;
    assert_eq!(prover.0.load(std::sync::atomic::Ordering::SeqCst), 4);
    assert_eq!(c.http.info(&eid).await.state, ElectionState::Tallying);
    let r: wardens_protocol::wire::SelectionResponse =
        c.http.get_ok(&routes::selection(&eid)).await;
    assert_eq!(r.output.n_selected, 1);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_prover_is_cancelled_at_the_deadline_and_lets_go_of_its_witness() {
    // M5: the deadline holds while the prover still runs; the terminal cleanup cancels it, so
    // the witness is dropped (zeroized) and the election key destroyed.
    let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let p = Arc::new(Stalled(released.clone()));
    let (c, org, m) = closed("verified-selection-stall", move |cfg| {
        cfg.selection_prover = Some(p);
        cfg.timeouts.selection_deadline = Duration::from_secs(3);
    })
    .await;
    let eid = org.eid();
    readys_of_all(&c, &m).await;
    c.http
        .wait_state(&eid, sc(Duration::from_secs(20)), |s| s.is_terminal())
        .await;
    assert_eq!(
        c.http.info(&eid).await.state,
        ElectionState::Failed(FailReason::SelectionFailed)
    );
    let t = Instant::now();
    while !released.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "the prover kept its witness"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let key = wardens_hub::secrets::KeyStore::open(&c.dir)
        .unwrap()
        .path(&eid);
    assert!(!key.exists());
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_restart_resumes_the_selection_while_time_remains() {
    // A hub whose prover always fails is restarted with a working one before the deadline.
    struct Broken;
    impl SelectionProver for Broken {
        fn prove(
            &self,
            _: &SelectionStatement<'_>,
            _: &SelectionWitness<'_>,
        ) -> Result<SelectionOutput, SelectionError> {
            Err(SelectionError::Prover("down".into()))
        }
    }
    let (mut c, org, m) = closed("verified-selection-restart", |cfg| {
        cfg.selection_prover = Some(Arc::new(Broken));
    })
    .await;
    let eid = org.eid();
    readys_of_all(&c, &m).await;
    c.http
        .wait_state(&eid, sc(Duration::from_secs(20)), |s| {
            s == ElectionState::Tallying
        })
        .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    c.restart(|cfg| {
        cfg.validator = Some(Arc::new(AnyProof));
        cfg.tally_verifier = Some(Arc::new(RefuseAll));
        cfg.complaint_verifier = Some(Arc::new(RefuseAll));
    })
    .await;
    wait_for_freeze(&c, &eid, Duration::from_secs(30)).await;
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_selection_without_its_tallying_stamp_fails_closed() {
    // L5: the selection deadline counts from entering Tallying; a hub that lost that stamp
    // fails the election instead of giving the selection an open-ended deadline.
    struct Broken;
    impl SelectionProver for Broken {
        fn prove(
            &self,
            _: &SelectionStatement<'_>,
            _: &SelectionWitness<'_>,
        ) -> Result<SelectionOutput, SelectionError> {
            Err(SelectionError::Prover("down".into()))
        }
    }
    let (mut c, org, m) = closed("verified-selection-no-stamp", |cfg| {
        cfg.selection_prover = Some(Arc::new(Broken));
    })
    .await;
    let eid = org.eid();
    readys_of_all(&c, &m).await;
    c.http
        .wait_state(&eid, sc(Duration::from_secs(20)), |s| {
            s == ElectionState::Tallying
        })
        .await;
    let db = c.dir.join("hub.db");
    c.restart(|cfg| {
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute("UPDATE elections SET tallying_at = NULL", [])
            .unwrap();
        cfg.validator = Some(Arc::new(AnyProof));
        cfg.tally_verifier = Some(Arc::new(RefuseAll));
        cfg.complaint_verifier = Some(Arc::new(RefuseAll));
    })
    .await;
    c.http
        .wait_state(&eid, sc(Duration::from_secs(20)), |s| s.is_terminal())
        .await;
    assert_eq!(
        c.http.info(&eid).await.state,
        ElectionState::Failed(FailReason::SelectionFailed)
    );
    c.kill().await;
}
