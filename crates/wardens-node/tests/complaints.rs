//! Complaint proving at the warden: a verified offer with a package that does not open is
//! NACKed and the package proved from quarantine; a logged package that fails to open (caught
//! up after an outage) is proved in the background; proofs persist across restarts, a prover
//! error or panic is retried with backoff without holding up the others, superseded packages
//! are skipped, and the close reports progress until the Ready can be signed.
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::fake_hub::FakeHub;
use common::*;
use wardens_crypto::{Ciphertext, Digest, KemSeed};
use wardens_node::Node;
use wardens_protocol::complaint::{ComplaintError, ComplaintProver};
use wardens_protocol::complaint_testing::complaint_tag;
use wardens_protocol::package::parse_package;
use wardens_protocol::params::ElectionParams;
use wardens_protocol::wire::{HubToWarden, WardenToHub};

/// The test tag prover, with a call counter, refusing the statements `fail` says, and holding
/// every call while `gate` is closed.
struct Counting {
    calls: Arc<AtomicUsize>,
    fail: Box<dyn Fn(&Digest) -> bool + Send + Sync>,
    gate: Arc<AtomicBool>,
}

impl Counting {
    fn new(fail: impl Fn(&Digest) -> bool + Send + Sync + 'static) -> Counting {
        Counting {
            calls: Arc::default(),
            fail: Box::new(fail),
            gate: Arc::new(AtomicBool::new(true)),
        }
    }
}

impl ComplaintProver for Counting {
    fn prove(
        &self,
        _: &ElectionParams,
        index: u8,
        _: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        h: &Digest,
    ) -> Result<Vec<u8>, ComplaintError> {
        while !self.gate.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        if (self.fail)(h) {
            return Err(ComplaintError::Prover("flaky prover".into()));
        }
        Ok(complaint_tag(index, ek, ct, ctx, h))
    }
}

fn node_with(h: &Harness, prover: Option<Arc<dyn ComplaintProver>>) -> Node<FakeHub> {
    let mut t = test_timeouts();
    t.complaint_retry = Duration::from_millis(300);
    Node::open(&h.dir, warden_sk(0), h.hub.clone(), trusted_all(), t)
        .unwrap()
        .with_validator(Some(Arc::new(AnyProof)))
        .with_tally_prover(Some(Arc::new(
            wardens_protocol::testing::WitnessTallyProver,
        )))
        .with_revotes(
            Some(Arc::new(wardens_protocol::testing::WitnessZeroProver)),
            Some(Arc::new(wardens_protocol::testing::WitnessZeroVerifier)),
            Some(Arc::new(
                wardens_protocol::testing::WitnessSelectionVerifier,
            )),
        )
        .with_complaints(prover, Some(complaint_verifier(&h.dir, &h.e)))
        .with_complaint_threads(2)
}

/// `h_1` of a package: what the prover sees for it as warden 1.
fn h1(h: &Harness, bytes: &[u8]) -> Digest {
    parse_package(&h.e.params, bytes).unwrap().h[0]
}

/// `(state, attempts, last_error)` of a complaint; `"none"` before it is queued.
fn row(h: &Harness, digest: &Digest) -> (String, i64, Option<String>) {
    h.db()
        .query_row(
            "SELECT state, attempts, last_error FROM complaints WHERE pkg_digest = ?1",
            [digest.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap_or(("none".into(), 0, None))
}

async fn wait(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn ready_harness(name: &str) -> Harness {
    let e = verified_election(&[0, 1, 2], 2, 2, 1, 5, 41);
    let mut h = Harness::new(name, e);
    h.ready().await;
    h
}

#[tokio::test]
async fn a_prover_error_is_retried_with_backoff_and_blocks_no_other_package() {
    let mut h = ready_harness("complaint_retry").await;
    let (a, b) = (h.bad_ballot(0, &[1], 1), h.bad_ballot(1, &[1], 1));
    let (da, db) = (
        wardens_protocol::package::pkg_digest(&a),
        wardens_protocol::package::pkg_digest(&b),
    );
    let target = h1(&h, &a);
    let left = Arc::new(AtomicUsize::new(2));
    let l = left.clone();
    let prover = Counting::new(move |hi| {
        *hi == target
            && l.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
    });
    h.node = node_with(&h, Some(Arc::new(prover)));
    h.commit_by_catch_up(vec![a, b]).await;
    // B is proved at once, while A waits for its retry.
    wait("B proved and A failed once", || {
        row(&h, &db).0 == "proved" && row(&h, &da).1 >= 1
    })
    .await;
    let (state, attempts, err) = row(&h, &da);
    assert_eq!((state.as_str(), attempts), ("pending", 1));
    assert!(err.unwrap().contains("flaky"));
    // The close keeps kicking the prover; A succeeds on its third try.
    let (ready, proofs) = h.tally_start_ready().await;
    assert_eq!(ready.unopenable.len(), 2);
    assert_eq!(proofs.len(), 2);
    let (state, attempts, err) = row(&h, &da);
    assert_eq!((state.as_str(), attempts, err), ("proved", 2, None));
    assert_eq!(left.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn proofs_survive_a_restart_and_every_logged_package_is_proved() {
    let mut h = ready_harness("complaint_restart").await;
    let (a, b, c) = (
        h.bad_ballot(0, &[1], 1),
        h.bad_ballot(1, &[1], 1),
        h.bad_ballot(2, &[1], 1),
    );
    let digest = wardens_protocol::package::pkg_digest;
    let (da, db, dc) = (digest(&a), digest(&b), digest(&c));
    let ha = h1(&h, &a);
    // Before the restart only A can be proved.
    let first = Counting::new(move |hi| *hi != ha);
    h.node = node_with(&h, Some(Arc::new(first)));
    h.commit_by_catch_up(vec![a, b, c]).await;
    wait("A proved", || row(&h, &da).0 == "proved").await;
    let proof_a = h.node_proof(&da).unwrap();

    // Restart without a prover; voter 2 votes again. C is still proved: a warden cannot tell
    // which logged packages a later one supersedes (hidden revotes).
    h.node = node_with(&h, None);
    let again = h.ballot(2, &[0]);
    h.commit_by_catch_up(vec![again]).await;

    // Restart with a prover: B and C are still to prove, A's proof is reused.
    let second = Counting::new(|_| false);
    let calls = second.calls.clone();
    h.node = node_with(&h, Some(Arc::new(second)));
    let (ready, _) = h.tally_start_ready().await;
    let mut listed: Vec<Digest> = ready.digests().copied().collect();
    listed.sort();
    let mut want = vec![da, db, dc];
    want.sort();
    assert_eq!(listed, want);
    assert_eq!(calls.load(Ordering::SeqCst), 2, "B and C were proved");
    assert_eq!(
        h.node_proof(&da).unwrap(),
        proof_a,
        "A's proof is the stored one"
    );
    assert_eq!(row(&h, &dc).0, "proved");
}

#[tokio::test]
async fn the_close_reports_progress_until_the_ready_can_be_signed() {
    let mut h = ready_harness("complaint_progress").await;
    let prover = Counting::new(|_| false);
    let gate = prover.gate.clone();
    gate.store(false, Ordering::SeqCst);
    h.node = node_with(&h, Some(Arc::new(prover)));
    let bad = h.bad_ballot(0, &[1], 1);
    let ok = h.ballot(1, &[1]);
    h.commit_by_catch_up(vec![bad, ok]).await;
    h.close_side().await;
    let m = h.manifest();
    h.hub.with(|s| {
        s.manifest = Some(m.clone());
        s.info.as_mut().unwrap().state = wardens_protocol::state::ElectionState::Closing;
    });
    match h
        .node
        .handle_push(HubToWarden::TallyStart { manifest: m })
        .await
    {
        Some(WardenToHub::Progress(p)) => {
            assert_eq!((p.index, p.remaining), (1, 1));
            assert_eq!(p.manifest_head, h.head);
        }
        other => panic!("expected Progress, got {other:?}"),
    }
    // Nothing is stored while proving: the Ready is signed once, when complete.
    assert_eq!(h.count("SELECT COUNT(*) FROM exclusion_report"), 0);
    gate.store(true, Ordering::SeqCst);
    let (ready, _) = h.tally_start_ready().await;
    assert_eq!(ready.unopenable.len(), 1);
    assert_eq!(h.count("SELECT COUNT(*) FROM exclusion_report"), 1);
}

#[tokio::test]
async fn a_package_that_does_not_open_is_nacked_at_custody_and_proved_from_quarantine() {
    let mut h = ready_harness("complaint_nack").await;
    let prover = Counting::new(|_| false);
    let calls = prover.calls.clone();
    h.node = node_with(&h, Some(Arc::new(prover)));
    let (ok, bad) = (h.ballot(0, &[1]), h.bad_ballot(1, &[1], 1));
    let db = wardens_protocol::package::pkg_digest(&bad);
    let offer = h.offer(0, h.head, &[ok.clone(), bad.clone()]);
    let nack = match h.node.handle_push(offer).await {
        Some(WardenToHub::CustodyNack(n)) => n,
        other => panic!("expected a CustodyNack, got {other:?}"),
    };
    nack.verify(&h.e.params, &trusted_all()).unwrap();
    assert_eq!(
        (nack.index, nack.batch_no, nack.bad.clone()),
        (1, 0, vec![db])
    );
    // Nothing of the batch is stored or acked; the bad package is kept and proved.
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM quarantine"), 1);
    wait("the quarantined complaint proved", || {
        row(&h, &db).0 == "proved"
    })
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let pd: Vec<u8> = h
        .db()
        .query_row(
            "SELECT proof_digest FROM complaints WHERE pkg_digest = ?1",
            [db.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    let proof = h.node_proof(&db).unwrap();
    assert_eq!(
        pd,
        wardens_protocol::complaint::complaint_digest(&proof).to_vec(),
        "the proof digest is stored with the proof"
    );
    // The same batch without it is acked at once, its package opened already.
    match h.node.handle_push(h.offer(0, h.head, &[ok])).await {
        Some(WardenToHub::CustodyAck(_)) => {}
        other => panic!("expected a CustodyAck, got {other:?}"),
    }
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'ok'"),
        1
    );
}

/// Panics on its first call, then proves.
struct PanicsOnce(AtomicBool);

impl ComplaintProver for PanicsOnce {
    fn prove(
        &self,
        _: &ElectionParams,
        index: u8,
        _: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        h: &Digest,
    ) -> Result<Vec<u8>, ComplaintError> {
        if !self.0.swap(true, Ordering::SeqCst) {
            panic!("prover bug");
        }
        Ok(complaint_tag(index, ek, ct, ctx, h))
    }
}

#[tokio::test]
async fn a_panicking_prover_is_one_failed_attempt_retried_with_backoff() {
    let mut h = ready_harness("complaint_panic").await;
    h.node = node_with(&h, Some(Arc::new(PanicsOnce(AtomicBool::new(false)))));
    let bad = h.bad_ballot(0, &[1], 1);
    let d = wardens_protocol::package::pkg_digest(&bad);
    h.commit_by_catch_up(vec![bad]).await;
    wait("the panic recorded", || row(&h, &d).1 == 1).await;
    let (state, _, err) = row(&h, &d);
    assert_eq!(state, "pending");
    assert!(err.unwrap().contains("panicked"));
    // The prover entry was cleared: the next kick (at the close) proves it.
    let (ready, _) = h.tally_start_ready().await;
    assert_eq!(ready.unopenable.len(), 1);
    assert_eq!(row(&h, &d).0, "proved");
}

#[tokio::test]
async fn a_quarantined_package_the_hub_resolves_is_not_proved() {
    let mut h = ready_harness("complaint_resolved").await;
    let prover = Counting::new(|_| false);
    let (calls, gate) = (prover.calls.clone(), prover.gate.clone());
    gate.store(false, Ordering::SeqCst);
    h.node = node_with(&h, Some(Arc::new(prover)));
    let (bad1, bad2) = (h.bad_ballot(1, &[1], 1), h.bad_ballot(2, &[1], 1));
    let (d1, d2) = (
        wardens_protocol::package::pkg_digest(&bad1),
        wardens_protocol::package::pkg_digest(&bad2),
    );
    let offer = h.offer(0, h.head, &[bad1, bad2]);
    assert!(matches!(
        h.node.handle_push(offer).await,
        Some(WardenToHub::CustodyNack(_))
    ));
    // The prover holds both calls; the hub then reports both packages resolved.
    wait("both in the prover", || {
        h.count("SELECT COUNT(*) FROM complaints WHERE state = 'pending'") == 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let resolved = HubToWarden::QuarantineResolved {
        election_id: h.e.params.election_id,
        digests: vec![d1, d2],
    };
    assert_eq!(h.node.handle_push(resolved).await, Some(WardenToHub::Ok));
    gate.store(true, Ordering::SeqCst);
    wait("both rows settled", || {
        [d1, d2].iter().all(|d| row(&h, d).0 != "pending")
    })
    .await;
    // The calls in flight finish; their proofs are dropped and never uploaded.
    wait("the held calls ran", || calls.load(Ordering::SeqCst) == 2).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(row(&h, &d1).0, "skipped");
    assert_eq!(row(&h, &d2).0, "skipped");
    assert_eq!(h.count("SELECT COUNT(*) FROM quarantine"), 0);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM complaints WHERE uploaded = 0 AND state = 'proved'"),
        0
    );
}
