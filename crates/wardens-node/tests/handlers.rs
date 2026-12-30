//! Handler tests: `Node::handle_push` / `reconcile_all` against an in-memory hub, no sockets.
mod common;

use std::os::unix::fs::PermissionsExt;

use common::*;
use wardens_crypto::{KemDecapsKey, KemSeed};
use wardens_protocol::ceremony::seed_commit;
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::counted_set_digest;
use wardens_protocol::package::parse_full_package;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{ExclusionSet, PartialResult, compute_tally, counted_set};
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub, encode, hex32};

fn err_code(r: Option<WardenToHub>) -> ErrorCode {
    match r {
        Some(WardenToHub::Error { code, .. }) => code,
        other => panic!("expected an Error reply, got {other:?}"),
    }
}

fn seed_path(dir: &std::path::Path, eid: &[u8; 32]) -> std::path::PathBuf {
    dir.join("secrets").join(format!("{}.seed", hex32(eid)))
}

fn status_counts(h: &Harness) -> (i64, i64, i64) {
    (
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'ok'"),
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'bad_transport'"),
        h.count("SELECT COUNT(*) FROM packages WHERE status IS NULL"),
    )
}

/// Shares and K_i the node recovers for `pkg` (computed here from its seed file).
fn node_secrets_for(e: &Election, seed: &[u8; 64], pkg: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let dk = KemDecapsKey::from_seed(&KemSeed::from_bytes(seed));
    let p = parse_full_package(&e.params, pkg).unwrap();
    let k = dk.decaps(&p.cts[0]);
    let opening =
        wardens_protocol::package::check_full_share(&e.params, &e.matrix, 1, &dk, &p).unwrap();
    let bytes = opening.s.iter().flat_map(|s| s.to_le_bytes()).collect();
    (bytes, *k.as_bytes())
}

/// The counted packages' bytes of `set`, in log order.
fn counted_bytes(h: &Harness, set: &ExclusionSet) -> Vec<Vec<u8>> {
    let logged = h.logged();
    let log: Vec<_> = logged.iter().map(|(p, _)| *p).collect();
    counted_set(&h.e.params, &log, &set.as_set())
        .unwrap()
        .iter()
        .map(|c| logged.iter().find(|(p, _)| p == c).unwrap().1.clone())
        .collect()
}

/// `p`'s aggregate check against the commitment sums of `packages`, with their own digest.
fn check_against(h: &Harness, p: &PartialResult, set: &ExclusionSet) -> Result<(), TallyError> {
    let logged = h.logged();
    let log: Vec<_> = logged.iter().map(|(p, _)| *p).collect();
    let csd = counted_set_digest(
        &h.e.eid(),
        &counted_set(&h.e.params, &log, &set.as_set()).unwrap(),
    );
    let sums = h.e.commitment_sums(&counted_bytes(h, set));
    p.check_aggregate(&h.e.params, &h.e.matrix, &csd, &sums)
}

#[tokio::test]
async fn ceremony_writes_seed_before_reply_and_is_idempotent() {
    let h = Harness::new("ceremony_idempotent", election(&[0, 1, 2], 2, 2, 1, 2, 1));
    let eid = h.e.eid();
    let r1 = h.node.handle_push(h.e.ceremony_request()).await;
    let Some(WardenToHub::ElectionKey(key)) = r1.clone() else {
        panic!("expected ElectionKey, got {r1:?}");
    };
    // The seed is on disk (0600) by the time the reply exists, and it is the key's seed.
    let path = seed_path(&h.dir, &eid);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let seed = KemSeed::from_bytes(&read_node_seed(&h.dir, &eid).unwrap());
    assert_eq!(key.index, 1);
    assert_eq!(key.g, seed_commit(&eid, 1, &seed));
    assert_eq!(
        key.ek,
        KemDecapsKey::from_seed(&seed).encaps_key().to_bytes()
    );
    key.verify(&h.e.params, &h.e.params.digest(), &trusted_all())
        .unwrap();
    // A repeated request returns the stored key byte for byte (no new seed, no new signature).
    let r2 = h.node.handle_push(h.e.ceremony_request()).await;
    assert_eq!(r1, r2);
    assert_eq!(read_node_seed(&h.dir, &eid).unwrap(), *seed.as_bytes());
    assert_eq!(h.count("SELECT COUNT(*) FROM elections"), 1);
    let stored: Vec<u8> = h
        .db()
        .query_row("SELECT election_key FROM elections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stored, encode(&key).unwrap());
}

#[tokio::test]
async fn ceremony_rejects_untrusted_committee_and_bad_organizer_sig() {
    let e = election(&[0, 1, 2], 2, 2, 1, 2, 2);
    let eid = e.eid();
    // Warden 2 is not in this node's local trusted set.
    let dir = tmpdir("ceremony_untrusted");
    let hub = fake_hub::FakeHub::default();
    let node = open_node_trusting(&dir, &hub, trusted(&[0, 1]), &e);
    assert_eq!(
        err_code(node.handle_push(e.ceremony_request()).await),
        ErrorCode::InvalidParams
    );
    assert!(!seed_path(&dir, &eid).exists());
    // Tampered organizer signature.
    let h = Harness::new("ceremony_bad_sig", e);
    let mut sig = h.e.organizer_sig.clone();
    sig[10] ^= 1;
    let req = HubToWarden::KeyCeremonyRequest {
        params: h.e.params.clone(),
        organizer_sig: sig,
    };
    assert_eq!(
        err_code(h.node.handle_push(req).await),
        ErrorCode::BadSignature
    );
    // Not a committee member.
    let other = election(&[1, 2, 3], 2, 2, 1, 2, 3);
    assert_eq!(
        err_code(h.node.handle_push(other.ceremony_request()).await),
        ErrorCode::InvalidParams
    );
    // Duplicate committee member [A, A, B] (AC-U8 at the warden).
    let mut dup = election(&[0, 1, 2], 2, 2, 1, 2, 4);
    dup.params.committee[2] = dup.params.committee[1];
    assert_eq!(
        err_code(h.node.handle_push(dup.ceremony_request()).await),
        ErrorCode::InvalidParams
    );
    assert!(!seed_path(&h.dir, &h.e.eid()).exists());
    assert!(!seed_path(&h.dir, &other.eid()).exists());
    assert_eq!(h.count("SELECT COUNT(*) FROM elections"), 0);
}

#[tokio::test]
async fn custody_stores_then_acks_then_opens() {
    let mut h = Harness::new(
        "custody_store_ack_open",
        election(&[0, 1, 2], 2, 2, 2, 3, 5),
    );
    h.ready().await;
    let good = h.ballot(0, &[1, 2]);
    let good2 = h.ballot(1, &[0, 3]);
    let packages = vec![good.clone(), good2.clone()];
    let genesis = h.head;
    let reply = h.node.handle_push(h.offer(0, genesis, &packages)).await;
    let Some(WardenToHub::CustodyAck(ack)) = reply else {
        panic!("expected CustodyAck, got {reply:?}");
    };
    ack.verify(&h.e.params, &trusted_all()).unwrap();
    assert_eq!(
        (ack.batch_no, ack.prev_head, ack.k, ack.index),
        (0, genesis, 2, 1)
    );
    // Stored durably together with the ack.
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 2);
    assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 1);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 0"),
        1
    );
    // Opened before the ack (a package that does not open gets a NACK instead, complaints.rs);
    // only statuses are persisted.
    h.node.idle().await;
    assert_eq!(status_counts(&h), (2, 0, 0));
    // Opened inline by the NACK check, not by the background open.
    let m = h.node.metrics();
    assert_eq!((m.packages_opened, m.acks_signed), (0, 1));
    // No recovered share, K_i or seed bytes anywhere in the DB files.
    let seed = read_node_seed(&h.dir, &h.e.eid()).unwrap();
    for p in [&good, &good2] {
        let (shares, k) = node_secrets_for(&h.e, &seed, p);
        assert_absent(&h.dir, &k, "K_i");
        assert_absent(&h.dir, &shares, "recovered shares");
    }
    for f in ["warden.db", "warden.db-wal", "warden.db-shm"] {
        if let Ok(bytes) = std::fs::read(h.dir.join(f)) {
            assert!(!bytes.windows(64).any(|w| w == seed), "seed in {f}");
        }
    }
}

/// A package that does not open here gets a NACK: the ack signed alongside the open is
/// dropped, and neither it nor the packages are stored.
#[tokio::test]
async fn a_nacked_offer_stores_no_ack() {
    let mut h = Harness::new("custody_nack_no_ack", election(&[0, 1, 2], 2, 2, 1, 2, 35));
    h.ready().await;
    let batch = vec![h.bad_ballot(0, &[1], 1), h.ballot(1, &[1])];
    let r = h.node.handle_push(h.offer(0, h.head, &batch)).await;
    assert!(matches!(r, Some(WardenToHub::CustodyNack(_))), "{r:?}");
    assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM batches"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
}

#[tokio::test]
async fn custody_refuses_conflicting_committed_batch() {
    let mut h = Harness::new("custody_conflict", election(&[0, 1, 2], 2, 2, 1, 4, 6));
    h.ready().await;
    let genesis = h.head;
    let batch0 = vec![h.ballot(0, &[1]), h.ballot(1, &[0])];
    let ack = h.commit(batch0.clone()).await;
    // The same committed batch again: the stored ack, byte for byte.
    let r = h.node.handle_push(h.offer(0, genesis, &batch0)).await;
    assert_eq!(r, Some(WardenToHub::CustodyAck(ack.clone())));
    // A different batch under the committed batch_no.
    let other = vec![h.ballot(2, &[1])];
    assert_eq!(
        err_code(h.node.handle_push(h.offer(0, genesis, &other)).await),
        ErrorCode::Conflict
    );
    // D_b that does not recompute from the bytes.
    let mut offer = h.offer(1, h.head, &other);
    if let HubToWarden::CustodyOffer { d_b, .. } = &mut offer {
        d_b[0] ^= 1;
    }
    assert_eq!(
        err_code(h.node.handle_push(offer).await),
        ErrorCode::BadRequest
    );
    // A repeated pending offer re-sends the stored ack (no second signature).
    let r1 = h.node.handle_push(h.offer(1, h.head, &other)).await;
    let r2 = h.node.handle_push(h.offer(1, h.head, &other)).await;
    assert!(matches!(r1, Some(WardenToHub::CustodyAck(_))));
    assert_eq!(r1, r2);
    assert_eq!(h.node.metrics().acks_signed, 2);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        1
    );
}

#[tokio::test]
async fn custody_offer_ahead_triggers_catch_up() {
    let mut h = Harness::new("custody_catch_up", election(&[0, 1, 2], 2, 2, 1, 4, 7));
    h.ready().await;
    // Batch 0 was committed by wardens 2 and 3 while the node was away.
    let batch0 = vec![h.ballot(0, &[1]), h.ballot(1, &[1])];
    h.hub_commit(batch0, vec![], &[2, 3]);
    let head0 = h.head;
    let batch1 = vec![h.ballot(2, &[0])];
    let reply = h.node.handle_push(h.offer(1, head0, &batch1)).await;
    let Some(WardenToHub::CustodyAck(ack)) = reply else {
        panic!("expected CustodyAck, got {reply:?}");
    };
    assert_eq!((ack.batch_no, ack.prev_head), (1, head0));
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        1
    );
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 0"),
        1
    );
    // No ack was signed for the caught-up batch.
    assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 1);
    h.node.idle().await;
    assert_eq!(status_counts(&h), (3, 0, 0));
}

#[tokio::test]
async fn catch_up_rejects_bad_certificate_and_broken_chain() {
    let mut h = Harness::new("catch_up_rejects", election(&[0, 1, 2], 2, 2, 1, 4, 8));
    h.ready().await;
    let genesis = h.head;
    let batch0 = vec![h.ballot(0, &[1])];
    let entry = h.hub_commit(batch0.clone(), vec![], &[2, 3]);
    let batch1 = vec![h.ballot(1, &[0])];
    let offer1 = h.offer(1, h.head, &batch1);
    let nothing_stored = |h: &Harness| h.count("SELECT COUNT(*) FROM batches") == 0;

    // (a) Forged ack: position 3 signed with warden 2's key -> fewer than q valid acks.
    let mut forged = entry.clone();
    forged.cert.acks[1].sig = h.e.ack(2, 0, &genesis, &entry.d_b, 1).sig;
    h.hub.with(|s| s.log[0] = forged.clone());
    assert_eq!(
        err_code(h.node.handle_push(offer1.clone()).await),
        ErrorCode::Conflict
    );
    assert!(nothing_stored(&h));

    // (b) Duplicated signer: the same valid ack twice counts once (< q distinct positions).
    let mut dup = entry.clone();
    dup.cert.acks[1] = dup.cert.acks[0].clone();
    h.hub.with(|s| s.log[0] = dup.clone());
    assert_eq!(
        err_code(h.node.handle_push(offer1.clone()).await),
        ErrorCode::Conflict
    );
    assert!(nothing_stored(&h));

    // (c) Broken head chain.
    let mut broken = entry.clone();
    broken.log_head[0] ^= 1;
    h.hub.with(|s| s.log[0] = broken.clone());
    assert_eq!(
        err_code(h.node.handle_push(offer1.clone()).await),
        ErrorCode::Conflict
    );
    assert!(nothing_stored(&h));

    // (d) Batch bytes that do not match D_b.
    let mut tampered = batch0.clone();
    tampered[0][200] ^= 1;
    let tampered = h.e.envelopes(&tampered);
    h.hub.with(|s| {
        s.log[0] = entry.clone();
        s.batches[0] = tampered;
    });
    assert_eq!(
        err_code(h.node.handle_push(offer1.clone()).await),
        ErrorCode::Conflict
    );
    assert!(nothing_stored(&h));

    // (e) A key set that does not hold this warden's key.
    let honest = h.e.envelopes(&batch0);
    h.hub.with(|s| s.batches[0] = honest);
    let mut bad_ks = h.e.key_set(h.node_key.as_ref().unwrap());
    let mut r = rng(55);
    bad_ks.keys[0] = wardens_protocol::ceremony::WardenElectionKey::create(
        &h.e.params,
        1,
        &KemSeed::generate(&mut r),
        &warden_sk(0),
        &mut r,
    )
    .unwrap();
    let good_ks = h.hub.with(|s| {
        let info = s.info.as_mut().unwrap();
        info.key_set.replace(bad_ks)
    });
    assert_eq!(
        err_code(h.node.handle_push(offer1.clone()).await),
        ErrorCode::Conflict
    );
    assert!(nothing_stored(&h));

    // With the honest log and key set the same offer is accepted.
    h.hub.with(|s| s.info.as_mut().unwrap().key_set = good_ks);
    assert!(matches!(
        h.node.handle_push(offer1).await,
        Some(WardenToHub::CustodyAck(_))
    ));
}

#[tokio::test]
async fn offers_rejected_after_closing_seen() {
    let mut h = Harness::new("offers_after_closing", election(&[0, 1, 2], 2, 2, 1, 3, 9));
    h.ready().await;
    let b0 = vec![h.ballot(0, &[1])];
    h.commit(b0).await;
    h.tally_start_ready().await;
    let b1 = vec![h.ballot(1, &[1])];
    assert_eq!(
        err_code(h.node.handle_push(h.offer(1, h.head, &b1)).await),
        ErrorCode::InvalidState
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM batches"), 1);
}

/// A hub that advertises an unsigned close before `end` cannot switch custody off: the warden
/// latches nothing, and after the hub goes back to Ready and a restart it still acks.
#[tokio::test]
async fn an_unsigned_early_closing_poll_does_not_disable_custody() {
    let mut h = Harness::new("early_closing_poll", election(&[0, 1, 2], 2, 2, 1, 3, 27));
    h.ready().await;
    let b0 = vec![h.ballot(0, &[1])];
    h.commit(b0).await;
    let m = h.manifest();
    h.hub.with(|s| {
        s.manifest = Some(m);
        s.info.as_mut().unwrap().state = ElectionState::Closing;
    });
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(h.count("SELECT closing_seen FROM elections"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_manifest"), 0);
    h.hub.with(|s| {
        s.manifest = None;
        s.info.as_mut().unwrap().state = ElectionState::Ready;
    });
    let restarted = open_node(&h.dir, &h.hub, &h.e);
    drop(std::mem::replace(&mut h.node, restarted));
    let b1 = vec![h.ballot(1, &[1])];
    h.commit(b1).await;
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        2
    );
}

/// A ciphertext or a `t0` that fails toward this warden is listed in its Ready; one that fails
/// elsewhere is not. Custody NACKs them, so they come by catch-up, the residual path.
#[tokio::test]
async fn tally_start_lists_bad_transport_packages() {
    let mut h = Harness::new("tally_start_report", election(&[0, 1, 2], 2, 2, 1, 5, 10));
    h.ready().await;
    let bad_here = h.bad_ballot(0, &[1], 1);
    let bad_elsewhere = h.bad_ballot(1, &[1], 2);
    let ok = h.ballot(2, &[1]);
    let t0_here = h.bad_t0_ballot(3, &[1], 1);
    let t0_elsewhere = h.bad_t0_ballot(4, &[1], 2);
    parse_full_package(&h.e.params, &t0_here).expect("an altered t0 still parses");
    h.commit_by_catch_up(vec![
        ok,
        bad_here.clone(),
        bad_elsewhere,
        t0_here.clone(),
        t0_elsewhere,
    ])
    .await;
    let (ready, _) = h.tally_start_ready().await;
    let finals = h.logged().iter().map(|(p, _)| p.digest).collect();
    (ready.verify(&h.e.params, &trusted_all(), &h.manifest(), &finals)).unwrap();
    assert_eq!(ready.index, 1);
    assert_eq!(ready.manifest_head, h.head);
    let mut want = vec![h.digest(&bad_here), h.digest(&t0_here)];
    want.sort();
    assert_eq!(ready.digests().copied().collect::<Vec<_>>(), want);
    // Re-sent unchanged (stored, not re-signed).
    let again = h.node.handle_push(h.close_push(h.manifest())).await;
    assert_eq!(again, Some(WardenToHub::Ready(ready)));
    assert_eq!(h.count("SELECT closing_seen FROM elections"), 1);
}

#[tokio::test]
async fn tally_start_with_mismatched_head_is_refused() {
    let mut h = Harness::new("tally_start_mismatch", election(&[0, 1, 2], 2, 2, 1, 2, 11));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1])];

    h.commit(batch).await;
    let mut m = h.manifest();
    m.manifest_head[0] ^= 1;
    let r = h.node.handle_push(h.close_push(m)).await;
    assert_eq!(err_code(r), ErrorCode::Conflict);
    assert_eq!(h.count("SELECT COUNT(*) FROM exclusion_report"), 0);
}

/// Two batches with a revote: the node's partial opens its commitment sum over the counted set,
/// and with warden 2's opening it interpolates to the tally of last votes.
#[tokio::test]
async fn partial_is_a_valid_aggregate_opening() {
    let mut h = Harness::new("partial_sum", election(&[0, 1, 2], 2, 2, 2, 4, 12));
    h.ready().await;
    let b0 = vec![
        h.ballot(0, &[1, 2]),
        h.ballot(1, &[3, 0]),
        h.ballot(2, &[5, 5]),
    ];
    h.commit(b0).await;
    let b1 = vec![h.ballot(0, &[0, 7]), h.ballot(3, &[2, 1])]; // voter 0 revotes
    h.commit(b1).await;
    let (req, reply) = h.verified_tally().await;
    let set = req.set.clone();
    let Some(WardenToHub::PartialResult(p)) = reply.clone() else {
        panic!("expected PartialResult, got {reply:?}");
    };
    p.verify(&h.e.params, &trusted_all()).unwrap();
    assert_eq!(
        (p.manifest_head, p.exclusion_digest),
        (set.manifest_head, set.exclusion_digest)
    );
    let counted = counted_bytes(&h, &set);
    assert_eq!(counted.len(), 4);
    check_against(&h, &p, &set).unwrap();
    // Over all five logged packages (the superseded one too) it opens nothing.
    let all: Vec<Vec<u8>> = h.logged().into_iter().map(|(_, b)| b).collect();
    assert!(
        p.check_aggregate(
            &h.e.params,
            &h.e.matrix,
            &p.counted_set_digest,
            &h.e.commitment_sums(&all)
        )
        .is_err()
    );
    // Warden 2's opening of the same counted set.
    let w2 = h.e.opening_sum(2, h.e.seed(2), &counted).s().to_vec();
    let mine = p.field_sums(&h.e.params).unwrap();
    let out = compute_tally(2, 2, &[(1, mine), (2, w2)]).unwrap();
    // Last votes: v0 [0,7] (revote), v1 [3,0], v2 [5,5], v3 [2,1].
    assert_eq!(out.tally, vec![10, 13]);
    // Re-sent byte-identical on a repeated certificate.
    assert_eq!(h.certify(&req).await, reply);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 1);
}

/// The tally opens the counted set a chunk at a time in parallel: over three chunks (with a
/// superseded package inside the first), its aggregate equals the sequential sum in log order.
#[tokio::test]
async fn parallel_reopen_sum_equals_the_sequential_sum() {
    let n = 2 * wardens_node::tally::REOPEN_CHUNK + 3;
    let mut h = Harness::new("reopen_parallel", election(&[0, 1, 2], 2, 2, 2, n, 38));
    h.ready().await;
    let batch: Vec<Vec<u8>> = (0..n)
        .map(|v| h.ballot(v, &[(v % 11) as u64 % 10, (v % 7) as u64]))
        .collect();
    h.commit(batch).await;
    let revote = vec![h.ballot(0, &[9, 9])];
    h.commit(revote).await;
    let (req, reply) = h.verified_tally().await;
    assert!(req.set.excluded.is_empty());
    let set = req.set;
    let Some(WardenToHub::PartialResult(p)) = reply else {
        panic!("expected PartialResult, got {reply:?}");
    };
    let counted = counted_bytes(&h, &set);
    assert_eq!(counted.len(), n);
    let seed = KemSeed::from_bytes(&read_node_seed(&h.dir, &h.e.eid()).unwrap());
    let sequential = h.e.opening_sum(1, &seed, &counted);
    assert_eq!(p.field_sums(&h.e.params).unwrap(), sequential.s());
    assert_eq!(p.randomness, sequential.encode_r().unwrap());
    check_against(&h, &p, &set).unwrap();
}

/// D7.8: after a restart the stored partial is sent again byte for byte, never re-signed.
#[tokio::test]
async fn restart_republishes_the_same_partial_bytes() {
    let mut h = Harness::new("partial_restart", election(&[0, 1, 2], 2, 2, 1, 3, 35));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[2])];
    h.commit(batch).await;
    let (req, first) = h.verified_tally().await;
    let first = first.unwrap();
    assert!(matches!(first, WardenToHub::PartialResult(_)), "{first:?}");
    let stored: Vec<u8> = h
        .db()
        .query_row("SELECT message FROM tally_output", [], |r| r.get(0))
        .unwrap();
    assert_eq!(encode(&first).unwrap(), stored);
    let old = std::mem::replace(&mut h.node, open_node(&h.dir, &h.hub, &h.e));
    drop(old);
    let again = h.certify(&req).await.unwrap();
    assert_eq!(encode(&again).unwrap(), stored);
    assert_eq!(h.node.reconcile_all().await.last(), Some(&first));
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 1);
}

/// A counted package stored as `ok` whose stored bytes changed: the certificate's check of the
/// counted packages refuses it, and the warden publishes nothing (no sum over other bytes).
#[tokio::test]
async fn a_counted_package_whose_stored_bytes_changed_publishes_nothing() {
    let mut h = Harness::new("reopen_fails", election(&[0, 1, 2], 2, 2, 1, 3, 36));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[2])];
    h.commit(batch.clone()).await;
    let req = h.close_and_freeze().await;
    assert!(req.set.excluded.is_empty());
    let altered = corrupt_t0(&h.e.params, batch[1].clone(), 1);
    h.db()
        .execute_batch("DROP TRIGGER package_bodies_written_once")
        .unwrap();
    h.db()
        .execute(
            "UPDATE package_bodies SET bytes = ?1
             WHERE id = (SELECT body_id FROM packages WHERE batch_no = 0 AND position = 1)",
            [altered],
        )
        .unwrap();
    let reply = h.certify(&req).await;
    assert_eq!(err_code(reply), ErrorCode::Conflict);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
}

/// AC-E14 unit: a counted package is bad at this warden and not in X -> Abstain. Four
/// members: the freeze quorum of 3 forms without this warden's Ready, which lists it.
#[tokio::test]
async fn sit_out_abstains_when_counted_package_bad() {
    let mut h = Harness::new("sit_out", election(&[0, 1, 2, 3], 2, 2, 1, 3, 13));
    h.ready().await;
    let bad = h.bad_ballot(0, &[1], 1);
    let batch = vec![bad.clone(), h.ballot(1, &[1])];

    h.commit_by_catch_up(batch).await;
    let (mine, proofs) = h.tally_start_ready().await;
    h.store_complaints(&mine, &proofs);
    assert_eq!(
        mine.digests().copied().collect::<Vec<_>>(),
        vec![h.digest(&bad)]
    );
    // X frozen without this warden's Ready: the others' (empty) ones.
    let req = h.freeze_request(vec![
        h.sim_ready(2, &[]),
        h.sim_ready(3, &[]),
        h.sim_ready(4, &[]),
    ]);
    h.hub.with(|s| s.freeze_request = Some(req.clone()));
    let set = req.set.clone();
    assert!(set.excluded.is_empty());
    let reply = h.certify(&req).await;
    let Some(WardenToHub::Abstain(a)) = reply else {
        panic!("expected Abstain, got {reply:?}");
    };
    a.verify(&h.e.params, &trusted_all()).unwrap();
    assert_eq!(
        (a.index, a.manifest_head, a.exclusion_digest),
        (1, set.manifest_head, set.exclusion_digest)
    );
    let kind: String = h
        .db()
        .query_row("SELECT kind FROM tally_output", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kind, "abstain");
    // The seed is kept until the election is terminal.
    assert!(read_node_seed(&h.dir, &h.e.eid()).is_some());
}

/// The sit-out decision uses the persisted status, not only a re-open: a counted package whose
/// stored status is `bad_transport` makes the warden abstain even though its bytes open.
#[tokio::test]
async fn sit_out_follows_persisted_status() {
    let mut h = Harness::new("sit_out_status", election(&[0, 1, 2], 2, 2, 1, 2, 25));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[1])];
    h.commit(batch).await;
    let req = h.close_and_freeze().await;
    assert!(req.set.excluded.is_empty());
    h.db()
        .execute(
            "UPDATE packages SET status = 'bad_transport' WHERE position = 1",
            [],
        )
        .unwrap();
    let reply = h.certify(&req).await;
    assert!(matches!(reply, Some(WardenToHub::Abstain(_))), "{reply:?}");
}

/// AC-E13(a) unit: after its partial, a valid freeze over another exclusion set (warden 2 lists
/// voter 0's package, bad at warden 2 only) halts the warden; one output stays.
#[tokio::test]
async fn conflicting_exclusion_set_answers_conflicting_tally_input_and_keeps_one_output() {
    let mut h = Harness::new("conflicting_set", election(&[0, 1, 2], 2, 2, 1, 3, 14));
    h.ready().await;
    let batch = vec![h.bad_ballot(0, &[1], 2), h.ballot(1, &[1])];

    h.commit_by_catch_up(batch).await;
    let (req, first) = h.verified_tally().await;
    assert!(matches!(first, Some(WardenToHub::PartialResult(_))));
    let stored: Vec<u8> = h
        .db()
        .query_row("SELECT message FROM tally_output", [], |r| r.get(0))
        .unwrap();
    // The same Ready of this warden and warden 3, warden 2's listing voter 0.
    let other = h.freeze_request(vec![
        req.readys[0].clone(),
        h.sim_ready(2, &[0]),
        req.readys[2].clone(),
    ]);
    assert_ne!(other.set.excluded, req.set.excluded);
    let push = HubToWarden::FreezeRequest { request: other };
    assert_eq!(
        err_code(h.node.handle_push(push).await),
        ErrorCode::ConflictingTallyInput
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 1);
    let after: Vec<u8> = h
        .db()
        .query_row("SELECT message FROM tally_output", [], |r| r.get(0))
        .unwrap();
    assert_eq!(after, stored);
    assert_eq!(h.count("SELECT halted FROM elections"), 1);
    // Halted: nothing more is published, not even the stored output.
    assert_eq!(
        err_code(h.certify(&req).await),
        ErrorCode::ConflictingTallyInput
    );
    assert!(h.node.reconcile_all().await.is_empty());
    // A different manifest is refused too.
    let mut m = h.manifest();
    m.batch_count += 1;
    assert_eq!(
        err_code(h.node.handle_push(h.close_push(m)).await),
        ErrorCode::ConflictingTallyInput
    );
    // Halted still destroys its seed once the polled state is terminal (missed push).
    h.hub
        .with(|s| s.info.as_mut().unwrap().state = ElectionState::Failed(FailReason::Inconsistent));
    assert!(h.node.reconcile_all().await.is_empty());
    assert!(read_node_seed(&h.dir, &h.e.eid()).is_none());
    assert_eq!(h.count("SELECT secrets_destroyed FROM elections"), 1);
}

/// AC-E9 / E15 / E16 unit: terminal push after an accepted close, start-up retry, 24 h
/// fallback.
#[tokio::test]
async fn destroy_on_terminal_and_startup_retry() {
    // Finished push: refused until this warden accepted a close, then destroys.
    let mut h = Harness::new("destroy_terminal", election(&[0, 1, 2], 2, 2, 1, 2, 16));
    h.ready().await;
    let eid = h.e.eid();
    assert!(seed_path(&h.dir, &eid).exists());
    let finished = HubToWarden::Finished { election_id: eid };
    assert_eq!(
        err_code(h.node.handle_push(finished.clone()).await),
        ErrorCode::InvalidState
    );
    assert!(seed_path(&h.dir, &eid).exists());
    h.tally_start_ready().await;
    let r = h.node.handle_push(finished.clone()).await;
    assert_eq!(r, Some(WardenToHub::Ok));
    assert!(!seed_path(&h.dir, &eid).exists());
    assert_eq!(h.count("SELECT secrets_destroyed FROM elections"), 1);
    let state: String = h
        .db()
        .query_row("SELECT hub_state FROM elections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(state, "finished");
    // Idempotent.
    let r = h.node.handle_push(finished).await;
    assert_eq!(r, Some(WardenToHub::Ok));

    // ElectionFailed push (ceremony timeout) for a second election on the same node: kept until
    // `end`, which makes the hub's terminal state provable, then destroyed.
    let e2 = election(&[0, 1, 2], 2, 2, 1, 2, 17);
    h.hub.with(|s| {
        s.policies.insert(e2.eid(), e2.policy_bytes());
        s.censuses.insert(e2.eid(), e2.census.clone())
    });
    assert!(matches!(
        h.node.handle_push(e2.ceremony_request()).await,
        Some(WardenToHub::ElectionKey(_))
    ));
    assert!(seed_path(&h.dir, &e2.eid()).exists());
    let failed = HubToWarden::ElectionFailed {
        election_id: e2.eid(),
        reason: FailReason::CeremonyTimeout,
    };
    assert_eq!(
        err_code(h.node.handle_push(failed.clone()).await),
        ErrorCode::InvalidState
    );
    assert!(seed_path(&h.dir, &e2.eid()).exists());
    h.db()
        .execute(
            "UPDATE elections SET end_time = ?1 WHERE election_id = ?2",
            rusqlite::params![now() as i64 - 5, e2.eid().as_slice()],
        )
        .unwrap();
    let r = h.node.handle_push(failed).await;
    assert_eq!(r, Some(WardenToHub::Ok));
    assert!(!seed_path(&h.dir, &e2.eid()).exists());

    // Start-up retry: a terminal row whose destruction did not happen (crash in between).
    let mut h = Harness::new("destroy_startup", election(&[0, 1, 2], 2, 2, 1, 2, 18));
    h.ready().await;
    let eid = h.e.eid();
    h.db()
        .execute(
            "UPDATE elections SET hub_state = 'failed_tally_timeout'",
            [],
        )
        .unwrap();
    assert!(seed_path(&h.dir, &eid).exists());
    let Harness {
        dir, hub, node, e, ..
    } = h;
    drop(node);
    let node = open_node(&dir, &hub, &e);
    node.destroy_terminal_on_startup().unwrap();
    assert!(!seed_path(&dir, &eid).exists());
    let destroyed: i64 = rusqlite::Connection::open(dir.join("warden.db"))
        .unwrap()
        .query_row("SELECT secrets_destroyed FROM elections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(destroyed, 1);

    // 24 h fallback (configured as 1 s): hub unreachable after end + window -> destroyed.
    let mut h = Harness::new("destroy_unreachable", election(&[0, 1, 2], 2, 2, 1, 2, 19));
    h.ready().await;
    let eid = h.e.eid();
    h.hub.with(|s| s.unreachable = true);
    assert!(h.node.reconcile_all().await.is_empty());
    assert!(seed_path(&h.dir, &eid).exists(), "end not passed yet: kept");
    h.db()
        .execute("UPDATE elections SET end_time = ?1", [expired_end(5)])
        .unwrap();
    assert!(h.node.reconcile_all().await.is_empty());
    assert!(!seed_path(&h.dir, &eid).exists());
    assert_eq!(h.count("SELECT secrets_destroyed FROM elections"), 1);

    // Hard expiry: past end + window the seed goes even while the hub answers non-terminal.
    let mut h = Harness::new("destroy_expired", election(&[0, 1, 2], 2, 2, 1, 2, 28));
    h.ready().await;
    h.hub
        .with(|s| s.info.as_mut().unwrap().state = ElectionState::Ready);
    h.db()
        .execute("UPDATE elections SET end_time = ?1", [expired_end(5)])
        .unwrap();
    assert!(h.node.reconcile_all().await.is_empty());
    assert!(!seed_path(&h.dir, &h.e.eid()).exists());
    assert_eq!(h.count("SELECT secrets_destroyed FROM elections"), 1);

    // A polled terminal state destroys too (reconciliation, D7.0), under the same rule.
    let mut h = Harness::new("destroy_polled", election(&[0, 1, 2], 2, 2, 1, 2, 20));
    h.ready().await;
    h.hub
        .with(|s| s.info.as_mut().unwrap().state = ElectionState::Failed(FailReason::TallyTimeout));
    assert!(h.node.reconcile_all().await.is_empty());
    assert!(
        seed_path(&h.dir, &h.e.eid()).exists(),
        "no close accepted: kept"
    );
    h.db()
        .execute("UPDATE elections SET end_time = ?1", [now() as i64 - 5])
        .unwrap();
    assert!(h.node.reconcile_all().await.is_empty());
    assert!(!seed_path(&h.dir, &h.e.eid()).exists());
}

/// The hub alone can neither close early nor erase a seed: before `end` a bare `TallyStart`
/// binds nothing and a bare terminal state keeps the seed, and a refused manifest does not
/// block the later authorized one.
#[tokio::test]
async fn early_close_needs_the_organizer_and_a_refused_manifest_binds_nothing() {
    let mut h = Harness::new("close_auth", election(&[0, 1, 2], 2, 2, 1, 2, 25));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1])];
    h.commit(batch).await;
    let eid = h.e.eid();
    let state = |h: &Harness| -> String {
        h.db()
            .query_row("SELECT hub_state FROM elections", [], |r| r.get(0))
            .unwrap()
    };
    let before = state(&h);
    let mut forged = h.e.close_sig.clone();
    forged.sig[0] ^= 1;
    // ADV-08: a close the organizer signed before `start` never authorizes a close.
    let early = Some(h.e.early_close.clone());
    for close_sig in [None, Some(forged), early] {
        let push = HubToWarden::TallyStart {
            manifest: h.manifest(),
            close_sig,
        };
        assert_eq!(
            err_code(h.node.handle_push(push).await),
            ErrorCode::InvalidState
        );
    }
    for push in [
        HubToWarden::Finished { election_id: eid },
        HubToWarden::ElectionFailed {
            election_id: eid,
            reason: FailReason::TallyTimeout,
        },
    ] {
        assert_eq!(
            err_code(h.node.handle_push(push).await),
            ErrorCode::InvalidState
        );
    }
    // A signed close over a manifest this log does not reach is refused before binding.
    let mut wrong = h.manifest();
    wrong.manifest_head[0] ^= 1;
    assert_eq!(
        err_code(h.node.handle_push(h.close_push(wrong)).await),
        ErrorCode::Conflict
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_manifest"), 0);
    assert_eq!(h.count("SELECT closing_seen FROM elections"), 0);
    assert_eq!(h.count("SELECT halted FROM elections"), 0);
    assert_eq!(h.count("SELECT secrets_destroyed FROM elections"), 0);
    assert_eq!(state(&h), before);
    assert!(seed_path(&h.dir, &eid).exists());
    // The authorized, matching manifest still binds and tallies.
    let (ready, _) = h.tally_start_ready().await;
    assert_eq!(ready.digests().count(), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_manifest"), 1);

    // A warden that missed the close destroys its seed on a terminal state once the close is
    // provable: the organizer's signature served with the election, or end reached.
    let mut h = Harness::new("missed_close", election(&[0, 1, 2], 2, 2, 1, 2, 30));
    h.ready().await;
    let mut forged = h.e.close_sig.clone();
    forged.sig[0] ^= 1;
    for sig in [None, Some(forged), Some(h.e.early_close.clone())] {
        h.hub.with(|s| {
            let info = s.info.as_mut().unwrap();
            info.state = ElectionState::Finished;
            info.close_sig = sig;
        });
        assert!(h.node.reconcile_all().await.is_empty());
        assert!(seed_path(&h.dir, &h.e.eid()).exists(), "no provable close");
    }
    let sig = h.e.close_sig.clone();
    h.hub
        .with(|s| s.info.as_mut().unwrap().close_sig = Some(sig));
    assert!(h.node.reconcile_all().await.is_empty());
    assert!(!seed_path(&h.dir, &h.e.eid()).exists());
    assert_eq!(h.count("SELECT secrets_destroyed FROM elections"), 1);

    let mut h = Harness::new("missed_close_end", election(&[0, 1, 2], 2, 2, 1, 2, 31));
    h.ready().await;
    let skew = wardens_node::tally::CLOSE_SKEW as i64;
    h.db()
        .execute(
            "UPDATE elections SET end_time = ?1",
            [now() as i64 + skew - 30],
        )
        .unwrap();
    let r = h
        .node
        .handle_push(HubToWarden::Finished {
            election_id: h.e.eid(),
        })
        .await;
    assert_eq!(r, Some(WardenToHub::Ok));
    assert!(!seed_path(&h.dir, &h.e.eid()).exists());

    // From end - CLOSE_SKEW on, the hub's close needs no signature.
    let mut h = Harness::new("close_at_end", election(&[0, 1, 2], 2, 2, 1, 2, 26));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1])];
    h.commit(batch).await;
    let skew = wardens_node::tally::CLOSE_SKEW as i64;
    h.db()
        .execute(
            "UPDATE elections SET end_time = ?1",
            [now() as i64 + skew + 30],
        )
        .unwrap();
    let bare = HubToWarden::TallyStart {
        manifest: h.manifest(),
        close_sig: None,
    };
    assert_eq!(
        err_code(h.node.handle_push(bare.clone()).await),
        ErrorCode::InvalidState
    );
    h.db()
        .execute(
            "UPDATE elections SET end_time = ?1",
            [now() as i64 + skew - 30],
        )
        .unwrap();
    assert!(matches!(
        h.node.handle_push(bare).await,
        Some(WardenToHub::Ready(_))
    ));
}

/// Preflight F10.
#[tokio::test]
async fn orphan_seed_without_election_row_is_destroyed_at_startup() {
    let mut h = Harness::new("orphan_seed", election(&[0, 1, 2], 2, 2, 1, 2, 21));
    h.ready().await;
    let kept = h.e.eid();
    // A seed written by a ceremony that crashed before inserting its row.
    let e2 = election(&[0, 1, 2], 2, 2, 1, 2, 22);
    h.hub.with(|s| {
        s.policies.insert(e2.eid(), e2.policy_bytes());
        s.censuses.insert(e2.eid(), e2.census.clone())
    });
    let orphan = KemSeed::generate(&mut rng(5));
    wardens_node::secrets::SecretStore::open(&h.dir)
        .unwrap()
        .write_seed(&e2.eid(), &orphan)
        .unwrap();
    let Harness {
        dir, hub, node, e, ..
    } = h;
    drop(node);
    let node = open_node(&dir, &hub, &e);
    node.destroy_terminal_on_startup().unwrap();
    assert!(!seed_path(&dir, &e2.eid()).exists());
    assert!(
        seed_path(&dir, &kept).exists(),
        "a live election keeps its seed"
    );
    // A repeated request generates a new seed.
    let Some(WardenToHub::ElectionKey(key)) = node.handle_push(e2.ceremony_request()).await else {
        panic!("expected ElectionKey");
    };
    let fresh = read_node_seed(&dir, &e2.eid()).unwrap();
    assert_ne!(&fresh, orphan.as_bytes());
    assert_eq!(
        key.g,
        seed_commit(&e2.eid(), 1, &KemSeed::from_bytes(&fresh))
    );
}

/// AC-E9 unit: the seed exists only in its own file and leaves no trace after destruction.
#[tokio::test]
async fn db_and_wal_contain_no_seed_bytes() {
    let mut h = Harness::new("no_seed_bytes", election(&[0, 1, 2], 2, 2, 2, 3, 23));
    h.ready().await;
    let eid = h.e.eid();
    let seed = read_node_seed(&h.dir, &eid).unwrap();
    let batch = vec![h.ballot(0, &[1, 2]), h.ballot(1, &[2, 2])];
    let secrets: Vec<_> = batch
        .iter()
        .map(|p| node_secrets_for(&h.e, &seed, p))
        .collect();
    h.commit(batch).await;
    let (_, out) = h.verified_tally().await;
    assert!(matches!(out, Some(WardenToHub::PartialResult(_))));
    // Before destruction the seed is only in secrets/<eid>.seed.
    for f in ["warden.db", "warden.db-wal", "warden.db-shm"] {
        if let Ok(bytes) = std::fs::read(h.dir.join(f)) {
            assert!(!bytes.windows(64).any(|w| w == seed), "seed in {f}");
        }
    }
    h.node
        .handle_push(HubToWarden::Finished { election_id: eid })
        .await;
    assert_absent(&h.dir, &seed, "seed");
    for (shares, k) in &secrets {
        assert_absent(&h.dir, k, "K_i");
        assert_absent(&h.dir, shares, "recovered shares");
    }
    assert_eq!(
        std::fs::read_dir(h.dir.join("secrets")).unwrap().count(),
        0,
        "secrets dir is empty"
    );
}

/// D7.0: reconciliation drives catch-up, the Ready and the partial from the polled state.
#[tokio::test]
async fn reconcile_reports_and_publishes_from_polled_state() {
    let mut h = Harness::new("reconcile_polled", election(&[0, 1, 2], 2, 2, 1, 3, 24));
    h.ready().await;
    // The node misses everything after the ceremony.
    let b0 = vec![h.ballot(0, &[1]), h.ballot(1, &[1])];
    h.hub_commit(b0, vec![], &[2, 3]);
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        1
    );
    // Closing polled before the manifest is served latches nothing.
    h.hub
        .with(|s| s.info.as_mut().unwrap().state = ElectionState::Closing);
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(h.count("SELECT closing_seen FROM elections"), 0);
    // Closing before end without the organizer's close request: refused, nothing bound.
    let m = h.manifest();
    h.hub.with(|s| {
        s.manifest = Some(m);
        s.info.as_mut().unwrap().state = ElectionState::Closing;
    });
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_manifest"), 0);
    // With it (served with the election): the Ready is returned for sending.
    let sig = h.e.close_sig.clone();
    h.hub
        .with(|s| s.info.as_mut().unwrap().close_sig = Some(sig));
    let out = h.node.reconcile_all().await;
    let [WardenToHub::Ready(r)] = out.as_slice() else {
        panic!("expected one Ready, got {out:?}");
    };
    // Tallying under a certificate over this Ready: the stored output is returned,
    // byte-identical on every poll, after the stored Ready.
    let req = h.freeze_request(vec![r.clone(), h.sim_ready(2, &[]), h.sim_ready(3, &[])]);
    let cert = h.certificate(&req.freeze(), &[1, 2, 3]);
    h.hub.with(|s| {
        s.freeze_request = Some(req);
        s.certificate = Some(cert);
        s.info.as_mut().unwrap().state = ElectionState::Tallying;
    });
    let out1 = h.node.reconcile_all().await;
    assert!(
        matches!(
            out1.as_slice(),
            [WardenToHub::Ready(_), WardenToHub::PartialResult(_)]
        ),
        "{out1:?}"
    );
    assert_eq!(h.node.reconcile_all().await, out1);
    // Finished: destroyed, then nothing more to reconcile.
    h.hub
        .with(|s| s.info.as_mut().unwrap().state = ElectionState::Finished);
    assert!(h.node.reconcile_all().await.is_empty());
    assert!(!seed_path(&h.dir, &h.e.eid()).exists());
    let calls = h.hub.with(|s| s.log_calls);
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(h.hub.with(|s| s.log_calls), calls);
}

#[cfg(feature = "test-hooks")]
mod hooks {
    use std::sync::{Arc, Mutex};

    use super::*;
    use wardens_crypto::Fp;
    use wardens_node::hooks::{NodeCrashPoint, NodeHooks};

    fn with_hooks(h: Harness, hooks: NodeHooks) -> Harness {
        let Harness {
            dir,
            hub,
            node,
            e,
            node_key,
            vks,
            head,
            committed,
            rng,
        } = h;
        drop(node);
        let node = open_node(&dir, &hub, &e).with_hooks(hooks);
        Harness {
            dir,
            hub,
            node,
            e,
            node_key,
            vks,
            head,
            committed,
            rng,
        }
    }

    #[tokio::test]
    async fn seed_hook_fires_once_after_durable_write() {
        type Seen = Vec<([u8; 32], [u8; 64], bool)>;
        let seen: Arc<Mutex<Seen>> = Arc::default();
        let h = Harness::new("hook_seed", election(&[0, 1, 2], 2, 2, 1, 2, 30));
        let dir = h.dir.clone();
        let s2 = seen.clone();
        let hooks = NodeHooks {
            on_seed_written: Some(Arc::new(move |eid, seed| {
                let on_disk = read_node_seed(&dir, &eid) == Some(seed);
                s2.lock().unwrap().push((eid, seed, on_disk));
            })),
            ..NodeHooks::default()
        };
        let h = with_hooks(h, hooks);
        h.node.handle_push(h.e.ceremony_request()).await;
        h.node.handle_push(h.e.ceremony_request()).await;
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, h.e.eid());
        assert!(seen[0].2, "seed durable before the hook");
        assert_eq!(read_node_seed(&h.dir, &h.e.eid()), Some(seen[0].1));
    }

    #[tokio::test]
    async fn ignore_ceremony_sends_nothing_and_writes_no_seed() {
        let h = Harness::new("hook_ignore", election(&[0, 1, 2], 2, 2, 1, 2, 31));
        let h = with_hooks(
            h,
            NodeHooks {
                ignore_ceremony: true,
                ..NodeHooks::default()
            },
        );
        assert_eq!(h.node.handle_push(h.e.ceremony_request()).await, None);
        assert!(read_node_seed(&h.dir, &h.e.eid()).is_none());
        assert_eq!(h.count("SELECT COUNT(*) FROM elections"), 0);
    }

    /// The packages and the ack commit together: a crash before the send leaves both stored,
    /// and the restarted node re-sends that ack unchanged.
    #[tokio::test]
    async fn crash_after_packages_stored_leaves_the_ack_stored_and_unsent() {
        let mut h = Harness::new("hook_crash_stored", election(&[0, 1, 2], 2, 2, 1, 2, 32));
        h.ready().await;
        let mut h = with_hooks(
            h,
            NodeHooks {
                crash_at: Some(NodeCrashPoint::AfterPackagesStored),
                ..NodeHooks::default()
            },
        );
        let batch = vec![h.ballot(0, &[1])];
        assert_eq!(h.node.handle_push(h.offer(0, h.head, &batch)).await, None);
        assert!(h.node.is_dead());
        assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 1);
        assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 1);
        let stored: Vec<u8> = h
            .db()
            .query_row("SELECT ack FROM acks", [], |r| r.get(0))
            .unwrap();
        // Dead: nothing more is answered or stored.
        assert_eq!(h.node.handle_push(h.offer(0, h.head, &batch)).await, None);
        // After a restart without the crash point, the same offer gets the stored ack.
        let h = with_hooks(h, NodeHooks::default());
        let Some(WardenToHub::CustodyAck(ack)) =
            h.node.handle_push(h.offer(0, h.head, &batch)).await
        else {
            panic!("expected CustodyAck");
        };
        assert_eq!(encode(&ack).unwrap(), stored);
        assert_eq!(h.node.metrics().acks_signed, 0, "re-sent, not re-signed");
    }

    /// A crash between the ack's signature and the store commit leaves neither the packages nor
    /// the ack, and nothing was sent; after a restart the same offer is acked.
    #[tokio::test]
    async fn crash_after_ack_signed_stores_nothing() {
        let mut h = Harness::new("hook_crash_signed", election(&[0, 1, 2], 2, 2, 1, 2, 34));
        h.ready().await;
        let mut h = with_hooks(
            h,
            NodeHooks {
                crash_at: Some(NodeCrashPoint::AfterAckSigned),
                ..NodeHooks::default()
            },
        );
        let batch = vec![h.ballot(0, &[1])];
        assert_eq!(h.node.handle_push(h.offer(0, h.head, &batch)).await, None);
        assert!(h.node.is_dead());
        assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
        assert_eq!(h.count("SELECT COUNT(*) FROM batches"), 0);
        assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 0);
        let h = with_hooks(h, NodeHooks::default());
        let r = h.node.handle_push(h.offer(0, h.head, &batch)).await;
        assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
        assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 1);
    }

    /// The close and the freeze over the committed log, acked by the node; returns the request.
    async fn acked(h: &mut Harness) -> wardens_protocol::freeze::FreezeRequest {
        let req = h.close_and_freeze().await;
        let push = HubToWarden::FreezeRequest {
            request: req.clone(),
        };
        let ack = h.node.handle_push(push).await;
        assert!(matches!(ack, Some(WardenToHub::FreezeAck(_))), "{ack:?}");
        req
    }

    /// AC-E13(b) unit.
    #[tokio::test]
    async fn crash_after_output_commit_resends_identical_bytes_after_restart() {
        let mut h = Harness::new("hook_crash_output", election(&[0, 1, 2], 2, 2, 1, 2, 33));
        h.ready().await;
        let batch = vec![h.ballot(0, &[1])];

        h.commit(batch).await;
        let req = acked(&mut h).await;
        let h = with_hooks(
            h,
            NodeHooks {
                crash_at: Some(NodeCrashPoint::AfterOutputCommit),
                ..NodeHooks::default()
            },
        );
        assert_eq!(h.certify(&req).await, None);
        let stored: Vec<u8> = h
            .db()
            .query_row("SELECT message FROM tally_output", [], |r| r.get(0))
            .unwrap();
        let h = with_hooks(h, NodeHooks::default());
        let reply = h.certify(&req).await.unwrap();
        assert_eq!(encode(&reply).unwrap(), stored);
        assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 1);
    }

    /// AC-E21 unit: a closed election with the given hooks; returns the harness, the counted
    /// set and the node's signed partial.
    async fn tampered(
        name: &str,
        seed: u64,
        hooks: NodeHooks,
    ) -> (Harness, ExclusionSet, PartialResult) {
        let mut h = Harness::new(name, election(&[0, 1, 2], 2, 2, 2, 2, seed));
        h.ready().await;
        let batch = vec![h.ballot(0, &[1, 2]), h.ballot(1, &[3, 4])];
        h.commit(batch).await;
        let req = acked(&mut h).await;
        let h = with_hooks(h, hooks);
        let Some(WardenToHub::PartialResult(p)) = h.certify(&req).await else {
            panic!("expected PartialResult");
        };
        p.verify(&h.e.params, &trusted_all()).unwrap();
        (h, req.set, p)
    }

    /// The node's honest opening sum of the counted set.
    fn honest(h: &Harness, set: &ExclusionSet) -> (Vec<Fp>, Vec<i64>) {
        let seed = KemSeed::from_bytes(&read_node_seed(&h.dir, &h.e.eid()).unwrap());
        let sum = h.e.opening_sum(1, &seed, &counted_bytes(h, set));
        let r = wardens_crypto::lattice::decode_r(&sum.encode_r().unwrap()).unwrap();
        (sum.s().to_vec(), r)
    }

    /// SPEC.md "Secret lifecycle": no tally chunk starts after the seed is destroyed or
    /// expired, a chunk the reader prefetched before that included; nothing is published.
    #[tokio::test]
    async fn a_chunk_prefetched_before_destruction_is_not_opened() {
        let mut h = Harness::new("prefetch_expiry", election(&[0, 1, 2], 2, 2, 2, 2, 35));
        h.ready().await;
        let batch = vec![h.ballot(0, &[1, 2]), h.ballot(1, &[3, 4])];
        h.commit(batch).await;
        let req = acked(&mut h).await;
        let db = h.dir.join(wardens_node::DB_FILE);
        let hooks = NodeHooks {
            reopen_chunk_read: Some(Arc::new(move |_| {
                rusqlite::Connection::open(&db)
                    .unwrap()
                    .execute("UPDATE elections SET secrets_destroyed = 1", [])
                    .unwrap();
            })),
            ..NodeHooks::default()
        };
        let h = with_hooks(h, hooks);
        let r = h.certify(&req).await;
        assert_eq!(err_code(r), ErrorCode::InvalidState);
        assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
    }

    #[tokio::test]
    async fn tamper_partial_fails_the_aggregate_check() {
        let hooks = NodeHooks {
            tamper_partial: true,
            ..NodeHooks::default()
        };
        let (h, set, p) = tampered("hook_tamper", 34, hooks).await;
        let (s, r) = honest(&h, &set);
        assert_eq!(p.sums[0], (s[0] + Fp::from(1u8)).value());
        assert_eq!(p.sums[1], s[1].value());
        assert_eq!(p.randomness().unwrap(), r);
        let err = check_against(&h, &p, &set).unwrap_err();
        assert!(
            matches!(err, TallyError::BadAggregate { index: 1, .. }),
            "{err}"
        );
    }

    #[tokio::test]
    async fn tamper_partial_r_fails_the_aggregate_check() {
        let hooks = NodeHooks {
            tamper_partial_r: true,
            ..NodeHooks::default()
        };
        let (h, set, p) = tampered("hook_tamper_r", 37, hooks).await;
        let (s, mut r) = honest(&h, &set);
        assert_eq!(p.field_sums(&h.e.params).unwrap(), s);
        r[0] += 1;
        assert_eq!(p.randomness().unwrap(), r);
        let err = check_against(&h, &p, &set).unwrap_err();
        assert!(
            matches!(err, TallyError::BadAggregate { index: 1, .. }),
            "{err}"
        );
    }
}

/// Ruling S5: a seed file that no longer opens the published commitment `g_i` (replaced or
/// zeroed) is refused. No package is marked `bad_transport` and TallyStart answers an error
/// instead of a report; with the right seed back, the same election tallies normally.
#[tokio::test]
async fn replaced_seed_is_refused_and_never_marks_packages_bad() {
    let forged = *KemSeed::generate(&mut rng(61)).as_bytes();
    for (name, seed_no, bytes) in [
        ("seed_replaced", 60, forged),
        ("seed_zeroed", 62, [0u8; 64]),
    ] {
        let mut h = Harness::new(name, election(&[0, 1, 2], 2, 2, 1, 3, seed_no));
        h.ready().await;
        let eid = h.e.eid();
        let original = read_node_seed(&h.dir, &eid).unwrap();
        std::fs::write(seed_path(&h.dir, &eid), bytes).unwrap();
        let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[2])];
        // A seed it cannot use gets no ack (SPEC.md "Custody"); the batch arrives by catch-up.
        let r = h.node.handle_push(h.offer(0, h.head, &batch)).await;
        assert_eq!(err_code(r), ErrorCode::Internal, "{name}: offer refused");
        assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 0, "{name}");
        h.commit_by_catch_up(batch).await;
        h.node.idle().await;
        assert_eq!(status_counts(&h), (0, 0, 2), "{name}: nothing opened");

        let m = h.manifest();
        h.hub.with(|s| {
            s.manifest = Some(m.clone());
            s.info.as_mut().unwrap().state = ElectionState::Closing;
        });
        let r = h.node.handle_push(h.close_push(m)).await;
        assert_eq!(err_code(r), ErrorCode::Internal, "{name}");
        assert_eq!(status_counts(&h), (0, 0, 2), "{name}: still nothing bad");
        assert_eq!(h.count("SELECT COUNT(*) FROM exclusion_report"), 0);

        std::fs::write(seed_path(&h.dir, &eid), original).unwrap();
        let (ready, _) = h.tally_start_ready().await;
        assert_eq!(ready.digests().count(), 0, "{name}");
        assert_eq!(status_counts(&h), (2, 0, 0), "{name}");
    }
}

/// Ruling S6: if storing the election fails after the seed was written, the seed is destroyed
/// (no key was sent); a later request starts over with a fresh seed.
#[tokio::test]
async fn failed_election_insert_destroys_the_new_seed() {
    let h = Harness::new("insert_fails", election(&[0, 1, 2], 2, 2, 1, 2, 63));
    let eid = h.e.eid();
    h.db()
        .execute_batch(
            "CREATE TRIGGER fail_insert BEFORE INSERT ON elections
             BEGIN SELECT RAISE(ABORT, 'injected insert failure'); END;",
        )
        .unwrap();
    let r = h.node.handle_push(h.e.ceremony_request()).await;
    assert_eq!(err_code(r), ErrorCode::Internal);
    assert!(!seed_path(&h.dir, &eid).exists(), "seed destroyed");
    assert_eq!(std::fs::read_dir(h.dir.join("secrets")).unwrap().count(), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM elections"), 0);

    h.db().execute_batch("DROP TRIGGER fail_insert").unwrap();
    let Some(WardenToHub::ElectionKey(key)) = h.node.handle_push(h.e.ceremony_request()).await
    else {
        panic!("expected ElectionKey");
    };
    let seed = read_node_seed(&h.dir, &eid).unwrap();
    assert_eq!(key.g, seed_commit(&eid, 1, &KemSeed::from_bytes(&seed)));
}

/// Ruling S7: an offer with more than `MAX_BATCH_PACKAGES` packages is refused before anything
/// is stored; exactly the bound is accepted.
#[tokio::test]
async fn custody_offer_above_max_batch_packages_is_refused_before_storing() {
    use wardens_protocol::wire::{MAX_BATCH_BYTES, MAX_BATCH_PACKAGES, batch_public_bytes};
    let mut h = Harness::new("custody_max_k", election(&[0, 1, 2], 2, 2, 1, 2, 64));
    h.ready().await;
    // Over the bound, junk is refused before any package is looked at.
    let junk = |n: u32| (0..n).map(|i| i.to_le_bytes().to_vec()).collect::<Vec<_>>();
    let r = h
        .node
        .handle_push(h.offer(0, h.head, &junk(MAX_BATCH_PACKAGES + 1)))
        .await;
    assert_eq!(err_code(r), ErrorCode::BadRequest);
    assert_eq!(h.count("SELECT COUNT(*) FROM batches"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
    // At the package bound these ballots are over `MAX_BATCH_BYTES`, which counts the envelopes
    // without their proofs (P6): refused as well, once their bodies are held. The verified set
    // keeps four per voter, so these two voters' bodies are put in it directly.
    let full: Vec<Vec<u8>> = (0..MAX_BATCH_PACKAGES as usize)
        .map(|i| h.ballot(i % 2, &[1]))
        .collect();
    let envs = h.e.envelopes(&full);
    assert!(batch_public_bytes(&envs) > MAX_BATCH_BYTES);
    common::verified_set::hold_verified(&h, &envs);
    let r = h
        .node
        .handle_push(h.offer_envelopes(0, h.head, envs.clone()))
        .await;
    assert_eq!(err_code(r), ErrorCode::BadRequest);
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
    // The longest prefix under both bounds is acked.
    let mut k = full.len() * MAX_BATCH_BYTES / batch_public_bytes(&envs);
    while batch_public_bytes(&envs[..k + 1]) <= MAX_BATCH_BYTES {
        k += 1;
    }
    while batch_public_bytes(&envs[..k]) > MAX_BATCH_BYTES {
        k -= 1;
    }
    let r = h
        .node
        .handle_push(h.offer_envelopes(0, h.head, envs[..k].to_vec()))
        .await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
    h.node.idle().await;
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), k as i64);
}

/// Ruling S8: reconciliation while the hub is at the local `(count, head)` fetches no log.
#[tokio::test]
async fn idle_reconciliation_fetches_no_log() {
    let mut h = Harness::new("catch_up_idle", election(&[0, 1, 2], 2, 2, 1, 3, 65));
    h.ready().await;
    // Empty log, then one committed batch.
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(h.hub.with(|s| s.log_calls), 0);
    let b0 = vec![h.ballot(0, &[1])];
    h.commit(b0).await;
    h.node.idle().await;
    for _ in 0..3 {
        assert!(h.node.reconcile_all().await.is_empty());
    }
    assert_eq!(h.hub.with(|s| (s.log_calls, s.batch_calls.len())), (0, 0));
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        1
    );
}

/// Ruling S8: a warden one batch behind fetches and verifies only that batch, chained from
/// its local head; an entry that does not chain from the local head is refused.
#[tokio::test]
async fn catch_up_one_batch_behind_verifies_only_the_new_batch() {
    let mut h = Harness::new("catch_up_incremental", election(&[0, 1, 2], 2, 2, 1, 4, 66));
    h.ready().await;
    let genesis = h.head;
    let b0 = vec![h.ballot(0, &[1])];
    h.commit(b0).await;
    // Batch 1 was committed by wardens 2 and 3 while the node was away.
    let b1 = vec![h.ballot(1, &[2]), h.ballot(2, &[0])];
    h.hub_commit(b1, vec![], &[2, 3]);
    // Entry 0 is the node's own verified log (same D_b and head): its certificate is not
    // re-verified, so a forged ack on it is not even looked at.
    h.hub.with(|s| {
        s.log[0].cert.acks.truncate(1);
        s.log_calls = 0;
        s.batch_calls.clear();
    });
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(
        h.hub.with(|s| (s.log_calls, s.batch_calls.clone())),
        (1, vec![1])
    );
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        2
    );
    h.node.idle().await;
    assert_eq!(status_counts(&h), (3, 0, 0));

    // Batch 2 whose entry does not chain from the local head: refused, nothing fetched.
    let b2 = vec![h.ballot(3, &[1])];
    h.hub_commit(b2, vec![], &[2, 3]);
    h.hub.with(|s| {
        s.log[2].prev_head = genesis;
        s.batch_calls.clear();
    });
    assert!(h.node.reconcile_all().await.is_empty());
    assert!(h.hub.with(|s| s.batch_calls.is_empty()));
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        2
    );
}

/// Finding 9: a live session with queued offers, or one small lag on a synced session, does
/// not catch up; a real gap or a fresh session does.
#[tokio::test]
async fn live_reconcile_defers_catch_up_for_queued_offers_and_small_lag() {
    use wardens_node::reconcile::{CatchUpOutcome, LiveHint, SMALL_LAG};
    let mut h = Harness::new("catch_up_deferred", election(&[0, 1, 2], 2, 2, 1, 4, 67));
    h.ready().await;
    let b0 = vec![h.ballot(0, &[1])];
    h.hub_commit(b0, vec![], &[2, 3]);
    h.hub.with(|s| {
        s.log_calls = 0;
        s.batch_calls.clear();
    });
    let eid = h.e.eid();
    let busy = LiveHint {
        synced: false,
        queued: 1,
    };
    let (_, o) = h.node.reconcile_hinted(&eid, Some(busy)).await;
    assert_eq!(o, CatchUpOutcome::DeferredBusy);
    let synced = LiveHint {
        synced: true,
        queued: 0,
    };
    let (_, o) = h.node.reconcile_hinted(&eid, Some(synced)).await;
    assert_eq!(o, CatchUpOutcome::DeferredLag);
    assert_eq!(h.hub.with(|s| (s.log_calls, s.batch_calls.len())), (0, 0));
    // Fresh session: no deferral for a lag.
    let fresh = LiveHint {
        synced: false,
        queued: 0,
    };
    let (_, o) = h.node.reconcile_hinted(&eid, Some(fresh)).await;
    assert_eq!(o, CatchUpOutcome::Synced);
    assert_eq!(
        h.hub.with(|s| (s.log_calls, s.batch_calls.clone())),
        (1, vec![0])
    );
    // A busy queue whose jobs cannot explain the lag still catches up.
    for i in 0..=SMALL_LAG + 1 {
        let b = vec![h.ballot(usize::try_from(i).unwrap() % 4, &[1])];
        h.hub_commit(b, vec![], &[2, 3]);
    }
    let (_, o) = h.node.reconcile_hinted(&eid, Some(busy)).await;
    assert_eq!(o, CatchUpOutcome::Synced);
    // A real gap on a synced session catches up.
    for i in 0..=SMALL_LAG {
        let b = vec![h.ballot(usize::try_from(i).unwrap() % 4, &[1])];
        h.hub_commit(b, vec![], &[2, 3]);
    }
    let (_, o) = h.node.reconcile_hinted(&eid, Some(synced)).await;
    assert_eq!(o, CatchUpOutcome::Synced);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        2 * SMALL_LAG as i64 + 4
    );
}

/// SPEC.md "Custody": a warden acks no offer after `end + CLOSE_SKEW`, so a hub that does not
/// close cannot keep logging ballots past the signed end.
#[tokio::test]
async fn an_offer_after_the_voting_window_is_refused() {
    let mut h = Harness::new("offer_after_end", election(&[0, 1, 2], 2, 2, 1, 3, 91));
    h.ready().await;
    let set_end = |h: &Harness, end: u64| {
        h.db()
            .execute("UPDATE elections SET end_time = ?1", [end as i64])
            .unwrap();
    };
    let batch = vec![h.ballot(0, &[1])];
    set_end(&h, now() - 61 - 5);
    let r = h.node.handle_push(h.offer(0, h.head, &batch)).await;
    assert_eq!(err_code(r), ErrorCode::InvalidState);
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
    // Within the skew it is still taken.
    set_end(&h, now() - 30);
    let r = h.node.handle_push(h.offer(0, h.head, &batch)).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
}

/// SPEC.md "Custody": after `end + CLOSE_SKEW` a warden acks a re-admission of packages it
/// validated before it, also after a restart, and refuses any other; committed packages leave
/// the validated set and destruction empties it.
#[tokio::test]
async fn a_late_readmission_of_packages_validated_before_the_deadline_is_acked() {
    let mut h = Harness::new("late_readmission", election(&[0, 1, 2], 2, 2, 1, 4, 93));
    h.ready().await;
    let (honest, other, unseen) = (h.ballot(0, &[1]), h.ballot(1, &[1]), h.ballot(2, &[1]));
    // Batch 0 with both before the deadline: acked here; a lying NACK elsewhere takes `honest`
    // out, and the rest commits.
    let both = [honest.clone(), other.clone()];
    let r = h.node.handle_push(h.offer(0, h.head, &both)).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
    h.commit(vec![other.clone()]).await;
    assert_eq!(h.count("SELECT COUNT(*) FROM validated"), 1);
    // The first re-admission comes after end + CLOSE_SKEW, and after a restart.
    past_deadline(&h);
    h.node = open_node(&h.dir, &h.hub, &h.e);
    for (why, batch) in [
        ("never offered before the deadline", vec![unseen.clone()]),
        ("one of them unseen", vec![honest.clone(), unseen]),
        ("committed", vec![other]),
    ] {
        let r = h.node.handle_push(h.offer(1, h.head, &batch)).await;
        assert_eq!(err_code(r), ErrorCode::InvalidState, "{why}");
    }
    let r = h
        .node
        .handle_push(h.offer(1, h.head, std::slice::from_ref(&honest)))
        .await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
    // Destruction drops the set.
    h.db()
        .execute("UPDATE elections SET end_time = ?1", [expired_end(30)])
        .unwrap();
    assert_eq!(h.node.expire_due().unwrap(), vec![h.e.eid()]);
    assert_eq!(h.count("SELECT COUNT(*) FROM validated"), 0);
}

/// Records `n` validated packages of `n` other voters, one each, as offers before this test's
/// would have: digest and voter id `0xEE.. || i`.
fn fill_validated(h: &Harness, n: u64) {
    let mut db = h.db();
    let tx = db.transaction().unwrap();
    for i in 0..n {
        let mut d = [0xEEu8; 32];
        d[..8].copy_from_slice(&i.to_be_bytes());
        tx.execute(
            "INSERT INTO validated (election_id, pkg_digest, voter_id, cast_at, seq)
             VALUES (?1, ?2, ?2, 0, 1)",
            rusqlite::params![h.e.eid().as_slice(), d.as_slice()],
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

/// SPEC.md "Bounds" (rewritten: a full set no longer refuses an offer `Busy`, the bound replaces
/// `validated_cap`): a package the hub resolves as rejected or superseded leaves the verified
/// set, and with the set at its bound an offer's own fetches are still recorded and acked.
#[tokio::test]
async fn a_full_verified_set_still_takes_offer_fetches_and_resolution_frees_room() {
    let mut h = Harness::new("validated_full", election(&[0, 1, 2], 2, 2, 1, 4, 95));
    h.ready().await;
    let (a, b) = (h.ballot(0, &[1]), h.ballot(1, &[1]));
    let r = h
        .node
        .handle_push(h.offer(0, h.head, std::slice::from_ref(&a)))
        .await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
    assert_eq!(h.count("SELECT COUNT(*) FROM validated"), 1);
    let resolved = |d| HubToWarden::QuarantineResolved {
        election_id: h.e.eid(),
        digests: vec![d],
    };
    let r = h.node.handle_push(resolved(h.digest(&a))).await;
    assert_eq!(r, Some(WardenToHub::Ok));
    assert_eq!(h.count("SELECT COUNT(*) FROM validated"), 0, "resolved");
    // Fill the set with bodies verified for other offers.
    let bound = wardens_node::store::VERIFIED_SET_BOUND;
    fill_validated(&h, bound);
    let r = h
        .node
        .handle_push(h.offer(0, h.head, std::slice::from_ref(&b)))
        .await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
    let stored_b = format!(
        "SELECT COUNT(*) FROM packages WHERE pkg_digest = x'{}'",
        hex32(&h.digest(&b))
    );
    assert_eq!(h.count(&stored_b), 1);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM validated"),
        bound as i64 + 1,
        "recorded over the bound"
    );
}

/// SPEC.md "Custody", late rule (rewritten: when the offer was read no longer counts): bodies
/// verified by `end + CLOSE_SKEW` are acked, also after a restart; an offer read before the
/// deadline whose body was never verified in time is refused.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn an_offer_is_judged_by_when_its_bodies_were_verified() {
    let mut h = Harness::new("read_in_time", election(&[0, 1, 2], 2, 2, 1, 4, 96));
    h.ready().await;
    let (held, other, unseen) = (h.ballot(0, &[1]), h.ballot(1, &[1]), h.ballot(2, &[1]));
    let both = [held.clone(), other.clone()];
    let r = h.node.handle_push(h.offer(0, h.head, &both)).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
    past_deadline(&h);
    let r = h
        .node
        .handle_push(h.offer(0, h.head, std::slice::from_ref(&unseen)))
        .await;
    assert_eq!(
        err_code(r),
        ErrorCode::InvalidState,
        "never verified in time"
    );
    // The hub commits `other` without this warden; `held` is re-admitted after a restart.
    h.commit_by_catch_up(vec![other]).await;
    assert_eq!(h.count("SELECT COUNT(*) FROM validated"), 1);
    h.node = open_node(&h.dir, &h.hub, &h.e);
    let r = h
        .node
        .handle_push(h.offer(1, h.head, std::slice::from_ref(&unseen)))
        .await;
    assert_eq!(err_code(r), ErrorCode::InvalidState);
    let r = h
        .node
        .handle_push(h.offer(1, h.head, std::slice::from_ref(&held)))
        .await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
}

/// The re-offer cache holds the last offer's opened packages only: offers with a wrong `D_b`
/// and fresh envelope bytes add nothing, a re-offer of a subset shrinks it, and destruction
/// drops it.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn the_reoffer_cache_is_bounded_to_the_last_bound_offer() {
    let e = election(&[0, 1, 2], 2, 2, 1, 4, 94);
    let mut h = Harness::new("reoffer_cache", e);
    h.node = open_node(&h.dir, &h.hub, &h.e);
    h.ready().await;
    let eid = h.e.eid();
    let (a, b) = (h.ballot(0, &[1]), h.ballot(1, &[1]));
    for i in 0..20u8 {
        // A new valid package of voter 2 each time: twenty distinct offers.
        let c = h.ballot(2, &[1]);
        let envs = h.e.envelopes(&[c, b.clone()]);
        let HubToWarden::CustodyOffer {
            batch_no,
            prev_head,
            digests,
            body_hashes,
            cts,
            ..
        } = h.offer_envelopes(0, h.head, envs)
        else {
            unreachable!()
        };
        let wrong = HubToWarden::CustodyOffer {
            election_id: eid,
            batch_no,
            prev_head,
            d_b: [i; 32],
            digests,
            body_hashes,
            cts,
        };
        assert_eq!(
            err_code(h.node.handle_push(wrong).await),
            ErrorCode::BadRequest
        );
    }
    assert_eq!(
        h.node.checked_offer_entries(&eid),
        0,
        "nothing from a wrong D_b"
    );
    let r = h
        .node
        .handle_push(h.offer(0, h.head, &[a.clone(), b]))
        .await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
    assert_eq!(
        h.node.checked_offer_entries(&eid),
        2,
        "two opened (the verified set replaced the checked bodies)"
    );
    let r = h.node.handle_push(h.offer(0, h.head, &[a])).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
    assert_eq!(h.node.checked_offer_entries(&eid), 1, "the re-offer's one");
    h.db()
        .execute("UPDATE elections SET end_time = ?1", [expired_end(30)])
        .unwrap();
    assert_eq!(h.node.expire_due().unwrap(), vec![eid]);
    assert_eq!(
        h.node.checked_offer_entries(&eid),
        0,
        "dropped at destruction"
    );
}

/// Seven full packages and their envelopes, each with an 8 MiB proof: every body is over the
/// election's largest (`max_body_len`).
fn oversized_envelopes(
    h: &mut Harness,
) -> (Vec<Vec<u8>>, Vec<wardens_protocol::package::BallotEnvelope>) {
    (0..7)
        .map(|v| {
            let b = h.ballot(v, &[1]);
            let mut env = h.e.envelope(&b);
            env.validity_proof = Some(vec![7; 8 << 20]);
            (b, env)
        })
        .unzip()
}

/// SPEC.md "Limits": a body over the election's largest is never read whole, at custody or at
/// catch-up: the offer is answered `BodiesMissing` and the caught-up batch is not stored.
#[tokio::test]
async fn a_body_over_the_largest_is_refused_by_custody_and_catch_up() {
    let e = election(&[0, 1, 2], 2, 2, 1, 8, 92);
    let mut h = Harness::new("batch_over_bytes", e);
    h.node = open_node(&h.dir, &h.hub, &h.e);
    h.ready().await;
    let (packages, envs) = oversized_envelopes(&mut h);
    let offer = h.offer_envelopes(0, h.head, envs.clone());
    let r = h.node.handle_push(offer).await;
    let Some(WardenToHub::BodiesMissing { digests, .. }) = r else {
        panic!("expected BodiesMissing, got {r:?}");
    };
    assert_eq!(digests, digests_in(&h.e.params, &packages));
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);

    // The hub logged it with other wardens' acks: catch-up refuses it too.
    let entry = h.hub_commit(packages, vec![], &[2, 3]);
    h.hub.with(|s| *s.batches.last_mut().unwrap() = envs);
    let r = h
        .node
        .handle_push(HubToWarden::BatchCommitted {
            election_id: h.e.eid(),
            batch_no: 0,
            d_b: entry.d_b,
            log_head: entry.log_head,
        })
        .await;
    let (code, detail) = match r {
        Some(WardenToHub::Error { code, detail }) => (code, detail),
        other => panic!("expected an error, got {other:?}"),
    };
    assert_eq!(code, ErrorCode::Conflict, "{detail}");
    assert!(detail.contains("a body is missing"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
}

/// R-15: a close waits only for its own election's background opens. Election B's open is held
/// for 8 s; election A on the same warden still reports at once.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn a_close_does_not_wait_for_another_elections_opens() {
    use std::time::{Duration, Instant};
    use wardens_node::hooks::NodeHooks;
    use wardens_protocol::package::build_package;
    let b = election(&[0, 1, 2], 2, 2, 1, 2, 94);
    let mut h = Harness::new(
        "open_all_per_election",
        election(&[0, 1, 2], 2, 2, 1, 2, 93),
    );
    let hooks = NodeHooks {
        open_delay: Some((b.eid(), Duration::from_secs(8))),
        ..NodeHooks::default()
    };
    h.node = open_node(&h.dir, &h.hub, &h.e).with_hooks(hooks);
    h.ready().await;
    // Election B: keyed, its genesis set as catch-up would, and one acked batch whose
    // background open is now held.
    h.hub.with(|s| {
        s.policies.insert(b.eid(), b.policy_bytes());
        s.censuses.insert(b.eid(), b.census.clone())
    });
    let Some(WardenToHub::ElectionKey(key)) = h.node.handle_push(b.ceremony_request()).await else {
        panic!("B keyed");
    };
    let vks = b.key_set(&key).verify(&trusted_all(), None).unwrap();
    h.db()
        .execute(
            "UPDATE elections SET genesis = ?1 WHERE election_id = ?2",
            [vks.genesis.as_slice(), b.eid().as_slice()],
        )
        .unwrap();
    let pkg = build_package(
        &vks,
        &b.matrix,
        &b.voter_id(0),
        1,
        vks.params.start,
        &[1],
        &mut rng(5),
    )
    .unwrap();
    let packages = vec![pkg];
    let digests = digests_in(&b.params, &packages);
    let offer = HubToWarden::CustodyOffer {
        election_id: b.eid(),
        batch_no: 0,
        prev_head: vks.genesis,
        d_b: wardens_protocol::batch::batch_digest(&b.eid(), &digests),
        digests,
        body_hashes: (b.envelopes(&packages).iter())
            .map(|e| h.hub.put_body(e))
            .collect(),
        cts: own_cts(&b.params, b.my_index(), &packages),
    };
    let r = h.node.handle_push(offer).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");

    let ballot = h.ballot(0, &[1]);
    h.commit(vec![ballot]).await;
    let t = Instant::now();
    let (ready, _) = h.tally_start_ready().await;
    assert_eq!(ready.digests().count(), 0);
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "A's close waited {:?} for B's open",
        t.elapsed()
    );
}

/// R-O17: an exact retransmission of an acked pending offer gets the stored ack back without
/// a second admission; a different batch under the same claimed `D_b` gets no shortcut.
#[tokio::test]
async fn an_exact_retransmission_resends_the_ack_without_checking_again() {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use wardens_protocol::complaint_testing::TagComplaintProver;
    let e = election(&[0, 1, 2], 2, 2, 1, 4, 96);
    let mut h = Harness::new("custody_retransmit", e);
    let (validator, checks) = CountingProof::new();
    let proofs = proofs_with(&h.dir, &h.e, validator, Arc::new(TagComplaintProver));
    h.node = wardens_node::Node::open(
        &h.dir,
        warden_sk(0),
        h.hub.clone(),
        trusted_all(),
        test_timeouts(),
        proofs,
    )
    .unwrap();
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[2])];
    let offer = h.offer(0, h.head, &batch);
    let first = h.node.handle_push(offer.clone()).await;
    assert!(
        matches!(first, Some(WardenToHub::CustodyAck(_))),
        "{first:?}"
    );
    assert_eq!(checks.load(Ordering::SeqCst), 2);
    assert_eq!(h.node.handle_push(offer.clone()).await, first, "same ack");
    assert_eq!(checks.load(Ordering::SeqCst), 2, "no second admission");

    // Other bytes under the claimed D_b: the full path runs and refuses it.
    let HubToWarden::CustodyOffer {
        election_id,
        batch_no,
        prev_head,
        d_b,
        ..
    } = offer
    else {
        unreachable!()
    };
    let other = vec![h.ballot(2, &[1]), h.ballot(3, &[2])];
    let mut forged = h.offer(batch_no, prev_head, &other);
    if let HubToWarden::CustodyOffer {
        election_id: e,
        d_b: claimed,
        ..
    } = &mut forged
    {
        (*e, *claimed) = (election_id, d_b);
    }
    let r = h.node.handle_push(forged).await;
    assert_eq!(err_code(r), ErrorCode::BadRequest);
    assert_eq!(checks.load(Ordering::SeqCst), 4, "checked in full");
}

/// Sets the election's end so that an offer read now is past `end + CLOSE_SKEW`; the bodies
/// verified so far move back with it, as verified before the deadline (the late rule).
fn past_deadline(h: &Harness) {
    let skew = wardens_node::tally::CLOSE_SKEW;
    h.db()
        .execute(
            "UPDATE elections SET end_time = ?1",
            [(now() - skew - 5) as i64],
        )
        .unwrap();
    h.db()
        .execute("UPDATE validated SET verified_at = verified_at - 30", [])
        .unwrap();
}

fn acked(r: Option<WardenToHub>) -> bool {
    matches!(r, Some(WardenToHub::CustodyAck(_)))
}

/// SPEC.md "Admission-time complaints": A is held after a lying NACK and the voter's newer revotes
/// time out uncommitted. A stays eligible late, across a restart, until K later validations of
/// the voter evict it; its in-time re-admission offer refreshes it.
#[tokio::test]
async fn a_held_ballot_outlives_its_voters_abandoned_revotes_up_to_k() {
    use wardens_node::store::VALIDATED_PER_VOTER as K;
    let mut h = Harness::new(
        "held_abandoned_revotes",
        election(&[0, 1, 2], 2, 2, 1, 4, 97),
    );
    h.ready().await;
    let held = h.ballot_at(0, &[1], 0);
    assert!(acked(
        h.node
            .handle_push(h.offer(0, h.head, std::slice::from_ref(&held)))
            .await
    ));
    // K - 1 newer revotes in offers that time out: A is still held at the hub.
    for i in 1..K {
        let b = h.ballot_at(0, &[1], i);
        assert!(acked(h.node.handle_push(h.offer(0, h.head, &[b])).await));
    }
    assert_eq!(h.count("SELECT COUNT(*) FROM validated"), K as i64);
    // Its re-admission offer before the deadline NACKed again elsewhere: A is the newest now.
    assert!(acked(
        h.node
            .handle_push(h.offer(0, h.head, std::slice::from_ref(&held)))
            .await
    ));
    let b = h.ballot_at(0, &[1], K);
    assert!(acked(
        h.node
            .handle_push(h.offer(0, h.head, std::slice::from_ref(&b)))
            .await
    ));
    assert_eq!(
        h.count("SELECT COUNT(*) FROM validated"),
        K as i64,
        "one voter, K rows"
    );
    past_deadline(&h);
    h.node = open_node(&h.dir, &h.hub, &h.e);
    let late_a = h.offer(0, h.head, std::slice::from_ref(&held));
    assert!(
        acked(h.node.handle_push(late_a.clone()).await),
        "held A re-admitted late"
    );
    // Another election: K abandoned revotes after A's last validation evict it.
    let mut h2 = Harness::new("held_evicted", election(&[0, 1, 2], 2, 2, 1, 4, 98));
    h2.ready().await;
    let held = h2.ballot_at(0, &[1], 0);
    assert!(acked(
        h2.node
            .handle_push(h2.offer(0, h2.head, std::slice::from_ref(&held)))
            .await
    ));
    for i in 1..=K {
        let b = h2.ballot_at(0, &[1], i);
        assert!(acked(h2.node.handle_push(h2.offer(0, h2.head, &[b])).await));
    }
    past_deadline(&h2);
    let r = h2
        .node
        .handle_push(h2.offer(0, h2.head, std::slice::from_ref(&held)))
        .await;
    assert_eq!(
        err_code(r),
        ErrorCode::InvalidState,
        "evicted after K newer validations"
    );
}

/// SPEC.md "Bounds": abandoned offers whose resolutions are lost do not grow a voter past K rows,
/// so with the set K + 1 rows short of its bound many revotes of voter 0 never refuse the fresh
/// custody of voter 1 (the bound replaces the `validated_cap` backstop).
#[tokio::test]
async fn abandoned_revotes_never_make_fresh_custody_busy() {
    use wardens_node::store::{VALIDATED_PER_VOTER as K, VERIFIED_SET_BOUND as MIN_VALIDATED};
    let mut h = Harness::new("abandoned_not_busy", election(&[0, 1, 2], 2, 2, 1, 4, 99));
    h.ready().await;
    fill_validated(&h, MIN_VALIDATED - K - 1);
    for i in 0..3 * K {
        let b = h.ballot_at(0, &[1], i);
        let r = h.node.handle_push(h.offer(0, h.head, &[b])).await;
        assert!(acked(r.clone()), "revote {i}: {r:?}");
    }
    let voter0 = format!(
        "SELECT COUNT(*) FROM validated WHERE voter_id = x'{}'",
        hex32(&h.e.voter_id(0))
    );
    assert_eq!(h.count(&voter0), K as i64);
    let fresh = h.ballot(1, &[1]);
    let r = h.node.handle_push(h.offer(0, h.head, &[fresh])).await;
    assert!(acked(r.clone()), "{r:?}");
    assert_eq!(
        h.count("SELECT COUNT(*) FROM validated"),
        MIN_VALIDATED as i64
    );
}

/// SPEC.md "Ballot order": a committed package of a voter drops the voter's validated packages
/// cast no later, itself included, and keeps a newer one eligible for its late re-admission.
#[tokio::test]
async fn a_commit_drops_its_voters_validated_packages_cast_no_later() {
    let mut h = Harness::new("commit_drops_voter", election(&[0, 1, 2], 2, 2, 1, 4, 100));
    h.ready().await;
    let (old, logged, newer) = (
        h.ballot_at(0, &[1], 1),
        h.ballot_at(0, &[1], 2),
        h.ballot_at(0, &[1], 3),
    );
    let other = h.ballot_at(1, &[1], 1);
    for b in [&old, &newer, &other] {
        assert!(acked(
            h.node
                .handle_push(h.offer(0, h.head, std::slice::from_ref(b)))
                .await
        ));
    }
    h.commit(vec![logged]).await;
    assert_eq!(
        h.count("SELECT COUNT(*) FROM validated"),
        2,
        "newer and other"
    );
    past_deadline(&h);
    let r = h
        .node
        .handle_push(h.offer(1, h.head, std::slice::from_ref(&old)))
        .await;
    assert_eq!(
        err_code(r),
        ErrorCode::InvalidState,
        "superseded by the commit"
    );
    assert!(acked(
        h.node
            .handle_push(h.offer(1, h.head, std::slice::from_ref(&newer)))
            .await
    ));
}

/// Digests, body addresses and own ciphertexts of an offer.
type OfferLists = (Vec<[u8; 32]>, Vec<[u8; 32]>, Vec<Vec<u8>>);

/// The lists of `offer`, for edits.
fn offer_lists(offer: &HubToWarden) -> OfferLists {
    let HubToWarden::CustodyOffer {
        digests,
        body_hashes,
        cts,
        ..
    } = offer
    else {
        unreachable!()
    };
    (digests.clone(), body_hashes.clone(), cts.clone())
}

/// Protocol 13 custody: the warden reads every offered body it lacks from the hub with its token
/// and stores each address with its package. A body the hub cannot serve is answered
/// `BodiesMissing` naming that package only, nothing stored; the next offer reads only it.
#[tokio::test]
async fn custody_fetches_each_offered_body_from_the_hub() {
    use wardens_node::hub_api::BodyAnswer;
    let mut h = Harness::new("custody_bodies", election(&[0, 1, 2], 2, 2, 1, 4, 140));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[2]), h.ballot(2, &[1])];
    let offer = h.offer(0, h.head, &batch);
    let (digests, hashes, _) = offer_lists(&offer);
    h.hub
        .with(|s| s.body_answers.insert(hashes[1], BodyAnswer::NotFound));
    let r = h.node.handle_push(offer.clone()).await;
    assert_eq!(
        r,
        Some(WardenToHub::BodiesMissing {
            election_id: h.e.eid(),
            batch_no: 0,
            d_b: wardens_protocol::batch::batch_digest(&h.e.eid(), &digests),
            digests: vec![digests[1]],
        })
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
    let asked: Vec<_> = h
        .hub
        .with(|s| s.body_calls.iter().map(|(b, _)| *b).collect());
    assert_eq!(asked, hashes, "each body once; a 404 is not retried");

    h.hub.with(|s| {
        s.body_answers.clear();
        s.body_calls.clear();
    });
    let r = h.node.handle_push(offer).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
    // The verified set holds the other two: only the missing body is read again.
    let calls = h.hub.with(|s| s.body_calls.clone());
    assert_eq!(
        calls.iter().map(|(b, _)| *b).collect::<Vec<_>>(),
        vec![hashes[1]]
    );
    assert!(
        calls.iter().all(|(_, t)| *t == [0; 32]),
        "no session: no token"
    );
    let stored: Vec<Vec<u8>> = h
        .db()
        .prepare("SELECT body_hash FROM packages ORDER BY position")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        stored,
        hashes.iter().map(|b| b.to_vec()).collect::<Vec<_>>()
    );

    // A body that is not the one its address names is never decoded: missing, not rejected.
    let next = vec![h.ballot(3, &[1])];
    let offer = h.offer(0, h.head, &next);
    let (digests, hashes, _) = offer_lists(&offer);
    h.hub.with(|s| {
        s.body_answers
            .insert(hashes[0], BodyAnswer::Bytes(vec![0; 100]))
    });
    let r = h.node.handle_push(offer).await;
    assert!(
        matches!(&r, Some(WardenToHub::BodiesMissing { digests: d, .. }) if *d == digests),
        "{r:?}"
    );
}

/// SPEC.md "Custody", step 1: an offer whose digests, body addresses and ciphertexts differ in
/// count is `BadRequest`, refused before any body is read.
#[tokio::test]
async fn unequal_offer_counts_are_bad_request() {
    let mut h = Harness::new("custody_counts", election(&[0, 1, 2], 2, 2, 1, 3, 141));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[1])];
    let offer = h.offer(0, h.head, &batch);
    let (digests, hashes, cts) = offer_lists(&offer);
    let with = |d: Vec<[u8; 32]>, b: Vec<[u8; 32]>, c: Vec<Vec<u8>>| {
        let HubToWarden::CustodyOffer {
            election_id,
            batch_no,
            prev_head,
            d_b,
            ..
        } = offer.clone()
        else {
            unreachable!()
        };
        HubToWarden::CustodyOffer {
            election_id,
            batch_no,
            prev_head,
            d_b,
            digests: d,
            body_hashes: b,
            cts: c,
        }
    };
    for bad in [
        with(digests.clone(), hashes[..1].to_vec(), cts.clone()),
        with(digests[..1].to_vec(), hashes.clone(), cts.clone()),
        with(digests.clone(), hashes.clone(), cts[..1].to_vec()),
        with(vec![], vec![], vec![]),
    ] {
        assert_eq!(
            err_code(h.node.handle_push(bad).await),
            ErrorCode::BadRequest
        );
    }
    assert!(h.hub.with(|s| s.body_calls.is_empty()), "no body read");
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
    let r = h.node.handle_push(offer).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
}

/// Announcements are hints, answered with nothing: the interim fetcher reads each announced
/// body from the hub, checks it, and reports `EnvelopesChecked` (a forged voter signature as
/// `BadSignature`, a body the hub lost as `Unavailable`).
#[tokio::test]
async fn announced_bodies_are_checked_and_reported() {
    use std::time::{Duration, Instant};
    use wardens_node::hub_api::BodyAnswer;
    let mut h = Harness::new("announce", election(&[0, 1, 2], 2, 2, 1, 4, 142));
    h.ready().await;
    let (a, b, c) = (h.ballot(0, &[1]), h.ballot(1, &[1]), h.ballot(2, &[1]));
    let mut forged = h.e.envelope(&b);
    forged.voter_sig[3] ^= 1;
    let envs = vec![h.e.envelope(&a), forged, h.e.envelope(&c)];
    let push = h.hub.announce(h.e.eid(), 7, &envs);
    let HubToWarden::EnvelopesAvailable { items, .. } = &push else {
        unreachable!()
    };
    let lost = items[2].1;
    h.hub
        .with(|s| s.body_answers.insert(lost, BodyAnswer::NotFound));
    assert_eq!(h.node.handle_push(push).await, None, "never answered");
    let deadline = Instant::now() + Duration::from_secs(10);
    let (mut verified, mut failed) = (vec![], vec![]);
    while verified.len() + failed.len() < 3 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
        (verified, failed) =
            h.hub
                .checked()
                .into_iter()
                .fold((vec![], vec![]), |(mut v, mut f), (x, y)| {
                    v.extend(x);
                    f.extend(y);
                    (v, f)
                });
    }
    assert_eq!(verified, vec![h.digest(&a)]);
    failed.sort_by_key(|(d, _)| *d);
    let mut want = vec![
        (h.digest(&b), ErrorCode::BadSignature),
        (h.digest(&c), ErrorCode::Unavailable),
    ];
    want.sort_by_key(|(d, _)| *d);
    assert_eq!(failed, want);
    let m = h.node.metrics();
    assert_eq!(
        (m.bodies_fetched_total, m.body_fetch_failures_total),
        (2, 1)
    );
}

/// SPEC.md "Custody", superseded offers: of two offers of one batch queued at once only the newer
/// is answered, with one signature and one store; the older one gets no answer.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn an_offer_superseded_while_queued_is_skipped_unanswered() {
    let mut h = Harness::new("custody_superseded", election(&[0, 1, 2], 2, 2, 1, 4, 9));
    h.ready().await;
    let (p0, p1) = (h.ballot(0, &[1]), h.ballot(1, &[0]));
    let first = h.offer(0, h.head, &[p0, p1.clone()]);
    let second = h.offer(0, h.head, &[p1]);
    let HubToWarden::CustodyOffer { d_b, .. } = second else {
        unreachable!()
    };
    let q = wardens_node::session::ElectionQueues::new(h.node, test_timeouts());
    // Both are queued before the election's worker first runs (one-thread runtime).
    let (r1, r2) = (q.push(first).unwrap(), q.push(second).unwrap());
    let r2 = r2.await;
    let Ok(Some(WardenToHub::CustodyAck(ack))) = r2 else {
        panic!("expected CustodyAck, got {r2:?}");
    };
    assert_eq!((ack.batch_no, ack.d_b), (0, d_b));
    assert!(r1.await.is_err(), "the older offer is not answered");
    assert_eq!(q.node().metrics().acks_signed, 1);
    let db = rusqlite::Connection::open(h.dir.join(wardens_node::DB_FILE)).unwrap();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT COUNT(*) FROM acks"), 1);
    assert_eq!(count("SELECT COUNT(*) FROM packages"), 1);
}
