//! The verified set (SPEC.md "Custody", "Bounds"): a warden acks only bodies it verified,
//! records them before the offer, and keeps the order-dependent checks in the round.
mod common;

use std::time::Duration;

use common::verified_set::*;
use common::*;
use wardens_node::hub_api::BodyAnswer;
use wardens_node::store::{Recorded, VERIFIED_SET_BOUND, VerifiedIn};
use wardens_protocol::Digest;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub, hex32};

fn refusal(r: Option<WardenToHub>) -> (ErrorCode, String) {
    match r {
        Some(WardenToHub::Error { code, detail }) => (code, detail),
        other => panic!("expected an Error reply, got {other:?}"),
    }
}

fn acked(r: &Option<WardenToHub>) -> bool {
    matches!(r, Some(WardenToHub::CustodyAck(_)))
}

/// `offer` with its own lists edited.
fn edit(offer: HubToWarden, f: impl FnOnce(&mut Vec<Digest>, &mut Vec<Vec<u8>>)) -> HubToWarden {
    let HubToWarden::CustodyOffer {
        election_id,
        batch_no,
        prev_head,
        d_b,
        digests,
        mut body_hashes,
        mut cts,
    } = offer
    else {
        unreachable!()
    };
    f(&mut body_hashes, &mut cts);
    HubToWarden::CustodyOffer {
        election_id,
        batch_no,
        prev_head,
        d_b,
        digests,
        body_hashes,
        cts,
    }
}

fn rows_of(h: &Harness, pkg: &[u8]) -> i64 {
    h.count(&format!(
        "SELECT COUNT(*) FROM validated WHERE pkg_digest = x'{}'",
        hex32(&h.digest(pkg))
    ))
}

/// Announces `envs` (first_seq `seq`) and waits until each is reported.
async fn pre_verify(h: &Harness, seq: u64, envs: &[BallotEnvelope]) {
    let (v, f) = reported(&h.hub);
    let want = v.len() + f.len() + envs.len();
    let push = h.hub.announce(h.e.eid(), seq, envs);
    assert_eq!(h.node.handle_push(push).await, None);
    let (v, f) = wait_reported(&h.hub, want).await;
    assert_eq!(v.len() + f.len(), want, "reported {v:?} {f:?}");
}

/// AC2: a body failing its proof is refused `BatchRejected` naming it; it leaves no row, and
/// nothing of the offer is stored or acked.
#[tokio::test]
async fn acks_only_bodies_verified_here() {
    let mut h = Harness::new("vs_acks_only", election(&[0, 1, 2], 2, 2, 1, 3, 150));
    h.ready().await;
    let (good, bad) = (h.ballot(0, &[1]), h.ballot(1, &[1]));
    let mut forged = h.e.envelope(&bad);
    forged.validity_proof = Some(vec![9; 32]);
    let offer = h.offer_envelopes(0, h.head, vec![h.e.envelope(&good), forged]);
    let (code, detail) = refusal(h.node.handle_push(offer).await);
    assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
    assert!(detail.contains("package 1: "), "{detail}");
    assert_eq!(rows_of(&h, &bad), 0, "no row for a body that fails");
    for table in ["batches", "packages", "acks"] {
        assert_eq!(
            h.count(&format!("SELECT COUNT(*) FROM {table}")),
            0,
            "{table}"
        );
    }
    let r = h.node.handle_push(h.offer(0, h.head, &[good])).await;
    assert!(acked(&r), "{r:?}");
}

/// After a restart the stored elections not ended take bodies at once: a body failing its proof
/// is refused `BatchRejected` in the first offer, not left to `BodiesMissing`.
#[tokio::test]
async fn after_a_restart_a_failing_body_is_refused_at_once() {
    let mut h = Harness::new("vs_restart_reject", election(&[0, 1, 2], 2, 2, 1, 3, 193));
    h.ready().await;
    h.node = open_node(&h.dir, &h.hub, &h.e);
    let bad = h.ballot(1, &[1]);
    let mut forged = h.e.envelope(&bad);
    forged.validity_proof = Some(vec![9; 32]);
    let offer = h.offer_envelopes(0, h.head, vec![forged]);
    let asked = std::time::Instant::now();
    let (code, detail) = refusal(h.node.handle_push(offer).await);
    assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
    assert!(
        asked.elapsed() < Duration::from_secs(10),
        "{:?}",
        asked.elapsed()
    );
}

/// AC2: what is missing is answered `BodiesMissing`, every body verified stays in the set, and
/// the next offer of the batch fetches only the rest.
#[tokio::test]
async fn missing_bodies_answer_bodies_missing_and_the_next_offer_needs_only_the_rest() {
    let mut h = Harness::new("vs_missing", election(&[0, 1, 2], 2, 2, 1, 4, 151));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[1]), h.ballot(2, &[1])];
    let offer = h.offer(0, h.head, &batch);
    let lost = h.body_hash_of(&batch[2]);
    h.hub
        .with(|s| s.body_answers.insert(lost, BodyAnswer::NotFound));
    let r = h.node.handle_push(offer.clone()).await;
    let Some(WardenToHub::BodiesMissing { digests, .. }) = r else {
        panic!("expected BodiesMissing, got {r:?}");
    };
    assert_eq!(digests, vec![h.digest(&batch[2])]);
    assert_eq!(h.count("SELECT COUNT(*) FROM validated"), 2);
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
    h.hub.with(|s| {
        s.body_answers.clear();
        s.body_calls.clear();
    });
    let r = h.node.handle_push(offer).await;
    assert!(acked(&r), "{r:?}");
    assert_eq!(body_calls(&h.hub), vec![lost], "only the rest");
}

/// AC2: an own ciphertext not bound to a held package is `BadRequest`, which wins over a body
/// still missing.
#[tokio::test]
async fn a_ciphertext_bad_request_wins_over_bodies_missing() {
    let mut h = Harness::new("vs_ct_wins", election(&[0, 1, 2], 2, 2, 1, 3, 152));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[1])];
    let offer = h.offer(0, h.head, &batch);
    let lost = h.body_hash_of(&batch[1]);
    h.hub
        .with(|s| s.body_answers.insert(lost, BodyAnswer::NotFound));
    let flipped = edit(offer.clone(), |_, cts| cts[0][9] ^= 1);
    let (code, detail) = refusal(h.node.handle_push(flipped).await);
    assert_eq!(code, ErrorCode::BadRequest, "{detail}");
    // The same offer with its own ciphertexts is only missing a body.
    let r = h.node.handle_push(offer).await;
    assert!(
        matches!(r, Some(WardenToHub::BodiesMissing { .. })),
        "{r:?}"
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
}

/// AC2: `EnvelopesChecked` names a body only once its record committed: the hub reads the
/// warden's store when each report arrives and finds every reported body there.
#[tokio::test]
async fn checked_is_sent_only_after_the_record_commits() {
    let mut h = Harness::new("vs_after_commit", election(&[0, 1, 2], 2, 2, 1, 8, 153));
    h.ready().await;
    let hub = CheckingHub::new(&h.hub, &h.dir, Duration::ZERO);
    let node = wardens_node::Node::open(
        &h.dir,
        warden_sk(0),
        hub.clone(),
        trusted_all(),
        test_timeouts(),
        proofs(&h.dir, &h.e),
    )
    .unwrap();
    let packages: Vec<Vec<u8>> = (0..8).map(|v| h.ballot(v, &[1])).collect();
    let push = h.hub.announce(h.e.eid(), 0, &h.e.envelopes(&packages));
    assert_eq!(node.handle_push(push).await, None);
    let (v, _) = wait_reported(&h.hub, packages.len()).await;
    assert_eq!(v.len(), packages.len());
    let seen = hub.seen.lock().unwrap().clone();
    assert!(!seen.is_empty());
    for (reported, stored) in seen {
        assert_eq!(
            stored, reported,
            "a body reported before its record committed"
        );
    }
}

/// AC2: a body that hashes right and fails its check fails from every source: the offer naming
/// it is refused without reading it again.
#[tokio::test]
async fn a_rejected_body_fails_from_every_source() {
    let mut h = Harness::new("vs_rejected", election(&[0, 1, 2], 2, 2, 1, 3, 154));
    h.ready().await;
    let (good, bad) = (h.ballot(0, &[1]), h.ballot(1, &[1]));
    let mut forged = h.e.envelope(&bad);
    forged.voter_sig[3] ^= 1;
    pre_verify(&h, 0, std::slice::from_ref(&forged)).await;
    assert_eq!(
        reported(&h.hub).1,
        vec![(h.digest(&bad), ErrorCode::BadSignature)]
    );
    h.hub.with(|s| s.body_calls.clear());
    let offer = h.offer_envelopes(0, h.head, vec![h.e.envelope(&good), forged]);
    let (code, detail) = refusal(h.node.handle_push(offer).await);
    assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
    assert!(detail.contains("package 1: "), "{detail}");
    assert!(detail.contains("(BadSignature)"), "{detail}");
    assert!(
        body_calls(&h.hub).is_empty(),
        "a rejected body is not read again"
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 0);
}

/// AC12: the set survives a restart: bodies verified before it are acked without a fetch.
#[tokio::test]
async fn a_warden_restarted_between_pre_verification_and_the_offer_acks_without_a_fetch() {
    let mut h = Harness::new("vs_restart", election(&[0, 1, 2], 2, 2, 1, 3, 155));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[1]), h.ballot(2, &[1])];
    pre_verify(&h, 0, &h.e.envelopes(&batch)).await;
    assert_eq!(reported(&h.hub).0.len(), 3);
    h.node = open_node(&h.dir, &h.hub, &h.e);
    h.hub.with(|s| s.body_calls.clear());
    let r = h.node.handle_push(h.offer(0, h.head, &batch)).await;
    assert!(acked(&r), "{r:?}");
    assert!(body_calls(&h.hub).is_empty(), "no fetch after the restart");
}

/// AC12, the late rule: a body verified at `end + CLOSE_SKEW` is acked in a late offer, one
/// verified a second later is refused, whenever the offer was read.
#[tokio::test]
async fn a_body_verified_at_end_plus_skew_plus_1_is_refused_in_a_late_offer() {
    let mut h = Harness::new("vs_late_edge", election(&[0, 1, 2], 2, 2, 1, 3, 156));
    h.ready().await;
    let (a, b) = (h.ballot(0, &[1]), h.ballot(1, &[1]));
    pre_verify(&h, 0, &h.e.envelopes(&[a.clone(), b.clone()])).await;
    let skew = wardens_node::tally::CLOSE_SKEW;
    let end = now() - skew - 100;
    let db = h.db();
    db.execute("UPDATE elections SET end_time = ?1", [end as i64])
        .unwrap();
    for (pkg, at) in [(&a, end + skew), (&b, end + skew + 1)] {
        db.execute(
            &format!(
                "UPDATE validated SET verified_at = ?1 WHERE pkg_digest = x'{}'",
                hex32(&h.digest(pkg))
            ),
            [at as i64],
        )
        .unwrap();
    }
    for batch in [vec![b.clone()], vec![a.clone(), b]] {
        let (code, detail) = refusal(h.node.handle_push(h.offer(0, h.head, &batch)).await);
        assert_eq!(code, ErrorCode::InvalidState, "{detail}");
    }
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
    let r = h.node.handle_push(h.offer(0, h.head, &[a])).await;
    assert!(acked(&r), "{r:?}");
}

/// AC12: an offer read before the deadline whose fetch ends after it is refused late, as its
/// re-offer is; the body stays in the set.
#[tokio::test]
async fn an_in_time_offer_whose_fetch_ends_late_is_refused() {
    let mut h = Harness::new("vs_fetch_late", election(&[0, 1, 2], 2, 2, 1, 3, 157));
    h.ready().await;
    let hub = CheckingHub::new(&h.hub, &h.dir, Duration::from_secs(3));
    let node = wardens_node::Node::open(
        &h.dir,
        warden_sk(0),
        hub,
        trusted_all(),
        test_timeouts(),
        proofs(&h.dir, &h.e),
    )
    .unwrap();
    let skew = wardens_node::tally::CLOSE_SKEW;
    // The deadline is a second away; the body takes three.
    h.db()
        .execute(
            "UPDATE elections SET end_time = ?1",
            [(now() + 1 - skew) as i64],
        )
        .unwrap();
    let a = h.ballot(0, &[1]);
    let offer = h.offer(0, h.head, std::slice::from_ref(&a));
    let (code, detail) = refusal(node.handle_push(offer.clone()).await);
    assert_eq!(code, ErrorCode::InvalidState, "{detail}");
    assert_eq!(rows_of(&h, &a), 1, "verified, too late");
    let (code, _) = refusal(node.handle_push(offer).await);
    assert_eq!(code, ErrorCode::InvalidState);
    assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0);
}

/// AC13: one voter's ten thousand bodies leave four rows and four package bodies.
#[test]
fn ten_thousand_bodies_of_one_voter_leave_four_rows() {
    let dir = tmpdir("vs_one_voter");
    let eid = [0x61; 32];
    let mut conn = store_with_election(&dir, eid);
    let voter = [7u8; 32];
    let mut evicted = 0;
    for chunk in (0..10_000u64).collect::<Vec<_>>().chunks(16) {
        let rows: Vec<VerifiedIn> = (chunk.iter())
            .map(|i| verified_row(*i, voter, Some(0), 64))
            .collect();
        evicted += record(&mut conn, &eid, &rows, Some(0)).evicted;
    }
    let count = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT COUNT(*) FROM validated"), 4);
    assert_eq!(
        count("SELECT COUNT(*) FROM package_bodies"),
        4,
        "bodies freed"
    );
    assert_eq!(evicted, 10_000 - 4);
    let kept: i64 = count("SELECT MIN(cast_at) FROM validated");
    assert_eq!(kept, 9_996, "the most recent four");
}

/// AC13: over the bound, rows announced below the latest `first_seq` go first; with none left,
/// a pre-verification is not recorded and is reported `Unavailable`.
#[test]
fn the_per_election_bound_drops_below_first_seq_then_reports_unavailable() {
    let dir = tmpdir("vs_bound_window");
    let eid = [0x62; 32];
    let mut conn = store_with_election(&dir, eid);
    let row = |i: u64, seq: u64| verified_row(i, tagged(i, 0x33), Some(seq), 8);
    let fill: Vec<VerifiedIn> = (0..VERIFIED_SET_BOUND).map(|i| row(i, i / 1024)).collect();
    for c in fill.chunks(4096) {
        record(&mut conn, &eid, c, Some(0));
    }
    let next = VERIFIED_SET_BOUND;
    let out = record(&mut conn, &eid, &[row(next, 40)], Some(3));
    assert_eq!(out.outcomes, vec![Recorded::Held]);
    assert_eq!(out.evicted, 3 * 1024, "rows announced below 3 dropped");
    let count = |conn: &rusqlite::Connection| {
        conn.query_row("SELECT COUNT(*) FROM validated", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    // Back at the bound with nothing below 3: no more pre-verifications.
    let refill: Vec<VerifiedIn> = (next + 1..next + 3 * 1024).map(|i| row(i, 40)).collect();
    record(&mut conn, &eid, &refill, Some(3));
    assert_eq!(count(&conn), VERIFIED_SET_BOUND as i64);
    let out = record(&mut conn, &eid, &[row(next + 5000, 40)], Some(3));
    assert_eq!(out.outcomes, vec![Recorded::OverBound]);
    assert_eq!(
        count(&conn),
        VERIFIED_SET_BOUND as i64,
        "it never evicts a live row"
    );
}

/// AC13, end to end: a warden at the bound reports an announced body `Unavailable`, then
/// records it once an announcement's `first_seq` passes the rows it holds.
#[tokio::test]
async fn an_announced_body_over_the_bound_is_reported_unavailable() {
    let mut h = Harness::new("vs_bound_report", election(&[0, 1, 2], 2, 2, 1, 3, 158));
    h.ready().await;
    {
        let mut db = h.db();
        let tx = db.transaction().unwrap();
        for i in 0..VERIFIED_SET_BOUND {
            let d = tagged(i, 0xEE);
            tx.execute(
                "INSERT INTO validated (election_id, pkg_digest, voter_id, cast_at, seq, ann_seq)
                 VALUES (?1, ?2, ?2, 0, 1, 10)",
                rusqlite::params![h.e.eid().as_slice(), d.as_slice()],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let a = h.ballot(0, &[1]);
    pre_verify(&h, 5, &[h.e.envelope(&a)]).await;
    assert_eq!(
        reported(&h.hub).1,
        vec![(h.digest(&a), ErrorCode::Unavailable)]
    );
    assert_eq!(rows_of(&h, &a), 0);
    pre_verify(&h, 11, &[h.e.envelope(&a)]).await;
    let (v, _) = wait_reported(&h.hub, 2).await;
    assert_eq!(v, vec![h.digest(&a)]);
    assert_eq!(rows_of(&h, &a), 1);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM validated"),
        1,
        "rows below 11 dropped"
    );
}

/// AC13: bodies fetched for an offer are recorded over the bound, at most `MAX_BATCH_PACKAGES`.
#[test]
fn offer_fetches_are_recorded_over_the_bound() {
    let dir = tmpdir("vs_bound_offer");
    let eid = [0x63; 32];
    let mut conn = store_with_election(&dir, eid);
    let fill: Vec<VerifiedIn> = (0..VERIFIED_SET_BOUND)
        .map(|i| verified_row(i, tagged(i, 0x33), Some(0), 8))
        .collect();
    for c in fill.chunks(4096) {
        record(&mut conn, &eid, c, Some(0));
    }
    let pre = verified_row(VERIFIED_SET_BOUND, [1; 32], Some(0), 8);
    let urgent: Vec<VerifiedIn> = (1..=16)
        .map(|i| verified_row(VERIFIED_SET_BOUND + i, tagged(i, 0x44), None, 8))
        .collect();
    assert_eq!(
        record(&mut conn, &eid, std::slice::from_ref(&pre), Some(0)).outcomes,
        vec![Recorded::OverBound]
    );
    let out = record(&mut conn, &eid, &urgent, Some(0));
    assert_eq!(out.outcomes, vec![Recorded::Held; 16]);
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM validated", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, VERIFIED_SET_BOUND as i64 + 16);
    // At most MAX_BATCH_PACKAGES over it.
    let max = u64::from(wardens_protocol::wire::MAX_BATCH_PACKAGES);
    let more: Vec<VerifiedIn> = (17..=max + 1)
        .map(|i| verified_row(VERIFIED_SET_BOUND + i, tagged(i, 0x44), None, 8))
        .collect();
    let out = record(&mut conn, &eid, &more, Some(0));
    assert_eq!(out.outcomes.last(), Some(&Recorded::OverBound));
    assert!(
        out.outcomes[..out.outcomes.len() - 1]
            .iter()
            .all(|o| *o == Recorded::Held)
    );
}

fn db_size(dir: &std::path::Path) -> u64 {
    ["warden.db", "warden.db-wal"]
        .iter()
        .filter_map(|f| std::fs::metadata(dir.join(f)).ok())
        .map(|m| m.len())
        .sum()
}

/// AC13: announcements past the bound do not grow `warden.db` (with its WAL) beyond the
/// bound's rows of packages.
#[test]
fn the_db_grows_by_at_most_the_bound() {
    const LEN: usize = 1024;
    let dir = tmpdir("vs_bound_size");
    let eid = [0x64; 32];
    let mut conn = store_with_election(&dir, eid);
    let before = db_size(&dir);
    let mut held = 0;
    for chunk in (0..2 * VERIFIED_SET_BOUND).collect::<Vec<_>>().chunks(1024) {
        let rows: Vec<VerifiedIn> = (chunk.iter())
            .map(|i| verified_row(*i, tagged(*i, 0x55), Some(1), LEN))
            .collect();
        let out = record(&mut conn, &eid, &rows, Some(0));
        held += out
            .outcomes
            .iter()
            .filter(|o| **o == Recorded::Held)
            .count();
    }
    assert_eq!(held as u64, VERIFIED_SET_BOUND);
    let grown = db_size(&dir) - before;
    // Per row: the package plus its digests, indexes and B-tree slack; plus the WAL's slack.
    // Without the bound twice the rows would land, about 140 MB.
    let bound = VERIFIED_SET_BOUND * (LEN as u64 + 1024) + (16 << 20);
    assert!(grown <= bound, "grew {grown} bytes, bound {bound}");
}

/// Catch-up takes each body of a logged batch from the set when it holds it, stores its
/// address with the package, and the batch's rows leave the set.
#[tokio::test]
async fn catch_up_reuses_verified_rows_and_stores_body_hash() {
    let mut h = Harness::new("vs_catch_up", election(&[0, 1, 2], 2, 2, 1, 3, 159));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[1])];
    pre_verify(&h, 0, &h.e.envelopes(&batch)).await;
    h.hub.with(|s| s.body_calls.clear());
    h.commit_by_catch_up(batch.clone()).await;
    assert!(body_calls(&h.hub).is_empty(), "no body read");
    let stored: Vec<Vec<u8>> = h
        .db()
        .prepare("SELECT body_hash FROM packages ORDER BY position")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let want: Vec<Vec<u8>> = batch.iter().map(|p| h.body_hash_of(p).to_vec()).collect();
    assert_eq!(stored, want);
    assert_eq!(h.count("SELECT COUNT(*) FROM validated"), 0);
}

/// A commit moves its packages out of the set onto the same bodies, and a body goes with the
/// last row referencing it.
#[tokio::test]
async fn commit_moves_rows_out_and_frees_bodies() {
    let mut h = Harness::new("vs_commit_moves", election(&[0, 1, 2], 2, 2, 1, 3, 160));
    h.ready().await;
    let (a, b, c) = (h.ballot(0, &[1]), h.ballot(1, &[1]), h.ballot(2, &[1]));
    pre_verify(&h, 0, &h.e.envelopes(&[a.clone(), b.clone(), c.clone()])).await;
    assert_eq!(h.count("SELECT COUNT(*) FROM package_bodies"), 3);
    h.commit(vec![a, b]).await;
    assert_eq!(h.count("SELECT COUNT(*) FROM validated"), 1);
    assert_eq!(rows_of(&h, &c), 1);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM package_bodies"),
        3,
        "the packages took the set's bodies"
    );
    let r = h
        .node
        .handle_push(HubToWarden::QuarantineResolved {
            election_id: h.e.eid(),
            digests: vec![h.digest(&c)],
        })
        .await;
    assert_eq!(r, Some(WardenToHub::Ok));
    assert_eq!(h.count("SELECT COUNT(*) FROM validated"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM package_bodies"), 2);
}

/// AC4: an offer of the stored batch (pending or committed) naming other bodies is `Conflict`,
/// and no stored ack goes back.
#[tokio::test]
async fn a_re_offer_with_other_body_hashes_is_conflict_and_no_ack_is_resent() {
    let mut h = Harness::new("vs_conflict", election(&[0, 1, 2], 2, 2, 1, 3, 161));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[1])];
    let offer = h.offer(0, h.head, &batch);
    let first = h.node.handle_push(offer.clone()).await;
    assert!(acked(&first), "{first:?}");
    let other = edit(offer.clone(), |hashes, _| hashes[1] = [7; 32]);
    let (code, detail) = refusal(h.node.handle_push(other.clone()).await);
    assert_eq!(code, ErrorCode::Conflict, "pending: {detail}");
    assert_eq!(
        h.node.handle_push(offer).await,
        first,
        "the stored offer still"
    );
    h.commit(batch).await;
    let (code, detail) = refusal(h.node.handle_push(other).await);
    assert_eq!(code, ErrorCode::Conflict, "committed: {detail}");
}

/// A new session (the hub may have restarted and lost its marks): announced bodies held in the
/// set are reported again at once, in one `EnvelopesChecked`, and not read again.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn a_new_session_reports_the_verified_window_without_fetching() {
    let mut h = Harness::new("vs_reconnect", election(&[0, 1, 2], 2, 2, 1, 4, 191));
    h.ready().await;
    let packages = [h.ballot(0, &[1]), h.ballot(1, &[1]), h.ballot(2, &[1])];
    let envs = h.e.envelopes(&packages);
    pre_verify(&h, 1, &envs).await;
    assert_eq!(body_calls(&h.hub).len(), 3);
    h.hub.with(|s| {
        s.body_calls.clear();
        s.sent.clear();
    });
    h.node.new_session([7; 32]);
    let push = h.hub.announce(h.e.eid(), 1, &envs);
    assert_eq!(h.node.handle_push(push).await, None);
    let (v, f) = wait_reported(&h.hub, 3).await;
    let want: Vec<Digest> = packages.iter().map(|p| h.digest(p)).collect();
    assert_eq!((v, f), (want, vec![]));
    assert_eq!(h.hub.checked().len(), 1, "one EnvelopesChecked");
    assert!(body_calls(&h.hub).is_empty(), "no body read again");
}

/// AC13: over the bound, a row of an earlier announcement still in the hub's queue (its `seq`
/// at or past the latest `first_seq`) is kept, and the new body is reported `Unavailable`.
#[tokio::test]
async fn over_the_bound_a_live_row_of_an_earlier_announcement_stays() {
    let mut h = Harness::new("vs_bound_live", election(&[0, 1, 2], 2, 2, 1, 3, 192));
    h.ready().await;
    {
        let mut db = h.db();
        let tx = db.transaction().unwrap();
        for i in 0..VERIFIED_SET_BOUND - 1 {
            let d = tagged(i, 0xED);
            tx.execute(
                "INSERT INTO validated (election_id, pkg_digest, voter_id, cast_at, seq, ann_seq)
                 VALUES (?1, ?2, ?2, 0, 1, 100)",
                rusqlite::params![h.e.eid().as_slice(), d.as_slice()],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let announce = |h: &Harness, first_seq: u64, pkg: &[u8], seq: u64| {
        let mut push = h.hub.announce(h.e.eid(), first_seq, &[h.e.envelope(pkg)]);
        if let HubToWarden::EnvelopesAvailable { items, .. } = &mut push {
            items[0].3 = seq;
        }
        push
    };
    let x = h.ballot(0, &[1]);
    assert_eq!(h.node.handle_push(announce(&h, 50, &x, 60)).await, None);
    assert_eq!(wait_reported(&h.hub, 1).await.0, vec![h.digest(&x)]);
    let y = h.ballot(1, &[1]);
    assert_eq!(h.node.handle_push(announce(&h, 55, &y, 70)).await, None);
    let (_, f) = wait_reported(&h.hub, 2).await;
    assert_eq!(f, vec![(h.digest(&y), ErrorCode::Unavailable)]);
    assert_eq!(rows_of(&h, &x), 1, "a row still queued at the hub is kept");
}
