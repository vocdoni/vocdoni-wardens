//! A warden's own ciphertexts (SPEC.md "Custody"): every offer carries this warden's `ct_i` of
//! each package, checked before any other work on it; only those are stored, beside the public
//! form; and one that is missing is never `bad_transport`.
mod common;

use common::*;
use wardens_protocol::package::PackageLayout;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub};

fn err_code(r: Option<WardenToHub>) -> ErrorCode {
    match r {
        Some(WardenToHub::Error { code, .. }) => code,
        other => panic!("expected an Error reply, got {other:?}"),
    }
}

/// `offer` with its own ciphertexts edited by `edit`.
fn edit_cts(offer: HubToWarden, edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> HubToWarden {
    let HubToWarden::CustodyOffer {
        election_id,
        batch_no,
        prev_head,
        d_b,
        digests,
        body_hashes,
        mut cts,
    } = offer
    else {
        unreachable!()
    };
    edit(&mut cts);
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

/// The edits of a hub that sends this warden a wrong, missing, extra or short `ct_i`, or another
/// warden's, while the public form is left alone.
fn bad_edits(h: &Harness, packages: &[Vec<u8>]) -> Vec<(&'static str, Vec<Vec<u8>>)> {
    let own = own_cts(&h.e.params, h.e.my_index(), packages);
    let mut flipped = own.clone();
    flipped[0][3] ^= 1;
    let mut short = own.clone();
    short[1].pop();
    let mut extra = own.clone();
    extra.push(own[0].clone());
    let other = own_cts(&h.e.params, h.e.my_index() + 1, packages);
    vec![
        ("flipped", flipped),
        ("missing", own[..1].to_vec()),
        ("extra", extra),
        ("short", short),
        ("another warden's", other),
        ("none", vec![]),
    ]
}

/// Nothing of the refused offer is anywhere: no batch, package, own ciphertext, quarantine,
/// complaint or `bad_transport`. Its bodies stay verified (`validated`): checked before the
/// ciphertexts, they stay in the set for the next offer (SPEC.md "Custody", rewritten from "no
/// timely validation").
fn assert_untouched(h: &Harness, what: &str, offered: i64) {
    for table in ["batches", "packages", "own_cts", "quarantine", "complaints"] {
        let n = h.count(&format!("SELECT COUNT(*) FROM {table}"));
        assert_eq!(n, 0, "{what}: {table}");
    }
    assert!(
        h.count("SELECT COUNT(*) FROM validated") <= offered,
        "{what}: only the offer's bodies are verified"
    );
}

#[tokio::test]
async fn an_offer_whose_own_ciphertexts_do_not_bind_is_refused_before_anything_else() {
    {
        let mut h = Harness::new("own_cts_refused", election(&[0, 1, 2], 2, 2, 1, 3, 70));
        h.ready().await;
        let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0])];
        for (what, cts) in bad_edits(&h, &packages) {
            let offer = edit_cts(h.offer(0, h.head, &packages), |c| *c = cts);
            let r = h.node.handle_push(offer).await;
            assert_eq!(err_code(r), ErrorCode::BadRequest, "{what}");
            h.node.idle().await;
            assert_untouched(&h, what, packages.len() as i64);
        }
        // The same offer with this warden's own ciphertexts is acked, and they are stored.
        let r = h.node.handle_push(h.offer(0, h.head, &packages)).await;
        assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
        assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 2);
    }
}

/// Kill test of the one above: with the check off, the flipped ciphertext is NACKed with a
/// complaint, so the refusal there comes from the binding check alone, and the hub's fault would
/// be pinned on the voter.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn without_the_ct_check_a_flipped_ciphertext_is_nacked() {
    let mut h = Harness::new("own_cts_kill", election(&[0, 1, 2], 2, 2, 1, 3, 71));
    let hooks = wardens_node::hooks::NodeHooks {
        skip_ct_check: true,
        ..Default::default()
    };
    h.node = open_node(&h.dir, &h.hub, &h.e).with_hooks(hooks);
    h.ready().await;
    let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0])];
    let cts = bad_edits(&h, &packages).remove(0).1;
    let offer = edit_cts(h.offer(0, h.head, &packages), |c| *c = cts);
    let r = h.node.handle_push(offer).await;
    assert!(matches!(r, Some(WardenToHub::CustodyNack(_))), "{r:?}");
    assert_eq!(
        h.count("SELECT COUNT(*) FROM complaints"),
        1,
        "the voter's package is blamed"
    );
}

/// A stored own ciphertext that no longer hashes to its `cd_i` is dropped for a repair, and its
/// package stays unopened: never `bad_transport`, and no Ready until the repair brings it back.
#[tokio::test]
async fn a_stored_ciphertext_that_no_longer_binds_is_dropped_not_blamed() {
    let mut h = Harness::new("own_cts_unbound", election(&[0, 1, 2], 2, 2, 1, 3, 75));
    h.ready().await;
    let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0])];
    let entry = h.hub_commit(packages.clone(), vec![], &[2, 3]);
    let mut rows: Vec<_> = packages.iter().map(|p| h.row(p)).collect();
    rows[0].own_ct[5] ^= 1;
    wardens_node::store::store_committed(&mut h.db(), &h.e.eid(), &entry, &rows, u32::MAX).unwrap();
    assert_eq!(err_code(close(&h).await), ErrorCode::InvalidState);
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 1);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status IS NULL"),
        1
    );
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'bad_transport'"),
        0
    );
    // The next poll repairs the row from the hub first; both packages then open.
    let out = h.node.reconcile_all().await;
    let [WardenToHub::Ready(ready)] = &out[..] else {
        panic!("expected one Ready, got {out:?}");
    };
    assert_eq!(ready.digests().count(), 0);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'ok'"),
        2
    );
}

/// At the tally, an own ciphertext of an `ok` package that stopped binding is dropped and the
/// tally refused, never an abstain; the repair then fetches it again and the aggregate follows.
#[tokio::test]
async fn an_own_ciphertext_that_stops_binding_at_the_tally_is_refetched_not_abstained() {
    let mut h = Harness::new(
        "own_cts_unbound_tally",
        election(&[0, 1, 2], 2, 2, 1, 3, 78),
    );
    h.ready().await;
    let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0])];
    h.commit_by_catch_up(packages).await;
    h.node.idle().await;
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'ok'"),
        2
    );
    let mut ct: Vec<u8> = h
        .db()
        .query_row("SELECT ct FROM own_cts WHERE position = 0", [], |r| {
            r.get(0)
        })
        .unwrap();
    ct[5] ^= 1;
    h.db()
        .execute("UPDATE own_cts SET ct = ?1 WHERE position = 0", [ct])
        .unwrap();
    let req = refused_freeze(&mut h).await;
    assert_eq!(
        h.count("SELECT COUNT(*) FROM tally_output"),
        0,
        "no abstain"
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 1, "dropped");
    // The next poll repairs the row and publishes the aggregate under the certificate.
    certified(&h, req);
    let out = h.node.reconcile_all().await;
    assert!(
        out.iter()
            .any(|m| matches!(m, WardenToHub::PartialResult(_))),
        "{out:?}"
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 2);
}

/// Every own ciphertext of a chunk that stopped binding is dropped on the first refused tally, so
/// one repair round fetches them all.
#[tokio::test]
async fn every_unbound_own_ciphertext_of_a_chunk_is_dropped_at_once() {
    let mut h = Harness::new("own_cts_unbound_all", election(&[0, 1, 2], 2, 2, 1, 4, 79));
    h.ready().await;
    let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0]), h.ballot(2, &[1])];
    h.commit_by_catch_up(packages).await;
    h.node.idle().await;
    for pos in [0, 2] {
        let mut ct: Vec<u8> = h
            .db()
            .query_row("SELECT ct FROM own_cts WHERE position = ?1", [pos], |r| {
                r.get(0)
            })
            .unwrap();
        ct[5] ^= 1;
        h.db()
            .execute(
                "UPDATE own_cts SET ct = ?1 WHERE position = ?2",
                rusqlite::params![ct, pos],
            )
            .unwrap();
    }
    let req = refused_freeze(&mut h).await;
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 1, "both dropped");
    certified(&h, req);
    let out = h.node.reconcile_all().await;
    assert!(
        out.iter()
            .any(|m| matches!(m, WardenToHub::PartialResult(_))),
        "{out:?}"
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 3);
}

/// The check holds on every shortcut: an exact retransmission of an acked offer, a re-offer
/// after a NACK whose packages hit the opening cache, and an offer of a committed batch.
#[tokio::test]
async fn retransmissions_and_cache_hits_check_the_ciphertexts_too() {
    let e = election(&[0, 1, 2], 2, 2, 1, 4, 72);
    let mut h = Harness::new("own_cts_shortcuts", e);
    h.node = open_node(&h.dir, &h.hub, &h.e);
    h.ready().await;
    let flip = |c: &mut Vec<Vec<u8>>| c[0][9] ^= 1;
    // A NACK leaves `a` in the opening cache; its re-offer alone must still bind.
    let (a, bad) = (h.ballot(0, &[1]), h.bad_ballot(1, &[1], 1));
    let r = h
        .node
        .handle_push(h.offer(0, h.head, &[a.clone(), bad]))
        .await;
    assert!(matches!(r, Some(WardenToHub::CustodyNack(_))), "{r:?}");
    let cached = edit_cts(h.offer(0, h.head, std::slice::from_ref(&a)), flip);
    assert_eq!(
        err_code(h.node.handle_push(cached).await),
        ErrorCode::BadRequest
    );
    let first = h
        .node
        .handle_push(h.offer(0, h.head, std::slice::from_ref(&a)))
        .await;
    assert!(
        matches!(first, Some(WardenToHub::CustodyAck(_))),
        "{first:?}"
    );
    // An exact retransmission re-sends the stored ack, a flipped one gets nothing.
    let again = h.offer(0, h.head, std::slice::from_ref(&a));
    assert_eq!(h.node.handle_push(again.clone()).await, first);
    assert_eq!(
        err_code(h.node.handle_push(edit_cts(again, flip)).await),
        ErrorCode::BadRequest
    );
    // Committed: the stored ack again, and still not for a flipped ciphertext.
    let entry = h.hub_commit(vec![a.clone()], vec![], &[2]);
    let r = h
        .node
        .handle_push(HubToWarden::BatchCommitted {
            election_id: h.e.eid(),
            batch_no: 0,
            d_b: entry.d_b,
            log_head: entry.log_head,
        })
        .await;
    assert_eq!(r, Some(WardenToHub::Ok));
    let late = h.offer(0, entry.prev_head, std::slice::from_ref(&a));
    assert_eq!(h.node.handle_push(late.clone()).await, first);
    assert_eq!(
        err_code(h.node.handle_push(edit_cts(late, flip)).await),
        ErrorCode::BadRequest
    );
}

/// A warden stores the public form and its own `ct_i` only: no other warden's ciphertext is
/// anywhere in its data directory.
#[tokio::test]
async fn only_the_public_form_and_the_own_ciphertext_are_stored() {
    let members = [0, 1, 2];
    let mut h = Harness::new("own_cts_stored", election(&members, 2, 2, 1, 3, 73));
    h.ready().await;
    let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0]), h.ballot(2, &[1])];
    h.commit(packages.clone()).await;
    h.node.idle().await;
    let layout = PackageLayout::new(&h.e.params);
    let lens: Vec<i64> = {
        let db = h.db();
        let mut stmt = db
            .prepare("SELECT length(bytes) FROM package_bodies")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(lens, vec![layout.public_len() as i64; 3]);
    let own = own_cts(&h.e.params, h.e.my_index(), &packages);
    let stored: Vec<Vec<u8>> = {
        let db = h.db();
        let mut stmt = db
            .prepare("SELECT ct FROM own_cts ORDER BY batch_no, position")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(stored, own);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'ok'"),
        3
    );
    for index in (1..=3u8).filter(|i| *i != h.e.my_index()) {
        for ct in own_cts(&h.e.params, index, &packages) {
            assert_absent(&h.dir, &ct, &format!("warden {index}'s ciphertext"));
        }
    }
}

/// The freeze over the node's Ready and the empty ones of wardens 2 and 3, refused by the node
/// (an own ciphertext of a counted package no longer binds); returns the request.
async fn refused_freeze(h: &mut Harness) -> wardens_protocol::freeze::FreezeRequest {
    let (own, proofs) = h.tally_start_ready().await;
    h.store_complaints(&own, &proofs);
    let req = h.freeze_request(vec![own, h.sim_ready(2, &[]), h.sim_ready(3, &[])]);
    let push = HubToWarden::FreezeRequest {
        request: req.clone(),
    };
    let (code, detail) = match h.node.handle_push(push).await {
        Some(WardenToHub::Error { code, detail }) => (code, detail),
        other => panic!("expected an error, got {other:?}"),
    };
    assert_eq!(code, ErrorCode::InvalidState, "{detail}");
    assert!(detail.contains("no longer binds"), "{detail}");
    req
}

/// The hub froze `req` without the node: it serves the request and a certificate of the whole
/// committee, and is tallying.
fn certified(h: &Harness, req: wardens_protocol::freeze::FreezeRequest) {
    let cert = h.certificate(&req.freeze(), &[1, 2, 3]);
    h.hub.with(|s| {
        s.freeze_request = Some(req);
        s.certificate = Some(cert);
        s.info.as_mut().unwrap().state = wardens_protocol::state::ElectionState::Tallying;
    });
}

/// The close of the fake hub's log, as `Harness::tally_start_ready` sends it, with the node's
/// reply.
async fn close(h: &Harness) -> Option<WardenToHub> {
    let m = h.manifest();
    h.hub.with(|s| {
        s.manifest = Some(m.clone());
        let info = s.info.as_mut().unwrap();
        info.state = wardens_protocol::state::ElectionState::Closing;
        info.close_sig = Some(h.e.close_sig.clone());
    });
    h.node.handle_push(h.close_push(m)).await
}

/// One batch of two packages committed without an opening, the own ciphertext of the second
/// gone and withheld by the hub, so no catch-up repair brings it back; returns the rows.
async fn committed_without_one_own_ct(h: &mut Harness) -> Vec<wardens_node::store::PackageRow> {
    h.ready().await;
    let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0])];
    let entry = h.hub_commit(packages.clone(), vec![], &[2, 3]);
    let rows: Vec<_> = packages.iter().map(|p| h.row(p)).collect();
    wardens_node::store::store_committed(&mut h.db(), &h.e.eid(), &entry, &rows, u32::MAX).unwrap();
    h.db()
        .execute("DELETE FROM own_cts WHERE position = 1", [])
        .unwrap();
    h.hub.with(|s| s.cts_edit = Some(|f| f.cts.clear()));
    rows
}

/// SPEC.md "Custody": the Ready is signed once, so a warden that lacks the own ciphertext of an
/// unopened package signs none; with the row back (as a repair puts it), the same close gets it.
#[tokio::test]
async fn a_missing_own_ciphertext_gets_no_ready() {
    let mut h = Harness::new("own_cts_no_report", election(&[0, 1, 2], 2, 2, 1, 3, 79));
    let rows = committed_without_one_own_ct(&mut h).await;
    let r = close(&h).await;
    assert_eq!(err_code(r), ErrorCode::InvalidState);
    assert_eq!(h.count("SELECT COUNT(*) FROM exclusion_report"), 0);
    h.db()
        .execute(
            "INSERT INTO own_cts (election_id, batch_no, position, ct) VALUES (?1, 0, 1, ?2)",
            rusqlite::params![h.e.eid().as_slice(), rows[1].own_ct],
        )
        .unwrap();
    let r = close(&h).await;
    let Some(WardenToHub::Ready(ready)) = r else {
        panic!("expected a Ready, got {r:?}");
    };
    assert_eq!(ready.digests().count(), 0, "both packages open");
    assert_eq!(h.count("SELECT COUNT(*) FROM exclusion_report"), 1);
}

/// A committed package whose own ciphertext is gone is left unopened, never `bad_transport` or
/// listed, and the tally refuses (no ack, no partial, no abstain) until the row is back.
#[tokio::test]
async fn a_missing_own_ciphertext_is_never_bad_transport_and_blocks_the_aggregate() {
    // Four members: the freeze quorum of 3 forms without the node's Ready.
    let mut h = Harness::new("own_cts_missing", election(&[0, 1, 2, 3], 2, 2, 1, 3, 74));
    let rows = committed_without_one_own_ct(&mut h).await;
    // No Ready either (a_missing_own_ciphertext_gets_no_ready): the freeze comes from the others.
    assert_eq!(err_code(close(&h).await), ErrorCode::InvalidState);
    assert_eq!(h.count("SELECT COUNT(*) FROM exclusion_report"), 0);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status IS NULL"),
        1
    );
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'bad_transport'"),
        0
    );
    let req = h.freeze_request(vec![
        h.sim_ready(2, &[]),
        h.sim_ready(3, &[]),
        h.sim_ready(4, &[]),
    ]);
    let freeze = HubToWarden::FreezeRequest {
        request: req.clone(),
    };
    let r = h.node.handle_push(freeze.clone()).await;
    assert_eq!(err_code(r), ErrorCode::InvalidState);
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
    // Back (as a repair puts it): the package opens and the partial covers both packages.
    h.hub.with(|s| s.cts_edit = None);
    h.db()
        .execute(
            "INSERT INTO own_cts (election_id, batch_no, position, ct) VALUES (?1, 0, 1, ?2)",
            rusqlite::params![h.e.eid().as_slice(), rows[1].own_ct],
        )
        .unwrap();
    let r = h.node.handle_push(freeze).await;
    assert!(matches!(r, Some(WardenToHub::FreezeAck(_))), "{r:?}");
    let certificate = h.certificate(&req.freeze(), &[1, 2, 3]);
    let r = (h.node)
        .handle_push(HubToWarden::FreezeCertificate { certificate })
        .await;
    assert!(matches!(r, Some(WardenToHub::PartialResult(_))), "{r:?}");
}

/// SPEC.md "Custody": a terminal notice before an authorized close deletes nothing; the seed
/// destruction after the close deletes the own ciphertexts with it.
#[tokio::test]
async fn own_ciphertexts_go_with_the_seed_and_only_after_an_authorized_close() {
    let mut h = Harness::new("own_cts_destroy", election(&[0, 1, 2], 2, 2, 1, 3, 76));
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    h.node.idle().await;
    let finished = HubToWarden::Finished {
        election_id: h.e.eid(),
    };
    let _ = h.node.handle_push(finished.clone()).await;
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 1, "no close yet");
    assert_eq!(h.count("SELECT secrets_destroyed FROM elections"), 0);
    close(&h).await;
    let _ = h.node.handle_push(finished).await;
    assert_eq!(h.count("SELECT secrets_destroyed FROM elections"), 1);
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 0);
}

/// The hard expiry at `end + MAX_TALLY_DEADLINE` deletes the own ciphertexts with the seed.
#[tokio::test]
async fn the_hard_expiry_deletes_the_own_ciphertexts() {
    let mut h = Harness::new("own_cts_expiry", election(&[0, 1, 2], 2, 2, 1, 3, 77));
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    h.node.idle().await;
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 1);
    h.db()
        .execute("UPDATE elections SET end_time = ?1", [expired_end(10)])
        .unwrap();
    assert_eq!(h.node.expire_due().unwrap(), vec![h.e.eid()]);
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 0);
}

/// A reader that keeps the WAL from truncating after the deletion does not hold up the seed
/// destruction (SPEC.md "Secrets and backups").
#[tokio::test]
async fn the_hard_expiry_destroys_the_seed_while_a_reader_holds_the_wal() {
    let mut h = Harness::new(
        "own_cts_expiry_reader",
        election(&[0, 1, 2], 2, 2, 1, 3, 78),
    );
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    h.node.idle().await;
    h.db()
        .execute("UPDATE elections SET end_time = ?1", [expired_end(10)])
        .unwrap();
    let seed = h.dir.join("secrets").join(format!(
        "{}.seed",
        wardens_protocol::wire::hex32(&h.e.eid())
    ));
    assert!(seed.exists());
    let reader = h.db();
    reader.execute_batch("BEGIN").unwrap();
    let held: i64 = reader
        .query_row("SELECT COUNT(*) FROM own_cts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(held, 1);
    assert_eq!(h.node.expire_due().unwrap(), vec![h.e.eid()]);
    assert!(!seed.exists(), "seed destroyed");
    drop(reader);
    assert_eq!(h.count("SELECT secrets_destroyed FROM elections"), 1);
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 0);
}
