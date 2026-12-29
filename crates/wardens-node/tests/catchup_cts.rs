//! Catch-up of this warden's own ciphertexts over its authenticated session (SPEC.md
//! "Custody"): a batch is stored only with a bound `ct_i` of each of its packages; a wrong,
//! missing or foreign answer is a hub fault that stores nothing and blames no voter; a lost
//! session is retried; and missing rows are repaired while the public log is in sync, also
//! after the close.
mod common;

use common::*;
use wardens_node::hub_api::FetchedCts;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub};

/// The hub announces batch `n` (just added to its log) without having offered it to the node.
async fn announce(h: &Harness, n: u32) -> Option<WardenToHub> {
    let entry = h.hub.with(|s| s.log[n as usize].clone());
    h.node
        .handle_push(HubToWarden::BatchCommitted {
            election_id: h.e.eid(),
            batch_no: n,
            d_b: entry.d_b,
            log_head: entry.log_head,
        })
        .await
}

fn nothing_stored(h: &Harness, what: &str) {
    for table in ["batches", "packages", "own_cts", "complaints", "quarantine"] {
        let n = h.count(&format!("SELECT COUNT(*) FROM {table}"));
        assert_eq!(n, 0, "{what}: {table}");
    }
}

#[tokio::test]
async fn caught_up_batches_get_their_own_ciphertexts_over_the_session() {
    let mut h = Harness::new("cts_catchup", election(&[0, 1, 2], 2, 2, 1, 3, 80));
    h.ready().await;
    let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0])];
    h.commit_by_catch_up(packages.clone()).await;
    h.node.idle().await;
    assert_eq!(h.hub.with(|s| s.cts_calls.clone()), vec![0]);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'ok'"),
        2
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 2);
}

/// An edit of the hub's answer to a fetch.
type Edit = fn(&mut FetchedCts);

/// The edits of a hub that withholds or alters this warden's catch-up ciphertexts.
fn bad_answers() -> Vec<(&'static str, Edit)> {
    vec![
        ("one dropped", |f| {
            f.cts.pop();
        }),
        ("one flipped", |f| f.cts[0].1[7] ^= 1),
        ("one short", |f| {
            f.cts[1].1.pop();
        }),
        ("all withheld", |f| f.cts.clear()),
        ("another index", |f| f.index += 1),
        ("another batch", |f| f.batch_no += 1),
        ("another election", |f| f.election_id[0] ^= 1),
        ("another package digest", |f| f.cts[0].0[0] ^= 1),
        ("swapped", |f| f.cts.swap(0, 1)),
    ]
}

#[tokio::test]
async fn a_wrong_or_withheld_catch_up_ciphertext_stores_nothing_and_blames_no_one() {
    let mut h = Harness::new("cts_hub_fault", election(&[0, 1, 2], 2, 2, 1, 3, 81));
    h.ready().await;
    let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0])];
    h.hub_commit(packages, vec![], &[2, 3]);
    for (what, edit) in bad_answers() {
        h.hub.with(|s| s.cts_edit = Some(edit));
        let r = announce(&h, 0).await;
        assert!(
            matches!(r, Some(WardenToHub::Error { .. })),
            "{what}: {r:?}"
        );
        h.node.idle().await;
        nothing_stored(&h, what);
    }
    // The next poll after the hub mends its answer stores the batch.
    h.hub.with(|s| s.cts_edit = None);
    assert_eq!(announce(&h, 0).await, Some(WardenToHub::Ok));
    h.node.idle().await;
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'ok'"),
        2
    );
}

/// Kill test of the one above: with the count and hash checks off, a flipped catch-up
/// ciphertext is stored and its package marked `bad_transport` and queued for a complaint, as if
/// its voter were at fault.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn without_the_checks_a_flipped_catch_up_ciphertext_blames_its_voter() {
    let mut h = Harness::new("cts_hub_fault_kill", election(&[0, 1, 2], 2, 2, 1, 3, 82));
    let hooks = wardens_node::hooks::NodeHooks {
        skip_ct_check: true,
        ..Default::default()
    };
    h.node = open_node(&h.dir, &h.hub, &h.e).with_hooks(hooks);
    h.ready().await;
    let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0])];
    let flipped = h.digest(&packages[0]);
    h.hub_commit(packages, vec![], &[2, 3]);
    h.hub.with(|s| s.cts_edit = Some(bad_answers()[1].1));
    assert_eq!(announce(&h, 0).await, Some(WardenToHub::Ok));
    h.node.idle().await;
    let blamed: Vec<u8> = h
        .db()
        .query_row(
            "SELECT pkg_digest FROM packages WHERE status = 'bad_transport'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(blamed, flipped.to_vec());
    assert_eq!(h.count("SELECT COUNT(*) FROM complaints"), 1);
}

#[tokio::test]
async fn a_lost_session_during_the_fetch_is_retried() {
    let mut h = Harness::new("cts_retry", election(&[0, 1, 2], 2, 2, 1, 3, 83));
    h.ready().await;
    let packages = vec![h.ballot(0, &[1])];
    h.hub_commit(packages, vec![], &[2, 3]);
    // Three losses in a row outlast one catch-up's tries; the next poll gets it.
    h.hub.with(|s| s.cts_lost = 3);
    assert!(matches!(
        announce(&h, 0).await,
        Some(WardenToHub::Error { .. })
    ));
    nothing_stored(&h, "lost three times");
    h.hub.with(|s| s.cts_lost = 2);
    assert_eq!(announce(&h, 0).await, Some(WardenToHub::Ok));
    assert_eq!(h.hub.with(|s| s.cts_calls.len()), 6);
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 1);
}

#[tokio::test]
async fn recovery_repairs_missing_own_ciphertexts_with_the_log_in_sync() {
    let mut h = Harness::new("cts_repair", election(&[0, 1, 2], 2, 2, 1, 3, 84));
    h.ready().await;
    let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0])];
    h.commit_by_catch_up(packages).await;
    h.node.idle().await;
    h.db()
        .execute("DELETE FROM own_cts WHERE position = 1", [])
        .unwrap();
    h.db()
        .execute("UPDATE packages SET status = NULL WHERE position = 1", [])
        .unwrap();
    // The public log is in sync: only the missing row is fetched again, and it opens.
    h.node.reconcile_all().await;
    h.node.idle().await;
    assert_eq!(h.hub.with(|s| s.cts_calls.clone()), vec![0, 0]);
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 2);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'ok'"),
        2
    );
}

/// Two packages committed by catch-up, one own ciphertext lost before the close, the freeze
/// request refused (no ack); the hub froze and certified without the node and is in
/// `Tallying`.
async fn tallying_without_one_own_ct(h: &mut Harness) {
    h.ready().await;
    let packages = vec![h.ballot(0, &[1]), h.ballot(1, &[0])];
    h.commit_by_catch_up(packages).await;
    h.node.idle().await;
    h.db()
        .execute("DELETE FROM own_cts WHERE position = 1", [])
        .unwrap();
    let (own, proofs) = h.tally_start_ready().await;
    assert_eq!(own.digests().count(), 0);
    h.store_complaints(&own, &proofs);
    let req = h.freeze_request(vec![own, h.sim_ready(2, &[]), h.sim_ready(3, &[])]);
    let push = HubToWarden::FreezeRequest {
        request: req.clone(),
    };
    let r = h.node.handle_push(push).await;
    let cert = h.certificate(&req.freeze(), &[1, 2, 3]);
    h.hub.with(|s| {
        s.freeze_request = Some(req);
        s.certificate = Some(cert);
        s.info.as_mut().unwrap().state = ElectionState::Tallying;
    });
    assert!(
        matches!(
            r,
            Some(WardenToHub::Error {
                code: ErrorCode::InvalidState,
                ..
            })
        ),
        "{r:?}"
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
}

#[tokio::test]
async fn recovery_repairs_missing_own_ciphertexts_after_the_close() {
    let mut h = Harness::new("cts_repair_closed", election(&[0, 1, 2], 2, 2, 1, 3, 86));
    tallying_without_one_own_ct(&mut h).await;
    // The log matches the manifest, so only the repair fetches; the tally then publishes.
    let out = h.node.reconcile_all().await;
    assert_eq!(h.hub.with(|s| s.cts_calls.clone()), vec![0, 0]);
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 2);
    assert!(
        out.iter()
            .any(|m| matches!(m, WardenToHub::PartialResult(_))),
        "{out:?}"
    );
    let kind: String = h
        .db()
        .query_row("SELECT kind FROM tally_output", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kind, "partial");
}

/// Kill test of the one above: a hub that no longer serves the ciphertext (`NotFound`) leaves
/// the row missing, so the publication there comes from the repair; the refusal stays.
#[tokio::test]
async fn without_the_repair_the_tally_stays_refused_after_the_close() {
    let mut h = Harness::new(
        "cts_repair_closed_kill",
        election(&[0, 1, 2], 2, 2, 1, 3, 87),
    );
    tallying_without_one_own_ct(&mut h).await;
    // The hub then answers the fetch with `NotFound`.
    h.hub.with(|s| s.full.clear());
    let out = h.node.reconcile_all().await;
    assert_eq!(h.hub.with(|s| s.cts_calls.clone()), vec![0, 0]);
    assert_eq!(h.count("SELECT COUNT(*) FROM own_cts"), 1);
    assert!(
        !out.iter()
            .any(|m| matches!(m, WardenToHub::PartialResult(_) | WardenToHub::Abstain(_))),
        "{out:?}"
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
}

#[tokio::test]
async fn a_terminal_election_fetches_no_ciphertexts() {
    let mut h = Harness::new("cts_terminal", election(&[0, 1, 2], 2, 2, 1, 3, 85));
    h.ready().await;
    let packages = vec![h.ballot(0, &[1])];
    h.hub_commit(packages, vec![], &[2, 3]);
    h.hub
        .with(|s| s.info.as_mut().unwrap().state = ElectionState::Finished);
    let _ = announce(&h, 0).await;
    assert!(h.hub.with(|s| s.cts_calls.is_empty()));
    nothing_stored(&h, "terminal");
}

/// A destroyed election, or one past its hard expiry before the destruction is recorded, fetches
/// no ciphertext on a `BatchCommitted` while the hub is still live, and stores none.
#[tokio::test]
async fn a_destroyed_or_expired_election_fetches_no_ciphertexts() {
    for (name, destroy) in [("cts_destroyed", true), ("cts_expired", false)] {
        let mut h = Harness::new(name, election(&[0, 1, 2], 2, 2, 1, 3, 86));
        h.ready().await;
        let b = h.ballot(0, &[1]);
        h.commit(vec![b]).await;
        h.node.idle().await;
        h.db()
            .execute("UPDATE elections SET end_time = ?1", [expired_end(10)])
            .unwrap();
        if destroy {
            assert_eq!(h.node.expire_due().unwrap(), vec![h.e.eid()]);
        }
        let b = h.ballot(1, &[0]);
        h.hub_commit(vec![b], vec![], &[2, 3]);
        let _ = announce(&h, 1).await;
        assert!(h.hub.with(|s| s.cts_calls.is_empty()), "{name}");
        // Only batch 0's row, from its offer, before the destruction.
        let own = h.count("SELECT COUNT(*) FROM own_cts");
        assert_eq!(own, if destroy { 0 } else { 1 }, "{name}");
        assert_eq!(h.count("SELECT COUNT(*) FROM quarantine_cts"), 0, "{name}");
    }
}
