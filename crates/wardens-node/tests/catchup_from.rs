//! Catch-up from the local log (SPEC.md "Custody"): the warden asks for the log entries after
//! its own (`GET /log?from=`), commits a batch it holds pending from its own bytes under the
//! verified entry, downloads only the batches it lacks, accepts a whole log from a hub that
//! ignores `from`, and refuses a suffix that does not start at its local head.
mod common;

use common::*;
use wardens_node::reconcile::{CatchUpOutcome, LiveHint};
use wardens_protocol::wire::WardenToHub;

fn committed(h: &Harness) -> i64 {
    h.count("SELECT COUNT(*) FROM batches WHERE committed = 1")
}

/// Batch 0 committed through the push path, batch 1 acked and pending at the node, then
/// committed by the hub without the push reaching the node.
async fn one_behind_with_pending(name: &str, seed: u64) -> Harness {
    let mut h = Harness::new(name, election(&[0, 1, 2], 2, 2, 1, 6, seed));
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    let batch = vec![h.ballot(1, &[1])];
    let reply = h.node.handle_push(h.offer(1, h.head, &batch)).await;
    let Some(WardenToHub::CustodyAck(ack)) = reply else {
        panic!("expected an ack, got {reply:?}");
    };
    h.hub_commit(batch, vec![ack], &[2]);
    h.hub.with(|s| {
        s.log_from.clear();
        s.batch_calls.clear();
    });
    h
}

#[tokio::test]
async fn a_lost_push_is_committed_from_the_pending_bytes_without_a_batch_download() {
    let h = one_behind_with_pending("from_pending", 110).await;
    assert_eq!(committed(&h), 1);
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(committed(&h), 2);
    assert_eq!(h.hub.with(|s| s.log_from.clone()), vec![1]);
    assert!(h.hub.with(|s| s.batch_calls.is_empty()), "no GET /batches");
    assert!(
        h.hub.with(|s| s.cts_calls.is_empty()),
        "own ciphertexts are local"
    );
}

#[tokio::test]
async fn a_synced_session_waits_one_tick_for_the_push_then_fetches_the_entry() {
    let h = one_behind_with_pending("from_two_ticks", 111).await;
    let eid = h.e.eid();
    let synced = LiveHint {
        synced: true,
        queued: 0,
    };
    let (_, o) = h.node.reconcile_hinted(&eid, Some(synced)).await;
    assert_eq!(o, CatchUpOutcome::DeferredLag);
    assert!(h.hub.with(|s| s.log_from.is_empty()));
    // The session forgets `synced` after a deferral: the next tick catches up.
    let next = LiveHint {
        synced: false,
        queued: 0,
    };
    let (_, o) = h.node.reconcile_hinted(&eid, Some(next)).await;
    assert_eq!(o, CatchUpOutcome::Synced);
    assert_eq!(committed(&h), 2);
    assert!(h.hub.with(|s| s.batch_calls.is_empty()));
}

#[tokio::test]
async fn a_gap_of_k_batches_fetches_k_entries_and_k_batches() {
    let mut h = Harness::new("from_gap", election(&[0, 1, 2], 2, 2, 1, 6, 112));
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    for v in 1..4 {
        let b = h.ballot(v, &[1]);
        h.hub_commit(vec![b], vec![], &[2, 3]);
    }
    h.hub.with(|s| s.batch_calls.clear());
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(committed(&h), 4);
    assert_eq!(h.hub.with(|s| s.log_from.clone()), vec![1]);
    assert_eq!(h.hub.with(|s| s.batch_calls.clone()), vec![1, 2, 3]);
}

#[tokio::test]
async fn a_hub_that_ignores_from_still_syncs_and_its_prefix_is_compared() {
    let mut h = one_behind_with_pending("from_ignored", 113).await;
    h.hub.with(|s| s.ignore_from = true);
    let b = h.ballot(2, &[1]);
    h.hub_commit(vec![b], vec![], &[2, 3]);
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(committed(&h), 3);
    assert_eq!(h.hub.with(|s| s.batch_calls.clone()), vec![2]);
    // A whole log whose prefix is not the local log is refused.
    let b = h.ballot(3, &[1]);
    h.hub_commit(vec![b], vec![], &[2, 3]);
    h.hub.with(|s| s.log[0].log_head = [7; 32]);
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(committed(&h), 3, "diverging prefix: nothing stored");
}

#[tokio::test]
async fn a_pending_batch_with_another_d_b_is_replaced_by_a_one_batch_catch_up() {
    let mut h = Harness::new("from_replaced", election(&[0, 1, 2], 2, 2, 1, 6, 114));
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    let offered = vec![h.ballot(1, &[1])];
    let reply = h.node.handle_push(h.offer(1, h.head, &offered)).await;
    assert!(
        matches!(reply, Some(WardenToHub::CustodyAck(_))),
        "{reply:?}"
    );
    // The hub commits another batch at position 1 with other wardens' acks.
    let other = vec![h.ballot(2, &[1])];
    let entry = h.hub_commit(other, vec![], &[2, 3]);
    h.hub.with(|s| s.batch_calls.clear());
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(h.hub.with(|s| s.batch_calls.clone()), vec![1]);
    let d_b: Vec<u8> = h
        .db()
        .query_row(
            "SELECT d_b FROM batches WHERE batch_no = 1 AND committed = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(d_b, entry.d_b.to_vec());
}

#[tokio::test]
async fn a_suffix_that_does_not_start_at_the_local_head_is_refused() {
    let mut h = Harness::new("from_bad_suffix", election(&[0, 1, 2], 2, 2, 1, 6, 115));
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    for v in 1..3 {
        let b = h.ballot(v, &[1]);
        h.hub_commit(vec![b], vec![], &[2, 3]);
    }
    // The hub drops entry 1: the answer to `from=1` starts at batch 2.
    h.hub.with(|s| {
        s.log.remove(1);
    });
    assert!(h.node.reconcile_all().await.is_empty());
    assert_eq!(committed(&h), 1);
    assert!(h.hub.with(|s| s.batch_calls.is_empty()));
}

/// Protocol 13 catch-up: the batch response carries no proofs; each body is read from the hub
/// by the address the batch names, checked, and that address stored with its package.
#[tokio::test]
async fn catch_up_fetches_bodies_and_stores_body_hash() {
    let mut h = Harness::new("from_bodies", election(&[0, 1, 2], 2, 2, 1, 6, 115));
    h.ready().await;
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[2])];
    h.commit_by_catch_up(batch.clone()).await;
    assert_eq!(committed(&h), 1);
    let want: Vec<_> = batch.iter().map(|p| h.body_hash_of(p)).collect();
    let asked: Vec<_> = h
        .hub
        .with(|s| s.body_calls.iter().map(|(b, _)| *b).collect());
    assert_eq!(asked, want, "each body once, in position order");
    let stored: Vec<Vec<u8>> = h
        .db()
        .prepare("SELECT body_hash FROM packages ORDER BY position")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(stored, want.iter().map(|b| b.to_vec()).collect::<Vec<_>>());

    // A body the hub no longer has: nothing of its batch is stored, and the next poll retries.
    let next = vec![h.ballot(2, &[1])];
    h.commit_by_catch_up(next.clone()).await;
    assert_eq!(committed(&h), 2);
    let later = vec![h.ballot(3, &[1])];
    let gone = {
        let n = h.committed.len() as u32;
        let entry = h.hub_commit(later.clone(), vec![], &[2, 3]);
        let hash = h.body_hash_of(&later[0]);
        h.hub.with(|s| {
            let gone = wardens_node::hub_api::BodyAnswer::NotFound;
            s.body_answers.insert(hash, gone)
        });
        (n, entry)
    };
    let _ = h
        .node
        .handle_push(wardens_protocol::wire::HubToWarden::BatchCommitted {
            election_id: h.e.eid(),
            batch_no: gone.0,
            d_b: gone.1.d_b,
            log_head: gone.1.log_head,
        })
        .await;
    assert_eq!(committed(&h), 2, "not stored without its body");
}
