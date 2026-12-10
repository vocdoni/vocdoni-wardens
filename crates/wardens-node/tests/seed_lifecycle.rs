//! Seed lifecycle at the warden (SPEC.md "Secret lifecycle", "Custody"): a live election whose
//! seed file is missing gets no ack, and past `end + MAX_TALLY_DEADLINE` no seed use starts and
//! the seed is destroyed by `expire_due`, whatever else the node is doing.
mod common;

use common::*;
use wardens_protocol::wire::{ErrorCode, WardenToHub, hex32};

fn seed_path(h: &Harness) -> std::path::PathBuf {
    h.dir
        .join("secrets")
        .join(format!("{}.seed", hex32(&h.e.eid())))
}

fn err(r: Option<WardenToHub>) -> (ErrorCode, String) {
    match r {
        Some(WardenToHub::Error { code, detail }) => (code, detail),
        other => panic!("expected an Error reply, got {other:?}"),
    }
}

#[tokio::test]
async fn a_missing_seed_refuses_custody_in_both_modes() {
    for (name, verified) in [
        ("missing_seed_plain", false),
        ("missing_seed_verified", true),
    ] {
        let e = if verified {
            verified_election(&[0, 1, 2], 2, 2, 1, 3, 71)
        } else {
            election(&[0, 1, 2], 2, 2, 1, 3, 72)
        };
        let mut h = Harness::new(name, e);
        if verified {
            h.node = open_verified_node(&h.dir, &h.hub, &h.e);
        }
        h.ready().await;
        std::fs::remove_file(seed_path(&h)).unwrap();
        let batch = vec![h.ballot(0, &[1])];
        let (code, detail) = err(h.node.handle_push(h.offer(0, h.head, &batch)).await);
        assert_eq!(code, ErrorCode::InvalidState, "{name}: {detail}");
        assert!(detail.contains("missing"), "{name}: {detail}");
        assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 0, "{name}");
        assert_eq!(h.count("SELECT COUNT(*) FROM packages"), 0, "{name}");
        assert_eq!(h.count("SELECT COUNT(*) FROM quarantine"), 0, "{name}");
    }
}

#[tokio::test]
async fn past_the_retention_deadline_no_seed_use_starts_and_expiry_destroys_it() {
    let mut h = Harness::new("seed_expired", election(&[0, 1, 2], 2, 2, 1, 3, 73));
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    h.node.idle().await;
    let eid = h.e.eid();
    // `end` 30 s past the retention deadline `end + MAX_TALLY_DEADLINE`.
    let end = expired_end(30);
    h.db()
        .execute("UPDATE elections SET end_time = ?1", [end])
        .unwrap();
    assert!(read_node_seed(&h.dir, &eid).is_some(), "not destroyed yet");
    let batch = vec![h.ballot(1, &[1])];
    let (code, detail) = err(h.node.handle_push(h.offer(1, h.head, &batch)).await);
    assert_eq!(code, ErrorCode::InvalidState, "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 1);

    let retention = wardens_protocol::params::MAX_TALLY_DEADLINE as i64;
    assert_eq!(
        h.node.next_expiry().unwrap(),
        Some((end + retention + 1) as u64)
    );
    assert_eq!(h.node.expire_due().unwrap(), vec![eid]);
    assert!(read_node_seed(&h.dir, &eid).is_none(), "seed destroyed");
    assert_eq!(
        h.count("SELECT secrets_destroyed FROM elections"),
        1,
        "recorded destroyed"
    );
    assert_eq!(h.node.next_expiry().unwrap(), None);
    assert!(h.node.expire_due().unwrap().is_empty(), "idempotent");
}

#[tokio::test]
async fn a_seed_file_left_by_an_interrupted_destruction_is_swept() {
    let mut h = Harness::new("seed_sweep", election(&[0, 1, 2], 2, 2, 1, 3, 74));
    h.ready().await;
    let eid = h.e.eid();
    // Destruction recorded, file still there (a crash between the two steps).
    h.db()
        .execute("UPDATE elections SET secrets_destroyed = 1", [])
        .unwrap();
    assert!(read_node_seed(&h.dir, &eid).is_some());
    let b = h.ballot(0, &[1]);
    let (code, _) = err(h.node.handle_push(h.offer(0, h.head, &[b])).await);
    assert_eq!(
        code,
        ErrorCode::InvalidState,
        "a destroyed election takes no offer"
    );
    assert!(h.node.expire_due().unwrap().is_empty());
    assert!(read_node_seed(&h.dir, &eid).is_none(), "file swept");
}
