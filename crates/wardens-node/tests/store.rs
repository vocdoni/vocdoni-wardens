//! D7.8 publish-once primitives. The first two tests are copied from the compiled plan check
//! (preflight F18); the third is preflight F9.
use std::path::PathBuf;

use rusqlite::params;
use wardens_node::store::*;
use wardens_protocol::tally::{ExclusionSet, FinalManifest};
use wardens_protocol::wire::{WardenToHub, decode};

fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("wardens-node")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn node_with_election(dir: &std::path::Path, eid: [u8; 32]) -> rusqlite::Connection {
    let conn = open(&dir.join("warden.db")).unwrap();
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, my_index, election_key, end_time, hub_state, created_at)
         VALUES (?1, x'00', x'00', 1, x'00', 0, 'closing', 0)",
        params![eid.as_slice()],
    ).unwrap();
    conn
}

#[test]
fn publish_once_signs_at_most_once_and_resends_identical_bytes() {
    let dir = tmpdir("publish_once");
    let eid = [1u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let mut calls = 0;
    let msg = |n: u8| WardenToHub::Error {
        code: wardens_protocol::wire::ErrorCode::Internal,
        detail: format!("{n}"),
    };
    let a = publish_once(&mut conn, &eid, OutputKind::Partial, || {
        calls += 1;
        Ok(msg(1))
    })
    .unwrap();
    let b = publish_once(&mut conn, &eid, OutputKind::Partial, || {
        calls += 1;
        Ok(msg(2))
    })
    .unwrap();
    assert_eq!(a, b);
    assert_eq!(calls, 1);
    drop(conn);
    let mut conn = open(&dir.join("warden.db")).unwrap();
    assert_eq!(stored_output(&conn, &eid).unwrap().unwrap(), a);
    assert!(
        conn.execute("UPDATE tally_output SET message = x'00'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM tally_output", []).is_err());
    let c = publish_once(&mut conn, &eid, OutputKind::Abstain, || {
        panic!("must not sign again")
    })
    .unwrap();
    assert_eq!(c, a);
    assert_eq!(decode::<WardenToHub>(&c).unwrap(), msg(1));
}

#[test]
fn binding_detects_conflicts_and_halts() {
    let dir = tmpdir("binding");
    let eid = [2u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let m = FinalManifest {
        election_id: eid,
        batch_count: 3,
        manifest_head: [9; 32],
    };
    assert_eq!(bind_manifest(&mut conn, &m).unwrap(), Binding::Fresh);
    assert_eq!(bind_manifest(&mut conn, &m).unwrap(), Binding::Same);
    let set = ExclusionSet::from_reports(eid, [9; 32], &[]);
    assert_eq!(bind_exclusion(&mut conn, &set).unwrap(), Binding::Fresh);
    assert_eq!(bind_exclusion(&mut conn, &set).unwrap(), Binding::Same);
    assert!(!is_halted(&conn, &eid).unwrap());
    let mut other = set.clone();
    other.excluded = vec![[1; 32]];
    other.exclusion_digest =
        wardens_protocol::tally::exclusion_digest(&eid, &[9; 32], &other.excluded);
    assert_eq!(
        bind_exclusion(&mut conn, &other).unwrap(),
        Binding::Conflict
    );
    assert!(is_halted(&conn, &eid).unwrap());
    assert!(matches!(
        publish_once(&mut conn, &eid, OutputKind::Partial, || panic!("halted")),
        Err(StoreError::Halted(_))
    ));
    let (_, digest, _) = bound_tally_inputs(&conn, &eid).unwrap().unwrap();
    assert_eq!(digest, set.exclusion_digest);
    let m2 = FinalManifest {
        election_id: eid,
        batch_count: 4,
        manifest_head: [9; 32],
    };
    assert_eq!(bind_manifest(&mut conn, &m2).unwrap(), Binding::Conflict);
}

#[test]
fn exclusion_set_before_manifest_is_refused_and_binds_nothing() {
    let dir = tmpdir("exclusion_before_manifest");
    let eid = [3u8; 32];
    let mut conn = node_with_election(&dir, eid);
    // S (head H1) arrives before any manifest: refused, nothing bound, not halted.
    let s = ExclusionSet::from_reports(eid, [1; 32], &[]);
    assert!(matches!(
        bind_exclusion(&mut conn, &s),
        Err(StoreError::ManifestNotBound(id)) if id == eid
    ));
    assert!(bound_tally_inputs(&conn, &eid).unwrap().is_none());
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM tally_exclusion", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 0);
    assert!(!is_halted(&conn, &eid).unwrap());
    // Manifest M (head H2) then binds fresh; the earlier S still conflicts with it and halts.
    let m = FinalManifest {
        election_id: eid,
        batch_count: 0,
        manifest_head: [2; 32],
    };
    assert_eq!(bind_manifest(&mut conn, &m).unwrap(), Binding::Fresh);
    assert_eq!(bind_exclusion(&mut conn, &s).unwrap(), Binding::Conflict);
    assert!(is_halted(&conn, &eid).unwrap());
    assert!(bound_tally_inputs(&conn, &eid).unwrap().is_none());
}

fn pkg(tag: u8) -> PackageRow {
    PackageRow {
        digest: [tag; 32],
        voter_id: [tag.wrapping_add(100); 32],
        bytes: vec![tag; 8],
    }
}

#[test]
fn pending_entries_are_replaced_and_committed_in_order() {
    let dir = tmpdir("pending");
    let eid = [4u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let genesis = [0xAA; 32];
    assert_eq!(
        committed_count_and_head(&conn, &eid, &genesis).unwrap(),
        (0, genesis)
    );
    // Offer A for batch 0, then offer B for batch 0 replaces it (D6.5.4).
    store_pending(&mut conn, &eid, 0, &genesis, &[1; 32], &[pkg(1)]).unwrap();
    store_pending(&mut conn, &eid, 0, &genesis, &[2; 32], &[pkg(2), pkg(3)]).unwrap();
    assert_eq!(pending(&conn, &eid, 0).unwrap(), Some((genesis, [2; 32])));
    assert_eq!(unopened(&conn, &eid, Some(0), 100).unwrap().len(), 2);
    // Committing a different D_b marks nothing and drops the pending entry.
    assert!(!mark_committed(&mut conn, &eid, 0, &[9; 32], &[7; 32]).unwrap());
    assert_eq!(pending(&conn, &eid, 0).unwrap(), None);
    store_pending(&mut conn, &eid, 0, &genesis, &[2; 32], &[pkg(2), pkg(3)]).unwrap();
    // A result keyed by a digest that is not at that position changes nothing.
    set_statuses(&mut conn, &eid, &[(0, 1, [2; 32], Status::Ok)]).unwrap();
    set_statuses(&mut conn, &eid, &[(0, 1, [3; 32], Status::BadTransport)]).unwrap();
    assert!(mark_committed(&mut conn, &eid, 0, &[2; 32], &[7; 32]).unwrap());
    assert_eq!(
        committed_count_and_head(&conn, &eid, &genesis).unwrap(),
        (1, [7; 32])
    );
    assert_eq!(
        committed_entry(&conn, &eid, 0).unwrap(),
        Some(([2; 32], [7; 32]))
    );
    // A committed batch is never replaced by an offer.
    assert!(matches!(
        store_pending(&mut conn, &eid, 0, &genesis, &[5; 32], &[pkg(5)]),
        Err(StoreError::CommittedBatch(0))
    ));
    let logged = logged_packages(&conn, &eid).unwrap();
    assert_eq!(logged.len(), 2);
    assert_eq!(logged[0].1, None);
    assert_eq!(logged[1].1, Some(Status::BadTransport));
    assert_eq!(bad_digests(&conn, &eid).unwrap(), vec![[3u8; 32]]);
    // Catch-up replaces a pending entry with a different D_b for the same batch_no (F13).
    store_pending(&mut conn, &eid, 1, &[7; 32], &[6; 32], &[pkg(6)]).unwrap();
    let cert = wardens_protocol::batch::CustodyCertificate {
        election_id: eid,
        batch_no: 1,
        prev_head: [7; 32],
        d_b: [8; 32],
        k: 1,
        acks: vec![],
    };
    let entry = wardens_protocol::batch::LogEntryInfo {
        batch_no: 1,
        prev_head: [7; 32],
        d_b: [8; 32],
        k: 1,
        cert,
        log_head: [11; 32],
    };
    store_committed(&mut conn, &eid, &entry, &[pkg(8)]).unwrap();
    assert_eq!(pending(&conn, &eid, 1).unwrap(), None);
    assert_eq!(
        committed_count_and_head(&conn, &eid, &genesis).unwrap(),
        (2, [11; 32])
    );
    assert_eq!(package_bytes(&conn, &eid, 1, 0).unwrap(), Some(vec![8; 8]));
    // Idempotent for the same entry, refused for a different one.
    store_committed(&mut conn, &eid, &entry, &[pkg(8)]).unwrap();
    let mut other = entry.clone();
    other.d_b = [12; 32];
    assert!(matches!(
        store_committed(&mut conn, &eid, &other, &[pkg(8)]),
        Err(StoreError::CommittedBatch(1))
    ));
    // Report: first stored wins.
    assert_eq!(
        store_report(&conn, &eid, b"first").unwrap(),
        b"first".to_vec()
    );
    assert_eq!(
        store_report(&conn, &eid, b"second").unwrap(),
        b"first".to_vec()
    );
}
