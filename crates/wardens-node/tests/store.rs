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
    let set = ExclusionSet::from_digests(eid, [9; 32], []);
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
    let s = ExclusionSet::from_digests(eid, [1; 32], []);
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
        nonce: Some([tag.wrapping_add(200); 32]),
        cast_at: 0,
        bytes: vec![tag; 8],
        own_ct: vec![tag; 1088],
        body_hash: None,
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
    store_pending(&mut conn, &eid, 0, &genesis, &[1; 32], &[pkg(1)], u32::MAX).unwrap();
    store_pending(
        &mut conn,
        &eid,
        0,
        &genesis,
        &[2; 32],
        &[pkg(2), pkg(3)],
        u32::MAX,
    )
    .unwrap();
    assert_eq!(pending(&conn, &eid, 0).unwrap(), Some((genesis, [2; 32])));
    assert_eq!(unopened(&conn, &eid, Some(0), 100).unwrap().len(), 2);
    // Committing a different D_b marks nothing and drops the pending entry.
    assert!(!mark_committed(&mut conn, &eid, 0, &[9; 32], &[7; 32]).unwrap());
    assert_eq!(pending(&conn, &eid, 0).unwrap(), None);
    store_pending(
        &mut conn,
        &eid,
        0,
        &genesis,
        &[2; 32],
        &[pkg(2), pkg(3)],
        u32::MAX,
    )
    .unwrap();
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
        store_pending(&mut conn, &eid, 0, &genesis, &[5; 32], &[pkg(5)], u32::MAX),
        Err(StoreError::CommittedBatch(0))
    ));
    let logged = logged_packages(&conn, &eid).unwrap();
    assert_eq!(logged.len(), 2);
    assert_eq!(logged[0].1, None);
    assert_eq!(logged[1].1, Some(Status::BadTransport));
    // Catch-up replaces a pending entry with a different D_b for the same batch_no (F13).
    store_pending(&mut conn, &eid, 1, &[7; 32], &[6; 32], &[pkg(6)], u32::MAX).unwrap();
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
    store_committed(&mut conn, &eid, &entry, &[pkg(8)], u32::MAX).unwrap();
    assert_eq!(pending(&conn, &eid, 1).unwrap(), None);
    assert_eq!(
        committed_count_and_head(&conn, &eid, &genesis).unwrap(),
        (2, [11; 32])
    );
    assert_eq!(package_bytes(&conn, &eid, 1, 0).unwrap(), Some(vec![8; 8]));
    // Idempotent for the same entry, refused for a different one.
    store_committed(&mut conn, &eid, &entry, &[pkg(8)], u32::MAX).unwrap();
    let mut other = entry.clone();
    other.d_b = [12; 32];
    assert!(matches!(
        store_committed(&mut conn, &eid, &other, &[pkg(8)], u32::MAX),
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

#[test]
fn the_voter_cap_counts_the_committed_prefix_stored_at_insert() {
    let dir = tmpdir("cap_prefix");
    let eid = [5u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let genesis = [0xAA; 32];
    let entry = |n: u32, d: u8| {
        let cert = wardens_protocol::batch::CustodyCertificate {
            election_id: eid,
            batch_no: n,
            prev_head: [n as u8; 32],
            d_b: [d; 32],
            k: 1,
            acks: vec![],
        };
        wardens_protocol::batch::LogEntryInfo {
            batch_no: n,
            prev_head: [n as u8; 32],
            d_b: [d; 32],
            k: 1,
            cert,
            log_head: [d.wrapping_add(1); 32],
        }
    };
    // Batch 1 is refused, offered or caught up, while batch 0 is only pending here.
    store_pending(&mut conn, &eid, 0, &genesis, &[1; 32], &[pkg(1), pkg(2)], 3).unwrap();
    assert!(matches!(
        store_pending(&mut conn, &eid, 1, &[7; 32], &[3; 32], &[pkg(3)], 3),
        Err(StoreError::NotNext(1))
    ));
    assert!(matches!(
        store_committed(&mut conn, &eid, &entry(1, 3), &[pkg(3)], 3),
        Err(StoreError::NotNext(1))
    ));
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM batches"), 1);
    // Once batch 0 is committed, its two voters count: a logged voter passes, the second new
    // one is over the cap of 3.
    assert!(mark_committed(&mut conn, &eid, 0, &[1; 32], &[7; 32]).unwrap());
    let again = PackageRow {
        voter_id: pkg(2).voter_id,
        ..pkg(12)
    };
    let over = [again.clone(), pkg(3), pkg(4)];
    assert!(matches!(
        store_pending(&mut conn, &eid, 1, &[7; 32], &[3; 32], &over, 3),
        Err(StoreError::VoterCap {
            position: 2,
            cap: 3
        })
    ));
    assert!(matches!(
        store_committed(&mut conn, &eid, &entry(1, 3), &over, 3),
        Err(StoreError::VoterCap {
            position: 2,
            cap: 3
        })
    ));
    store_committed(&mut conn, &eid, &entry(1, 3), &[again, pkg(3)], 3).unwrap();
    // A pending batch caught up as committed is kept, with the count of this transaction.
    store_pending(&mut conn, &eid, 2, &[2; 32], &[9; 32], &[pkg(9)], 4).unwrap();
    store_committed(&mut conn, &eid, &entry(2, 9), &[pkg(9)], 4).unwrap();
    let voters = "SELECT voters FROM batches ORDER BY batch_no";
    let stored: Vec<i64> = conn
        .prepare(voters)
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(stored, vec![2, 3, 4]);
}

fn count(conn: &rusqlite::Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn user_version(conn: &rusqlite::Connection) -> i64 {
    count(conn, "PRAGMA user_version")
}

#[test]
fn any_other_schema_version_is_refused() {
    let dir = tmpdir("refuse_schema");
    let current = dir.join("current.db");
    assert_eq!(user_version(&open(&current).unwrap()), NODE_SCHEMA_VERSION);
    assert_eq!(user_version(&open(&current).unwrap()), NODE_SCHEMA_VERSION);
    // 14 migrates (tests/retention.rs); the newest refused version is 13.
    for v in [13, NODE_SCHEMA_VERSION + 1] {
        let path = dir.join(format!("v{v}.db"));
        drop(open(&path).unwrap());
        rusqlite::Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", v)
            .unwrap();
        assert!(matches!(open(&path), Err(StoreError::Schema(_))), "{v}");
    }

    // A version 6 database as that release wrote it: its params lack `ballot_rules`.
    let v6 = dir.join("v6-row.db");
    let p = params_fixture();
    let c = p.canonical();
    let tail = 32 * p.committee.len();
    let mut old = [&c[..c.len() - tail - 32], &c[c.len() - tail..]].concat();
    old[0] = 2;
    assert!(wardens_protocol::params::ElectionParams::decode_canonical(&old).is_err());
    {
        let conn = open(&v6).unwrap();
        conn.execute(
            "INSERT INTO elections (election_id, params, organizer_sig, my_index, election_key, end_time, hub_state, created_at)
             VALUES (?1, ?2, x'00', 1, x'00', 0, 'ready', 0)",
            params![p.election_id.as_slice(), old],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 6).unwrap();
    }
    assert!(matches!(open(&v6), Err(StoreError::Schema(_))));

    let unknown = dir.join("unknown.db");
    rusqlite::Connection::open(&unknown)
        .unwrap()
        .execute_batch("CREATE TABLE packages (election_id BLOB, bytes BLOB)")
        .unwrap();
    assert!(matches!(open(&unknown), Err(StoreError::Schema(_))));
    // The refused database is left untouched.
    let conn = rusqlite::Connection::open(&unknown).unwrap();
    assert_eq!(user_version(&conn), 0);
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM sqlite_schema"), 1);
}

/// Version 7 to 13 databases are refused and left untouched; 14 stores the public form of each
/// package and this warden's own ciphertexts apart, 15 adds the purge flag, and 16 stores each
/// package's bytes once per election.
#[test]
fn schema_7_to_13_are_refused() {
    assert_eq!(NODE_SCHEMA_VERSION, 18);
    for old in [7i64, 8, 9, 10, 11, 12, 13] {
        let dir = tmpdir(&format!("refuse_schema_{old}"));
        let path = dir.join("old.db");
        drop(open(&path).unwrap());
        rusqlite::Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", old)
            .unwrap();
        match open(&path) {
            Err(StoreError::Schema(m)) => assert!(m.contains(&format!("version {old}")), "{m}"),
            Err(e) => panic!("expected a schema error, got {e}"),
            Ok(_) => panic!("a version {old} database was opened"),
        }
        assert_eq!(
            user_version(&rusqlite::Connection::open(&path).unwrap()),
            old
        );
    }
}

#[test]
fn status_updates_do_not_rewrite_package_bytes() {
    let dir = tmpdir("status_write_size");
    let eid = [6u8; 32];
    let mut conn = node_with_election(&dir, eid);
    assert_eq!(
        conn.query_row("PRAGMA secure_delete", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    const K: u8 = 64;
    const SIZE: usize = 16 * 1024;
    let packages: Vec<PackageRow> = (0..K)
        .map(|t| PackageRow {
            bytes: vec![t; SIZE],
            ..pkg(t)
        })
        .collect();
    store_pending(&mut conn, &eid, 0, &[0; 32], &[1; 32], &packages, u32::MAX).unwrap();
    // The unopened scan walks the partial index, never the blob table.
    let plan: Vec<String> = conn
        .prepare(
            "EXPLAIN QUERY PLAN
             SELECT p.batch_no, p.position, p.pkg_digest, coalesce(d.bytes, b.bytes)
             FROM packages p
             LEFT JOIN package_bodies d ON d.id = p.body_id
             LEFT JOIN package_blobs b
               ON b.election_id = p.election_id AND b.batch_no = p.batch_no AND b.position = p.position
             WHERE p.election_id = ?1 AND p.status IS NULL AND (?2 IS NULL OR p.batch_no = ?2)
               AND (d.id IS NOT NULL OR b.position IS NOT NULL)
             ORDER BY p.batch_no, p.position LIMIT ?3",
        )
        .unwrap()
        .query_map(params![eid.as_slice(), None::<u32>, 10], |r| r.get(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        plan.iter().any(|l| l.contains("packages_unopened")),
        "{plan:?}"
    );

    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    let wal = dir.join("warden.db-wal");
    assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
    let results: Vec<_> = packages
        .iter()
        .enumerate()
        .map(|(pos, p)| (0, pos as u32, p.digest, Status::Ok))
        .collect();
    set_statuses(&mut conn, &eid, &results).unwrap();
    // A rewrite of the rows would log at least the 1 MiB of blobs; the narrow rows and the
    // partial index fit in a few pages.
    let written = std::fs::metadata(&wal).unwrap().len();
    assert!(
        written < 64 * 1024,
        "status update wrote {written} WAL bytes"
    );
    assert!(unopened(&conn, &eid, None, 10).unwrap().is_empty());
    assert_eq!(
        package_bytes(&conn, &eid, 0, 63).unwrap(),
        Some(vec![63; SIZE])
    );
}

#[test]
fn bind_freeze_acks_once_and_its_rows_are_write_once() {
    use wardens_protocol::freeze::Freeze;
    let dir = tmpdir("bind_freeze");
    let eid = [8u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let f = Freeze {
        election_id: eid,
        batch_count: 2,
        manifest_head: [1; 32],
        exclusion_digest: [2; 32],
        counted_set_digest: [3; 32],
        sums_digest: [5; 32],
        proofs_root: Some([6; 32]),
    };
    let (b, first) = bind_freeze(&mut conn, &f, || Ok(WardenToHub::Ok)).unwrap();
    assert_eq!(b, Binding::Fresh);
    let (b, again) = bind_freeze(&mut conn, &f, || panic!("signed twice")).unwrap();
    assert_eq!((b, again), (Binding::Same, first));
    assert_eq!(acked_freeze(&conn, &eid).unwrap(), Some(f.clone()));
    for sql in [
        "UPDATE freeze_ack SET message = x'00'",
        "DELETE FROM freeze_ack",
    ] {
        assert!(conn.execute(sql, []).is_err(), "{sql}");
    }
    // A freeze that differs only in its commitment sums is another freeze.
    let other = Freeze {
        sums_digest: [6; 32],
        ..f.clone()
    };
    let (b, _) = bind_freeze(&mut conn, &other, || panic!("signed a conflict")).unwrap();
    assert_eq!(b, Binding::Conflict);
    assert!(is_halted(&conn, &eid).unwrap());
    assert!(matches!(
        bind_freeze(&mut conn, &f, || panic!("signed when halted")),
        Err(StoreError::Halted(_))
    ));
    assert_eq!(acked_freeze(&conn, &eid).unwrap(), Some(f));
}

/// Quarantined complaints all sort at `(-1, -1)`: they are proved in NACK order, not in digest
/// order (`c.rowid`).
#[test]
fn quarantined_complaints_are_proved_in_nack_order() {
    let dir = tmpdir("complaint_nack_order");
    let eid = [4u8; 32];
    let mut conn = node_with_election(&dir, eid);
    for d in [9u8, 3, 6] {
        quarantine_packages(&mut conn, &eid, &[([d; 32], vec![d], vec![d; 1088])]).unwrap();
    }
    let due: Vec<_> = due_complaints(&mut conn, &eid, 0, 10)
        .unwrap()
        .iter()
        .map(|q| q.digest[0])
        .collect();
    assert_eq!(due, vec![9, 3, 6]);
}

#[test]
fn complaints_of_logged_packages_come_first_and_resolved_ones_stop() {
    let dir = tmpdir("complaint_order");
    let eid = [4u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let genesis = [0xAA; 32];
    // Two packages NACKed at custody (quarantined), then one logged package.
    quarantine_packages(
        &mut conn,
        &eid,
        &[
            ([8; 32], vec![8], vec![8; 1088]),
            ([9; 32], vec![9], vec![9; 1088]),
        ],
    )
    .unwrap();
    store_pending(&mut conn, &eid, 0, &genesis, &[2; 32], &[pkg(2)], u32::MAX).unwrap();
    assert!(mark_committed(&mut conn, &eid, 0, &[2; 32], &[7; 32]).unwrap());
    queue_complaints(&mut conn, &eid, &[(0, 0, [2; 32])]).unwrap();
    let due: Vec<_> = due_complaints(&mut conn, &eid, 0, 10)
        .unwrap()
        .iter()
        .map(|q| q.digest[0])
        .collect();
    assert_eq!(due, vec![2, 8, 9], "the logged package's complaint first");
    // Package 8 left quarantine: not proved, its bytes dropped. Package 9 is proved but its
    // upload is no longer needed.
    record_proof(&conn, &eid, &[9; 32], b"p9").unwrap();
    resolve_quarantined(&mut conn, &eid, &[[8; 32], [9; 32]]).unwrap();
    let due: Vec<_> = due_complaints(&mut conn, &eid, 0, 10)
        .unwrap()
        .iter()
        .map(|q| q.digest[0])
        .collect();
    assert_eq!(due, vec![2]);
    assert_eq!(quarantined_bytes(&conn, &eid, &[8; 32]).unwrap(), None);
    assert!(pending_uploads(&conn, &eid, 10).unwrap().is_empty());
    // Logged after all (a dishonest hub said otherwise): proved and uploaded again.
    queue_complaints(&mut conn, &eid, &[(3, 1, [8; 32]), (3, 2, [9; 32])]).unwrap();
    let st: String = conn
        .query_row(
            "SELECT state FROM complaints WHERE pkg_digest = ?1",
            [[8u8; 32].as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(st, "pending");
    assert_eq!(pending_uploads(&conn, &eid, 10).unwrap(), vec![[9u8; 32]]);
    // Accepted or not needed: either way not uploaded again.
    mark_uploaded(&conn, &eid, &[9; 32], true).unwrap();
    assert!(pending_uploads(&conn, &eid, 10).unwrap().is_empty());
}

#[test]
fn the_census_is_stored_with_the_election() {
    use wardens_protocol::params::CensusEntry;
    let dir = tmpdir("census");
    let eid = [6u8; 32];
    let mut conn = node_with_election(&dir, eid);
    assert!(!has_census(&conn, &eid).unwrap(), "stored without one");
    let params = params_fixture();
    let entries = vec![
        CensusEntry::unit([1; 32]),
        CensusEntry {
            voter_id: [2; 32],
            weight: 3,
        },
    ];
    insert_election(
        &mut conn, &params, b"sig", 1, b"key", &entries, b"policy", 0,
    )
    .unwrap();
    // The policy is stored with the row, once.
    assert_eq!(
        stored_policy(&conn, &[7; 32]).unwrap(),
        Some(b"policy".to_vec())
    );
    assert!(
        conn.execute("UPDATE election_policies SET policy = x'00'", [])
            .is_err()
    );
    assert!(has_census(&conn, &[7; 32]).unwrap());
    assert_eq!(census_weight(&conn, &[7; 32], &[1; 32]).unwrap(), Some(1));
    assert_eq!(census_weight(&conn, &[7; 32], &[2; 32]).unwrap(), Some(3));
    assert_eq!(census_weight(&conn, &[7; 32], &[3; 32]).unwrap(), None);
    assert_eq!(census_weight(&conn, &[6; 32], &[1; 32]).unwrap(), None);
    assert!(
        conn.execute(
            "INSERT INTO census (election_id, voter_id, weight) VALUES (?1, ?2, 0)",
            params![[7u8; 32].as_slice(), [3u8; 32].as_slice()],
        )
        .is_err(),
        "a weight is at least 1"
    );
}

fn params_fixture() -> wardens_protocol::params::ElectionParams {
    use wardens_protocol::params::Eligibility;
    wardens_protocol::params::ElectionParams {
        version: wardens_protocol::params::PARAMS_VERSION,
        election_id: [7; 32],
        organizer_nonce: [0; 32],
        nu: 1,
        theta: 1,
        quorum_q: 1,
        num_fields: 1,
        max_value: 1,
        start: 0,
        end: 1,
        flags: 0,
        organizer_pk: vec![],
        eligibility: Eligibility::Census {
            root: [0; 32],
            size: 2,
        },
        ballot_rules: [0x52; 32],
        committee: vec![[0; 32]],
    }
}

/// R-O5: the voter-cap lookup goes voter first through `packages_by_nonce` and then to one
/// batch row, never through the packages of every earlier batch.
#[test]
fn the_voter_cap_lookup_is_voter_first() {
    let dir = tmpdir("store_cap_plan");
    let conn = node_with_election(&dir, [7; 32]);
    let plan: Vec<String> = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {VOTER_COMMITTED_SQL}"))
        .unwrap()
        .query_map(
            params![[7u8; 32].as_slice(), [1u8; 32].as_slice(), 100],
            |r| r.get(3),
        )
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(plan.len(), 2, "{plan:?}");
    assert!(
        plan[0].contains("SEARCH p USING INDEX packages_by_nonce (election_id=? AND voter_id=?)"),
        "{plan:?}"
    );
    assert!(
        plan[1].contains("SEARCH b USING") && plan[1].contains("(election_id=? AND batch_no=?)"),
        "{plan:?}"
    );
}

/// Records `rows` of `eid` in one transaction, as the warden's record task does.
fn record(conn: &mut rusqlite::Connection, eid: &[u8; 32], rows: &[VerifiedIn]) -> RecordedGroup {
    let tx = conn.transaction().unwrap();
    let out = record_verified(&tx, eid, rows, None).unwrap();
    tx.commit().unwrap();
    out
}

/// A body `tag` of `voter`, verified by an offer's fetch (no announcement).
fn voter_row(tag: u8, voter: u8, cast_at: u64) -> VerifiedIn {
    VerifiedIn {
        pkg_digest: [tag; 32],
        body_hash: [tag ^ 0xFF; 32],
        voter_id: [voter; 32],
        cast_at,
        verified_at: 1,
        ann_seq: None,
        package: vec![tag; 8],
    }
}

/// SPEC.md "Bounds" (rewritten from the `validated_cap` / `ValidatedFull` cap, which the bound
/// replaces): pre-verifications stop at `2 × ANNOUNCE_WINDOW` rows of an election, a resolved
/// package leaves the set and frees its room, and nothing over the bound is written.
#[test]
fn the_verified_set_is_bounded_and_resolution_frees_room() {
    assert_eq!(VERIFIED_SET_BOUND, 32_768);
    let dir = tmpdir("validated_cap");
    let eid = [8u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let row = |i: u64| {
        let mut d = [0u8; 32];
        d[..8].copy_from_slice(&i.to_be_bytes());
        // One body per voter: the voter id is the digest.
        VerifiedIn {
            pkg_digest: d,
            body_hash: d,
            voter_id: d,
            cast_at: 0,
            verified_at: 1,
            ann_seq: Some(0),
            package: vec![1; 4],
        }
    };
    let full: Vec<VerifiedIn> = (0..VERIFIED_SET_BOUND).map(row).collect();
    let out = record(&mut conn, &eid, &full);
    assert!(out.outcomes.iter().all(|o| *o == Recorded::Held));
    // Held already: no more room taken.
    assert_eq!(
        record(&mut conn, &eid, &full[..3]).outcomes,
        vec![Recorded::Held; 3]
    );
    let fresh = [row(VERIFIED_SET_BOUND), row(VERIFIED_SET_BOUND + 1)];
    assert_eq!(
        record(&mut conn, &eid, &fresh).outcomes,
        vec![Recorded::OverBound; 2]
    );
    let held = |conn: &rusqlite::Connection| count(conn, "SELECT COUNT(*) FROM validated");
    assert_eq!(
        held(&conn),
        VERIFIED_SET_BOUND as i64,
        "nothing over the bound"
    );
    resolve_quarantined(&mut conn, &eid, &[full[0].pkg_digest]).unwrap();
    assert_eq!(
        record(&mut conn, &eid, &fresh).outcomes,
        vec![Recorded::Held, Recorded::OverBound],
        "one freed, two asked"
    );
    let found = held_bodies(
        &conn,
        &eid,
        &[(fresh[0].pkg_digest, fresh[0].body_hash)],
        false,
    )
    .unwrap();
    assert_eq!(found[0].as_ref().map(|h| h.verified_at), Some(Some(1)));
    assert_eq!(held(&conn), VERIFIED_SET_BOUND as i64);
}

fn validated_of(conn: &rusqlite::Connection, voter: u8) -> Vec<u8> {
    let mut stmt = conn
        .prepare("SELECT pkg_digest FROM validated WHERE voter_id = ?1 ORDER BY seq")
        .unwrap();
    stmt.query_map([[voter; 32].as_slice()], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|d| d.unwrap()[0])
        .collect()
}

/// SPEC.md "Bounds": a voter keeps its K = 4 most recently verified bodies, one more evicts the
/// least recent; the same body verified again takes no new row, and the ack of a package makes
/// it the voter's most recent, so one voter's revotes never take more than K rows.
#[test]
fn the_validated_set_keeps_k_per_voter_and_evicts_the_least_recent() {
    assert_eq!(VALIDATED_PER_VOTER, 4);
    let dir = tmpdir("validated_per_voter");
    let eid = [9u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let v = 1u8;
    record(
        &mut conn,
        &eid,
        &[1, 2, 3, 4].map(|t| voter_row(t, v, u64::from(t))),
    );
    assert_eq!(validated_of(&conn, v), vec![1, 2, 3, 4]);
    let again = record(&mut conn, &eid, &[voter_row(1, v, 1)]);
    assert_eq!((again.outcomes, again.evicted), (vec![Recorded::Held], 0));
    assert_eq!(
        validated_of(&conn, v),
        vec![1, 2, 3, 4],
        "held already, no new row"
    );
    // Its ack refreshes 1.
    let pkg = PackageRow {
        digest: [1; 32],
        voter_id: [v; 32],
        nonce: Some([1; 32]),
        cast_at: 1,
        bytes: vec![1; 8],
        own_ct: vec![1; 1088],
        body_hash: Some([1 ^ 0xFF; 32]),
    };
    store_pending(
        &mut conn,
        &eid,
        0,
        &[0xAA; 32],
        &[0xD0; 32],
        &[pkg],
        u32::MAX,
    )
    .unwrap();
    assert_eq!(
        validated_of(&conn, v),
        vec![2, 3, 4, 1],
        "1 refreshed by its ack"
    );
    assert_eq!(record(&mut conn, &eid, &[voter_row(5, v, 5)]).evicted, 1);
    assert_eq!(validated_of(&conn, v), vec![3, 4, 1, 5], "2 evicted");
    // An older cast_at verified last is still the most recent.
    record(&mut conn, &eid, &[voter_row(6, v, 0)]);
    assert_eq!(validated_of(&conn, v), vec![4, 1, 5, 6]);
    // Many revotes of one voter, in one group and in many, take K rows only.
    let many: Vec<VerifiedIn> = (10..40).map(|t| voter_row(t, v, 9)).collect();
    record(&mut conn, &eid, &many);
    for t in 40..60 {
        record(&mut conn, &eid, &[voter_row(t, v, 9)]);
    }
    assert_eq!(validated_of(&conn, v), vec![56, 57, 58, 59]);
    record(&mut conn, &eid, &[voter_row(100, 2, 0)]);
    assert_eq!(
        validated_of(&conn, 2),
        vec![100],
        "another voter keeps its own"
    );
}

/// SPEC.md "Ballot order": a commit, by `BatchCommitted` or by catch-up, drops its voters'
/// validated packages cast no later than the committed one, the committed one included.
#[test]
fn a_commit_drops_its_voters_validated_packages_cast_no_later() {
    let dir = tmpdir("validated_commit");
    let eid = [10u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let rows = [
        voter_row(1, 1, 10),
        voter_row(2, 1, 20),
        voter_row(3, 1, 30),
        voter_row(4, 2, 5),
        voter_row(5, 3, 7),
    ];
    record(&mut conn, &eid, &rows);
    let row = |tag: u8, voter: u8, cast_at: u64| PackageRow {
        digest: [tag; 32],
        voter_id: [voter; 32],
        nonce: Some([tag; 32]),
        cast_at,
        bytes: vec![tag; 8],
        own_ct: vec![tag; 1088],
        body_hash: None,
    };
    // Voter 1's package 2 commits: 1 and 2 go, the newer 3 stays.
    let genesis = [0xAA; 32];
    store_pending(
        &mut conn,
        &eid,
        0,
        &genesis,
        &[0xD0; 32],
        &[row(2, 1, 20)],
        u32::MAX,
    )
    .unwrap();
    assert!(mark_committed(&mut conn, &eid, 0, &[0xD0; 32], &[0xE0; 32]).unwrap());
    assert_eq!(validated_of(&conn, 1), vec![3]);
    // By catch-up, another package of voter 2 cast later; voter 3's cast earlier keeps 5.
    let cert = wardens_protocol::batch::CustodyCertificate {
        election_id: eid,
        batch_no: 1,
        prev_head: [0xE0; 32],
        d_b: [0xD1; 32],
        k: 2,
        acks: vec![],
    };
    let entry = wardens_protocol::batch::LogEntryInfo {
        batch_no: 1,
        prev_head: [0xE0; 32],
        d_b: [0xD1; 32],
        k: 2,
        cert,
        log_head: [0xE1; 32],
    };
    store_committed(
        &mut conn,
        &eid,
        &entry,
        &[row(8, 2, 6), row(9, 3, 6)],
        u32::MAX,
    )
    .unwrap();
    assert!(validated_of(&conn, 2).is_empty());
    assert_eq!(validated_of(&conn, 3), vec![5]);
    let left = held_bodies(
        &conn,
        &eid,
        &[([3; 32], [3 ^ 0xFF; 32]), ([5; 32], [5 ^ 0xFF; 32])],
        false,
    );
    assert!(left.unwrap().iter().all(Option::is_some));
}

/// Bytes of the warden database and its journal.
fn db_bytes(dir: &std::path::Path) -> Vec<u8> {
    ["warden.db", "warden.db-wal"]
        .iter()
        .filter_map(|f| std::fs::read(dir.join(f)).ok())
        .flatten()
        .collect()
}

fn holds(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|w| w == needle)
}

/// SPEC.md "Custody": the seed destruction deletes this warden's own ciphertexts in its
/// transaction, overwritten in the file and the journal; no delayed custody, catch-up,
/// quarantine or repair write brings one back, each refused as `Destroyed`.
#[test]
fn destruction_deletes_the_own_ciphertexts_and_no_write_brings_them_back() {
    let dir = tmpdir("destroy_own_cts");
    let eid = [5u8; 32];
    let mut conn = node_with_election(&dir, eid);
    store_pending(
        &mut conn,
        &eid,
        0,
        &[7; 32],
        &[2; 32],
        &[pkg(2), pkg(3)],
        u32::MAX,
    )
    .unwrap();
    quarantine_packages(&mut conn, &eid, &[([8; 32], vec![8], vec![8; 1088])]).unwrap();
    let count = |c: &rusqlite::Connection, t: &str| -> i64 {
        c.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(
        (count(&conn, "own_cts"), count(&conn, "quarantine_cts")),
        (2, 1)
    );
    assert!(holds(&db_bytes(&dir), &[3; 1088]), "stored before");
    mark_destroyed(&mut conn, &eid).unwrap();
    assert_eq!(
        (count(&conn, "own_cts"), count(&conn, "quarantine_cts")),
        (0, 0)
    );
    for ct in [[2u8; 1088], [3; 1088], [8; 1088]] {
        assert!(!holds(&db_bytes(&dir), &ct), "erased from the file");
    }
    assert!(secrets_destroyed(&conn, &eid).unwrap());
    let destroyed = |r: Result<(), StoreError>| matches!(r, Err(StoreError::Destroyed(_)));
    assert!(destroyed(store_pending(
        &mut conn,
        &eid,
        1,
        &[7; 32],
        &[4; 32],
        &[pkg(4)],
        u32::MAX
    )));
    let entry = wardens_protocol::batch::LogEntryInfo {
        batch_no: 1,
        prev_head: [7; 32],
        d_b: [9; 32],
        k: 1,
        cert: wardens_protocol::batch::CustodyCertificate {
            election_id: eid,
            batch_no: 1,
            prev_head: [7; 32],
            d_b: [9; 32],
            k: 1,
            acks: vec![],
        },
        log_head: [11; 32],
    };
    assert!(destroyed(store_committed(
        &mut conn,
        &eid,
        &entry,
        &[pkg(9)],
        u32::MAX
    )));
    assert!(destroyed(quarantine_packages(
        &mut conn,
        &eid,
        &[([10; 32], vec![10], vec![10; 1088])]
    )));
    assert!(destroyed(repair_own_cts(
        &mut conn,
        &eid,
        0,
        &[(0, vec![2; 1088])]
    )));
    assert_eq!(
        (count(&conn, "own_cts"), count(&conn, "quarantine_cts")),
        (0, 0)
    );
    // The same writes into a live election of the same store succeed: the refusals above are
    // the destruction's.
    let live = [6u8; 32];
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, my_index, election_key, end_time, hub_state, created_at)
         VALUES (?1, x'00', x'00', 1, x'00', 0, 'closing', 0)",
        params![live.as_slice()],
    )
    .unwrap();
    store_pending(&mut conn, &live, 0, &[7; 32], &[4; 32], &[pkg(4)], u32::MAX).unwrap();
    assert_eq!(count(&conn, "own_cts"), 1);
    let entry = wardens_protocol::batch::LogEntryInfo {
        batch_no: 0,
        ..entry
    };
    store_committed(&mut conn, &live, &entry, &[pkg(9)], u32::MAX).unwrap();
    quarantine_packages(&mut conn, &live, &[([10; 32], vec![10], vec![10; 1088])]).unwrap();
    conn.execute("DELETE FROM own_cts", []).unwrap();
    repair_own_cts(&mut conn, &live, 0, &[(0, vec![9; 1088])]).unwrap();
    assert_eq!(
        (count(&conn, "own_cts"), count(&conn, "quarantine_cts")),
        (1, 1)
    );
    // Idempotent.
    mark_destroyed(&mut conn, &eid).unwrap();
}

/// A database whose election was destroyed with its own ciphertexts still there (a run that
/// stopped half way) loses them when it is opened again, and opening twice is harmless.
#[test]
fn opening_sweeps_the_own_ciphertexts_of_destroyed_elections() {
    let dir = tmpdir("sweep_own_cts");
    let (live, gone) = ([6u8; 32], [7u8; 32]);
    let mut conn = node_with_election(&dir, live);
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, my_index, election_key, end_time, hub_state, created_at)
         VALUES (?1, x'00', x'00', 1, x'00', 0, 'closing', 0)",
        params![gone.as_slice()],
    )
    .unwrap();
    store_pending(&mut conn, &live, 0, &[7; 32], &[2; 32], &[pkg(2)], u32::MAX).unwrap();
    store_pending(&mut conn, &gone, 0, &[7; 32], &[3; 32], &[pkg(3)], u32::MAX).unwrap();
    conn.execute(
        "UPDATE elections SET secrets_destroyed = 1 WHERE election_id = ?1",
        params![gone.as_slice()],
    )
    .unwrap();
    let left = |c: &rusqlite::Connection, e: &[u8; 32]| -> i64 {
        c.query_row(
            "SELECT COUNT(*) FROM own_cts WHERE election_id = ?1",
            params![e.as_slice()],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!((left(&conn, &live), left(&conn, &gone)), (1, 1));
    drop(conn);
    for _ in 0..2 {
        let conn = open(&dir.join("warden.db")).unwrap();
        assert_eq!((left(&conn, &live), left(&conn, &gone)), (1, 0));
    }
}

/// SPEC.md "Secrets and backups": a reader that keeps the WAL from truncating, or a failed
/// checkpoint or `secure_delete` restore, leaves the committed destruction as it is, and
/// `mark_destroyed` reports it done.
#[test]
fn a_destruction_stands_whatever_the_wal_checkpoint_gives() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    let dir = tmpdir("destroy_checkpoint");
    let (held, denied) = ([8u8; 32], [9u8; 32]);
    let mut conn = node_with_election(&dir, held);
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, my_index, election_key, end_time, hub_state, created_at)
         VALUES (?1, x'00', x'00', 1, x'00', 0, 'closing', 0)",
        params![denied.as_slice()],
    )
    .unwrap();
    conn.busy_timeout(std::time::Duration::from_millis(50))
        .unwrap();
    store_pending(&mut conn, &held, 0, &[7; 32], &[2; 32], &[pkg(2)], u32::MAX).unwrap();
    store_pending(
        &mut conn,
        &denied,
        0,
        &[7; 32],
        &[3; 32],
        &[pkg(3)],
        u32::MAX,
    )
    .unwrap();
    let reader = rusqlite::Connection::open(dir.join("warden.db")).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let n: i64 = reader
        .query_row("SELECT COUNT(*) FROM own_cts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 2);
    mark_destroyed(&mut conn, &held).unwrap();
    assert!(std::fs::metadata(dir.join("warden.db-wal")).unwrap().len() > 0);
    let secure: i64 = conn
        .query_row("PRAGMA secure_delete", [], |r| r.get(0))
        .unwrap();
    assert_eq!(secure, 0);
    drop(reader);
    // A checkpoint error and a failed restore after the commit.
    conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Pragma {
            pragma_name: "wal_checkpoint",
            ..
        } => Authorization::Deny,
        AuthAction::Pragma {
            pragma_name: "secure_delete",
            pragma_value: Some(v),
        } if v.eq_ignore_ascii_case("off") => Authorization::Deny,
        _ => Authorization::Allow,
    }))
    .unwrap();
    mark_destroyed(&mut conn, &denied).unwrap();
    drop(conn);
    let conn = rusqlite::Connection::open(dir.join("warden.db")).unwrap();
    for eid in [held, denied] {
        assert!(secrets_destroyed(&conn, &eid).unwrap());
    }
    let left: i64 = conn
        .query_row("SELECT COUNT(*) FROM own_cts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 0);
}

/// Package `i`: digest, voter and nonce from `i`, eight bytes of public form.
fn pkg_n(i: u32) -> PackageRow {
    let mut d = [0u8; 32];
    d[..4].copy_from_slice(&i.to_le_bytes());
    PackageRow {
        digest: d,
        voter_id: d,
        nonce: Some(d),
        cast_at: 0,
        bytes: i.to_le_bytes().repeat(2),
        own_ct: vec![1; 1088],
        body_hash: None,
    }
}

/// Bodies no package references: none on a sound store.
fn orphans(conn: &rusqlite::Connection) -> i64 {
    conn.query_row(
        "SELECT count(*) FROM package_bodies d
         WHERE NOT EXISTS (SELECT 1 FROM packages WHERE body_id = d.id)",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

fn bodies(conn: &rusqlite::Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM package_bodies", [], |r| r.get(0))
        .unwrap()
}

/// AC6 (F1): 100 offers replacing one batch number and sharing 511 of its 512 packages write
/// 512 + 100 bodies, each once; the replaced ones that no batch keeps go with the replacement.
#[cfg(feature = "test-hooks")]
#[test]
fn replaced_offers_write_each_body_once() {
    let dir = tmpdir("bodies_replaced");
    let eid = [0x61u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let before = wardens_node::hooks::body_writes();
    let shared: Vec<PackageRow> = (0..511).map(pkg_n).collect();
    for offer in 0..=100u32 {
        let mut rows = shared.clone();
        rows.push(pkg_n(1_000 + offer));
        let d_b = [offer as u8; 32];
        store_pending(&mut conn, &eid, 0, &[0; 32], &d_b, &rows, u32::MAX).unwrap();
    }
    assert_eq!(wardens_node::hooks::body_writes() - before, 512 + 100);
    assert_eq!((bodies(&conn), orphans(&conn)), (512, 0));
    assert_eq!(
        package_bytes(&conn, &eid, 0, 511).unwrap(),
        Some(1_100u32.to_le_bytes().repeat(2))
    );
}

#[cfg(feature = "test-hooks")]
fn entry(n: u32, d_b: [u8; 32]) -> wardens_protocol::batch::LogEntryInfo {
    let cert = wardens_protocol::batch::CustodyCertificate {
        election_id: [0x62; 32],
        batch_no: n,
        prev_head: [0; 32],
        d_b,
        k: 1,
        acks: vec![],
    };
    wardens_protocol::batch::LogEntryInfo {
        batch_no: n,
        prev_head: [0; 32],
        d_b,
        k: 1,
        cert,
        log_head: [9; 32],
    }
}

/// AC6: a caught-up batch equal to the pending one writes no body; one that differs writes
/// only the bodies it lacks, and the pending one's other bodies go with it.
#[cfg(feature = "test-hooks")]
#[test]
fn a_caught_up_batch_writes_only_the_bodies_it_lacks() {
    let dir = tmpdir("bodies_caught_up");
    let eid = [0x62u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let rows: Vec<PackageRow> = (0..4).map(pkg_n).collect();
    store_pending(&mut conn, &eid, 0, &[0; 32], &[1; 32], &rows, u32::MAX).unwrap();
    let before = wardens_node::hooks::body_writes();
    store_committed(&mut conn, &eid, &entry(0, [1; 32]), &rows, u32::MAX).unwrap();
    assert_eq!(wardens_node::hooks::body_writes(), before, "the same batch");
    store_pending(
        &mut conn,
        &eid,
        1,
        &[9; 32],
        &[2; 32],
        &[pkg_n(20), pkg_n(21)],
        u32::MAX,
    )
    .unwrap();
    let before = wardens_node::hooks::body_writes();
    let caught = [pkg_n(20), pkg_n(22)];
    store_committed(&mut conn, &eid, &entry(1, [3; 32]), &caught, u32::MAX).unwrap();
    assert_eq!(
        wardens_node::hooks::body_writes() - before,
        1,
        "only package 22"
    );
    assert_eq!((bodies(&conn), orphans(&conn)), (6, 0), "package 21 went");
    assert_eq!(
        package_bytes(&conn, &eid, 1, 1).unwrap(),
        Some(22u32.to_le_bytes().repeat(2))
    );
}

/// A commit of another `D_b` and the terminal state free the bodies of the pending batch they
/// delete, unless another batch keeps them.
#[test]
fn deleted_pending_batches_free_their_bodies() {
    let dir = tmpdir("bodies_pending_gone");
    let eid = [0x63u8; 32];
    let mut conn = node_with_election(&dir, eid);
    store_pending(
        &mut conn,
        &eid,
        0,
        &[0; 32],
        &[1; 32],
        &[pkg_n(1)],
        u32::MAX,
    )
    .unwrap();
    assert!(!mark_committed(&mut conn, &eid, 0, &[2; 32], &[9; 32]).unwrap());
    assert_eq!((bodies(&conn), orphans(&conn)), (0, 0));
    store_pending(
        &mut conn,
        &eid,
        0,
        &[0; 32],
        &[1; 32],
        &[pkg_n(1)],
        u32::MAX,
    )
    .unwrap();
    assert!(mark_committed(&mut conn, &eid, 0, &[1; 32], &[9; 32]).unwrap());
    store_pending(
        &mut conn,
        &eid,
        1,
        &[9; 32],
        &[3; 32],
        &[pkg_n(2)],
        u32::MAX,
    )
    .unwrap();
    delete_pending(&conn, &eid).unwrap();
    assert_eq!(
        (bodies(&conn), orphans(&conn)),
        (1, 0),
        "the committed one stays"
    );
}

/// AC6 (F4, F10): under 2 GiB free a batch is not stored and the offer is answered `Busy`;
/// a catch-up gets the same error and retries at the next reconcile.
#[cfg(feature = "test-hooks")]
#[test]
fn under_two_gib_free_a_batch_is_busy() {
    use wardens_node::error::NodeError;
    use wardens_protocol::wire::ErrorCode;
    let dir = tmpdir("bodies_low_disk");
    let eid = [0x64u8; 32];
    let mut conn = node_with_election(&dir, eid);
    wardens_node::hooks::set_free_bytes(Some(MIN_FREE_BYTES - 1));
    let e = store_pending(
        &mut conn,
        &eid,
        0,
        &[0; 32],
        &[1; 32],
        &[pkg_n(1)],
        u32::MAX,
    )
    .unwrap_err();
    assert!(matches!(e, StoreError::LowDisk(_)), "{e}");
    assert_eq!(NodeError::Store(e).code(), ErrorCode::Busy);
    let e =
        store_committed(&mut conn, &eid, &entry(0, [1; 32]), &[pkg_n(1)], u32::MAX).unwrap_err();
    assert!(matches!(e, StoreError::LowDisk(_)), "{e}");
    assert_eq!(bodies(&conn), 0);
    // Kill counterpart: at the floor the same batch is stored.
    wardens_node::hooks::set_free_bytes(Some(MIN_FREE_BYTES));
    store_pending(
        &mut conn,
        &eid,
        0,
        &[0; 32],
        &[1; 32],
        &[pkg_n(1)],
        u32::MAX,
    )
    .unwrap();
    wardens_node::hooks::set_free_bytes(None);
    assert_eq!(bodies(&conn), 1);
}

/// Schema 16 goes back to 15 (its bodies are public bytes): they come back to `package_blobs` and
/// read the same after the next upgrade, which needs the election finished and verified;
/// `check-upgrade` never writes.
#[test]
fn bodies_go_back_to_package_blobs_and_read_the_same() {
    let dir = tmpdir("bodies_downgrade");
    let path = dir.join("warden.db");
    let eid = [0x65u8; 32];
    let mut conn = node_with_election(&dir, eid);
    store_pending(
        &mut conn,
        &eid,
        0,
        &[0; 32],
        &[1; 32],
        &[pkg_n(1), pkg_n(2)],
        u32::MAX,
    )
    .unwrap();
    let mut finished = params_fixture();
    finished.flags =
        wardens_protocol::params::FLAG_VERIFIED | wardens_protocol::params::FLAG_ALLOW_THETA_ONE;
    conn.execute(
        "UPDATE elections SET hub_state = 'finished', params = ?1",
        params![finished.canonical()],
    )
    .unwrap();
    drop(conn);
    assert_eq!(check_upgrade(&path).unwrap(), "schema 18: nothing to do");
    downgrade_to_17(&path).unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE election_policies; PRAGMA user_version = 16;")
        .unwrap();
    downgrade_to_15(&path, 1).unwrap();
    assert!(matches!(
        downgrade_to_15(&path, 1),
        Err(StoreError::Schema(_))
    ));
    let c = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(user_version(&c), 15);
    let blobs: i64 = c
        .query_row("SELECT count(*) FROM package_blobs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(blobs, 2);
    drop(c);
    assert!(check_upgrade(&path).unwrap().starts_with("schema 15 to 18"));
    let conn = open(&path).unwrap();
    assert_eq!(user_version(&conn), NODE_SCHEMA_VERSION);
    assert_eq!(
        package_bytes(&conn, &eid, 0, 1).unwrap(),
        Some(2u32.to_le_bytes().repeat(2))
    );
}

/// A schema 17 file as that build wrote it, holding one verified election in `state`, a
/// committed package and a cached freeze ack.
fn v17_file(name: &str, state: &str) -> PathBuf {
    let path = tmpdir(name).join("warden.db");
    let c = rusqlite::Connection::open(&path).unwrap();
    for ddl in [NODE_SCHEMA, NODE_SCHEMA_15, NODE_SCHEMA_16, NODE_SCHEMA_17] {
        c.execute_batch(ddl).unwrap();
    }
    let eid = verified_election(&c, state);
    c.execute_batch(&format!(
        "INSERT INTO batches (election_id, batch_no, d_b, prev_head, k, committed, voters)
             VALUES (x'{e}', 0, x'{z}', x'{z}', 1, 1, 1);
         INSERT INTO package_bodies (id, election_id, pkg_digest, bytes) VALUES (1, x'{e}', x'{z}', x'01');
         INSERT INTO packages (election_id, batch_no, position, pkg_digest, voter_id, cast_at, body_id)
             VALUES (x'{e}', 0, 0, x'{z}', x'{z}', 0, 1);
         INSERT INTO freeze_ack (election_id, freeze, message) VALUES (x'{e}', x'00', x'0a');
         PRAGMA user_version = 17;",
        e = wardens_protocol::wire::hex32(&eid),
        z = wardens_protocol::wire::hex32(&[0u8; 32]),
    ))
    .unwrap();
    path
}

/// Inserts the verified election of [`params_fixture`] in `state`; returns its id.
fn verified_election(c: &rusqlite::Connection, state: &str) -> [u8; 32] {
    let mut p = params_fixture();
    p.flags = wardens_protocol::params::FLAG_VERIFIED;
    c.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, my_index, election_key, end_time, hub_state, created_at)
         VALUES (?1, ?2, x'00', 1, x'00', 0, ?3, 0)",
        params![p.election_id.as_slice(), p.canonical(), state],
    )
    .unwrap();
    p.election_id
}

fn columns(c: &rusqlite::Connection, table: &str) -> Vec<String> {
    c.prepare(&format!(
        "SELECT name FROM pragma_table_info('{table}') ORDER BY cid"
    ))
    .unwrap()
    .query_map([], |r| r.get(0))
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

/// Warden migration 17 to 18 (spec "Compatibility and rollout"): refused while an election is
/// live, the file byte for byte as it was; once it is finished, the new columns come and the
/// cached messages of the old protocol go.
#[test]
fn schema_18_migration_refused_with_a_live_election() {
    let path = v17_file("migrate_17_live", "voting");
    let before = std::fs::read(&path).unwrap();
    match open(&path) {
        Err(StoreError::Schema(m)) => {
            assert!(m.contains("schema 17 to 18 refused"), "{m}");
            assert!(m.contains("not finished (1 such)"), "{m}");
        }
        other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
    }
    assert_eq!(std::fs::read(&path).unwrap(), before, "untouched");

    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE elections SET hub_state = 'finished'", [])
        .unwrap();
    let conn = open(&path).unwrap();
    assert_eq!(user_version(&conn), 18);
    assert!(columns(&conn, "packages").contains(&"body_hash".to_string()));
    for c in ["body_hash", "body_id", "verified_at", "ann_seq"] {
        assert!(columns(&conn, "validated").contains(&c.to_string()), "{c}");
    }
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM freeze_ack"), 0);
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM packages"), 1);
    assert!(
        conn.execute("DELETE FROM freeze_ack", []).is_ok(),
        "nothing left to delete is fine"
    );
    conn.execute(
        "INSERT INTO freeze_ack (election_id, freeze, message) VALUES (x'07', x'00', x'00')",
        [],
    )
    .unwrap();
    assert!(
        conn.execute("DELETE FROM freeze_ack", []).is_err(),
        "append-only again"
    );
}

/// `warden check-upgrade` on a schema 17 file: names the live election and changes nothing; a
/// file whose elections are all finished is reported as the migration that would run.
#[test]
fn check_upgrade_17_to_18_names_a_live_election_and_changes_nothing() {
    let path = v17_file("check_17_live", "ready");
    let before = std::fs::read(&path).unwrap();
    let eid = wardens_protocol::wire::hex32(&[7u8; 32]);
    match check_upgrade(&path) {
        Err(StoreError::Schema(m)) => {
            assert!(m.contains("schema 17 to 18 refused"), "{m}");
            assert!(m.contains(&eid), "{m}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(std::fs::read(&path).unwrap(), before, "untouched");
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE elections SET hub_state = 'finished'", [])
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let m = check_upgrade(&path).unwrap();
    assert!(m.contains("schema 17 to 18"), "{m}");
    assert_eq!(std::fs::read(&path).unwrap(), before, "still untouched");
}

/// `warden downgrade-schema 17`: refused while an election is live; then exactly the schema 17
/// columns of `packages` and `validated`, the verified set's 17 columns kept, a body only the
/// set held deleted, and the next open migrates again.
#[test]
fn downgrade_18_to_17_drops_the_new_columns() {
    let dir = tmpdir("downgrade_18");
    let path = dir.join("warden.db");
    let conn = open(&path).unwrap();
    let eid = wardens_protocol::wire::hex32(&verified_election(&conn, "voting"));
    drop(conn);
    match downgrade_to_17(&path) {
        Err(StoreError::Schema(m)) => assert!(m.contains("not finished"), "{m}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    let conn = open(&path).unwrap();
    assert_eq!(user_version(&conn), 18);
    conn.execute_batch(&format!(
        "UPDATE elections SET hub_state = 'finished';
         INSERT INTO package_bodies (id, election_id, pkg_digest, bytes)
             VALUES (5, x'{eid}', x'{eid}', x'01');
         INSERT INTO validated (election_id, pkg_digest, voter_id, cast_at, seq, body_hash, body_id, verified_at, ann_seq)
             VALUES (x'{eid}', x'02', x'03', 4, 1, x'05', 5, 6, 7);"
    ))
    .unwrap();
    drop(conn);
    downgrade_to_17(&path).unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(user_version(&conn), 17);
    let fresh = rusqlite::Connection::open_in_memory().unwrap();
    for ddl in [NODE_SCHEMA, NODE_SCHEMA_15, NODE_SCHEMA_16, NODE_SCHEMA_17] {
        fresh.execute_batch(ddl).unwrap();
    }
    for table in ["packages", "validated"] {
        assert_eq!(columns(&conn, table), columns(&fresh, table), "{table}");
    }
    let indexes = |c: &rusqlite::Connection| -> Vec<String> {
        c.prepare("SELECT name FROM sqlite_schema WHERE type IN ('index', 'trigger') ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(indexes(&conn), indexes(&fresh));
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM validated WHERE seq = 1 AND cast_at = 4"
        ),
        1
    );
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM package_bodies"), 0);
    drop(conn);
    assert_eq!(user_version(&open(&path).unwrap()), 18);
}

/// A fixture policy (ν = 3) whose signed `ballot_rules` name proof suite `suite`.
fn policy_under(suite: [u8; 2]) -> wardens_ballot::params::StarkElectionParams {
    use wardens_ballot::params::{StarkElectionParams, rules_digest_for};
    let mode = wardens_ballot::mode::BallotMode {
        num_fields: 2,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 6,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    };
    let f = wardens_ballot::testing::fixture(3, 2, mode, 100, 4, 5);
    let p = &f.policy;
    let mut w = p.wardens.clone();
    w.ballot_rules = rules_digest_for(suite, &p.mode, p.max_weight, p.packing());
    StarkElectionParams::new(w, p.mode, p.max_weight).unwrap()
}

/// SPEC.md §13.2: an unfinished election of a legacy proof suite (`0xB6 0xC5`, `0xB6 0xC6`,
/// `0xB7 0xC7`) stops the start and `check-upgrade`, naming it, its suite and the count; once
/// finished, or for a current-suite election, the warden opens.
#[test]
fn a_live_legacy_suite_election_refuses_the_start() {
    use wardens_ballot::params::{LEGACY_PROOF_SUITES, PROOF_SUITE};
    let suites = [
        (PROOF_SUITE, false),
        (LEGACY_PROOF_SUITES[1], true),
        (LEGACY_PROOF_SUITES[2], true),
        (LEGACY_PROOF_SUITES[3], true),
    ];
    for (suite, refused) in suites {
        let dir = tmpdir(&format!("legacy_suite_{:02x}{:02x}", suite[0], suite[1]));
        let path = dir.join("warden.db");
        let p = policy_under(suite);
        let mut conn = open(&path).unwrap();
        insert_election(
            &mut conn,
            &p.wardens,
            b"sig",
            1,
            b"key",
            &[],
            &p.encode(),
            0,
        )
        .unwrap();
        drop(conn);
        let id = wardens_protocol::wire::hex32(&p.wardens.election_id);
        let named = |m: &str| {
            m.contains(&id)
                && m.contains(&format!("suite {:02x}{:02x} (1 such)", suite[0], suite[1]))
        };
        match (check_upgrade(&path), refused) {
            (Err(StoreError::Schema(m)), true) => assert!(named(&m), "{m}"),
            (Ok(m), false) => assert_eq!(m, "schema 18: nothing to do"),
            (other, _) => panic!("{suite:02x?}: {other:?}"),
        }
        match (open(&path), refused) {
            (Err(StoreError::Schema(m)), true) => assert!(named(&m), "{m}"),
            (Ok(_), false) => {}
            (other, _) => panic!("{suite:02x?}: {:?}", other.map(|_| ())),
        }
        if refused {
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute("UPDATE elections SET hub_state = 'finished'", [])
                .unwrap();
            assert_eq!(check_upgrade(&path).unwrap(), "schema 18: nothing to do");
            open(&path).unwrap();
        }
    }
}

/// Refusal order: a schema 17 file is refused for any unfinished election before the suite is
/// read, so a live legacy-suite one is named "not finished"; once finished the file moves to 18
/// and the suite check passes it.
#[test]
fn a_live_legacy_suite_election_at_schema_17_is_refused_as_unfinished() {
    let p = policy_under(wardens_ballot::params::LEGACY_PROOF_SUITES[1]);
    let path = tmpdir("legacy_suite_v17").join("warden.db");
    let c = rusqlite::Connection::open(&path).unwrap();
    for ddl in [NODE_SCHEMA, NODE_SCHEMA_15, NODE_SCHEMA_16, NODE_SCHEMA_17] {
        c.execute_batch(ddl).unwrap();
    }
    let eid = p.wardens.election_id;
    c.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, my_index, election_key, end_time, hub_state, created_at)
         VALUES (?1, ?2, x'00', 1, x'00', 0, 'ready', 0)",
        params![eid.as_slice(), p.wardens.canonical()],
    )
    .unwrap();
    c.execute(
        "INSERT INTO election_policies (election_id, policy) VALUES (?1, ?2)",
        params![eid.as_slice(), p.encode()],
    )
    .unwrap();
    c.execute_batch("PRAGMA user_version = 17;").unwrap();
    drop(c);
    let before = std::fs::read(&path).unwrap();
    for refusal in [check_upgrade(&path).map(|_| ()), open(&path).map(|_| ())] {
        match refusal {
            Err(StoreError::Schema(m)) => assert!(
                m.contains("schema 17 to 18 refused")
                    && m.contains("not finished (1 such)")
                    && !m.contains("suite"),
                "{m}"
            ),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
    assert_eq!(std::fs::read(&path).unwrap(), before, "untouched");
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE elections SET hub_state = 'finished'", [])
        .unwrap();
    assert_eq!(user_version(&open(&path).unwrap()), 18);
    assert_eq!(check_upgrade(&path).unwrap(), "schema 18: nothing to do");
}
