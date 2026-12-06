//! Hub sqlite store (D9, D7.8 hub rules): immutable manifest and exclusion set, log uniqueness.
use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::params;
use wardens_hub::admission::AdmittedBatch;
use wardens_hub::custody::InFlight;
use wardens_hub::store as hub_store;
use wardens_hub::store::HubStoreError;
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::ExclusionReport;
use wardens_protocol::wire::AdmissionError;

fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("wardens-hub-store")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn hub_manifest_and_exclusion_set_are_stored_once() {
    let dir = tmpdir("hub");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [3u8; 32];
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, genesis) VALUES (?1, x'00', x'00', 'ready', 0, ?2)",
        params![eid.as_slice(), [4u8; 32].as_slice()],
    ).unwrap();
    let m = hub_store::close_and_store_manifest(&mut conn, &eid, 10).unwrap();
    assert_eq!((m.batch_count, m.manifest_head), (0, [4u8; 32]));
    assert_eq!(
        hub_store::close_and_store_manifest(&mut conn, &eid, 11).unwrap(),
        m
    );
    assert!(
        conn.execute("UPDATE manifests SET bytes = x'00'", [])
            .is_err()
    );
    let report = ExclusionReport {
        election_id: eid,
        index: 1,
        manifest_head: [4; 32],
        bad: vec![[5; 32]],
        sig: vec![],
    };
    hub_store::insert_report(&conn, &report, 12).unwrap();
    let set = hub_store::freeze_exclusion_set(&mut conn, &eid, 13).unwrap();
    assert_eq!(set.excluded, vec![[5u8; 32]]);
    let late = ExclusionReport {
        index: 2,
        bad: vec![[6; 32]],
        ..report.clone()
    };
    hub_store::insert_report(&conn, &late, 14).unwrap();
    drop(conn);
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    assert_eq!(
        hub_store::freeze_exclusion_set(&mut conn, &eid, 15).unwrap(),
        set
    );
    let frozen: Vec<(u8, i64)> = conn
        .prepare("SELECT idx, frozen FROM exclusion_reports ORDER BY idx")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(frozen, vec![(1, 1), (2, 0)]);
    let state: String = conn
        .query_row("SELECT state FROM elections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(state, ElectionState::Tallying.as_db_str());
}

fn ready_election(conn: &rusqlite::Connection, eid: [u8; 32], genesis: [u8; 32]) {
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, genesis) VALUES (?1, x'00', x'00', 'ready', 0, ?2)",
        params![eid.as_slice(), genesis.as_slice()],
    )
    .unwrap();
}

#[test]
fn manifest_insert_is_rejected_by_trigger_on_update() {
    let dir = tmpdir("triggers");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [8u8; 32];
    ready_election(&conn, eid, [4; 32]);
    let m = hub_store::close_and_store_manifest(&mut conn, &eid, 1).unwrap();
    // A second row, an update and a delete are all refused; the stored bytes stay.
    assert!(
        conn.execute(
            "INSERT INTO manifests (election_id, bytes) VALUES (?1, x'00')",
            params![eid.as_slice()]
        )
        .is_err()
    );
    assert!(
        conn.execute("UPDATE manifests SET bytes = x'00'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM manifests", []).is_err());
    assert_eq!(hub_store::stored_manifest(&conn, &eid).unwrap(), Some(m));
    let set = hub_store::freeze_exclusion_set(&mut conn, &eid, 2).unwrap();
    assert!(
        conn.execute("UPDATE exclusion_sets SET bytes = x'00'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM exclusion_sets", []).is_err());
    assert_eq!(
        hub_store::stored_exclusion_set(&conn, &eid).unwrap(),
        Some(set)
    );
    // A close in a later state returns the stored manifest unchanged, never a new one.
    assert_eq!(
        hub_store::close_and_store_manifest(&mut conn, &eid, 3)
            .unwrap()
            .manifest_head,
        [4; 32]
    );
}

fn inflight(
    batch_no: u32,
    prev_head: [u8; 32],
    rows: &[([u8; 32], [u8; 32], [u8; 32])],
) -> InFlight {
    InFlight {
        batch_no,
        prev_head,
        d_b: [batch_no as u8 + 100; 32],
        k: rows.len() as u32,
        batch: Arc::new(AdmittedBatch {
            packages: rows.iter().map(|(d, _, _)| d.to_vec()).collect(),
            digests: rows.iter().map(|(d, _, _)| *d).collect(),
            handles: rows.iter().map(|(_, v, _)| *v).collect(),
            nonces: rows.iter().map(|(_, _, n)| *n).collect(),
            proofs: vec![],
            openings: rows.iter().map(|_| None).collect(),
            sealed: rows.iter().map(|_| None).collect(),
        }),
        acks: Default::default(),
        nacked: Default::default(),
        spent: Default::default(),
        readmitted: Default::default(),
        parked: Default::default(),
        deadline: tokio::time::Instant::now(),
    }
}

fn cert(inf: &InFlight, eid: [u8; 32]) -> CustodyCertificate {
    CustodyCertificate {
        election_id: eid,
        batch_no: inf.batch_no,
        prev_head: inf.prev_head,
        d_b: inf.d_b,
        k: inf.k,
        acks: vec![],
    }
}

#[test]
fn commit_batch_enforces_unique_digest_and_nonce() {
    let dir = tmpdir("unique");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [9u8; 32];
    let genesis = [1u8; 32];
    ready_election(&conn, eid, genesis);
    assert_eq!(
        hub_store::log_len_and_head(&conn, &eid).unwrap(),
        (0, genesis)
    );

    let b0 = inflight(
        0,
        genesis,
        &[
            ([10; 32], [20; 32], [30; 32]),
            ([11; 32], [21; 32], [31; 32]),
        ],
    );
    hub_store::commit_batch(&mut conn, &eid, &b0, &cert(&b0, eid), &[50; 32], 1).unwrap();
    assert_eq!(
        hub_store::log_len_and_head(&conn, &eid).unwrap(),
        (1, [50; 32])
    );

    // Same pkgDigest again, and the same (voter_id, nonce) under a new digest: both refused by
    // the UNIQUE constraints, nothing of the batch is inserted.
    let dup_digest = inflight(
        1,
        [50; 32],
        &[
            ([12; 32], [22; 32], [32; 32]),
            ([10; 32], [23; 32], [33; 32]),
        ],
    );
    assert!(
        hub_store::commit_batch(
            &mut conn,
            &eid,
            &dup_digest,
            &cert(&dup_digest, eid),
            &[51; 32],
            2
        )
        .is_err()
    );
    let dup_nonce = inflight(1, [50; 32], &[([13; 32], [20; 32], [30; 32])]);
    assert!(
        hub_store::commit_batch(
            &mut conn,
            &eid,
            &dup_nonce,
            &cert(&dup_nonce, eid),
            &[51; 32],
            2
        )
        .is_err()
    );
    assert_eq!(
        hub_store::log_len_and_head(&conn, &eid).unwrap(),
        (1, [50; 32])
    );
    let n_pkgs: u32 = conn
        .query_row("SELECT COUNT(*) FROM log_packages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n_pkgs, 2);

    // The admission pre-check names DuplicatePackage before ReusedNonce.
    let found = hub_store::digest_or_nonce_in_log(
        &conn,
        &eid,
        &[[10; 32], [13; 32], [14; 32], [11; 32]],
        &[
            ([20; 32], [30; 32]),
            ([20; 32], [30; 32]),
            ([24; 32], [34; 32]),
            ([99; 32], [99; 32]),
        ],
    )
    .unwrap();
    assert_eq!(
        found,
        vec![
            (0, AdmissionError::DuplicatePackage),
            (1, AdmissionError::ReusedNonce),
            (3, AdmissionError::DuplicatePackage),
        ]
    );

    // A batch at the wrong position is refused.
    let skip = inflight(2, [50; 32], &[([15; 32], [25; 32], [35; 32])]);
    assert!(matches!(
        hub_store::commit_batch(&mut conn, &eid, &skip, &cert(&skip, eid), &[52; 32], 3),
        Err(HubStoreError::InvalidState(ElectionState::Ready))
    ));

    // After the manifest no entry can be appended (D7.0 / preflight F4).
    let m = hub_store::close_and_store_manifest(&mut conn, &eid, 4).unwrap();
    assert_eq!((m.batch_count, m.manifest_head), (1, [50; 32]));
    let late = inflight(1, [50; 32], &[([16; 32], [26; 32], [36; 32])]);
    assert!(matches!(
        hub_store::commit_batch(&mut conn, &eid, &late, &cert(&late, eid), &[53; 32], 5),
        Err(HubStoreError::InvalidState(ElectionState::Closing))
    ));
    assert_eq!(hub_store::log_entries(&conn, &eid).unwrap().len(), 1);
}

#[test]
fn hub_schema_is_versioned_and_newer_versions_are_refused() {
    let dir = tmpdir("schema_version");
    let path = dir.join("hub.db");
    let version = |c: &rusqlite::Connection| {
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    // An unversioned database gets stamped with its rows kept.
    {
        let old = rusqlite::Connection::open(&path).unwrap();
        old.execute_batch(hub_store::HUB_SCHEMA).unwrap();
        old.execute(
            "INSERT INTO elections (election_id, params, organizer_sig, state, created_at) VALUES (?1, x'00', x'00', 'ready', 0)",
            params![[1u8; 32].as_slice()],
        )
        .unwrap();
        assert_eq!(version(&old), 0);
    }
    let conn = hub_store::open(&path).unwrap();
    assert_eq!(version(&conn), hub_store::HUB_SCHEMA_VERSION);
    assert_eq!(
        hub_store::election_state(&conn, &[1u8; 32]).unwrap(),
        Some(ElectionState::Ready)
    );
    conn.pragma_update(None, "user_version", hub_store::HUB_SCHEMA_VERSION + 1)
        .unwrap();
    drop(conn);
    assert!(matches!(
        hub_store::open(&path),
        Err(HubStoreError::Schema(_))
    ));
}

#[test]
fn hub_schema_v1_migrates_with_proof_storage() {
    let dir = tmpdir("schema_v1_to_v2");
    let path = dir.join("hub.db");
    let (eid, genesis) = ([7u8; 32], [1u8; 32]);
    let b0 = inflight(0, genesis, &[([10; 32], [20; 32], [30; 32])]);
    // A version 1 database: one committed batch and no `log_proofs` table.
    {
        let old = rusqlite::Connection::open(&path).unwrap();
        old.execute_batch(hub_store::HUB_SCHEMA).unwrap();
        old.pragma_update(None, "user_version", 1).unwrap();
        ready_election(&old, eid, genesis);
        old.execute(
            "INSERT INTO log_entries (election_id, batch_no, prev_head, d_b, k, cert, log_head, committed_at)
             VALUES (?1, 0, ?2, ?3, 1, ?4, ?5, 0)",
            params![
                eid.as_slice(),
                genesis.as_slice(),
                b0.d_b.as_slice(),
                wardens_protocol::wire::encode(&cert(&b0, eid)).unwrap(),
                [50u8; 32].as_slice()
            ],
        )
        .unwrap();
        old.execute(
            "INSERT INTO log_packages (election_id, batch_no, position, pkg_digest, voter_id, nonce, bytes)
             VALUES (?1, 0, 0, ?2, ?3, ?4, ?2)",
            params![
                eid.as_slice(),
                [10u8; 32].as_slice(),
                [20u8; 32].as_slice(),
                [30u8; 32].as_slice()
            ],
        )
        .unwrap();
    }
    let mut conn = hub_store::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, hub_store::HUB_SCHEMA_VERSION);
    // The old batch is served unchanged, without proofs.
    let (entry, packages, proofs) = hub_store::batch(&conn, &eid, 0).unwrap().unwrap();
    assert_eq!((entry.batch_no, packages.len(), proofs.len()), (0, 1, 0));
    // A verified batch keeps one proof per package, in position order.
    let mut b1 = inflight(
        1,
        [50; 32],
        &[
            ([11; 32], [21; 32], [31; 32]),
            ([12; 32], [22; 32], [32; 32]),
        ],
    );
    Arc::get_mut(&mut b1.batch).unwrap().proofs = vec![vec![1; 5], vec![2; 9]];
    hub_store::commit_batch(&mut conn, &eid, &b1, &cert(&b1, eid), &[51; 32], 1).unwrap();
    let (_, _, proofs) = hub_store::batch(&conn, &eid, 1).unwrap().unwrap();
    assert_eq!(proofs, vec![vec![1; 5], vec![2; 9]]);
    drop(conn);
    // Reopening is a no-op.
    let conn = hub_store::open(&path).unwrap();
    assert_eq!(hub_store::log_entries(&conn, &eid).unwrap().len(), 2);
}

#[test]
fn hub_schema_v2_migrates_with_write_once_freeze_storage() {
    let dir = tmpdir("schema_v2_to_v3");
    let path = dir.join("hub.db");
    let (eid, genesis) = ([8u8; 32], [1u8; 32]);
    {
        let old = rusqlite::Connection::open(&path).unwrap();
        old.execute_batch(hub_store::HUB_SCHEMA).unwrap();
        old.execute_batch(hub_store::MIGRATE_V1_TO_V2).unwrap();
        old.pragma_update(None, "user_version", 2).unwrap();
        ready_election(&old, eid, genesis);
    }
    let conn = hub_store::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, hub_store::HUB_SCHEMA_VERSION);
    assert_eq!(hub_store::freeze_certificate(&conn, &eid).unwrap(), None);
    assert!(hub_store::freeze_acks(&conn, &eid).unwrap().is_empty());
    assert!(!hub_store::is_rejected(&conn, &eid, 1).unwrap());
    // A stored freeze is written once.
    conn.execute(
        "INSERT INTO freezes (election_id, counted_set_digest) VALUES (?1, ?2)",
        params![eid.as_slice(), [3u8; 32].as_slice()],
    )
    .unwrap();
    assert!(
        conn.execute(
            "UPDATE freezes SET counted_set_digest = ?2 WHERE election_id = ?1",
            params![eid.as_slice(), [4u8; 32].as_slice()],
        )
        .is_err()
    );
    // So are freeze acks and rejected partials (version 4 triggers).
    conn.execute(
        "INSERT INTO freeze_acks (election_id, idx, ack) VALUES (?1, 1, x'01')",
        params![eid.as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rejected_partials (election_id, idx, partial, reason, received_at)
         VALUES (?1, 1, x'01', 'r', 0)",
        params![eid.as_slice()],
    )
    .unwrap();
    for sql in [
        "UPDATE freeze_acks SET ack = x'02'",
        "DELETE FROM freeze_acks",
        "UPDATE rejected_partials SET reason = 'x'",
        "DELETE FROM rejected_partials",
    ] {
        assert!(conn.execute(sql, []).is_err(), "{sql}");
    }
}

#[test]
fn hub_schema_v3_gets_the_write_once_triggers() {
    let dir = tmpdir("schema_v3_to_v4");
    let path = dir.join("hub.db");
    {
        let old = rusqlite::Connection::open(&path).unwrap();
        old.execute_batch(hub_store::HUB_SCHEMA).unwrap();
        old.execute_batch(hub_store::MIGRATE_V1_TO_V2).unwrap();
        old.execute_batch(hub_store::MIGRATE_V2_TO_V3).unwrap();
        old.pragma_update(None, "user_version", 3).unwrap();
    }
    let conn = hub_store::open(&path).unwrap();
    let triggers: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'trigger' AND (name LIKE 'log_proofs_%'
             OR name LIKE 'freeze_acks_%' OR name LIKE 'partial_proofs_%' OR name LIKE 'rejected_partials_%')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(triggers, 8);
}

#[test]
fn hub_schema_v4_migrates_to_the_ready_tables_keeping_its_rows() {
    let dir = tmpdir("schema_v4_to_v5");
    let path = dir.join("hub.db");
    let eid = [6u8; 32];
    {
        // A real version 4 file: every earlier step, then a verified election past its freeze.
        let old = rusqlite::Connection::open(&path).unwrap();
        old.execute_batch(hub_store::HUB_SCHEMA).unwrap();
        old.execute_batch(hub_store::MIGRATE_V1_TO_V2).unwrap();
        old.execute_batch(hub_store::MIGRATE_V2_TO_V3).unwrap();
        old.execute_batch(hub_store::MIGRATE_V3_TO_V4).unwrap();
        old.pragma_update(None, "user_version", 4).unwrap();
        old.execute(
            "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, genesis) VALUES (?1, x'00', x'00', 'tallying', 0, ?2)",
            params![eid.as_slice(), [4u8; 32].as_slice()],
        )
        .unwrap();
        old.execute(
            "INSERT INTO freezes (election_id, counted_set_digest) VALUES (?1, ?2)",
            params![eid.as_slice(), [7u8; 32].as_slice()],
        )
        .unwrap();
    }
    let conn = hub_store::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, hub_store::HUB_SCHEMA_VERSION);
    assert_eq!(version, 9);
    let kept: Vec<u8> = conn
        .query_row("SELECT counted_set_digest FROM freezes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, vec![7u8; 32]);
    assert_eq!(
        hub_store::complete_readys(&conn, &eid).unwrap(),
        Vec::<u8>::new()
    );
    let triggers: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'trigger'
             AND (name LIKE 'readys_%' OR name LIKE 'complaints_%')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(triggers, 5);
    // Opening again is a no-op.
    drop(conn);
    hub_store::open(&path).unwrap();
}

#[test]
fn hub_schema_v5_as_first_released_migrates_to_v6() {
    use wardens_protocol::complaint::complaint_digest;
    let dir = tmpdir("schema_v5_to_v6");
    let path = dir.join("hub.db");
    let eid = [5u8; 32];
    {
        // A version 5 file as 2c111e1 wrote it: a Ready stored with its checked proof.
        let old = rusqlite::Connection::open(&path).unwrap();
        old.execute_batch(hub_store::HUB_SCHEMA).unwrap();
        old.execute_batch(hub_store::MIGRATE_V1_TO_V2).unwrap();
        old.execute_batch(hub_store::MIGRATE_V2_TO_V3).unwrap();
        old.execute_batch(hub_store::MIGRATE_V3_TO_V4).unwrap();
        old.execute_batch(hub_store::MIGRATE_V4_TO_V5).unwrap();
        old.pragma_update(None, "user_version", 5).unwrap();
        old.execute(
            "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, genesis) VALUES (?1, x'00', x'00', 'closing', 0, ?2)",
            params![eid.as_slice(), [4u8; 32].as_slice()],
        )
        .unwrap();
        old.execute(
            "INSERT INTO readys (election_id, idx, ready, frozen, received_at) VALUES (?1, 2, x'01', 0, 1)",
            params![eid.as_slice()],
        )
        .unwrap();
        old.execute(
            "INSERT INTO complaints (election_id, idx, pkg_digest, proof) VALUES (?1, 2, ?2, x'0a0b')",
            params![eid.as_slice(), [9u8; 32].as_slice()],
        )
        .unwrap();
    }
    let conn = hub_store::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, hub_store::HUB_SCHEMA_VERSION);
    // The Ready was stored with every proof: complete. The proof keeps its bytes and gets its
    // digest; the new tables exist.
    let complete: i64 = conn
        .query_row("SELECT complete FROM readys WHERE idx = 2", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(complete, 1);
    let (proof, pd): (Vec<u8>, Vec<u8>) = conn
        .query_row("SELECT proof, proof_digest FROM complaints", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(proof, vec![0x0a, 0x0b]);
    assert_eq!(pd, complaint_digest(&proof).to_vec());
    assert_eq!(
        hub_store::complaint(&conn, &eid, 2, &[9; 32]).unwrap(),
        Some(proof)
    );
    let held: i64 = conn
        .query_row("SELECT COUNT(*) FROM quarantine", [], |r| r.get(0))
        .unwrap();
    assert_eq!(held, 0);
    assert!(conn.execute("DELETE FROM complaints", []).is_err());
    let deadline: Option<i64> = conn
        .query_row("SELECT tally_deadline_at FROM elections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(deadline, None);
}

#[test]
fn hub_schema_v6_migrates_to_the_hidden_revote_tables() {
    let dir = tmpdir("schema_v6_to_v7");
    let path = dir.join("hub.db");
    let eid = [6u8; 32];
    {
        // A version 6 file: today's layout without the version 7 and 8 tables, with the voter
        // index.
        let c = hub_store::open(&path).unwrap();
        ready_election(&c, eid, [4; 32]);
        c.execute_batch(
            "DROP TABLE dummies; DROP TABLE openings; DROP TABLE flag_keys;
             DROP TABLE zero_packages; DROP TABLE selections; ALTER TABLE freezes DROP COLUMN freeze;
             CREATE INDEX quarantine_by_voter ON quarantine(election_id, voter_id);",
        )
        .unwrap();
        c.pragma_update(None, "user_version", 6).unwrap();
    }
    let conn = hub_store::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 9);
    assert_eq!(
        hub_store::election_state(&conn, &eid).unwrap(),
        Some(ElectionState::Ready)
    );
    let index: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'quarantine_by_voter'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(index, 0, "no per-voter index on the quarantine");
    // The new tables hold sealed bytes only, and secrets are deleted with the election.
    hub_store::store_opening(&conn, &eid, &[3; 32], b"sealed-opening").unwrap();
    assert_eq!(
        hub_store::opening(&conn, &eid, &[3; 32]).unwrap(),
        Some(b"sealed-opening".to_vec())
    );
    hub_store::store_flag_key(&conn, &eid, 1, b"ct", &[5; 32], b"sealed-kf").unwrap();
    conn.execute(
        "INSERT INTO dummies (election_id, voter_id, sealed) VALUES (?1, ?2, x'5EA1')",
        params![eid.as_slice(), [7u8; 32].as_slice()],
    )
    .unwrap();
    assert_eq!(hub_store::secret_rows(&conn, &eid).unwrap(), 3);
    assert_eq!(
        hub_store::dummy_secrets(&conn, &eid).unwrap(),
        vec![([7; 32], vec![0x5E, 0xA1])]
    );
    let mut conn = conn;
    hub_store::fail(
        &mut conn,
        &eid,
        wardens_protocol::state::FailReason::TallyTimeout,
    )
    .unwrap();
    assert_eq!(hub_store::secret_rows(&conn, &eid).unwrap(), 0);
    // The public parts stay: the dummy ids and the flag-key tags.
    assert_eq!(hub_store::dummy_list(&conn, &eid).unwrap(), vec![[7; 32]]);
    assert_eq!(
        hub_store::flag_offer(&conn, &eid, 1).unwrap(),
        Some((b"ct".to_vec(), [5; 32]))
    );
    assert!(hub_store::dummy_secrets(&conn, &eid).unwrap().is_empty());
}

#[test]
fn hub_schema_v7_with_plaintext_secrets_is_refused() {
    let dir = tmpdir("schema_v7_plain");
    let path = dir.join("hub.db");
    let eid = [7u8; 32];
    {
        // A pre-release version 7 file: plaintext opening columns, one row in them.
        let c = hub_store::open(&path).unwrap();
        ready_election(&c, eid, [4; 32]);
        c.execute_batch(
            "DROP TABLE openings; DROP TABLE zero_packages; DROP TABLE selections;
             CREATE TABLE openings (election_id BLOB, pkg_digest BLOB, voter_id BLOB, rho BLOB);
             ALTER TABLE dummies DROP COLUMN sealed; ALTER TABLE flag_keys DROP COLUMN kf_sealed;
             ALTER TABLE freezes DROP COLUMN freeze;
             ALTER TABLE dummies ADD COLUMN sk BLOB; ALTER TABLE dummies ADD COLUMN credential BLOB;
             ALTER TABLE flag_keys ADD COLUMN kf BLOB;",
        )
        .unwrap();
        c.execute(
            "INSERT INTO openings VALUES (?1, x'03', x'01', x'02')",
            params![eid.as_slice()],
        )
        .unwrap();
        c.pragma_update(None, "user_version", 7).unwrap();
    }
    match hub_store::open(&path) {
        Err(hub_store::HubStoreError::Schema(why)) => assert!(why.contains("plaintext"), "{why}"),
        other => panic!("expected a schema refusal, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn pre_release_hub_layouts_are_refused_with_a_clear_error() {
    let dir = tmpdir("schema_pre_release");
    let five = dir.join("five.db");
    {
        // Schema 5 as a pre-release build changed it in place (Ready completeness added).
        let old = rusqlite::Connection::open(&five).unwrap();
        old.execute_batch(hub_store::HUB_SCHEMA).unwrap();
        old.execute_batch(hub_store::MIGRATE_V1_TO_V2).unwrap();
        old.execute_batch(hub_store::MIGRATE_V2_TO_V3).unwrap();
        old.execute_batch(hub_store::MIGRATE_V3_TO_V4).unwrap();
        old.execute_batch(hub_store::MIGRATE_V4_TO_V5).unwrap();
        old.execute_batch("ALTER TABLE readys ADD COLUMN complete INTEGER NOT NULL DEFAULT 0")
            .unwrap();
        old.pragma_update(None, "user_version", 5).unwrap();
    }
    let e = hub_store::open(&five).expect_err("refused").to_string();
    assert!(e.contains("pre-release") && e.contains("version 5"), "{e}");
    let six = dir.join("six.db");
    {
        let c = hub_store::open(&six).unwrap();
        c.execute_batch("ALTER TABLE elections DROP COLUMN close_requested_at;")
            .unwrap();
    }
    let e = hub_store::open(&six).expect_err("refused").to_string();
    assert!(e.contains("pre-release") && e.contains("version 6"), "{e}");
}

#[test]
fn quarantine_holds_every_package_on_its_own_within_its_bounds() {
    use hub_store::{Hold, QuarantineIn};
    use wardens_protocol::wire::PackageStatus;
    let dir = tmpdir("quarantine");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [7u8; 32];
    ready_election(&conn, eid, [4; 32]);
    let q = |d: u8, v: u8| QuarantineIn {
        digest: [d; 32],
        handle: [v; 32],
        nonce: [d; 32],
        package: b"pkg",
        proof: b"proof",
        opening: None,
    };
    // max 3 held, at most 2 per warden not yet offered.
    let hold = |c: &mut rusqlite::Connection, d: u8, v: u8, i: u8| {
        hub_store::hold(c, &eid, &q(d, v), i, 1, 3, 2).unwrap()
    };
    let held = Hold::Held;
    assert_eq!(hold(&mut conn, 1, 1, 2), held);
    assert_eq!(
        hold(&mut conn, 1, 1, 3),
        held,
        "a second NACK adds its index"
    );
    assert_eq!(
        hub_store::package_status(&conn, &eid, &[1; 32]).unwrap(),
        PackageStatus::Quarantined {
            nacked_by: vec![2, 3]
        }
    );
    // A second package of the same identity is held on its own: nothing is per voter (B1).
    assert_eq!(hold(&mut conn, 2, 1, 3), held);
    assert!(matches!(
        hub_store::package_status(&conn, &eid, &[1; 32]).unwrap(),
        PackageStatus::Quarantined { .. }
    ));
    assert_eq!(
        hub_store::held_package(&conn, &eid, &[1; 32]).unwrap(),
        Some(b"pkg".to_vec())
    );
    assert!(hub_store::in_quarantine(&conn, &eid, &[1; 32]).unwrap());
    // Warden 3 holds 2 (packages 1 and 2): its next NACK holds nothing.
    assert_eq!(hold(&mut conn, 3, 3, 3), Hold::WardenCap);
    assert_eq!(hold(&mut conn, 3, 3, 2), held);
    assert_eq!(hold(&mut conn, 4, 4, 4), Hold::Full, "3 held");
    // Package 1 leaves through a complaint, so packages 3 and 4 fit.
    hub_store::insert_complaint(&conn, &eid, 2, &[1; 32], b"c1").unwrap();
    assert!(hub_store::reject_held(&conn, &eid, &[1; 32], 2).unwrap());
    assert_eq!(
        hub_store::package_status(&conn, &eid, &[2; 32]).unwrap(),
        PackageStatus::Quarantined { nacked_by: vec![3] },
        "rejecting one package of an identity leaves its others held"
    );
    assert_eq!(hold(&mut conn, 4, 4, 2), held);
    // Offered for re-admission, a package no longer counts against its NACKers' cap.
    hub_store::mark_offered(&conn, &eid, &[[2; 32]]).unwrap();
    assert_eq!(
        hub_store::held_since(&conn, &eid, i64::MAX).unwrap(),
        vec![[2; 32], [3; 32], [4; 32]]
    );
    let loaded = hub_store::load_held(&conn, &eid, &[[9; 32], [2; 32], [3; 32]], 9).unwrap();
    assert_eq!(
        loaded.len(),
        1,
        "cut by bytes, at least one, unknown skipped"
    );
    assert_eq!(loaded[0].digest, [2; 32]);
    // A complaint rejects a held package for good.
    hub_store::insert_complaint(&conn, &eid, 2, &[4; 32], b"c").unwrap();
    assert!(hub_store::reject_held(&conn, &eid, &[4; 32], 2).unwrap());
    assert_eq!(
        hub_store::package_status(&conn, &eid, &[4; 32]).unwrap(),
        PackageStatus::Rejected {
            index: 2,
            proof: b"c".to_vec()
        }
    );
    assert!(!hub_store::reject_held(&conn, &eid, &[4; 32], 3).unwrap());
    assert_eq!(
        hold(&mut conn, 4, 9, 3),
        Hold::Full,
        "a rejected package is not held again"
    );
    // Logging package 2 re-admits it in the commit transaction (a strike for warden 3, its
    // only NACKer); package 3 of the identity that package 8 has stays held.
    let b0 = inflight(
        0,
        [4; 32],
        &[([2; 32], [1; 32], [2; 32]), ([8; 32], [3; 32], [8; 32])],
    );
    hub_store::commit_batch(&mut conn, &eid, &b0, &cert(&b0, eid), &[50; 32], 1).unwrap();
    assert!(matches!(
        hub_store::package_status(&conn, &eid, &[3; 32]).unwrap(),
        PackageStatus::Quarantined { .. }
    ));
    let flags = hub_store::warden_flags(&conn, &eid).unwrap();
    assert_eq!(flags.get(&3), Some(&(1, false)));
    assert_eq!(flags.get(&2), None);
    // Warden 3's proof of package 2 comes late: that strike is reversed; a complaint of a
    // warden that did not NACK it reverses nothing.
    assert!(hub_store::insert_complaint(&conn, &eid, 3, &[2; 32], b"late").unwrap());
    assert!(!hub_store::insert_complaint(&conn, &eid, 3, &[2; 32], b"again").unwrap());
    assert!(hub_store::reverse_strike(&conn, &eid, 3, &[2; 32]).unwrap());
    assert!(!hub_store::reverse_strike(&conn, &eid, 2, &[2; 32]).unwrap());
    assert_eq!(
        hub_store::warden_flags(&conn, &eid).unwrap()[&3],
        (0, false)
    );
    assert!(
        conn.execute("UPDATE warden_flags SET reversed = 0", [])
            .is_err()
    );
    let (state, bytes): (String, Vec<u8>) = conn
        .query_row(
            "SELECT state, package FROM quarantine WHERE pkg_digest = ?1",
            [[2u8; 32].as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((state.as_str(), bytes.len()), ("readmitted", 0));
    assert_eq!(
        hub_store::held_since(&conn, &eid, i64::MAX).unwrap(),
        vec![[3; 32]]
    );
    // Flags never go back; a ban is stored.
    hub_store::ban(&conn, &eid, 3).unwrap();
    assert_eq!(hub_store::warden_flags(&conn, &eid).unwrap()[&3], (0, true));
    assert!(
        conn.execute("UPDATE warden_flags SET banned = 0", [])
            .is_err()
    );
    assert!(
        conn.execute("UPDATE warden_flags SET strikes = 0", [])
            .is_err()
    );
    // Rows are kept; final rows never change; a held row's bytes never change.
    assert!(conn.execute("DELETE FROM quarantine", []).is_err());
    assert!(
        conn.execute(
            "UPDATE quarantine SET state = 'held' WHERE state = 'rejected'",
            []
        )
        .is_err()
    );
    assert_eq!(hold(&mut conn, 6, 6, 4), held);
    assert!(
        conn.execute(
            "UPDATE quarantine SET package = X'00' WHERE state = 'held'",
            []
        )
        .is_err()
    );
}

#[test]
fn the_tally_deadline_is_set_after_the_close_and_only_moves_later() {
    let dir = tmpdir("deadline-trigger");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [7u8; 32];
    ready_election(&conn, eid, [4; 32]);
    assert!(
        hub_store::set_tally_deadline(&conn, &eid, 100).is_err(),
        "not closed"
    );
    hub_store::close_and_store_manifest(&mut conn, &eid, 3).unwrap();
    hub_store::set_tally_deadline(&conn, &eid, 100).unwrap();
    assert!(
        hub_store::set_tally_deadline(&conn, &eid, 100).is_ok(),
        "unchanged"
    );
    assert!(hub_store::set_tally_deadline(&conn, &eid, 99).is_err());
    hub_store::set_tally_deadline(&conn, &eid, 101).unwrap();
}

#[test]
fn readys_complete_with_their_complaints_and_freeze_to_their_union() {
    use wardens_protocol::complaint::{Ready, ReadyEntry, complaint_digest};
    let dir = tmpdir("readys");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [9u8; 32];
    ready_election(&conn, eid, [4; 32]);
    hub_store::close_and_store_manifest(&mut conn, &eid, 1).unwrap();
    // The store keeps what the worker checked; it does not check signatures itself.
    let ready = |index: u8, listed: &[u8]| Ready {
        election_id: eid,
        index,
        batch_count: 0,
        manifest_head: [4; 32],
        unopenable: listed
            .iter()
            .map(|d| ReadyEntry {
                digest: [*d; 32],
                proof_digest: complaint_digest(&[*d, index]),
            })
            .collect(),
        sig: vec![],
    };
    let proof = |d: u8, index: u8| vec![d, index];
    // A complaint may come before its Ready; the Ready completes with the last one.
    hub_store::insert_complaint(&conn, &eid, 1, &[5; 32], &proof(5, 1)).unwrap();
    let (_, complete) = hub_store::insert_ready(&mut conn, &ready(1, &[5, 6]), 2).unwrap();
    assert!(!complete);
    let first = hub_store::stored_ready(&conn, &eid, 1).unwrap().unwrap().0;
    assert_eq!(
        hub_store::missing_complaints(&conn, &eid, &first).unwrap(),
        vec![[6; 32]]
    );
    // A proof other than the signed one does not complete it.
    hub_store::insert_complaint(&conn, &eid, 1, &[6; 32], b"other").unwrap();
    assert!(
        !hub_store::complete_if_ready(&conn, &eid, 1)
            .unwrap()
            .unwrap()
            .1
    );
    // The first Ready per warden is kept.
    let (kept, _) = hub_store::insert_ready(&mut conn, &ready(1, &[7]), 3).unwrap();
    assert_eq!(kept, first);
    let (_, complete) = hub_store::insert_ready(&mut conn, &ready(2, &[]), 4).unwrap();
    assert!(complete);
    for d in [6, 8] {
        hub_store::insert_complaint(&conn, &eid, 3, &[d; 32], &proof(d, 3)).unwrap();
    }
    let (_, complete) = hub_store::insert_ready(&mut conn, &ready(3, &[6, 8]), 5).unwrap();
    assert!(complete);
    assert_eq!(hub_store::complete_readys(&conn, &eid).unwrap(), vec![2, 3]);
    // X is the union of the complete Ready messages only.
    let set = hub_store::freeze_readys(&mut conn, &eid, 6).unwrap();
    assert_eq!(set.excluded, vec![[6; 32], [8; 32]]);
    assert_eq!(hub_store::freeze_readys(&mut conn, &eid, 7).unwrap(), set);
    assert_eq!(
        hub_store::frozen_ready_indices(&conn, &eid).unwrap(),
        vec![2, 3]
    );
    // No complaint of a frozen Ready can be added afterwards; others still can.
    assert!(hub_store::insert_complaint(&conn, &eid, 3, &[9; 32], &proof(9, 3)).is_err());
    hub_store::insert_complaint(&conn, &eid, 1, &[9; 32], &proof(9, 1)).unwrap();
    assert!(conn.execute("UPDATE readys SET ready = x'00'", []).is_err());
    assert!(conn.execute("UPDATE readys SET frozen = 0", []).is_err());
    assert!(conn.execute("UPDATE readys SET complete = 0", []).is_err());
    assert!(conn.execute("DELETE FROM readys", []).is_err());
    assert!(
        conn.execute("UPDATE complaints SET proof = x'00'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM complaints", []).is_err());
}

#[test]
fn handle_and_nonce_stay_reserved_across_the_quarantine() {
    // R5: a held or rejected package reserves its (handle, nonce) like a logged one, and a held
    // package whose digest or (handle, nonce) got logged meanwhile is dropped on its own.
    use hub_store::QuarantineIn;
    let dir = tmpdir("reserved");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [5u8; 32];
    let genesis = [1u8; 32];
    ready_election(&conn, eid, genesis);
    let q = |d: u8, h: u8, n: u8| QuarantineIn {
        digest: [d; 32],
        handle: [h; 32],
        nonce: [n; 32],
        package: b"pkg",
        proof: b"proof",
        opening: None,
    };
    hub_store::hold(&mut conn, &eid, &q(1, 2, 3), 1, 1, 10, 10).unwrap();
    assert!(hub_store::nonce_reserved(&conn, &eid, &[2; 32], &[3; 32]).unwrap());
    assert!(!hub_store::nonce_reserved(&conn, &eid, &[2; 32], &[4; 32]).unwrap());
    // A conflict recovered from before the rule: the held package's (handle, nonce) is logged
    // under another digest. Only that package is dropped.
    hub_store::hold(&mut conn, &eid, &q(7, 8, 9), 1, 1, 10, 10).unwrap();
    let b = inflight(0, genesis, &[([6; 32], [2; 32], [3; 32])]);
    hub_store::commit_batch(&mut conn, &eid, &b, &cert(&b, eid), &[50; 32], 2).unwrap();
    assert_eq!(
        hub_store::drop_conflicting_held(&conn, &eid).unwrap(),
        vec![[1; 32]]
    );
    assert!(matches!(
        hub_store::package_status(&conn, &eid, &[7; 32]).unwrap(),
        wardens_protocol::wire::PackageStatus::Quarantined { .. }
    ));
}

#[test]
fn hub_schema_v8_with_secrets_sealed_in_the_old_format_is_refused() {
    let dir = tmpdir("schema_v8_old_seal");
    let path = dir.join("hub.db");
    let eid = [8u8; 32];
    {
        // A pre-release version 8 file: plaintext columns still there, one sealed opening.
        let c = hub_store::open(&path).unwrap();
        ready_election(&c, eid, [4; 32]);
        c.execute_batch(
            "ALTER TABLE dummies ADD COLUMN sk BLOB; ALTER TABLE dummies ADD COLUMN credential BLOB;
             ALTER TABLE flag_keys ADD COLUMN kf BLOB;",
        )
        .unwrap();
        hub_store::store_opening(&c, &eid, &[3; 32], b"blake3-sealed").unwrap();
        c.pragma_update(None, "user_version", 8).unwrap();
    }
    match hub_store::open(&path) {
        Err(hub_store::HubStoreError::Schema(why)) => assert!(why.contains("pre-release"), "{why}"),
        other => panic!("expected a schema refusal, got {:?}", other.map(|_| ())),
    }
    // Without sealed rows the same file migrates.
    let dir = tmpdir("schema_v8_empty");
    let path = dir.join("hub.db");
    {
        let c = hub_store::open(&path).unwrap();
        c.execute_batch(
            "ALTER TABLE dummies ADD COLUMN sk BLOB; ALTER TABLE dummies ADD COLUMN credential BLOB;
             ALTER TABLE flag_keys ADD COLUMN kf BLOB;",
        )
        .unwrap();
        c.pragma_update(None, "user_version", 8).unwrap();
    }
    hub_store::open(&path).unwrap();
}
