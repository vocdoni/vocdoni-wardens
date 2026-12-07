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
        nonce: Some([tag.wrapping_add(200); 32]),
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

/// The unversioned (version 0) warden schema, as shipped before `package_blobs`.
const V0_SCHEMA: &str = r#"
CREATE TABLE elections (
    election_id       BLOB PRIMARY KEY CHECK (length(election_id) = 32),
    params            BLOB NOT NULL,
    organizer_sig     BLOB NOT NULL,
    my_index          INTEGER NOT NULL CHECK (my_index BETWEEN 1 AND 16),
    election_key      BLOB NOT NULL,
    genesis           BLOB,
    end_time          INTEGER NOT NULL,
    hub_state         TEXT NOT NULL,
    closing_seen      INTEGER NOT NULL DEFAULT 0,
    halted            INTEGER NOT NULL DEFAULT 0,
    secrets_destroyed INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL
) STRICT;
CREATE TABLE batches (
    election_id BLOB NOT NULL REFERENCES elections(election_id),
    batch_no    INTEGER NOT NULL CHECK (batch_no >= 0),
    d_b         BLOB NOT NULL,
    prev_head   BLOB NOT NULL,
    k           INTEGER NOT NULL CHECK (k >= 1),
    committed   INTEGER NOT NULL DEFAULT 0 CHECK (committed IN (0, 1)),
    log_head    BLOB,
    PRIMARY KEY (election_id, batch_no)
) STRICT;
CREATE TABLE packages (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    position    INTEGER NOT NULL,
    pkg_digest  BLOB NOT NULL,
    voter_id    BLOB NOT NULL,
    bytes       BLOB NOT NULL,
    status      TEXT CHECK (status IN ('ok', 'bad_transport')),
    PRIMARY KEY (election_id, batch_no, position),
    FOREIGN KEY (election_id, batch_no) REFERENCES batches(election_id, batch_no) ON DELETE CASCADE
) STRICT;
CREATE INDEX packages_by_digest ON packages(election_id, pkg_digest);
CREATE TABLE acks (
    election_id BLOB NOT NULL,
    batch_no    INTEGER NOT NULL,
    d_b         BLOB NOT NULL,
    ack         BLOB NOT NULL,
    PRIMARY KEY (election_id, batch_no, d_b)
) STRICT;
CREATE TABLE tally_manifest (
    election_id   BLOB PRIMARY KEY,
    batch_count   INTEGER NOT NULL,
    manifest_head BLOB NOT NULL
) STRICT;
CREATE TABLE tally_exclusion (
    election_id      BLOB PRIMARY KEY,
    manifest_head    BLOB NOT NULL,
    exclusion_digest BLOB NOT NULL,
    excluded         BLOB NOT NULL
) STRICT;
CREATE TABLE exclusion_report (
    election_id BLOB PRIMARY KEY,
    message     BLOB NOT NULL
) STRICT;
CREATE TABLE tally_output (
    election_id BLOB PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('partial', 'abstain')),
    message     BLOB NOT NULL
) STRICT;
CREATE TRIGGER tally_manifest_immutable BEFORE UPDATE ON tally_manifest
BEGIN SELECT RAISE(ABORT, 'tally_manifest is immutable'); END;
CREATE TRIGGER tally_exclusion_immutable BEFORE UPDATE ON tally_exclusion
BEGIN SELECT RAISE(ABORT, 'tally_exclusion is immutable'); END;
CREATE TRIGGER tally_output_immutable BEFORE UPDATE ON tally_output
BEGIN SELECT RAISE(ABORT, 'tally_output is immutable'); END;
CREATE TRIGGER tally_output_no_delete BEFORE DELETE ON tally_output
BEGIN SELECT RAISE(ABORT, 'tally_output is append-only'); END;
"#;

fn count(conn: &rusqlite::Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn user_version(conn: &rusqlite::Connection) -> i64 {
    count(conn, "PRAGMA user_version")
}

#[test]
fn version0_database_is_migrated_in_place() {
    let dir = tmpdir("migrate_v0");
    let path = dir.join("warden.db");
    let eid = [5u8; 32];
    {
        let old = rusqlite::Connection::open(&path).unwrap();
        old.pragma_update(None, "journal_mode", "WAL").unwrap();
        old.execute_batch(V0_SCHEMA).unwrap();
        old.execute(
            "INSERT INTO elections (election_id, params, organizer_sig, my_index, election_key, end_time, hub_state, created_at)
             VALUES (?1, x'00', x'00', 1, x'00', 0, 'closing', 0)",
            params![eid.as_slice()],
        )
        .unwrap();
        for (n, committed) in [(0u32, 1), (1, 0)] {
            old.execute(
                "INSERT INTO batches (election_id, batch_no, d_b, prev_head, k, committed, log_head)
                 VALUES (?1, ?2, ?3, x'00', 3, ?4, ?5)",
                params![
                    eid.as_slice(),
                    n,
                    [n as u8 + 1; 32].as_slice(),
                    committed,
                    (committed == 1).then_some([7u8; 32].as_slice())
                ],
            )
            .unwrap();
            for pos in 0..3u32 {
                let tag = (n * 3 + pos) as u8;
                let status = match pos {
                    0 => Some("ok"),
                    1 => Some("bad_transport"),
                    _ => None,
                };
                old.execute(
                    "INSERT INTO packages (election_id, batch_no, position, pkg_digest, voter_id, bytes, status)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        eid.as_slice(),
                        n,
                        pos,
                        [tag; 32].as_slice(),
                        [tag.wrapping_add(100); 32].as_slice(),
                        vec![tag; 9000],
                        status
                    ],
                )
                .unwrap();
            }
        }
        old.execute(
            "INSERT INTO tally_output (election_id, kind, message) VALUES (?1, 'partial', x'0102')",
            params![eid.as_slice()],
        )
        .unwrap();
        assert_eq!(user_version(&old), 0);
    }

    let mut conn = open(&path).unwrap();
    assert_eq!(user_version(&conn), NODE_SCHEMA_VERSION);
    let columns: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('packages') ORDER BY cid")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!columns.iter().any(|c| c == "bytes"), "{columns:?}");
    assert_eq!(
        count(&conn, "SELECT COUNT(*) FROM pragma_foreign_key_check"),
        0
    );
    assert_eq!(
        conn.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    // Every blob, status and row survived.
    for n in 0..2u32 {
        for pos in 0..3u32 {
            let tag = (n * 3 + pos) as u8;
            assert_eq!(
                package_bytes(&conn, &eid, n, pos).unwrap(),
                Some(vec![tag; 9000])
            );
        }
    }
    let logged = logged_packages(&conn, &eid).unwrap();
    let statuses: Vec<_> = logged.iter().map(|(_, s)| *s).collect();
    assert_eq!(
        statuses,
        vec![Some(Status::Ok), Some(Status::BadTransport), None]
    );
    assert_eq!(logged[2].0.voter_id, [102u8; 32]);
    assert_eq!(bad_digests(&conn, &eid).unwrap(), vec![[1u8; 32]]);
    let un = unopened(&conn, &eid, None, 10).unwrap();
    assert_eq!(
        un.iter()
            .map(|u| (u.batch_no, u.position))
            .collect::<Vec<_>>(),
        vec![(0, 2), (1, 2)]
    );
    assert_eq!(un[1].bytes, vec![5u8; 9000]);
    assert!(matches!(
        publish_once(&mut conn, &eid, OutputKind::Partial, || panic!("published")),
        Ok(b) if b == vec![1, 2]
    ));
    // The pending batch still cascades: replacing it drops its packages and blobs.
    store_pending(&mut conn, &eid, 1, &[7; 32], &[9; 32], &[pkg(40)]).unwrap();
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM packages"), 4);
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM package_blobs"), 4);
    drop(conn);
    // Reopening a migrated database is a no-op.
    let conn = open(&path).unwrap();
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM package_blobs"), 4);
}

#[test]
fn newer_or_unknown_schemas_are_refused() {
    let dir = tmpdir("refuse_schema");
    let newer = dir.join("newer.db");
    drop(open(&newer).unwrap());
    rusqlite::Connection::open(&newer)
        .unwrap()
        .pragma_update(None, "user_version", NODE_SCHEMA_VERSION + 1)
        .unwrap();
    assert!(matches!(open(&newer), Err(StoreError::Schema(_))));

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
    store_pending(&mut conn, &eid, 0, &[0; 32], &[1; 32], &packages).unwrap();
    // The unopened scan walks the partial index, never the blob table.
    let plan: Vec<String> = conn
        .prepare(
            "EXPLAIN QUERY PLAN
             SELECT p.batch_no, p.position, p.pkg_digest, b.bytes
             FROM packages p
             JOIN package_blobs b
               ON b.election_id = p.election_id AND b.batch_no = p.batch_no AND b.position = p.position
             WHERE p.election_id = ?1 AND p.status IS NULL AND (?2 IS NULL OR p.batch_no = ?2)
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
    let other = Freeze {
        counted_set_digest: [4; 32],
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

#[test]
fn version1_and_2_databases_gain_freeze_acks_and_nonces() {
    for from in [1i64, 2] {
        let dir = tmpdir(&format!("migrate_v{from}"));
        let path = dir.join("warden.db");
        let eid = [9u8; 32];
        {
            let mut conn = node_with_election(&dir, eid);
            let mut bytes = vec![0u8; 120];
            bytes[65..97].copy_from_slice(&[7; 32]);
            let row = PackageRow {
                digest: [1; 32],
                voter_id: [2; 32],
                nonce: Some([7; 32]),
                bytes,
            };
            store_pending(&mut conn, &eid, 0, &[0; 32], &[5; 32], &[row]).unwrap();
            // Back to the older layout: no nonce column, and before version 2 no freeze_ack.
            conn.execute_batch(
                "DROP INDEX packages_by_nonce; ALTER TABLE packages DROP COLUMN nonce;",
            )
            .unwrap();
            if from == 1 {
                conn.execute_batch(
                    "DROP TRIGGER freeze_ack_immutable; DROP TRIGGER freeze_ack_no_delete;
                     DROP TABLE freeze_ack;",
                )
                .unwrap();
            }
            conn.pragma_update(None, "user_version", from).unwrap();
        }
        let conn = open(&path).unwrap();
        assert_eq!(user_version(&conn), NODE_SCHEMA_VERSION);
        let nonce: Vec<u8> = conn
            .query_row("SELECT nonce FROM packages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(nonce, vec![7u8; 32], "filled from the stored bytes");
        assert_eq!(acked_freeze(&conn, &eid).unwrap(), None);
        assert_eq!(
            count(
                &conn,
                "SELECT COUNT(*) FROM sqlite_schema WHERE name IN ('packages_by_nonce', 'freeze_ack_immutable')"
            ),
            2
        );
    }
}

#[test]
fn version4_complaints_get_their_proof_digests() {
    let dir = tmpdir("schema_v4_to_v5");
    let path = dir.join("warden.db");
    drop(open(&path).unwrap());
    {
        // Back to the version 4 layout, with one proved complaint.
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "ALTER TABLE complaints DROP COLUMN proof_digest;
             ALTER TABLE complaints DROP COLUMN uploaded;
             DROP TABLE quarantine;",
        )
        .unwrap();
        c.execute(
            "INSERT INTO complaints (election_id, pkg_digest, batch_no, position, state, proof)
             VALUES (?1, ?2, 0, 0, 'proved', x'0102')",
            params![[1u8; 32].as_slice(), [2u8; 32].as_slice()],
        )
        .unwrap();
        c.pragma_update(None, "user_version", 4).unwrap();
    }
    let conn = open(&path).unwrap();
    assert_eq!(user_version(&conn), NODE_SCHEMA_VERSION);
    assert_eq!(NODE_SCHEMA_VERSION, 6);
    assert_eq!(
        complaint_proof_digest(&conn, &[1; 32], &[2; 32]).unwrap(),
        Some(wardens_protocol::complaint::complaint_digest(&[1, 2]))
    );
    assert_eq!(
        pending_uploads(&conn, &[1; 32], 10).unwrap(),
        vec![[2u8; 32]]
    );
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM quarantine"), 0);
}

#[test]
fn complaints_of_logged_packages_come_first_and_resolved_ones_stop() {
    let dir = tmpdir("complaint_order");
    let eid = [4u8; 32];
    let mut conn = node_with_election(&dir, eid);
    let genesis = [0xAA; 32];
    // Two packages NACKed at custody (quarantined), then one logged package.
    quarantine_packages(&mut conn, &eid, &[([8; 32], vec![8]), ([9; 32], vec![9])]).unwrap();
    store_pending(&mut conn, &eid, 0, &genesis, &[2; 32], &[pkg(2)]).unwrap();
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
fn the_census_is_stored_with_the_election_and_survives_a_version_5_migration() {
    use wardens_protocol::params::CensusEntry;
    let dir = tmpdir("census");
    let path = dir.join("warden.db");
    let eid = [6u8; 32];
    {
        // A version 5 database knows no census: the table comes with the upgrade.
        let conn = node_with_election(&dir, eid);
        conn.execute_batch("DROP TABLE census").unwrap();
        conn.pragma_update(None, "user_version", 5).unwrap();
    }
    let mut conn = open(&path).unwrap();
    assert_eq!(user_version(&conn), NODE_SCHEMA_VERSION);
    assert!(!has_census(&conn, &eid).unwrap(), "stored before: none");
    let params = wardens_protocol::params::ElectionParams {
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
        census_root: [0; 32],
        census_size: 2,
        committee: vec![[0; 32]],
    };
    let entries = vec![
        CensusEntry::unit([1; 32]),
        CensusEntry {
            voter_id: [2; 32],
            weight: 3,
        },
    ];
    insert_election(&mut conn, &params, b"sig", 1, b"key", &entries, 0).unwrap();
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
