//! Retention at the warden (SPEC.md "Secrets and backups"): a schema 14 file migrates in place
//! with its live seeds usable, and `vacuum` switches an existing file to incremental
//! auto-vacuum, refused while an election holds a seed.
mod common;

use common::*;
use wardens_node::store::{self, AUTO_VACUUM_INCREMENTAL, NODE_SCHEMA_VERSION, StoreError};

fn pragma(c: &rusqlite::Connection, name: &str) -> i64 {
    c.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
        .unwrap()
}

/// Turns the harness's database back into a schema 14 file: no `purged` column.
fn downgrade_to_14(h: &Harness) {
    h.db()
        .execute_batch("ALTER TABLE elections DROP COLUMN purged; PRAGMA user_version = 14;")
        .unwrap();
}

#[tokio::test]
async fn a_schema_14_file_migrates_in_place_and_its_live_seed_keeps_working() {
    let mut h = Harness::new("migrate_14", election(&[0, 1, 2], 2, 2, 1, 3, 81));
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    h.node.idle().await;
    downgrade_to_14(&h);
    h.node = open_node(&h.dir, &h.hub, trusted_all());
    assert_eq!(pragma(&h.db(), "user_version"), NODE_SCHEMA_VERSION);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM elections WHERE purged = 0"),
        1
    );
    // The seed still opens: the next offer is acked and committed.
    let b = h.ballot(1, &[1]);
    h.commit(vec![b]).await;
    assert_eq!(
        h.count("SELECT COUNT(*) FROM batches WHERE committed = 1"),
        2
    );
}

#[test]
fn a_new_file_is_incremental_and_bounds_its_wal() {
    let dir = tmpdir("new_file_pragmas");
    let conn = store::open(&dir.join("warden.db")).unwrap();
    assert_eq!(pragma(&conn, "auto_vacuum"), AUTO_VACUUM_INCREMENTAL);
    assert_eq!(
        pragma(&conn, "journal_size_limit"),
        store::JOURNAL_SIZE_LIMIT
    );
}

/// A file of the previous schema, created without auto-vacuum, with `rows` blobs of 64 KiB.
fn old_file(name: &str, rows: i64) -> std::path::PathBuf {
    let dir = tmpdir(name);
    let path = dir.join("warden.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(store::NODE_SCHEMA).unwrap();
    conn.execute_batch("PRAGMA user_version = 14; CREATE TABLE filler (b BLOB);")
        .unwrap();
    for _ in 0..rows {
        conn.execute("INSERT INTO filler VALUES (zeroblob(65536))", [])
            .unwrap();
    }
    path
}

#[test]
fn vacuum_switches_an_old_file_to_incremental_and_gives_space_back() {
    let path = old_file("vacuum_old", 64);
    let conn = store::open(&path).unwrap();
    assert_eq!(
        pragma(&conn, "auto_vacuum"),
        0,
        "a pragma cannot switch a used file"
    );
    conn.execute("DELETE FROM filler", []).unwrap();
    drop(conn);
    let v = store::vacuum(&path).unwrap();
    assert!(v.after < v.before / 4, "{v:?}");
    let conn = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(pragma(&conn, "auto_vacuum"), AUTO_VACUUM_INCREMENTAL);
    assert_eq!(pragma(&conn, "user_version"), NODE_SCHEMA_VERSION);
    // Now a delete followed by incremental_vacuum shrinks the file without another VACUUM.
    for _ in 0..64 {
        conn.execute("INSERT INTO filler VALUES (zeroblob(65536))", [])
            .unwrap();
    }
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    let full = std::fs::metadata(&path).unwrap().len();
    conn.execute("DELETE FROM filler", []).unwrap();
    // Each step of the pragma frees one page: run it to the end.
    let mut stmt = conn.prepare("PRAGMA incremental_vacuum").unwrap();
    let mut rows = stmt.query([]).unwrap();
    while rows.next().unwrap().is_some() {}
    drop(rows);
    drop(stmt);
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() < full / 4);
}

#[tokio::test]
async fn vacuum_is_refused_while_an_election_holds_a_seed() {
    let mut h = Harness::new("vacuum_live", election(&[0, 1, 2], 2, 2, 1, 3, 82));
    h.ready().await;
    match wardens_node::vacuum(&h.dir) {
        Err(wardens_node::NodeError::Store(StoreError::Vacuum(m))) => {
            assert!(m.contains("seed"), "{m}")
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(pragma(&h.db(), "auto_vacuum"), AUTO_VACUUM_INCREMENTAL);
}
