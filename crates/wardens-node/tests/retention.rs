//! Retention at the warden (SPEC.md "Secrets and backups", "Retention"): a schema 14 file
//! migrates in place once every election in it is finished and verified, and is refused
//! untouched otherwise; `vacuum` switches an existing file to
//! incremental auto-vacuum, refused while an election holds a seed; every seed-destruction path
//! ends in a purge that leaves only the minimal record, in bounded, resumable transactions; an
//! unreachable hub is logged at `warn` once per outage.
mod common;

use common::*;
use rusqlite::params;
use wardens_node::reconcile::{FailureStreak, HubReach};
use wardens_node::store::{self, AUTO_VACUUM_INCREMENTAL, NODE_SCHEMA_VERSION, StoreError};
use wardens_protocol::ElectionId;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::wire::{HubToWarden, WardenToHub};

fn pragma(c: &rusqlite::Connection, name: &str) -> i64 {
    c.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
        .unwrap()
}

/// Turns the harness's database back into a schema 17 file, as `store::downgrade_to_17` does
/// but whatever the elections' states.
fn downgrade_to_17(h: &Harness) {
    h.db()
        .execute_batch(
            "DROP TRIGGER package_bodies_freed_by_validated;
             DROP TABLE validated;
             CREATE TABLE validated (
                 election_id BLOB NOT NULL,
                 pkg_digest  BLOB NOT NULL,
                 voter_id    BLOB NOT NULL,
                 cast_at     INTEGER NOT NULL,
                 seq         INTEGER NOT NULL,
                 PRIMARY KEY (election_id, pkg_digest)
             ) STRICT, WITHOUT ROWID;
             CREATE INDEX validated_by_voter ON validated(election_id, voter_id, seq);
             ALTER TABLE packages DROP COLUMN body_hash;
             PRAGMA user_version = 17;",
        )
        .unwrap();
}

/// Turns the harness's database back into a schema 16 file: no ballot policies.
fn downgrade_to_16(h: &Harness) {
    downgrade_to_17(h);
    h.db()
        .execute_batch("DROP TABLE election_policies; PRAGMA user_version = 16;")
        .unwrap();
}

/// Turns the harness's database back into a schema 14 file: no `purged` column.
fn downgrade_to_14(h: &Harness) {
    downgrade_to_16(h);
    h.db()
        .execute_batch(
            "INSERT INTO package_blobs (election_id, batch_no, position, bytes)
                 SELECT p.election_id, p.batch_no, p.position, d.bytes
                 FROM packages p JOIN package_bodies d ON d.id = p.body_id;
             DROP INDEX packages_by_body;
             ALTER TABLE packages DROP COLUMN body_id;
             DROP TABLE package_bodies;
             ALTER TABLE elections DROP COLUMN purged; PRAGMA user_version = 14;",
        )
        .unwrap();
}

/// AC5 (SPEC.md "Signals, timeouts and versions"): a schema 14 file holding a running election,
/// or a finished one without `FLAG_VERIFIED`, is refused naming it, by `open` and by
/// `check-upgrade`, and stays byte for byte as it was; once every election is finished and
/// verified it migrates to 17 with an empty policy table.
#[tokio::test]
async fn a_schema_14_file_migrates_only_when_every_election_is_finished_and_verified() {
    let mut h = Harness::new("migrate_14", election(&[0, 1, 2], 2, 2, 1, 3, 81));
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    h.node.idle().await;
    downgrade_to_14(&h);
    let path = h.dir.join(wardens_node::DB_FILE);
    let refused = |what: &str| {
        let before = std::fs::read(&path).unwrap();
        let named =
            |m: &str| m.contains(&wardens_protocol::wire::hex32(&h.e.eid())) && m.contains(what);
        match store::open(&path) {
            Err(StoreError::Schema(m)) => assert!(named(&m), "{m}"),
            other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
        }
        match wardens_node::check_upgrade(&h.dir) {
            Err(wardens_node::NodeError::Store(StoreError::Schema(m))) => assert!(named(&m), "{m}"),
            other => panic!("check-upgrade: {other:?}"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), before, "untouched");
    };
    refused("not finished (1 such)");
    // Finished, but stored without the flag (an election of an older build).
    let mut stock = h.e.params.clone();
    stock.flags = 0;
    h.db()
        .execute(
            "UPDATE elections SET hub_state = 'finished', params = ?1",
            [stock.canonical()],
        )
        .unwrap();
    refused("not verified (1 such)");
    h.db()
        .execute("UPDATE elections SET params = ?1", [h.e.params.canonical()])
        .unwrap();
    assert!(
        wardens_node::check_upgrade(&h.dir)
            .unwrap()
            .contains("election_policies")
    );
    h.node = open_node(&h.dir, &h.hub, &h.e);
    assert_eq!(pragma(&h.db(), "user_version"), NODE_SCHEMA_VERSION);
    assert_eq!(
        h.count("SELECT COUNT(*) FROM elections WHERE purged = 0"),
        1
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM election_policies"), 0);
}

/// Ruling R33: the cached outgoing messages of a schema 16 file hold protocol 11 variant
/// indices; every election in it is terminal, so the migration to 17 drops them all and keeps
/// the tables append-only.
#[tokio::test]
async fn the_migration_to_17_drops_the_cached_warden_messages() {
    let mut h = Harness::new("migrate_messages", election(&[0, 1, 2], 2, 2, 1, 3, 83));
    h.ready().await;
    h.node.idle().await;
    downgrade_to_16(&h);
    let eid = h.e.eid();
    let db = h.db();
    db.execute("UPDATE elections SET hub_state = 'finished'", [])
        .unwrap();
    for sql in [
        "INSERT INTO exclusion_report (election_id, message) VALUES (?1, x'09')",
        "INSERT INTO tally_output (election_id, kind, message) VALUES (?1, 'partial', x'04')",
        "INSERT INTO freeze_ack (election_id, freeze, message) VALUES (?1, x'00', x'0a')",
    ] {
        db.execute(sql, [eid.as_slice()]).unwrap();
    }
    drop(db);
    h.node = open_node(&h.dir, &h.hub, &h.e);
    assert_eq!(pragma(&h.db(), "user_version"), NODE_SCHEMA_VERSION);
    for table in ["exclusion_report", "tally_output", "freeze_ack"] {
        let n = h.count(&format!("SELECT COUNT(*) FROM {table}"));
        assert_eq!(n, 0, "{table}");
    }
    let db = h.db();
    db.execute(
        "INSERT INTO tally_output (election_id, kind, message) VALUES (?1, 'abstain', x'05')",
        [eid.as_slice()],
    )
    .unwrap();
    assert!(
        db.execute("DELETE FROM tally_output", []).is_err(),
        "append-only"
    );
}

/// A hard-killed warden leaves its last writes in the WAL; a refused open checks read-only, so
/// closing it does not checkpoint them into the file.
#[tokio::test]
async fn a_refused_file_keeps_its_wal() {
    let mut h = Harness::new("refuse_wal", election(&[0, 1, 2], 2, 2, 1, 3, 82));
    h.ready().await;
    h.node.idle().await;
    downgrade_to_16(&h);
    let src = h.dir.join(wardens_node::DB_FILE);
    // Copied while a writer holds pages the WAL has not given back: what a hard kill leaves.
    let writer = rusqlite::Connection::open(&src).unwrap();
    writer.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
    writer
        .execute_batch("CREATE TABLE late (x INTEGER); INSERT INTO late VALUES (1);")
        .unwrap();
    let dir = tmpdir("refuse_wal_copy");
    let name = |ext: &str| format!("{}{ext}", wardens_node::DB_FILE);
    for ext in ["", "-wal", "-shm"] {
        std::fs::copy(h.dir.join(name(ext)), dir.join(name(ext))).unwrap();
    }
    drop(writer);
    let files = || ["", "-wal"].map(|ext| std::fs::read(dir.join(name(ext))).ok());
    let before = files();
    assert!(before[1].as_ref().is_some_and(|w| !w.is_empty()));
    match store::open(&dir.join(name(""))) {
        Err(StoreError::Schema(m)) => assert!(m.contains("not finished"), "{m}"),
        other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
    }
    assert!(files() == before, "the refused open checkpointed the WAL");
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

/// Tables of per-election data the purge empties.
const PURGED: [&str; 12] = [
    "batches",
    "packages",
    "package_blobs",
    "package_bodies",
    "own_cts",
    "acks",
    "census",
    "quarantine",
    "quarantine_cts",
    "complaints",
    "validated",
    "election_policies",
];

/// A ready election with one committed batch, one quarantined package and one complaint.
async fn with_data(name: &str, seed: u64) -> Harness {
    let mut h = Harness::new(name, election(&[0, 1, 2], 2, 2, 1, 3, seed));
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    h.node.idle().await;
    let eid = h.e.eid();
    h.db()
        .execute_batch(&format!(
            "INSERT INTO quarantine VALUES (x'{e}', zeroblob(32), x'01');
             INSERT INTO complaints (election_id, pkg_digest, batch_no, position, state)
                 VALUES (x'{e}', zeroblob(32), -1, -1, 'pending');",
            e = wardens_protocol::wire::hex32(&eid)
        ))
        .unwrap();
    for t in [
        "batches",
        "packages",
        "package_bodies",
        "acks",
        "census",
        "quarantine",
    ] {
        assert!(h.count(&format!("SELECT COUNT(*) FROM {t}")) > 0, "{t}");
    }
    h
}

fn set_end(h: &Harness, end: i64) {
    h.db()
        .execute("UPDATE elections SET end_time = ?1", [end])
        .unwrap();
}

/// After destruction and the purge only the minimal record is left, nothing in memory.
fn assert_minimal(h: &Harness, path: &str) {
    let eid = h.e.eid();
    assert_eq!(h.node.purge_destroyed().unwrap(), vec![eid], "{path}");
    assert!(read_node_seed(&h.dir, &eid).is_none(), "{path}");
    for t in PURGED {
        assert_eq!(
            h.count(&format!("SELECT COUNT(*) FROM {t}")),
            0,
            "{path}: {t}"
        );
    }
    assert_eq!(
        h.count("SELECT COUNT(*) FROM elections WHERE secrets_destroyed = 1 AND purged = 1"),
        1,
        "{path}"
    );
    #[cfg(feature = "test-hooks")]
    assert_eq!(h.node.checked_offer_entries(&eid), 0, "{path}");
    assert!(
        h.node.purge_destroyed().unwrap().is_empty(),
        "{path}: idempotent"
    );
}

#[tokio::test]
async fn every_destruction_path_ends_in_a_purge_to_the_minimal_record() {
    let now = now() as i64;
    // Terminal pushes after `end`: Finished and Failed.
    let pushes = [
        HubToWarden::Finished {
            election_id: [0; 32],
        },
        HubToWarden::ElectionFailed {
            election_id: [0; 32],
            reason: FailReason::TallyTimeout,
        },
    ];
    for (i, push) in pushes.into_iter().enumerate() {
        let h = with_data(&format!("purge_push_{i}"), 90 + i as u64).await;
        set_end(&h, now - 60);
        let push = match push {
            HubToWarden::Finished { .. } => HubToWarden::Finished {
                election_id: h.e.eid(),
            },
            _ => HubToWarden::ElectionFailed {
                election_id: h.e.eid(),
                reason: FailReason::TallyTimeout,
            },
        };
        assert_eq!(h.node.handle_push(push).await, Some(WardenToHub::Ok));
        assert_minimal(&h, &format!("push {i}"));
    }
    // Expiry at end + MAX_TALLY_DEADLINE.
    let h = with_data("purge_expiry", 92).await;
    set_end(&h, expired_end(30));
    assert_eq!(h.node.expire_due().unwrap(), vec![h.e.eid()]);
    assert_minimal(&h, "expiry");
    // Start-up with a terminal state recorded and the seed still there.
    let mut h = with_data("purge_startup", 93).await;
    h.db()
        .execute("UPDATE elections SET hub_state = 'finished'", [])
        .unwrap();
    h.node = open_node(&h.dir, &h.hub, &h.e);
    h.node.destroy_terminal_on_startup().unwrap();
    assert_minimal(&h, "start-up");
    // Reconcile: the hub reports Finished after `end`.
    let h = with_data("purge_reconcile", 94).await;
    set_end(&h, now - 60);
    h.hub
        .with(|s| s.info.as_mut().unwrap().state = ElectionState::Finished);
    assert!(h.node.reconcile_all().await.is_empty());
    assert_minimal(&h, "reconcile");
}

#[tokio::test]
async fn an_interrupted_purge_keeps_the_seed_destroyed_and_the_next_start_finishes_it() {
    let mut h = with_data("purge_interrupted", 95).await;
    let eid = h.e.eid();
    set_end(&h, expired_end(30));
    assert_eq!(h.node.expire_due().unwrap(), vec![eid]);
    // One transaction of the purge, then the process stops.
    let mut c = store::open(&h.dir.join(wardens_node::DB_FILE)).unwrap();
    assert!(!store::purge_step(&mut c, &eid).unwrap());
    drop(c);
    assert_eq!(h.count("SELECT purged FROM elections"), 0);
    assert!(read_node_seed(&h.dir, &eid).is_none());
    h.node = open_node(&h.dir, &h.hub, &h.e);
    h.node.destroy_terminal_on_startup().unwrap();
    assert_minimal(&h, "resumed");
}

/// A destroyed election of `packages` packages of 16 KiB, in batches of 1000, written directly.
fn synthetic(conn: &rusqlite::Connection, eid: ElectionId, packages: u32) {
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, my_index, election_key,
             end_time, hub_state, secrets_destroyed, created_at)
         VALUES (?1, ?2, x'00', 1, x'00', 0, 'finished', 1, 0)",
        params![
            eid.as_slice(),
            election(&[0, 1, 2], 2, 2, 1, 1, 7).params.canonical()
        ],
    )
    .unwrap();
    for b in 0..packages.div_ceil(1000) {
        conn.execute(
            "INSERT INTO batches (election_id, batch_no, d_b, prev_head, k, committed, voters)
             VALUES (?1, ?2, zeroblob(32), zeroblob(32), 1000, 1, 0)",
            params![eid.as_slice(), b],
        )
        .unwrap();
    }
    for i in 0..packages {
        let (b, p) = (i / 1000, i % 1000);
        conn.execute(
            "INSERT INTO packages (election_id, batch_no, position, pkg_digest, voter_id, cast_at)
             VALUES (?1, ?2, ?3, randomblob(32), randomblob(32), 0)",
            params![eid.as_slice(), b, p],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO package_blobs VALUES (?1, ?2, ?3, randomblob(16384))",
            params![eid.as_slice(), b, p],
        )
        .unwrap();
    }
}

#[test]
fn a_purge_transaction_deletes_at_most_purge_packages_and_never_a_live_election() {
    let dir = tmpdir("purge_bounded");
    let mut conn = store::open(&dir.join("warden.db")).unwrap();
    let eid = [0x51; 32];
    synthetic(&conn, eid, 3000);
    let count = |c: &rusqlite::Connection, t: &str| -> i64 {
        c.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
            .unwrap()
    };
    let mut steps = 0;
    let mut left = count(&conn, "packages");
    while !store::purge_step(&mut conn, &eid).unwrap() {
        steps += 1;
        let now = count(&conn, "packages");
        assert!(
            left - now <= i64::from(store::PURGE_PACKAGES),
            "step {steps}"
        );
        left = now;
    }
    // Three package chunks, then the batch rows; the last step sets the flag.
    assert_eq!(steps, 4);
    assert_eq!(count(&conn, "package_blobs") + count(&conn, "batches"), 0);
    conn.execute("UPDATE elections SET secrets_destroyed = 0", [])
        .unwrap();
    assert!(matches!(
        store::purge_step(&mut conn, &eid),
        Err(StoreError::Corrupt(_))
    ));
}

#[tokio::test]
async fn the_purge_gives_the_space_back() {
    let h = Harness::new("purge_shrinks", election(&[0, 1, 2], 2, 2, 1, 3, 96));
    let path = h.dir.join(wardens_node::DB_FILE);
    let eid = [0x52; 32];
    synthetic(&h.db(), eid, 3000);
    let c = h.db();
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    let full = std::fs::metadata(&path).unwrap().len();
    assert_eq!(h.node.purge_destroyed().unwrap(), vec![eid]);
    let after = std::fs::metadata(&path).unwrap().len();
    assert!(after < full / 4, "{full} -> {after}");
    assert_eq!(
        std::fs::metadata(h.dir.join("warden.db-wal"))
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn an_outage_warns_once_and_logs_its_end_once() {
    let r = HubReach::default();
    assert_eq!(r.reached(), None, "a reached hub ends no outage");
    let warned: Vec<u32> = (1..=50u32).filter(|_| r.failed()).collect();
    assert_eq!(warned, vec![1], "only the first failure of an outage warns");
    assert!(r.reached().is_some(), "the first answer ends the outage");
    assert_eq!(r.reached(), None);
    assert!(r.failed(), "a new outage warns again");
    assert_eq!(r.outages(), 2);
}

/// A hub that answers, even with a status or body the warden cannot use, is not an outage: such
/// failures stay at `warn` each time.
#[tokio::test]
async fn a_bad_answer_is_not_an_outage() {
    let mut h = Harness::new(
        "reconcile_bad_answer",
        election(&[0, 1, 2], 2, 2, 1, 3, 101),
    );
    h.ready().await;
    let eid = h.e.eid();
    h.hub.with(|s| s.bad_answer = true);
    for _ in 0..3 {
        h.node.reconcile_hinted(&eid, None).await;
    }
    assert_eq!(h.node.hub_outages(), 0);
    h.hub
        .with(|s| (s.bad_answer, s.unreachable) = (false, true));
    h.node.reconcile_hinted(&eid, None).await;
    assert_eq!(h.node.hub_outages(), 1);
}

#[tokio::test]
async fn reconcile_warns_once_per_outage_whatever_the_failures() {
    let mut h = Harness::new("reconcile_outage", election(&[0, 1, 2], 2, 2, 1, 3, 98));
    h.ready().await;
    let eid = h.e.eid();
    h.hub.with(|s| s.unreachable = true);
    for _ in 0..7 {
        h.node.reconcile_hinted(&eid, None).await;
        h.node.reconcile_all().await;
    }
    assert_eq!(h.node.hub_outages(), 1);
    h.hub.with(|s| s.unreachable = false);
    h.node.reconcile_hinted(&eid, None).await;
    h.hub.with(|s| s.unreachable = true);
    h.node.reconcile_hinted(&eid, None).await;
    assert_eq!(
        h.node.hub_outages(),
        2,
        "an answer between failures starts a new outage"
    );
}

#[tokio::test]
async fn reconcile_counts_transport_failures_and_never_polls_a_destroyed_election() {
    let mut h = Harness::new("reconcile_streak", election(&[0, 1, 2], 2, 2, 1, 3, 97));
    h.ready().await;
    let eid = h.e.eid();
    h.hub.with(|s| s.unreachable = true);
    let mut streak = FailureStreak::default();
    for n in 1..=6 {
        h.node.reconcile_counted(&eid, None, &mut streak).await;
        assert_eq!(streak.0, n);
    }
    h.hub.with(|s| s.unreachable = false);
    h.node.reconcile_counted(&eid, None, &mut streak).await;
    assert_eq!(streak.0, 0, "a reached hub starts the count over");
    h.db()
        .execute("UPDATE elections SET secrets_destroyed = 1", [])
        .unwrap();
    h.hub.with(|s| s.unreachable = true);
    h.node.reconcile_counted(&eid, None, &mut streak).await;
    assert_eq!(streak.0, 0, "a destroyed election is not polled");
}

/// SPEC.md "Retention": vacuum steps that hold the database 1 ms per page shrink until they fit
/// the 100 ms budget, and none starts while a custody offer is handled.
#[cfg(feature = "test-hooks")]
mod paced_vacuum {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::*;
    use wardens_node::InFlightOffer;
    use wardens_node::hooks::NodeHooks;
    use wardens_protocol::vacuum::{FIRST_PAGES, HOLD_BUDGET};

    fn slow_steps(name: &str, seed: u64) -> (Harness, Arc<Mutex<Vec<i64>>>) {
        let mut h = Harness::new(name, election(&[0, 1, 2], 2, 2, 1, 3, seed));
        synthetic(&h.db(), [0x53; 32], 300);
        let sizes = Arc::new(Mutex::new(Vec::new()));
        let seen = sizes.clone();
        let hooks = NodeHooks {
            slow_vacuum_step: Some(Arc::new(move |pages| {
                seen.lock().unwrap().push(pages);
                std::thread::sleep(Duration::from_millis(u64::try_from(pages).unwrap()));
            })),
            ..Default::default()
        };
        h.node = open_node(&h.dir, &h.hub, &h.e).with_hooks(hooks);
        (h, sizes)
    }

    #[tokio::test]
    async fn slow_vacuum_steps_shrink_to_the_hold_budget() {
        let (h, sizes) = slow_steps("vacuum_paced", 99);
        assert_eq!(h.node.purge_destroyed().unwrap(), vec![[0x53; 32]]);
        let sizes = sizes.lock().unwrap().clone();
        assert!(sizes.len() > 4, "{sizes:?}");
        assert_eq!(sizes[..2], [FIRST_PAGES, FIRST_PAGES / 2], "{sizes:?}");
        let budget = i64::try_from(HOLD_BUDGET.as_millis()).unwrap();
        assert!(sizes[2..].iter().all(|&n| n <= budget), "{sizes:?}");
        assert_eq!(pragma(&h.db(), "freelist_count"), 0);
    }

    /// One purge pass on its own thread; one still running after 5 s is a failure (the offer
    /// is dropped first, so the pass can end).
    fn purge_within_5_s(h: &Harness, held: &mut Option<InFlightOffer>) -> Vec<ElectionId> {
        std::thread::scope(|s| {
            let (tx, rx) = std::sync::mpsc::channel();
            s.spawn(move || tx.send(h.node.purge_destroyed().unwrap()));
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(done) => done,
                Err(_) => {
                    held.take();
                    panic!("the purge pass waited for the custody offer");
                }
            }
        })
    }

    #[tokio::test]
    async fn the_vacuum_defers_to_a_custody_offer_and_purges_still_run() {
        let (h, sizes) = slow_steps("vacuum_paused", 100);
        let mut held = Some(h.node.custody_in_flight());
        assert_eq!(purge_within_5_s(&h, &mut held), vec![[0x53; 32]]);
        assert!(
            sizes.lock().unwrap().is_empty(),
            "a step ran during the offer"
        );
        // An election destroyed while the vacuum waits is purged at the next pass.
        synthetic(&h.db(), [0x54; 32], 10);
        assert_eq!(purge_within_5_s(&h, &mut held), vec![[0x54; 32]]);
        assert!(
            sizes.lock().unwrap().is_empty(),
            "a step ran during the offer"
        );
        held.take();
        assert!(purge_within_5_s(&h, &mut held).is_empty());
        assert!(!sizes.lock().unwrap().is_empty());
        assert_eq!(pragma(&h.db(), "freelist_count"), 0);
    }
}

/// SPEC.md "Retention": a destroyed election binds no manifest and signs no report, so its
/// purged log never reads as an empty one.
#[tokio::test]
async fn a_destroyed_election_binds_no_manifest_and_signs_no_report() {
    use wardens_protocol::tally::FinalManifest;
    let h = with_data("purged_no_manifest", 98).await;
    let (eid, real) = (h.e.eid(), h.manifest());
    let genesis = h.vks.as_ref().unwrap().genesis;
    set_end(&h, now() as i64 - 60);
    let failed = HubToWarden::ElectionFailed {
        election_id: eid,
        reason: FailReason::TallyTimeout,
    };
    assert_eq!(h.node.handle_push(failed).await, Some(WardenToHub::Ok));
    assert_eq!(h.node.purge_destroyed().unwrap(), vec![eid]);
    let empty = FinalManifest {
        election_id: eid,
        batch_count: 0,
        manifest_head: genesis,
    };
    for manifest in [empty, real] {
        let push = HubToWarden::TallyStart {
            manifest,
            close_sig: None,
        };
        let r = h.node.handle_push(push).await;
        assert!(matches!(r, Some(WardenToHub::Error { .. })), "{r:?}");
    }
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_manifest"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM exclusion_report"), 0);
}

/// `warden downgrade-schema` (SPEC.md "Signals, timeouts and versions"): schema 17 does not go
/// back; a version 16 file with a finished and a purged election goes back to exactly the schema
/// 14 columns, and the next open migrates again and purges the purged election again in one
/// transaction.
#[tokio::test]
async fn a_schema_16_file_goes_back_to_14_and_migrates_again() {
    let mut h = Harness::new("downgrade_15", election(&[0, 1, 2], 2, 2, 1, 3, 99));
    h.ready().await;
    let b = h.ballot(0, &[1]);
    h.commit(vec![b]).await;
    h.node.idle().await;
    let gone = [0x53; 32];
    synthetic(&h.db(), gone, 10);
    assert_eq!(h.node.purge_destroyed().unwrap(), vec![gone]);
    for to in [Some(16), Some(14)] {
        match wardens_node::downgrade_schema(&h.dir, to) {
            Err(wardens_node::NodeError::Store(StoreError::Schema(m))) => {
                assert!(m.contains("schema 17 does not go back"), "{m}")
            }
            other => panic!("{to:?}: {other:?}"),
        }
    }
    // One version back is 17, refused while the election runs.
    match wardens_node::downgrade_schema(&h.dir, None) {
        Err(wardens_node::NodeError::Store(StoreError::Schema(m))) => {
            assert!(m.contains("not finished"), "{m}")
        }
        other => panic!("None: {other:?}"),
    }
    assert_eq!(pragma(&h.db(), "user_version"), NODE_SCHEMA_VERSION);
    h.db()
        .execute("UPDATE elections SET hub_state = 'finished'", [])
        .unwrap();
    downgrade_to_16(&h);
    assert_eq!(
        wardens_node::downgrade_schema(&h.dir, Some(14)).unwrap(),
        14
    );
    let columns = |c: &rusqlite::Connection| -> Vec<String> {
        c.prepare("SELECT name FROM pragma_table_info('elections') ORDER BY cid")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let fresh = rusqlite::Connection::open_in_memory().unwrap();
    fresh.execute_batch(store::NODE_SCHEMA).unwrap();
    assert_eq!(columns(&h.db()), columns(&fresh));
    assert_eq!(pragma(&h.db(), "user_version"), 14);
    assert!(matches!(
        wardens_node::downgrade_schema(&h.dir, None),
        Err(wardens_node::NodeError::Store(StoreError::Schema(_)))
    ));
    h.node = open_node(&h.dir, &h.hub, &h.e);
    assert_eq!(pragma(&h.db(), "user_version"), NODE_SCHEMA_VERSION);
    let mut c = store::open(&h.dir.join(wardens_node::DB_FILE)).unwrap();
    assert!(
        store::purge_step(&mut c, &gone).unwrap(),
        "nothing left to purge"
    );
}

/// SPEC.md "Retention": the purge waits for the seed file to be gone, not only for the recorded
/// destruction (an erasure that failed keeps the data until it is retried).
#[tokio::test]
async fn the_purge_waits_for_the_seed_file_to_be_gone() {
    let h = with_data("purge_after_file", 100).await;
    let eid = h.e.eid();
    // Destruction recorded, file still there (a crash or a failed erasure in between).
    h.db()
        .execute("UPDATE elections SET secrets_destroyed = 1", [])
        .unwrap();
    assert!(read_node_seed(&h.dir, &eid).is_some());
    assert!(h.node.purge_destroyed().unwrap().is_empty());
    assert!(h.count("SELECT COUNT(*) FROM packages") > 0);
    // The expiry timer's sweep erases the file; the next pass purges.
    h.node.expire_due().unwrap();
    assert!(read_node_seed(&h.dir, &eid).is_none());
    assert_minimal(&h, "after the file");
}

/// SPEC.md "Retention": space left free by a stop between a purge and its vacuum is given back
/// by the next pass, though it purges nothing.
#[tokio::test]
async fn space_freed_before_a_stop_is_given_back_by_the_next_pass() {
    let h = Harness::new("vacuum_resumes", election(&[0, 1, 2], 2, 2, 1, 3, 101));
    let path = h.dir.join(wardens_node::DB_FILE);
    let eid = [0x54; 32];
    synthetic(&h.db(), eid, 3000);
    let mut c = store::open(&path).unwrap();
    store::truncate_wal(&c).unwrap();
    let full = std::fs::metadata(&path).unwrap().len();
    while !store::purge_step(&mut c, &eid).unwrap() {}
    drop(c);
    assert!(
        h.node.purge_destroyed().unwrap().is_empty(),
        "already purged"
    );
    let after = std::fs::metadata(&path).unwrap().len();
    assert!(after < full / 4, "{full} -> {after}");
}
