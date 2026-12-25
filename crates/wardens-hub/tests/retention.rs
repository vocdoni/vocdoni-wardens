//! Retention at the hub (SPEC.md "Retention"): after the terminal state a purge leaves exactly
//! the audit core, in bounded transactions, only for terminal elections; a Failed election keeps
//! why it failed; the explorer says an election is pruned; `--vacuum` switches an old file to
//! incremental auto-vacuum and a later purge gives space back.
mod common;

use std::path::Path;
use std::time::Duration;

use common::explorer::Explorer;
use common::*;
use rusqlite::{Connection, params};
use wardens_hub::store::{self as hub_store, AUTO_VACUUM_INCREMENTAL, HubStoreError};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{CloseResponse, routes};

const EID: [u8; 32] = [0x77; 32];
#[cfg(feature = "test-hooks")]
const T: Duration = Duration::from_secs(30);
/// Listed by the frozen Ready of warden 1: its complaint stays.
const KEPT: [u8; 32] = [0x11; 32];
/// Listed only by the Ready of warden 2, not frozen: its complaint goes.
const GONE: [u8; 32] = [0x22; 32];

/// One election in `Tallying` with a row in every table the purge looks at.
fn seeded(name: &str) -> (std::path::PathBuf, Connection) {
    let path = tmpdir(name).join("hub.db");
    let conn = hub_store::open(&path).unwrap();
    let e = EID.as_slice();
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at)
         VALUES (?1, x'00', x'00', 'tallying', 0)",
        [e],
    )
    .unwrap();
    conn.execute("INSERT INTO election_policies VALUES (?1, x'01')", [e])
        .unwrap();
    for (idx, d) in [(1, KEPT), (2, GONE)] {
        conn.execute(
            "INSERT INTO complaints VALUES (?1, ?2, ?3, zeroblob(32), zeroblob(1024))",
            params![e, idx, d.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO readys VALUES (?1, ?2, x'00', ?3, 0, 1, 0)",
            params![e, idx, i64::from(idx == 1)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ready_entries VALUES (?1, ?2, ?3, zeroblob(32))",
            params![e, idx, d.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO partials VALUES (?1, ?2, x'00', 0)",
            params![e, idx],
        )
        .unwrap();
    }
    for sql in [
        "INSERT INTO quarantine (election_id, pkg_digest, voter_id, nonce, cast_at, package,
             proof, nacked_by, state, held_at, voter_pk, voter_sig)
         VALUES (?1, zeroblob(32), x'01', x'01', 0, zeroblob(4096), x'00', 1, 'held', 0,
             x'00', x'00')",
        "INSERT INTO ingest_refused VALUES (?1, zeroblob(32), x'00', 0)",
        "INSERT INTO rejected_partials VALUES (?1, 3, x'00', 'test', 0)",
        "INSERT INTO warden_flags (election_id, idx) VALUES (?1, 3)",
        "INSERT INTO running_sums VALUES (?1, x'00')",
    ] {
        conn.execute(sql, [e]).unwrap();
    }
    (path, conn)
}

fn count(c: &Connection, sql: &str) -> i64 {
    c.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// Rows left per purged table: `(table, rows)`.
fn left(c: &Connection) -> Vec<(&'static str, i64)> {
    [
        "ingest_refused",
        "quarantine",
        "complaints",
        "ready_entries",
        "readys",
        "election_policies",
        "rejected_partials",
        "warden_flags",
        "running_sums",
        "partials",
    ]
    .into_iter()
    .map(|t| (t, count(c, &format!("SELECT count(*) FROM {t}"))))
    .collect()
}

fn purge(path: &Path) -> u32 {
    let mut c = hub_store::open(path).unwrap();
    let mut steps = 1;
    while !hub_store::purge_step(&mut c, &EID, 5).unwrap() {
        steps += 1;
    }
    steps
}

#[test]
fn a_finished_election_keeps_exactly_the_audit_core() {
    let (path, conn) = seeded("purge_finished");
    // Live: nothing may be purged, by the job or by hand.
    let mut c = hub_store::open(&path).unwrap();
    assert!(matches!(
        hub_store::purge_step(&mut c, &EID, 5),
        Err(HubStoreError::InvalidState(_))
    ));
    assert!(conn.execute("DELETE FROM quarantine", []).is_err());
    assert!(conn.execute("DELETE FROM complaints", []).is_err());
    conn.execute("UPDATE elections SET state = 'finished'", [])
        .unwrap();
    // The complaint a frozen Ready lists stays, even by hand.
    let kept = "DELETE FROM complaints WHERE pkg_digest = ?1";
    assert!(conn.execute(kept, [KEPT.as_slice()]).is_err());
    assert_eq!(hub_store::unpurged(&c).unwrap(), vec![EID]);
    // One transaction per non-empty table, then the flag.
    assert_eq!(purge(&path), 9);
    assert_eq!(
        left(&conn),
        [
            ("ingest_refused", 0),
            ("quarantine", 0),
            ("complaints", 1),
            ("ready_entries", 1),
            ("readys", 1),
            ("election_policies", 1),
            ("rejected_partials", 0),
            ("warden_flags", 0),
            ("running_sums", 0),
            ("partials", 2),
        ]
    );
    let kept: Vec<u8> = conn
        .query_row("SELECT pkg_digest FROM complaints", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, KEPT);
    assert_eq!(
        count(&conn, "SELECT count(*) FROM readys WHERE frozen = 1"),
        1
    );
    assert_eq!(count(&conn, "SELECT purged_at FROM elections"), 5);
    assert!(hub_store::unpurged(&c).unwrap().is_empty());
    assert!(
        hub_store::purge_step(&mut c, &EID, 6).unwrap(),
        "idempotent"
    );
}

#[test]
fn a_failed_election_keeps_why_it_failed() {
    let (path, conn) = seeded("purge_failed");
    conn.execute("UPDATE elections SET state = 'failed_tally_timeout'", [])
        .unwrap();
    purge(&path);
    assert_eq!(
        left(&conn),
        [
            ("ingest_refused", 0),
            ("quarantine", 0),
            ("complaints", 1),
            ("ready_entries", 1),
            ("readys", 2),
            ("election_policies", 1),
            ("rejected_partials", 1),
            ("warden_flags", 1),
            ("running_sums", 0),
            ("partials", 2),
        ]
    );
}

/// The page size and the auto-vacuum mode both take effect only before the first table: a new
/// file gets both.
#[test]
fn a_new_hub_file_has_16_kib_pages_and_incremental_auto_vacuum() {
    let c = hub_store::open(&tmpdir("hub_new_pragmas").join("hub.db")).unwrap();
    assert_eq!(count(&c, "PRAGMA page_size"), 16384);
    assert_eq!(count(&c, "PRAGMA auto_vacuum"), AUTO_VACUUM_INCREMENTAL);
    assert_eq!(count(&c, "PRAGMA journal_size_limit"), 256 * 1024 * 1024);
}

#[test]
fn vacuum_switches_an_old_file_and_a_later_purge_gives_space_back() {
    let dir = tmpdir("hub_vacuum");
    let path = dir.join("hub.db");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hub-v16.db");
    std::fs::copy(fixture, &path).unwrap();
    finish_and_verify(&path);
    let c = hub_store::open(&path).unwrap();
    assert_eq!(
        count(&c, "PRAGMA auto_vacuum"),
        0,
        "an older file stays as it was"
    );
    // One election running again, as after the upgrade it can be.
    c.execute(
        "UPDATE elections SET state = 'ready' WHERE rowid = (SELECT min(rowid) FROM elections)",
        [],
    )
    .unwrap();
    drop(c);
    match hub_store::vacuum(&path) {
        Err(HubStoreError::Schema(m)) => assert!(m.contains("not finished"), "{m}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    let c = Connection::open(&path).unwrap();
    c.execute(
        "UPDATE elections SET state = 'finished' WHERE state IN
         ('key_ceremony', 'ready', 'closing', 'tallying')",
        [],
    )
    .unwrap();
    drop(c);
    // No page is free in the fixture: the rewrite only switches the mode (its pointer-map
    // pages may add a little); the purge below shows the space coming back.
    let v = hub_store::vacuum(&path).unwrap();
    assert!(v.before > 0 && v.after > 0, "{v:?}");
    let mut c = hub_store::open(&path).unwrap();
    assert_eq!(count(&c, "PRAGMA auto_vacuum"), AUTO_VACUUM_INCREMENTAL);
    c.execute_batch("CREATE TABLE filler (b BLOB)").unwrap();
    for _ in 0..64 {
        c.execute("INSERT INTO filler VALUES (zeroblob(65536))", [])
            .unwrap();
    }
    hub_store::truncate_wal(&mut c).unwrap();
    let full = std::fs::metadata(&path).unwrap().len();
    c.execute("DELETE FROM filler", []).unwrap();
    while hub_store::vacuum_step(&mut c, 256).unwrap() > 0 {}
    assert!(hub_store::truncate_wal(&mut c).unwrap());
    assert!(std::fs::metadata(&path).unwrap().len() < full / 2);
}

/// A finished election is purged by the hub's own task; the explorer then marks it pruned, a
/// package it never logged reads `unknown`, and the log is served as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_election_is_purged_and_the_explorer_says_so() {
    let c = Cluster::start("retention_explorer", 3, |_| {}).await;
    let mut org = Org::new(401, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let ballot = org.ballot(&vks, 0, &[1]);
    let logged = org.digest(&ballot);
    c.http
        .submit_logged(&org.params, &org.batch(vec![ballot]))
        .await;
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    let info = c
        .http
        .wait_state(&org.eid(), Duration::from_secs(60), |s| s.is_terminal())
        .await;
    assert_eq!(info.state, ElectionState::Finished);
    let db = c.dir.join("hub.db");
    let purged = wait_for(Duration::from_secs(20), || {
        let db = db.clone();
        async move {
            let c = Connection::open(db).unwrap();
            (count(
                &c,
                "SELECT count(*) FROM elections WHERE purged_at IS NOT NULL",
            ) == 1)
                .then_some(())
        }
    })
    .await;
    assert!(purged.is_some(), "purged by the hub's task");
    let ex = Explorer::new(c.addr()).await;
    let e = format!("/elections/{}", wardens_protocol::wire::hex32(&org.eid()));
    assert_eq!(ex.ok("/elections/{electionId}", &e).await["pruned"], true);
    let route = "/elections/{electionId}/ballots/{pkgDigest}";
    let unknown = format!("{e}/ballots/{}", "ab".repeat(32));
    assert_eq!(ex.ok(route, &unknown).await["status"], "unknown");
    let mine = format!("{e}/ballots/{}", wardens_protocol::wire::hex32(&logged));
    assert_eq!(ex.ok(route, &mine).await["status"], "logged");
    assert_eq!(
        ex.ok("/elections/{electionId}/result", &format!("{e}/result"))
            .await["state"],
        "finished"
    );
    c.kill().await;
}

/// SPEC.md "Retention": space left free by a stop between a purge and its vacuum is given back
/// by the hub's first purge pass after it starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn space_freed_before_a_stop_is_given_back_at_start_up() {
    let dir = tmpdir("hub_vacuum_resumes");
    let path = dir.join("hub.db");
    let mut c = hub_store::open(&path).unwrap();
    c.execute_batch("CREATE TABLE filler (b BLOB)").unwrap();
    for _ in 0..64 {
        c.execute("INSERT INTO filler VALUES (zeroblob(65536))", [])
            .unwrap();
    }
    hub_store::truncate_wal(&mut c).unwrap();
    let full = std::fs::metadata(&path).unwrap().len();
    c.execute("DELETE FROM filler", []).unwrap();
    hub_store::truncate_wal(&mut c).unwrap();
    drop(c);
    let hub = start_hub(hub_config(&dir, 3)).await;
    let shrunk = wait_for(Duration::from_secs(20), || {
        let path = path.clone();
        async move { (std::fs::metadata(&path).unwrap().len() < full / 2).then_some(()) }
    })
    .await;
    assert!(shrunk.is_some(), "the free pages were given back");
    hub.kill().await;
}

/// SPEC.md "Retention": an election whose purge fails is left for a later pass and stops no
/// other: the one after it is purged in the same pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_election_whose_purge_fails_does_not_stop_the_next() {
    let dir = tmpdir("hub_purge_isolated");
    let (bad, good) = ([0x41u8; 32], [0x42u8; 32]);
    let db = hub_store::open(&dir.join("hub.db")).unwrap();
    for e in [bad, good] {
        db.execute(
            "INSERT INTO elections (election_id, params, organizer_sig, state, created_at)
             VALUES (?1, x'00', x'00', 'finished', 0)",
            [e.as_slice()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO ingest_refused VALUES (?1, zeroblob(32), x'00', 0)",
            [e.as_slice()],
        )
        .unwrap();
    }
    db.execute_batch(&format!(
        "CREATE TRIGGER poison BEFORE DELETE ON ingest_refused WHEN OLD.election_id = x'{}'
         BEGIN SELECT RAISE(ABORT, 'poison'); END;",
        "41".repeat(32)
    ))
    .unwrap();
    let hub = start_hub(hub_config(&dir, 3)).await;
    let purged = || {
        db.prepare("SELECT purged_at IS NOT NULL FROM elections ORDER BY election_id")
            .unwrap()
            .query_map([], |r| r.get::<_, bool>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    wait_for(Duration::from_secs(20), || async {
        (purged() == [false, true]).then_some(())
    })
    .await
    .expect("the second election was not purged");
    hub.kill().await;
}

/// SPEC.md "Secrets and backups": a start whose own truncation another process prevents still owes
/// one, and the WAL is emptied once that read ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_that_cannot_truncate_owes_it() {
    let dir = tmpdir("hub_start_wal");
    let path = dir.join("hub.db");
    let mut db = hub_store::open(&path).unwrap();
    // No free page: a vacuum would owe a truncation of its own.
    while hub_store::vacuum_step(&mut db, 64).unwrap() > 0 {}
    db.execute("UPDATE elections SET state = state", [])
        .unwrap();
    db.execute("INSERT INTO warden_seen VALUES (zeroblob(32), NULL, 0)", [])
        .unwrap();
    let outside = hub_store::open_reader(&path).unwrap();
    outside
        .execute_batch("BEGIN; SELECT count(*) FROM elections;")
        .unwrap();
    let hub = start_hub(hub_config(&dir, 3)).await;
    let wal = || std::fs::metadata(dir.join("hub.db-wal")).unwrap().len();
    assert_eq!(count(&db, "PRAGMA freelist_count"), 0);
    assert!(wal() > 0, "the outside read kept the WAL");
    drop(outside);
    wait_for(Duration::from_secs(20), || async {
        (wal() == 0).then_some(())
    })
    .await
    .expect("the WAL of a start is never truncated");
    hub.kill().await;
}

/// SPEC.md "Secrets and backups": a clean stop truncates the WAL itself. The connection this test
/// holds keeps SQLite from removing it, as one still closing in the hub would.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clean_stop_leaves_an_empty_wal() {
    let dir = tmpdir("hub_stop_wal");
    let hub = start_hub(hub_config(&dir, 3)).await;
    // Past the truncations a start owes, which would empty the WAL first.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let other = Connection::open(dir.join("hub.db")).unwrap();
    other
        .execute("UPDATE wardens SET display_name = 'x'", [])
        .unwrap();
    // A key as a terminal transaction leaves it: deleted, its old image in the WAL.
    let key = [0xC7u8; 32];
    other
        .execute("INSERT INTO cts_keys VALUES (x'01', ?1)", [key.as_slice()])
        .unwrap();
    other
        .execute_batch("PRAGMA secure_delete = ON; DELETE FROM cts_keys;")
        .unwrap();
    let holds = || {
        ["hub.db", "hub.db-wal"].iter().any(|f| {
            let b = std::fs::read(dir.join(f)).unwrap();
            b.windows(32).any(|w| w == key)
        })
    };
    let wal = || std::fs::metadata(dir.join("hub.db-wal")).unwrap().len();
    assert!(wal() > 0 && holds());
    hub.shutdown().await;
    assert_eq!(wal(), 0);
    assert!(!holds());
}

/// SPEC.md "Retention": the offline commands refuse a data directory a running hub holds, and a
/// second hub cannot start on it; once the hub is gone they run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_offline_commands_refuse_a_running_hub() {
    let dir = tmpdir("hub_lock");
    let hub = start_hub(hub_config(&dir, 3)).await;
    let path = dir.join("hub.db");
    assert!(matches!(
        hub_store::vacuum(&path),
        Err(HubStoreError::InUse(_))
    ));
    assert!(matches!(
        hub_store::downgrade_to_18(&path),
        Err(HubStoreError::InUse(_))
    ));
    assert!(wardens_hub::run(hub_config(&dir, 3)).await.is_err());
    hub.kill().await;
    hub_store::vacuum(&path).unwrap();
}

/// AC7 (SPEC.md "Retention"): a Failed election is purged too, and every explorer read of it
/// still answers 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_purged_failed_election_reads_on_every_route() {
    let c = Cluster::start("retention_failed", 3, |cfg| {
        cfg.timeouts.report_timeout = Duration::from_secs(1);
        cfg.timeouts.tally_deadline = Duration::from_secs(3);
    })
    .await;
    let mut org = Org::new(402, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let ballot = org.ballot(&vks, 0, &[1]);
    let logged = org.digest(&ballot);
    c.http
        .submit_logged(&org.params, &org.batch(vec![ballot]))
        .await;
    for w in &c.wardens {
        w.set_behavior(|b| b.tally = fake_warden::Tally::Silent);
    }
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    let info = c
        .http
        .wait_state(&org.eid(), Duration::from_secs(60), |s| s.is_terminal())
        .await;
    assert!(
        matches!(info.state, ElectionState::Failed(_)),
        "{:?}",
        info.state
    );
    let db = c.dir.join("hub.db");
    let purged = wait_for(Duration::from_secs(20), || {
        let db = db.clone();
        async move {
            let c = Connection::open(db).unwrap();
            (count(
                &c,
                "SELECT count(*) FROM elections WHERE purged_at IS NOT NULL",
            ) == 1)
                .then_some(())
        }
    })
    .await;
    assert!(purged.is_some(), "purged by the hub's task");
    let ex = Explorer::new(c.addr()).await;
    let e = format!("/elections/{}", wardens_protocol::wire::hex32(&org.eid()));
    let d = wardens_protocol::wire::hex32(&logged);
    assert_eq!(ex.ok("/elections/{electionId}", &e).await["pruned"], true);
    for (route, path) in [
        ("/elections/{electionId}/batches", format!("{e}/batches")),
        (
            "/elections/{electionId}/batches/{batchNo}",
            format!("{e}/batches/0"),
        ),
        (
            "/elections/{electionId}/batches/{batchNo}/ballots",
            format!("{e}/batches/0/ballots"),
        ),
        (
            "/elections/{electionId}/ballots/{pkgDigest}",
            format!("{e}/ballots/{d}"),
        ),
        ("/elections/{electionId}/result", format!("{e}/result")),
        (
            "/elections/{electionId}/exclusions",
            format!("{e}/exclusions"),
        ),
        (
            "/elections/{electionId}/complaints",
            format!("{e}/complaints"),
        ),
        ("/elections/{electionId}/activity", format!("{e}/activity")),
    ] {
        ex.ok(route, &path).await;
    }
    c.kill().await;
}

/// SPEC.md "Retention": the hub's vacuum steps, held 1 ms per page by the hook, shrink from the
/// first size until they fit the 100 ms budget and give the free list back.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_vacuum_steps_shrink_to_the_hold_budget() {
    use std::sync::{Arc, Mutex};
    use wardens_protocol::vacuum::{FIRST_PAGES, HOLD_BUDGET};

    let dir = tmpdir("retention_paced_vacuum");
    let path = dir.join("hub.db");
    let c = hub_store::open(&path).unwrap();
    c.execute_batch("CREATE TABLE filler (b BLOB)").unwrap();
    for _ in 0..160 {
        c.execute("INSERT INTO filler VALUES (zeroblob(65536))", [])
            .unwrap();
    }
    c.execute("DELETE FROM filler", []).unwrap();
    assert!(count(&c, "PRAGMA freelist_count") > 600);
    drop(c);
    let sizes = Arc::new(Mutex::new(Vec::new()));
    let seen = sizes.clone();
    let mut cfg = hub_config(&dir, 3);
    cfg.slow_vacuum_step = Some(Arc::new(move |pages| {
        seen.lock().unwrap().push(pages);
        std::thread::sleep(Duration::from_millis(u64::try_from(pages).unwrap()));
    }));
    let hub = start_hub(cfg).await;
    let reader = Connection::open(&path).unwrap();
    for _ in 0..300 {
        if count(&reader, "PRAGMA freelist_count") == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(count(&reader, "PRAGMA freelist_count"), 0);
    hub.shutdown().await;
    let sizes = sizes.lock().unwrap().clone();
    assert!(sizes.len() > 4, "{sizes:?}");
    assert_eq!(sizes[..2], [FIRST_PAGES, FIRST_PAGES / 2], "{sizes:?}");
    let budget = i64::try_from(HOLD_BUDGET.as_millis()).unwrap();
    assert!(sizes[2..].iter().all(|&n| n <= budget), "{sizes:?}");
}

/// SPEC.md "Retention": no vacuum step runs while a custody round is open, yet an election that
/// ends meanwhile is purged; steps run again after a timed-out round and after a committed one.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_vacuum_step_runs_during_a_custody_round() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let steps = Arc::new(AtomicUsize::new(0));
    let seen = steps.clone();
    let c = Cluster::start("retention_vacuum_custody", 3, |cfg| {
        cfg.timeouts.ack_timeout = Duration::from_secs(6);
        cfg.timeouts.offer_backoff = Duration::from_secs(3);
        cfg.timeouts.offer_backoff_max = Duration::from_secs(3);
        cfg.slow_vacuum_step = Some(Arc::new(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
        }));
    })
    .await;
    let mut org = Org::new(402, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let filler = |c: &Cluster| {
        let db = Connection::open(c.dir.join("hub.db")).unwrap();
        db.busy_timeout(Duration::from_secs(10)).unwrap();
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS filler (b BLOB);
             INSERT INTO filler SELECT zeroblob(65536) FROM (SELECT 1 UNION ALL SELECT 2
                 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5 UNION ALL SELECT 6);
             DELETE FROM filler;",
        )
        .unwrap();
    };
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    let held = org.ballot(&vks, 0, &[1]);
    c.http.submit(&org.batch(vec![held])).await;
    let hub = c.hub.as_ref().unwrap();
    wait_for(T, || async { (hub.offers_in_flight() == 1).then_some(()) })
        .await
        .expect("no offer in flight");
    // The hook also runs for a pass that finds the free list empty: count from here.
    let base = steps.load(Ordering::SeqCst);
    filler(&c);
    hub.wake_purge();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(
        steps.load(Ordering::SeqCst),
        base,
        "a step ran during the round"
    );
    // An election that ends meanwhile is still purged while the vacuum waits.
    let ended = [0x78u8; 32];
    let db = Connection::open(c.dir.join("hub.db")).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    db.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at)
         VALUES (?1, x'00', x'00', 'tallying', 0)",
        [ended.as_slice()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO cts_keys (election_id, key) VALUES (?1, zeroblob(32))",
        [ended.as_slice()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO cts (election_id, pkg_digest, idx, ct)
         VALUES (?1, zeroblob(32), 1, zeroblob(1088))",
        [ended.as_slice()],
    )
    .unwrap();
    // Recorded without the store's `finish`: the purge also deletes the key left behind.
    db.execute(
        "UPDATE elections SET state = 'finished' WHERE election_id = ?1",
        [ended.as_slice()],
    )
    .unwrap();
    hub.wake_purge();
    let purged = || {
        db.query_row(
            "SELECT purged_at IS NOT NULL FROM elections WHERE election_id = ?1",
            [ended.as_slice()],
            |r| r.get::<_, bool>(0),
        )
        .unwrap()
    };
    wait_for(Duration::from_secs(3), || async { purged().then_some(()) })
        .await
        .expect("an ended election waited for the round to be purged");
    for t in ["cts", "cts_keys"] {
        let left: i64 = db
            .query_row(
                &format!("SELECT count(*) FROM {t} WHERE election_id = ?1"),
                [ended.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0, "{t}");
    }
    assert_eq!(
        hub.offers_in_flight(),
        1,
        "the round ended before the check"
    );
    assert_eq!(
        steps.load(Ordering::SeqCst),
        base,
        "a step ran during the round"
    );
    // The round times out; the next offer waits out the backoff, and the vacuum runs meanwhile.
    wait_for(T, || async {
        (steps.load(Ordering::SeqCst) > base).then_some(())
    })
    .await
    .expect("no step after a timed-out round");
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = true);
    }
    wait_for(T, || async {
        (c.http.info(&org.eid()).await.batch_count == 1).then_some(())
    })
    .await
    .expect("not committed");
    let before = steps.load(Ordering::SeqCst);
    filler(&c);
    let hub = c.hub.as_ref().unwrap();
    wait_for(T, || async { (hub.offers_in_flight() == 0).then_some(()) })
        .await
        .expect("an offer still counted after its commit");
    hub.wake_purge();
    wait_for(T, || async {
        (steps.load(Ordering::SeqCst) > before).then_some(())
    })
    .await
    .expect("no step after a committed round");
    c.kill().await;
}

/// The election of the proof purge tests: one logged and one queued body in a store, then
/// `state`. Returns the store, its files and both rows.
fn purge_store(
    name: &str,
    state: &str,
) -> (
    Connection,
    wardens_hub::bodies::FileBodies,
    [hub_store::QueueIn; 2],
) {
    use common::body_files::*;
    let (_, mut conn) = store_with(name, &[PEID]);
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    let rows = [row(1, 1), row(2, 2)];
    hub_store::enqueue(&mut conn, &[job(PEID, rows.to_vec())], NOW, ROOMY).unwrap();
    let cert = wardens_protocol::batch::CustodyCertificate {
        election_id: PEID,
        batch_no: 0,
        prev_head: [1; 32],
        d_b: [7; 32],
        k: 1,
        acks: vec![],
    };
    hub_store::commit_batch(
        &mut conn,
        &PEID,
        &inflight(&rows[0]),
        &cert,
        &[2; 32],
        NOW,
        10,
        &[],
    )
    .unwrap();
    conn.execute(
        "UPDATE elections SET state = ?2 WHERE election_id = ?1",
        params![PEID.as_slice(), state],
    )
    .unwrap();
    (conn, files, rows)
}

const PEID: [u8; 32] = [0x78; 32];

/// `(body_rows, body_bytes)` of the purge tests' election, and `len` summed over its rows.
fn body_counts(c: &Connection) -> (i64, i64, i64) {
    let (rows, bytes) = c
        .query_row(
            "SELECT body_rows, body_bytes FROM elections WHERE election_id = ?1",
            [PEID.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let len = c
        .query_row(
            "SELECT coalesce(sum(len), 0) FROM ballot_bodies WHERE election_id = ?1",
            [PEID.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    (rows, bytes, len)
}

/// AC11 hub half, SPEC.md "Retention": the purge of a Finished election leaves the proofs of
/// the counted set on disk and only the envelopes of the superseded and excluded packages; the
/// hub still serves every logged envelope.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finished_purge_keeps_only_counted_proofs_on_disk() {
    use common::body_files::*;
    let (c, org, logged) = finished_with_exclusion("retention_counted", 402).await;
    wait_purged(&c.dir).await;
    let files = dir_files(&c.dir);
    let eid = org.eid();
    // Voter 0's first package is superseded, voter 2's excluded; the other two are counted.
    let want = [(false, true), (true, false), (true, false), (false, true)];
    for (i, (e, want)) in logged.iter().zip(want).enumerate() {
        let hash = address(e);
        assert_eq!(on_disk(&files, &eid, &hash), want, "package {i}");
        if !want.0 {
            assert_eq!(
                read(&files, &eid, &hash),
                wardens_hub::bodies::BodyRead::Purged
            );
        }
    }
    for n in 0..2u32 {
        let b: wardens_protocol::wire::BatchResponse = c.http.get_ok(&routes::batch(&eid, n)).await;
        assert_eq!(b.envelopes.len(), 2);
    }
    assert_eq!(
        common::body_files::file_problems(&c.dir.join("hub.db")),
        Vec::<String>::new()
    );
    c.kill().await;
}

/// SPEC.md "Retention" (owner decision 2): a Failed election keeps no proof: every logged body
/// is reduced to its envelope, which still reads back.
#[test]
fn failed_purge_keeps_no_proof() {
    use common::body_files::*;
    let (mut conn, files, rows) = purge_store("purge_failed", "failed_tally_timeout");
    while !hub_store::purge_step_with(&mut conn, &files, &PEID, NOW).unwrap() {
        hub_store::drain_unlinks(&mut conn, &files).unwrap();
    }
    hub_store::drain_unlinks(&mut conn, &files).unwrap();
    let logged = address(&rows[0].envelope);
    assert_eq!(on_disk(&files, &PEID, &logged), (false, true));
    assert_eq!(
        on_disk(&files, &PEID, &address(&rows[1].envelope)),
        (false, false)
    );
    let env = wardens_protocol::wire::encode(&wardens_protocol::package::BallotEnvelope {
        validity_proof: None,
        ..rows[0].envelope.clone()
    })
    .unwrap();
    let got = wardens_hub::bodies::BodyStore::read_envelope(&files, &PEID, &logged, 0).unwrap();
    assert_eq!(got, Some(env));
    assert!(files.files(Some(&PEID)).unwrap().iter().all(|f| f.env));
}

/// The proof purge's order: the envelope file is written and fsynced before the transaction
/// that marks the body purged, and the body file goes only after it, through `body_unlinks`.
/// A transaction that fails leaves both files.
#[test]
fn purge_writes_env_then_unlinks_the_body() {
    use common::body_files::*;
    let (mut conn, files, rows) = purge_store("purge_order", "failed_tally_timeout");
    // The queued body went with the terminal state; the writer drained it after that job.
    hub_store::drain_unlinks(&mut conn, &files).unwrap();
    let hash = address(&rows[0].envelope);
    conn.execute_batch(
        "CREATE TRIGGER no_purge BEFORE UPDATE OF proof_purged ON ballot_bodies
         BEGIN SELECT RAISE(ABORT, 'test: the purge transaction fails'); END;",
    )
    .unwrap();
    assert!(hub_store::purge_proofs(&mut conn, &files, &PEID, false).is_err());
    assert_eq!(on_disk(&files, &PEID, &hash), (true, true), "nothing lost");
    conn.execute_batch("DROP TRIGGER no_purge").unwrap();
    assert_eq!(
        hub_store::purge_proofs(&mut conn, &files, &PEID, false).unwrap(),
        1
    );
    assert_eq!(
        on_disk(&files, &PEID, &hash),
        (true, true),
        "unlinked after the commit"
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM body_unlinks"), 1);
    assert_eq!(hub_store::drain_unlinks(&mut conn, &files).unwrap(), 1);
    assert_eq!(on_disk(&files, &PEID, &hash), (false, true));
    assert_eq!(
        hub_store::purge_proofs(&mut conn, &files, &PEID, false).unwrap(),
        0
    );
}

/// SPEC.md "Retention": a chunk of the proof purge is chosen on a read-only connection and its
/// envelope files are written before the writer has it, which then writes no file. What a stop in
/// between leaves is purged by the next pass, and a body without its envelope file keeps its proof.
#[test]
fn the_proof_purge_takes_the_writer_for_its_marks_only() {
    use common::body_files::*;
    use std::os::unix::fs::PermissionsExt;
    let (mut conn, files, rows) = purge_store("purge_apart", "failed_tally_timeout");
    hub_store::drain_unlinks(&mut conn, &files).unwrap();
    let hash = address(&rows[0].envelope);
    let reader = hub_store::open_reader(Path::new(conn.path().unwrap())).unwrap();
    let next = |f| hub_store::next_proofs(&reader, f, &PEID).unwrap();
    // Marked before its envelope file is written: nothing is purged.
    next(&files).unwrap().mark(&mut conn, &files).unwrap();
    assert_eq!(hub_store::drain_unlinks(&mut conn, &files).unwrap(), 0);
    assert_eq!(on_disk(&files, &PEID, &hash), (true, false));
    // Written, then stopped before the mark.
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    next(&files).unwrap().write_envs(&files).unwrap();
    assert_eq!(on_disk(&files, &PEID, &hash), (true, true));
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    let mut chunk = next(&files).unwrap();
    chunk.write_envs(&files).unwrap();
    let aa = files.address(&PEID, &hash).parent().unwrap().to_path_buf();
    std::fs::set_permissions(&aa, std::fs::Permissions::from_mode(0o500)).unwrap();
    let marked = chunk.mark(&mut conn, &files);
    std::fs::set_permissions(&aa, std::fs::Permissions::from_mode(0o700)).unwrap();
    marked.unwrap();
    assert_eq!(hub_store::drain_unlinks(&mut conn, &files).unwrap(), 1);
    assert_eq!(on_disk(&files, &PEID, &hash), (false, true));
    assert!(next(&files).is_none());
    conn.execute("UPDATE elections SET state = 'ready'", [])
        .unwrap();
    assert!(hub_store::next_proofs(&reader, &files, &PEID).is_err());
}

/// SPEC.md "Sizing under load": over a whole election and its purge the writer links no body,
/// fsyncs no directory of an enqueue group and writes no envelope file, and no worker reads on it.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_writer_does_no_file_work_and_no_worker_read() {
    use common::body_files::*;
    let (c, _, _) = finished_with_exclusion("writer_kinds", 403).await;
    wait_purged(&c.dir).await;
    let kinds = c.hub.as_ref().unwrap().writer_kinds();
    let all: Vec<_> = (kinds.iter())
        .flat_map(|(k, phases)| phases.iter().map(move |p| (*k, *p)))
        .collect();
    assert!(all.contains(&("ingest::commit_group", "rows")), "{all:?}");
    for phase in ["links", "dirs", "envs"] {
        assert!(!all.iter().any(|(_, p)| *p == phase), "{phase}: {all:?}");
    }
    assert!(kinds.contains_key("retention::purge_proofs"), "{kinds:?}");
    for read in ["announce", "check_rows", "close_ctx", "partial_grace_over"] {
        let kind = format!("worker::Worker::{read}");
        assert!(!kinds.contains_key(kind.as_str()), "{kind}");
    }
    c.kill().await;
}

/// `ballot_bodies_written_once` allows one update only: the proof purge (`proof_purged` 0 to 1,
/// `len = env_len`, nothing else), once, on a terminal election that purges.
#[test]
fn the_written_once_trigger_allows_only_the_purge_update_once() {
    let (conn, _, _) = purge_store("purge_trigger", "ready");
    let purge = "UPDATE ballot_bodies SET proof_purged = 1, len = env_len
        WHERE id = (SELECT min(id) FROM ballot_bodies)";
    assert!(conn.execute(purge, []).is_err(), "a live election");
    conn.execute("UPDATE elections SET state = 'failed_tally_timeout'", [])
        .unwrap();
    for other in [
        "UPDATE ballot_bodies SET len = len - 1",
        "UPDATE ballot_bodies SET body_hash = zeroblob(32)",
        "UPDATE ballot_bodies SET env_len = env_len - 1",
        "UPDATE ballot_bodies SET proof_purged = 1",
        "UPDATE ballot_bodies SET proof_purged = 1, len = env_len, env_len = env_len - 1",
    ] {
        assert!(conn.execute(other, []).is_err(), "{other}");
    }
    conn.execute("UPDATE elections SET proof_purge = 0", [])
        .unwrap();
    assert!(
        conn.execute(purge, []).is_err(),
        "an election that keeps its proofs"
    );
    conn.execute("UPDATE elections SET proof_purge = 1", [])
        .unwrap();
    assert_eq!(conn.execute(purge, []).unwrap(), 1);
    assert!(conn.execute(purge, []).is_err(), "once");
    assert!(
        conn.execute("UPDATE ballot_bodies SET proof_purged = 0", [])
            .is_err()
    );
}

/// `body_bytes` keeps the bytes on disk: the purge subtracts each proof, the rows stay.
#[test]
fn body_bytes_follow_the_purge() {
    use common::body_files::*;
    let (mut conn, files, rows) = purge_store("purge_bytes", "failed_tally_timeout");
    let (n, bytes, len) = body_counts(&conn);
    assert_eq!(
        (n, bytes),
        (1, len),
        "the queued body went with the terminal state"
    );
    let proof = rows[0].envelope.validity_proof.as_ref().unwrap().len() as i64;
    while !hub_store::purge_step_with(&mut conn, &files, &PEID, NOW).unwrap() {}
    hub_store::drain_unlinks(&mut conn, &files).unwrap();
    let (n, after, len) = body_counts(&conn);
    assert_eq!((n, after, len), (1, bytes - proof, bytes - proof));
    let on_disk: u64 = files
        .files(Some(&PEID))
        .unwrap()
        .iter()
        .map(|f| f.size)
        .sum();
    assert_eq!(on_disk as i64, after);
}
