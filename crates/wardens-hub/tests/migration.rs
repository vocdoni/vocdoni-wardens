//! Schemas 17 to 19 (SPEC.md "Version constants"): a real schema 16 file (`fixtures/hub-v16.db`,
//! one election per state, written by the schema 16 store) migrates in one transaction with every
//! committee backfilled; 17 migrates to 18 and an empty queue goes back to 17; other versions are
//! refused untouched; the new tables keep their rules.
mod common;

use std::path::{Path, PathBuf};

use common::*;
use rusqlite::{Connection, params};
use serde_json::Value;
use wardens_hub::store as hub_store;
use wardens_hub::store::{HubStoreError, MetadataPut};
use wardens_protocol::params::ElectionParams;

const STATES: [&str; 8] = [
    "key_ceremony",
    "ready",
    "closing",
    "tallying",
    "finished",
    "failed_ceremony_timeout",
    "failed_tally_timeout",
    "failed_inconsistent",
];

/// A copy of the schema 16 fixture as `<dir>/hub.db`.
fn v16_copy(name: &str) -> PathBuf {
    let dir = tmpdir(name);
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hub-v16.db");
    std::fs::copy(fixture, dir.join("hub.db")).unwrap();
    dir
}

fn version(p: &Path) -> i64 {
    Connection::open(p)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

fn has_table(c: &Connection, name: &str) -> bool {
    c.prepare("SELECT 1 FROM sqlite_schema WHERE name = ?1")
        .unwrap()
        .exists([name])
        .unwrap()
}

#[test]
fn a_schema_16_file_opens_as_18_with_every_committee_backfilled() {
    let path = v16_copy("migrate_v16").join("hub.db");
    assert_eq!(version(&path), 16);
    let conn = hub_store::open(&path).unwrap();
    // And on to 19 (`a_schema_18_file_gains_the_purge_column_and_goes_back`).
    assert_eq!(version(&path), 19);
    let rows: Vec<(Vec<u8>, String)> = conn
        .prepare("SELECT params, state FROM elections ORDER BY created_at")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let states: Vec<&str> = rows.iter().map(|(_, s)| s.as_str()).collect();
    assert_eq!(states, STATES, "states are kept");
    for (bytes, _) in &rows {
        let p = ElectionParams::decode_canonical(bytes).unwrap();
        let got: Vec<Vec<u8>> = conn
            .prepare("SELECT warden_id FROM election_wardens WHERE election_id = ?1 ORDER BY idx")
            .unwrap()
            .query_map([p.election_id.as_slice()], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let want: Vec<Vec<u8>> = p.committee.iter().map(|w| w.to_vec()).collect();
        assert_eq!(got, want);
    }
    for t in [
        "election_metadata",
        "election_events",
        "warden_seen",
        "log_packages_by_cast_at",
        "ingest_queue",
        "ingest_refused",
        "ingest_queue_open_only",
    ] {
        assert!(has_table(&conn, t), "{t}");
    }
    let events: i64 = conn
        .query_row("SELECT count(*) FROM election_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(events, 0, "no step is invented for changes made before 17");
    drop(conn);
    // Reopening a 19 file changes nothing.
    drop(hub_store::open(&path).unwrap());
    assert_eq!(version(&path), 19);
}

/// The columns of `elections`, by name.
fn election_columns(c: &Connection) -> Vec<String> {
    c.prepare("SELECT name FROM pragma_table_info('elections') ORDER BY cid")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Every schema object's type and name, sorted.
fn objects(c: &Connection) -> Vec<(String, String)> {
    c.prepare("SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY 1, 2")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// F11: `--downgrade-schema 17` is refused while a row is queued; on an empty queue it leaves
/// exactly the schema 17 objects and columns, keeps every election, and the next open migrates
/// 17 to 18 again.
#[test]
fn an_empty_queue_goes_back_to_17_and_migrates_again() {
    let path = v16_copy("downgrade").join("hub.db");
    let mut conn = hub_store::open(&path).unwrap();
    let eid: Vec<u8> = conn
        .query_row(
            "SELECT election_id FROM elections WHERE state = 'ready'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    conn.execute(
        "INSERT INTO ingest_queue (election_id, seq, pkg_digest, voter_id, nonce, cast_at,
             received_at, bytes, state, package, voter_pk, voter_sig)
         VALUES (?1, 0, ?2, x'01', x'01', 0, 0, 1, 'queued', x'00', x'00', x'00')",
        params![eid, [1u8; 32].as_slice()],
    )
    .unwrap();
    drop(conn);
    hub_store::downgrade_to_18(&path).unwrap();
    let e = hub_store::downgrade_to_17(&path).expect_err("a queued row");
    assert!(matches!(e, HubStoreError::Schema(_)), "{e}");
    assert_eq!(version(&path), 18);
    conn = Connection::open(&path).unwrap();
    conn.execute("DELETE FROM ingest_queue", []).unwrap();
    drop(conn);
    hub_store::downgrade_to_17(&path).unwrap();
    assert_eq!(version(&path), 17);
    // The schema 17 a new file gets, built from the schema texts.
    let fresh = Connection::open_in_memory().unwrap();
    fresh.execute_batch(hub_store::HUB_SCHEMA).unwrap();
    fresh.execute_batch(hub_store::HUB_SCHEMA_17).unwrap();
    let c = Connection::open(&path).unwrap();
    assert_eq!(election_columns(&c), election_columns(&fresh));
    assert_eq!(objects(&c), objects(&fresh));
    let n: i64 = c
        .query_row("SELECT count(*) FROM elections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 8);
    drop(c);
    assert!(matches!(
        hub_store::downgrade_to_17(&path),
        Err(HubStoreError::Schema(_))
    ));
    drop(hub_store::open(&path).unwrap());
    assert_eq!(version(&path), 19);
    assert!(has_table(&Connection::open(&path).unwrap(), "ingest_queue"));
}

#[test]
fn a_failed_migration_leaves_the_file_at_16() {
    let path = v16_copy("migrate_atomic").join("hub.db");
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE elections SET params = x'05' WHERE state = 'finished'",
            [],
        )
        .unwrap();
    let e = hub_store::open(&path).expect_err("a params row that does not decode");
    assert!(matches!(e, HubStoreError::Decode(_)), "{e}");
    assert_eq!(version(&path), 16);
    let c = Connection::open(&path).unwrap();
    for t in ["election_metadata", "election_wardens", "warden_seen"] {
        assert!(!has_table(&c, t), "{t} left behind");
    }
}

#[test]
fn versions_15_and_20_are_refused_untouched() {
    for v in [15i64, 20] {
        let path = v16_copy(&format!("migrate_v{v}")).join("hub.db");
        Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", v)
            .unwrap();
        let e = hub_store::open(&path).expect_err("refused");
        assert!(matches!(e, HubStoreError::Schema(_)), "{e}");
        assert_eq!(version(&path), v);
        assert!(!has_table(
            &Connection::open(&path).unwrap(),
            "election_wardens"
        ));
    }
}

/// The migrated file serves through the explorer: every election listed with no title, the old
/// time columns as the timeline, and the backfilled committees in the warden counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_migrated_hub_serves_its_elections_and_committees() {
    let dir = v16_copy("migrate_serve");
    let h = start_hub(hub_config(&dir, 5)).await;
    let get = |p: String| {
        let addr = h.addr;
        async move {
            let r = reqwest::get(format!("http://{addr}/explorer/v1{p}"))
                .await
                .unwrap();
            assert_eq!(r.status().as_u16(), 200, "{p}");
            serde_json::from_slice::<Value>(&r.bytes().await.unwrap()).unwrap()
        }
    };
    let all = get("/elections?limit=100".into()).await;
    let list = all["elections"].as_array().unwrap();
    assert_eq!(list.len(), 8);
    assert!(list.iter().all(|e| e["title"].is_null()));
    let finished = list.iter().find(|e| e["state"] == "finished").unwrap();
    let d = get(format!(
        "/elections/{}",
        finished["electionId"].as_str().unwrap()
    ))
    .await;
    let steps: Vec<(&str, u64)> = d["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["step"].as_str().unwrap(), s["at"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        steps,
        [
            ("created", 1_797_000_000_004),
            ("closing", 1_797_000_100_000),
            ("tallying", 1_797_000_200_000)
        ]
    );
    let w = get("/wardens?limit=100".into()).await;
    let total: u64 = w["wardens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["electionCount"].as_u64().unwrap())
        .sum();
    assert_eq!(total, 8 * 3);
    h.kill().await;
}

#[test]
fn a_description_is_written_once() {
    let path = tmpdir("metadata_once").join("hub.db");
    let mut conn = hub_store::open(&path).unwrap();
    let eid = [9u8; 32];
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at) VALUES (?1, x'00', x'00', 'ready', 0)",
        params![eid.as_slice()],
    )
    .unwrap();
    let put = |c: &mut Connection, b: &[u8]| hub_store::put_metadata(c, &eid, b, Some("t"), 1);
    assert_eq!(put(&mut conn, b"{}").unwrap(), MetadataPut::Stored);
    assert_eq!(put(&mut conn, b"{}").unwrap(), MetadataPut::Same);
    assert!(matches!(
        put(&mut conn, b"{ }"),
        Err(HubStoreError::Conflict("metadata_exists"))
    ));
    assert_eq!(hub_store::metadata(&conn, &eid).unwrap().unwrap(), b"{}");
    // Kill counterpart: the triggers refuse what a broken put would do.
    assert!(
        conn.execute("UPDATE election_metadata SET bytes = x'00'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM election_metadata", []).is_err());
}

#[test]
fn a_closed_session_clears_only_its_own_row_and_a_restart_clears_all() {
    let path = tmpdir("warden_seen").join("hub.db");
    let conn = hub_store::open(&path).unwrap();
    let w = [4u8; 32];
    let row = |c: &Connection| -> (Option<i64>, i64) {
        c.query_row(
            "SELECT connected_since, last_seen FROM warden_seen WHERE warden_id = ?1",
            [w.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    hub_store::session_opened(&conn, &w, 100).unwrap();
    hub_store::session_opened(&conn, &w, 200).unwrap();
    // The first session's close comes after the second opened.
    hub_store::session_closed(&conn, &w, 100, 250).unwrap();
    assert_eq!(row(&conn), (Some(200), 200));
    hub_store::session_closed(&conn, &w, 200, 300).unwrap();
    assert_eq!(row(&conn), (None, 300));
    hub_store::session_opened(&conn, &w, 400).unwrap();
    drop(conn);
    let conn = hub_store::open(&path).unwrap();
    assert_eq!(row(&conn), (None, 400));
}

#[test]
fn state_changes_record_ready_and_the_end_once() {
    let path = tmpdir("election_events").join("hub.db");
    let conn = hub_store::open(&path).unwrap();
    let eid = [7u8; 32];
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at) VALUES (?1, x'00', x'00', 'key_ceremony', 0)",
        params![eid.as_slice()],
    )
    .unwrap();
    for s in ["ready", "closing", "tallying", "failed_tally_timeout"] {
        conn.execute(
            "UPDATE elections SET state = ?2 WHERE election_id = ?1",
            params![eid.as_slice(), s],
        )
        .unwrap();
    }
    let steps: std::collections::BTreeSet<String> = conn
        .prepare("SELECT step FROM election_events")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(steps, ["failed".to_string(), "ready".to_string()].into());
}

/// Schema 19 (SPEC.md "Retention"): an 18 file gains `elections.purged_at` and the relaxed
/// `no_delete` triggers; `--downgrade-schema 18` gives back exactly the schema 18 objects and
/// columns, and the next open migrates again.
#[test]
fn a_schema_18_file_gains_the_purge_column_and_goes_back() {
    let path = v16_copy("migrate_v18").join("hub.db");
    drop(hub_store::open(&path).unwrap());
    hub_store::downgrade_to_18(&path).unwrap();
    assert_eq!(version(&path), 18);
    let fresh = Connection::open_in_memory().unwrap();
    for s in [
        hub_store::HUB_SCHEMA,
        hub_store::HUB_SCHEMA_17,
        hub_store::HUB_SCHEMA_18,
    ] {
        fresh.execute_batch(s).unwrap();
    }
    let trigger_sql = |c: &Connection| -> Vec<String> {
        c.prepare("SELECT sql FROM sqlite_schema WHERE type = 'trigger' ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let c = Connection::open(&path).unwrap();
    assert_eq!(election_columns(&c), election_columns(&fresh));
    assert_eq!(objects(&c), objects(&fresh));
    assert_eq!(trigger_sql(&c), trigger_sql(&fresh));
    drop(c);
    assert!(matches!(
        hub_store::downgrade_to_18(&path),
        Err(HubStoreError::Schema(_))
    ));
    drop(hub_store::open(&path).unwrap());
    assert_eq!(version(&path), 19);
    let c = Connection::open(&path).unwrap();
    assert!(election_columns(&c).contains(&"purged_at".to_string()));
    let n: i64 = c
        .query_row("SELECT count(*) FROM elections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 8);
}
