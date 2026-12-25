//! Schemas 17 to 24 (SPEC.md "Version constants"): a real schema 16 file (`fixtures/hub-v16.db`,
//! one election per state, written by the schema 16 store) is refused untouched while it holds
//! an unfinished or unverified election, and once every election is finished and verified
//! migrates in one transaction with every committee backfilled; 17 migrates to 18 and an empty
//! queue goes back to 17; a 19 file's queued and held envelopes move into bodies and come back
//! inline; other versions are refused untouched; the new tables keep their rules.
mod common;

use std::path::{Path, PathBuf};

use common::*;
use rusqlite::{Connection, params};
use serde_json::Value;
use wardens_hub::store as hub_store;
use wardens_hub::store::{HubStoreError, MetadataPut};
use wardens_protocol::params::ElectionParams;

/// The fixture's states (one election per state) once [`v16_upgradable`] ended the live ones.
const UPGRADED_STATES: [&str; 8] = [
    "failed_tally_timeout",
    "failed_tally_timeout",
    "failed_tally_timeout",
    "failed_tally_timeout",
    "finished",
    "failed_ceremony_timeout",
    "failed_tally_timeout",
    "failed_inconsistent",
];

/// [`v16_copy`] after [`finish_and_verify`].
fn v16_upgradable(name: &str) -> PathBuf {
    let dir = v16_copy(name);
    finish_and_verify(&dir.join("hub.db"));
    dir
}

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
    let path = v16_upgradable("migrate_v16").join("hub.db");
    assert_eq!(version(&path), 16);
    let conn = hub_store::open(&path).unwrap();
    // And on to 24 (`a_schema_18_file_gains_the_purge_column_and_goes_back`, `bodies`, `groups`).
    assert_eq!(version(&path), 24);
    let rows: Vec<(Vec<u8>, String)> = conn
        .prepare("SELECT params, state FROM elections ORDER BY created_at")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let states: Vec<&str> = rows.iter().map(|(_, s)| s.as_str()).collect();
    assert_eq!(states, UPGRADED_STATES, "states are kept");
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
    // Reopening a 23 file changes nothing.
    drop(hub_store::open(&path).unwrap());
    assert_eq!(version(&path), 24);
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
    let path = v16_upgradable("downgrade").join("hub.db");
    drop(hub_store::open(&path).unwrap());
    back_to_21(&path);
    hub_store::downgrade_to_20(&path).unwrap();
    hub_store::downgrade_to_19(&path, hub_store::MOVE_CHUNK_BYTES).unwrap();
    let mut conn = Connection::open(&path).unwrap();
    let eid: Vec<u8> = conn
        .query_row(
            "SELECT election_id FROM elections ORDER BY created_at LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    // Running again, as a previous release could leave it, for the queued row.
    conn.execute(
        "UPDATE elections SET state = 'ready' WHERE election_id = ?1",
        params![eid],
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
    // Ended again before the upgrade, which refuses a running election.
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE elections SET state = 'failed_tally_timeout' WHERE state = 'ready'",
            [],
        )
        .unwrap();
    drop(hub_store::open(&path).unwrap());
    assert_eq!(version(&path), 24);
    assert!(has_table(&Connection::open(&path).unwrap(), "ingest_queue"));
}

#[test]
fn a_failed_migration_leaves_the_file_at_16() {
    let path = v16_upgradable("migrate_atomic").join("hub.db");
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

/// AC5 (SPEC.md "Signals, timeouts and versions"): a file holding an unfinished election, or a
/// finished one without `FLAG_VERIFIED`, is refused by `open` and `check_upgrade` naming it and
/// the count, byte for byte as it was; schema 22 does not go back.
#[test]
fn an_unfinished_or_unverified_election_refuses_the_upgrade_untouched() {
    let path = v16_copy("migrate_refused").join("hub.db");
    let refused = |what: &str, count: usize| {
        let before = std::fs::read(&path).unwrap();
        let first: Vec<u8> = Connection::open(&path)
            .unwrap()
            .query_row(
                &format!("SELECT election_id FROM elections WHERE {what} ORDER BY election_id"),
                [],
                |r| r.get(0),
            )
            .unwrap();
        let named = format!("election {} is", hex(&first));
        match hub_store::open(&path) {
            Err(HubStoreError::Schema(m)) => {
                assert!(
                    m.contains(&named) && m.contains(&format!("({count} such)")),
                    "{m}"
                )
            }
            other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
        }
        let c = hub_store::check_upgrade(&path).unwrap();
        assert!(c.refused() && c.to_string().contains(&named), "{c}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "untouched");
        assert_eq!(version(&path), 16);
    };
    refused(
        "state IN ('key_ceremony', 'ready', 'closing', 'tallying')",
        4,
    );
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE elections SET state = 'finished' WHERE state IN ('key_ceremony', 'ready', 'closing', 'tallying')",
            [],
        )
        .unwrap();
    refused("1", 8);
    finish_and_verify(&path);
    drop(hub_store::open(&path).unwrap());
    assert_eq!(version(&path), 24);
    let c = Connection::open(&path).unwrap();
    assert!(has_table(&c, "election_policies"));
    assert!(!has_table(&c, "exclusion_reports"));
    drop(c);
    let e = hub_store::downgrade_to_20(&path).expect_err("23 does not go back to 20");
    assert!(matches!(e, HubStoreError::Schema(_)), "{e}");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn versions_15_and_25_are_refused_untouched() {
    for v in [15i64, 25] {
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
    let dir = v16_upgradable("migrate_serve");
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
    assert_eq!(list.iter().filter(|e| e["state"] == "finished").count(), 1);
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
    let path = v16_upgradable("migrate_v18").join("hub.db");
    drop(hub_store::open(&path).unwrap());
    back_to_21(&path);
    hub_store::downgrade_to_20(&path).unwrap();
    hub_store::downgrade_to_19(&path, hub_store::MOVE_CHUNK_BYTES).unwrap();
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
    assert_eq!(version(&path), 24);
    let c = Connection::open(&path).unwrap();
    assert!(election_columns(&c).contains(&"purged_at".to_string()));
    let n: i64 = c
        .query_row("SELECT count(*) FROM elections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 8);
}

/// `--check-upgrade` reads what the next start would do and changes nothing: a refusal, a 16
/// file to migrate, a 23 file with nothing to do, a version this build refuses.
#[test]
fn the_upgrade_check_reports_and_changes_nothing() {
    let path = v16_copy("check_upgrade").join("hub.db");
    let bytes = |p: &Path| std::fs::read(p).unwrap();
    let before = bytes(&path);
    let c = hub_store::check_upgrade(&path).unwrap();
    assert!(c.refused() && c.to_string().contains("REFUSED"), "{c}");
    assert_eq!(bytes(&path), before, "the file is unchanged");
    finish_and_verify(&path);
    let before = bytes(&path);
    let c = hub_store::check_upgrade(&path).unwrap();
    assert_eq!((c.version, c.refusal.as_deref()), (16, None), "{c}");
    assert_eq!(bytes(&path), before, "the file is unchanged");
    assert_eq!(version(&path), 16);
    drop(hub_store::open(&path).unwrap());
    let c = hub_store::check_upgrade(&path).unwrap();
    assert_eq!(
        (c.version, c.queued, c.held, c.refused()),
        (24, 0, 0, false)
    );
    assert_eq!(c.to_string(), "schema 24: nothing to do");
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 25)
        .unwrap();
    assert!(hub_store::check_upgrade(&path).unwrap().refused());
}

/// SPEC.md "Signals, timeouts and versions": a hub upgrading a schema 19 file listens first; its
/// health reports each migration step, every other route and a warden's session get 503
/// `Unavailable` with `Retry-After` until it is ready, and then the health is the usual body.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_migrating_hub_answers_its_health_and_refuses_the_rest() {
    use wardens_protocol::wire::{ApiError, ErrorCode, decode, routes};

    let dir = v16_upgradable("migrate_listen_first");
    let path = dir.join("hub.db");
    drop(hub_store::open(&path).unwrap());
    back_to_21(&path);
    hub_store::downgrade_to_20(&path).unwrap();
    hub_store::downgrade_to_19(&path, hub_store::MOVE_CHUNK_BYTES).unwrap();
    let eid: [u8; 32] = Connection::open(&path)
        .unwrap()
        .query_row("SELECT election_id FROM elections LIMIT 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    let mut cfg = hub_config(&dir, 3);
    cfg.migration_delay = Some(std::time::Duration::from_millis(1500));
    let starting = wardens_hub::start(cfg).await.unwrap();
    let addr = starting.addr;
    let http = Http::new(addr);
    let mut steps = Vec::new();
    for _ in 0..200 {
        let (code, body) = http.get(routes::HEALTH).await;
        assert_eq!(code, 200);
        let v: Value = serde_json::from_slice(&body).unwrap();
        if v["status"] == "migrating" && !steps.contains(&v["step"]) {
            steps.push(v["step"].clone());
            break;
        }
        assert_ne!(v["status"], "ok", "{v}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(steps, ["schema 19 to 24"]);
    let r = reqwest::get(format!("http://{addr}{}", routes::election(&eid)))
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 503);
    assert_eq!(r.headers()["retry-after"], "1");
    let e: ApiError = decode(&r.bytes().await.unwrap()).unwrap();
    assert_eq!(e.code, ErrorCode::Unavailable);
    match tokio_tungstenite::connect_async(format!("ws://{addr}{}", routes::SESSION)).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => assert_eq!(r.status(), 503),
        other => panic!("a session during the start-up: {:?}", other.map(|_| ())),
    }
    let hub = starting.ready().await.unwrap();
    let (code, body) = http.get(routes::HEALTH).await;
    assert_eq!(
        (code, body.as_slice()),
        (200, br#"{"status":"ok"}"#.as_slice())
    );
    let (code, _) = http.get(&routes::election(&[9; 32])).await;
    assert_eq!(code, 404, "served once ready");
    assert_eq!(version(&path), 24);
    hub.kill().await;
}

/// SPEC.md "Signals, timeouts and versions": a start-up that fails returns its own error within
/// the drain bound, even with a client stalled half way through a request, and frees the lock.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_start_returns_its_error_despite_a_stalled_client() {
    use tokio::io::AsyncWriteExt;

    let dir = v16_upgradable("migrate_fail_stalled");
    Connection::open(dir.join("hub.db"))
        .unwrap()
        .execute(
            "UPDATE elections SET params = x'05' WHERE state = 'finished'",
            [],
        )
        .unwrap();
    let mut cfg = hub_config(&dir, 5);
    cfg.migration_delay = Some(std::time::Duration::from_millis(1000));
    let starting = wardens_hub::start(cfg).await.unwrap();
    // A request head that never ends: the server is still reading it when the start-up fails.
    let mut stalled = tokio::net::TcpStream::connect(starting.addr).await.unwrap();
    stalled
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: hub\r\n")
        .await
        .unwrap();
    let r = tokio::time::timeout(std::time::Duration::from_secs(20), starting.ready())
        .await
        .expect("the failed start-up waited for the stalled client");
    match r {
        Err(wardens_hub::HubError::Store(HubStoreError::Decode(_))) => {}
        Err(e) => panic!("not the migration's error: {e}"),
        Ok(_) => panic!("a migration that fails"),
    }
    hub_store::lock_data_dir(&dir).expect("the data directory is still locked");
    drop(stalled);
}

/// A schema 22 file holding one election of `state` (verified) and, in it, a body of each of
/// `bodies` in parts, as the previous release stored them. Returns the path and the ids.
fn v22_with_bodies(name: &str, state: &str, bodies: &[Vec<u8>]) -> (PathBuf, Vec<i64>) {
    let path = tmpdir(name).join("hub.db");
    drop(hub_store::open(&path).unwrap());
    back_to_22(&path);
    let params = ElectionParams {
        version: wardens_protocol::params::PARAMS_VERSION,
        election_id: V22_ELECTION,
        organizer_nonce: [0; 32],
        nu: 1,
        theta: 1,
        quorum_q: 1,
        num_fields: 1,
        max_value: 1,
        start: 0,
        end: 1,
        flags: wardens_protocol::params::FLAG_VERIFIED,
        organizer_pk: vec![],
        eligibility: wardens_protocol::params::Eligibility::Census {
            root: [0; 32],
            size: 0,
        },
        ballot_rules: [0; 32],
        committee: vec![[1; 32]],
    };
    let c = Connection::open(&path).unwrap();
    c.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at)
         VALUES (?1, ?2, x'00', ?3, 0)",
        params![V22_ELECTION.as_slice(), params.canonical(), state],
    )
    .unwrap();
    let mut ids = Vec::new();
    for b in bodies {
        c.execute(
            "INSERT INTO ballot_bodies (election_id, len, env_len) VALUES (?1, ?2, ?2)",
            params![V22_ELECTION.as_slice(), b.len() as i64],
        )
        .unwrap();
        let id = c.last_insert_rowid();
        // Two parts, as a body over one part is stored.
        let (head, tail) = b.split_at(b.len() / 2);
        for (k, part) in [head, tail].into_iter().enumerate() {
            c.execute(
                "INSERT INTO ballot_body_parts (id, bytes) VALUES (?1, ?2)",
                params![id * 4096 + k as i64, part],
            )
            .unwrap();
        }
        ids.push(id);
    }
    assert_eq!(version(&path), 22);
    (path, ids)
}

const V22_ELECTION: [u8; 32] = [0x22; 32];

/// The bytes of a body: an envelope's encoding, then its proof.
fn body_of(seed: u8) -> Vec<u8> {
    wardens_protocol::body::body_bytes(&wardens_protocol::package::BallotEnvelope {
        version: wardens_protocol::package::ENVELOPE_VERSION,
        package: vec![seed; 300],
        voter_pk: vec![seed; 4],
        voter_sig: vec![seed; 8],
        validity_proof: Some(vec![seed ^ 0x55; 64]),
        csp_sig: None,
    })
    .unwrap()
}

/// Schema 22 to 23 changes the form of the queue, the offers and the freeze: it waits until
/// every election is terminal, and leaves a refused file as it was.
#[test]
fn migration_22_to_23_is_refused_with_a_live_election_and_leaves_the_file() {
    for state in ["ready", "closing", "tallying"] {
        let (path, _) = v22_with_bodies(&format!("v22_live_{state}"), state, &[body_of(1)]);
        let before = std::fs::read(&path).unwrap();
        let e = hub_store::open(&path).expect_err("refused");
        let HubStoreError::Schema(why) = &e else {
            panic!("{e}");
        };
        assert!(
            why.contains("schema 22 to 24") && why.contains(&hex(&V22_ELECTION)),
            "{why}"
        );
        assert_eq!(version(&path), 22);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "the file is unchanged"
        );
        let check = hub_store::check_upgrade(&path).unwrap();
        assert!(check.refused() && check.refusal.is_some(), "{check}");
    }
}

/// Each body of an ended election gets its address from its parts and its file, its bytes
/// unchanged; the election keeps its proofs (no purge), and one created afterwards will purge.
#[test]
fn migration_computes_body_hash_and_keeps_bytes() {
    let bodies = [body_of(1), body_of(2), body_of(3)];
    let (path, ids) = v22_with_bodies("v22_hashes", "finished", &bodies);
    let conn = hub_store::open(&path).unwrap();
    assert_eq!(version(&path), 24);
    let store = wardens_hub::bodies::FileBodies::open(&path);
    for (id, bytes) in ids.iter().zip(&bodies) {
        let hash: Vec<u8> = conn
            .query_row(
                "SELECT body_hash FROM ballot_bodies WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        let want = wardens_protocol::body::body_hash(bytes);
        assert_eq!(hash, want.to_vec());
        assert_eq!(
            wardens_hub::bodies::BodyStore::read(&store, &V22_ELECTION, &want).unwrap(),
            wardens_hub::bodies::BodyRead::Present(bytes.clone())
        );
    }
    let purge: i64 = conn
        .query_row(
            "SELECT proof_purge FROM elections WHERE election_id = ?1",
            [V22_ELECTION.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(purge, 0, "an earlier election keeps its proofs");
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at)
         VALUES (?1, x'00', x'00', 'ready', 0)",
        [[0x23u8; 32].as_slice()],
    )
    .unwrap();
    let purge: i64 = conn
        .query_row(
            "SELECT proof_purge FROM elections WHERE election_id = ?1",
            [[0x23u8; 32].as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(purge, 1, "an election created at 23 purges");
    assert_eq!(
        hub_store::body_violations(&conn).unwrap().len(),
        3,
        "no row holds them"
    );
}

/// Two bodies of one election with the same bytes cannot both have their address: the
/// migration refuses, naming both, and leaves the file at 22.
#[test]
fn migration_refuses_two_equal_bodies_naming_them() {
    let (path, ids) = v22_with_bodies(
        "v22_equal",
        "finished",
        &[body_of(1), body_of(2), body_of(1)],
    );
    let e = hub_store::open(&path).expect_err("refused");
    let HubStoreError::Schema(why) = &e else {
        panic!("{e}");
    };
    assert!(
        why.contains(&format!("ballot bodies {} and {}", ids[0], ids[2])),
        "{why}"
    );
    assert!(why.contains(&hex(&V22_ELECTION)), "{why}");
    assert_eq!(version(&path), 22);
    let c = Connection::open(&path).unwrap();
    assert!(!has_table(&c, "body_unlinks"), "nothing of 23 was created");
}

/// `--check-upgrade` names two equal bodies of one election, as the migration would, without
/// changing the file; bodies of equal length that differ pass.
#[test]
fn check_upgrade_names_two_equal_bodies() {
    let (path, ids) = v22_with_bodies(
        "v22_check_equal",
        "finished",
        &[body_of(1), body_of(2), body_of(1)],
    );
    let before = std::fs::read(&path).unwrap();
    let c = hub_store::check_upgrade(&path).unwrap();
    let why = c.refusal.clone().unwrap_or_default();
    assert!(
        why.contains(&format!("ballot bodies {} and {}", ids[0], ids[2])),
        "{c}"
    );
    assert!(c.refused() && c.to_string().contains("REFUSED"), "{c}");
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing written");
    let (path, _) = v22_with_bodies("v22_check_distinct", "finished", &[body_of(1), body_of(2)]);
    let c = hub_store::check_upgrade(&path).unwrap();
    assert_eq!(c.refusal, None, "{c}");
}

/// `--check-upgrade` names a package logged inline whose bytes a held body row holds, which stops
/// the migration too.
#[test]
fn check_upgrade_names_an_inline_package_at_a_bodys_address() {
    let (dir, side) = v22_fixture("v22_check_inline");
    let path = dir.join("hub.db");
    let eid = fixture_eid(&side);
    let inline = log_inline_rows(&path, &eid);
    let (pos, bytes) = &inline[0];
    {
        let c = Connection::open(&path).unwrap();
        c.execute(
            "INSERT INTO ballot_bodies (election_id, len, env_len) VALUES (?1, ?2, ?2)",
            params![eid.as_slice(), bytes.len() as i64],
        )
        .unwrap();
        let id = c.last_insert_rowid();
        c.execute(
            "INSERT INTO ballot_body_parts (id, bytes) VALUES (?1, ?2)",
            params![id * 4096, bytes],
        )
        .unwrap();
        c.execute(
            "INSERT INTO quarantine (election_id, pkg_digest, voter_id, nonce, cast_at,
                 package, proof, nacked_by, state, held_at, voter_pk, voter_sig, body_id, head,
                 pkg_len)
             VALUES (?1, ?2, ?4, ?4, 10, x'', x'', 0, 'held', 0, x'', x'', ?3, x'00', 400)",
            params![
                eid.as_slice(),
                [*pos as u8; 32].as_slice(),
                id,
                [0x99u8; 32].as_slice()
            ],
        )
        .unwrap();
    }
    let c = hub_store::check_upgrade(&path).unwrap();
    let why = c.refusal.clone().unwrap_or_default();
    assert!(
        why.contains(&format!("batch 1, position {pos}")) && why.contains("has the bytes"),
        "{c}"
    );
    assert!(
        hub_store::open(&path).is_err(),
        "the migration stops there too"
    );
}

/// A copy of the schema 22 fixture (`fixtures/hub-v22.db`: one verified election finished by the
/// previous release with a re-vote, one exclusion and two batches) as `<dir>/hub.db`, and its
/// sidecar.
fn v22_fixture(name: &str) -> (PathBuf, Value) {
    let dir = tmpdir(name);
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    std::fs::copy(fixtures.join("hub-v22.db"), dir.join("hub.db")).unwrap();
    let side = std::fs::read_to_string(fixtures.join("hub-v22.json")).unwrap();
    (dir, serde_json::from_str(&side).unwrap())
}

fn fixture_eid(side: &Value) -> [u8; 32] {
    wardens_protocol::wire::parse_hex32(side["election_id"].as_str().unwrap()).unwrap()
}

/// Each body's bytes from its parts, by id, as schema 22 keeps them.
fn parts_by_id(c: &Connection) -> std::collections::BTreeMap<i64, Vec<u8>> {
    let mut out = std::collections::BTreeMap::<i64, Vec<u8>>::new();
    let mut stmt = c
        .prepare("SELECT id, bytes FROM ballot_body_parts ORDER BY id")
        .unwrap();
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
        .unwrap();
    for r in rows {
        let (id, b) = r.unwrap();
        out.entry(id / 4096).or_default().extend_from_slice(&b);
    }
    out
}

/// Every schema object's type, name and text, sorted.
fn schema_text(c: &Connection) -> Vec<(String, String, Option<String>)> {
    c.prepare(
        "SELECT type, name, sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY 1, 2",
    )
    .unwrap()
    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

/// Inline log rows as a schema 19 hub wrote them, appended to batch 1 of the fixture: one with
/// its voter row and proof, one with its voter row only, one with neither. Returns each one's
/// position and body bytes.
fn log_inline_rows(path: &Path, eid: &[u8; 32]) -> Vec<(i64, Vec<u8>)> {
    let c = Connection::open(path).unwrap();
    let mut out = Vec::new();
    for (pos, voters, proof) in [(2i64, true, true), (3, true, false), (4, false, false)] {
        let seed = pos as u8;
        let env = wardens_protocol::package::BallotEnvelope {
            version: wardens_protocol::package::ENVELOPE_VERSION,
            package: vec![seed; 400],
            voter_pk: if voters { vec![seed; 4] } else { vec![] },
            voter_sig: if voters { vec![seed; 8] } else { vec![] },
            validity_proof: proof.then(|| vec![seed ^ 0x55; 64]),
            csp_sig: None,
        };
        c.execute(
            "INSERT INTO log_packages (election_id, batch_no, position, pkg_digest, voter_id,
                 nonce, cast_at, bytes) VALUES (?1, 1, ?2, ?3, ?3, ?3, 10, ?4)",
            params![eid.as_slice(), pos, [seed; 32].as_slice(), env.package],
        )
        .unwrap();
        if voters {
            c.execute(
                "INSERT INTO log_voters VALUES (?1, 1, ?2, ?3, ?4, NULL)",
                params![eid.as_slice(), pos, env.voter_pk, env.voter_sig],
            )
            .unwrap();
        }
        if let Some(p) = &env.validity_proof {
            c.execute(
                "INSERT INTO log_proofs VALUES (?1, 1, ?2, ?3)",
                params![eid.as_slice(), pos, p],
            )
            .unwrap();
        }
        out.push((pos, wardens_protocol::body::body_bytes(&env).unwrap()));
    }
    out
}

/// The body file bytes of each logged package of `eid`, by `(batch, position)`.
fn logged_files(c: &Connection, eid: &[u8; 32]) -> std::collections::BTreeMap<(u32, u32), Vec<u8>> {
    let files = wardens_hub::bodies::FileBodies::of(c);
    let mut out = std::collections::BTreeMap::new();
    for n in 0..2u32 {
        let hashes = hub_store::batch_body_hashes(c, eid, n).unwrap();
        for (pos, h) in (0u32..).zip(hashes) {
            match wardens_hub::bodies::BodyStore::read(&files, eid, &h).unwrap() {
                wardens_hub::bodies::BodyRead::Present(b) => {
                    assert_eq!(wardens_protocol::body::body_hash(&b), h);
                    out.insert((n, pos), b);
                }
                other => panic!("{n}/{pos}: {other:?}"),
            }
        }
    }
    out
}

/// SPEC.md "Rollback": bodies in parts and packages logged inline (with `log_voters` and
/// `log_proofs`) move to files a chunk a transaction, a cut move resumes, and at the end hub.db
/// holds no body byte and every file what the rows held.
#[test]
fn migration_moves_terminal_bodies_inline_rows_and_log_proofs_to_files_resumably() {
    let (dir, side) = v22_fixture("v22_move");
    let path = dir.join("hub.db");
    let eid = fixture_eid(&side);
    let inline = log_inline_rows(&path, &eid);
    let parts = parts_by_id(&Connection::open(&path).unwrap());
    assert_eq!(parts.len(), 4);
    // One body a transaction, one transaction: the open stops after the first body.
    let conn = hub_store::open_upgrading(&path, 1, Some(1)).unwrap();
    assert_eq!(version(&path), 24);
    assert_eq!(hub_store::pending_files(&conn).unwrap().0, 3);
    assert_eq!(hub_store::pending_files(&conn).unwrap().1, 3);
    drop(conn);
    let conn = hub_store::open_upgrading(&path, 1, Some(4)).unwrap();
    assert_eq!(hub_store::pending_files(&conn).unwrap().0, 0);
    assert_eq!(
        hub_store::pending_files(&conn).unwrap().1,
        2,
        "one inline row moved"
    );
    drop(conn);
    let conn = hub_store::open(&path).unwrap();
    assert!(!has_table(&conn, "ballot_body_parts"));
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(
        count("SELECT count(*) FROM log_packages WHERE body_id IS NULL OR length(bytes) > 0"),
        0
    );
    assert_eq!(count("SELECT count(*) FROM log_voters"), 0);
    assert_eq!(count("SELECT count(*) FROM log_proofs"), 0);
    let files = logged_files(&conn, &eid);
    let ids: Vec<i64> = conn
        .prepare("SELECT body_id FROM log_packages ORDER BY batch_no, position")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for ((n, pos), id) in [(0u32, 0u32), (0, 1), (1, 0), (1, 1)].into_iter().zip(&ids) {
        assert_eq!(files[&(n, pos)], parts[id], "{n}/{pos}");
    }
    for (pos, bytes) in &inline {
        assert_eq!(&files[&(1, *pos as u32)], bytes, "inline {pos}");
    }
    let fb = wardens_hub::bodies::FileBodies::of(&conn);
    assert_eq!(
        hub_store::check_files(&conn, &fb, None, false, &|| false).unwrap(),
        Vec::<String>::new()
    );
    assert!(fb.tmp_files().unwrap().is_empty());
}

/// P5: the stored freeze certificate and acks of the protocol 12 freeze are re-encoded with no
/// `proofs_root`: they decode and the certificate verifies under `freeze-ack-sums`.
#[test]
fn migration_reencodes_freezes_without_proofs_root() {
    let (dir, side) = v22_fixture("v22_freezes");
    let path = dir.join("hub.db");
    let eid = fixture_eid(&side);
    let conn = hub_store::open(&path).unwrap();
    let cert = hub_store::freeze_certificate(&conn, &eid).unwrap().unwrap();
    assert_eq!(cert.freeze.proofs_root, None);
    let list: Vec<String> = side["trusted_wardens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let trusted = wardens_sdk_trusted(&list.join("\n"));
    let params = hub_store::load_election(&conn, &eid)
        .unwrap()
        .unwrap()
        .params;
    cert.verify(&params, &trusted).unwrap();
    let acks = hub_store::freeze_acks(&conn, &eid).unwrap();
    assert_eq!(acks.len(), 3);
    for a in &acks {
        assert_eq!(a.freeze, cert.freeze);
        a.verify(&params, &trusted).unwrap();
    }
    assert_eq!(
        hub_store::stored_freeze(&conn, &eid).unwrap().unwrap(),
        cert.freeze
    );
}

/// The trusted list of a warden list's text.
fn wardens_sdk_trusted(text: &str) -> wardens_protocol::params::TrustedWardens {
    let list = wardens_protocol::params::parse_warden_list(text).unwrap();
    wardens_protocol::params::TrustedWardens::from_public_keys(list.into_iter().map(|(pk, _)| pk))
        .unwrap()
}

/// The fixture's re-encoded freeze keeps its triggers: no update or delete of the freeze, its
/// acks or its certificate goes through after the migration.
#[test]
fn migration_leaves_the_freeze_triggers_in_place() {
    let (dir, _) = v22_fixture("v22_freeze_triggers");
    let conn = hub_store::open(&dir.join("hub.db")).unwrap();
    for sql in [
        "UPDATE freeze_acks SET ack = x'00'",
        "DELETE FROM freeze_acks",
        "UPDATE freezes SET certificate = NULL",
        "UPDATE freezes SET proofs_root = zeroblob(32)",
        "DELETE FROM freezes",
    ] {
        assert!(conn.execute(sql, []).is_err(), "{sql}");
    }
    for t in [
        "freezes_set_once",
        "freeze_acks_immutable",
        "freeze_acks_no_delete",
    ] {
        assert!(has_table(&conn, t), "{t}");
    }
}

/// SPEC.md "Retention": an election that was terminal before the migration keeps every proof
/// through the purge (`proof_purge = 0`), so the downgrade can give every byte back.
#[test]
fn migration_does_not_purge_proofs_of_earlier_elections() {
    let (dir, side) = v22_fixture("v22_no_purge");
    let path = dir.join("hub.db");
    let eid = fixture_eid(&side);
    let mut conn = hub_store::open(&path).unwrap();
    conn.execute("UPDATE elections SET purged_at = NULL", [])
        .unwrap();
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    while !hub_store::purge_step_with(&mut conn, &files, &eid, 1).unwrap() {}
    hub_store::drain_unlinks(&mut conn, &files).unwrap();
    let purged: i64 = conn
        .query_row(
            "SELECT count(*) FROM ballot_bodies WHERE proof_purged = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(purged, 0);
    let bodies = logged_files(&conn, &eid);
    assert_eq!(bodies.len(), 4, "superseded and excluded proofs included");
    assert!(files.files(Some(&eid)).unwrap().iter().all(|f| !f.env));
}

/// `--downgrade-schema 22` gives back the schema 22 file: every body's bytes in its parts, the
/// freezes in their protocol 12 encoding, the schema text byte for byte; the body files go, and
/// the next open migrates again. An election created at 23 refuses it.
#[test]
fn downgrade_23_to_22_restores_every_byte() {
    let (dir, side) = v22_fixture("v22_downgrade");
    let path = dir.join("hub.db");
    let eid = fixture_eid(&side);
    let (parts, freezes, schema) = {
        let c = Connection::open(&path).unwrap();
        let freezes: Vec<(Vec<u8>, Option<Vec<u8>>)> = c
            .prepare(
                "SELECT ack, NULL FROM freeze_acks UNION ALL SELECT certificate, NULL FROM freezes
                 ORDER BY 1",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        (parts_by_id(&c), freezes, schema_text(&c))
    };
    let conn = hub_store::open(&path).unwrap();
    let served = logged_files(&conn, &eid);
    drop(conn);
    hub_store::downgrade_to_23(&path).unwrap();
    hub_store::downgrade_to_22(&path, 1).unwrap();
    assert_eq!(version(&path), 22);
    let c = Connection::open(&path).unwrap();
    assert_eq!(parts_by_id(&c), parts, "every body's bytes");
    let after: Vec<(Vec<u8>, Option<Vec<u8>>)> = c
        .prepare(
            "SELECT ack, NULL FROM freeze_acks UNION ALL SELECT certificate, NULL FROM freezes
             ORDER BY 1",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(after, freezes, "the freezes as protocol 12 encoded them");
    assert_eq!(schema_text(&c), schema, "the schema 22 text");
    drop(c);
    assert!(!dir.join("bodies").exists(), "the body files are gone");
    let conn = hub_store::open(&path).unwrap();
    assert_eq!(logged_files(&conn, &eid), served, "and again at 23");
    // An election created at 23 may have lost proofs: no way back.
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at)
         VALUES (?1, x'00', x'00', 'finished', 0)",
        [[0x23u8; 32].as_slice()],
    )
    .unwrap();
    drop(conn);
    let e = hub_store::downgrade_to_22(&path, 1).expect_err("24 goes back one step at a time");
    assert!(e.to_string().contains("only a version 23 file"), "{e}");
    hub_store::downgrade_to_23(&path).unwrap();
    let e = hub_store::downgrade_to_22(&path, 1).expect_err("refused");
    assert!(e.to_string().contains("created at schema 23"), "{e}");
    assert_eq!(version(&path), 23);
}

/// `--check-upgrade` on the schema 22 fixture reports the body bytes the upgrade moves to files
/// and the free space it needs, and changes nothing.
#[test]
fn check_upgrade_reports_bytes_and_space() {
    let (dir, _) = v22_fixture("v22_check");
    let path = dir.join("hub.db");
    let before = std::fs::read(&path).unwrap();
    let total: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT sum(len) FROM ballot_bodies", [], |r| r.get(0))
        .unwrap();
    let c = hub_store::check_upgrade(&path).unwrap();
    assert_eq!((c.version, c.to_files), (22, total as u64), "{c}");
    assert_eq!(
        c.needed,
        (2u64 << 30) + hub_store::MOVE_CHUNK_BYTES + total as u64
    );
    assert!(!c.refused(), "{c}");
    let text = c.to_string();
    assert!(
        text.contains(&format!("moves {total} bytes of ballot bodies into files"))
            && text.contains(&format!("{} needed", c.needed)),
        "{text}"
    );
    assert!(
        text.contains("hashes every ballot body in one transaction (not resumable)"),
        "{text}"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the file is unchanged"
    );
}

/// AC17 hub half: the fixture election migrates and the hub serves it: both batches with their
/// body addresses, each body from the body route, and its result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_v22_fixture_migrates_and_serves_its_batches() {
    use wardens_protocol::wire::{BatchResponse, ResultResponse, routes};
    let (dir, side) = v22_fixture("v22_serves");
    let eid = fixture_eid(&side);
    let hub = start_hub(hub_config(&dir, 3)).await;
    let http = Http::new(hub.addr);
    let mut n = 0;
    for b in 0..2u32 {
        let r: BatchResponse = http.get_ok(&routes::batch(&eid, b)).await;
        assert_eq!(r.envelopes.len(), r.body_hashes.len());
        for (env, h) in r.envelopes.iter().zip(&r.body_hashes) {
            let (status, bytes) = http.get(&routes::body(&eid, h)).await;
            assert_eq!(status, 200);
            assert_eq!(wardens_protocol::body::body_hash(&bytes), *h);
            // The batch route serves the envelope without its proof, which is in the body.
            let mut opened =
                wardens_protocol::body::open_body(&bytes, h, None, usize::MAX).unwrap();
            assert!(opened.validity_proof.take().is_some());
            assert_eq!(opened, *env);
            n += 1;
        }
    }
    assert_eq!(n, 4);
    let r: ResultResponse = http.get_ok(&routes::result(&eid)).await;
    let tally: Vec<u64> = side["tally"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert_eq!(r.result.unwrap().tally, tally);
    hub.kill().await;
}
