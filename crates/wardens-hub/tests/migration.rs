//! Schemas 17 to 21 (SPEC.md "Version constants"): a real schema 16 file (`fixtures/hub-v16.db`,
//! one election per state, written by the schema 16 store) migrates in one transaction with every
//! committee backfilled; 17 migrates to 18 and an empty queue goes back to 17; a 19 file's queued
//! and held envelopes move into bodies and come back inline; other versions are refused
//! untouched; the new tables keep their rules.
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
    // And on to 21 (`a_schema_18_file_gains_the_purge_column_and_goes_back`, `bodies`, `groups`).
    assert_eq!(version(&path), 21);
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
    // Reopening a 21 file changes nothing.
    drop(hub_store::open(&path).unwrap());
    assert_eq!(version(&path), 21);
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
    drop(hub_store::open(&path).unwrap());
    hub_store::downgrade_to_20(&path).unwrap();
    hub_store::downgrade_to_19(&path, hub_store::MOVE_CHUNK_BYTES).unwrap();
    let mut conn = Connection::open(&path).unwrap();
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
    assert_eq!(version(&path), 21);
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
fn versions_15_and_22_are_refused_untouched() {
    for v in [15i64, 22] {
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
    assert_eq!(version(&path), 21);
    let c = Connection::open(&path).unwrap();
    assert!(election_columns(&c).contains(&"purged_at".to_string()));
    let n: i64 = c
        .query_row("SELECT count(*) FROM elections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 8);
}

/// Envelope `d` of voter `d` as a schema 19 hub held it: package, key, signature, a CSP
/// signature for odd `d`, a proof, and two ciphertexts.
fn v19_envelope(d: u8) -> wardens_protocol::package::BallotEnvelope {
    use wardens_protocol::package::{CAST_AT_RANGE, ENVELOPE_VERSION, HEADER_LEN};
    let mut package = vec![d; HEADER_LEN + 40];
    package[CAST_AT_RANGE].copy_from_slice(&10u64.to_le_bytes());
    wardens_protocol::package::BallotEnvelope {
        version: ENVELOPE_VERSION,
        package,
        voter_pk: vec![d; 5],
        voter_sig: vec![d; 9],
        validity_proof: Some(vec![d ^ 0x55; 70]),
        csp_sig: (d % 2 == 1).then(|| vec![d; 7]),
    }
}

/// A schema 19 file with a live election, `queued` envelopes in its queue and package 100 held
/// inline, each with two ciphertexts; returns the election id.
fn v19_with_queue(path: &Path, queued: u8) -> [u8; 32] {
    drop(hub_store::open(path).unwrap());
    hub_store::downgrade_to_20(path).unwrap();
    hub_store::downgrade_to_19(path, hub_store::MOVE_CHUNK_BYTES).unwrap();
    let eid = [0x42u8; 32];
    let c = Connection::open(path).unwrap();
    c.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, genesis)
         VALUES (?1, x'00', x'00', 'ready', 0, ?2)",
        params![eid.as_slice(), [1u8; 32].as_slice()],
    )
    .unwrap();
    let cts = |d: u8| {
        for i in 1..=2u8 {
            c.execute(
                "INSERT INTO cts VALUES (?1, ?2, ?3, ?4)",
                params![eid.as_slice(), [d; 32].as_slice(), i, vec![d ^ i; 1088]],
            )
            .unwrap();
        }
    };
    for d in 1..=queued {
        let e = v19_envelope(d);
        c.execute(
            "INSERT INTO ingest_queue (election_id, seq, pkg_digest, voter_id, nonce, cast_at,
                 received_at, bytes, state, batch_pos, package, voter_pk, voter_sig, csp_sig, proof)
             VALUES (?1, ?2, ?3, ?3, ?3, 10, 5, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                eid.as_slice(),
                i64::from(d) - 1,
                [d; 32].as_slice(),
                wardens_protocol::wire::envelope_bytes(&e) as i64,
                if d == 1 { "offered" } else { "queued" },
                (d == 1).then_some(0),
                e.package,
                e.voter_pk,
                e.voter_sig,
                e.csp_sig,
                e.validity_proof
            ],
        )
        .unwrap();
        cts(d);
    }
    let e = v19_envelope(100);
    c.execute(
        "INSERT INTO quarantine (election_id, pkg_digest, voter_id, nonce, cast_at, package, proof,
             nacked_by, state, held_at, voter_pk, voter_sig, csp_sig)
         VALUES (?1, ?2, ?2, ?2, 10, ?3, ?4, 1, 'held', 0, ?5, ?6, ?7)",
        params![
            eid.as_slice(),
            [100u8; 32].as_slice(),
            e.package,
            e.validity_proof.clone().unwrap(),
            e.voter_pk,
            e.voter_sig,
            e.csp_sig
        ],
    )
    .unwrap();
    cts(100);
    assert_eq!(version(path), 19);
    eid
}

fn queue_counters(c: &Connection, eid: &[u8; 32]) -> (i64, i64, i64, i64) {
    c.query_row(
        "SELECT queued_rows, queued_bytes, next_seq, queue_head FROM elections WHERE election_id = ?1",
        [eid.as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    .unwrap()
}

/// Logs `ds` (queued or held, two ciphertexts each) as batch `n`.
fn commit_digests(c: &mut Connection, eid: &[u8; 32], n: u32, ds: &[u8]) {
    use std::sync::Arc;
    let envelopes: Vec<_> = ds.iter().map(|d| v19_envelope(*d)).collect();
    let inf = wardens_hub::custody::InFlight {
        batch_no: n,
        prev_head: [1; 32],
        d_b: [7; 32],
        k: ds.len() as u32,
        batch: Arc::new(wardens_hub::admission::AdmittedBatch {
            envelopes,
            digests: ds.iter().map(|d| [*d; 32]).collect(),
            voter_ids: ds.iter().map(|d| [*d; 32]).collect(),
            nonces: ds.iter().map(|d| [*d; 32]).collect(),
            cts: ds
                .iter()
                .map(|d| vec![vec![d ^ 1; 1088], vec![d ^ 2; 1088]])
                .collect(),
        }),
        acks: Default::default(),
        nacked: Default::default(),
        spent: Default::default(),
        readmission: false,
        parked: Default::default(),
        deadline: tokio::time::Instant::now(),
        offered_at: tokio::time::Instant::now(),
        first_ack_at: None,
        quorum_at: None,
        offer: None,
    };
    let cert = wardens_protocol::batch::CustodyCertificate {
        election_id: *eid,
        batch_no: n,
        prev_head: [1; 32],
        d_b: [7; 32],
        k: inf.k,
        acks: vec![],
    };
    hub_store::commit_batch(c, eid, &inf, &cert, &[2; 32], 1, 1000, &[]).unwrap();
}

/// After the upgrade: no old queue, every queued and held envelope read back as it was, the
/// counters as they were, and both logged from their bodies byte for byte.
fn upgraded_intact(path: &Path, eid: &[u8; 32], queued: u8, counters: (i64, i64, i64, i64)) {
    let mut c = hub_store::open(path).unwrap();
    assert_eq!(version(path), 21);
    assert!(!has_table(&c, "ingest_queue_v19"));
    assert_eq!(queue_counters(&c, eid), counters);
    let seqs: Vec<u64> = (0..u64::from(queued)).collect();
    let (rows, damaged) = hub_store::load_queued(&c, eid, &seqs, 2).unwrap();
    assert!(damaged.is_empty());
    let got: Vec<_> = rows.iter().map(|r| r.envelope.clone()).collect();
    let want: Vec<_> = (1..=queued).map(v19_envelope).collect();
    assert_eq!(got, want);
    assert_eq!(hub_store::offered_seqs(&c, eid).unwrap(), [0]);
    let held = hub_store::load_held(&c, eid, &[[100; 32]], usize::MAX, 2).unwrap();
    assert_eq!(held[0].envelope, v19_envelope(100));
    let ds: Vec<u8> = (1..=queued).collect();
    commit_digests(&mut c, eid, 0, &ds);
    commit_digests(&mut c, eid, 1, &[100]);
    let (entry, served) = hub_store::batch(&c, eid, 1).unwrap().unwrap();
    assert_eq!(served, [v19_envelope(100)]);
    let wire = hub_store::batch_packages_wire(&c, eid, 1).unwrap().unwrap();
    let public = wardens_protocol::package::BallotEnvelope {
        validity_proof: None,
        ..v19_envelope(100)
    };
    let want = wardens_protocol::wire::BatchPackagesResponse {
        entry,
        envelopes: vec![public],
    };
    assert_eq!(wire, wardens_protocol::wire::encode(&want).unwrap());
    assert_eq!(
        hub_store::body_violations(&c).unwrap(),
        Vec::<String>::new()
    );
}

/// AC5 (F2, F6): a schema 19 hub with a live election, a queue (one row offered) and an inline
/// held package upgrades: every envelope moves into a body, the queue counters are kept, the
/// held package is re-admitted from its body, and `/batches/{n}` serves it as it was.
#[test]
fn a_live_schema_19_queue_and_held_package_move_into_bodies() {
    let path = v16_copy("bodies_upgrade").join("hub.db");
    let eid = v19_with_queue(&path, 3);
    let counters = queue_counters(&Connection::open(&path).unwrap(), &eid);
    assert_eq!(counters.0, 3);
    upgraded_intact(&path, &eid, 3, counters);
}

/// AC5 (F6): an upgrade cut between two chunks keeps the rows it has not moved in
/// `ingest_queue_v19`, and the next start finishes it.
#[test]
fn an_upgrade_cut_between_chunks_finishes_at_the_next_start() {
    let path = v16_copy("bodies_resume").join("hub.db");
    let eid = v19_with_queue(&path, 3);
    let counters = queue_counters(&Connection::open(&path).unwrap(), &eid);
    drop(hub_store::open_upgrading(&path, 1, Some(1)).unwrap());
    let c = Connection::open(&path).unwrap();
    assert_eq!(version(&path), 21);
    let left: i64 = c
        .query_row("SELECT count(*) FROM ingest_queue_v19", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 2, "one row per 1-byte chunk");
    drop(c);
    upgraded_intact(&path, &eid, 3, counters);
}

/// AC5 (F6): a schema 20 file goes back to 19 only once no live election holds a ballot; its
/// log bodies come back inline (key, signature and proof in their tables) and read the same,
/// and 18 and 17 refuse a version 20 file.
#[test]
fn bodies_go_back_inline_only_once_the_elections_ended() {
    let path = v16_copy("bodies_downgrade").join("hub.db");
    let eid = v19_with_queue(&path, 2);
    let mut c = hub_store::open(&path).unwrap();
    commit_digests(&mut c, &eid, 0, &[1, 2]);
    commit_digests(&mut c, &eid, 1, &[100]);
    let before: Vec<_> = (0..2)
        .map(|n| hub_store::batch(&c, &eid, n).unwrap().unwrap())
        .collect();
    drop(c);
    hub_store::downgrade_to_20(&path).unwrap();
    for e in [
        hub_store::downgrade_to_18(&path),
        hub_store::downgrade_to_17(&path),
        hub_store::downgrade_to_19(&path, 1),
    ] {
        assert!(matches!(e, Err(HubStoreError::Schema(_))), "{e:?}");
    }
    assert_eq!(version(&path), 20);
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE elections SET state = 'finished' WHERE election_id = ?1",
            [eid.as_slice()],
        )
        .unwrap();
    hub_store::downgrade_to_19(&path, 1).unwrap();
    assert_eq!(version(&path), 19);
    let c = Connection::open(&path).unwrap();
    assert!(!has_table(&c, "ballot_bodies"));
    let (voters, proofs): (i64, i64) = c
        .query_row(
            "SELECT (SELECT count(*) FROM log_voters), (SELECT count(*) FROM log_proofs)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((voters, proofs), (3, 3));
    drop(c);
    let c = hub_store::open(&path).unwrap();
    for (n, b) in before.iter().enumerate() {
        assert_eq!(&hub_store::batch(&c, &eid, n as u32).unwrap().unwrap(), b);
    }
}

/// `--check-upgrade` reads what the next start would do and changes nothing: a 19 file's
/// envelopes to move, a 21 file with nothing to do, a version this build refuses.
#[test]
fn the_upgrade_check_reports_and_changes_nothing() {
    let path = v16_copy("check_upgrade").join("hub.db");
    v19_with_queue(&path, 3);
    let bytes = |p: &Path| std::fs::read(p).unwrap();
    let before = bytes(&path);
    let c = hub_store::check_upgrade(&path).unwrap();
    assert_eq!((c.version, c.queued, c.held), (19, 3, 1));
    let one = v19_envelope(1);
    assert!(c.bytes >= 4 * one.package.len() as u64, "{c}");
    assert_eq!(c.refused(), c.free < c.needed);
    assert!(
        c.to_string()
            .starts_with("schema 19 to 21: moves 3 queued and 1 held"),
        "{c}"
    );
    assert_eq!(bytes(&path), before, "the file is unchanged");
    assert_eq!(version(&path), 19);
    drop(hub_store::open(&path).unwrap());
    let c = hub_store::check_upgrade(&path).unwrap();
    assert_eq!(
        (c.version, c.queued, c.held, c.refused()),
        (21, 0, 0, false)
    );
    assert_eq!(c.to_string(), "schema 21: nothing to do");
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 22)
        .unwrap();
    assert!(hub_store::check_upgrade(&path).unwrap().refused());
}

/// Lever (a), SPEC.md "Custody": the ciphertexts of a package logged before schema 20 move to
/// `cts` keyed by digest and still answer the member's fetch; the old copies are zeroed, so
/// each ciphertext is in the file once.
#[test]
fn ciphertexts_logged_before_20_are_kept_by_digest_and_zeroed_where_they_were() {
    let path = v16_copy("cts_legacy").join("hub.db");
    let eid = v19_with_queue(&path, 1);
    let c = Connection::open(&path).unwrap();
    let e = v19_envelope(7);
    c.execute_batch(&format!(
        "INSERT INTO log_entries VALUES (x'{h}', 0, x'{z}', x'{z}', 1, x'00', x'{z}', 0)",
        h = wardens_protocol::wire::hex32(&eid),
        z = "00".repeat(32)
    ))
    .unwrap();
    c.execute(
        "INSERT INTO log_packages (election_id, batch_no, position, pkg_digest, voter_id, nonce,
             cast_at, bytes) VALUES (?1, 0, 0, ?2, ?2, ?2, 10, ?3)",
        params![eid.as_slice(), [7u8; 32].as_slice(), e.package],
    )
    .unwrap();
    let ct = vec![0xC7u8; 1088];
    for i in 1..=2u8 {
        c.execute(
            "INSERT INTO cts VALUES (?1, ?2, ?3, ?4)",
            params![eid.as_slice(), [7u8; 32].as_slice(), i, ct],
        )
        .unwrap();
    }
    drop(c);
    let conn = hub_store::open(&path).unwrap();
    assert!(!has_table(&conn, "cts_v19"));
    let legacy: i64 = conn
        .query_row("SELECT count(*) FROM cts WHERE body_id IS NULL", [], |r| {
            r.get(0)
        })
        .unwrap();
    let bodied: i64 = conn
        .query_row(
            "SELECT count(*) FROM cts WHERE body_id IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        (legacy, bodied),
        (2, 4),
        "logged by digest; queued and held under bodies"
    );
    assert_eq!(
        hub_store::package_cts(&conn, &eid, &[7; 32], 2).unwrap(),
        [ct.clone(), ct.clone()]
    );
    drop(conn);
    let bytes = std::fs::read(&path).unwrap();
    let copies = bytes.windows(1088).filter(|w| *w == ct.as_slice()).count();
    assert_eq!(copies, 2, "one copy of each of the two rows");
}

/// Gate G1: a schema 19 file stopped in an election's close drain (close requested, three rows
/// queued, one offered) upgrades: the rows move into bodies with their ciphertexts and are
/// logged, and the election still takes no new ballot.
#[test]
fn a_queue_in_its_close_drain_moves_into_bodies() {
    let path = v16_copy("bodies_close_drain").join("hub.db");
    let eid = v19_with_queue(&path, 3);
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE elections SET close_requested_at = 1 WHERE election_id = ?1",
            [eid.as_slice()],
        )
        .unwrap();
    let counters = queue_counters(&Connection::open(&path).unwrap(), &eid);
    let mut c = hub_store::open(&path).unwrap();
    assert!(!has_table(&c, "ingest_queue_v19"));
    assert_eq!(queue_counters(&c, &eid), counters);
    let under_bodies: i64 = c
        .query_row(
            "SELECT count(*) FROM cts c JOIN ingest_queue q ON q.body_id = c.body_id",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        under_bodies, 6,
        "two ciphertexts under each of the three bodies"
    );
    commit_digests(&mut c, &eid, 0, &[1, 2, 3]);
    assert_eq!(hub_store::log_entries(&c, &eid).unwrap().len(), 1);
    assert!(
        c.execute(
            "INSERT INTO ingest_queue (election_id, seq, pkg_digest, voter_id, nonce, cast_at,
                 received_at, bytes, state, body_id, head, pkg_len)
             SELECT ?1, 9, zeroblob(32), x'09', x'09', 0, 0, 1, 'queued', id, x'00', 1
             FROM ballot_bodies LIMIT 1",
            [eid.as_slice()],
        )
        .is_err(),
        "ingest_queue_open_only is back"
    );
    assert_eq!(
        hub_store::body_violations(&c).unwrap(),
        Vec::<String>::new()
    );
}

/// SPEC.md "Signals, timeouts and versions": a hub upgrading a schema 19 file listens first; its
/// health reports each migration step, every other route and a warden's session get 503
/// `Unavailable` with `Retry-After` until it is ready, and then the health is the usual body.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_migrating_hub_answers_its_health_and_refuses_the_rest() {
    use wardens_protocol::wire::{ApiError, ErrorCode, decode, routes};

    let dir = tmpdir("migrate_listen_first");
    let path = dir.join("hub.db");
    let eid = v19_with_queue(&path, 3);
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
            if v["step"].as_str().unwrap().contains("bodies") {
                assert!(
                    v["done"].as_u64().unwrap() <= v["total"].as_u64().unwrap(),
                    "{v}"
                );
                break;
            }
        }
        assert_ne!(v["status"], "ok", "{v}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        steps,
        [
            "schema 19 to 21",
            "schema 20: moving envelopes and ciphertexts into bodies"
        ]
    );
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
    assert_eq!(version(&path), 21);
    hub.kill().await;
}

/// SPEC.md "Signals, timeouts and versions": a start-up that fails returns its own error within
/// the drain bound, even with a client stalled half way through a request, and frees the lock.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_start_returns_its_error_despite_a_stalled_client() {
    use tokio::io::AsyncWriteExt;

    let dir = v16_copy("migrate_fail_stalled");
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
