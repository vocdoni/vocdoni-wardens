//! The ciphertext keys (SPEC.md "Secrets and backups"): an election's stored ciphertexts are
//! masked under its key, its terminal transaction deletes the key whatever the number of
//! ballots, and the purge deletes the unreadable rows. Files are searched raw.
mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::body_files::{NOW, ROOMY, inflight, job, key_of, row, store_with};
use common::*;
use rusqlite::{Connection, params};
use wardens_hub::bodies::FileBodies;
use wardens_hub::store::{self as hub_store, Db, HubStoreError, QueueIn, WalWatch};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{Consistency, ElectionResult};

const A: [u8; 32] = [0xA1; 32];
const B: [u8; 32] = [0xB2; 32];

/// Every byte of the database file and its WAL.
fn raw(path: &Path) -> Vec<u8> {
    ["", "-wal"]
        .iter()
        .filter_map(|s| std::fs::read(format!("{}{s}", path.display())).ok())
        .flatten()
        .collect()
}

/// How often one of `needles`, 32 bytes each, is in `hay`.
fn found(hay: &[u8], needles: &[[u8; 32]]) -> usize {
    let set: std::collections::HashSet<&[u8]> = needles.iter().map(|n| &n[..]).collect();
    hay.windows(32).filter(|w| set.contains(w)).count()
}

/// Some 32-byte pieces of `ct`.
fn pieces(ct: &[u8]) -> Vec<[u8; 32]> {
    ct.as_chunks::<32>().0.to_vec()
}

fn count(c: &Connection, table: &str, eid: &[u8; 32]) -> i64 {
    c.query_row(
        &format!("SELECT count(*) FROM {table} WHERE election_id = ?1"),
        [eid.as_slice()],
        |r| r.get(0),
    )
    .unwrap()
}

fn stored(c: &Connection, eid: &[u8; 32]) -> Vec<Vec<u8>> {
    c.prepare("SELECT ct FROM cts WHERE election_id = ?1 ORDER BY pkg_digest, idx")
        .unwrap()
        .query_map([eid.as_slice()], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn body_id(c: &Connection, d: &[u8; 32]) -> i64 {
    c.query_row(
        "SELECT max(body_id) FROM cts WHERE pkg_digest = ?1",
        [d.as_slice()],
        |r| r.get(0),
    )
    .unwrap()
}

/// `row` with ciphertexts that repeat nothing, so any piece of one is found in a file.
fn distinct(d: u8, v: u8) -> QueueIn {
    let mut r = row(d, v);
    r.cts = (1..=2u8)
        .map(|i| {
            (0..34u8)
                .flat_map(|k| wardens_crypto::h("ballot-ctx", &[&[d, i, k]]))
                .collect()
        })
        .collect();
    r
}

fn enqueue(c: &mut Connection, eid: [u8; 32], rows: Vec<QueueIn>) {
    let out = hub_store::enqueue(c, &[job(eid, rows)], NOW, ROOMY).unwrap();
    assert!(
        matches!(&out[0], hub_store::Enqueued::Done(o) if o.iter().all(|o|
        matches!(o, wardens_protocol::wire::SubmitOutcome::Queued { .. }))),
        "{out:?}"
    );
}

/// Makes `eid` an election of schema 23: its ciphertexts are stored as they are.
fn unkeyed(c: &Connection, eid: &[u8; 32]) {
    c.execute(
        "UPDATE cts_keys SET key = NULL WHERE election_id = ?1",
        [eid.as_slice()],
    )
    .unwrap();
}

/// No ciphertext of a keyed election is in the hub's files while it is live, masked before the
/// writer or by it, to the same bytes; those of an election without a key are.
#[test]
fn a_keyed_elections_ciphertexts_are_never_on_disk_in_plain() {
    let (path, mut c) = store_with("ctk_plain", &[A, B]);
    unkeyed(&c, &B);
    let (one, two, legacy) = (distinct(1, 1), distinct(2, 2), distinct(3, 3));
    // Masked by the request, as the API does.
    let files = FileBodies::of(&c);
    let j = job(A, vec![one.clone()]);
    let key = hub_store::cts_key(&c, &A).unwrap().unwrap();
    assert_eq!(*key, key_of(&A));
    let staged = hub_store::stage_masked_job(&files, &j, Some(&key)).unwrap();
    hub_store::enqueue_staged(&mut c, &files, &[j], &[staged], NOW, ROOMY).unwrap();
    let by_request = stored(&c, &A);
    // Masked by the writer.
    enqueue(&mut c, A, vec![two.clone()]);
    enqueue(&mut c, B, vec![legacy.clone()]);
    for (cts, seen) in [(&one.cts, false), (&two.cts, false), (&legacy.cts, true)] {
        for ct in cts {
            assert_eq!(found(&raw(&path), &pieces(ct)) > 0, seen);
        }
    }
    // Refused and queued again: the same stored bytes, now from the writer.
    hub_store::refuse(
        &mut c,
        &A,
        &[0],
        wardens_protocol::wire::AdmissionError::CustodyRefused,
        NOW,
    )
    .unwrap();
    enqueue(&mut c, A, vec![one.clone()]);
    let now = stored(&c, &A);
    assert!(by_request.iter().all(|ct| now.contains(ct)));
}

/// Queue, hold (also of a package never queued), re-admission load and catch-up all give back
/// the voter's bytes, for a keyed election and for one of schema 23.
#[test]
fn every_reader_gives_back_the_submitted_ciphertexts() {
    for legacy in [false, true] {
        let (_, mut c) = store_with(&format!("ctk_readers_{legacy}"), &[A]);
        if legacy {
            unkeyed(&c, &A);
        }
        let files = FileBodies::of(&c);
        let (logged, held, late) = (distinct(1, 1), distinct(2, 2), distinct(3, 3));
        enqueue(&mut c, A, vec![logged.clone(), held.clone()]);
        let (q, bad) = hub_store::load_queued(&c, &files, &A, &[0, 1], 2).unwrap();
        assert!(bad.is_empty());
        assert_eq!((&q[0].cts, &q[1].cts), (&logged.cts, &held.cts));
        for r in [&held, &late] {
            let q = hub_store::QuarantineIn {
                digest: r.digest,
                voter_id: r.voter_id,
                nonce: r.nonce,
                envelope: &r.envelope,
                cts: &r.cts,
            };
            hub_store::hold(&mut c, &A, &q, 1, 1, 10, 10).unwrap();
            assert_eq!(
                hub_store::body_cts(&c, body_id(&c, &r.digest), 2).unwrap(),
                r.cts
            );
        }
        let all = [held.digest, late.digest];
        let back = hub_store::load_held(&c, &files, &A, &all, usize::MAX, 2).unwrap();
        assert_eq!((&back[0].cts, &back[1].cts), (&held.cts, &late.cts));
        commit(&mut c, &logged);
        assert_eq!(
            hub_store::package_cts(&c, &A, &logged.digest, 2).unwrap(),
            logged.cts
        );
        let mut p = election(0);
        p.election_id = A;
        let own = hub_store::own_cts_of_batch(&c, &p, 0, &[7; 32], 2).unwrap();
        let want = vec![(logged.digest, logged.cts[1].clone())];
        assert_eq!(own, hub_store::OwnCts::Found(want));
    }
}

/// Logs the queued `r` as batch 0 of `A`.
fn commit(c: &mut Connection, r: &QueueIn) {
    let cert = wardens_protocol::batch::CustodyCertificate {
        election_id: A,
        batch_no: 0,
        prev_head: [1; 32],
        d_b: [7; 32],
        k: 1,
        acks: vec![],
    };
    hub_store::commit_batch(c, &A, &inflight(r), &cert, &[2; 32], NOW, 10, &[]).unwrap();
}

fn result() -> ElectionResult {
    ElectionResult {
        election_id: A,
        tally: vec![],
        consistency: Consistency::NoCrossCheck,
    }
}

/// Each terminal state deletes the key and leaves the rows, which no reader then gives out, not
/// even masked; no row is written afterwards.
#[test]
fn a_terminal_state_leaves_unreadable_rows() {
    for (n, reason) in [
        None,
        Some(FailReason::CeremonyTimeout),
        Some(FailReason::TallyTimeout),
        Some(FailReason::Inconsistent),
    ]
    .into_iter()
    .enumerate()
    {
        let (_, mut c) = store_with(&format!("ctk_terminal_{n}"), &[A, B]);
        let r = distinct(1, 1);
        enqueue(&mut c, A, vec![r.clone()]);
        commit(&mut c, &r);
        let body = body_id(&c, &r.digest);
        match reason {
            Some(why) => {
                hub_store::fail(&mut c, &A, why).unwrap();
            }
            None => {
                c.execute(
                    "UPDATE elections SET state = 'tallying' WHERE election_id = ?1",
                    [A.as_slice()],
                )
                .unwrap();
                hub_store::finish(&mut c, &A, &result()).unwrap();
            }
        }
        assert_eq!((count(&c, "cts_keys", &A), count(&c, "cts", &A)), (0, 2));
        assert_eq!(
            *hub_store::cts_key(&c, &B).unwrap().unwrap(),
            key_of(&B),
            "the other's"
        );
        let no_key = |r: Result<Vec<Vec<u8>>, HubStoreError>| {
            matches!(r, Err(HubStoreError::Corrupt("ciphertext key")))
        };
        assert!(no_key(hub_store::body_cts(&c, body, 2)));
        assert!(no_key(hub_store::package_cts(&c, &A, &r.digest, 2)));
        let mut p = election(0);
        p.election_id = A;
        let own = hub_store::own_cts_of_batch(&c, &p, 0, &[7; 32], 2).unwrap();
        assert!(matches!(own, hub_store::OwnCts::Terminal(_)));
        let late = "INSERT INTO cts (election_id, pkg_digest, idx, ct)
                    VALUES (?1, zeroblob(32), 1, zeroblob(1088))";
        assert!(c.execute(late, [A.as_slice()]).is_err());
    }
}

/// A live election without its key row fails closed: nothing is stored or given out in plain.
#[test]
fn a_lost_key_row_fails_every_write_and_read() {
    let (path, mut c) = store_with("ctk_lost", &[A]);
    let (r, s) = (distinct(1, 1), distinct(2, 2));
    enqueue(&mut c, A, vec![r.clone()]);
    commit(&mut c, &r);
    c.execute("DELETE FROM cts_keys", []).unwrap();
    let refused = |e: HubStoreError| matches!(e, HubStoreError::Corrupt("ciphertext key"));
    let e = hub_store::enqueue(&mut c, &[job(A, vec![s.clone()])], NOW, ROOMY).unwrap_err();
    assert!(refused(e));
    assert!(refused(hub_store::cts_key(&c, &A).unwrap_err()));
    let body = body_id(&c, &r.digest);
    assert!(refused(hub_store::body_cts(&c, body, 2).unwrap_err()));
    let mut p = election(0);
    p.election_id = A;
    assert!(refused(
        hub_store::own_cts_of_batch(&c, &p, 0, &[7; 32], 1).unwrap_err()
    ));
    assert_eq!(count(&c, "cts", &A), 2);
    assert_eq!(found(&raw(&path), &pieces(&s.cts[0])), 0);
}

/// The key's old image stays in the files while a reader keeps the WAL from truncating, and the
/// truncation stays owed until one succeeds; then no file holds the key.
#[tokio::test]
async fn the_deleted_key_leaves_the_files_with_the_owed_truncation() {
    let (path, mut c) = store_with("ctk_wal", &[A]);
    c.busy_timeout(Duration::from_millis(50)).unwrap();
    enqueue(&mut c, A, vec![distinct(1, 1)]);
    let watch = Arc::new(WalWatch::default());
    hub_store::install_wal_hook(&mut c, watch.clone()).unwrap();
    let db = Db::new(c, Default::default()).with_wal(watch.clone());
    let reader = hub_store::open_reader(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM elections;")
        .unwrap();
    assert!(watch.truncate_owed().is_none());
    db.write(|c| hub_store::fail(c, &A, FailReason::TallyTimeout))
        .await
        .unwrap();
    assert!(watch.truncate_owed().is_some());
    let key = [key_of(&A)];
    let w = watch.clone();
    let wait = Duration::from_millis(20);
    assert!(
        !db.write(move |c| hub_store::truncate_if_owed(c, &w, wait))
            .await
            .unwrap()
    );
    assert!(watch.truncate_owed().is_some(), "still owed");
    assert!(
        found(&raw(&path), &key) > 0,
        "control: the old image is there"
    );
    drop(reader);
    let w = watch.clone();
    assert!(
        db.write(move |c| hub_store::truncate_if_owed(c, &w, wait))
            .await
            .unwrap()
    );
    assert!(watch.truncate_owed().is_none());
    assert_eq!(found(&raw(&path), &key), 0);
    // Ended already: nothing is erased, nothing owed.
    db.write(|c| hub_store::fail(c, &A, FailReason::TallyTimeout))
        .await
        .unwrap();
    assert!(watch.truncate_owed().is_none());
}

/// A hub killed after the terminal commit and before the truncation: the next start clears the
/// files before it serves, and deletes a key that outlived its election.
#[test]
fn a_start_clears_the_key_a_kill_left() {
    let (path, mut c) = store_with("ctk_kill", &[A, B]);
    hub_store::fail(&mut c, &A, FailReason::TallyTimeout).unwrap();
    // Recorded without the store's `fail`: its key stays.
    c.execute(
        "UPDATE elections SET state = 'failed_inconsistent' WHERE election_id = ?1",
        [B.as_slice()],
    )
    .unwrap();
    // The files as the kill left them: closing the connection would checkpoint.
    let killed = tmpdir("ctk_killed").join("hub.db");
    for s in ["", "-wal"] {
        std::fs::copy(
            format!("{}{s}", path.display()),
            format!("{}{s}", killed.display()),
        )
        .unwrap();
    }
    assert!(found(&raw(&killed), &[key_of(&A)]) > 0, "control");
    let c = hub_store::open(&killed).unwrap();
    assert_eq!(found(&raw(&killed), &[key_of(&A), key_of(&B)]), 0);
    assert_eq!(count(&c, "cts_keys", &B), 0);
}

const LIVE: [&str; 4] = ["key_ceremony", "ready", "closing", "tallying"];

/// The keys that outlived their election go, at a start and in the purge's backstop; that of an
/// election in any live state stays, as does what it opens.
#[test]
fn only_the_keys_of_ended_elections_are_swept() {
    for backstop in [false, true] {
        let live: Vec<[u8; 32]> = (1..=4u8).map(|k| [k; 32]).collect();
        let all: Vec<[u8; 32]> = live.iter().copied().chain([A]).collect();
        let (path, mut c) = store_with(&format!("ctk_sweep_{backstop}"), &all);
        let rows: Vec<QueueIn> = (1..=4u8).map(|k| distinct(k, k)).collect();
        for (e, r) in live.iter().zip(&rows) {
            enqueue(&mut c, *e, vec![r.clone()]);
        }
        let set = |c: &Connection, e: &[u8; 32], s: &str| {
            c.execute(
                "UPDATE elections SET state = ?2 WHERE election_id = ?1",
                params![e.as_slice(), s],
            )
            .unwrap();
        };
        for (e, s) in live.iter().zip(LIVE) {
            set(&c, e, s);
        }
        set(&c, &A, "failed_inconsistent");
        if backstop {
            hub_store::purge_cts(&mut c, &A, 1).unwrap();
        } else {
            drop(c);
            c = hub_store::open(&path).unwrap();
        }
        assert_eq!(count(&c, "cts_keys", &A), 0);
        for ((e, r), s) in live.iter().zip(&rows).zip(LIVE) {
            let key = hub_store::cts_key(&c, e).unwrap_or_else(|e| panic!("{s}: {e}"));
            assert_eq!(*key.unwrap(), key_of(e), "{s}");
            assert_eq!(
                hub_store::body_cts(&c, body_id(&c, &r.digest), 2).unwrap(),
                r.cts,
                "{s}"
            );
        }
    }
}

/// What a request masked is stored only under the election's stored key: refused when the key is
/// gone, masked again by the writer when it was made under another.
#[test]
fn rows_masked_by_the_request_are_bound_to_the_stored_key() {
    let (_, mut c) = store_with("ctk_bound_key", &[A, B]);
    let files = FileBodies::of(&c);
    let r = distinct(1, 1);
    let j = [job(A, vec![r.clone()])];
    let staged = [hub_store::stage_masked_job(&files, &j[0], Some(&key_of(&B))).unwrap()];
    assert!(!format!("{staged:?}").contains(&format!("{:?}", key_of(&B))));
    hub_store::enqueue_staged(&mut c, &files, &j, &staged, NOW, ROOMY).unwrap();
    assert_eq!(
        hub_store::body_cts(&c, body_id(&c, &r.digest), 2).unwrap(),
        r.cts
    );
    let s = distinct(2, 2);
    let j = [job(A, vec![s])];
    let staged = [hub_store::stage_masked_job(&files, &j[0], Some(&key_of(&A))).unwrap()];
    c.execute(
        "DELETE FROM cts_keys WHERE election_id = ?1",
        [A.as_slice()],
    )
    .unwrap();
    let e = hub_store::enqueue_staged(&mut c, &files, &j, &staged, NOW, ROOMY).unwrap_err();
    assert!(matches!(e, HubStoreError::Corrupt("ciphertext key")), "{e}");
    assert_eq!(count(&c, "cts", &A), 2);
}

/// A key of a wrong length stops its own election only: the others are created and end, and it
/// neither stores nor gives out a ciphertext, also once a rewrite dropped the row.
#[test]
fn a_damaged_key_stops_its_own_election_only() {
    let (_, mut c) = store_with("ctk_damaged", &[A, B]);
    let r = distinct(1, 1);
    enqueue(&mut c, A, vec![r.clone()]);
    c.execute_batch("PRAGMA ignore_check_constraints = ON")
        .unwrap();
    c.execute(
        "UPDATE cts_keys SET key = zeroblob(31) WHERE election_id = ?1",
        [A.as_slice()],
    )
    .unwrap();
    c.execute_batch("PRAGMA ignore_check_constraints = OFF")
        .unwrap();
    let body = body_id(&c, &r.digest);
    let closed = |c: &mut Connection| {
        let no_key = |e| matches!(e, HubStoreError::Corrupt("ciphertext key"));
        assert!(no_key(hub_store::body_cts(c, body, 2).unwrap_err()));
        let more = [job(A, vec![distinct(2, 2)])];
        assert!(no_key(
            hub_store::enqueue(c, &more, NOW, ROOMY).unwrap_err()
        ));
    };
    closed(&mut c);
    let new = create(&mut c, 1);
    assert!(hub_store::cts_key(&c, &new).unwrap().is_some());
    closed(&mut c);
    hub_store::fail(&mut c, &B, FailReason::TallyTimeout).unwrap();
    assert_eq!(count(&c, "cts_keys", &B), 0);
    hub_store::fail(&mut c, &A, FailReason::TallyTimeout).unwrap();
    assert!(hub_store::cts_key(&c, &new).unwrap().is_some());
}

fn election(id: u16) -> wardens_protocol::params::ElectionParams {
    use wardens_protocol::params::*;
    ElectionParams {
        version: PARAMS_VERSION,
        election_id: wardens_crypto::h("election-id", &[&id.to_be_bytes()]),
        organizer_nonce: [0; 32],
        nu: 2,
        theta: 1,
        quorum_q: 1,
        num_fields: 1,
        max_value: 1,
        start: 0,
        end: 1,
        flags: 0,
        organizer_pk: vec![1; 8],
        eligibility: Eligibility::Census {
            root: [0; 32],
            size: 0,
        },
        ballot_rules: [0; 32],
        committee: vec![[1; 32], [2; 32]],
    }
}

fn create(c: &mut Connection, id: u16) -> [u8; 32] {
    let caps = hub_store::LiveCaps {
        per_organizer: usize::MAX,
        total: usize::MAX,
    };
    let p = election(id);
    hub_store::insert_election(c, &p, b"s", &[], b"p", 0, caps).unwrap();
    p.election_id
}

/// With several pages of live keys (about 227 fit one), no page keeps a deleted one, whatever the
/// order in which elections are created and end, and every live key is there once.
#[test]
fn no_page_keeps_a_deleted_key_with_300_live_elections() {
    let path = tmpdir("ctk_many").join("hub.db");
    let mut c = hub_store::open(&path).unwrap();
    let key = |c: &Connection, e: &[u8; 32]| *hub_store::cts_key(c, e).unwrap().unwrap();
    // The live elections, each with its key, and the keys of the ended ones.
    let mut live: Vec<[[u8; 32]; 2]> = Vec::new();
    let mut dead: Vec<[u8; 32]> = Vec::new();
    for id in 0..300 {
        let e = create(&mut c, id);
        live.push([e, key(&c, &e)]);
    }
    let mut at = 7usize;
    for id in 300..420u16 {
        at = (at * 31 + 17) % live.len();
        let [e, k] = live.swap_remove(at);
        hub_store::fail(&mut c, &e, FailReason::CeremonyTimeout).unwrap();
        dead.push(k);
        if id % 3 != 0 {
            let e = create(&mut c, id);
            live.push([e, key(&c, &e)]);
        }
        // The search below can miss a copy a page happened not to keep; that every change rewrites
        // the whole table it cannot: only then are the rowids 1 to n.
        let (n, last): (i64, i64) = c
            .query_row("SELECT count(*), max(rowid) FROM cts_keys", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        let want = i64::try_from(live.len()).unwrap();
        assert_eq!((n, last), (want, want), "after election {id}");
        if id % 20 == 0 {
            assert!(hub_store::truncate_wal(&mut c).unwrap());
            let file = raw(&path);
            assert_eq!(found(&file, &dead), 0, "after election {id}");
            let keys: Vec<[u8; 32]> = live.iter().map(|l| l[1]).collect();
            assert_eq!(found(&file, &keys), keys.len(), "after election {id}");
        }
    }
    for [e, k] in &live {
        assert_eq!(key(&c, e), *k);
    }
    // What makes it so: the delete clears whole pages, and nothing opens a statement journal.
    let ops: Vec<String> = c
        .prepare("EXPLAIN DELETE FROM cts_keys")
        .unwrap()
        .query_map([], |r| r.get(1))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(ops.iter().any(|o| o == "Clear"), "{ops:?}");
    let links: i64 = c
        .query_row(
            "SELECT (SELECT count(*) FROM sqlite_schema WHERE type = 'trigger'
                         AND tbl_name = 'cts_keys')
                 + (SELECT count(*) FROM sqlite_schema m, pragma_foreign_key_list(m.name) f
                     WHERE m.type = 'table' AND (m.name = 'cts_keys' OR f.\"table\" = 'cts_keys'))",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(links, 0);
}

/// `n` packages of `nu` ciphertext rows each for `eid`, written straight to the table with
/// `secure_delete` on: with it off, as at an enqueue, a page split can leave a copy of a row in
/// slack no later deletion reaches (SPEC.md "Secrets and backups").
fn fill(c: &Connection, eid: &[u8; 32], n: i64, nu: i64) {
    c.pragma_update(None, "secure_delete", "ON").unwrap();
    c.execute(
        "WITH RECURSIVE p(k) AS (SELECT 0 UNION ALL SELECT k + 1 FROM p WHERE k < ?2 - 1),
             i(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM i WHERE k < ?3)
         INSERT INTO cts (election_id, pkg_digest, idx, ct)
         SELECT ?1, CAST(printf('%032d', p.k) AS BLOB), i.k, randomblob(1088) FROM p, i",
        params![eid.as_slice(), n, nu],
    )
    .unwrap();
    c.pragma_update(None, "secure_delete", "OFF").unwrap();
}

/// WAL frames the terminal transaction of an election with `n` ballots at nu 10 writes.
fn terminal_frames(name: &str, n: i64, keyed: bool) -> (i64, Duration) {
    let (_, mut c) = store_with(name, &[A]);
    if !keyed {
        unkeyed(&c, &A);
    }
    fill(&c, &A, n, 10);
    c.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
    hub_store::truncate_wal(&mut c).unwrap();
    let t = std::time::Instant::now();
    hub_store::fail(&mut c, &A, FailReason::TallyTimeout).unwrap();
    let held = t.elapsed();
    let frames = c
        .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| r.get(1))
        .unwrap();
    (frames, held)
}

/// The terminal transaction writes the same few pages for 10 and for 5,000 ballots.
#[test]
fn the_terminal_transaction_does_not_grow_with_the_ballots() {
    let (few, _) = terminal_frames("ctk_bound_few", 10, true);
    let (many, _) = terminal_frames("ctk_bound_many", 5000, true);
    assert_eq!(few, many);
    assert!(many <= 32, "{many} frames");
    let (legacy, _) = terminal_frames("ctk_bound_legacy", 5000, false);
    assert!(legacy > 1000, "control: {legacy} frames");
}

/// `cargo test --release -p wardens-hub --test ct_keys -- --ignored terminal_cost --nocapture`
#[test]
#[ignore = "a measurement"]
fn terminal_cost() {
    for n in [1000, 14_600, 50_000] {
        for keyed in [true, false] {
            let (frames, held) = terminal_frames("ctk_cost", n, keyed);
            println!("{n} ballots, nu 10, keyed {keyed}: {frames} frames, {held:?}");
        }
    }
}

/// The purge deletes the rows in steps before anything else, resumes, sets `purged_at` last, and
/// leaves no stored byte of them; a failing step leaves `secure_delete` off.
#[test]
fn the_purge_zeroes_the_rows_in_steps_before_the_rest() {
    let (path, mut c) = store_with("ctk_purge", &[A]);
    fill(&c, &A, 50, 2);
    c.execute(
        "INSERT INTO ingest_refused VALUES (?1, zeroblob(32), x'00', 0)",
        [A.as_slice()],
    )
    .unwrap();
    assert!(hub_store::purge_cts(&mut c, &A, 10).is_err(), "live");
    let masked: Vec<[u8; 32]> = stored(&c, &A).iter().flat_map(|ct| pieces(ct)).collect();
    hub_store::fail(&mut c, &A, FailReason::TallyTimeout).unwrap();
    let secure = |c: &Connection| -> i64 {
        c.query_row("PRAGMA secure_delete", [], |r| r.get(0))
            .unwrap()
    };
    c.execute_batch(
        "CREATE TEMP TRIGGER poison BEFORE DELETE ON main.cts
         BEGIN SELECT RAISE(ABORT, 'poison'); END;",
    )
    .unwrap();
    assert!(hub_store::purge_cts(&mut c, &A, 30).is_err());
    assert_eq!((secure(&c), count(&c, "cts", &A)), (0, 100));
    c.execute_batch("DROP TRIGGER temp.poison").unwrap();
    assert_eq!(hub_store::purge_cts(&mut c, &A, 30).unwrap(), 30);
    // Stopped here; the next steps go on, the ciphertexts before the rest.
    assert!(!hub_store::purge_step(&mut c, &A, 5).unwrap());
    assert_eq!(
        (count(&c, "cts", &A), count(&c, "ingest_refused", &A)),
        (0, 1)
    );
    let purged = |c: &Connection| -> bool {
        c.query_row("SELECT purged_at IS NOT NULL FROM elections", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    while !hub_store::purge_step(&mut c, &A, 5).unwrap() {
        assert!(!purged(&c));
    }
    assert!(purged(&c));
    assert!(hub_store::truncate_wal(&mut c).unwrap());
    assert_eq!(found(&raw(&path), &masked), 0);
    assert_eq!(secure(&c), 0);
}

/// A terminal state recorded without the store's `finish` or `fail` leaves the key; the first
/// purge step deletes it.
#[test]
fn the_purge_deletes_a_key_left_behind() {
    let (path, mut c) = store_with("ctk_backstop", &[A, B]);
    fill(&c, &A, 5, 2);
    c.execute(
        "UPDATE elections SET state = 'finished' WHERE election_id = ?1",
        [A.as_slice()],
    )
    .unwrap();
    assert_eq!((count(&c, "cts_keys", &A), count(&c, "cts", &A)), (1, 10));
    assert_eq!(hub_store::purge_cts(&mut c, &A, 1).unwrap(), 1);
    assert_eq!(
        (count(&c, "cts_keys", &A), count(&c, "cts_keys", &B)),
        (0, 1)
    );
    assert!(hub_store::truncate_wal(&mut c).unwrap());
    assert_eq!(found(&raw(&path), &[key_of(&A)]), 0);
}

/// `--vacuum` copies no unreadable row.
#[test]
fn a_vacuum_deletes_the_unreadable_rows_first() {
    let (path, mut c) = store_with("ctk_vacuum", &[A]);
    fill(&c, &A, 1000, 2);
    hub_store::fail(&mut c, &A, FailReason::TallyTimeout).unwrap();
    assert_eq!(count(&c, "cts", &A), 2000);
    drop(c);
    let v = hub_store::vacuum(&path).unwrap();
    assert!(v.after < v.before / 2, "{v:?}");
    assert_eq!(count(&Connection::open(&path).unwrap(), "cts", &A), 0);
}

fn version(p: &Path) -> i64 {
    Connection::open(p)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

/// A schema 23 file with `eids` live, as the previous release leaves it.
fn v23(name: &str, eids: &[[u8; 32]]) -> PathBuf {
    let (path, c) = store_with(name, eids);
    drop(c);
    hub_store::downgrade_to_23(&path).unwrap();
    assert_eq!(version(&path), 23);
    path
}

/// A live election of schema 23 goes on after the upgrade with its ciphertexts, old and new, as
/// they are, and its terminal transaction deletes them, as before.
#[test]
fn a_live_schema_23_election_goes_on_unencrypted() {
    let path = v23("ctk_v23_live", &[A]);
    Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO cts (election_id, pkg_digest, idx, ct)
             VALUES (?1, zeroblob(32), 1, zeroblob(1088))",
            [A.as_slice()],
        )
        .unwrap();
    let check = hub_store::check_upgrade(&path).unwrap();
    let text =
        "schema 23 to 24: adds the ciphertext keys; 1 live elections keep theirs unencrypted";
    assert!(
        !check.refused() && check.to_string().contains(text),
        "{check}"
    );
    let mut c = hub_store::open(&path).unwrap();
    assert_eq!(version(&path), 24);
    assert!(hub_store::cts_key(&c, &A).unwrap().is_none());
    assert_eq!(
        hub_store::package_cts(&c, &A, &[0; 32], 1).unwrap(),
        [vec![0; 1088]]
    );
    let r = distinct(1, 1);
    enqueue(&mut c, A, vec![r.clone()]);
    assert_eq!(
        hub_store::body_cts(&c, body_id(&c, &r.digest), 2).unwrap(),
        r.cts
    );
    assert!(found(&raw(&path), &pieces(&r.cts[0])) > 0);
    hub_store::fail(&mut c, &A, FailReason::TallyTimeout).unwrap();
    assert_eq!((count(&c, "cts", &A), count(&c, "cts_keys", &A)), (0, 0));
    assert!(hub_store::truncate_wal(&mut c).unwrap());
    assert_eq!(found(&raw(&path), &pieces(&r.cts[0])), 0);
}

/// `--downgrade-schema 23` waits for a live election with encrypted ciphertexts, not for an empty
/// one; it deletes what is left of an ended one, zeroed, and gives back the schema 23 text.
#[test]
fn the_downgrade_leaves_nothing_a_23_hub_cannot_read() {
    let (path, mut c) = store_with("ctk_down", &[A, B]);
    fill(&c, &A, 30, 2);
    let schema = |c: &Connection| -> Vec<(String, Option<String>)> {
        c.prepare("SELECT name, sql FROM sqlite_schema ORDER BY name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let at_24 = schema(&c);
    let masked: Vec<[u8; 32]> = stored(&c, &A).iter().flat_map(|ct| pieces(ct)).collect();
    drop(c);
    let e = hub_store::downgrade_to_23(&path).unwrap_err().to_string();
    assert!(
        e.contains("1 live elections hold encrypted ciphertexts"),
        "{e}"
    );
    assert_eq!(version(&path), 24);
    c = hub_store::open(&path).unwrap();
    hub_store::fail(&mut c, &A, FailReason::TallyTimeout).unwrap();
    assert_eq!(
        hub_store::purge_cts(&mut c, &A, 20).unwrap(),
        20,
        "half purged"
    );
    drop(c);
    hub_store::downgrade_to_23(&path).unwrap();
    assert_eq!(version(&path), 23);
    let c = Connection::open(&path).unwrap();
    assert_eq!(count(&c, "cts", &A), 0);
    let keys = [key_of(&A), key_of(&B)];
    assert_eq!(found(&raw(&path), &masked) + found(&raw(&path), &keys), 0);
    let trigger = "cts_gone_when_terminal";
    let mut want: Vec<_> = (at_24.into_iter())
        .filter(|(n, _)| !n.contains("cts_keys"))
        .collect();
    for (n, sql) in &mut want {
        if n == trigger {
            let at = hub_store::CTS_20.find("CREATE TRIGGER IF NOT EXISTS cts_gone_when_terminal");
            let text = &hub_store::CTS_20[at.unwrap()..];
            let text = &text[..text.find("END;").unwrap() + 3];
            *sql = Some(text.replace("IF NOT EXISTS ", ""));
        }
    }
    assert_eq!(schema(&c), want);
    drop(c);
    // And up again: the live one goes on without a key.
    let c = hub_store::open(&path).unwrap();
    assert!(hub_store::cts_key(&c, &B).unwrap().is_none());
    let e = hub_store::downgrade_to_22(&path, 1)
        .unwrap_err()
        .to_string();
    assert!(e.contains("only a version 23 file"), "{e}");
}

/// The downgrade also waits for a live election whose key row is lost: 23 would give out its masked
/// rows as they are.
#[test]
fn the_downgrade_waits_for_an_election_that_lost_its_key() {
    let (path, c) = store_with("ctk_down_lost", &[A]);
    fill(&c, &A, 1, 2);
    c.execute("DELETE FROM cts_keys", []).unwrap();
    drop(c);
    let e = hub_store::downgrade_to_23(&path).unwrap_err().to_string();
    assert!(
        e.contains("1 live elections hold encrypted ciphertexts"),
        "{e}"
    );
    assert_eq!(version(&path), 24);
}

/// The downgrade zeroes the pages of the keys it drops.
#[test]
fn the_downgrade_leaves_no_key_of_300_live_elections() {
    let path = tmpdir("ctk_down_many").join("hub.db");
    let mut c = hub_store::open(&path).unwrap();
    let keys: Vec<[u8; 32]> = (0..300)
        .map(|id| {
            let e = create(&mut c, id);
            *hub_store::cts_key(&c, &e).unwrap().unwrap()
        })
        .collect();
    drop(c);
    assert_eq!(found(&raw(&path), &keys), 300, "control");
    hub_store::downgrade_to_23(&path).unwrap();
    assert_eq!(found(&raw(&path), &keys), 0);
}

/// A vacuum refused for a live election leaves a schema 23 file as it was, not upgraded.
#[test]
fn a_refused_vacuum_does_not_upgrade_the_file() {
    let path = v23("ctk_vacuum_live", &[A]);
    let before = std::fs::read(&path).unwrap();
    let e = hub_store::vacuum(&path).unwrap_err().to_string();
    assert!(e.contains("1 elections are not finished or failed"), "{e}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(version(&path), 23);
}

/// The hub's purge takes the ciphertexts of every ended election before anything else of any, in
/// steps sized to the hold budget, while another election's custody goes on.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hub_purges_ciphertexts_first_and_beside_custody() {
    use std::sync::Mutex;
    let sizes = Arc::new(Mutex::new(Vec::<(i64, i64)>::new()));
    let seen = sizes.clone();
    let c = Cluster::start("ctk_hub_purge", 3, move |cfg| {
        let db = cfg.db_path();
        // 0.5 ms a row, and what is left of the other purge steps at each step.
        cfg.slow_cts_step = Some(Arc::new(move |n| {
            let c = Connection::open(&db).unwrap();
            let left = c
                .query_row("SELECT count(*) FROM ingest_refused", [], |r| r.get(0))
                .unwrap();
            seen.lock().unwrap().push((n, left));
            std::thread::sleep(Duration::from_micros(500) * u32::try_from(n).unwrap());
        }));
    })
    .await;
    let path = c.dir.join("hub.db");
    let mut org = Org::new(431, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let conn = Connection::open(&path).unwrap();
    conn.busy_timeout(Duration::from_secs(10)).unwrap();
    for e in [A, B] {
        conn.execute(
            "INSERT INTO elections (election_id, params, organizer_sig, state, created_at)
             VALUES (?1, x'00', x'00', 'tallying', 0)",
            [e.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cts_keys (election_id, key) VALUES (?1, ?2)",
            params![e.as_slice(), key_of(&e).as_slice()],
        )
        .unwrap();
        fill(&conn, &e, 1000, 2);
        conn.execute(
            "INSERT INTO ingest_refused VALUES (?1, zeroblob(32), x'00', 0)",
            [e.as_slice()],
        )
        .unwrap();
    }
    conn.execute_batch(
        "BEGIN; UPDATE elections SET state = 'finished' WHERE state = 'tallying';
         DELETE FROM cts_keys WHERE election_id IN
             (SELECT election_id FROM elections WHERE state = 'finished'); COMMIT;",
    )
    .unwrap();
    c.hub.as_ref().unwrap().wake_purge();
    let left = || count(&conn, "cts", &A) + count(&conn, "cts", &B);
    wait_for(Duration::from_secs(20), || async {
        (left() < 4000).then_some(())
    })
    .await
    .expect("no step");
    let ballot = org.ballot(&vks, 0, &[1]);
    c.http
        .submit_logged(&org.params, &org.batch(vec![ballot]))
        .await;
    assert!(left() > 0, "logged while the purge goes on");
    wait_for(Duration::from_secs(60), || async {
        let sql = "SELECT count(*) = 2 FROM elections WHERE purged_at IS NOT NULL";
        conn.query_row(sql, [], |r| r.get::<_, bool>(0))
            .unwrap()
            .then_some(())
    })
    .await
    .expect("not purged");
    let sizes = sizes.lock().unwrap().clone();
    // The last step of an election with rows; the empty steps of the other passes come after.
    let steps: Vec<i64> = sizes.iter().map(|s| s.0).collect();
    assert_eq!(
        steps[..2],
        [256, 128],
        "a step over the budget halves: {steps:?}"
    );
    assert!(steps.iter().all(|n| *n <= 256), "{steps:?}");
    assert!(
        sizes.iter().all(|s| s.1 == 2),
        "ciphertexts first: {sizes:?}"
    );
    c.kill().await;
}

/// A finished election through the API: no key is left once the state is served, and its stored
/// rows go without a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_election_has_no_key_and_loses_its_rows() {
    let c = Cluster::start("ctk_api", 3, |_| {}).await;
    let mut org = Org::new(432, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let path = c.dir.join("hub.db");
    let conn = Connection::open(&path).unwrap();
    let eid = org.eid();
    let key = *hub_store::cts_key(&conn, &eid)
        .unwrap()
        .expect("a key at creation");
    let ballot = org.ballot(&vks, 0, &[1]);
    c.http
        .submit_logged(&org.params, &org.batch(vec![ballot]))
        .await;
    assert_eq!(count(&conn, "cts", &eid), 3);
    let _: wardens_protocol::wire::CloseResponse = c
        .http
        .post_ok(&wardens_protocol::wire::routes::close(&eid), &org.close())
        .await;
    let info = c
        .http
        .wait_state(&eid, Duration::from_secs(60), |s| s.is_terminal())
        .await;
    assert_eq!(info.state, ElectionState::Finished);
    assert_eq!(count(&conn, "cts_keys", &eid), 0);
    wait_for(Duration::from_secs(20), || async {
        (count(&conn, "cts", &eid) == 0 && found(&raw(&path), &[key]) == 0).then_some(())
    })
    .await
    .expect("the rows or the key are still in the files");
    c.kill().await;
}

/// Runs the test `name` of this binary alone in a process of its own, so what it measures is its
/// own; true in that process.
fn alone(name: &str) -> bool {
    if std::env::var_os("HUB_TEST_ALONE").is_some() {
        return true;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env("HUB_TEST_ALONE", "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && text.contains("1 passed"), "{text}");
    false
}

/// The most memory this process held since its peak was last reset, in KiB.
fn peak_kib() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = s.lines().find_map(|l| l.strip_prefix("VmHWM:")).unwrap();
    line.trim().trim_end_matches(" kB").parse().unwrap()
}

/// SPEC.md "Ingest queue", Storage: with statement journals in memory, a terminal state needs a
/// bounded amount of it whatever it deletes: a full queue, or the ciphertexts of an election
/// stored without a key.
#[test]
fn a_terminal_state_deletes_in_bounded_memory() {
    if !alone("a_terminal_state_deletes_in_bounded_memory") {
        return;
    }
    const C: [u8; 32] = [0xC3; 32];
    let (_, mut c) = store_with("ctk_memory", &[A, B, C]);
    unkeyed(&c, &B);
    // As the enqueue and the log leave them, in SQL: body files would only slow the setup. Two
    // elections of 16 wardens queue in turn, so their rows share pages.
    let rows = 10_000;
    let series = "WITH RECURSIVE n(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM n WHERE k < ?2)";
    let of = "CASE k % 2 WHEN 0 THEN ?1 ELSE ?3 END";
    for sql in [
        format!(
            "INSERT INTO ballot_bodies (id, election_id, len, env_len, body_hash)
             SELECT k, {of}, 200, 150, randomblob(32) FROM n"
        ),
        format!(
            "INSERT INTO ingest_queue (election_id, seq, pkg_digest, voter_id, nonce, cast_at,
                 received_at, bytes, state, body_id, head, pkg_len, env_bytes)
             SELECT {of}, k, randomblob(32), randomblob(32), randomblob(32), 10, 0, 200, 'queued',
                 k, randomblob(400), 100, 150 FROM n"
        ),
        format!(
            "INSERT INTO cts (election_id, pkg_digest, idx, ct, body_id)
             SELECT {of}, CAST(printf('%032d', k) AS BLOB), i.value,
                 randomblob(1088), k
             FROM n, json_each('[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]') i"
        ),
    ] {
        c.execute(
            &format!("{series} {sql}"),
            params![A.as_slice(), 2 * rows, C.as_slice()],
        )
        .unwrap();
    }
    c.execute(
        &format!(
            "{series} INSERT INTO cts (election_id, pkg_digest, idx, ct)
             SELECT ?1, randomblob(32), 1, randomblob(1088) FROM n"
        ),
        params![B.as_slice(), 6 * rows],
    )
    .unwrap();
    c.pragma_update(None, "temp_store", "MEMORY").unwrap();
    for eid in [A, B] {
        if std::fs::write("/proc/self/clear_refs", "5").is_err() {
            eprintln!("skipped: the peak of this process's memory cannot be reset");
            return;
        }
        let before = peak_kib();
        hub_store::fail(&mut c, &eid, FailReason::TallyTimeout).unwrap();
        let grown = peak_kib().saturating_sub(before);
        eprintln!("grown {grown} KiB");
        assert!(grown < 16 * 1024, "{grown} KiB more for one terminal state");
        assert_eq!(count(&c, "cts", &eid) + count(&c, "ingest_queue", &eid), 0);
    }
}

/// `n` rows of voters, digests and nonces of their own, from `from`.
fn many(from: u32, n: u32) -> Vec<QueueIn> {
    (from..from + n)
        .map(|k| {
            let h = |t: &[u8]| wardens_crypto::h("ballot-ctx", &[t, &k.to_le_bytes()]);
            let mut r = row(1, 1);
            r.envelope.package[..32].copy_from_slice(&h(b"d"));
            (r.digest, r.voter_id, r.nonce) = (h(b"d"), h(b"v"), h(b"n"));
            r.cts = vec![vec![k as u8; 1088]; 10];
            r
        })
        .collect()
}

/// The writer as the hub runs it: the body files attached, no automatic checkpoint.
fn writer(name: &str) -> (Db, Arc<FileBodies>) {
    let (_, mut c) = store_with(name, &[A]);
    hub_store::install_wal_hook(&mut c, Default::default()).unwrap();
    let files = Arc::new(FileBodies::of(&c));
    let db = Db::new(c, Default::default());
    db.attach_files(files.clone()).unwrap();
    (db, files)
}

/// Bytes this thread passed to `write`, `None` where the system does not count them.
fn written() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/thread-self/io").ok()?;
    let line = s.lines().find_map(|l| l.strip_prefix("wchar:"))?;
    line.trim().parse().ok()
}

/// SPEC.md "Ingest queue", Storage: the writer writes the database and its WAL only. A statement
/// journal in a temporary file would add over 100 MB to a group.
#[test]
fn an_enqueue_group_writes_no_temporary_file() {
    let (db, files) = writer("ctk_group_bytes");
    if written().is_none() {
        eprintln!("skipped: no /proc/thread-self/io");
        return;
    }
    let mut most = 0;
    for k in 0..12 {
        let j = job(A, many(k * 155, 155));
        let staged = hub_store::stage_masked_job(&files, &j, Some(&key_of(&A))).unwrap();
        let mut group = files.link_group(vec![staged]);
        most = db
            .write_now(|c| {
                let before = written().unwrap();
                let out = hub_store::enqueue_linked(c, &files, &[j], &mut group, NOW, ROOMY);
                assert!(matches!(out[..], [Ok(hub_store::Enqueued::Done(_))]));
                Ok(most.max(written().unwrap() - before))
            })
            .unwrap();
        group.finish(&files);
    }
    eprintln!("{most} bytes at most for a group of 155");
    assert!(most < 10_000_000, "{most} bytes written for one group");
}

/// SPEC.md "Sizing under load": the writer keeps the pages of a group in its cache instead of
/// reading them again for each ballot.
#[test]
fn an_enqueue_group_reads_its_pages_once() {
    let reads = || -> Option<u64> {
        let s = std::fs::read_to_string("/proc/thread-self/io").ok()?;
        let line = s.lines().find_map(|l| l.strip_prefix("syscr:"))?;
        line.trim().parse().ok()
    };
    if reads().is_none() {
        eprintln!("skipped: no /proc/thread-self/io");
        return;
    }
    let (db, files) = writer("ctk_group_reads");
    let mut last = 0;
    for k in 0..12 {
        let j = job(A, many(k * 155, 155));
        let staged = hub_store::stage_masked_job(&files, &j, Some(&key_of(&A))).unwrap();
        let mut group = files.link_group(vec![staged]);
        last = db
            .write_now(|c| {
                let before = reads().unwrap();
                let out = hub_store::enqueue_linked(c, &files, &[j], &mut group, NOW, ROOMY);
                assert!(matches!(out[..], [Ok(hub_store::Enqueued::Done(_))]));
                Ok(reads().unwrap() - before)
            })
            .unwrap();
        group.finish(&files);
    }
    eprintln!("{last} reads for a group of 155");
    assert!(last < 155, "{last} reads for one group");
}

/// A statement that fails half way through a transaction gives back every page it changed, with
/// its journal in memory: what the transaction wrote before it stays, whole.
#[test]
fn a_failed_statement_restores_its_pages_from_memory() {
    let (db, _) = writer("ctk_statement_rollback");
    let all = |c: &Connection| -> Vec<Vec<u8>> {
        ["ingest_queue", "ballot_bodies", "cts", "body_unlinks"]
            .iter()
            .flat_map(|t| {
                let mut s = c.prepare(&format!("SELECT * FROM {t}")).unwrap();
                let n = s.column_count();
                let rows = s.query_map([], |r| {
                    let cell = |i| Ok(format!("{:?}", r.get_ref(i)?));
                    let row: Result<String, rusqlite::Error> = (0..n).map(cell).collect();
                    Ok(row?.into_bytes())
                });
                rows.unwrap().map(Result::unwrap).collect::<Vec<_>>()
            })
            .collect()
    };
    db.write_now(|c| {
        hub_store::enqueue(c, &[job(A, many(0, 600))], NOW, ROOMY)?;
        c.execute_batch(
            "CREATE TEMP TRIGGER late AFTER DELETE ON ingest_queue WHEN OLD.seq = 599
             BEGIN SELECT RAISE(ABORT, 'late'); END;",
        )?;
        let tx = c.transaction()?;
        assert!(tx.execute("DELETE FROM ingest_queue WHERE seq < 100", [])? == 100);
        let before = all(&tx);
        let failed = tx.execute("DELETE FROM ingest_queue", []);
        assert!(failed.unwrap_err().to_string().contains("late"));
        assert!(all(&tx) == before, "the failed statement left changes");
        tx.commit()?;
        assert!(all(c) == before);
        let check: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        assert_eq!(check, "ok");
        Ok(())
    })
    .unwrap();
}
