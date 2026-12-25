//! Ballot bodies (SPEC.md "Ingest queue", Storage): an admitted envelope is written once, at
//! enqueue, to its file; a commit, a hold and a re-admission move its reference; a refused
//! envelope writes nothing; a body goes with its last reference. Every test ends with the
//! invariant query.
use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::{Connection, params};
use wardens_hub::admission::AdmittedBatch;
use wardens_hub::custody::InFlight;
use wardens_hub::store as hub_store;
use wardens_hub::store::{EnqueueJob, Enqueued, HubStoreError, QueueIn, QueueLimits};
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::package::{BallotEnvelope, CAST_AT_RANGE, ENVELOPE_VERSION, HEADER_LEN};
use wardens_protocol::wire::{
    AdmissionError, BatchPackagesResponse, SubmitOutcome as O, decode, encode,
};

const EID: [u8; 32] = [9; 32];

/// A body's address, as the hub stores it at enqueue.
fn body_hash_of(e: &wardens_protocol::package::BallotEnvelope) -> [u8; 32] {
    wardens_protocol::body::body_hash(&wardens_protocol::body::body_bytes(e).unwrap())
}

/// The body files of `conn`'s file, as the hub opens them.
fn bs(conn: &rusqlite::Connection) -> wardens_hub::bodies::FileBodies {
    wardens_hub::bodies::FileBodies::of(conn)
}

/// Every purge step of the election, with the body files' unlinks drained after each.
fn purge(conn: &mut Connection) {
    let files = bs(conn);
    while !hub_store::purge_step_with(conn, &files, &EID, NOW).unwrap() {
        hub_store::drain_unlinks(conn, &files).unwrap();
    }
    hub_store::drain_unlinks(conn, &files).unwrap();
}
const NOW: i64 = 1_000_000;

fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("wardens-hub-bodies")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn store(name: &str) -> (PathBuf, Connection) {
    let path = tmpdir(name).join("hub.db");
    let conn = hub_store::open(&path).unwrap();
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, genesis)
         VALUES (?1, x'00', x'00', 'ready', 0, ?2)",
        params![EID.as_slice(), [1u8; 32].as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO cts_keys (election_id, key) VALUES (?1, ?2)",
        params![EID.as_slice(), [0x5Au8; 32].as_slice()],
    )
    .unwrap();
    (path, conn)
}

/// Package `d` of voter `v` cast at `at`, `len` bytes, its proof in verified mode, two
/// ciphertexts.
fn row_of(d: u8, v: u8, at: u64, len: usize, proof: bool) -> QueueIn {
    let mut package = vec![d; len.max(HEADER_LEN)];
    package[CAST_AT_RANGE].copy_from_slice(&at.to_le_bytes());
    QueueIn {
        digest: [d; 32],
        voter_id: [v; 32],
        nonce: [d; 32],
        cast_at: at,
        envelope: BallotEnvelope {
            version: ENVELOPE_VERSION,
            package,
            voter_pk: vec![v; 4],
            voter_sig: vec![v; 8],
            validity_proof: proof.then(|| vec![d ^ 0x55; 64]),
            csp_sig: (v % 2 == 1).then(|| vec![v; 6]),
        },
        cts: vec![vec![d; 1088], vec![d.wrapping_add(1); 1088]],
    }
}

fn row(d: u8, v: u8) -> QueueIn {
    row_of(d, v, 10, HEADER_LEN, true)
}

/// [`row`] under its real `pkg-digest`, for the reads that check it.
fn true_row(d: u8, v: u8) -> QueueIn {
    let r = row(d, v);
    QueueIn {
        digest: wardens_protocol::package::pkg_digest(&r.envelope.package),
        ..r
    }
}

fn job(rows: Vec<QueueIn>) -> EnqueueJob {
    EnqueueJob {
        eid: EID,
        start: 0,
        end: u64::MAX,
        voter_cap: 1_000_000,
        max_rejected: None,
        close_cap: None,
        rows,
    }
}

const ROOMY: QueueLimits = QueueLimits {
    rows: 1_000_000,
    bytes: 1 << 40,
    total_bytes: 1 << 40,
    per_voter: 2,
    voter_burst: 0,
    voter_refill_ms: 0,
};

fn enqueue(conn: &mut Connection, rows: Vec<QueueIn>) -> Vec<O> {
    match hub_store::enqueue(conn, &[job(rows)], NOW, ROOMY)
        .unwrap()
        .remove(0)
    {
        Enqueued::Done(o) => o,
        other => panic!("{other:?}"),
    }
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn bodies(conn: &Connection) -> i64 {
    count(conn, "SELECT count(*) FROM ballot_bodies")
}

/// The invariant every store test ends with: one owner row per body, every reference resolves.
fn sound(conn: &Connection) {
    assert_eq!(
        hub_store::body_violations(conn).unwrap(),
        Vec::<String>::new()
    );
    let (rows, bytes): (i64, i64) = conn
        .query_row(
            "SELECT body_rows, body_bytes FROM elections WHERE election_id = ?1",
            [EID.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let (n, len): (i64, i64) = conn
        .query_row(
            "SELECT count(*), coalesce(sum(len), 0) FROM ballot_bodies WHERE election_id = ?1",
            [EID.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((rows, bytes), (n, len), "body counters");
}

fn inflight(batch_no: u32, rows: &[QueueIn]) -> InFlight {
    InFlight {
        batch_no,
        prev_head: [1; 32],
        d_b: [7; 32],
        k: rows.len() as u32,
        batch: Arc::new(AdmittedBatch {
            cast_ats: rows
                .iter()
                .map(|r| {
                    wardens_protocol::package::header_cast_at(&r.envelope.package).unwrap_or(0)
                })
                .collect(),
            digests: rows.iter().map(|r| r.digest).collect(),
            body_hashes: rows.iter().map(|r| body_hash_of(&r.envelope)).collect(),
            voter_ids: rows.iter().map(|r| r.voter_id).collect(),
            nonces: rows.iter().map(|r| r.nonce).collect(),
            cts: rows.iter().map(|r| r.cts.clone()).collect(),
            sums: None,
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
    }
}

fn commit(conn: &mut Connection, inf: &InFlight) -> Result<Vec<[u8; 32]>, HubStoreError> {
    let cert = CustodyCertificate {
        election_id: EID,
        batch_no: inf.batch_no,
        prev_head: inf.prev_head,
        d_b: inf.d_b,
        k: inf.k,
        acks: vec![],
    };
    hub_store::commit_batch(conn, &EID, inf, &cert, &[2; 32], NOW, 1_000_000, &[])
}

fn hold(conn: &mut Connection, r: &QueueIn) -> hub_store::Hold {
    let q = hub_store::QuarantineIn {
        digest: r.digest,
        voter_id: r.voter_id,
        nonce: r.nonce,
        envelope: &r.envelope,
        cts: &r.cts,
    };
    hub_store::hold(conn, &EID, &q, 1, NOW, 10, 10).unwrap()
}

fn public(e: &BallotEnvelope) -> BallotEnvelope {
    BallotEnvelope {
        validity_proof: None,
        ..e.clone()
    }
}

/// AC1: each envelope's body is written at enqueue; the commit writes no body, the log rows
/// take the queue rows' bodies, and both batch routes serve the envelopes as admitted.
#[test]
fn a_commit_moves_references_and_writes_no_body() {
    let (_, mut conn) = store("commit");
    let rows = vec![row(1, 1), row(2, 2), row(3, 3)];
    enqueue(&mut conn, rows.clone());
    assert_eq!(bodies(&conn), 3);
    let queued: Vec<i64> = conn
        .prepare("SELECT body_id FROM ingest_queue ORDER BY seq")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let max_id = count(&conn, "SELECT max(id) FROM ballot_bodies");
    commit(&mut conn, &inflight(0, &rows)).unwrap();
    assert_eq!(bodies(&conn), 3, "no body written or freed");
    assert_eq!(count(&conn, "SELECT max(id) FROM ballot_bodies"), max_id);
    let logged: Vec<i64> = conn
        .prepare("SELECT body_id FROM log_packages ORDER BY position")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(logged, queued);
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 0);
    assert_eq!(count(&conn, "SELECT count(*) FROM log_voters"), 0);
    assert_eq!(count(&conn, "SELECT count(*) FROM log_proofs"), 0);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM log_packages WHERE length(bytes) > 0"
        ),
        0
    );
    // The stored batch with its proofs; both batch routes without, with each body's address.
    let (entry, served) = hub_store::batch(&conn, &bs(&conn), &EID, 0)
        .unwrap()
        .unwrap();
    let originals: Vec<BallotEnvelope> = rows.iter().map(|r| r.envelope.clone()).collect();
    assert_eq!(served, originals);
    let wire = hub_store::batch_packages_wire(&conn, &bs(&conn), &EID, 0)
        .unwrap()
        .unwrap();
    let want = BatchPackagesResponse {
        entry,
        envelopes: originals.iter().map(public).collect(),
        body_hashes: originals.iter().map(body_hash_of).collect(),
    };
    assert_eq!(wire, encode(&want).unwrap());
    assert_eq!(decode::<BatchPackagesResponse>(&wire).unwrap(), want);
    assert_eq!(
        hub_store::package_by_digest(&conn, &bs(&conn), &EID, &[2; 32]).unwrap(),
        Some(rows[1].envelope.package.clone())
    );
    sound(&conn);
}

/// AC1: a package neither queued nor held, or without its ν ciphertexts, aborts the commit and
/// logs nothing.
#[test]
fn a_missing_reference_or_ciphertext_aborts_the_commit() {
    let (_, mut conn) = store("missing");
    let rows = vec![row(1, 1), row(2, 2)];
    enqueue(&mut conn, vec![rows[0].clone()]);
    let r = commit(&mut conn, &inflight(0, &rows));
    assert!(matches!(r, Err(HubStoreError::Corrupt("ref"))), "{r:?}");
    enqueue(&mut conn, vec![rows[1].clone()]);
    conn.execute(
        "DELETE FROM cts WHERE pkg_digest = ?1 AND idx = 2",
        [[2u8; 32].as_slice()],
    )
    .unwrap();
    let r = commit(&mut conn, &inflight(0, &rows));
    assert!(matches!(r, Err(HubStoreError::Corrupt("cts"))), "{r:?}");
    assert_eq!(count(&conn, "SELECT count(*) FROM log_packages"), 0);
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 2);
    sound(&conn);
}

/// AC2 (G3): 10,000 envelopes of one voter over `max_queued_per_voter`, and 10,000 against a
/// full queue, write no body and grow `hub.db` by less than 64 MiB (they would write 570 MB).
#[test]
fn refused_envelopes_write_no_body() {
    let (path, mut conn) = store("refused");
    enqueue(&mut conn, vec![row(1, 7), row(2, 7)]);
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    let size = |p: &std::path::Path| {
        ["", "-wal"]
            .iter()
            .map(|s| std::fs::metadata(format!("{}{s}", p.display())).map_or(0, |m| m.len()))
            .sum::<u64>()
    };
    let before = size(&path);
    let big = |i: u32, v: u8| {
        let mut r = row_of(0, v, 10, 57_000, false);
        r.digest[..4].copy_from_slice(&i.to_le_bytes());
        r.envelope.voter_pk = r.digest[..4].to_vec();
        r.nonce = r.digest;
        r
    };
    for chunk in (0..10_000u32).collect::<Vec<_>>().chunks(64) {
        let out = enqueue(&mut conn, chunk.iter().map(|i| big(*i, 7)).collect());
        assert!(
            (out.iter()).all(|o| *o
                == O::Refused {
                    error: AdmissionError::VoterQueueFull
                }),
            "{out:?}"
        );
    }
    let full = QueueLimits { rows: 2, ..ROOMY };
    for chunk in (10_000..20_000u32).collect::<Vec<_>>().chunks(64) {
        let rows = chunk.iter().map(|i| big(*i, (*i % 200) as u8)).collect();
        let out = hub_store::enqueue(&mut conn, &[job(rows)], NOW, full).unwrap();
        assert_eq!(out, [Enqueued::Full]);
    }
    assert_eq!(bodies(&conn), 2);
    let grown = size(&path).saturating_sub(before);
    assert!(grown < 64 << 20, "hub.db grew by {grown} bytes");
    sound(&conn);
}

/// `n` synthetic entries in `body_unlinks` (addresses without files).
fn unlinks(conn: &Connection, n: i64) {
    conn.execute(
        "WITH RECURSIVE n(k) AS (SELECT 0 UNION ALL SELECT k + 1 FROM n WHERE k + 1 < ?2)
         INSERT INTO body_unlinks (election_id, body_hash) SELECT ?1, randomblob(32) FROM n",
        params![EID.as_slice(), n],
    )
    .unwrap();
}

fn unlinks_left(conn: &Connection) -> i64 {
    (conn.query_row("SELECT count(*) FROM body_unlinks", [], |r| r.get(0))).unwrap()
}

/// A writer job drains one chunk of `body_unlinks` and says whether more is left, so a terminal
/// state's many unlinks never hold the writer for long.
#[test]
fn a_writer_job_drains_one_chunk_of_unlinks() {
    let (_, mut conn) = store("unlink_chunk");
    conn.execute_batch(hub_store::BODY_LOGGED_TEMP).unwrap();
    let chunk = hub_store::UNLINK_CHUNK;
    unlinks(&conn, 2 * chunk + 5);
    let files = bs(&conn);
    assert!(hub_store::after_job(&mut conn, &files).unwrap());
    assert_eq!(unlinks_left(&conn), chunk + 5);
    assert!(hub_store::after_job(&mut conn, &files).unwrap());
    assert!(!hub_store::after_job(&mut conn, &files).unwrap());
    assert_eq!(unlinks_left(&conn), 0);
}

/// The rest drains after the job, a chunk at a time, off the job that left it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_unlinks_a_job_leaves_drain_after_it() {
    let (path, conn) = store("unlink_later");
    let files = Arc::new(bs(&conn));
    unlinks(&conn, 3 * hub_store::UNLINK_CHUNK);
    let db = hub_store::Db::new(conn, Arc::default());
    db.attach_files(files).unwrap();
    db.write(|_| Ok(())).await.unwrap();
    let probe = Connection::open(&path).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while unlinks_left(&probe) > 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(unlinks_left(&probe), 0);
}

/// F5: the terminal state of an election with 100,000 queued rows frees their bodies within its
/// transaction in under 5 s: each body delete finds its references by index.
#[test]
fn a_terminal_state_frees_a_large_queue_at_once() {
    let (_, mut conn) = store("terminal");
    // The rows as the enqueue writes them, in SQL: 100,000 body files would only slow the setup.
    let i = 100_000u32;
    conn.execute(
        "WITH RECURSIVE n(k) AS (SELECT 0 UNION ALL SELECT k + 1 FROM n WHERE k + 1 < ?2)
         INSERT INTO ballot_bodies (election_id, len, env_len, body_hash)
         SELECT ?1, 200, 150, randomblob(32) FROM n",
        params![EID.as_slice(), i],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO ingest_queue (election_id, seq, pkg_digest, voter_id, nonce, cast_at,
             received_at, bytes, state, body_id, head, pkg_len, env_bytes)
         SELECT ?1, id, randomblob(32), randomblob(32), randomblob(32), 10, 0, 200, 'queued',
             id, x'00', 100, 150 FROM ballot_bodies",
        params![EID.as_slice()],
    )
    .unwrap();
    assert_eq!(bodies(&conn), i64::from(i));
    let t = std::time::Instant::now();
    hub_store::fail(
        &mut conn,
        &EID,
        wardens_protocol::state::FailReason::TallyTimeout,
    )
    .unwrap();
    let took = t.elapsed();
    assert_eq!(bodies(&conn), 0);
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    sound(&conn);
}

/// SPEC.md "Ingest queue", Batches: the packages of one NACK are held in one transaction, all or
/// none, each counting against the caps of the next.
#[test]
fn a_nack_holds_all_its_packages_or_none() {
    let (_, mut conn) = store("hold_all");
    let rows = [row(1, 1), row(2, 2), row(3, 3)];
    enqueue(&mut conn, rows.to_vec());
    let packages: Vec<_> = (rows.iter())
        .map(|r| hub_store::QuarantineIn {
            digest: r.digest,
            voter_id: r.voter_id,
            nonce: r.nonce,
            envelope: &r.envelope,
            cts: &r.cts,
        })
        .collect();
    conn.execute_batch(&format!(
        "CREATE TRIGGER fails BEFORE INSERT ON quarantine WHEN NEW.pkg_digest = x'{}'
         BEGIN SELECT RAISE(ABORT, 'test'); END;",
        wardens_protocol::wire::hex32(&rows[1].digest)
    ))
    .unwrap();
    assert!(hub_store::hold_all(&mut conn, &EID, &packages, 1, NOW, 10, 2).is_err());
    assert_eq!(count(&conn, "SELECT count(*) FROM quarantine"), 0);
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 3);
    conn.execute_batch("DROP TRIGGER fails").unwrap();
    let held = hub_store::hold_all(&mut conn, &EID, &packages, 1, NOW, 10, 2).unwrap();
    use hub_store::Hold;
    assert!(
        matches!(
            held[..],
            [Hold::Held { .. }, Hold::Held { .. }, Hold::WardenCap]
        ),
        "{held:?}"
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 1);
}

/// F3, held → readmitted: the log row takes the held body, then the held row lets it go.
#[test]
fn a_readmitted_package_is_logged_from_its_held_body() {
    let (_, mut conn) = store("readmit");
    let r = true_row(1, 1);
    enqueue(&mut conn, vec![r.clone()]);
    let id = count(&conn, "SELECT body_id FROM ingest_queue");
    assert!(matches!(hold(&mut conn, &r), hub_store::Hold::Held { .. }));
    assert_eq!(count(&conn, "SELECT body_id FROM quarantine"), id);
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 0);
    let held = hub_store::load_held(&conn, &bs(&conn), &EID, &[r.digest], usize::MAX, 2).unwrap();
    // Without its proof, which stays in the body at its address.
    assert_eq!(held[0].envelope, public(&r.envelope));
    assert_eq!(held[0].body_hash, body_hash_of(&r.envelope));
    commit(&mut conn, &inflight(0, std::slice::from_ref(&r))).unwrap();
    assert_eq!(count(&conn, "SELECT body_id FROM log_packages"), id);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM quarantine WHERE state = 'readmitted' AND body_id IS NULL"
        ),
        1
    );
    assert_eq!(bodies(&conn), 1);
    let (_, served) = hub_store::batch(&conn, &bs(&conn), &EID, 0)
        .unwrap()
        .unwrap();
    assert_eq!(served, [r.envelope]);
    sound(&conn);
}

/// F3, held → dropped, and dropped on arrival: the body goes with the row's reference.
#[test]
fn a_dropped_package_frees_its_body() {
    let (_, mut conn) = store("dropped");
    let (old, new, older) = (
        row_of(1, 1, 10, 200, true),
        row_of(2, 1, 20, 200, true),
        row_of(3, 1, 5, 200, true),
    );
    enqueue(&mut conn, vec![old.clone(), new.clone()]);
    hold(&mut conn, &old);
    assert_eq!(bodies(&conn), 2);
    // A later package of the voter held drops the earlier one.
    hold(&mut conn, &new);
    assert_eq!(bodies(&conn), 1);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM quarantine WHERE state = 'dropped' AND body_id IS NULL"
        ),
        1
    );
    // Voter 2's earlier package is NACKed after its later one was held (one batch): dropped
    // on arrival, its queue body freed with the queue row.
    let (early, late) = (older, row_of(4, 2, 20, 200, true));
    let early = QueueIn {
        voter_id: [2; 32],
        ..early
    };
    enqueue(&mut conn, vec![early.clone(), late.clone()]);
    hold(&mut conn, &late);
    assert_eq!(bodies(&conn), 3);
    hold(&mut conn, &early);
    assert_eq!(bodies(&conn), 2);
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 0);
    sound(&conn);
}

/// F3, held → rejected: the row keeps its whole body, proof included, until the purge.
#[test]
fn a_rejected_package_keeps_its_body_until_the_purge() {
    let (_, mut conn) = store("rejected");
    let r = row(1, 1);
    enqueue(&mut conn, vec![r.clone()]);
    hold(&mut conn, &r);
    let id = count(&conn, "SELECT body_id FROM quarantine");
    assert!(hub_store::reject_held(&conn, &EID, &[1; 32], 1).unwrap());
    let (_, proof) = hub_store::read_body(&conn, &bs(&conn), id).unwrap();
    assert_eq!(proof, r.envelope.validity_proof);
    assert_eq!(count(&conn, "SELECT body_id FROM quarantine"), id);
    // Its storage is fixed: the trigger refuses to move or free the body of a rejected row.
    assert!(
        conn.execute("UPDATE quarantine SET body_id = NULL", [])
            .is_err()
    );
    sound(&conn);
    hub_store::fail(
        &mut conn,
        &EID,
        wardens_protocol::state::FailReason::TallyTimeout,
    )
    .unwrap();
    assert_eq!(bodies(&conn), 1, "kept through the terminal state");
    purge(&mut conn);
    assert_eq!(bodies(&conn), 0, "the purge deletes the row and its body");
    sound(&conn);
}

/// AC7: after Finished and after the purge the hub holds exactly the bodies of logged
/// packages: queued ones went with the terminal state, held and rejected ones with the purge.
#[test]
fn after_the_purge_only_logged_bodies_remain() {
    let (_, mut conn) = store("retention");
    let rows: Vec<QueueIn> = (1..=6).map(|d| row(d, d)).collect();
    enqueue(&mut conn, rows.clone());
    commit(&mut conn, &inflight(0, &rows[..2])).unwrap();
    hold(&mut conn, &rows[2]);
    hold(&mut conn, &rows[3]);
    assert!(hub_store::reject_held(&conn, &EID, &[4; 32], 1).unwrap());
    assert_eq!(bodies(&conn), 6);
    conn.execute(
        "UPDATE elections SET state = 'finished' WHERE election_id = ?1",
        [EID.as_slice()],
    )
    .unwrap();
    assert_eq!(
        bodies(&conn),
        4,
        "the queued ones went with the terminal state"
    );
    purge(&mut conn);
    let logged = count(
        &conn,
        "SELECT count(*) FROM log_packages WHERE body_id IS NOT NULL",
    );
    assert_eq!((bodies(&conn), logged), (2, 2));
    let (_, served) = hub_store::batch(&conn, &bs(&conn), &EID, 0)
        .unwrap()
        .unwrap();
    assert_eq!(served, [rows[0].envelope.clone(), rows[1].envelope.clone()]);
    sound(&conn);
}

/// The log rows of a batch written as schema 19 did: bytes inline, voter key and signature in
/// `log_voters`, the proof in `log_proofs`.
fn log_inline(conn: &Connection, n: u32, rows: &[(u32, &QueueIn, bool)]) {
    for (pos, r, voters) in rows {
        let e = &r.envelope;
        conn.execute(
            "INSERT INTO log_packages (election_id, batch_no, position, pkg_digest, voter_id,
                 nonce, cast_at, bytes) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 10, ?7)",
            params![
                EID.as_slice(),
                n,
                pos,
                r.digest.as_slice(),
                r.voter_id.as_slice(),
                r.nonce.as_slice(),
                e.package
            ],
        )
        .unwrap();
        if *voters {
            conn.execute(
                "INSERT INTO log_voters VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![EID.as_slice(), n, pos, e.voter_pk, e.voter_sig, e.csp_sig],
            )
            .unwrap();
        }
        if let Some(p) = &e.validity_proof {
            conn.execute(
                "INSERT INTO log_proofs VALUES (?1, ?2, ?3, ?4)",
                params![EID.as_slice(), n, pos, p],
            )
            .unwrap();
        }
    }
}

/// AC4: a batch mixing inline and body rows (census and CSP, stock and verified, one inline row
/// without its `log_voters` row) reads as one: `/packages` is the encoding of `batch_packages`,
/// and `/batches/{n}` adds every proof.
#[test]
fn a_batch_mixing_inline_and_body_rows_reads_as_one() {
    let (_, mut conn) = store("golden");
    let inline_a = row_of(11, 1, 10, 300, true);
    let inline_damaged = row_of(12, 2, 10, 300, false);
    let body_rows = vec![row_of(13, 3, 10, 300, false), row_of(14, 4, 10, 300, true)];
    enqueue(&mut conn, body_rows.clone());
    commit(&mut conn, &inflight(0, &body_rows)).unwrap();
    // Batch 1: positions 0 and 2 inline, 1 in a body (as a mixed log reads after an upgrade).
    let mid = row_of(15, 5, 10, 300, true);
    enqueue(&mut conn, vec![mid.clone()]);
    commit(&mut conn, &inflight(1, std::slice::from_ref(&mid))).unwrap();
    conn.execute_batch("UPDATE log_entries SET k = 3 WHERE batch_no = 1")
        .unwrap();
    conn.execute(
        "UPDATE log_packages SET position = 1 WHERE batch_no = 1",
        [],
    )
    .unwrap();
    log_inline(
        &conn,
        1,
        &[(0, &inline_a, true), (2, &inline_damaged, false)],
    );
    let (entry, served) = hub_store::batch(&conn, &bs(&conn), &EID, 1)
        .unwrap()
        .unwrap();
    let damaged = BallotEnvelope {
        voter_pk: vec![],
        voter_sig: vec![],
        csp_sig: None,
        ..inline_damaged.envelope.clone()
    };
    assert_eq!(
        served,
        [
            inline_a.envelope.clone(),
            mid.envelope.clone(),
            damaged.clone()
        ]
    );
    let (_, packages) = hub_store::batch_packages(&conn, &bs(&conn), &EID, 1)
        .unwrap()
        .unwrap();
    let want = BatchPackagesResponse {
        entry,
        envelopes: vec![
            public(&inline_a.envelope),
            public(&mid.envelope),
            damaged.clone(),
        ],
        // An inline row's address is its stored bytes'.
        body_hashes: vec![
            body_hash_of(&inline_a.envelope),
            body_hash_of(&mid.envelope),
            body_hash_of(&damaged),
        ],
    };
    assert_eq!(packages, want.envelopes);
    let wire = hub_store::batch_packages_wire(&conn, &bs(&conn), &EID, 1)
        .unwrap()
        .unwrap();
    assert_eq!(wire, encode(&want).unwrap());
    for (d, r) in [(11u8, &inline_a), (15, &mid)] {
        assert_eq!(
            hub_store::package_by_digest(&conn, &bs(&conn), &EID, &[d; 32]).unwrap(),
            Some(r.envelope.package.clone())
        );
    }
    sound(&conn);
}

/// F8: reads do not hash; a body that does not decode fails the read that decodes it and is
/// counted, and a damaged queued body is reported apart for the worker to refuse.
#[test]
fn a_damaged_body_fails_its_read_and_is_refused_when_queued() {
    let (_, mut conn) = store("damaged");
    enqueue(
        &mut conn,
        vec![true_row(1, 1), true_row(2, 2), true_row(3, 3)],
    );
    let before = hub_store::BODY_CORRUPT.load(std::sync::atomic::Ordering::Relaxed);
    // The first body's file overwritten, its length kept.
    let addr = bs(&conn).address(&EID, &body_hash_of(&row(1, 1).envelope));
    let mut bytes = std::fs::read(&addr).unwrap();
    bytes[..2].copy_from_slice(&[0x02, 0xff]);
    std::fs::write(&addr, bytes).unwrap();
    // HUB-9: the third still decodes, but its package is no longer the row's digest.
    let addr = bs(&conn).address(&EID, &body_hash_of(&row(3, 3).envelope));
    let mut bytes = std::fs::read(&addr).unwrap();
    bytes[HEADER_LEN / 2] ^= 1;
    std::fs::write(&addr, bytes).unwrap();
    let (rows, damaged) = hub_store::load_queued(&conn, &bs(&conn), &EID, &[0, 1, 2], 2).unwrap();
    assert_eq!(
        (rows.len(), damaged),
        (
            1,
            vec![hub_store::Damaged::Body(0), hub_store::Damaged::Package(2)]
        )
    );
    assert!(hub_store::BODY_CORRUPT.load(std::sync::atomic::Ordering::Relaxed) > before);
    sound(&conn);
}

/// F8: `--check-bodies` recomputes each referenced body's `pkg-digest` offline and lists a body
/// that does not hold its row's package, for all elections or one.
#[test]
fn the_body_check_finds_a_body_that_is_not_its_package() {
    let (path, mut conn) = store("check");
    enqueue(
        &mut conn,
        vec![row_of(1, 1, 10, 300, true), row_of(2, 2, 10, 300, true)],
    );
    hub_store::commit_batch(
        &mut conn,
        &EID,
        &inflight(0, &[row_of(1, 1, 10, 300, true)]),
        &CustodyCertificate {
            election_id: EID,
            batch_no: 0,
            prev_head: [1; 32],
            d_b: [7; 32],
            k: 1,
            acks: vec![],
        },
        &[2; 32],
        NOW,
        10,
        &[],
    )
    .unwrap();
    // Real digests: the rows name `pkg_digest` of their package.
    conn.execute_batch("DROP TRIGGER ingest_queue_written_once")
        .unwrap();
    for (table, d) in [("log_packages", 1u8), ("ingest_queue", 2)] {
        let real =
            wardens_protocol::package::pkg_digest(&row_of(d, d, 10, 300, true).envelope.package);
        conn.execute(
            &format!("UPDATE {table} SET pkg_digest = ?1"),
            [real.as_slice()],
        )
        .unwrap();
    }
    drop(conn);
    assert_eq!(
        hub_store::check_bodies(&path, None).unwrap(),
        Vec::<String>::new()
    );
    let conn = Connection::open(&path).unwrap();
    // The log row's body file holds another package's body of the same length, as a damaged
    // file could.
    let files = bs(&conn);
    let logged = body_hash_of(&row_of(1, 1, 10, 300, true).envelope);
    let other = wardens_protocol::body::body_bytes(&row_of(3, 1, 10, 300, true).envelope).unwrap();
    assert_eq!(
        other.len() as u64,
        std::fs::metadata(files.address(&EID, &logged))
            .unwrap()
            .len()
    );
    std::fs::write(files.address(&EID, &logged), other).unwrap();
    drop(conn);
    let found = hub_store::check_bodies(&path, None).unwrap();
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].starts_with("log_packages 0/0: body "), "{found:?}");
    assert!(
        found[1].contains("file does not hash to its address"),
        "{found:?}"
    );
    assert_eq!(hub_store::check_bodies(&path, Some(&EID)).unwrap(), found);
    assert!(
        hub_store::check_bodies(&path, Some(&[1; 32]))
            .unwrap()
            .is_empty()
    );
}

/// About `len` bytes of rows in hub.db: envelopes of new voters with 16 ciphertexts each (the
/// bodies themselves go to files), enqueued 64 at a time.
fn fill(conn: &mut Connection, from: u32, len: usize) {
    let n = len.div_ceil(16 * 1088) as u32;
    for chunk in (from..from + n).collect::<Vec<_>>().chunks(64) {
        let rows = (chunk.iter())
            .map(|i| {
                let mut r = row_of(0, 0, 10, HEADER_LEN, false);
                r.cts = (1..=16u8).map(|k| vec![k; 1088]).collect();
                r.digest[..4].copy_from_slice(&i.to_le_bytes());
                r.envelope.voter_pk = r.digest[..4].to_vec();
                (r.voter_id, r.nonce) = (r.digest, r.digest);
                r
            })
            .collect();
        enqueue(conn, rows);
    }
}

/// F7: with the WAL hook the writer never runs SQLite's automatic checkpoint (1,000 pages):
/// 20 MB of commits stay in the WAL, and the checkpoint task's PASSIVE step on its own
/// connection moves them, once its threshold is passed.
#[test]
fn the_writer_leaves_checkpoints_to_the_checkpoint_task() {
    use std::sync::atomic::Ordering::Relaxed;
    let (path, mut conn) = store("wal_task");
    let watch = Arc::new(hub_store::WalWatch::default());
    let policy = hub_store::WalPolicy {
        passive: 8 << 20,
        restart: 1 << 30,
        forced: 1 << 30,
    };
    hub_store::install_wal_hook(&mut conn, watch.clone()).unwrap();
    let main = |p: &std::path::Path| std::fs::metadata(p).unwrap().len();
    let before = main(&path);
    fill(&mut conn, 0, 20 << 20);
    assert!(watch.frames.load(Relaxed) > 1_000, "{watch:?}");
    assert_eq!(main(&path), before, "no checkpoint ran in the writer");
    let task = hub_store::open_checkpointer(&path).unwrap();
    assert!(hub_store::passive_checkpoint(&task, &watch, policy).unwrap());
    assert!(main(&path) > before + (16 << 20), "the task checkpointed");
    assert!(
        !hub_store::passive_checkpoint(&task, &watch, policy).unwrap(),
        "nothing pending"
    );
    assert_eq!(
        (watch.passive.load(Relaxed), watch.forced.load(Relaxed)),
        (1, 0)
    );
    // Kill counterpart: without the hook, SQLite's own checkpoint runs in the writer.
    let (path, mut conn) = store("wal_auto");
    let before = main(&path);
    fill(&mut conn, 0, 20 << 20);
    assert!(main(&path) > before, "the writer checkpointed");
}

/// Lever (c): past the restart bound the checkpoint task copies the WAL (PASSIVE), then a
/// RESTART between two writer transactions makes the next commit start it over, so the writer
/// never reaches its forced bound.
#[test]
fn past_the_restart_bound_the_wal_starts_over() {
    use std::sync::atomic::Ordering::Relaxed;
    let (path, mut conn) = store("wal_restart");
    let watch = Arc::new(hub_store::WalWatch::default());
    let policy = hub_store::WalPolicy {
        passive: 1 << 30,
        restart: 4 << 20,
        forced: 1 << 30,
    };
    hub_store::install_wal_hook(&mut conn, watch.clone()).unwrap();
    fill(&mut conn, 0, 6 << 20);
    let before = watch.frames.load(Relaxed);
    let task = hub_store::open_checkpointer(&path).unwrap();
    assert!(hub_store::restart_due(&watch, policy));
    assert!(hub_store::passive_checkpoint(&task, &watch, policy).unwrap());
    assert!(hub_store::restart_wal(&conn, &watch).unwrap());
    // Gate G2: an idle hub has nothing more to do once the RESTART completed.
    assert!(!watch.due(policy));
    assert!(!hub_store::passive_checkpoint(&task, &watch, policy).unwrap());
    fill(&mut conn, 10_000, 100_000);
    let after = watch.frames.load(Relaxed);
    assert!(
        after < before / 4,
        "the WAL started over: {before} then {after} frames"
    );
    assert_eq!(
        (watch.restarts.load(Relaxed), watch.forced.load(Relaxed)),
        (1, 0)
    );
    sound(&conn);
}

/// Gate G2: a reader holding a snapshot makes a RESTART busy at once, never a 10 s wait of the
/// writer: the task's and the forced one both return in under 100 ms.
#[test]
fn a_reader_holding_the_wal_does_not_hold_the_writer() {
    let (path, mut conn) = store("wal_reader");
    conn.busy_timeout(hub_store::WRITER_BUSY_TIMEOUT).unwrap();
    let watch = Arc::new(hub_store::WalWatch::default());
    let policy = hub_store::WalPolicy {
        passive: 1 << 30,
        restart: 1 << 20,
        forced: 2 << 20,
    };
    hub_store::install_wal_hook(&mut conn, watch.clone()).unwrap();
    fill(&mut conn, 0, 3 << 20);
    let reader = Connection::open(&path).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM ballot_bodies", [], |r| r.get(0))
        .unwrap();
    let t = std::time::Instant::now();
    assert!(!hub_store::restart_wal(&conn, &watch).unwrap());
    assert!(!hub_store::forced_restart(&conn, &watch, policy).unwrap());
    assert!(
        t.elapsed() < std::time::Duration::from_millis(100),
        "{:?}",
        t.elapsed()
    );
    reader.execute_batch("COMMIT").unwrap();
    assert!(hub_store::restart_wal(&conn, &watch).unwrap());
}

/// SPEC.md "Sizing under load": while a worker read is open the WAL grows only by what is written
/// meanwhile, and no writer job waits for the read; once it ends the WAL starts over in place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wal_starts_over_once_a_worker_read_ends() {
    use std::sync::mpsc::channel;
    let (path, mut conn) = store("wal_worker_read");
    let watch = Arc::new(hub_store::WalWatch::default());
    let policy = hub_store::WalPolicy {
        passive: 1 << 20,
        restart: 1 << 20,
        forced: 1 << 30,
    };
    hub_store::install_wal_hook(&mut conn, watch.clone()).unwrap();
    let task = hub_store::open_checkpointer(&path).unwrap();
    let db = hub_store::Db::new(conn, Arc::default())
        .with_worker_readers(vec![hub_store::open_reader(&path).unwrap()])
        .with_wal(watch.clone());
    // A round of writes, then the checkpoint task's step: whether the WAL starts over.
    let round = |n: u32| {
        let (db, w) = (db.clone(), watch.clone());
        let task = &task;
        async move {
            db.write(move |c| {
                fill(c, n * 1_000, 2 << 20);
                Ok(())
            })
            .await
            .unwrap();
            assert!(hub_store::passive_checkpoint(task, &w, policy).unwrap());
            assert!(hub_store::restart_due(&w, policy));
            let t = std::time::Instant::now();
            let w2 = w.clone();
            let over = db
                .write(move |c| hub_store::restart_wal(c, &w2))
                .await
                .unwrap();
            assert!(over || t.elapsed() < std::time::Duration::from_secs(2));
            over
        }
    };
    let size = || {
        std::fs::metadata(path.with_file_name("hub.db-wal"))
            .unwrap()
            .len()
    };
    assert!(round(0).await);
    let one = size();
    let ((open_tx, open), (end, end_rx)) = (channel(), channel::<()>());
    let r = db.clone();
    let read = tokio::spawn(async move {
        r.worker_query(move |c| {
            let n = count(c, "SELECT count(*) FROM ingest_queue");
            open_tx.send(()).unwrap();
            end_rx.recv().unwrap();
            Ok((n, count(c, "SELECT count(*) FROM ingest_queue")))
        })
        .await
    });
    tokio::task::spawn_blocking(move || open.recv().unwrap())
        .await
        .unwrap();
    for n in 1..=3 {
        assert!(!round(n).await, "the read holds the WAL");
    }
    let grown = size();
    assert!(grown > one && grown <= 5 * one, "{one} then {grown}");
    end.send(()).unwrap();
    let (first, last) = read.await.unwrap().unwrap();
    assert_eq!(first, last, "one snapshot");
    assert!(round(4).await, "the read is over");
    let most = size();
    for n in 5..=9 {
        assert!(round(n).await);
    }
    assert_eq!(size(), most, "written over from its start");
}

/// F7: past the forced bound the writer runs a RESTART after its job, counted, at most one per
/// `RESTART_BACKOFF`.
#[test]
fn past_the_forced_bound_the_writer_checkpoints() {
    use std::sync::atomic::Ordering::Relaxed;
    let (path, mut conn) = store("wal_forced");
    let watch = Arc::new(hub_store::WalWatch::default());
    let policy = hub_store::WalPolicy {
        passive: 1 << 30,
        restart: 1 << 30,
        forced: 4 << 20,
    };
    hub_store::install_wal_hook(&mut conn, watch.clone()).unwrap();
    let before = std::fs::metadata(&path).unwrap().len();
    fill(&mut conn, 0, 6 << 20);
    assert!(hub_store::forced_restart(&conn, &watch, policy).unwrap());
    assert_eq!(watch.forced.load(Relaxed), 1);
    assert!(std::fs::metadata(&path).unwrap().len() > before);
    fill(&mut conn, 1_000, 6 << 20);
    assert!(
        !hub_store::forced_restart(&conn, &watch, policy).unwrap(),
        "backoff"
    );
    assert_eq!(watch.forced.load(Relaxed), 1);
    sound(&conn);
}

/// Lever (a), SPEC.md "Custody": a ballot's ciphertexts are appended under its body, in
/// arrival order, and read by it; none is keyed by digest alone. The bytes it saves are the cost
/// test's (`store_once_cost.rs`).
#[test]
fn a_ballots_ciphertexts_are_appended_under_its_body() {
    let (_, mut conn) = store("cts_append");
    let small = |i: u32| {
        let mut r = row_of(0, 0, 10, HEADER_LEN, false);
        r.digest[..4].copy_from_slice(&i.to_le_bytes());
        r.envelope.voter_pk = r.digest[..4].to_vec();
        r.digest[4..8].copy_from_slice(&i.wrapping_mul(2_654_435_761).to_le_bytes());
        (r.voter_id, r.nonce) = (r.digest, r.digest);
        r.cts = (1..=5u8).map(|k| vec![k; 1088]).collect();
        r
    };
    for chunk in (0..2_000u32).collect::<Vec<_>>().chunks(1024) {
        enqueue(&mut conn, chunk.iter().map(|i| small(*i)).collect());
    }
    let ids: Vec<(i64, i64, i64)> = conn
        .prepare("SELECT id, body_id, idx FROM cts ORDER BY id LIMIT 10")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let first = ids[0].1;
    let want: Vec<(i64, i64)> = (0..10).map(|k| (first + k / 5, k % 5 + 1)).collect();
    assert_eq!(ids.iter().map(|r| (r.1, r.2)).collect::<Vec<_>>(), want);
    assert_eq!(
        count(&conn, "SELECT count(*) FROM cts WHERE body_id IS NULL"),
        0
    );
    for (sql, index) in [
        (hub_store::BODY_CTS_SQL, "cts_by_body"),
        (hub_store::PACKAGE_CTS_SQL, "cts_by_digest"),
    ] {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let (mut rows, mut plan) = (stmt.raw_query(), Vec::<String>::new());
        while let Some(r) = rows.next().unwrap() {
            plan.push(r.get(3).unwrap());
        }
        assert!(plan.iter().any(|p| p.contains(index)), "{plan:?}");
        assert!(
            !plan.iter().any(|p| p.contains("TEMP B-TREE")),
            "a sorter would hold the key: {plan:?}"
        );
    }
    sound(&conn);
}

/// Schema 23: a body's bytes leave hub.db for its file: 64 envelopes of 57,374 bytes add well
/// under one page each to the file, and each file holds exactly the body's bytes. Each reads
/// back as written, its proof apart.
#[test]
fn bodies_live_in_their_files() {
    let (_, conn) = store("page_fill");
    let used = |c: &Connection| count(c, "PRAGMA page_count") - count(c, "PRAGMA freelist_count");
    let before = used(&conn);
    // Each its own bytes (one body per address), all of one size.
    let env = |k: u32| BallotEnvelope {
        voter_pk: k.to_le_bytes().to_vec(),
        ..row_of(1, 1, 10, 57_374 - 5_300, true).envelope
    };
    let ids: Vec<i64> = (0..64)
        .map(|k| hub_store::insert_body(&conn, &EID, &env(k)).unwrap())
        .collect();
    let pages = (used(&conn) - before) as f64 / 64.0;
    assert!(pages < 0.5, "{pages} pages per body");
    let env = env(7);
    let bytes = wardens_protocol::body::body_bytes(&env).unwrap();
    let file = bs(&conn).address(&EID, &wardens_protocol::body::body_hash(&bytes));
    assert_eq!(std::fs::read(file).unwrap(), bytes);
    let (stored, proof) = hub_store::read_body(&conn, &bs(&conn), ids[7]).unwrap();
    assert_eq!(stored, encode(&public(&env)).unwrap());
    assert_eq!(proof, env.validity_proof);
}

/// Gate G5: a refused queued package, a dropped held one and the queue of an election that
/// ended leave no body file and no ciphertext row behind once the unlinks are drained; the file
/// check would list one.
#[test]
fn freed_bodies_leave_no_file_and_no_ciphertext() {
    let (_, mut conn) = store("no_orphans");
    let orphans = |c: &mut Connection| {
        let files = bs(c);
        hub_store::drain_unlinks(c, &files).unwrap();
        (
            hub_store::check_files(c, &files, None, false, &|| false)
                .unwrap()
                .len() as i64,
            count(
                c,
                "SELECT count(*) FROM cts WHERE body_id IS NOT NULL
                 AND body_id NOT IN (SELECT id FROM ballot_bodies)",
            ),
        )
    };
    let (old, new) = (row_of(1, 1, 10, 300, true), row_of(2, 1, 20, 300, true));
    enqueue(
        &mut conn,
        vec![old.clone(), new.clone(), row(3, 3), row(4, 4)],
    );
    hub_store::refuse(&mut conn, &EID, &[2], AdmissionError::CustodyRefused, NOW).unwrap();
    assert_eq!(orphans(&mut conn), (0, 0), "refused");
    hold(&mut conn, &old);
    hold(&mut conn, &new);
    assert_eq!(orphans(&mut conn), (0, 0), "dropped");
    hub_store::fail(
        &mut conn,
        &EID,
        wardens_protocol::state::FailReason::TallyTimeout,
    )
    .unwrap();
    assert_eq!(orphans(&mut conn), (0, 0), "ended with a queue");
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 0);
    // The held package keeps its body until the purge: one file per body row.
    assert_eq!(
        bs(&conn).files(Some(&EID)).unwrap().len() as i64,
        bodies(&conn)
    );
    sound(&conn);
    // Kill counterpart: without the trigger that lists a deleted body's address, its file stays
    // and the file check lists it.
    conn.execute_batch("DROP TRIGGER ballot_bodies_unlinked")
        .unwrap();
    let id = hub_store::insert_body(&conn, &EID, &row(9, 9).envelope).unwrap();
    conn.execute("DELETE FROM ballot_bodies WHERE id = ?1", [id])
        .unwrap();
    assert_eq!(orphans(&mut conn).0, 1);
}

/// Gate G6: a body holds at most what one request carries (`MAX_BODY_BYTES`); a larger
/// envelope is refused `Malformed` and stores nothing, one under the bound is queued.
#[test]
fn an_envelope_over_the_body_bound_is_malformed() {
    let (_, mut conn) = store("body_bound");
    let bound = wardens_protocol::wire::MAX_BODY_BYTES;
    let over = row_of(1, 1, 10, bound + 1, false);
    let under = row_of(2, 2, 10, bound - 10_000, false);
    assert_eq!(
        enqueue(&mut conn, vec![over, under]),
        [
            O::Refused {
                error: AdmissionError::Malformed
            },
            O::Queued { seq: 0 }
        ]
    );
    assert_eq!(bodies(&conn), 1);
    sound(&conn);
}

/// A body is written once: the trigger refuses any update.
#[test]
fn a_body_is_written_once() {
    let (_, mut conn) = store("once");
    enqueue(&mut conn, vec![row(1, 1)]);
    assert!(
        conn.execute("UPDATE ballot_bodies SET len = 1", [])
            .is_err()
    );
    assert!(
        conn.execute(
            "UPDATE ballot_bodies SET proof_purged = 1, len = env_len",
            []
        )
        .is_err(),
        "no purge of a live election's body"
    );
    assert!(
        conn.execute("UPDATE log_packages SET body_id = NULL", [])
            .is_ok(),
        "no logged row yet"
    );
    commit(&mut conn, &inflight(0, &[row(1, 1)])).unwrap();
    assert!(
        conn.execute("UPDATE log_packages SET body_id = NULL", [])
            .is_err()
    );
    sound(&conn);
}

/// The head of a public-form package: header and each `cd_i`, as the explorer reads them.
#[test]
fn the_head_holds_the_header_and_each_cd() {
    use wardens_protocol::package::PackageLayout;
    let layout = PackageLayout { nu: 5, nf: 16 };
    let package: Vec<u8> = (0..layout.public_len()).map(|i| (i % 251) as u8).collect();
    let head = hub_store::head_of(&package, 5);
    let mut want = package[..HEADER_LEN].to_vec();
    for i in 1..=5u8 {
        want.extend_from_slice(&package[layout.cd_range(i).unwrap()]);
    }
    assert_eq!(head, want);
    assert_eq!(
        hub_store::head_of(&package[..200], 5),
        package[..HEADER_LEN]
    );
}

#[cfg(feature = "test-hooks")]
mod crash {
    use wardens_hub::hooks::{StoreFault, arm_store_fault};

    use super::*;

    /// AC3: a store transaction cut at `fault` commits nothing; after a restart the invariant
    /// holds and every ballot answered `Queued` is queued or logged.
    fn cut(name: &str, fault: StoreFault, f: impl FnOnce(&mut Connection)) -> Connection {
        let (path, mut conn) = store(name);
        enqueue(&mut conn, vec![row(1, 1), row(2, 2)]);
        arm_store_fault(Some(fault));
        f(&mut conn);
        arm_store_fault(None);
        drop(conn);
        let conn = hub_store::open(&path).unwrap();
        let kept = count(
            &conn,
            "SELECT count(*) FROM (SELECT pkg_digest FROM ingest_queue
                 UNION SELECT pkg_digest FROM log_packages UNION SELECT pkg_digest FROM quarantine)",
        );
        assert!(kept >= 2, "{kept}");
        sound(&conn);
        conn
    }

    #[test]
    fn a_cut_enqueue_leaves_no_body() {
        let conn = cut("cut_enqueue", StoreFault::EnqueueAfterBody, |c| {
            assert!(hub_store::enqueue(c, &[job(vec![row(3, 3)])], NOW, ROOMY).is_err());
        });
        assert_eq!(bodies(&conn), 2);
        // Neither the cut row's address nor a temporary file is left.
        let files = bs(&conn);
        assert!(
            !files
                .address(&EID, &body_hash_of(&row(3, 3).envelope))
                .exists()
        );
        assert!(files.tmp_files().unwrap().is_empty());
    }

    #[test]
    fn a_cut_commit_leaves_the_queue_as_it_was() {
        let conn = cut("cut_commit", StoreFault::CommitAfterLog, |c| {
            assert!(commit(c, &inflight(0, &[row(1, 1), row(2, 2)])).is_err());
        });
        assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 2);
        assert_eq!(count(&conn, "SELECT count(*) FROM log_packages"), 0);
    }

    #[test]
    fn a_cut_hold_leaves_the_queue_as_it_was() {
        let conn = cut("cut_hold", StoreFault::HoldAfterRow, |c| {
            let r = row(1, 1);
            let q = hub_store::QuarantineIn {
                digest: r.digest,
                voter_id: r.voter_id,
                nonce: r.nonce,
                envelope: &r.envelope,
                cts: &r.cts,
            };
            assert!(hub_store::hold(c, &EID, &q, 1, NOW, 10, 10).is_err());
        });
        assert_eq!(count(&conn, "SELECT count(*) FROM quarantine"), 0);
        assert_eq!(bodies(&conn), 2);
    }

    #[test]
    fn a_cut_readmission_leaves_the_held_row_as_it_was() {
        let conn = cut("cut_readmit", StoreFault::ReadmitAfterLog, |c| {
            hold(c, &row(1, 1));
            assert!(commit(c, &inflight(0, &[row(1, 1)])).is_err());
        });
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM quarantine WHERE state = 'held' AND body_id IS NOT NULL"
            ),
            1
        );
        assert_eq!(count(&conn, "SELECT count(*) FROM log_packages"), 0);
    }
}
