//! The ingest queue's store (SPEC.md "Ingest queue"): the enqueue transaction decides every
//! outcome, rows leave the queue with the transaction that logs, holds or refuses them, the
//! ciphertexts stay in `cts` only, and the triggers keep the counters and the lifecycle.
use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::{Connection, params};
use wardens_hub::admission::AdmittedBatch;
use wardens_hub::custody::InFlight;
use wardens_hub::store as hub_store;
use wardens_hub::store::{EnqueueJob, Enqueued, QueueIn, QueueLimits};
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::package::{BallotEnvelope, CAST_AT_RANGE, ENVELOPE_VERSION, HEADER_LEN};
use wardens_protocol::wire::{AdmissionError as A, PackageStatus, SubmitOutcome as O};

fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("wardens-hub-queue-store")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

const EID: [u8; 32] = [9; 32];

/// A body's address, as the hub stores it at enqueue.
fn body_hash_of(e: &wardens_protocol::package::BallotEnvelope) -> [u8; 32] {
    wardens_protocol::body::body_hash(&wardens_protocol::body::body_bytes(e).unwrap())
}

/// The body store of `conn`'s file, as the hub opens it.
fn bs(conn: &rusqlite::Connection) -> wardens_hub::bodies::FileBodies {
    wardens_hub::bodies::FileBodies::of(conn)
}
const NOW: i64 = 1_000_000;

fn store(name: &str) -> Connection {
    let conn = hub_store::open(&tmpdir(name).join("hub.db")).unwrap();
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, genesis)
         VALUES (?1, x'00', x'00', 'ready', 0, ?2)",
        params![EID.as_slice(), [1u8; 32].as_slice()],
    )
    .unwrap();
    // As an election of schema 23: its ciphertexts are stored as they are.
    conn.execute(
        "INSERT INTO cts_keys (election_id, key) VALUES (?1, NULL)",
        [EID.as_slice()],
    )
    .unwrap();
    conn
}

/// Package `d` of voter `v` with nonce `n`, cast at `at`, and two ciphertexts `[d; 1088]`,
/// `[d + 1; 1088]`.
fn row(d: u8, v: u8, n: u8, at: u64) -> QueueIn {
    let mut package = vec![d; HEADER_LEN];
    package[CAST_AT_RANGE].copy_from_slice(&at.to_le_bytes());
    QueueIn {
        digest: [d; 32],
        voter_id: [v; 32],
        nonce: [n; 32],
        cast_at: at,
        envelope: BallotEnvelope {
            version: ENVELOPE_VERSION,
            package,
            voter_pk: vec![v; 4],
            voter_sig: vec![v; 8],
            validity_proof: None,
            csp_sig: None,
        },
        cts: vec![vec![d; 1088], vec![d.wrapping_add(1); 1088]],
    }
}

/// [`row`] under its real `pkg-digest`, for the loads that check it.
fn real(r: QueueIn) -> QueueIn {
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
        voter_cap: 1000,
        max_rejected: None,
        close_cap: None,
        rows,
    }
}

const ROOMY: QueueLimits = QueueLimits {
    rows: 1000,
    bytes: 1 << 30,
    total_bytes: 1 << 30,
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

fn status(conn: &Connection, d: u8) -> PackageStatus {
    hub_store::package_status(conn, &EID, &[d; 32]).unwrap()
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

fn commit(conn: &mut Connection, inf: &InFlight) {
    let cert = CustodyCertificate {
        election_id: EID,
        batch_no: inf.batch_no,
        prev_head: inf.prev_head,
        d_b: inf.d_b,
        k: inf.k,
        acks: vec![],
    };
    hub_store::commit_batch(conn, &EID, inf, &cert, &[2; 32], NOW, 1000, &[]).unwrap();
}

/// AC14 (store): each envelope is queued once in arrival order; a resend is `AlreadyQueued`
/// with the first seq, and the counters follow the rows.
#[test]
fn envelopes_queue_in_order_and_a_resend_is_already_queued() {
    let mut conn = store("order");
    let out = enqueue(&mut conn, vec![row(1, 1, 1, 10), row(2, 2, 2, 10)]);
    assert_eq!(out, [O::Queued { seq: 0 }, O::Queued { seq: 1 }]);
    let again = enqueue(&mut conn, vec![row(3, 3, 3, 10), row(1, 1, 1, 10)]);
    assert_eq!(again, [O::Queued { seq: 2 }, O::AlreadyQueued { seq: 0 }]);
    let (rows, next, head): (i64, i64, i64) = conn
        .query_row(
            "SELECT queued_rows, next_seq, queue_head FROM elections",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((rows, next, head), (3, 3, 0));
    assert_eq!(
        status(&conn, 3),
        PackageStatus::Queued {
            seq: 2,
            ahead: 2,
            since_ms: NOW as u64,
            retry_after_ms: 0,
            blocked: None
        }
    );
}

/// SPEC.md "Ingest queue": the queue holds the public form; the ciphertexts are in `cts` only,
/// and no column of `ingest_queue` or `ingest_refused` holds one.
#[test]
fn no_queue_column_holds_a_ciphertext() {
    let mut conn = store("custody");
    enqueue(&mut conn, vec![row(1, 1, 1, 10), row(2, 2, 2, 10)]);
    hub_store::refuse(&mut conn, &EID, &[1], A::CustodyRefused, NOW).unwrap();
    assert_eq!(count(&conn, "SELECT count(*) FROM cts"), 2);
    let ct = vec![1u8; 1088];
    for table in ["ingest_queue", "ingest_refused"] {
        let cols: Vec<String> = conn
            .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for c in cols {
            let mut stmt = conn
                .prepare(&format!("SELECT CAST({c} AS BLOB) FROM {table}"))
                .unwrap();
            let values: Vec<Option<Vec<u8>>> = stmt
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(
                !values
                    .iter()
                    .flatten()
                    .any(|v| v.windows(1088).any(|w| w == ct)),
                "{table}.{c}"
            );
        }
    }
}

/// F3: the same digest logged is `AlreadyLogged` at its position, quarantined is
/// `DuplicatePackage`; the voter's nonce under another digest in the log, the queue or the
/// quarantine is `ReusedNonce`; a commit takes its rows out of the queue.
#[test]
fn replays_get_the_outcome_of_the_stored_package() {
    let mut conn = store("replays");
    enqueue(&mut conn, vec![row(1, 1, 1, 10), row(2, 2, 2, 10)]);
    commit(&mut conn, &inflight(0, &[row(1, 1, 1, 10)]));
    assert_eq!(
        count(&conn, "SELECT count(*) FROM ingest_queue"),
        1,
        "the logged row left"
    );
    assert_eq!(
        count(&conn, "SELECT queue_head FROM elections"),
        1,
        "the head moved"
    );
    let e = row(5, 5, 5, 10);
    let q = hub_store::QuarantineIn {
        digest: e.digest,
        voter_id: e.voter_id,
        nonce: e.nonce,
        envelope: &e.envelope,
        cts: &e.cts,
    };
    hub_store::hold(&mut conn, &EID, &q, 1, NOW, 10, 10).unwrap();
    let out = enqueue(
        &mut conn,
        vec![
            row(1, 1, 1, 10),
            row(5, 5, 5, 10),
            row(6, 1, 1, 10),
            row(7, 2, 2, 10),
            row(8, 5, 5, 10),
        ],
    );
    assert_eq!(
        out,
        [
            O::AlreadyLogged {
                batch_no: 0,
                position: 0
            },
            O::Refused {
                error: A::DuplicatePackage
            },
            O::Refused {
                error: A::ReusedNonce
            },
            O::Refused {
                error: A::ReusedNonce
            },
            O::Refused {
                error: A::ReusedNonce
            },
        ]
    );
    assert_eq!(count(&conn, "SELECT queued_rows FROM elections"), 1);
}

/// SPEC.md "Ballot order" and the per-voter cap: a `cast_at` behind the voter's latest logged,
/// held or queued one is refused with that `min`; a third queued envelope of a voter is
/// `VoterQueueFull`.
#[test]
fn cast_at_order_and_the_per_voter_cap_hold_in_the_queue() {
    let mut conn = store("voter");
    enqueue(&mut conn, vec![row(1, 1, 1, 20)]);
    let out = enqueue(
        &mut conn,
        vec![row(2, 1, 2, 19), row(3, 1, 3, 20), row(4, 1, 4, 30)],
    );
    assert_eq!(
        out,
        [
            O::Refused {
                error: A::CastAtBehind { min: 20 }
            },
            O::Queued { seq: 1 },
            O::Refused {
                error: A::VoterQueueFull
            },
        ]
    );
}

/// AC6 (store) and F9: over a row or byte cap, per election or hub-wide, the job stores nothing.
#[test]
fn a_full_queue_stores_nothing_of_the_job() {
    let mut conn = store("caps");
    enqueue(&mut conn, vec![row(1, 1, 1, 10)]);
    let one = wardens_protocol::wire::envelope_bytes(&row(1, 1, 1, 10).envelope) as u64;
    for limits in [
        QueueLimits { rows: 2, ..ROOMY },
        QueueLimits {
            bytes: 2 * one,
            ..ROOMY
        },
        QueueLimits {
            total_bytes: 2 * one,
            ..ROOMY
        },
    ] {
        let r = hub_store::enqueue(
            &mut conn,
            &[job(vec![row(2, 2, 2, 10), row(3, 3, 3, 10)])],
            NOW,
            limits,
        )
        .unwrap();
        assert_eq!(r, [Enqueued::Full], "{limits:?}");
        assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 1);
        assert_eq!(count(&conn, "SELECT count(*) FROM cts"), 2);
    }
    // One under each cap passes.
    let r = hub_store::enqueue(
        &mut conn,
        &[job(vec![row(2, 2, 2, 10)])],
        NOW,
        QueueLimits {
            rows: 2,
            bytes: 2 * one,
            total_bytes: 2 * one,
            ..ROOMY
        },
    )
    .unwrap();
    assert_eq!(r, [Enqueued::Done(vec![O::Queued { seq: 1 }])]);
}

/// F5: after an organizer close or from `end` on, the transaction queues nothing; the trigger
/// refuses a row of an election that does not take ballots, and the kill test shows the
/// refusal is the trigger's.
#[test]
fn a_closed_election_queues_nothing() {
    let mut conn = store("closed");
    let late = EnqueueJob {
        end: (NOW / 1000) as u64,
        ..job(vec![row(1, 1, 1, 10)])
    };
    assert_eq!(
        hub_store::enqueue(&mut conn, &[late], NOW, ROOMY).unwrap(),
        [Enqueued::NotOpen]
    );
    conn.execute("UPDATE elections SET close_requested_at = 1", [])
        .unwrap();
    assert_eq!(
        hub_store::enqueue(&mut conn, &[job(vec![row(1, 1, 1, 10)])], NOW, ROOMY).unwrap(),
        [Enqueued::NotOpen]
    );
    let raw = |c: &Connection| {
        c.execute(
            "INSERT INTO ingest_queue (election_id, seq, pkg_digest, voter_id, nonce, cast_at,
                 received_at, bytes, state, body_id, head, pkg_len)
             VALUES (?1, 0, ?2, x'01', x'01', 0, 0, 1, 'queued', ?3, x'00', 1)",
            params![EID.as_slice(), [1u8; 32].as_slice(), raw_body(c)],
        )
    };
    assert!(raw(&conn).is_err());
    conn.execute_batch("DROP TRIGGER ingest_queue_open_only")
        .unwrap();
    raw(&conn).unwrap();
}

/// D1: the terminal state empties the queue and, with `cts_gone_when_terminal`, its ciphertexts.
#[test]
fn the_terminal_state_empties_the_queue() {
    let mut conn = store("terminal");
    enqueue(&mut conn, vec![row(1, 1, 1, 10), row(2, 2, 2, 10)]);
    hub_store::fail(
        &mut conn,
        &EID,
        wardens_protocol::state::FailReason::TallyTimeout,
    )
    .unwrap();
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 0);
    assert_eq!(count(&conn, "SELECT count(*) FROM cts"), 0);
    assert_eq!(count(&conn, "SELECT queued_rows FROM elections"), 0);
}

/// F7: an offer marks its rows at their positions and sends any other offered row back; a
/// refusal takes the row and its ciphertexts out and is recorded; the sweep refuses the rest.
#[test]
fn offers_refusals_and_the_sweep_move_rows_as_stated() {
    let mut conn = store("offer");
    let r = |d: u8| real(row(d, d, d, 10));
    let status =
        |conn: &Connection, d: u8| hub_store::package_status(conn, &EID, &r(d).digest).unwrap();
    enqueue(&mut conn, vec![r(1), r(2), r(3)]);
    let window = hub_store::queue_window(&conn, &EID, 2, usize::MAX).unwrap();
    assert_eq!(window, [(0, NOW), (1, NOW)]);
    let marked = hub_store::offer(&mut conn, &EID, &[1, 0], &[], &[], NOW).unwrap();
    assert_eq!(marked, [1, 0]);
    assert_eq!(hub_store::offered_seqs(&conn, &EID).unwrap(), [1, 0]);
    assert_eq!(
        hub_store::queue_window(&conn, &EID, 9, usize::MAX).unwrap(),
        [(2, NOW)]
    );
    // Halved: the second row goes back to `queued`; seq 2 is refused before the offer.
    let marked = hub_store::offer(
        &mut conn,
        &EID,
        &[1],
        &[],
        &[(2, A::CastAtBehind { min: 3 })],
        NOW,
    )
    .unwrap();
    assert_eq!(marked, [1]);
    assert_eq!(
        hub_store::queue_window(&conn, &EID, 9, usize::MAX).unwrap(),
        [(0, NOW)]
    );
    assert_eq!(
        status(&conn, 3),
        PackageStatus::Refused {
            error: A::CastAtBehind { min: 3 },
            at_ms: NOW as u64
        }
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM cts"), 4);
    let (loaded, damaged) = hub_store::load_queued(&conn, &bs(&conn), &EID, &[1, 2, 0], 2).unwrap();
    assert!(damaged.is_empty());
    assert_eq!(loaded.iter().map(|q| q.seq).collect::<Vec<_>>(), [1, 0]);
    assert_eq!(loaded[0].cts, row(2, 2, 2, 10).cts);
    assert_eq!(loaded[0].envelope, row(2, 2, 2, 10).envelope);
    // A refused digest may be queued again; its record goes.
    assert_eq!(enqueue(&mut conn, vec![r(3)]), [O::Queued { seq: 3 }]);
    assert!(matches!(status(&conn, 3), PackageStatus::Queued { .. }));
    assert_eq!(
        hub_store::sweep(&mut conn, &EID, A::ElectionClosed, NOW + 1).unwrap(),
        3
    );
    for d in [1, 2, 3] {
        assert_eq!(
            status(&conn, d),
            PackageStatus::Refused {
                error: A::ElectionClosed,
                at_ms: NOW as u64 + 1
            }
        );
    }
    assert_eq!(count(&conn, "SELECT count(*) FROM cts"), 0);
    let (rows, bytes, head, next): (i64, i64, i64, i64) = conn
        .query_row(
            "SELECT queued_rows, queued_bytes, queue_head, next_seq FROM elections",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!((rows, bytes, head, next), (0, 0, 4, 4));
}

/// F10: a hold takes the row out of the queue and keeps its ciphertexts for the quarantine; a
/// full quarantine refuses it as `QuarantineFull`, ciphertexts gone. Status precedence: the
/// quarantine before the queue's records.
#[test]
fn a_hold_moves_the_row_to_the_quarantine_or_refuses_it_when_full() {
    let mut conn = store("hold");
    enqueue(&mut conn, vec![row(1, 1, 1, 10), row(2, 2, 2, 10)]);
    let hold = |conn: &mut Connection, d: u8, max: usize| {
        let r = row(d, d, d, 10);
        let q = hub_store::QuarantineIn {
            digest: r.digest,
            voter_id: r.voter_id,
            nonce: r.nonce,
            envelope: &r.envelope,
            cts: &r.cts,
        };
        hub_store::hold(conn, &EID, &q, 1, NOW, max, 10).unwrap()
    };
    assert!(matches!(
        hold(&mut conn, 1, 1),
        hub_store::Hold::Held { .. }
    ));
    assert_eq!(hold(&mut conn, 2, 1), hub_store::Hold::Full);
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 0);
    assert_eq!(
        count(&conn, "SELECT count(*) FROM cts"),
        2,
        "the held one's"
    );
    assert_eq!(
        status(&conn, 1),
        PackageStatus::Quarantined { nacked_by: vec![1] }
    );
    assert_eq!(
        status(&conn, 2),
        PackageStatus::Refused {
            error: A::QuarantineFull,
            at_ms: NOW as u64
        }
    );
}

/// SPEC.md "Voter cap": near the cap a new voter beyond it is refused at enqueue; a voter
/// already queued may queue its revote.
#[test]
fn the_voter_cap_is_checked_softly_at_enqueue() {
    let mut conn = store("cap");
    let capped = |rows| EnqueueJob {
        voter_cap: 2,
        ..job(rows)
    };
    let r = hub_store::enqueue(
        &mut conn,
        &[capped(vec![row(1, 1, 1, 10), row(2, 2, 2, 10)])],
        NOW,
        ROOMY,
    )
    .unwrap();
    assert_eq!(
        r,
        [Enqueued::Done(vec![
            O::Queued { seq: 0 },
            O::Queued { seq: 1 }
        ])]
    );
    let r = hub_store::enqueue(
        &mut conn,
        &[capped(vec![row(3, 3, 3, 10), row(4, 1, 4, 11)])],
        NOW,
        ROOMY,
    )
    .unwrap();
    assert_eq!(
        r,
        [Enqueued::Done(vec![
            O::Refused {
                error: A::VoterCapReached
            },
            O::Queued { seq: 2 }
        ])]
    );
}

/// F8: a status lookup and a queue position read one row each, by index, whatever the queue
/// holds.
#[test]
fn status_lookups_do_not_scan_the_queue() {
    let conn = store("plans");
    for sql in [
        "SELECT q.seq, q.received_at, e.queue_head FROM ingest_queue q
         JOIN elections e ON e.election_id = q.election_id
         WHERE q.election_id = ?1 AND q.pkg_digest = ?2",
        "SELECT code, at FROM ingest_refused WHERE election_id = ?1 AND pkg_digest = ?2",
    ] {
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map(params![EID.as_slice(), [1u8; 32].as_slice()], |r| r.get(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(plan.iter().all(|p| !p.starts_with("SCAN")), "{plan:?}");
        assert!(plan.iter().any(|p| p.contains("pkg_digest=?")), "{plan:?}");
    }
}

fn cts_of(conn: &Connection, d: u8) -> i64 {
    conn.query_row(
        "SELECT count(*) FROM cts WHERE pkg_digest = ?1",
        [[d; 32].as_slice()],
        |r| r.get(0),
    )
    .unwrap()
}

/// A one-byte package in a body of its own, behind the store's back.
fn raw_body(conn: &Connection) -> i64 {
    static N: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    let env = BallotEnvelope {
        version: ENVELOPE_VERSION,
        package: vec![N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)],
        voter_pk: vec![],
        voter_sig: vec![],
        validity_proof: None,
        csp_sig: None,
    };
    hub_store::insert_body(conn, &EID, &env).unwrap()
}

/// Inserts a queue row for digest `d` behind the store's back, as no enqueue would.
fn raw_queue_row(conn: &Connection, seq: i64, d: u8) {
    conn.execute(
        "INSERT INTO ingest_queue (election_id, seq, pkg_digest, voter_id, nonce, cast_at,
             received_at, bytes, state, body_id, head, pkg_len)
         VALUES (?1, ?2, ?3, ?3, ?3, 0, 0, 1, 'queued', ?4, x'00', 1)",
        params![EID.as_slice(), seq, [d; 32].as_slice(), raw_body(conn)],
    )
    .unwrap();
}

/// SPEC.md "Secrets and backups": a package dropped as it is held (a later one of its voter is
/// held already) takes the ciphertexts it had while queued with it.
#[test]
fn a_package_dropped_as_it_is_held_takes_its_queued_ciphertexts() {
    let mut conn = store("drop_on_hold");
    let (early, late) = (row(1, 7, 1, 10), row(2, 7, 2, 20));
    enqueue(&mut conn, vec![early.clone(), late.clone()]);
    for r in [&late, &early] {
        let q = hub_store::QuarantineIn {
            digest: r.digest,
            voter_id: r.voter_id,
            nonce: r.nonce,
            envelope: &r.envelope,
            cts: &r.cts,
        };
        assert!(matches!(
            hub_store::hold(&mut conn, &EID, &q, 1, NOW, 10, 10).unwrap(),
            hub_store::Hold::Held { .. }
        ));
    }
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 0);
    assert_eq!((cts_of(&conn, 1), cts_of(&conn, 2)), (0, 2));
}

/// A refusal takes the ciphertexts of its row only when no logged or held package owns them.
#[test]
fn a_refusal_keeps_the_ciphertexts_of_a_logged_or_held_digest() {
    let mut conn = store("refuse_owner");
    let (held, logged) = (row(1, 1, 1, 10), row(3, 3, 3, 10));
    enqueue(&mut conn, vec![held.clone(), logged.clone()]);
    let q = hub_store::QuarantineIn {
        digest: held.digest,
        voter_id: held.voter_id,
        nonce: held.nonce,
        envelope: &held.envelope,
        cts: &held.cts,
    };
    hub_store::hold(&mut conn, &EID, &q, 1, NOW, 10, 10).unwrap();
    commit(&mut conn, &inflight(0, std::slice::from_ref(&logged)));
    assert_eq!((cts_of(&conn, 1), cts_of(&conn, 3)), (2, 2));
    raw_queue_row(&conn, 10, 1);
    raw_queue_row(&conn, 11, 3);
    hub_store::refuse(&mut conn, &EID, &[10, 11], A::DuplicatePackage, NOW).unwrap();
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 0);
    assert_eq!((cts_of(&conn, 1), cts_of(&conn, 3)), (2, 2));
}

/// A queued row whose ciphertexts are damaged is reported apart, for the worker to refuse it,
/// instead of being skipped at every load.
#[test]
fn a_row_with_damaged_ciphertexts_is_reported_by_the_load() {
    let mut conn = store("damaged");
    let first = real(row(1, 1, 1, 10));
    enqueue(&mut conn, vec![first.clone(), real(row(3, 3, 3, 10))]);
    conn.execute(
        "DELETE FROM cts WHERE pkg_digest = ?1 AND idx = 2",
        [first.digest.as_slice()],
    )
    .unwrap();
    let (loaded, damaged) = hub_store::load_queued(&conn, &bs(&conn), &EID, &[0, 1], 2).unwrap();
    assert_eq!(loaded.iter().map(|q| q.seq).collect::<Vec<_>>(), [1]);
    assert_eq!(damaged, [hub_store::Damaged::Cts(0)]);
}

/// SPEC.md "Secrets and backups": a refusal and the close sweep zero the ciphertexts they free,
/// in the database file and its WAL.
#[test]
fn refusals_and_the_sweep_zero_the_ciphertexts_they_free() {
    let mut conn = store("erase");
    let path =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("wardens-hub-queue-store/erase/hub.db");
    let bytes = || -> Vec<u8> {
        ["", "-wal"]
            .iter()
            .filter_map(|s| std::fs::read(format!("{}{s}", path.display())).ok())
            .flatten()
            .collect()
    };
    let on_disk = |b: &[u8], d: u8| b.windows(1088).any(|w| w == [d; 1088]);
    enqueue(
        &mut conn,
        vec![row(10, 1, 1, 10), row(20, 2, 2, 10), row(30, 3, 3, 10)],
    );
    assert!(on_disk(&bytes(), 10));
    hub_store::refuse(&mut conn, &EID, &[0], A::CustodyRefused, NOW).unwrap();
    assert!(hub_store::truncate_wal(&mut conn).unwrap());
    let b = bytes();
    assert!(!on_disk(&b, 10) && !on_disk(&b, 11));
    assert!(on_disk(&b, 20));
    hub_store::sweep(&mut conn, &EID, A::ElectionClosed, NOW).unwrap();
    assert!(hub_store::truncate_wal(&mut conn).unwrap());
    let b = bytes();
    for d in [20, 21, 30, 31] {
        assert!(!on_disk(&b, d), "{d}");
    }
}

/// F11: a job whose transaction fails is retried alone, so it cannot fail the rest of its group.
#[test]
fn a_failing_job_does_not_fail_its_group() {
    let mut conn = store("group");
    conn.execute_batch(&format!(
        "CREATE TEMP TRIGGER poison BEFORE INSERT ON main.ingest_queue
         WHEN NEW.voter_id = x'{}' BEGIN SELECT RAISE(ABORT, 'poison'); END;",
        "05".repeat(32)
    ))
    .unwrap();
    let jobs = [
        job(vec![row(1, 1, 1, 10)]),
        job(vec![row(5, 5, 5, 10)]),
        job(vec![row(3, 3, 3, 10)]),
    ];
    let out = hub_store::enqueue_each(&mut conn, &jobs, NOW, ROOMY);
    assert_eq!(out.len(), 3);
    assert_eq!(
        out[0].as_ref().unwrap(),
        &Enqueued::Done(vec![O::Queued { seq: 0 }])
    );
    assert!(out[1].is_err());
    assert_eq!(
        out[2].as_ref().unwrap(),
        &Enqueued::Done(vec![O::Queued { seq: 1 }])
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 2);
}

/// Package `i` of its own voter, with no ciphertext.
fn row_n(i: u32) -> QueueIn {
    let mut r = row(0, 0, 0, 10);
    let mut id = [0xAA; 32];
    id[..4].copy_from_slice(&i.to_le_bytes());
    (r.digest, r.voter_id, r.nonce, r.cts) = (id, id, id, Vec::new());
    // Its own bytes: one body per address.
    r.envelope.voter_pk = id[..4].to_vec();
    r
}

/// F12: near the voter cap the soft check scans the queue for its new voters once per enqueue
/// transaction, then counts the new voters it inserts.
#[test]
fn the_voter_cap_soft_check_scans_the_queue_once_per_transaction() {
    let mut conn = store("cap_scan");
    let roomy = QueueLimits {
        rows: 1 << 20,
        ..ROOMY
    };
    let queued = 3000u32;
    for chunk in (0..queued).collect::<Vec<_>>().chunks(500) {
        let rows = chunk.iter().map(|i| row_n(*i)).collect();
        let job = EnqueueJob {
            voter_cap: 1 << 20,
            ..job(rows)
        };
        hub_store::enqueue(&mut conn, &[job], NOW, roomy).unwrap();
    }
    let ops = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let o = ops.clone();
    conn.progress_handler(
        100,
        Some(move || {
            o.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            false
        }),
    )
    .unwrap();
    let measured = |f: &mut dyn FnMut()| {
        let before = ops.load(std::sync::atomic::Ordering::SeqCst);
        f();
        ops.load(std::sync::atomic::Ordering::SeqCst) - before
    };
    let scan = measured(&mut || {
        let n: i64 = conn
            .query_row(
                "SELECT count(DISTINCT q.voter_id) FROM ingest_queue q
                 WHERE q.election_id = ?1
                   AND NOT EXISTS (SELECT 1 FROM log_packages p
                       WHERE p.election_id = ?1 AND p.voter_id = q.voter_id)
                   AND NOT EXISTS (SELECT 1 FROM quarantine h
                       WHERE h.election_id = ?1 AND h.voter_id = q.voter_id AND h.state = 'held')",
                params![EID.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, i64::from(queued));
    });
    let mut out = Vec::new();
    let near = EnqueueJob {
        voter_cap: queued + 20,
        ..job((queued..queued + 40).map(row_n).collect())
    };
    let spent = measured(&mut || {
        out = hub_store::enqueue(&mut conn, std::slice::from_ref(&near), NOW, roomy).unwrap();
    });
    let Enqueued::Done(o) = &out[0] else {
        panic!("{out:?}")
    };
    assert!(
        o[..20].iter().all(|x| matches!(x, O::Queued { .. })),
        "{o:?}"
    );
    assert!(
        o[20..].iter().all(|x| *x
            == O::Refused {
                error: A::VoterCapReached
            }),
        "{o:?}"
    );
    assert!(spent < 3 * scan, "{spent} VM steps, one scan is {scan}");
}

/// R10: once the election takes no ballot, a request with an envelope already logged or queued
/// still learns where it is; the others are refused `ElectionClosed`, and nothing is stored. A
/// request with no known envelope stays `NotOpen`.
#[test]
fn a_closed_election_still_answers_known_envelopes() {
    let mut conn = store("closed_known");
    let (logged, queued) = (row(1, 1, 1, 10), row(3, 3, 3, 10));
    enqueue(&mut conn, vec![logged.clone(), queued.clone()]);
    commit(&mut conn, &inflight(0, std::slice::from_ref(&logged)));
    conn.execute("UPDATE elections SET close_requested_at = 1", [])
        .unwrap();
    let r = hub_store::enqueue(
        &mut conn,
        &[job(vec![logged, queued, row(5, 5, 5, 10)])],
        NOW,
        ROOMY,
    )
    .unwrap();
    assert_eq!(
        r,
        [Enqueued::Done(vec![
            O::AlreadyLogged {
                batch_no: 0,
                position: 0
            },
            O::AlreadyQueued { seq: 1 },
            O::Refused {
                error: A::ElectionClosed
            }
        ])]
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 1);
    assert_eq!(cts_of(&conn, 5), 0);
    assert_eq!(
        hub_store::enqueue(&mut conn, &[job(vec![row(7, 7, 7, 10)])], NOW, ROOMY).unwrap(),
        [Enqueued::NotOpen]
    );
}

/// A status read is one snapshot: a commit between its lookups (here, while it prepares the
/// queue lookup) cannot make a ballot leaving the queue for the log read `Unknown`.
#[test]
fn a_status_read_sees_one_snapshot_of_the_log_and_the_queue() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    let mut writer = store("status_snapshot");
    let r = row(1, 1, 1, 10);
    enqueue(&mut writer, vec![r.clone()]);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("wardens-hub-queue-store/status_snapshot/hub.db");
    let mut reader = Connection::open(&path).unwrap();
    let mut pending = Some((writer, inflight(0, std::slice::from_ref(&r))));
    reader
        .authorizer(Some(move |ctx: AuthContext<'_>| {
            if let AuthAction::Read {
                table_name: "ingest_queue",
                ..
            } = ctx.action
                && let Some((mut w, inf)) = pending.take()
            {
                commit(&mut w, &inf);
            }
            Authorization::Allow
        }))
        .unwrap();
    let s = hub_store::package_status(&reader, &EID, &[1; 32]).unwrap();
    assert!(matches!(s, PackageStatus::Queued { seq: 0, .. }), "{s:?}");
    let s = hub_store::package_status(&reader, &EID, &[1; 32]).unwrap();
    assert!(
        matches!(
            s,
            PackageStatus::Logged {
                batch_no: 0,
                position: 0
            }
        ),
        "{s:?}"
    );
}

/// SPEC.md "Ingest queue": the close-time admission cap is checked in the enqueue transaction,
/// so requests that passed the API's check together cannot overshoot it.
#[test]
fn the_close_cap_is_checked_in_the_enqueue_transaction() {
    let mut conn = store("close_cap");
    let capped = |rows| EnqueueJob {
        close_cap: Some(2),
        ..job(rows)
    };
    let jobs = [
        capped(vec![row(1, 1, 1, 10)]),
        capped(vec![row(2, 2, 2, 10)]),
        capped(vec![row(3, 3, 3, 10)]),
    ];
    let r = hub_store::enqueue(&mut conn, &jobs, NOW, ROOMY).unwrap();
    assert!(
        matches!(
            r[..],
            [Enqueued::Done(_), Enqueued::Done(_), Enqueued::Full]
        ),
        "{r:?}"
    );
}

/// F4: the per-key limiter. The default burst (10) and refill (60 s) let a vote and nine revotes
/// through at once and one more a minute; refused rows spend nothing, other keys are untouched,
/// a throttled job stores nothing of any voter, and a burst of 0 turns the limiter off.
#[test]
fn a_flooding_voter_key_is_throttled_and_revotes_pass() {
    let mut conn = store("voter-rate");
    let limits = QueueLimits {
        per_voter: 1000,
        voter_burst: 10,
        voter_refill_ms: 60_000,
        ..ROOMY
    };
    let at = |conn: &mut Connection, now: i64, rows: Vec<QueueIn>| {
        hub_store::enqueue(conn, &[job(rows)], now, limits)
            .unwrap()
            .remove(0)
    };
    for d in 1..=10u8 {
        let out = at(&mut conn, NOW, vec![row(d, 1, d, 10)]);
        assert!(
            matches!(&out, Enqueued::Done(o) if matches!(o[..], [O::Queued { .. }])),
            "{d}: {out:?}"
        );
    }
    // A refused row spends no token: still a full burst for voter 2 after its CastAtBehind.
    at(&mut conn, NOW, vec![row(20, 2, 20, 10)]);
    let behind = at(&mut conn, NOW, vec![row(21, 2, 21, 5)]);
    assert!(
        matches!(&behind, Enqueued::Done(o) if matches!(o[..], [O::Refused { .. }])),
        "{behind:?}"
    );
    let queued = count(&conn, "SELECT count(*) FROM ingest_queue");
    let flood = at(
        &mut conn,
        NOW + 1,
        vec![row(30, 3, 30, 10), row(11, 1, 11, 10)],
    );
    let limited = |retry_after_ms| O::Refused {
        error: A::VoterRateLimited { retry_after_ms },
    };
    assert_eq!(
        flood,
        Enqueued::Done(vec![O::Queued { seq: 11 }, limited(59_999)])
    );
    assert_eq!(
        count(&conn, "SELECT count(*) FROM ingest_queue"),
        queued + 1,
        "voter 3 queued, the flooding key refused alone"
    );
    for d in 31..=39u8 {
        let out = at(&mut conn, NOW + 1, vec![row(d, 2, d, 10)]);
        assert!(matches!(out, Enqueued::Done(_)), "voter 2, {d}: {out:?}");
    }
    // One refill later voter 1 casts once more, then waits a whole refill again.
    let out = at(&mut conn, NOW + 60_000, vec![row(11, 1, 11, 10)]);
    assert!(
        matches!(&out, Enqueued::Done(o) if matches!(o[..], [O::Queued { .. }])),
        "{out:?}"
    );
    let again = at(&mut conn, NOW + 60_000, vec![row(12, 1, 12, 10)]);
    assert_eq!(again, Enqueued::Done(vec![limited(60_000)]));
    // Ten refills after its last cast the key has its whole burst back.
    for d in 40..50u8 {
        let out = at(&mut conn, NOW + 11 * 60_000, vec![row(d, 1, d, 10)]);
        assert!(matches!(out, Enqueued::Done(_)), "{d}: {out:?}");
    }
    let off = QueueLimits {
        voter_burst: 0,
        ..limits
    };
    for d in 50..70u8 {
        let r = hub_store::enqueue(
            &mut conn,
            &[job(vec![row(d, 1, d, 10)])],
            NOW + 11 * 60_000,
            off,
        );
        assert!(matches!(r.unwrap()[..], [Enqueued::Done(_)]), "{d}");
    }
}

/// F4: one request of a sequencer that batches a flooding key with ten honest voters queues
/// every honest envelope; only the flooder's are refused, each with the wait for its next token.
#[test]
fn a_flooding_key_does_not_hold_back_the_voters_batched_with_it() {
    let mut conn = store("voter-rate-batch");
    let limits = QueueLimits {
        per_voter: 1000,
        voter_burst: 2,
        voter_refill_ms: 60_000,
        ..ROOMY
    };
    let flood: Vec<QueueIn> = (1..=2u8).map(|d| row(d, 1, d, 10)).collect();
    hub_store::enqueue(&mut conn, &[job(flood)], NOW, limits).unwrap();
    let mut rows = vec![row(3, 1, 3, 10)];
    rows.extend((4..=13u8).map(|v| row(v, v, v, 10)));
    rows.push(row(14, 1, 14, 10));
    let out = hub_store::enqueue(&mut conn, &[job(rows)], NOW, limits)
        .unwrap()
        .remove(0);
    let Enqueued::Done(out) = out else {
        panic!("{out:?}")
    };
    let limited = O::Refused {
        error: A::VoterRateLimited {
            retry_after_ms: 60_000,
        },
    };
    assert_eq!(
        (out[0].clone(), out[11].clone()),
        (limited.clone(), limited)
    );
    assert!(
        out[1..11].iter().all(|o| matches!(o, O::Queued { .. })),
        "{out:?}"
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM ingest_queue"), 12);
}

/// Every statement an enqueued row runs stays prepared from row to row, with the per-key
/// limiter, the rejection count and the voter-cap checks on: a statement prepared again for
/// each row keeps its run count, and the writer pays a parse and a plan per statement per row.
#[test]
fn an_enqueued_rows_statements_stay_prepared() {
    use rusqlite::StatementStatus;
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    let mut conn = store("statement-cache");
    let limits = QueueLimits {
        voter_burst: 10,
        voter_refill_ms: 60_000,
        ..ROOMY
    };
    // 20 queued and 20 coming pass 39: every row takes the voter-cap path.
    let near_cap = |from: u8| EnqueueJob {
        voter_cap: 39,
        max_rejected: Some(3),
        ..job((from..from + 20).map(|d| row(d, d, d, 10)).collect())
    };
    hub_store::enqueue(&mut conn, &[near_cap(1)], NOW, limits).unwrap();
    let runs = Arc::new(std::sync::Mutex::new(Vec::<(String, i32)>::new()));
    let seen = runs.clone();
    let trace = move |e: TraceEvent<'_>| {
        // A trigger's program reports its own `--` text on its parent statement.
        if let TraceEvent::Stmt(s, sql) = e
            && !sql.starts_with("--")
        {
            let n = s.get_status(StatementStatus::Run);
            seen.lock().unwrap().push((sql.to_owned(), n));
        }
    };
    conn.trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace))
        .unwrap();
    let out = hub_store::enqueue(&mut conn, &[near_cap(101)], NOW, limits).unwrap();
    conn.trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
        .unwrap();
    let Enqueued::Done(out) = &out[0] else {
        panic!("{out:?}")
    };
    assert!(
        out[..19].iter().all(|o| matches!(o, O::Queued { .. })),
        "{out:?}"
    );
    assert_eq!(
        out[19],
        O::Refused {
            error: A::VoterCapReached
        }
    );
    let mut by_sql: std::collections::BTreeMap<String, Vec<i32>> = Default::default();
    for (sql, n) in runs.lock().unwrap().iter() {
        by_sql.entry(sql.clone()).or_default().push(*n);
    }
    let fresh: Vec<&String> = (by_sql.iter())
        .filter(|(_, n)| n.len() > 1 && n.iter().all(|r| *r == n[0]))
        .map(|(sql, _)| sql)
        .collect();
    assert!(fresh.is_empty(), "prepared again for each row: {fresh:#?}");
}
