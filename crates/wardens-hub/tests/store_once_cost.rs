//! What one ballot costs the hub's single writer (SPEC.md "Ingest queue"): bytes written per
//! ballot and how long the enqueue and commit transactions hold the writer, on a `hub.db` that
//! already logs `STORE_ONCE_COST_ROWS` ballots. Ignored: run it in release on a roomy disk.
//! `STORE_ONCE_COST_CHECKPOINT=task` checkpoints as the hub does (the writer's WAL hook and a
//! checkpoint thread); by default SQLite's automatic checkpoint runs in the writer.
//! `STORE_ONCE_COST_CACHE_KIB` sets the writer's page cache (SQLite's default is 2,000 KiB).
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::{Connection, params};
use wardens_hub::admission::AdmittedBatch;
use wardens_hub::custody::InFlight;
use wardens_hub::store as hub_store;
use wardens_hub::store::{EnqueueJob, Enqueued, QueueIn, QueueLimits};
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::package::{BallotEnvelope, ENVELOPE_VERSION, HEADER_LEN, pkg_digest};
use wardens_protocol::wire::SubmitOutcome;

const EID: [u8; 32] = [0x5a; 32];

/// A body's address, as the hub stores it at enqueue.
fn body_hash_of(e: &wardens_protocol::package::BallotEnvelope) -> [u8; 32] {
    wardens_protocol::body::body_hash(&wardens_protocol::body::body_bytes(e).unwrap())
}
/// SPEC.md "Sizes", ν = 5 and 16 fields: the public package, the voter's ML-DSA key and signature.
const NU: usize = 5;
const PACKAGE_LEN: usize = 52_113;
const VOTER_PK_LEN: usize = 1_952;
const VOTER_SIG_LEN: usize = 3_309;
const CT_LEN: usize = 1_088;
/// One batch as the testnet runs it, enqueued in groups of the size its writer saw (I-8).
const BATCH: usize = 512;
const GROUP: usize = 64;
/// Rows kept queued behind the batch being committed.
const BACKLOG: usize = 4_096;
const MEASURED_ROUNDS: usize = 40;
/// Acceptance bounds (store-once spec, ruling R15b): bytes written per ballot (AC8), and WAL
/// of one 512-batch commit with 10^5 ballots logged and above (AC1).
const MAX_BYTES_PER_BALLOT: u64 = 250_000;
const MAX_COMMIT_WAL_1E5: u64 = 16_000_000;
const MAX_COMMIT_WAL_1E6: u64 = 22_000_000;

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn h(tag: &[u8], i: u64) -> [u8; 32] {
    pkg_digest(&[tag, &i.to_le_bytes()].concat())
}

/// Ballot `i`: random-looking digest, voter and nonce, as real ones land in the indexes.
fn row(i: u64, template: &[u8]) -> QueueIn {
    let (digest, voter, nonce) = (h(b"cost-d", i), h(b"cost-v", i), h(b"cost-n", i));
    let mut package = template.to_vec();
    package[1..33].copy_from_slice(&EID);
    package[33..65].copy_from_slice(&voter);
    package[65..97].copy_from_slice(&nonce);
    package[97..105].copy_from_slice(&1u64.to_le_bytes());
    package[105..113].copy_from_slice(&1_000u64.to_le_bytes());
    QueueIn {
        digest,
        voter_id: voter,
        nonce,
        cast_at: 1_000,
        envelope: BallotEnvelope {
            version: ENVELOPE_VERSION,
            package,
            voter_pk: vec![7; VOTER_PK_LEN],
            voter_sig: vec![9; VOTER_SIG_LEN],
            validity_proof: None,
            csp_sig: None,
        },
        cts: (0..NU).map(|k| vec![k as u8 ^ digest[0]; CT_LEN]).collect(),
    }
}

const LIMITS: QueueLimits = QueueLimits {
    rows: u64::MAX,
    bytes: u64::MAX,
    total_bytes: u64::MAX,
    per_voter: 2,
    voter_burst: 0,
    voter_refill_ms: 0,
};

fn enqueue(conn: &mut Connection, rows: Vec<QueueIn>) {
    let job = EnqueueJob {
        eid: EID,
        start: 0,
        end: u64::MAX,
        voter_cap: u32::MAX,
        max_rejected: None,
        close_cap: None,
        rows,
    };
    let out = hub_store::enqueue(conn, &[job], 1_000_000, LIMITS).unwrap();
    match &out[..] {
        [Enqueued::Done(o)] => assert!(o.iter().all(|o| matches!(o, SubmitOutcome::Queued { .. }))),
        other => panic!("{other:?}"),
    }
}

fn commit(conn: &mut Connection, batch_no: u32, rows: &[QueueIn], sums: &[u8]) {
    let inf = InFlight {
        batch_no,
        prev_head: [1; 32],
        d_b: [2; 32],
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
    };
    let cert = CustodyCertificate {
        election_id: EID,
        batch_no,
        prev_head: [1; 32],
        d_b: [2; 32],
        k: inf.k,
        acks: vec![],
    };
    hub_store::commit_batch(conn, &EID, &inf, &cert, &[3; 32], 1, u32::MAX, sums).unwrap();
}

/// `/proc/self/io`: bytes passed to `write` (`wchar`) and bytes sent to storage, less those
/// cancelled by truncation (`write_bytes - cancelled_write_bytes`).
fn io() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/self/io").unwrap();
    let get = |k: &str| -> u64 {
        s.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix(": ")?.parse().ok())
            .unwrap()
    };
    (
        get("wchar"),
        get("write_bytes").saturating_sub(get("cancelled_write_bytes")),
    )
}

fn pct(v: &mut [f64], p: usize) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    match v.len() {
        0 => 0.0,
        n => v[((n * p).div_ceil(100)).clamp(1, n) - 1],
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn wal_len(path: &std::path::Path) -> u64 {
    std::fs::metadata(path.with_extension("db-wal")).map_or(0, |m| m.len())
}

/// Store-once spec AC8 and AC1: with `STORE_ONCE_COST_ROWS` ballots logged and `BACKLOG` queued,
/// 40 rounds of 512 ballots (enqueued 64 a transaction, committed as one batch), then one round
/// alone for its WAL; prints the figures before checking the bounds.
#[test]
#[ignore = "minutes and ~6 GB of disk per 100,000 ballots: run in release, by hand"]
fn bytes_written_per_ballot_and_writer_hold() {
    let rows: u64 = env_or("STORE_ONCE_COST_ROWS", 100_000);
    let dir = std::env::var("STORE_ONCE_COST_DIR").map_or_else(
        |_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("store-once-cost"),
        PathBuf::from,
    );
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hub.db");
    let mut conn = hub_store::open(&path).unwrap();
    let task = std::env::var("STORE_ONCE_COST_CHECKPOINT").is_ok_and(|m| m == "task");
    let cache: i64 = env_or("STORE_ONCE_COST_CACHE_KIB", 2_000);
    conn.pragma_update(None, "cache_size", -cache).unwrap();
    let watch = Arc::new(hub_store::WalWatch::default());
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // The hub's writer waits for a lock up to 10 s, as the task's RESTART needs.
    conn.busy_timeout(hub_store::WRITER_BUSY_TIMEOUT).unwrap();
    let checkpointer = task.then(|| {
        hub_store::install_wal_hook(&mut conn, watch.clone()).unwrap();
        let (c, w, stop) = (
            hub_store::open_checkpointer(&path).unwrap(),
            watch.clone(),
            stop.clone(),
        );
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                hub_store::passive_checkpoint(&c, &w, hub_store::WAL_POLICY).unwrap();
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    });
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
    let mut template = vec![0u8; PACKAGE_LEN];
    template[0] = 8;
    for (i, b) in template.iter_mut().enumerate().skip(HEADER_LEN) {
        *b = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes()[7];
    }
    let sums = vec![0x33u8; PACKAGE_LEN];
    let (mut next, mut queued) = (0u64, VecDeque::new());
    let mut add = |n: usize, queued: &mut VecDeque<QueueIn>| {
        let fresh: Vec<QueueIn> = (0..n as u64).map(|k| row(next + k, &template)).collect();
        next += n as u64;
        queued.extend(fresh.iter().cloned());
        fresh
    };
    for _ in 0..BACKLOG / BATCH {
        let fresh = add(BATCH, &mut queued);
        enqueue(&mut conn, fresh);
    }
    let preload = rows.div_ceil(BATCH as u64) as usize;
    let (mut enq_ms, mut commit_ms, mut restart_ms) = (Vec::new(), Vec::new(), Vec::new());
    // The hub runs a due RESTART as a writer job between two transactions.
    let mut restart = |conn: &Connection, measured: bool| {
        if task {
            hub_store::forced_restart(conn, &watch, hub_store::WAL_POLICY).unwrap();
        }
        if task && hub_store::restart_due(&watch, hub_store::WAL_POLICY) {
            let t = Instant::now();
            hub_store::restart_wal(conn, &watch).unwrap();
            if measured {
                restart_ms.push(ms(t.elapsed()));
            }
        }
    };
    let started = Instant::now();
    let mut before = io();
    for round in 0..preload + MEASURED_ROUNDS {
        if round == preload {
            before = io();
        }
        let measured = round >= preload;
        for _ in 0..BATCH / GROUP {
            let fresh = add(GROUP, &mut queued);
            restart(&conn, measured);
            let t = Instant::now();
            enqueue(&mut conn, fresh);
            if measured {
                enq_ms.push(ms(t.elapsed()));
            }
        }
        let batch: Vec<QueueIn> = queued.drain(..BATCH).collect();
        restart(&conn, measured);
        let t = Instant::now();
        commit(&mut conn, round as u32, &batch, &sums);
        if measured {
            commit_ms.push(ms(t.elapsed()));
        }
        if round % 100 == 99 {
            eprintln!(
                "{} ballots logged, {:?}",
                (round + 1) * BATCH,
                started.elapsed()
            );
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(t) = checkpointer {
        t.join().unwrap();
    }
    let after = io();
    let ballots = (MEASURED_ROUNDS * BATCH) as u64;
    let (wchar, written) = (
        (after.0 - before.0) / ballots,
        (after.1 - before.1) / ballots,
    );
    // One round alone, no checkpoint in it: the WAL of its enqueues, then of its commit, then
    // what one checkpoint of both writes (the floor any checkpoint policy can reach).
    conn.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
    let truncate = |c: &Connection| {
        c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap()
    };
    truncate(&conn);
    let at_round = io();
    for _ in 0..BATCH / GROUP {
        let fresh = add(GROUP, &mut queued);
        enqueue(&mut conn, fresh);
    }
    let enqueue_wal = wal_len(&path);
    let batch: Vec<QueueIn> = queued.drain(..BATCH).collect();
    let round = (preload + MEASURED_ROUNDS) as u32;
    let mid = io();
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    let enqueue_ckpt = io().1 - mid.1;
    commit(&mut conn, round, &batch, &sums);
    let commit_wal = wal_len(&path);
    let before_ckpt = io();
    truncate(&conn);
    let commit_ckpt = io().1 - before_ckpt.1;
    let probe = (io().1 - at_round.1) / BATCH as u64;
    let logged: i64 = conn
        .query_row("SELECT count(*) FROM log_packages", [], |r| r.get(0))
        .unwrap();
    let db_len = std::fs::metadata(&path).unwrap().len();
    let page: i64 = conn
        .query_row("PRAGMA page_size", [], |r| r.get(0))
        .unwrap();
    let ckpt: i64 = conn
        .query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0))
        .unwrap();
    let line = format!(
        "rows {logged} | page {page} | bytes/ballot write() {wchar} storage {written} | \
         enqueue({GROUP}) ms p50 {:.1} p95 {:.1} p99 {:.1} max {:.1} | \
         commit({BATCH}) ms p50 {:.0} p95 {:.0} p99 {:.0} max {:.0} | commit WAL {commit_wal} | \
         one round per ballot: enqueue WAL {} ckpt {} commit WAL {} ckpt {} written {probe} | \
         db {db_len} | {:?}",
        pct(&mut enq_ms, 50),
        pct(&mut enq_ms, 95),
        pct(&mut enq_ms, 99),
        pct(&mut enq_ms, 100),
        pct(&mut commit_ms, 50),
        pct(&mut commit_ms, 95),
        pct(&mut commit_ms, 99),
        pct(&mut commit_ms, 100),
        enqueue_wal / BATCH as u64,
        enqueue_ckpt / BATCH as u64,
        commit_wal / BATCH as u64,
        commit_ckpt / BATCH as u64,
        started.elapsed(),
    );
    let line = format!(
        "{line} | checkpoints {} | cache {cache} KiB | task {} restart {} (max {:.0} ms) forced {}",
        if task { "task" } else { "auto" },
        watch.passive.load(std::sync::atomic::Ordering::Relaxed),
        watch.restarts.load(std::sync::atomic::Ordering::Relaxed),
        pct(&mut restart_ms, 100),
        watch.forced.load(std::sync::atomic::Ordering::Relaxed)
    );
    eprintln!("{line} | probe autocheckpoint {ckpt}");
    if let Ok(report) = std::env::var("STORE_ONCE_COST_REPORT") {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(report)
            .unwrap();
        writeln!(f, "{line}").unwrap();
    }
    assert!(
        written <= MAX_BYTES_PER_BALLOT,
        "{written} bytes written per ballot, bound {MAX_BYTES_PER_BALLOT}"
    );
    let bound = if rows <= 100_000 {
        MAX_COMMIT_WAL_1E5
    } else {
        MAX_COMMIT_WAL_1E6
    };
    assert!(
        commit_wal <= bound,
        "{commit_wal} bytes of WAL for one 512-batch commit, bound {bound}"
    );
}

/// Per-file body store cost (plan M1): bodies arrive at `BODY_RATE`/s, handler threads write and
/// fsync them under `tmp/`, one writer renames each group into `bodies/` and commits its rows.
const BODY_LEN: usize = 660_000;
const BODY_RATE: u64 = 300;
const BODY_HANDLERS: usize = 8;
/// Readers fetch each committed body this many times, as the wardens will.
const BODY_READERS: usize = 8;
const BODY_READS: usize = 5;
const BODY_GROUP: usize = 1_024;
const BODY_WAIT: Duration = Duration::from_millis(5);

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn fill_random(buf: &mut [u8], state: &mut u64) {
    for c in buf.chunks_mut(8) {
        let r = xorshift(state).to_le_bytes();
        c.copy_from_slice(&r[..c.len()]);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn fsync_dir(p: &std::path::Path) {
    std::fs::File::open(p).unwrap().sync_all().unwrap();
}

struct Written {
    arrival: Instant,
    start: Instant,
    tmp: PathBuf,
    hash: [u8; 32],
}

fn body_dir() -> PathBuf {
    PathBuf::from(
        std::env::var("WARDENS_COST_DIR")
            .expect("WARDENS_COST_DIR: a directory on the disk under test"),
    )
}

#[test]
#[ignore = "about 20 GB of writes for 100 s at 300/s: run in release on the target disk"]
fn body_files_cost() {
    use std::sync::mpsc;
    use std::sync::{Mutex, atomic::AtomicU64, atomic::Ordering};
    let secs: u64 = env_or("BODY_COST_SECS", 100);
    let root = body_dir().join("cost");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    std::fs::create_dir_all(root.join("bodies")).unwrap();
    let mut db = Connection::open(root.join("meta.db")).unwrap();
    db.pragma_update(None, "journal_mode", "WAL").unwrap();
    db.pragma_update(None, "synchronous", "FULL").unwrap();
    db.execute_batch(
        "CREATE TABLE bodies (election_id BLOB NOT NULL, pkg_digest BLOB NOT NULL, len INTEGER NOT NULL,
         PRIMARY KEY (election_id, pkg_digest)) STRICT, WITHOUT ROWID;",
    )
    .unwrap();

    let total = BODY_RATE * secs;
    let (job_tx, job_rx) = mpsc::channel::<Instant>();
    let job_rx = Arc::new(Mutex::new(job_rx));
    let (done_tx, done_rx) = mpsc::channel::<Written>();
    let seed = Arc::new(AtomicU64::new(0x9e37_79b9_7f4a_7c15));
    let handlers: Vec<_> = (0..BODY_HANDLERS)
        .map(|_| {
            let (rx, tx, seed, tmp_dir) = (
                job_rx.clone(),
                done_tx.clone(),
                seed.clone(),
                root.join("tmp"),
            );
            std::thread::spawn(move || {
                use std::io::Write;
                let mut st = seed.fetch_add(0x1234_5678_9abc_def1, Ordering::Relaxed) | 1;
                let mut buf = vec![0u8; BODY_LEN];
                loop {
                    let Ok(arrival) = rx.lock().unwrap().recv() else {
                        break;
                    };
                    let start = Instant::now();
                    fill_random(&mut buf, &mut st);
                    let hash = pkg_digest(&buf);
                    let mut rnd = [0u8; 16];
                    fill_random(&mut rnd, &mut st);
                    let tmp = tmp_dir.join(hex(&rnd));
                    let mut f = std::fs::File::create(&tmp).unwrap();
                    f.write_all(&buf).unwrap();
                    f.sync_all().unwrap();
                    tx.send(Written {
                        arrival,
                        start,
                        tmp,
                        hash,
                    })
                    .unwrap();
                }
            })
        })
        .collect();
    drop(done_tx);
    let (read_tx, read_rx) = mpsc::channel::<PathBuf>();
    let read_rx = Arc::new(Mutex::new(read_rx));
    let readers: Vec<_> = (0..BODY_READERS)
        .map(|_| {
            let rx = read_rx.clone();
            std::thread::spawn(move || {
                let mut buf = Vec::with_capacity(BODY_LEN);
                while let Ok(path) = rx.lock().unwrap().recv() {
                    buf.clear();
                    std::io::Read::read_to_end(&mut std::fs::File::open(path).unwrap(), &mut buf)
                        .unwrap();
                }
            })
        })
        .collect();

    let pacer = std::thread::spawn(move || {
        let t0 = Instant::now();
        for i in 0..total {
            let due = t0 + Duration::from_secs_f64(i as f64 / BODY_RATE as f64);
            if let Some(d) = due.checked_duration_since(Instant::now()) {
                std::thread::sleep(d);
            }
            job_tx.send(due).unwrap();
        }
    });

    let (mut from_start, mut from_arrival, mut holds) = (Vec::new(), Vec::new(), Vec::new());
    let mut sizes = Vec::new();
    let t0 = Instant::now();
    let mut seen = 0u64;
    while seen < total {
        let Ok(first) = done_rx.recv() else { break };
        let mut group = vec![first];
        let deadline = Instant::now() + BODY_WAIT;
        while group.len() < BODY_GROUP {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            match done_rx.recv_timeout(left) {
                Ok(w) => group.push(w),
                Err(_) => break,
            }
        }
        let hold = Instant::now();
        let mut dirs = std::collections::BTreeSet::new();
        for w in &group {
            let dir = root.join("bodies").join(hex(&EID)).join(hex(&w.hash[..1]));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::rename(&w.tmp, dir.join(hex(&w.hash))).unwrap();
            dirs.insert(dir);
        }
        let finals: Vec<PathBuf> = group
            .iter()
            .map(|w| {
                root.join("bodies")
                    .join(hex(&EID))
                    .join(hex(&w.hash[..1]))
                    .join(hex(&w.hash))
            })
            .collect();
        for d in &dirs {
            fsync_dir(d);
        }
        let tx = db.transaction().unwrap();
        {
            let mut ins = tx
                .prepare_cached("INSERT OR IGNORE INTO bodies VALUES (?1, ?2, ?3)")
                .unwrap();
            for w in &group {
                ins.execute(params![&EID[..], &w.hash[..], BODY_LEN as i64])
                    .unwrap();
            }
        }
        tx.commit().unwrap();
        let end = Instant::now();
        holds.push(ms(end - hold));
        sizes.push(group.len() as f64);
        for w in &group {
            from_start.push(ms(end - w.start));
            from_arrival.push(ms(end - w.arrival));
        }
        for p in finals {
            for _ in 0..BODY_READS {
                read_tx.send(p.clone()).unwrap();
            }
        }
        seen += group.len() as u64;
    }
    drop(read_tx);
    for r in readers {
        r.join().unwrap();
    }
    let elapsed = t0.elapsed().as_secs_f64();
    pacer.join().unwrap();
    for h in handlers {
        h.join().unwrap();
    }
    println!(
        "body_files_cost ({BODY_READERS} readers, {BODY_READS} reads a body): {seen} bodies of {BODY_LEN} B in {elapsed:.1} s ({:.1}/s), {} groups, mean group {:.1}, max {}",
        seen as f64 / elapsed,
        sizes.len(),
        sizes.iter().sum::<f64>() / sizes.len() as f64,
        sizes.iter().cloned().fold(0.0, f64::max)
    );
    println!("{:<34} {:>9} {:>9} {:>9}", "ms", "p50", "p99", "max");
    for (name, v) in [
        ("202 latency (tmp write start)", &mut from_start),
        ("202 latency (from arrival)", &mut from_arrival),
        ("writer hold (rename..commit)", &mut holds),
    ] {
        let max = v.iter().cloned().fold(0.0, f64::max);
        println!(
            "{name:<34} {:>9.1} {:>9.1} {:>9.1}",
            pct(v, 50),
            pct(v, 99),
            max
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
#[ignore = "creates 10^6 sparse files under WARDENS_COST_DIR: run by hand and delete them"]
fn body_files_restart_scan() {
    const FILES: usize = 1_000_000;
    let root = body_dir().join("scan");
    let _ = std::fs::remove_dir_all(&root);
    let mut paths = Vec::with_capacity(FILES);
    for p in 0..256 {
        std::fs::create_dir_all(root.join(hex(&[p as u8]))).unwrap();
    }
    let mut st = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..FILES {
        let hash = xorshift(&mut st).to_le_bytes();
        let hash = [hash, hash, hash, hash].concat();
        let path = root.join(hex(&hash[..1])).join(hex(&hash));
        if let Ok(f) = std::fs::File::create_new(&path) {
            f.set_len(BODY_LEN as u64).unwrap();
            paths.push(path);
        }
    }
    let t = Instant::now();
    let mut bytes = 0u64;
    for p in &paths {
        bytes += std::fs::metadata(p).unwrap().len();
    }
    let stat = t.elapsed();
    let t = Instant::now();
    let mut listed = 0usize;
    for d in std::fs::read_dir(&root).unwrap() {
        listed += std::fs::read_dir(d.unwrap().path()).unwrap().count();
    }
    let list = t.elapsed();
    println!(
        "body_files_restart_scan: {} files, stat of a path list {:.2} s ({bytes} B), tree listing {:.2} s ({listed} entries)",
        paths.len(),
        stat.as_secs_f64(),
        list.as_secs_f64()
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// One request's enqueue group: 175 rows (SPEC.md "Ingest queue"), each body with a proof.
const HOLD_ROWS: u64 = 175;
const HOLD_PROOF_LEN: usize = 370_000;
const HOLD_JOBS: u64 = 40;

/// The p50 hold, in ms, of [`HOLD_JOBS`] enqueue groups (limiter on) while `stagers` threads
/// stage bodies as requests do.
fn hold_under_staging(name: &str, stagers: usize) -> f64 {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("writer-hold-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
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
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    let mut template = vec![0u8; PACKAGE_LEN];
    template[0] = 8;
    let proved = |i: u64| {
        let mut r = row(i, &template);
        r.envelope.validity_proof = Some(vec![i as u8; HOLD_PROOF_LEN]);
        r
    };
    let limits = QueueLimits {
        voter_burst: 10,
        voter_refill_ms: 60_000,
        ..LIMITS
    };
    let stop = AtomicBool::new(false);
    let mut held = Vec::new();
    std::thread::scope(|s| {
        for t in 0..stagers as u64 {
            let (files, stop, proved) = (&files, &stop, &proved);
            s.spawn(move || {
                let mut i = (t + 1) << 32;
                while !stop.load(Ordering::Relaxed) {
                    let staged = files.stage_envelope(&EID, &proved(i).envelope).unwrap();
                    std::fs::remove_file(&staged.tmp).unwrap();
                    i += 1;
                }
            });
        }
        for j in 0..HOLD_JOBS {
            let job = EnqueueJob {
                eid: EID,
                start: 0,
                end: u64::MAX,
                voter_cap: u32::MAX,
                max_rejected: Some(3),
                close_cap: None,
                rows: (j * HOLD_ROWS..(j + 1) * HOLD_ROWS).map(proved).collect(),
            };
            let staged = hub_store::stage_job(&files, &job).unwrap();
            let t = Instant::now();
            let out = hub_store::enqueue_group(
                &mut conn,
                &files,
                &[job],
                vec![staged],
                1_000_000,
                limits,
            );
            held.push(ms(t.elapsed()));
            assert!(matches!(out[..], [Ok(Enqueued::Done(_))]), "{out:?}");
        }
        stop.store(true, Ordering::Relaxed);
    });
    let _ = std::fs::remove_dir_all(&dir);
    let p50 = pct(&mut held, 50);
    println!(
        "writer hold, {stagers} stagers: p50 {p50:.0} ms, p90 {:.0} ms",
        pct(&mut held, 90)
    );
    p50
}

/// The enqueue group's hold while requests stage bodies beside it at the hub's staging limit:
/// the writer's directory fsyncs share device flushes instead of each queueing behind the
/// stagers' writes. Ignored: about 2 GB of writes; run it in release on the disk under test.
#[test]
#[ignore = "about 2 GB of writes: run in release, by hand"]
fn enqueue_hold_beside_staging() {
    let alone = hold_under_staging("alone", 0);
    let beside = hold_under_staging("beside", hub_store::STAGE_SLOTS);
    assert!(
        beside <= 5.0 * alone.max(10.0),
        "hold {beside:.0} ms beside staging, {alone:.0} ms alone"
    );
}
