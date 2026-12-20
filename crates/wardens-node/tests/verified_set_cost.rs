//! What the warden's record commits cost (plan M2): package bodies and `validated` rows
//! committed in groups, with one 4 MB custody transaction a second interleaved. Ignored: run
//! in release on the target disk (`WARDENS_COST_DIR`).
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rusqlite::{Connection, params};

const RATE: u64 = 300;
const CUSTODY_LEN: usize = 4_000_000;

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

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn random(len: usize, st: &mut u64) -> Vec<u8> {
    let mut v = vec![0u8; len];
    for c in v.chunks_mut(8) {
        let r = xorshift(st).to_le_bytes();
        c.copy_from_slice(&r[..c.len()]);
    }
    v
}

struct Outcome {
    rate: f64,
    commit_p50: f64,
    commit_p99: f64,
    custody_p99: f64,
    ingest_p99: f64,
}

/// Bodies arrive at `RATE`/s for `secs`; a group commits when it holds `bodies` or the oldest
/// waited `wait`. The single connection serves the custody write when its second is due.
fn run(
    dir: &std::path::Path,
    body_len: usize,
    bodies: usize,
    wait: Duration,
    secs: u64,
) -> Outcome {
    let path = dir.join("record.db");
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{ext}", path.display()));
    }
    let db = std::sync::Mutex::new(Connection::open(&path).unwrap());
    let conn = db.lock().unwrap();
    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    conn.pragma_update(None, "synchronous", "FULL").unwrap();
    conn.execute_batch(
        "CREATE TABLE package_bodies (id INTEGER PRIMARY KEY, election_id BLOB NOT NULL,
            pkg_digest BLOB NOT NULL CHECK (length(pkg_digest) = 32), bytes BLOB NOT NULL,
            UNIQUE (election_id, pkg_digest)) STRICT;
         CREATE TABLE validated (election_id BLOB NOT NULL, pkg_digest BLOB NOT NULL,
            voter_id BLOB NOT NULL, cast_at INTEGER NOT NULL, seq INTEGER NOT NULL,
            PRIMARY KEY (election_id, pkg_digest)) STRICT, WITHOUT ROWID;
         CREATE INDEX validated_by_voter ON validated(election_id, voter_id, seq);
         CREATE TABLE custody (id INTEGER PRIMARY KEY, bytes BLOB NOT NULL) STRICT;",
    )
    .unwrap();
    drop(conn);
    let mut st = 0x9e37_79b9_7f4a_7c15u64;
    let body = random(body_len, &mut st);
    let custody = random(CUSTODY_LEN, &mut st);
    let eid = [0x5au8; 32];
    let total = RATE * secs;
    let t0 = Instant::now();
    let due = |i: u64| t0 + Duration::from_secs_f64(i as f64 / RATE as f64);
    let (mut commits, mut ingest) = (Vec::new(), Vec::new());
    let mut done_at = 0.0;
    let stop = std::sync::atomic::AtomicBool::new(false);
    let custodies = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut k = 1u64;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let at = t0 + Duration::from_secs(k);
                if let Some(d) = at.checked_duration_since(Instant::now()) {
                    std::thread::sleep(d);
                }
                let mut c = db.lock().unwrap();
                let tx = c.transaction().unwrap();
                tx.execute("INSERT INTO custody (bytes) VALUES (?1)", params![&custody])
                    .unwrap();
                tx.commit().unwrap();
                custodies.lock().unwrap().push(ms(at.elapsed()));
                k += 1;
            }
        });
        let mut i = 0u64;
        while i < total {
            // Wait for the first body of the group, then collect by arrival schedule.
            let first = due(i);
            if let Some(d) = first.checked_duration_since(Instant::now()) {
                std::thread::sleep(d);
            }
            let close = first + wait;
            let mut group = vec![i];
            i += 1;
            while group.len() < bodies && i < total && due(i) <= close {
                if let Some(d) = due(i).checked_duration_since(Instant::now()) {
                    std::thread::sleep(d);
                }
                group.push(i);
                i += 1;
            }
            if group.len() < bodies {
                if let Some(d) = close.checked_duration_since(Instant::now()) {
                    std::thread::sleep(d);
                }
            }
            let mut c = db.lock().unwrap();
            let start = Instant::now();
            let tx = c.transaction().unwrap();
            {
                let mut b = tx
                .prepare_cached(
                    "INSERT INTO package_bodies (election_id, pkg_digest, bytes) VALUES (?1, ?2, ?3)",
                )
                .unwrap();
                let mut v = tx
                    .prepare_cached("INSERT INTO validated VALUES (?1, ?2, ?3, ?4, ?5)")
                    .unwrap();
                for &n in &group {
                    let mut digest = [0u8; 32];
                    digest[..8].copy_from_slice(&n.to_le_bytes());
                    digest[8..16].copy_from_slice(&xorshift(&mut st).to_le_bytes());
                    let mut voter = digest;
                    voter[31] ^= 1;
                    b.execute(params![&eid[..], &digest[..], &body]).unwrap();
                    v.execute(params![
                        &eid[..],
                        &digest[..],
                        &voter[..],
                        1_000i64,
                        n as i64
                    ])
                    .unwrap();
                }
            }
            tx.commit().unwrap();
            let end = Instant::now();
            commits.push(ms(end - start));
            for &n in &group {
                ingest.push(ms(end.saturating_duration_since(due(n))));
            }
            drop(c);
        }
        done_at = t0.elapsed().as_secs_f64();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    let elapsed = done_at;
    Outcome {
        rate: total as f64 / elapsed,
        commit_p50: pct(&mut commits, 50),
        commit_p99: pct(&mut commits, 99),
        custody_p99: pct(&mut custodies.lock().unwrap(), 99),
        ingest_p99: pct(&mut ingest, 99),
    }
}

#[test]
#[ignore = "minutes and several GB of disk: run in release, by hand"]
fn record_group_cost() {
    let dir = PathBuf::from(
        std::env::var("WARDENS_COST_DIR")
            .expect("WARDENS_COST_DIR: a directory on the disk under test"),
    )
    .join("record-cost");
    std::fs::create_dir_all(&dir).unwrap();
    let secs: u64 = std::env::var("VERIFIED_SET_COST_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);
    println!(
        "{:>6} {:>7} {:>6} {:>9} {:>10} {:>10} {:>12} {:>11}",
        "nu", "bodies", "wait", "rate/s", "commit p50", "commit p99", "custody p99", "arrive p99"
    );
    for (nu, body_len) in [(5, 57_000), (16, 172_000)] {
        for bodies in [16, 32, 64, 128] {
            for wait_ms in [25, 50, 100] {
                let o = run(&dir, body_len, bodies, Duration::from_millis(wait_ms), secs);
                println!(
                    "{nu:>6} {bodies:>7} {wait_ms:>4}ms {:>9.1} {:>8.1}ms {:>8.1}ms {:>10.1}ms {:>9.1}ms",
                    o.rate, o.commit_p50, o.commit_p99, o.custody_p99, o.ingest_p99
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
