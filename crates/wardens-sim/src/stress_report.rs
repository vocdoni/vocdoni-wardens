//! Markdown and JSON report of a `stress` run, plus the summary of the process logs.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use serde_json::{Value, json};

use crate::metrics::{DbSize, percentile};
use crate::procstat::Point;
use crate::stress::{ElectionStats, StressRun};

/// WARN/ERROR lines of one log file, grouped by message.
#[derive(Clone, Debug, Default)]
pub struct LogSummary {
    pub file: String,
    pub levels: BTreeMap<String, u64>,
    /// `(level, message) -> (count, first line)`.
    pub messages: BTreeMap<(String, String), (u64, String)>,
    pub panics: u64,
}

const LEVELS: [&str; 5] = ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"];

/// Level and message of one `tracing_subscriber::fmt` line, fields (`key=value`) dropped.
fn parse_line(line: &str) -> Option<(String, String)> {
    let mut words = line.split_whitespace();
    let mut level = None;
    for w in words.by_ref().take(3) {
        if LEVELS.contains(&w) {
            level = Some(w.to_string());
            break;
        }
    }
    let level = level?;
    let rest: Vec<&str> = words.collect();
    // The target ends with ':'; the message follows it.
    let start = rest
        .iter()
        .position(|w| w.ends_with(':'))
        .map_or(0, |i| i + 1);
    let msg: Vec<&str> = rest
        .iter()
        .skip(start)
        .take_while(|w| {
            !w.split_once('=').is_some_and(|(k, _)| {
                !k.is_empty()
                    && k.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            })
        })
        .copied()
        .collect();
    Some((level, msg.join(" ")))
}

/// Summarizes every `*.log` file directly in `dir`.
pub fn summarize_logs(dir: &Path) -> Vec<LogSummary> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut files: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "log"))
        .collect();
    files.sort();
    for path in files {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut s = LogSummary {
            file: path
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_default(),
            ..LogSummary::default()
        };
        for line in text.lines() {
            if line.contains("panicked at") {
                s.panics += 1;
            }
            let Some((level, msg)) = parse_line(line) else {
                continue;
            };
            *s.levels.entry(level.clone()).or_default() += 1;
            if level == "WARN" || level == "ERROR" {
                let e = s
                    .messages
                    .entry((level, msg))
                    .or_insert_with(|| (0, line.chars().take(400).collect()));
                e.0 += 1;
            }
        }
        if !s.levels.is_empty() || s.panics > 0 {
            out.push(s);
        }
    }
    out
}

/// Per-process aggregate of the `/proc` samples.
#[derive(Clone, Debug, Default)]
pub struct ProcSummary {
    pub name: String,
    pub pids: usize,
    pub cpu_secs: f64,
    pub avg_cpu_submit: f64,
    pub peak_cpu: f64,
    pub peak_top_thread: f64,
    pub peak_top_thread_name: String,
    pub max_busy_threads: usize,
    pub max_d_threads: usize,
    pub avg_d_threads_submit: f64,
    pub peak_rss_kb: u64,
    pub max_fds: usize,
    pub max_threads: usize,
    pub write_bytes: u64,
    pub read_bytes: u64,
}

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() {
        0.0
    } else {
        v.iter().sum::<f64>() / v.len() as f64
    }
}

pub fn proc_summaries(points: &[Point], submit: (f64, f64)) -> Vec<ProcSummary> {
    let names: BTreeSet<&str> = points.iter().map(|p| p.name.as_str()).collect();
    let mut out = Vec::new();
    for name in names {
        let ps: Vec<&Point> = points.iter().filter(|p| p.name == name).collect();
        let pids: BTreeSet<u32> = ps.iter().map(|p| p.pid).collect();
        let mut s = ProcSummary {
            name: name.to_string(),
            pids: pids.len(),
            ..ProcSummary::default()
        };
        for pid in &pids {
            let mine: Vec<&&Point> = ps.iter().filter(|p| p.pid == *pid).collect();
            s.cpu_secs += mine.iter().map(|p| p.cpu_secs).fold(0.0, f64::max);
            s.write_bytes += mine.iter().map(|p| p.write_bytes).max().unwrap_or(0);
            s.read_bytes += mine.iter().map(|p| p.read_bytes).max().unwrap_or(0);
        }
        let in_submit: Vec<&&Point> = ps
            .iter()
            .filter(|p| p.t >= submit.0 && p.t <= submit.1)
            .collect();
        s.avg_cpu_submit = mean(&in_submit.iter().map(|p| p.cpu_pct).collect::<Vec<_>>());
        s.avg_d_threads_submit = mean(
            &in_submit
                .iter()
                .map(|p| p.d_threads as f64)
                .collect::<Vec<_>>(),
        );
        for p in &ps {
            s.peak_cpu = s.peak_cpu.max(p.cpu_pct);
            if p.top_thread_pct > s.peak_top_thread {
                s.peak_top_thread = p.top_thread_pct;
                s.peak_top_thread_name = p.top_thread.clone();
            }
            s.max_busy_threads = s.max_busy_threads.max(p.busy_threads);
            s.max_d_threads = s.max_d_threads.max(p.d_threads);
            s.peak_rss_kb = s.peak_rss_kb.max(p.hwm_kb);
            s.max_fds = s.max_fds.max(p.fds);
            s.max_threads = s.max_threads.max(p.threads);
        }
        out.push(s);
    }
    out
}

fn batches(run: &StressRun) -> impl Iterator<Item = &crate::stress::BatchRecord> {
    run.elections
        .iter()
        .flat_map(|e| e.batches.iter())
        .filter(|b| b.ok)
}

fn committed_ballots(e: &ElectionStats) -> usize {
    e.batches.iter().filter(|b| b.ok).map(|b| b.size).sum()
}

fn pcts(v: &[f64]) -> (f64, f64, f64) {
    (
        percentile(v, 50.0),
        percentile(v, 95.0),
        percentile(v, 99.0),
    )
}

fn mib(b: u64) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

/// Aggregate throughput: committed ballots over the submission phase.
pub fn throughput(run: &StressRun) -> f64 {
    let secs = run.submit_phase.1 - run.submit_phase.0;
    let n: usize = run.elections.iter().map(committed_ballots).sum();
    if secs > 0.0 { n as f64 / secs } else { 0.0 }
}

fn errors_total(run: &StressRun) -> BTreeMap<String, u64> {
    let mut m = BTreeMap::new();
    for e in &run.elections {
        for (k, v) in &e.errors {
            *m.entry(k.clone()).or_default() += v;
        }
    }
    m
}

/// One line per election plus the totals, for the console.
pub fn summary(run: &StressRun) -> String {
    let ok = run.elections.iter().filter(|e| e.ok).count();
    let attempt: Vec<f64> = batches(run).map(|b| b.attempt_ms).collect();
    let (p50, p95, p99) = pcts(&attempt);
    let mut s = format!(
        "{}: {}/{} elections OK, {:.0} ballots/s aggregate over {:.1} s, batch latency p50 {:.0} p95 {:.0} p99 {:.0} ms, errors {:?}",
        if run.args.label.is_empty() {
            "stress"
        } else {
            &run.args.label
        },
        ok,
        run.elections.len(),
        throughput(run),
        run.submit_phase.1 - run.submit_phase.0,
        p50,
        p95,
        p99,
        errors_total(run)
    );
    if let Some(e) = &run.error {
        let _ = write!(s, "\nrun error: {e}");
    }
    s
}

fn db_table(out: &mut String, sizes: &[DbSize]) {
    let _ = writeln!(
        out,
        "| component | .db MiB | -wal MiB | secrets/ KiB |\n|---|---|---|---|"
    );
    for d in sizes {
        let _ = writeln!(
            out,
            "| {} | {:.1} | {:.1} | {:.1} |",
            d.name,
            mib(d.db),
            mib(d.wal),
            d.secrets as f64 / 1024.0
        );
    }
}

pub fn render(run: &StressRun) -> String {
    let a = &run.args;
    let mut s = String::new();
    let ok = run.elections.iter().filter(|e| e.ok).count();
    let _ = writeln!(
        s,
        "# Stress run{}: N={} wardens, K={} elections, nu={} theta={} q={}, {} voters each\n",
        if a.label.is_empty() {
            String::new()
        } else {
            format!(" {}", a.label)
        },
        a.wardens,
        a.elections,
        a.nu,
        a.theta,
        a.q,
        a.voters
    );
    let _ = writeln!(s, "Date: {}  \nGit commit: {}\n", run.date, run.commit);
    let _ = writeln!(
        s,
        "Result: {} ({ok}/{} elections finished with the expected tally and passed verify_election)\n",
        if ok == run.elections.len() && run.error.is_none() {
            "ALL OK"
        } else {
            "FAILURES"
        },
        run.elections.len()
    );
    if let Some(e) = &run.error {
        let _ = writeln!(s, "Run error: `{e}`\n");
    }
    let _ = writeln!(s, "## Parameters\n");
    let _ = writeln!(s, "| parameter | value |\n|---|---|");
    let _ = writeln!(
        s,
        "| ballot layout / fields / max value | {} / {} / {} |",
        a.ballot,
        a.nf(),
        a.max_value()
    );
    let _ = writeln!(s, "| revote fraction | {} |", a.revote);
    let _ = writeln!(
        s,
        "| batch size / submitters per election | {} / {} |",
        a.batch, a.submitters
    );
    let _ = writeln!(s, "| committee stride | {} |", a.committee_stride);
    let _ = writeln!(s, "| hub ack timeout | {} s |", a.ack_timeout_secs);
    let _ = writeln!(s, "| extra hub flags | `{}` |", a.hub_args.join(" "));
    let _ = writeln!(s, "| faults | `{}` |", a.faults.join(" "));
    let _ = writeln!(
        s,
        "| retry backoff / max attempts | {} |",
        if a.sdk_retry {
            "stock SDK `RetryPolicy::default()` per call".to_string()
        } else {
            format!("{} ms / {}", a.retry_backoff_ms, a.max_attempts)
        }
    );
    let m = &run.machine;
    let _ = writeln!(
        s,
        "| machine | {} ({} threads), load {} -> {} |",
        m.cpu_model, m.cores, m.loadavg_start, m.loadavg_end
    );

    let _ = writeln!(s, "\n## Phases\n");
    let _ = writeln!(s, "| phase | start s | duration s |\n|---|---|---|");
    for (name, (b, e)) in [
        ("key ceremonies", run.ceremony_phase),
        ("ballot building (load generator)", run.build_phase),
        ("submission", run.submit_phase),
        ("close to terminal", run.close_phase),
    ] {
        let _ = writeln!(s, "| {name} | {b:.1} | {:.1} |", e - b);
    }
    let proofs: Vec<f64> = run.proof_bytes.iter().map(|&b| b as f64).collect();
    let _ = writeln!(
        s,
        "\nBallot build (package, proof, signature): p50 {:.0} ms, p95 {:.0} ms; proof p50 {:.0} bytes, max {:.0} bytes ({} ballots, {} build threads).",
        percentile(&run.build_ms, 50.0),
        percentile(&run.build_ms, 95.0),
        percentile(&proofs, 50.0),
        percentile(&proofs, 100.0),
        run.build_ms.len(),
        crate::build_threads(a.build_threads)
    );
    let attempt: Vec<f64> = batches(run).map(|b| b.attempt_ms).collect();
    let total: Vec<f64> = batches(run).map(|b| b.total_ms).collect();
    let (a50, a95, a99) = pcts(&attempt);
    let (t50, t95, t99) = pcts(&total);
    let committed: usize = run.elections.iter().map(committed_ballots).sum();
    let _ = writeln!(s, "\n## Totals\n");
    let _ = writeln!(
        s,
        "- committed ballots: {committed} in {} batches",
        attempt.len()
    );
    let _ = writeln!(
        s,
        "- aggregate throughput: **{:.0} ballots/s** over the submission phase",
        throughput(run)
    );
    let _ = writeln!(
        s,
        "- batch latency, successful attempt (submit -> verified certificate): p50 {a50:.0} ms, p95 {a95:.0} ms, p99 {a99:.0} ms"
    );
    let _ = writeln!(
        s,
        "- batch latency, first attempt -> certificate (retries and backoff included): p50 {t50:.0} ms, p95 {t95:.0} ms, p99 {t99:.0} ms"
    );
    let _ = writeln!(
        s,
        "- errors by kind (all elections): {:?}",
        errors_total(run)
    );
    let _ = writeln!(
        s,
        "- client-observed HTTP statuses (POST create/batch/close only): {:?}",
        run.statuses
    );

    let _ = writeln!(s, "\n## Elections\n");
    let _ = writeln!(
        s,
        "| # | committee | ceremony s | ballots | submit s | ballots/s | attempt p50/p95/p99 ms | total p50/p95/p99 ms | retries | errors | close->terminal s | state | tally | verify |"
    );
    let _ = writeln!(
        s,
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"
    );
    for e in &run.elections {
        let at: Vec<f64> = e
            .batches
            .iter()
            .filter(|b| b.ok)
            .map(|b| b.attempt_ms)
            .collect();
        let tt: Vec<f64> = e
            .batches
            .iter()
            .filter(|b| b.ok)
            .map(|b| b.total_ms)
            .collect();
        let (x50, x95, x99) = pcts(&at);
        let (y50, y95, y99) = pcts(&tt);
        let dur = e.submit_end - e.submit_start;
        let n = committed_ballots(e);
        let retries: u32 = e.batches.iter().map(|b| b.attempts.saturating_sub(1)).sum();
        let _ = writeln!(
            s,
            "| {} | {:?} | {:.1} | {}/{} | {:.1} | {:.0} | {x50:.0}/{x95:.0}/{x99:.0} | {y50:.0}/{y95:.0}/{y99:.0} | {retries} | {:?} | {:.1} | {} | {} | {} |",
            e.idx,
            e.committee,
            e.ceremony_secs,
            n,
            e.ballots,
            dur,
            if dur > 0.0 { n as f64 / dur } else { 0.0 },
            e.errors,
            e.close_secs,
            e.state,
            if e.hub_tally == e.expected {
                "ok"
            } else {
                "MISMATCH"
            },
            if e.verified { "ok" } else { "FAILED" },
        );
    }
    for e in run.elections.iter().filter(|e| !e.ok) {
        let _ = writeln!(
            s,
            "\n- election {} failed: {}; verify: {}; expected {:?}, hub {:?}",
            e.idx,
            e.failure.as_deref().unwrap_or("-"),
            e.verify_detail,
            e.expected,
            e.hub_tally
        );
    }

    let procs = proc_summaries(&run.points, run.submit_phase);
    let _ = writeln!(s, "\n## Processes\n");
    let _ = writeln!(
        s,
        "CPU % is of one core. `D` threads are in uninterruptible sleep (disk IO, usually fsync) at a sample.\n"
    );
    let _ = writeln!(
        s,
        "| process | pids | CPU s | avg CPU % (submit) | peak CPU % | peak thread % | max busy threads | max / avg D threads | peak RSS MiB | max fds | max threads | written MiB |"
    );
    let _ = writeln!(s, "|---|---|---|---|---|---|---|---|---|---|---|---|");
    for p in &procs {
        let _ = writeln!(
            s,
            "| {} | {} | {:.1} | {:.0} | {:.0} | {:.0} ({}) | {} | {} / {:.2} | {:.0} | {} | {} | {:.0} | {:.0} |",
            p.name,
            p.pids,
            p.cpu_secs,
            p.avg_cpu_submit,
            p.peak_cpu,
            p.peak_top_thread,
            p.peak_top_thread_name,
            p.max_busy_threads,
            p.max_d_threads,
            p.avg_d_threads_submit,
            p.peak_rss_kb as f64 / 1024.0,
            p.max_fds,
            p.max_threads,
            mib(p.write_bytes),
            mib(p.read_bytes)
        );
    }

    let _ = writeln!(s, "\n## Timeline (submission phase)\n");
    timeline(&mut s, run);

    let _ = writeln!(s, "\n## Database sizes before close\n");
    db_table(&mut s, &run.db_before_close);
    let _ = writeln!(s, "\n## Database sizes after the run\n");
    db_table(&mut s, &run.db_final);

    if !run.faults.is_empty() {
        let _ = writeln!(s, "\n## Faults\n");
        let _ = writeln!(
            s,
            "Times are seconds since the cluster came up. Recovered: hub healthy and all wardens connected, or the restarted warden connected.\n"
        );
        let _ = writeln!(
            s,
            "| fault | down at | up at | recovered at | first commit after restart | note |\n|---|---|---|---|---|---|"
        );
        for f in &run.faults {
            let first = f.up_at.and_then(|up| {
                let rel = up - run.submit_phase.0;
                batches(run)
                    .map(|b| b.committed_at)
                    .filter(|t| *t >= rel)
                    .fold(None, |m: Option<f64>, t| Some(m.map_or(t, |m| m.min(t))))
                    .map(|t| t + run.submit_phase.0)
            });
            let o = |v: Option<f64>| v.map_or("-".to_string(), |x| format!("{x:.1}"));
            let _ = writeln!(
                s,
                "| `{}` | {} | {} | {} | {} | {} |",
                f.text,
                o(f.down_at),
                o(f.up_at),
                o(f.recovered_at),
                o(first),
                f.note
            );
        }
    }

    let _ = writeln!(s, "\n## Log warnings and errors\n");
    for l in &run.logs {
        let _ = writeln!(
            s,
            "- `{}`: levels {:?}, panics {}",
            l.file, l.levels, l.panics
        );
        let mut msgs: Vec<_> = l.messages.iter().collect();
        msgs.sort_by_key(|x| std::cmp::Reverse(x.1.0));
        for ((level, msg), (n, _)) in msgs.iter().take(12) {
            let _ = writeln!(s, "  - {level} x{n}: {msg}");
        }
    }
    s
}

fn timeline(s: &mut String, run: &StressRun) {
    let (s0, s1) = run.submit_phase;
    let dur = (s1 - s0).max(0.0);
    let bucket = (dur / 30.0).ceil().max(5.0);
    let n = (dur / bucket).ceil() as usize;
    let _ = writeln!(
        s,
        "Bucket {bucket:.0} s. Warden CPU is the mean and max over the warden processes.\n"
    );
    let _ = writeln!(
        s,
        "| t s | ballots/s | batches | hub CPU % | hub D thr | warden CPU % mean / max | sim CPU % |\n|---|---|---|---|---|---|---|"
    );
    for i in 0..n {
        let (b, e) = (i as f64 * bucket, (i as f64 + 1.0) * bucket);
        let in_b: Vec<_> = batches(run)
            .filter(|x| x.committed_at >= b && x.committed_at < e)
            .collect();
        let ballots: usize = in_b.iter().map(|x| x.size).sum();
        let pts: Vec<&Point> = run
            .points
            .iter()
            .filter(|p| p.t - s0 >= b && p.t - s0 < e)
            .collect();
        let avg = |pred: &dyn Fn(&Point) -> bool, f: &dyn Fn(&Point) -> f64| {
            mean(
                &pts.iter()
                    .filter(|p| pred(p))
                    .map(|p| f(p))
                    .collect::<Vec<_>>(),
            )
        };
        let hub = avg(&|p| p.name == "hub", &|p| p.cpu_pct);
        let hub_d = avg(&|p| p.name == "hub", &|p| p.d_threads as f64);
        let sim = avg(&|p| p.name == "sim", &|p| p.cpu_pct);
        // Mean per warden over the bucket, then mean and max across wardens.
        let wardens: BTreeSet<&str> = pts
            .iter()
            .filter(|p| p.name.starts_with("warden"))
            .map(|p| p.name.as_str())
            .collect();
        let per: Vec<f64> = wardens
            .iter()
            .map(|w| avg(&|p| p.name == *w, &|p| p.cpu_pct))
            .collect();
        let wmax = per.iter().copied().fold(0.0, f64::max);
        let _ = writeln!(
            s,
            "| {b:.0} | {:.0} | {} | {hub:.0} | {hub_d:.1} | {:.0} / {wmax:.0} | {sim:.0} |",
            ballots as f64 / bucket,
            in_b.len(),
            mean(&per)
        );
    }
}

pub fn json(run: &StressRun) -> Value {
    let a = &run.args;
    let elections: Vec<Value> = run
        .elections
        .iter()
        .map(|e| {
            json!({
                "idx": e.idx, "election_id": e.eid, "committee": e.committee,
                "ballots": e.ballots, "revotes": e.revotes, "committed": committed_ballots(e),
                "ceremony_secs": e.ceremony_secs, "submit_start": e.submit_start, "submit_end": e.submit_end,
                "close_secs": e.close_secs, "close_attempts": e.close_attempts, "state": e.state,
                "errors": e.errors, "expected": e.expected, "hub_tally": e.hub_tally,
                "verified": e.verified, "verify_detail": e.verify_detail, "ok": e.ok, "failure": e.failure,
                "batches": e.batches.iter().map(|b| json!({
                    "size": b.size, "attempts": b.attempts, "attempt_ms": b.attempt_ms,
                    "total_ms": b.total_ms, "committed_at": b.committed_at, "batch_no": b.batch_no, "ok": b.ok,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let procs: Vec<Value> = proc_summaries(&run.points, run.submit_phase)
        .iter()
        .map(|p| {
            json!({
                "name": p.name, "pids": p.pids, "cpu_secs": p.cpu_secs, "avg_cpu_pct_submit": p.avg_cpu_submit,
                "peak_cpu_pct": p.peak_cpu, "peak_thread_pct": p.peak_top_thread, "peak_thread": p.peak_top_thread_name,
                "max_busy_threads": p.max_busy_threads, "max_d_threads": p.max_d_threads,
                "avg_d_threads_submit": p.avg_d_threads_submit, "peak_rss_kb": p.peak_rss_kb,
                "max_fds": p.max_fds, "max_threads": p.max_threads, "write_bytes": p.write_bytes,
                "read_bytes": p.read_bytes,
            })
        })
        .collect();
    let points: Vec<Value> = run
        .points
        .iter()
        .map(|p| {
            json!({
                "t": p.t, "name": p.name, "pid": p.pid, "cpu_pct": p.cpu_pct, "top_thread_pct": p.top_thread_pct,
                "busy_threads": p.busy_threads, "d_threads": p.d_threads, "threads": p.threads,
                "rss_kb": p.rss_kb, "fds": p.fds, "write_bytes": p.write_bytes, "read_bytes": p.read_bytes,
            })
        })
        .collect();
    let dbs = |v: &[DbSize]| -> Vec<Value> {
        v.iter()
            .map(|d| json!({"name": d.name, "db": d.db, "wal": d.wal, "shm": d.shm, "secrets": d.secrets}))
            .collect()
    };
    json!({
        "label": a.label, "date": run.date, "commit": run.commit,
        "params": {
            "wardens": a.wardens, "elections": a.elections, "nu": a.nu, "theta": a.theta, "q": a.q,
            "ballot": a.ballot, "nf": a.nf(), "max_value": a.max_value(), "voters": a.voters, "revote": a.revote, "batch": a.batch,
            "submitters": a.submitters, "committee_stride": a.committee_stride, "hub_args": a.hub_args,
            "faults": a.faults, "ack_timeout_secs": a.ack_timeout_secs,
            "retry_backoff_ms": a.retry_backoff_ms, "max_attempts": a.max_attempts, "sdk_retry": a.sdk_retry, "seed": a.seed,
        },
        "machine": {"cpu": run.machine.cpu_model, "cores": run.machine.cores,
                    "load_start": run.machine.loadavg_start, "load_end": run.machine.loadavg_end},
        "phases": {"ceremony": run.ceremony_phase, "build": run.build_phase,
                   "submit": run.submit_phase, "close": run.close_phase},
        "ballot_build": {"threads": crate::build_threads(a.build_threads), "p50_ms": percentile(&run.build_ms, 50.0),
            "p95_ms": percentile(&run.build_ms, 95.0),
            "proof_bytes_p50": percentile(&run.proof_bytes.iter().map(|&b| b as f64).collect::<Vec<_>>(), 50.0),
            "proof_bytes_max": run.proof_bytes.iter().max()},
        "throughput": throughput(run),
        "errors": errors_total(run),
        "statuses": run.statuses,
        "error": run.error,
        "elections": elections,
        "processes": procs,
        "faults": run.faults.iter().map(|f| json!({"text": f.text, "down_at": f.down_at, "up_at": f.up_at,
            "recovered_at": f.recovered_at, "note": f.note})).collect::<Vec<_>>(),
        "db_before_close": dbs(&run.db_before_close),
        "db_final": dbs(&run.db_final),
        "logs": run.logs.iter().map(|l| json!({
            "file": l.file, "levels": l.levels, "panics": l.panics,
            "messages": l.messages.iter().map(|((lv, m), (n, ex))| json!({"level": lv, "message": m, "count": n, "example": ex})).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "samples": points,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_lines_parse_level_and_message() {
        let l = "2026-12-04T15:40:01.123Z  WARN wardens_hub::sessions: outbound queue full; closing the session warden=ab12";
        assert_eq!(
            parse_line(l),
            Some((
                "WARN".into(),
                "outbound queue full; closing the session".into()
            ))
        );
        assert_eq!(parse_line("no level here"), None);
    }
}
