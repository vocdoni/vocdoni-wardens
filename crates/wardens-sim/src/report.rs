//! Markdown report of one simulator run.
use std::fmt::Write as _;
use std::process::Command;

use crate::metrics::{DbSize, Metrics, OpenTime, percentile};

#[derive(Clone, Debug)]
pub struct RunParams {
    pub nu: u8,
    pub theta: u8,
    pub q: u8,
    /// Ballot layout and size, e.g. `yesno:8`.
    pub ballot: String,
    pub nf: usize,
    pub max_value: u64,
    pub build_threads: usize,
    pub voters: usize,
    pub revote: f64,
    pub revote_ballots: usize,
    pub batch: usize,
    pub mode: String,
    pub seed: u64,
    pub ack_timeout_secs: u64,
}

#[derive(Clone, Debug, Default)]
pub struct MachineInfo {
    pub uname: String,
    pub cpu_model: String,
    pub cores: usize,
    pub loadavg_start: String,
    pub loadavg_end: String,
}

impl MachineInfo {
    /// `uname -a`, the first `model name` of `/proc/cpuinfo`, `available_parallelism`, and
    /// `/proc/loadavg`. The load average is read again with [`MachineInfo::finish`].
    pub fn collect() -> MachineInfo {
        let uname = Command::new("uname")
            .arg("-a")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        let cpu_model = std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|t| {
                t.lines()
                    .find(|l| l.starts_with("model name"))
                    .and_then(|l| l.split_once(':'))
                    .map(|(_, v)| v.trim().to_string())
            })
            .unwrap_or_default();
        MachineInfo {
            uname,
            cpu_model,
            cores: std::thread::available_parallelism().map_or(0, usize::from),
            loadavg_start: loadavg(),
            loadavg_end: String::new(),
        }
    }

    pub fn finish(&mut self) {
        self.loadavg_end = loadavg();
    }
}

fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|t| t.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
        .unwrap_or_default()
}

/// Today's date (UTC) from `date -u +%F`.
pub fn today() -> String {
    Command::new("date")
        .args(["-u", "+%F"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// `git rev-parse --short HEAD` of the current directory.
pub fn git_commit() -> String {
    Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

#[derive(Clone, Debug)]
pub struct Outcome {
    pub expected: Vec<u64>,
    pub hub_tally: Vec<u64>,
    pub verified: bool,
    pub verify_detail: String,
    pub ok: bool,
}

#[derive(Clone, Debug)]
pub struct Report {
    pub date: String,
    pub commit: String,
    pub params: RunParams,
    pub machine: MachineInfo,
    pub metrics: Metrics,
    pub outcome: Outcome,
}

fn kib(b: u64) -> String {
    format!("{:.1} KiB", b as f64 / 1024.0)
}

fn open_row(out: &mut String, name: &str, o: &OpenTime) {
    let pct = match (o.p50_us, o.p95_us) {
        (Some(a), Some(b)) => format!(", p50 {a:.1} us, p95 {b:.1} us"),
        _ => String::new(),
    };
    let _ = writeln!(
        out,
        "| {name} | mean {:.1} us per package{pct} ({}; n = {}) |",
        o.mean_us, o.label, o.packages
    );
}

fn db_rows(out: &mut String, title: &str, sizes: &[DbSize]) {
    let _ = writeln!(out, "\n{title}\n");
    let _ = writeln!(out, "| component | .db | -wal | -shm | secrets/ |");
    let _ = writeln!(out, "|---|---|---|---|---|");
    for s in sizes {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            s.name,
            kib(s.db),
            kib(s.wal),
            kib(s.shm),
            kib(s.secrets)
        );
    }
}

impl Report {
    pub fn render(&self) -> String {
        let (p, m, o) = (&self.params, &self.metrics, &self.outcome);
        let mut s = String::new();
        let _ = writeln!(
            s,
            "# Feasibility run: nu={} theta={} q={} ballot={}, {} voters ({})\n",
            p.nu, p.theta, p.q, p.ballot, p.voters, p.mode
        );
        let _ = writeln!(s, "Date: {}  \nGit commit: {}\n", self.date, self.commit);
        let _ = writeln!(
            s,
            "Result: {}\n",
            if o.ok { "RESULT OK" } else { "RESULT FAILED" }
        );
        let _ = writeln!(s, "## Parameters\n");
        let _ = writeln!(s, "| parameter | value |\n|---|---|");
        let _ = writeln!(s, "| nu / theta / q | {} / {} / {} |", p.nu, p.theta, p.q);
        let _ = writeln!(s, "| ballot layout | {} |", p.ballot);
        let _ = writeln!(s, "| fields (nf) | {} |", p.nf);
        let _ = writeln!(s, "| max value | {} |", p.max_value);
        let _ = writeln!(s, "| build threads | {} |", p.build_threads);
        let _ = writeln!(s, "| voters | {} |", p.voters);
        let _ = writeln!(
            s,
            "| revote fraction | {} ({} revoting ballots, {} ballots total) |",
            p.revote, p.revote_ballots, m.ballots
        );
        let _ = writeln!(s, "| batch size | {} |", p.batch);
        let _ = writeln!(s, "| mode | {} |", p.mode);
        let _ = writeln!(s, "| seed | {} |", p.seed);
        let _ = writeln!(s, "| hub ack timeout | {} s |", p.ack_timeout_secs);
        let _ = writeln!(s, "\n## Machine\n");
        let mc = &self.machine;
        let _ = writeln!(s, "- uname: `{}`", mc.uname);
        let _ = writeln!(s, "- CPU: {} ({} logical cores)", mc.cpu_model, mc.cores);
        let _ = writeln!(
            s,
            "- load average (1/5/15 min) at start: {}; at end: {}",
            mc.loadavg_start, mc.loadavg_end
        );
        let _ = writeln!(s, "\n## Metrics\n");
        let _ = writeln!(s, "| metric | value |\n|---|---|");
        let _ = writeln!(
            s,
            "| package size (v{}) | {} bytes (envelope with ML-DSA key and signature: {} bytes) |",
            wardens_protocol::package::PACKAGE_VERSION,
            m.package_bytes,
            m.envelope_bytes
        );
        let _ = writeln!(
            s,
            "| ballot build time (package, proof, signature) | p50 {:.0} ms, p95 {:.0} ms (n = {}, {:.1} s wall on {} threads) |",
            percentile(&m.build_ms, 50.0),
            percentile(&m.build_ms, 95.0),
            m.build_ms.len(),
            m.build_wall_secs,
            p.build_threads
        );
        let proofs: Vec<f64> = m.proof_bytes.iter().map(|&b| b as f64).collect();
        let _ = writeln!(
            s,
            "| ballot proof size | p50 {:.0} bytes, max {:.0} bytes (n = {}) |",
            percentile(&proofs, 50.0),
            percentile(&proofs, 100.0),
            proofs.len()
        );
        match &m.open_nodes {
            Some(t) => open_row(&mut s, "warden open time (running wardens)", t),
            None => {
                let _ = writeln!(s, "| warden open time (running wardens) | not available |");
            }
        }
        if let Some(t) = &m.open_bench {
            open_row(&mut s, "warden custody check (micro-benchmark)", t);
        }
        if let Some(a) = &m.aggregate_bench {
            let _ = writeln!(
                s,
                "| aggregation (micro-benchmark) | sums of {} packages {:.1} ms, one check_aggregate {:.1} ms |",
                a.packages, a.sums_ms, a.check_ms
            );
        }
        if let Some(b) = &m.warden_bodies {
            let t = &b.sum;
            let labeled = t.labeled_bodies();
            let _ = writeln!(
                s,
                "| warden bodies ({} wardens) | {} fetched, {} fetch failures, verified set {} entries, {} evictions; {} |",
                b.wardens,
                t.bodies_fetched_total,
                t.body_fetch_failures_total,
                t.verified_set_entries,
                t.verified_set_evictions_total,
                if labeled.is_empty() {
                    "no labeled count"
                } else {
                    &labeled
                }
            );
        }
        let _ = writeln!(
            s,
            "| ack latency per batch | p50 {:.0} ms, p95 {:.0} ms (n = {} batches, submit to verified certificate, includes SLH-DSA signing) |",
            percentile(&m.ack_ms, 50.0),
            percentile(&m.ack_ms, 95.0),
            m.ack_ms.len()
        );
        let _ = writeln!(
            s,
            "| ingest throughput | {:.1} ballots/s ({} ballots in {:.1} s, submission phase only) |",
            m.throughput(),
            m.ballots,
            m.submit_secs
        );
        let _ = writeln!(
            s,
            "| tally time | {:.2} s from close to Finished |",
            m.tally_secs
        );
        db_rows(&mut s, "## Database sizes before close", &m.db_before_close);
        db_rows(&mut s, "## Database sizes after Finished", &m.db_final);
        let _ = writeln!(s, "\n## Outcome\n");
        let _ = writeln!(s, "- expected tally: {:?}", o.expected);
        let _ = writeln!(s, "- hub tally: {:?}", o.hub_tally);
        let _ = writeln!(
            s,
            "- sdk verify_verified_election: {} ({})",
            if o.verified { "passed" } else { "failed" },
            o.verify_detail
        );
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_renders_all_metrics() {
        let open = OpenTime {
            label: "x".into(),
            packages: 10,
            mean_us: 55.5,
            p50_us: Some(50.0),
            p95_us: Some(70.0),
        };
        let db = DbSize {
            name: "hub".into(),
            db: 2048,
            wal: 1024,
            shm: 512,
            secrets: 0,
        };
        let report = Report {
            date: "2026-12-03".into(),
            commit: "abc1234".into(),
            params: RunParams {
                nu: 5,
                theta: 3,
                q: 4,
                ballot: "yesno:16".into(),
                nf: 16,
                max_value: 1,
                build_threads: 4,
                voters: 100,
                revote: 0.1,
                revote_ballots: 10,
                batch: 256,
                mode: "in-process".into(),
                seed: 1,
                ack_timeout_secs: 120,
            },
            machine: MachineInfo {
                uname: "Linux test".into(),
                cpu_model: "Test CPU".into(),
                cores: 4,
                loadavg_start: "1 1 1".into(),
                loadavg_end: "2 2 2".into(),
            },
            metrics: Metrics {
                package_bytes: 1234,
                envelope_bytes: 9999,
                build_ms: vec![1.0, 2.0, 3.0],
                proof_bytes: vec![100, 120],
                build_wall_secs: 1.5,
                open_nodes: Some(open.clone()),
                open_bench: Some(open),
                warden_bodies: Some({
                    let mut b = crate::metrics::WardenBodies::default();
                    let mut w = wardens_node::metrics::Snapshot {
                        bodies_fetched_total: 7,
                        body_fetch_failures_total: 1,
                        verified_set_entries: 3,
                        ..Default::default()
                    };
                    w.bodies_fetched[1] = 7;
                    w.body_fetch_failures[0][3] = 1;
                    b.add(&w);
                    b.add(&w);
                    b
                }),
                aggregate_bench: Some(crate::metrics::AggregateBench {
                    packages: 1000,
                    sums_ms: 12.5,
                    check_ms: 3.5,
                }),
                ack_ms: vec![100.0, 200.0],
                ballots: 110,
                submit_secs: 11.0,
                tally_secs: 3.5,
                db_before_close: vec![db.clone()],
                db_final: vec![db],
            },
            outcome: Outcome {
                expected: vec![1, 2],
                hub_tally: vec![1, 2],
                verified: true,
                verify_detail: "Consistent".into(),
                ok: true,
            },
        };
        let md = report.render();
        for needle in [
            "RESULT OK",
            "Git commit: abc1234",
            "Linux test",
            "Test CPU (4 logical cores)",
            "1 1 1",
            "2 2 2",
            "1234 bytes",
            "package size (v8)",
            "sums of 1000 packages 12.5 ms, one check_aggregate 3.5 ms",
            "p50 2 ms, p95 3 ms",
            "p50 100 bytes, max 120 bytes",
            "running wardens",
            "micro-benchmark",
            "p50 100 ms, p95 200 ms",
            "10.0 ballots/s",
            "3.50 s from close",
            "Database sizes before close",
            "Database sizes after Finished",
            "| hub | 2.0 KiB | 1.0 KiB | 0.5 KiB | 0.0 KiB |",
            "expected tally: [1, 2]",
            "hub tally: [1, 2]",
            "verify_verified_election: passed",
            "| warden bodies (2 wardens) | 14 fetched, 2 fetch failures, verified set 6 entries",
            "bodies_fetched_total{source=hub}=14",
            "body_fetch_failures_total{source=mirror,reason=address}=2",
        ] {
            assert!(md.contains(needle), "missing {needle:?} in\n{md}");
        }
    }
}
