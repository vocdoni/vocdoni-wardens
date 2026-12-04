//! Samples `/proc` for the cluster processes: CPU (process and per thread), thread states,
//! RSS, open fds and IO. Linux only; a missing file reads as zero.
use std::collections::HashMap;
use std::path::Path;

/// One process at one sample time. CPU percentages are of one core (two busy cores = 200).
#[derive(Clone, Debug, Default)]
pub struct Point {
    pub t: f64,
    pub name: String,
    pub pid: u32,
    pub cpu_pct: f64,
    /// Busiest thread's CPU over the interval.
    pub top_thread_pct: f64,
    pub top_thread: String,
    /// Threads above 50 % of a core over the interval.
    pub busy_threads: usize,
    /// Threads in uninterruptible sleep (`D`, usually disk IO such as fsync) at the sample.
    pub d_threads: usize,
    pub threads: usize,
    pub rss_kb: u64,
    pub hwm_kb: u64,
    pub fds: usize,
    pub write_bytes: u64,
    /// Bytes read from storage (page-cache hits excluded).
    pub read_bytes: u64,
    /// CPU seconds of this pid since it started.
    pub cpu_secs: f64,
}

struct Stat {
    state: char,
    ticks: u64,
    threads: usize,
}

/// `state`, `utime + stime` and `num_threads` from a `stat` file.
fn read_stat(path: &Path) -> Option<Stat> {
    let text = std::fs::read_to_string(path).ok()?;
    // The command name may hold spaces and parentheses; the fields start after the last ')'.
    let rest = &text[text.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    let num = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    Some(Stat {
        state: f.first()?.chars().next()?,
        ticks: num(11) + num(12),
        threads: usize::try_from(num(17)).unwrap_or(0),
    })
}

fn status_kb(pid: u32, key: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with(key))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

fn io_field(pid: u32, key: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/io"))
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix(key))
                .and_then(|v| v.trim().parse().ok())
        })
        .unwrap_or(0)
}

/// Clock ticks per second (`getconf CLK_TCK`, 100 if unavailable).
fn clk_tck() -> f64 {
    std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(100.0)
}

pub struct Sampler {
    hz: f64,
    last_t: f64,
    proc_ticks: HashMap<u32, u64>,
    thread_ticks: HashMap<(u32, u32), u64>,
}

impl Default for Sampler {
    fn default() -> Self {
        Sampler {
            hz: clk_tck(),
            last_t: 0.0,
            proc_ticks: HashMap::new(),
            thread_ticks: HashMap::new(),
        }
    }
}

impl Sampler {
    /// Samples every `(name, pid)` at time `t` (seconds). A pid seen for the first time counts
    /// its CPU from its start, so its first point is an average since then.
    pub fn sample(&mut self, t: f64, procs: &[(String, u32)]) -> Vec<Point> {
        let dt = (t - self.last_t).max(1e-3);
        self.last_t = t;
        let mut out = Vec::new();
        for (name, pid) in procs {
            let pid = *pid;
            let Some(st) = read_stat(Path::new(&format!("/proc/{pid}/stat"))) else {
                continue;
            };
            let prev = self.proc_ticks.insert(pid, st.ticks).unwrap_or(0);
            let ticks_pct = |d: u64| d as f64 / self.hz / dt * 100.0;
            let mut p = Point {
                t,
                name: name.clone(),
                pid,
                cpu_pct: ticks_pct(st.ticks.saturating_sub(prev)),
                threads: st.threads,
                rss_kb: status_kb(pid, "VmRSS:"),
                hwm_kb: status_kb(pid, "VmHWM:"),
                fds: std::fs::read_dir(format!("/proc/{pid}/fd")).map_or(0, |d| d.count()),
                write_bytes: io_field(pid, "write_bytes:"),
                read_bytes: io_field(pid, "read_bytes:"),
                cpu_secs: st.ticks as f64 / self.hz,
                ..Point::default()
            };
            if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
                for task in tasks.flatten() {
                    let Some(tid) = task
                        .file_name()
                        .to_str()
                        .and_then(|s| s.parse::<u32>().ok())
                    else {
                        continue;
                    };
                    let Some(ts) = read_stat(&task.path().join("stat")) else {
                        continue;
                    };
                    if ts.state == 'D' {
                        p.d_threads += 1;
                    }
                    let prev = self.thread_ticks.insert((pid, tid), ts.ticks).unwrap_or(0);
                    let pct = ticks_pct(ts.ticks.saturating_sub(prev));
                    if pct > 50.0 {
                        p.busy_threads += 1;
                    }
                    if pct > p.top_thread_pct {
                        p.top_thread_pct = pct;
                        p.top_thread = std::fs::read_to_string(task.path().join("comm"))
                            .map(|s| s.trim().to_string())
                            .unwrap_or_default();
                    }
                }
            }
            out.push(p);
        }
        out
    }
}
