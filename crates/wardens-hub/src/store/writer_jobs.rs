//! Who holds the hub's one writing connection: per kind of job, the time waited for it and held,
//! logged each minute (SPEC.md "Sizing under load").
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

thread_local! {
    /// The phases of the job running on this thread; a job runs on one blocking thread.
    static PHASES: RefCell<BTreeMap<&'static str, Duration>> = const { RefCell::new(BTreeMap::new()) };
    /// When the commit in progress on this thread began.
    static COMMITTING: Cell<Option<Instant>> = const { Cell::new(None) };
}

fn add_phase(name: &'static str, d: Duration) {
    PHASES.with_borrow_mut(|p| *p.entry(name).or_default() += d);
}

/// Runs `f`, a phase named `name` of the current writer job.
pub(crate) fn phase<T>(name: &'static str, f: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let out = f();
    add_phase(name, t.elapsed());
    out
}

/// [`phase`], with the CPU time `f` took on this thread as the phase `cpu`.
pub(crate) fn phase_cpu<T>(name: &'static str, cpu: &'static str, f: impl FnOnce() -> T) -> T {
    let t = thread_cpu();
    let out = phase(name, f);
    add_phase(cpu, thread_cpu().saturating_sub(t));
    out
}

/// A write transaction starts to commit (SQLite's commit hook), one of a single statement too.
pub(super) fn commit_began() {
    COMMITTING.set(Some(Instant::now()));
}

/// The commit is in the WAL and fsynced (its WAL hook): the phase `commit`, which also counts
/// inside any phase that commits.
pub(super) fn commit_ended() {
    if let Some(t) = COMMITTING.take() {
        add_phase("commit", t.elapsed());
    }
}

/// CPU time of this thread, user and system.
fn thread_cpu() -> Duration {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    Duration::try_from(t).unwrap_or_default()
}

/// Reads a small file under `/proc/thread-self` with one read; `None` where there is none.
fn proc_self<T>(name: &str, parse: impl FnOnce(&str) -> Option<T>) -> Option<T> {
    use std::io::Read;
    let mut buf = [0u8; 512];
    let mut f = std::fs::File::open(name).ok()?;
    let n = f.read(&mut buf).ok()?;
    parse(std::str::from_utf8(buf.get(..n)?).ok()?)
}

/// What a thread used: its I/O calls and bytes, the bytes fetched from a device for it
/// (`read_bytes`) and those it made dirty in the page cache (`write_bytes`, which the kernel
/// charges when they are written, not when a device gets them).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Io {
    pub rchar: u64,
    pub wchar: u64,
    pub syscr: u64,
    pub syscw: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

impl Io {
    fn parse(s: &str) -> Option<Io> {
        let get = |k: &str| {
            s.lines()
                .find_map(|l| l.strip_prefix(k)?.trim().parse().ok())
        };
        Some(Io {
            rchar: get("rchar:")?,
            wchar: get("wchar:")?,
            syscr: get("syscr:")?,
            syscw: get("syscw:")?,
            read_bytes: get("read_bytes:")?,
            write_bytes: get("write_bytes:")?,
        })
    }

    fn zip(self, o: Io, f: impl Fn(u64, u64) -> u64) -> Io {
        Io {
            rchar: f(self.rchar, o.rchar),
            wchar: f(self.wchar, o.wchar),
            syscr: f(self.syscr, o.syscr),
            syscw: f(self.syscw, o.syscw),
            read_bytes: f(self.read_bytes, o.read_bytes),
            write_bytes: f(self.write_bytes, o.write_bytes),
        }
    }
}

/// A thread's counters at one moment, or what it used between two. `io` and `runqueue` (the time
/// it was ready to run and waited for a CPU) are `None` where `/proc` does not give them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Usage {
    pub cpu: Duration,
    pub runqueue: Option<Duration>,
    pub io: Option<Io>,
}

impl Usage {
    /// The counters of this thread: one clock call and two short reads of `/proc`.
    pub(crate) fn now() -> Usage {
        let wait = |s: &str| s.split_whitespace().nth(1)?.parse().ok();
        Usage {
            cpu: thread_cpu(),
            runqueue: proc_self("/proc/thread-self/schedstat", wait).map(Duration::from_nanos),
            io: proc_self("/proc/thread-self/io", Io::parse),
        }
    }

    fn since(self, start: Usage) -> Usage {
        let sub = u64::saturating_sub;
        Usage {
            cpu: self.cpu.saturating_sub(start.cpu),
            runqueue: (self.runqueue.zip(start.runqueue)).map(|(a, b)| a.saturating_sub(b)),
            io: self.io.zip(start.io).map(|(a, b)| a.zip(b, sub)),
        }
    }

    fn add(&mut self, o: Usage) {
        self.cpu += o.cpu;
        if let Some(r) = o.runqueue {
            *self.runqueue.get_or_insert_default() += r;
        }
        if let Some(io) = o.io {
            self.io = Some(self.io.unwrap_or_default().zip(io, u64::saturating_add));
        }
    }
}

/// Kinds logged per minute, those that held the connection longest.
const LOGGED: usize = 8;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Totals {
    pub jobs: u64,
    pub waited: Duration,
    pub held: Duration,
    pub max_held: Duration,
    pub phases: BTreeMap<&'static str, Duration>,
    pub usage: Usage,
}

#[derive(Default)]
pub(crate) struct WriterJobs(Mutex<BTreeMap<&'static str, Totals>>);

impl WriterJobs {
    /// Starts a job on this thread: drops what an earlier one that panicked left, and returns the
    /// thread's counters for [`WriterJobs::end`].
    pub(crate) fn start() -> Usage {
        PHASES.with_borrow_mut(BTreeMap::clear);
        COMMITTING.set(None);
        Usage::now()
    }

    /// Ends the job of kind `kind`, begun at `start`, with its thread's phases and what it used.
    pub(crate) fn end(&self, kind: &'static str, waited: Duration, held: Duration, start: Usage) {
        let used = Usage::now().since(start);
        let phases = PHASES.with_borrow_mut(std::mem::take);
        let mut all = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let t = all.entry(kind).or_default();
        t.jobs += 1;
        t.waited += waited;
        t.held += held;
        t.max_held = t.max_held.max(held);
        t.usage.add(used);
        for (name, d) in phases {
            *t.phases.entry(name).or_default() += d;
        }
    }

    /// The kinds since the last call, by time held, longest first.
    pub(crate) fn take(&self) -> Vec<(&'static str, Totals)> {
        let all = std::mem::take(&mut *self.0.lock().unwrap_or_else(|p| p.into_inner()));
        let mut all: Vec<_> = all.into_iter().collect();
        all.sort_by_key(|(_, t)| std::cmp::Reverse(t.held));
        all
    }

    /// The kinds since the last logged minute, each with the names of its phases.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn kinds(&self) -> BTreeMap<&'static str, Vec<&'static str>> {
        let all = self.0.lock().unwrap_or_else(|p| p.into_inner());
        (all.iter())
            .map(|(k, t)| (*k, t.phases.keys().copied().collect()))
            .collect()
    }

    /// Logs and restarts the totals; an idle minute (under 1 s held) logs nothing.
    pub(crate) fn log_minute(&self) {
        let all = self.take();
        if all.iter().map(|(_, t)| t.held).sum::<Duration>() < Duration::from_secs(1) {
            return;
        }
        for (kind, t) in all.into_iter().take(LOGGED) {
            let phases: Vec<String> = (t.phases.iter())
                .map(|(name, d)| format!("{name}={}", d.as_millis()))
                .collect();
            let (ms, kib) = (|d: Duration| d.as_millis() as u64, |n: u64| n >> 10);
            // An absent figure is left out of the line.
            let io = t.usage.io;
            tracing::info!(
                kind,
                jobs = t.jobs,
                waited_ms = t.waited.as_millis() as u64,
                held_ms = t.held.as_millis() as u64,
                max_held_ms = t.max_held.as_millis() as u64,
                phases_ms = phases.join(" "),
                cpu_ms = ms(t.usage.cpu),
                runqueue_ms = t.usage.runqueue.map(ms),
                read_calls = io.map(|i| i.syscr),
                read_kib = io.map(|i| kib(i.rchar)),
                device_read_kib = io.map(|i| kib(i.read_bytes)),
                write_calls = io.map(|i| i.syscw),
                write_kib = io.map(|i| kib(i.wchar)),
                dirtied_kib = io.map(|i| kib(i.write_bytes)),
                "writer jobs over the last minute"
            );
        }
    }
}

/// The kind of a job: the function its closure `F` is written in.
pub(crate) fn kind_of<F>() -> &'static str {
    let name = std::any::type_name::<F>();
    let name = name.strip_prefix("wardens_hub::").unwrap_or(name);
    name.split("::{{closure}}").next().unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind<F: FnOnce()>(_: F) -> &'static str {
        kind_of::<F>()
    }

    /// Jobs add up per kind with their own phases only, longest held first, and a taken minute
    /// starts empty.
    #[test]
    fn jobs_add_up_per_kind() {
        let ms = Duration::from_millis;
        let w = WriterJobs::default();
        phase("stale", || ());
        let u = WriterJobs::start();
        phase("rows", || std::thread::sleep(ms(2)));
        phase("rows", || std::thread::sleep(ms(2)));
        w.end("a", ms(5), ms(10), u);
        let u = WriterJobs::start();
        w.end("a", ms(1), ms(30), u);
        let u = WriterJobs::start();
        w.end("b", ms(0), ms(50), u);
        let got = w.take();
        assert_eq!(got.iter().map(|k| k.0).collect::<Vec<_>>(), ["b", "a"]);
        let a = &got[1].1;
        assert_eq!(
            (a.jobs, a.waited, a.held, a.max_held),
            (2, ms(6), ms(40), ms(30))
        );
        assert_eq!(a.phases.keys().collect::<Vec<_>>(), [&"rows"]);
        assert!(a.phases["rows"] >= ms(4));
        assert!(got[0].1.phases.is_empty());
        assert!(w.take().is_empty());
    }

    /// The commit of a transaction and of a single statement is timed on the writer's connection; a
    /// read and a transaction rolled back have none, and a commit left over does not reach the next job.
    #[test]
    fn every_commit_is_a_phase() {
        let dir = std::env::temp_dir().join(format!("hub-commits-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = crate::store::open(&dir.join("hub.db")).unwrap();
        crate::store::install_wal_hook(&mut c, Default::default()).unwrap();
        let w = WriterJobs::default();
        let mut job = |f: &dyn Fn(&mut rusqlite::Connection)| {
            let u = WriterJobs::start();
            f(&mut c);
            w.end("job", Duration::ZERO, Duration::ZERO, u);
            w.take().remove(0).1.phases.contains_key("commit")
        };
        let write = "INSERT INTO wardens VALUES (randomblob(32), randomblob(8), 'w')";
        assert!(job(&|c| {
            c.execute(write, []).unwrap();
        }));
        assert!(job(&|c| {
            let tx = c.transaction().unwrap();
            tx.execute(write, []).unwrap();
            tx.commit().unwrap();
        }));
        assert!(!job(&|c| {
            let tx = c.transaction().unwrap();
            tx.execute(write, []).unwrap();
        }));
        commit_began();
        assert!(!job(&|c| {
            c.query_row("SELECT count(*) FROM wardens", [], |r| r.get::<_, i64>(0))
                .unwrap();
            commit_ended();
        }));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A job counts its own thread's CPU time and I/O; what `/proc` does not give is absent.
    #[test]
    fn a_job_counts_what_its_thread_used() {
        let w = WriterJobs::default();
        let u = WriterJobs::start();
        let t = Instant::now();
        phase_cpu("rows", "rows_cpu", || {
            while thread_cpu().saturating_sub(u.cpu) < Duration::from_millis(5) {
                std::hint::black_box(t.elapsed());
            }
        });
        let file = std::env::temp_dir().join(format!("hub-usage-{}", std::process::id()));
        std::fs::write(&file, vec![1u8; 100_000]).unwrap();
        std::fs::remove_file(&file).unwrap();
        w.end("a", Duration::ZERO, t.elapsed(), u);
        let a = w.take().remove(0).1;
        assert!(a.usage.cpu >= Duration::from_millis(5));
        assert!(a.phases["rows_cpu"] >= Duration::from_millis(4));
        if u.io.is_some() {
            let io = a.usage.io.unwrap();
            assert!(
                io.syscw >= 1 && (100_000..200_000).contains(&io.wchar),
                "{io:?}"
            );
        }
        assert_eq!(proc_self("/proc/thread-self/none", Io::parse), None);
        assert_eq!(Io::parse("rchar: 1\nwchar: 2\n"), None);
        let mut sum = Usage::default();
        sum.add(Usage::default());
        assert_eq!((sum.io, sum.runqueue), (None, None));
    }

    #[test]
    fn a_kind_names_its_function() {
        assert_eq!(
            kind(|| ()),
            "store::writer_jobs::tests::a_kind_names_its_function"
        );
    }
}
