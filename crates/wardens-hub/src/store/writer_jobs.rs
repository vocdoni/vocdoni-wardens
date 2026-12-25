//! Who holds the hub's one writing connection: per kind of job, the time waited for it and held,
//! logged each minute (SPEC.md "Sizing under load").
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

thread_local! {
    /// The phases of the job running on this thread; a job runs on one blocking thread.
    static PHASES: RefCell<BTreeMap<&'static str, Duration>> = const { RefCell::new(BTreeMap::new()) };
}

/// Runs `f`, a phase named `name` of the current writer job.
pub(crate) fn phase<T>(name: &'static str, f: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let out = f();
    PHASES.with_borrow_mut(|p| *p.entry(name).or_default() += t.elapsed());
    out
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
}

#[derive(Default)]
pub(crate) struct WriterJobs(Mutex<BTreeMap<&'static str, Totals>>);

impl WriterJobs {
    /// Starts a job on this thread: drops what an earlier one that panicked left.
    pub(crate) fn start() {
        PHASES.with_borrow_mut(BTreeMap::clear);
    }

    /// Ends the job of kind `kind` with its thread's phases.
    pub(crate) fn end(&self, kind: &'static str, waited: Duration, held: Duration) {
        let phases = PHASES.with_borrow_mut(std::mem::take);
        let mut all = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let t = all.entry(kind).or_default();
        t.jobs += 1;
        t.waited += waited;
        t.held += held;
        t.max_held = t.max_held.max(held);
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
            tracing::info!(
                kind,
                jobs = t.jobs,
                waited_ms = t.waited.as_millis() as u64,
                held_ms = t.held.as_millis() as u64,
                max_held_ms = t.max_held.as_millis() as u64,
                phases_ms = phases.join(" "),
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
        WriterJobs::start();
        phase("rows", || std::thread::sleep(ms(2)));
        phase("rows", || std::thread::sleep(ms(2)));
        w.end("a", ms(5), ms(10));
        WriterJobs::start();
        w.end("a", ms(1), ms(30));
        WriterJobs::start();
        w.end("b", ms(0), ms(50));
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

    #[test]
    fn a_kind_names_its_function() {
        assert_eq!(
            kind(|| ()),
            "store::writer_jobs::tests::a_kind_names_its_function"
        );
    }
}
