//! The enqueue writer and the queue gauge (SPEC.md "Ingest queue"). One task takes the admitted
//! envelopes of every request and stores them in group commits, so a lone ballot costs a share
//! of one fsync; the gauge refuses a request over a queue cap before its body is decoded.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use wardens_protocol::ElectionId;
use wardens_protocol::wire::{ApiError, ErrorCode, SubmitOutcome};

use crate::bodies::{FileBodies, StagedJob};
use crate::error::api_error;
use crate::metrics::BusyCause;
use crate::store::{self, EnqueueJob, Enqueued, QueueLimits};
use crate::{AppState, now_ms};

/// Rows, bytes (`envelope_bytes`) and arrival time one group commit takes at most.
const GROUP_ROWS: usize = 1024;
const GROUP_BYTES: usize = 64 * 1024 * 1024;
const GROUP_WAIT: Duration = Duration::from_millis(5);

/// Below this many free bytes on the data directory's filesystem every enqueue is `Busy`.
pub const MIN_FREE_BYTES: u64 = 2 << 30;

/// How often the free space is read and the hub-wide byte cap recomputed: bulk senders can
/// write the 2 GiB floor in much less than a minute.
const DISK_PERIOD: Duration = Duration::from_secs(5);

/// While a queue is at a cap, the gauge is re-read this often besides after the worker's writes.
const FULL_REFRESH: Duration = Duration::from_secs(1);

/// How often the writer's group commits are summarized in the log.
const STATS_PERIOD: Duration = Duration::from_secs(60);

/// Requests waiting for the writer. A full queue makes the request wait (the body budget and
/// the admission seats already bound how many there are).
const PENDING: usize = 4096;

struct Pending {
    job: EnqueueJob,
    /// The job's bodies, written to `tmp/` by the request.
    staged: StagedJob,
    reply: oneshot::Sender<Result<Enqueued, ApiError>>,
}

/// The handle requests send their admitted envelopes to.
pub struct Ingest {
    tx: mpsc::Sender<Pending>,
    rx: Mutex<Option<mpsc::Receiver<Pending>>>,
    files: OnceLock<Arc<FileBodies>>,
}

impl Default for Ingest {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(PENDING);
        Ingest {
            tx,
            rx: Mutex::new(Some(rx)),
            files: OnceLock::new(),
        }
    }
}

impl Ingest {
    /// Writes and fsyncs the job's bodies to `tmp/` (SPEC.md "Ingest queue", Storage), stores
    /// the job in the next group commit and answers once it is durable.
    pub async fn enqueue(
        &self,
        db: &crate::store::Db,
        job: EnqueueJob,
    ) -> Result<Enqueued, ApiError> {
        let (reply, rx) = oneshot::channel();
        let stopped = || api_error(ErrorCode::Unavailable, "hub is stopping");
        let (job, staged) = match self.files.get().cloned() {
            Some(files) => {
                // A key never changes while its election is live, and the writer stores no row of
                // one that is not. Without it here the writer masks, or finds the election closed.
                let eid = job.eid;
                let key = db.query(move |c| store::cts_key(c, &eid)).await;
                let (job, staged) = tokio::task::spawn_blocking(move || {
                    let key = key.ok().flatten();
                    let staged = store::stage_masked_job(&files, &job, key.as_deref());
                    (job, staged)
                })
                .await
                .map_err(|_| stopped())?;
                let staged = staged.map_err(|e| {
                    tracing::error!(error = %e, "ballot bodies not written");
                    api_error(ErrorCode::Unavailable, "ballot bodies not written")
                })?;
                (job, staged)
            }
            // Before the start-up attached the files: the writer stages them.
            None => (job, StagedJob::default()),
        };
        self.tx
            .send(Pending { job, staged, reply })
            .await
            .map_err(|_| stopped())?;
        rx.await.map_err(|_| stopped())?
    }

    fn take_rx(&self) -> Option<mpsc::Receiver<Pending>> {
        self.rx.lock().unwrap_or_else(|p| p.into_inner()).take()
    }
}

/// Queued rows and bytes per election as last read, the hub-wide byte cap and the low-disk
/// flag: what the API checks before it reads a body. The enqueue transaction is authoritative.
#[derive(Default)]
pub struct QueueGauge {
    per: Mutex<HashMap<ElectionId, (u64, u64)>>,
    total: AtomicU64,
    total_cap: AtomicU64,
    /// False until the free space was read, and after a failed read: `total_cap` is then unset.
    disk_read: AtomicBool,
    low_disk: AtomicBool,
}

impl QueueGauge {
    fn per(&self) -> std::sync::MutexGuard<'_, HashMap<ElectionId, (u64, u64)>> {
        self.per.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Replaces the counts with `totals` (`store::queue_totals`).
    pub fn set(&self, totals: Vec<(ElectionId, u64, u64)>) {
        let total = totals.iter().fold(0u64, |a, t| a.saturating_add(t.2));
        *self.per() = totals.into_iter().map(|(e, n, b)| (e, (n, b))).collect();
        self.total.store(total, Ordering::SeqCst);
    }

    /// The hub-wide byte cap: from the last free-space read, else `configured`, else none.
    pub fn hub_cap(&self, configured: Option<u64>) -> u64 {
        if self.low_disk.load(Ordering::SeqCst) {
            0
        } else if self.disk_read.load(Ordering::SeqCst) {
            self.total_cap.load(Ordering::SeqCst)
        } else {
            configured.unwrap_or(u64::MAX)
        }
    }

    /// The caps of the enqueue transaction.
    pub fn limits(&self, app: &AppState) -> QueueLimits {
        let c = &app.config;
        QueueLimits {
            rows: c.max_queued_ballots,
            bytes: c.max_queued_bytes,
            total_bytes: self.hub_cap(c.max_queue_bytes_total),
            per_voter: c.max_queued_per_voter,
            voter_burst: c.voter_burst,
            voter_refill_ms: u64::try_from(c.voter_refill.as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// `Busy` unless the election's queue has room for `count` more envelopes and one more byte,
    /// and the hub's for one more byte; `close_cap` is the close-time admission's row cap.
    pub fn check(
        &self,
        app: &AppState,
        eid: &ElectionId,
        count: u64,
        close_cap: Option<u64>,
    ) -> Result<(), ApiError> {
        let limits = self.limits(app);
        let (rows, bytes) = self.per().get(eid).copied().unwrap_or((0, 0));
        let busy = |cause, detail| {
            app.metrics.busy(cause);
            Err(api_error(ErrorCode::Busy, detail))
        };
        if close_cap.is_some_and(|cap| rows.saturating_add(count) > cap) {
            return busy(
                BusyCause::CloseCap,
                "the election's queue would not drain before the close",
            );
        }
        if rows.saturating_add(count) > limits.rows || bytes >= limits.bytes {
            return busy(
                BusyCause::ElectionQueue,
                "the election's ingest queue is full",
            );
        }
        if self.low_disk.load(Ordering::SeqCst) {
            return busy(BusyCause::LowDisk, "the hub is low on disk space");
        }
        if self.total.load(Ordering::SeqCst) >= limits.total_bytes {
            return busy(BusyCause::HubQueue, "the hub's ingest queue is full");
        }
        Ok(())
    }

    /// True while an election's queue or the hub's is at one of `limits`.
    fn at_cap(&self, limits: &QueueLimits) -> bool {
        self.total.load(Ordering::SeqCst) >= limits.total_bytes
            || (self.per().values()).any(|(n, b)| *n >= limits.rows || *b >= limits.bytes)
    }

    /// Recomputes the hub-wide cap from `free` bytes on the data directory's filesystem; with
    /// `None` (not read) the cap falls back to `configured`, or none.
    pub fn set_disk(&self, configured: Option<u64>, free: Option<u64>) {
        let Some(free) = free else {
            tracing::error!(
                "free space of the data directory not read: the hub-wide queue cap is {}",
                configured.map_or("off".to_string(), |c| format!("{c} bytes"))
            );
            self.low_disk.store(false, Ordering::SeqCst);
            self.disk_read.store(false, Ordering::SeqCst);
            return;
        };
        let low = free < MIN_FREE_BYTES;
        // Read every few seconds: logged on a change only.
        match (self.low_disk.swap(low, Ordering::SeqCst), low) {
            (false, true) => tracing::error!(
                free,
                "under 2 GiB free on the hub's data directory: every submission is Busy"
            ),
            (true, false) => tracing::info!(
                free,
                "2 GiB free again on the hub's data directory: submissions resume"
            ),
            _ => {}
        }
        let cap = configured.unwrap_or_else(|| {
            let queued = self.total.load(Ordering::SeqCst);
            free.saturating_add(queued) / 5 * 4
        });
        self.total_cap.store(cap, Ordering::SeqCst);
        self.disk_read.store(true, Ordering::SeqCst);
    }
}

/// The group commits since the last summary: how many, their rows, and each one's wait for the
/// writer mutex (ms), which says whether the single writer is the bottleneck.
#[derive(Default)]
struct WriterStats {
    groups: u64,
    rows: u64,
    waits_ms: Vec<u64>,
    /// Time spent linking the groups' bodies before the writer.
    linked: Duration,
}

impl WriterStats {
    fn note(&mut self, rows: usize, wait: Duration) {
        self.groups = self.groups.saturating_add(1);
        self.rows = self.rows.saturating_add(rows as u64);
        self.waits_ms
            .push(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
    }

    /// `(groups, rows, wait p95, wait max)` since the last call, which starts a new period.
    fn take(&mut self) -> (u64, u64, u64, u64) {
        let mut w = std::mem::take(&mut self.waits_ms);
        w.sort_unstable();
        let p95 = match w.len() {
            0 => 0,
            n => w.get((n * 95).div_ceil(100) - 1).copied().unwrap_or(0),
        };
        let out = (self.groups, self.rows, p95, w.last().copied().unwrap_or(0));
        (self.groups, self.rows) = (0, 0);
        out
    }
}

/// Free bytes available to the hub on the filesystem of `dir`.
pub fn free_bytes(dir: &std::path::Path) -> std::io::Result<u64> {
    let s = rustix::fs::statvfs(dir)?;
    Ok(s.f_bavail.saturating_mul(s.f_frsize))
}

/// Reads the queue totals into the gauge. The first call, before the hub serves, also hands the
/// body files to the requests.
pub async fn refresh(app: &AppState) {
    if let Some(files) = app.db.files() {
        let _ = app.ingest.files.set(files);
    }
    match app.db.query(store::queue_totals).await {
        Ok(t) => app.gauge.set(t),
        Err(e) => tracing::warn!(error = %e, "queue totals not read"),
    }
}

/// Reads the free space of the data directory into the gauge.
pub(crate) async fn read_disk(app: &AppState) {
    let dir = app.config.data_dir.clone();
    let free = match tokio::task::spawn_blocking(move || free_bytes(&dir)).await {
        Ok(Ok(free)) => Some(free),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "free space of the data directory not read");
            None
        }
        Err(_) => None,
    };
    app.gauge.set_disk(app.config.max_queue_bytes_total, free);
}

/// The writer task: group commits until the hub stops, the free-space check, the gauge re-read
/// while a queue is at a cap, and a summary of the group commits once a minute.
pub(crate) async fn run(app: AppState) {
    let Some(mut rx) = app.ingest.take_rx() else {
        return;
    };
    refresh(&app).await;
    let mut disk = tokio::time::interval(DISK_PERIOD);
    let mut full = tokio::time::interval(FULL_REFRESH);
    let mut report = tokio::time::interval(STATS_PERIOD);
    report.reset();
    let mut stats = WriterStats::default();
    loop {
        let first = tokio::select! {
            biased;
            _ = app.dead.wait() => return,
            _ = disk.tick() => {
                read_disk(&app).await;
                continue;
            }
            _ = full.tick() => {
                if app.gauge.at_cap(&app.gauge.limits(&app)) {
                    refresh(&app).await;
                }
                continue;
            }
            _ = report.tick() => {
                let link_ms = std::mem::take(&mut stats.linked).as_millis() as u64;
                let (groups, rows, p95, max) = stats.take();
                tracing::info!(
                    enqueue_groups = groups,
                    enqueue_rows = rows,
                    writer_wait_ms_p95 = p95,
                    writer_wait_ms_max = max,
                    link_ms,
                    "enqueue writer over the last minute (one group is one fsynced transaction)"
                );
                continue;
            }
            p = rx.recv() => match p {
                Some(p) => p,
                None => return,
            },
        };
        let mut group = vec![first];
        let deadline = tokio::time::Instant::now() + GROUP_WAIT;
        let size = |g: &[Pending]| {
            g.iter().fold((0usize, 0usize), |(n, b), p| {
                let bytes = p.job.rows.iter().fold(0usize, |a, r| {
                    a.saturating_add(wardens_protocol::wire::envelope_bytes(&r.envelope))
                });
                (n.saturating_add(p.job.rows.len()), b.saturating_add(bytes))
            })
        };
        loop {
            let (n, b) = size(&group);
            if n >= GROUP_ROWS || b >= GROUP_BYTES {
                break;
            }
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(p)) => group.push(p),
                _ => break,
            }
        }
        commit_group(&app, group, &mut stats).await;
    }
}

async fn commit_group(app: &AppState, group: Vec<Pending>, stats: &mut WriterStats) {
    let mut jobs = Vec::with_capacity(group.len());
    let mut staged = Vec::with_capacity(group.len());
    let mut replies = Vec::with_capacity(group.len());
    for p in group {
        jobs.push(p.job);
        staged.push(p.staged);
        replies.push(p.reply);
    }
    let eids: Vec<ElectionId> = jobs.iter().map(|j| j.eid).collect();
    let rows = jobs.iter().map(|j| j.rows.len()).sum();
    let limits = app.gauge.limits(app);
    let Some(files) = app.db.files() else {
        for reply in replies {
            let _ = reply.send(Err(api_error(ErrorCode::Unavailable, "no body store")));
        }
        return;
    };
    #[cfg(feature = "test-hooks")]
    if app.config.hooks.crash_at == Some(crate::hooks::HubCrashPoint::AfterBodyTmp) {
        tracing::warn!("test hook: simulated crash after the bodies' temporary files");
        for mut s in staged {
            drop(std::mem::take(&mut s.0));
        }
        app.crash();
        return;
    }
    let started = std::time::Instant::now();
    let link_files = files.clone();
    let linked = tokio::task::spawn_blocking(move || link_files.link_group(staged)).await;
    let Ok(mut group) = linked else {
        for reply in replies {
            let _ = reply.send(Err(api_error(ErrorCode::Unavailable, "bodies not linked")));
        }
        return;
    };
    stats.linked += started.elapsed();
    let asked = std::time::Instant::now();
    let writer_files = files.clone();
    let r = app
        .db
        .write(move |c| {
            let waited = asked.elapsed();
            let held = std::time::Instant::now();
            // A job a request could not stage (no files attached yet) stages each inserted row.
            let outs = store::enqueue_linked(c, &writer_files, &jobs, &mut group, now_ms(), limits);
            let held = held.elapsed();
            Ok(((outs, group), store::queue_totals(c), waited, held))
        })
        .await;
    #[cfg(feature = "test-hooks")]
    if files.stopped() {
        app.crash();
    }
    let (outs, group) = match r {
        Ok((outs, totals, waited, held)) => {
            stats.note(rows, waited);
            app.metrics.enqueue_hold(held);
            match totals {
                Ok(t) => app.gauge.set(t),
                Err(e) => tracing::warn!(error = %e, "queue totals not read"),
            }
            outs
        }
        Err(e) => {
            if !app.dead.is_dead() {
                tracing::error!(error = %e, "enqueue failed");
            }
            for reply in replies {
                let _ = reply.send(Err(ApiError::from(&e)));
            }
            return;
        }
    };
    for ((eid, out), reply) in eids.iter().zip(outs).zip(replies) {
        let out = match out {
            Ok(out) => out,
            Err(e) => {
                if !app.dead.is_dead() {
                    tracing::error!(error = %e, "enqueue failed");
                }
                let _ = reply.send(Err(ApiError::from(&crate::error::HubError::from(e))));
                continue;
            }
        };
        let queued = matches!(&out, Enqueued::Done(o)
            if o.iter().any(|x| matches!(x, SubmitOutcome::Queued { .. })));
        if queued && let Some(h) = app.worker(eid) {
            h.queued.notify_one();
        }
        let _ = reply.send(Ok(out));
    }
    // Awaited, so one group's files are gone before the next is linked.
    let _ = tokio::task::spawn_blocking(move || group.finish(&files)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Until the free space is read, and after a failed read, the hub-wide cap is the configured
    /// one or none: a missing read never makes every submission `Busy`.
    #[test]
    fn the_hub_cap_falls_back_when_the_free_space_is_not_read() {
        let g = QueueGauge::default();
        assert_eq!(g.hub_cap(None), u64::MAX);
        assert_eq!(g.hub_cap(Some(7 << 30)), 7 << 30);
        g.set_disk(None, Some(10 << 30));
        assert_eq!(g.hub_cap(None), 8 << 30);
        g.set_disk(None, None);
        assert_eq!(g.hub_cap(None), u64::MAX);
        g.set_disk(Some(5), None);
        assert_eq!(g.hub_cap(Some(5)), 5);
        g.set_disk(None, Some(1 << 30));
        assert_eq!(g.hub_cap(None), 0, "under the 2 GiB floor");
        g.set_disk(None, Some(10 << 30));
        assert_eq!(g.hub_cap(None), 8 << 30, "submissions resume");
    }

    /// The free space is read often enough that bulk senders cannot write the 2 GiB floor
    /// between two reads at the queue's rates.
    #[test]
    fn the_free_space_is_read_every_five_seconds() {
        assert!(DISK_PERIOD <= Duration::from_secs(5), "{DISK_PERIOD:?}");
    }

    /// The writer summary: groups, rows and the p95 and max wait of the period, then a new period.
    #[test]
    fn the_writer_summary_reports_waits_per_period() {
        let mut s = WriterStats::default();
        assert_eq!(s.take(), (0, 0, 0, 0));
        for ms in 1..=100u64 {
            s.note(3, Duration::from_millis(ms));
        }
        assert_eq!(s.take(), (100, 300, 95, 100));
        s.note(1, Duration::from_millis(4));
        assert_eq!(s.take(), (1, 1, 4, 4));
    }
}
