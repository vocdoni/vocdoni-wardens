//! The enqueue writer and the queue gauge (SPEC.md "Ingest queue"). One task takes the admitted
//! envelopes of every request and stores them in group commits, so a lone ballot costs a share
//! of one fsync; the gauge refuses a request over a queue cap before its body is decoded.
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use wardens_protocol::ElectionId;
use wardens_protocol::wire::{ApiError, ErrorCode, SubmitOutcome};

use crate::error::api_error;
use crate::store::{self, EnqueueJob, Enqueued, QueueLimits};
use crate::{AppState, now_ms};

/// Rows, bytes (`envelope_bytes`) and arrival time one group commit takes at most.
const GROUP_ROWS: usize = 1024;
const GROUP_BYTES: usize = 64 * 1024 * 1024;
const GROUP_WAIT: Duration = Duration::from_millis(5);

/// Below this many free bytes on the data directory's filesystem every enqueue is `Busy`.
pub const MIN_FREE_BYTES: u64 = 2 << 30;

/// How often the hub-wide byte cap is recomputed from the free space.
const DISK_PERIOD: Duration = Duration::from_secs(60);

/// Requests waiting for the writer. A full queue makes the request wait (the body budget and
/// the admission seats already bound how many there are).
const PENDING: usize = 4096;

struct Pending {
    job: EnqueueJob,
    reply: oneshot::Sender<Result<Enqueued, ApiError>>,
}

/// The handle requests send their admitted envelopes to.
pub struct Ingest {
    tx: mpsc::Sender<Pending>,
    rx: Mutex<Option<mpsc::Receiver<Pending>>>,
}

impl Default for Ingest {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(PENDING);
        Ingest {
            tx,
            rx: Mutex::new(Some(rx)),
        }
    }
}

impl Ingest {
    /// Stores `job` in the next group commit and answers once it is durable.
    pub async fn enqueue(&self, job: EnqueueJob) -> Result<Enqueued, ApiError> {
        let (reply, rx) = oneshot::channel();
        let stopped = || api_error(ErrorCode::Unavailable, "hub is stopping");
        self.tx
            .send(Pending { job, reply })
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

    /// The caps of the enqueue transaction.
    pub fn limits(&self, app: &AppState) -> QueueLimits {
        let c = &app.config;
        let total_bytes = if self.low_disk.load(Ordering::SeqCst) {
            0
        } else {
            self.total_cap.load(Ordering::SeqCst)
        };
        QueueLimits {
            rows: c.max_queued_ballots,
            bytes: c.max_queued_bytes,
            total_bytes,
            per_voter: c.max_queued_per_voter,
        }
    }

    /// `Busy` unless the election's queue and the hub's have room for one more envelope.
    pub fn check(&self, app: &AppState, eid: &ElectionId) -> Result<(), ApiError> {
        let limits = self.limits(app);
        let (rows, bytes) = self.per().get(eid).copied().unwrap_or((0, 0));
        if rows >= limits.rows || bytes >= limits.bytes {
            return Err(api_error(
                ErrorCode::Busy,
                "the election's ingest queue is full",
            ));
        }
        if self.total.load(Ordering::SeqCst) >= limits.total_bytes {
            return Err(api_error(ErrorCode::Busy, "the hub's ingest queue is full"));
        }
        Ok(())
    }

    /// Recomputes the hub-wide cap from `free` bytes on the data directory's filesystem.
    pub fn set_disk(&self, app: &AppState, free: u64) {
        let low = free < MIN_FREE_BYTES;
        if low {
            tracing::error!(
                free,
                "under 2 GiB free on the hub's data directory: every submission is Busy"
            );
        }
        self.low_disk.store(low, Ordering::SeqCst);
        let cap = app.config.max_queue_bytes_total.unwrap_or_else(|| {
            let queued = self.total.load(Ordering::SeqCst);
            free.saturating_add(queued) / 5 * 4
        });
        self.total_cap.store(cap, Ordering::SeqCst);
    }
}

/// Free bytes available to the hub on the filesystem of `dir`.
pub fn free_bytes(dir: &std::path::Path) -> std::io::Result<u64> {
    let s = rustix::fs::statvfs(dir)?;
    Ok(s.f_bavail.saturating_mul(s.f_frsize))
}

/// Reads the queue totals into the gauge.
pub async fn refresh(app: &AppState) {
    match app.db.query(store::queue_totals).await {
        Ok(t) => app.gauge.set(t),
        Err(e) => tracing::warn!(error = %e, "queue totals not read"),
    }
}

/// The writer task: group commits until the hub stops, and the free-space check every minute.
pub(crate) async fn run(app: AppState) {
    let Some(mut rx) = app.ingest.take_rx() else {
        return;
    };
    refresh(&app).await;
    let mut disk = tokio::time::interval(DISK_PERIOD);
    loop {
        let first = tokio::select! {
            biased;
            _ = app.dead.wait() => return,
            _ = disk.tick() => {
                let dir = app.config.data_dir.clone();
                match tokio::task::spawn_blocking(move || free_bytes(&dir)).await {
                    Ok(Ok(free)) => app.gauge.set_disk(&app, free),
                    Ok(Err(e)) => tracing::warn!(error = %e, "free space of the data directory not read"),
                    Err(_) => {}
                }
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
        commit_group(&app, group).await;
    }
}

async fn commit_group(app: &AppState, group: Vec<Pending>) {
    let (jobs, replies): (Vec<EnqueueJob>, Vec<_>) =
        group.into_iter().map(|p| (p.job, p.reply)).unzip();
    let eids: Vec<ElectionId> = jobs.iter().map(|j| j.eid).collect();
    let limits = app.gauge.limits(app);
    let r = app
        .db
        .write(move |c| {
            let out = store::enqueue(c, &jobs, now_ms(), limits)?;
            Ok((out, store::queue_totals(c)?))
        })
        .await;
    match r {
        Ok((outs, totals)) => {
            app.gauge.set(totals);
            for ((eid, out), reply) in eids.iter().zip(outs).zip(replies) {
                let queued = matches!(&out, Enqueued::Done(o)
                    if o.iter().any(|x| matches!(x, SubmitOutcome::Queued { .. })));
                if queued && let Some(h) = app.worker(eid) {
                    h.queued.notify_one();
                }
                let _ = reply.send(Ok(out));
            }
        }
        Err(e) => {
            if !app.dead.is_dead() {
                tracing::error!(error = %e, "enqueue failed");
            }
            for reply in replies {
                let _ = reply.send(Err(ApiError::from(&e)));
            }
        }
    }
}
