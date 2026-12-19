//! WAL checkpoints off the writer (SPEC.md "Ingest queue", Storage): the writer never runs
//! SQLite's automatic checkpoint; a task checkpoints in PASSIVE mode on its own connection, and
//! RESTARTs the WAL as a writer job when PASSIVE cannot catch up; the writer forces one past a bound.
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;
use rusqlite::hooks::Wal;

use super::HubStoreError;

/// When to checkpoint: the checkpoint task PASSIVE once `passive` WAL bytes are not
/// checkpointed and RESTART once the WAL holds `restart` bytes, the writer once it holds `forced`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalPolicy {
    pub passive: u64,
    pub restart: u64,
    pub forced: u64,
}

/// The hub's policy: 64 MiB, 256 MiB (`journal_size_limit`) and 512 MiB.
pub const WAL_POLICY: WalPolicy = WalPolicy {
    passive: 64 << 20,
    restart: 256 << 20,
    forced: 512 << 20,
};

/// What the writer's WAL hook saw, shared with the checkpoint task and the metrics route.
#[derive(Debug, Default)]
pub struct WalWatch {
    /// Frames in the WAL after the last commit.
    pub frames: AtomicU64,
    /// Frames the last passive checkpoint found checkpointed.
    pub checkpointed: AtomicU64,
    /// PASSIVE checkpoints the task ran, its RESTART writer jobs, and RESTARTs the writer forced.
    pub passive: AtomicU64,
    pub restarts: AtomicU64,
    pub forced: AtomicU64,
    /// The file's page size, in bytes.
    pub page: AtomicU64,
    /// When the writer last forced a RESTART.
    pub last_forced: std::sync::Mutex<Option<std::time::Instant>>,
}

impl WalWatch {
    /// The WAL's size after the last commit, in bytes.
    pub fn wal_bytes(&self) -> u64 {
        (self.frames.load(Ordering::Relaxed)).saturating_mul(self.page.load(Ordering::Relaxed))
    }

    /// True when the checkpoint task has work under `policy`.
    pub fn due(&self, policy: WalPolicy) -> bool {
        self.wal_bytes() >= policy.restart || self.pending_bytes() >= policy.passive
    }

    /// WAL bytes not yet checkpointed, as of the last commit and the last passive checkpoint.
    pub fn pending_bytes(&self) -> u64 {
        let (frames, done) = (
            self.frames.load(Ordering::Relaxed),
            self.checkpointed.load(Ordering::Relaxed),
        );
        // A WAL that started over holds fewer frames than were checkpointed: all are new.
        let fresh = if frames >= done {
            frames - done
        } else {
            frames
        };
        fresh.saturating_mul(self.page.load(Ordering::Relaxed))
    }
}

/// Turns the automatic checkpoint of the writer's connection off and installs the hook that
/// records each commit's WAL size in `watch` (a forced RESTART is [`forced_restart`]'s).
pub fn install_wal_hook(
    conn: &mut Connection,
    watch: std::sync::Arc<WalWatch>,
) -> Result<(), HubStoreError> {
    let page: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    watch
        .page
        .store(u64::try_from(page).unwrap_or(0), Ordering::Relaxed);
    conn.pragma_update(None, "wal_autocheckpoint", 0)?;
    conn.wal_hook(Some(move |_: &mut Wal, pages: std::ffi::c_int| {
        watch
            .frames
            .store(u64::try_from(pages).unwrap_or(0), Ordering::Relaxed);
        Ok(())
    }))?;
    Ok(())
}

/// After a writer job: a RESTART when the WAL passed `policy.forced`, at most one per
/// [`RESTART_BACKOFF`]. Returns whether one completed.
pub fn forced_restart(
    writer: &Connection,
    watch: &WalWatch,
    policy: WalPolicy,
) -> Result<bool, HubStoreError> {
    if watch.wal_bytes() < policy.forced {
        return Ok(false);
    }
    {
        let mut last = watch.last_forced.lock().unwrap_or_else(|p| p.into_inner());
        if last.is_some_and(|t| t.elapsed() < RESTART_BACKOFF) {
            return Ok(false);
        }
        *last = Some(std::time::Instant::now());
    }
    watch.forced.fetch_add(1, Ordering::Relaxed);
    restart(writer, watch)
}

/// One step of the checkpoint task on its own connection: a PASSIVE checkpoint if `watch` has
/// `policy.passive` bytes pending or the WAL holds `policy.restart`. Returns whether it ran.
pub fn passive_checkpoint(
    conn: &Connection,
    watch: &WalWatch,
    policy: WalPolicy,
) -> Result<bool, HubStoreError> {
    if !watch.due(policy) {
        return Ok(false);
    }
    let (log, done): (i64, i64) = conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
        Ok((r.get(1)?, r.get(2)?))
    })?;
    watch.passive.fetch_add(1, Ordering::Relaxed);
    let log = u64::try_from(log).unwrap_or(0);
    watch.frames.store(log, Ordering::Relaxed);
    watch
        .checkpointed
        .store(u64::try_from(done).unwrap_or(0).min(log), Ordering::Relaxed);
    Ok(true)
}

/// True once the WAL holds `policy.restart` bytes: PASSIVE cannot make it start over while
/// writes go on, so the task runs [`restart_wal`] as a writer job.
pub fn restart_due(watch: &WalWatch, policy: WalPolicy) -> bool {
    watch.wal_bytes() >= policy.restart
}

/// A RESTART checkpoint on the writer's connection, between two of its transactions (right
/// after a PASSIVE one, it copies what came since): the next commit starts the WAL over.
pub fn restart_wal(writer: &Connection, watch: &WalWatch) -> Result<bool, HubStoreError> {
    let done = restart(writer, watch)?;
    if done {
        watch.restarts.fetch_add(1, Ordering::Relaxed);
    }
    Ok(done)
}

/// How long the task waits after a RESTART a reader kept busy, and the writer between two
/// forced ones.
pub const RESTART_BACKOFF: std::time::Duration = std::time::Duration::from_secs(5);

/// The writer's lock wait, restored after a RESTART.
pub const WRITER_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// `wal_checkpoint(RESTART)` without waiting: a reader holding the WAL makes it busy at once
/// instead of holding the writer (SPEC.md "Ingest queue", Storage).
fn restart(writer: &Connection, watch: &WalWatch) -> Result<bool, HubStoreError> {
    writer.busy_timeout(std::time::Duration::ZERO)?;
    let r = writer.query_row("PRAGMA wal_checkpoint(RESTART)", [], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    });
    writer.busy_timeout(WRITER_BUSY_TIMEOUT)?;
    let (busy, log, done) = r?;
    let (log, done) = (
        u64::try_from(log).unwrap_or(0),
        u64::try_from(done).unwrap_or(0),
    );
    // A completed RESTART leaves nothing to copy: the next commit starts the WAL over.
    let left = if busy == 0 { 0 } else { log };
    watch.frames.store(left, Ordering::Relaxed);
    watch
        .checkpointed
        .store(if busy == 0 { 0 } else { done.min(log) }, Ordering::Relaxed);
    Ok(busy == 0)
}

/// The checkpoint task's connection: read-write, waiting up to 10 s for a lock.
pub fn open_checkpointer(path: &std::path::Path) -> Result<Connection, HubStoreError> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    Ok(conn)
}
