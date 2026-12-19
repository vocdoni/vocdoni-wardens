//! The purge of terminal elections (SPEC.md "Retention"), on its own task: at start-up once the
//! hub serves, after each terminal transaction and every minute. Each purge transaction and each
//! `incremental_vacuum` step is one job of the writer, so other elections' writes go in between.
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use wardens_protocol::ElectionId;
use wardens_protocol::vacuum::VacuumPace;
use wardens_protocol::wire::hex32;

use crate::error::HubError;
use crate::{AppState, now_ms, store};

/// Longest wait between passes.
pub const PURGE_POLL: Duration = Duration::from_secs(60);

pub(crate) async fn run(app: AppState) {
    #[cfg(feature = "test-hooks")]
    if app.config.hold_purge {
        return;
    }
    loop {
        match purge_all(&app).await {
            Ok(_) | Err(HubError::Stopped) => {}
            Err(e) => tracing::warn!(error = %e, "purge failed; retrying"),
        }
        tokio::select! {
            biased;
            _ = app.dead.wait() => return,
            _ = app.purge_wake.notified() => {}
            _ = tokio::time::sleep(PURGE_POLL) => {}
        }
    }
}

/// Purges every terminal election whose purge has not ended, then gives the space back and
/// truncates the WAL. Returns the elections purged.
pub async fn purge_all(app: &AppState) -> Result<Vec<ElectionId>, HubError> {
    let todo = app.db.read(store::unpurged).await?;
    for eid in &todo {
        let (eid, started, mut steps) = (*eid, Instant::now(), 1u32);
        while !app
            .db
            .write(move |c| store::purge_step(c, &eid, now_ms()))
            .await?
        {
            steps += 1;
        }
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::info!(election = %hex32(&eid), steps, ms, "election data purged");
    }
    // Also after a stop between a purge and its vacuum: the free list says what is left.
    let freed = give_back(app).await?;
    if (freed > 0 || !todo.is_empty()) && !app.db.write(store::truncate_wal).await? {
        tracing::debug!("WAL not truncated after a purge: a reader holds it");
    }
    Ok(todo)
}

/// How often a paused vacuum looks again for batches in flight.
const PAUSE_POLL: Duration = Duration::from_millis(20);

/// `incremental_vacuum` steps paced to a hold budget ([`VacuumPace`]), each followed by a pause
/// as long as itself and none while a batch is offered or committed; returns the pages freed and
/// logs a run that freed any.
async fn give_back(app: &AppState) -> Result<i64, HubError> {
    let mut pace = VacuumPace::default();
    loop {
        if app.offers_in_flight.load(Ordering::Acquire) > 0 {
            tokio::select! {
                biased;
                _ = app.dead.wait() => return Err(HubError::Stopped),
                _ = tokio::time::sleep(PAUSE_POLL) => continue,
            }
        }
        let n = pace.pages();
        #[cfg(feature = "test-hooks")]
        let hook = app.config.slow_vacuum_step.clone();
        // The hold is the writer job's run, not its wait in the writer's queue.
        let (pages, held) = app
            .db
            .write(move |c| {
                let started = Instant::now();
                #[cfg(feature = "test-hooks")]
                if let Some(h) = &hook {
                    h(n);
                }
                Ok((store::vacuum_step(c, n)?, started.elapsed()))
            })
            .await?;
        if pages == 0 {
            break;
        }
        let pause = pace.record(pages, held);
        tokio::select! {
            biased;
            _ = app.dead.wait() => return Err(HubError::Stopped),
            _ = tokio::time::sleep(pause) => {}
        }
    }
    if pace.freed > 0 {
        tracing::info!(
            pages = pace.freed,
            steps = pace.steps,
            held_ms = u64::try_from(pace.held.as_millis()).unwrap_or(u64::MAX),
            max_hold_ms = u64::try_from(pace.max_hold.as_millis()).unwrap_or(u64::MAX),
            "incremental vacuum gave space back"
        );
    }
    Ok(pace.freed)
}
