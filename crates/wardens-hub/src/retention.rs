//! The purge of terminal elections (SPEC.md "Retention"), on its own task: at start-up once the
//! hub serves, after each terminal transaction and every minute. Each purge transaction and each
//! `incremental_vacuum` step is one job of the writer, so other elections' writes go in between.
use std::time::{Duration, Instant};

use wardens_protocol::ElectionId;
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
    let mut freed = 0;
    loop {
        let started = Instant::now();
        let pages = app.db.write(store::vacuum_step).await?;
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if ms > 1000 {
            tracing::warn!(
                pages,
                ms,
                "incremental vacuum step held the writer over 1 s"
            );
        }
        if pages == 0 {
            break;
        }
        freed += pages;
    }
    if (freed > 0 || !todo.is_empty()) && !app.db.write(store::truncate_wal).await? {
        tracing::debug!("WAL not truncated after a purge: a reader holds it");
    }
    Ok(todo)
}
