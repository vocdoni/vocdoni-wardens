//! The purge of terminal elections (SPEC.md "Retention"), on its own task: at start-up once the
//! hub serves, after each terminal transaction and every minute. Each purge transaction and each
//! `incremental_vacuum` step is one job of the writer, so other elections' writes go in between.
//! The envelope files of the proof purge are written off the writer.
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use wardens_protocol::ElectionId;
use wardens_protocol::vacuum::VacuumPace;
use wardens_protocol::wire::hex32;

use crate::bodies::FileBodies;
use crate::error::HubError;
use crate::{AppState, now_ms, store};

/// Longest wait between passes.
pub const PURGE_POLL: Duration = Duration::from_secs(60);
/// Longest vacuum pass, and the wait before the next while a vacuum is unfinished, so purges
/// are never held up behind it.
pub const VACUUM_PASS: Duration = Duration::from_secs(5);
pub const VACUUM_RETRY: Duration = Duration::from_secs(1);

pub(crate) async fn run(app: AppState) {
    #[cfg(feature = "test-hooks")]
    if app.config.hold_purge {
        return;
    }
    let mut pace = VacuumPace::default();
    loop {
        let wait = match purge_all(&app, &mut pace).await {
            Ok((_, false)) => VACUUM_RETRY,
            Ok(_) | Err(HubError::Stopped) => PURGE_POLL,
            Err(e) => {
                tracing::warn!(error = %e, "purge failed; retrying");
                PURGE_POLL
            }
        };
        tokio::select! {
            biased;
            _ = app.dead.wait() => return,
            _ = app.purge_wake.notified() => {}
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

/// Purges every terminal election whose purge has not ended, then goes on with the vacuum run
/// `pace` and, once it ends, owes the WAL a truncation. Returns the elections purged and whether
/// the vacuum ended; one whose purge fails is logged, left for the next pass and stops no other.
pub async fn purge_all(
    app: &AppState,
    pace: &mut VacuumPace,
) -> Result<(Vec<ElectionId>, bool), HubError> {
    let todo = app.db.read(store::unpurged).await?;
    let failed = |eid: &ElectionId, e: HubError| match e {
        HubError::Stopped => Err(e),
        e => {
            tracing::warn!(election = %hex32(eid), error = %e, "purge failed; retrying later");
            Ok(())
        }
    };
    // Every election's ciphertexts first: a copy of its key opens them until they are gone.
    let mut erased = Vec::with_capacity(todo.len());
    for eid in todo {
        match purge_cts(app, eid).await {
            Ok(()) => erased.push(eid),
            Err(e) => failed(&eid, e)?,
        }
    }
    let mut done = Vec::with_capacity(erased.len());
    for eid in erased {
        match purge_one(app, eid).await {
            Ok(()) => done.push(eid),
            Err(e) => failed(&eid, e)?,
        }
    }
    // Also after a stop between a purge and its vacuum: the free list says what is left.
    let Some(freed) = give_back(app, pace).await? else {
        return Ok((done, false));
    };
    if freed > 0 || !done.is_empty() {
        app.wal.owe_truncate();
    }
    Ok((done, true))
}

/// Deletes the ciphertext rows of one election in steps paced to the vacuum's hold budget, rows in
/// place of pages, each followed by a pause as long as itself; custody never holds it up.
async fn purge_cts(app: &AppState, eid: ElectionId) -> Result<(), HubError> {
    let mut pace = VacuumPace::default();
    loop {
        let n = pace.pages();
        #[cfg(feature = "test-hooks")]
        let hook = app.config.slow_cts_step.clone();
        let (rows, held) = app
            .db
            .write_held(move |c| {
                #[cfg(feature = "test-hooks")]
                if let Some(h) = &hook {
                    h(n);
                }
                store::purge_cts(c, &eid, n)
            })
            .await?;
        if rows == 0 {
            break;
        }
        pause(
            app,
            pace.record(i64::try_from(rows).unwrap_or(i64::MAX), held),
        )
        .await?;
    }
    if pace.freed > 0 {
        tracing::info!(
            election = %hex32(&eid),
            rows = pace.freed,
            steps = pace.steps,
            held_ms = crate::metrics::ms(pace.held),
            max_hold_ms = crate::metrics::ms(pace.max_hold),
            "ciphertext rows deleted"
        );
    }
    Ok(())
}

/// Every other purge step of one election, each followed by a pause as long as it held the writer,
/// so other elections' writes get at least half the time.
async fn purge_one(app: &AppState, eid: ElectionId) -> Result<(), HubError> {
    let (started, mut steps) = (Instant::now(), 0u32);
    let files = app.db.files().ok_or(HubError::Stopped)?;
    match purge_proofs(app, &files, eid).await {
        // The steps below purge the rest, then try the proofs again.
        Err(e) if !matches!(e, HubError::Stopped) => {
            tracing::warn!(election = %hex32(&eid), error = %e, "proofs not purged off the writer");
        }
        r => r?,
    }
    loop {
        let f = files.clone();
        let (ended, held) = app
            .db
            .write_held(move |c| store::purge_step_with(c, &f, &eid, now_ms()))
            .await?;
        if ended {
            break;
        }
        steps += 1;
        pause(app, held).await?;
    }
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::info!(election = %hex32(&eid), steps, ms, "election data purged");
    Ok(())
}

/// Sleeps `d`, or ends the pass if the hub stops.
async fn pause(app: &AppState, d: Duration) -> Result<(), HubError> {
    tokio::select! {
        biased;
        _ = app.dead.wait() => Err(HubError::Stopped),
        _ = tokio::time::sleep(d) => Ok(()),
    }
}

/// Purges the ballot proofs the audit of `eid` does not need, a chunk at a time: each chunk is read
/// on a reader and its envelope files are written and fsynced off the writer, whose job only marks
/// the bodies and unlinks their files.
async fn purge_proofs(
    app: &AppState,
    files: &std::sync::Arc<FileBodies>,
    eid: ElectionId,
) -> Result<(), HubError> {
    loop {
        let f = files.clone();
        let next = app.db.query(move |c| store::next_proofs(c, &f, &eid));
        let Some(mut chunk) = next.await? else {
            return Ok(());
        };
        let f = files.clone();
        let written = tokio::task::spawn_blocking(move || {
            chunk.write_envs(&f)?;
            Ok::<_, store::HubStoreError>(chunk)
        })
        .await
        .map_err(|e| HubError::Join(e.to_string()))?;
        if app.dead.is_dead() {
            return Err(HubError::Stopped);
        }
        let (chunk, f) = (written?, files.clone());
        let ((), held) = app.db.write_held(move |c| chunk.mark(c, &f)).await?;
        pause(app, held).await?;
    }
}

/// `incremental_vacuum` steps paced to a hold budget ([`VacuumPace`]), each followed by a pause
/// as long as itself, for at most [`VACUUM_PASS`] and none while a batch is offered or committed.
/// Returns the run's pages freed once it ends (and logs it), `None` while it goes on.
async fn give_back(app: &AppState, pace: &mut VacuumPace) -> Result<Option<i64>, HubError> {
    let started = Instant::now();
    loop {
        if app.offers_in_flight.load(Ordering::Acquire) > 0 || started.elapsed() > VACUUM_PASS {
            return Ok(None);
        }
        let n = pace.pages();
        #[cfg(feature = "test-hooks")]
        let hook = app.config.slow_vacuum_step.clone();
        // The hold is the writer job's run and checkpoint, not its wait in the writer's queue.
        let (pages, held) = app
            .db
            .write_held(move |c| {
                #[cfg(feature = "test-hooks")]
                if let Some(h) = &hook {
                    h(n);
                }
                store::vacuum_step(c, n)
            })
            .await?;
        if pages == 0 {
            let run = std::mem::take(pace);
            if run.freed > 0 {
                tracing::info!(
                    pages = run.freed,
                    steps = run.steps,
                    held_ms = u64::try_from(run.held.as_millis()).unwrap_or(u64::MAX),
                    max_hold_ms = u64::try_from(run.max_hold.as_millis()).unwrap_or(u64::MAX),
                    "incremental vacuum gave space back"
                );
            }
            return Ok(Some(run.freed));
        }
        pause(app, pace.record(pages, held)).await?;
    }
}
