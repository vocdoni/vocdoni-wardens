//! The explorer's own read-only connections (SPEC.md "Explorer API", Reads): apart from the
//! protocol's readers, with an authorizer that refuses the `cts` table, a per-request work
//! budget and bounded admission, so explorer traffic cannot starve protocol reads.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::Connection;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use tokio::sync::Semaphore;

use super::error::ExplorerError;
use crate::store::{self, HubStoreError};

/// Explorer queries running at once: one per connection.
pub const READERS: usize = 2;
/// Explorer requests that may wait for a connection; the next one is busy at once.
pub const WAITING: usize = 16;
/// Longest wait for a connection before busy.
pub const WAIT: Duration = Duration::from_secs(2);
/// SQLite VM instructions between two calls of the progress handler.
const PROGRESS_OPS: i32 = 1000;

/// Only what a SELECT needs, and never a column of `cts` or `cts_v19`
/// (private ciphertexts) or `cts_keys`.
fn authorize(ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Read { table_name, .. }
            if table_name.to_ascii_lowercase().starts_with("cts") =>
        {
            Authorization::Deny
        }
        AuthAction::Read { .. }
        | AuthAction::Select
        | AuthAction::Function { .. }
        | AuthAction::Recursive
        | AuthAction::Transaction { .. } => Authorization::Allow,
        _ => Authorization::Deny,
    }
}

struct Reader {
    conn: Connection,
    /// Progress-handler calls of the current request.
    steps: Arc<AtomicU64>,
}

/// A read-only connection with the explorer's authorizer and a progress handler that interrupts
/// a request after `budget` VM instructions.
fn open_reader(path: &std::path::Path, budget: u64) -> Result<Reader, HubStoreError> {
    let mut conn = store::open_reader(path)?;
    conn.authorizer(Some(authorize))?;
    let steps = Arc::new(AtomicU64::new(0));
    let calls = budget / u64::from(PROGRESS_OPS.unsigned_abs());
    let s = steps.clone();
    conn.progress_handler(
        PROGRESS_OPS,
        Some(move || s.fetch_add(1, Ordering::Relaxed) >= calls),
    )?;
    Ok(Reader { conn, steps })
}

struct Pool {
    idle: Mutex<Vec<Reader>>,
}

impl Pool {
    fn take(&self) -> Option<Reader> {
        self.idle.lock().unwrap_or_else(|p| p.into_inner()).pop()
    }

    fn give(&self, r: Reader) {
        self.idle.lock().unwrap_or_else(|p| p.into_inner()).push(r);
    }
}

/// A reader out of the pool; dropping it gives it back, so a panicking query keeps its connection.
struct Lease {
    pool: Arc<Pool>,
    reader: Option<Reader>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(r) = self.reader.take() {
            self.pool.give(r);
        }
    }
}

/// The explorer's connections and admission: [`READERS`] run, [`WAITING`] wait at most
/// [`WAIT`], the rest are busy.
pub struct Readers {
    pool: Arc<Pool>,
    running: Arc<Semaphore>,
    admitted: Arc<Semaphore>,
    #[cfg(feature = "test-hooks")]
    delay: Option<Duration>,
}

impl Readers {
    /// Opens [`READERS`] connections to the hub DB at `path`; call off the async runtime.
    pub fn open(path: &std::path::Path, budget: u64) -> Result<Readers, HubStoreError> {
        let idle = (0..READERS)
            .map(|_| open_reader(path, budget))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Readers {
            pool: Arc::new(Pool {
                idle: Mutex::new(idle),
            }),
            running: Arc::new(Semaphore::new(READERS)),
            admitted: Arc::new(Semaphore::new(READERS + WAITING)),
            #[cfg(feature = "test-hooks")]
            delay: None,
        })
    }

    /// Test hook: every query first holds its connection for `delay`.
    #[cfg(feature = "test-hooks")]
    pub fn with_delay(self, delay: Option<Duration>) -> Readers {
        Readers { delay, ..self }
    }

    /// Runs `f` in one read transaction (a single snapshot) on an explorer connection. The
    /// permits live in the blocking closure, so a request whose client left still counts until
    /// its query ends.
    pub async fn read<T, F>(&self, f: F) -> Result<T, ExplorerError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, ExplorerError> + Send + 'static,
    {
        let busy = || ExplorerError::busy("the explorer is busy");
        let admitted = self
            .admitted
            .clone()
            .try_acquire_owned()
            .map_err(|_| busy())?;
        let running = match tokio::time::timeout(WAIT, self.running.clone().acquire_owned()).await {
            Ok(Ok(p)) => p,
            _ => return Err(busy()),
        };
        let pool = self.pool.clone();
        #[cfg(feature = "test-hooks")]
        let delay = self.delay;
        tokio::task::spawn_blocking(move || {
            let _permits = (admitted, running);
            #[cfg(feature = "test-hooks")]
            if let Some(d) = delay {
                std::thread::sleep(d);
            }
            let reader = pool.take();
            let lease = Lease { pool, reader };
            let reader = (lease.reader.as_ref())
                .ok_or_else(|| ExplorerError::internal("explorer reader pool"))?;
            reader.steps.store(0, Ordering::Relaxed);
            match reader.conn.unchecked_transaction() {
                Ok(tx) => f(&tx),
                Err(e) => Err(e.into()),
            }
        })
        .await
        .map_err(ExplorerError::internal)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hub.db");
        store::open(&path).unwrap();
        path
    }

    /// AC3: no statement that reads `cts` can be prepared on an explorer connection, whatever
    /// its form; other tables read fine.
    #[test]
    fn the_authorizer_refuses_every_read_of_cts() {
        let r = open_reader(&db("explorer-auth"), u64::MAX).unwrap();
        for sql in [
            "SELECT ct FROM cts",
            "SELECT key FROM cts_keys",
            "SELECT count(*) FROM cts",
            "SELECT 1 FROM cts WHERE idx = 1",
            "SELECT * FROM CTS",
            "SELECT (SELECT ct FROM cts LIMIT 1)",
            "SELECT e.state FROM elections e JOIN cts c ON c.election_id = e.election_id",
            "WITH x AS (SELECT ct FROM main.cts) SELECT * FROM x",
        ] {
            let e = r.conn.prepare(sql).err().unwrap_or_else(|| panic!("{sql}"));
            let auth = Some(rusqlite::ErrorCode::AuthorizationForStatementDenied);
            assert_eq!(e.sqlite_error_code(), auth, "{sql}: {e}");
        }
        assert!(r.conn.prepare("SELECT count(*) FROM elections").is_ok());
        for sql in [
            "PRAGMA query_only = OFF",
            "ATTACH 'x.db' AS x",
            "DELETE FROM elections",
        ] {
            assert!(r.conn.prepare(sql).is_err(), "{sql}");
        }
    }

    /// A query over the budget is interrupted and answered 5031, which is not retryable.
    #[tokio::test]
    async fn a_query_over_the_work_budget_is_over_budget() {
        let path = db("explorer-budget");
        let readers = Readers::open(&path, 10_000).unwrap();
        let sql =
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000000)
                   SELECT count(*) FROM n";
        let e = readers
            .read(move |c| Ok(c.query_row(sql, [], |r| r.get::<_, i64>(0))?))
            .await
            .unwrap_err();
        assert_eq!(e.code, super::super::error::Code::OverBudget);
        let resp = axum::response::IntoResponse::into_response(e);
        assert_eq!(resp.status(), 503);
        assert!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .is_none()
        );
        // The budget is per request: a small query on the same connection still runs.
        for _ in 0..2 * READERS {
            let n = readers
                .read(|c| {
                    Ok(c.query_row("SELECT count(*) FROM elections", [], |r| r.get::<_, i64>(0))?)
                })
                .await
                .unwrap();
            assert_eq!(n, 0);
        }
    }

    /// Two run, sixteen wait, the next is busy at once; a waiter gives up after `WAIT`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn admission_is_bounded() {
        let readers = Arc::new(Readers::open(&db("explorer-admission"), u64::MAX).unwrap());
        let gate = Arc::new(std::sync::Barrier::new(READERS + 1));
        let mut running = Vec::new();
        for _ in 0..READERS {
            let (r, g) = (readers.clone(), gate.clone());
            running.push(tokio::spawn(async move {
                r.read(move |_| {
                    g.wait();
                    Ok(())
                })
                .await
            }));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut waiting = Vec::new();
        for _ in 0..WAITING {
            let r = readers.clone();
            waiting.push(tokio::spawn(async move { r.read(|_| Ok(())).await }));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let e = readers.read(|_| Ok(())).await.unwrap_err();
        assert_eq!(
            e.code,
            super::super::error::Code::Busy,
            "over the queue: at once"
        );
        for w in waiting {
            let e = w.await.unwrap().unwrap_err();
            assert_eq!(e.code, super::super::error::Code::Busy, "waited past WAIT");
        }
        let g = gate.clone();
        tokio::task::spawn_blocking(move || g.wait()).await.unwrap();
        for r in running {
            r.await.unwrap().unwrap();
        }
        readers.read(|_| Ok(())).await.unwrap();
    }

    /// A panicking query is answered internal and its connection goes back to the pool.
    #[tokio::test]
    async fn a_panicking_query_keeps_its_connection() {
        let readers = Readers::open(&db("explorer-panic"), u64::MAX).unwrap();
        for _ in 0..READERS + 1 {
            let e = readers
                .read(|_| -> Result<(), ExplorerError> { panic!("query panics") })
                .await
                .unwrap_err();
            assert_eq!(e.code, super::super::error::Code::Internal);
        }
        for _ in 0..2 * READERS {
            let n = readers
                .read(|c| {
                    Ok(c.query_row("SELECT count(*) FROM elections", [], |r| r.get::<_, i64>(0))?)
                })
                .await
                .unwrap();
            assert_eq!(n, 0);
        }
        assert_eq!(readers.pool.idle.lock().unwrap().len(), READERS);
    }
}
