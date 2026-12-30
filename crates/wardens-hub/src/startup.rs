//! The hub before it is ready (SPEC.md "Signals, timeouts and versions"): it listens at once,
//! `/v1/health` reports what it is doing, and every other route answers `Unavailable` until the
//! store is open, migrated and swept and the elections are resumed.
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Serialize;
use tower::ServiceExt;
use tower_http::cors::CorsLayer;
use wardens_protocol::wire::{ErrorCode, routes};

use crate::api::ApiErr;
use crate::error::api_error;

/// What the start-up is doing: `migrating` while the schema of hub.db is upgraded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Starting,
    Migrating,
}

/// The `/v1/health` body before the hub is ready; `done` and `total` count rows where known.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Step {
    pub status: Phase,
    pub step: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub done: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    /// Seconds since the step began.
    pub secs: u64,
}

struct Current {
    phase: Phase,
    step: String,
    done: Option<u64>,
    total: Option<u64>,
    since: Instant,
}

/// The start-up's current step, shared by the store, `/v1/health` and the progress log.
#[derive(Clone)]
pub struct Progress {
    current: Arc<Mutex<Current>>,
    /// Test hook: each migrating step, once reported, waits this long before it runs.
    #[cfg(feature = "test-hooks")]
    pub(crate) migration_delay: Option<Duration>,
}

impl Default for Progress {
    fn default() -> Self {
        Progress {
            current: Arc::new(Mutex::new(Current {
                phase: Phase::Starting,
                step: "opening the database".into(),
                done: None,
                total: None,
                since: Instant::now(),
            })),
            #[cfg(feature = "test-hooks")]
            migration_delay: None,
        }
    }
}

impl Progress {
    fn current(&self) -> std::sync::MutexGuard<'_, Current> {
        self.current.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Begins a step of `total` rows (`None`: not known).
    pub fn step(&self, phase: Phase, step: impl Into<String>, total: Option<u64>) {
        *self.current() = Current {
            phase,
            step: step.into(),
            done: total.map(|_| 0),
            total,
            since: Instant::now(),
        };
        #[cfg(feature = "test-hooks")]
        if let (Phase::Migrating, Some(d)) = (phase, self.migration_delay) {
            std::thread::sleep(d);
        }
    }

    /// Rows of the current step done so far.
    pub fn done(&self, done: u64) {
        self.current().done = Some(done);
    }

    pub fn snapshot(&self) -> Step {
        let c = self.current();
        Step {
            status: c.phase,
            step: c.step.clone(),
            done: c.done,
            total: c.total,
            secs: c.since.elapsed().as_secs(),
        }
    }
}

/// How often the start-up logs its progress.
pub const LOG_EVERY: Duration = Duration::from_secs(10);

/// Logs the current step every [`LOG_EVERY`] at `info`: rows done, their rate and, with a known
/// total, the time left. Runs until aborted.
pub(crate) async fn log_progress(progress: Progress) {
    let mut tick = tokio::time::interval(LOG_EVERY);
    tick.tick().await;
    let mut last: Option<(String, u64)> = None;
    loop {
        tick.tick().await;
        let s = progress.snapshot();
        let done = s.done.unwrap_or(0);
        let rate = match &last {
            Some((step, before)) if *step == s.step => {
                done.saturating_sub(*before) / LOG_EVERY.as_secs()
            }
            _ => done / s.secs.max(1),
        };
        let eta = s
            .total
            .filter(|_| rate > 0)
            .map(|t| t.saturating_sub(done) / rate);
        tracing::info!(
            status = ?s.status,
            step = %s.step,
            done = s.done,
            total = s.total,
            rows_per_s = rate,
            eta_s = eta,
            step_s = s.secs,
            "hub starting"
        );
        last = Some((s.step, done));
    }
}

/// The service on the listener: the start-up answers until `ready` holds the hub's router.
#[derive(Clone)]
pub(crate) struct Gate {
    pub(crate) ready: Arc<OnceLock<Router>>,
    starting: Router,
}

impl Gate {
    /// Each route keeps the CORS policy it has once the hub is ready (`api::router`).
    pub(crate) fn new(
        progress: Progress,
        cors: Option<CorsLayer>,
        write_cors: Option<CorsLayer>,
    ) -> Gate {
        let health = get(move || {
            let p = progress.clone();
            async move { axum::Json(p.snapshot()).into_response() }
        });
        let refuse = || async { starting_refusal() };
        let read = Router::new()
            .route(routes::HEALTH, health)
            .route(routes::METADATA, get(refuse))
            .fallback(refuse);
        let mut posts = Router::new();
        for path in [
            routes::ELECTIONS,
            routes::BATCHES,
            routes::CLOSE,
            routes::EXTEND,
        ] {
            posts = posts.route(path, post(refuse));
        }
        let posts = posts.route(
            routes::METADATA,
            post(refuse).options(|| async { StatusCode::NO_CONTENT }),
        );
        let session = Router::new().route(routes::SESSION, get(refuse));
        let starting = crate::api::layered(session, posts, read, cors, write_cors);
        Gate {
            ready: Arc::default(),
            starting,
        }
    }

    pub(crate) fn router(self) -> Router {
        Router::new().fallback(move |req: Request<Body>| {
            let gate = self.clone();
            async move {
                let router = gate.ready.get().unwrap_or(&gate.starting).clone();
                match router.oneshot(req).await {
                    Ok(r) => r,
                    Err(never) => match never {},
                }
            }
        })
    }
}

/// Every route but the health one, warden sessions included, while the hub starts.
fn starting_refusal() -> Response {
    ApiErr(api_error(ErrorCode::Unavailable, "hub is starting"), None).into_response()
}
