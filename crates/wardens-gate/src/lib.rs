//! `wardens-gate` (SPEC.md "Gate"): mails invitation links for e-mail elections and issues CSP
//! credentials behind a proof-of-work challenge for open ones, under abuse limits. It reaches
//! its one hub over HTTP and trusts it for the election's state and census only after checking
//! them against the params; it never logs a request body, a seed or a link.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod api;
pub mod challenge;
pub mod error;
pub mod limits;
pub mod mail;
pub mod retention;
pub mod store;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow};
use axum::http::{HeaderValue, Method, header};
use tower_http::cors::{AllowOrigin, CorsLayer};
use wardens_protocol::credential::CspPublicKey;
use wardens_sdk::HubClient;
use zeroize::Zeroizing;

use crate::limits::Buckets;
use crate::mail::Mailer;
use crate::store::Store;

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// The gate's caps (flags with defaults).
#[derive(Clone, Debug)]
pub struct Limits {
    pub max_body_bytes: usize,
    pub burst: u32,
    pub per_minute: u32,
    pub credentials_per_ip_hour: u64,
    pub invitations_per_election: u64,
    pub mails_per_address: u64,
    pub mails_per_day: u64,
    pub mails_per_month: u64,
    pub challenge_max_number: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_body_bytes: 64 * 1024,
            burst: 30,
            per_minute: 60,
            credentials_per_ip_hour: 60,
            invitations_per_election: 50,
            mails_per_address: 2,
            mails_per_day: 100,
            mails_per_month: 1_000,
            challenge_max_number: 50_000,
        }
    }
}

/// How mail leaves: Resend (`RESEND_API_KEY` and `MAIL_FROM`), an outbox directory, or none.
pub enum MailConfig {
    None,
    Resend {
        key: Zeroizing<String>,
        from: String,
        url: String,
    },
    Outbox(PathBuf),
}

pub struct GateConfig {
    pub listen: SocketAddr,
    pub hub: String,
    /// What `/config` reports as the hub; `None`: `hub`.
    pub public_hub: Option<String>,
    /// The voting app's base URL; links are `<vote_url>/vote/<id>#<seed>`.
    pub vote_url: String,
    pub cors_origins: Vec<String>,
    pub data_dir: PathBuf,
    pub mail: MailConfig,
    pub abuse_contact: String,
    pub client_ip_header: Option<String>,
    pub limits: Limits,
    /// Unix seconds; tests move it.
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl GateConfig {
    pub fn new(hub: &str, vote_url: &str, data_dir: PathBuf) -> GateConfig {
        GateConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            hub: hub.into(),
            public_hub: None,
            vote_url: vote_url.into(),
            cors_origins: Vec::new(),
            data_dir,
            mail: MailConfig::None,
            abuse_contact: "the operator of this service".into(),
            client_ip_header: None,
            limits: Limits::default(),
            clock: Arc::new(|| now_ms() / 1000),
        }
    }
}

pub(crate) struct Inner {
    pub hub_url: String,
    pub hub: HubClient,
    pub vote_url: String,
    pub csp_seed: Zeroizing<[u8; 32]>,
    pub csp_pk: CspPublicKey,
    pub hmac_key: Zeroizing<[u8; 32]>,
    pub store: Store,
    pub mailer: Option<Mailer>,
    pub abuse_contact: String,
    pub client_ip_header: Option<String>,
    pub limits: Limits,
    pub buckets: Buckets,
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

pub(crate) type State = Arc<Inner>;

/// A running gate.
pub struct GateHandle {
    pub addr: SocketAddr,
    pub csp_public_key: CspPublicKey,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
    sweeper: tokio::task::JoinHandle<()>,
    state: State,
}

impl GateHandle {
    pub async fn shutdown(mut self) {
        self.sweeper.abort();
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = (&mut self.task).await;
    }

    /// Runs one retention sweep now (SPEC.md "Retention"); returns the elections forgotten.
    pub async fn sweep(&self) -> anyhow::Result<Vec<wardens_protocol::ElectionId>> {
        retention::sweep(&self.state).await
    }
}

/// `dir` exists with mode 0700.
fn private_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("making {} private", dir.display()))?;
    }
    Ok(())
}

/// The 32-byte secret in `path`, created from the OS CSPRNG (mode 0600) on first start.
fn secret(path: &Path) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    if let Ok(bytes) = std::fs::read(path) {
        let bytes = Zeroizing::new(bytes);
        let mut out = Zeroizing::new([0u8; 32]);
        if bytes.len() != 32 {
            return Err(anyhow!("{} is not 32 bytes", path.display()));
        }
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    let out = Zeroizing::new(wardens_crypto::random_bytes::<32>());
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .and_then(|mut f| f.write_all(&out[..]))
            .with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(out)
}

/// The CORS layer for the voting app's origins: each a bare `http(s)://host[:port]`, no `*`.
fn cors(origins: &[String]) -> anyhow::Result<Option<CorsLayer>> {
    if origins.is_empty() {
        return Ok(None);
    }
    let list = origins
        .iter()
        .map(|o| {
            let rest = o
                .strip_prefix("https://")
                .or_else(|| o.strip_prefix("http://"))
                .filter(|r| !r.is_empty() && !r.contains(['/', '?', '#', '@', ' ', '*']));
            rest.and_then(|_| HeaderValue::from_str(o).ok())
                .ok_or_else(|| anyhow!("cors origin {o:?} is not an http(s)://host[:port] origin"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(Some(
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(list))
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers([header::CONTENT_TYPE])
            .expose_headers([header::RETRY_AFTER])
            .max_age(Duration::from_secs(600)),
    ))
}

/// Opens the data dir and the store, loads or creates the keys and serves until shut down.
pub async fn run(config: GateConfig) -> anyhow::Result<GateHandle> {
    private_dir(&config.data_dir)?;
    let csp_seed = secret(&config.data_dir.join("csp.seed"))?;
    let hmac_key = secret(&config.data_dir.join("hmac.key"))?;
    let csp_pk = csp::CspSigningKey::from_seed(&csp_seed).public_key();
    let store = Store::open(&config.data_dir.join("gate.db")).context("opening gate.db")?;
    let mailer = match config.mail {
        MailConfig::None => None,
        MailConfig::Resend { key, from, url } => Some(Mailer::Resend {
            client: reqwest::Client::builder()
                .user_agent(concat!("wardens-gate/", env!("CARGO_PKG_VERSION")))
                .build()?,
            url,
            key,
            from,
        }),
        MailConfig::Outbox(dir) => {
            private_dir(&dir)?;
            tracing::warn!(dir = %dir.display(), "mail goes to an outbox directory, with every voting link: tests only");
            Some(Mailer::Outbox {
                dir,
                seq: Default::default(),
            })
        }
    };
    let hub = HubClient::new(&config.hub, Duration::from_secs(15))
        .map_err(|e| anyhow!("hub client: {e}"))?;
    let state: State = Arc::new(Inner {
        hub_url: (config.public_hub.as_deref().unwrap_or(&config.hub))
            .trim_end_matches('/')
            .to_string(),
        hub,
        vote_url: config.vote_url.trim_end_matches('/').to_string(),
        csp_seed,
        csp_pk: csp_pk.clone(),
        hmac_key,
        store,
        mailer,
        abuse_contact: config.abuse_contact,
        client_ip_header: config.client_ip_header,
        buckets: Buckets::new(config.limits.burst, config.limits.per_minute),
        limits: config.limits,
        clock: config.clock,
    });
    let sweeper = tokio::spawn(retention::run(state.clone()));
    let app = api::router(state.clone(), cors(&config.cors_origins)?);
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let serve = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = rx.await;
        });
        if let Err(e) = serve.await {
            tracing::error!(error = %e, "gate server stopped");
        }
    });
    tracing::info!(%addr, "gate listening");
    Ok(GateHandle {
        addr,
        csp_public_key: csp_pk,
        shutdown: Some(tx),
        task,
        sweeper,
        state,
    })
}
