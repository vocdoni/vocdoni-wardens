//! `wardens-hub`: the hub daemon. The warden registry is admin config only (D2): a file in the
//! `parse_warden_list` format (`<slh_pk hex> <display name>` per line).
#![forbid(unsafe_code)]
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, anyhow};
use clap::Parser;
use tracing_subscriber::EnvFilter;
use wardens_hub::{HubConfig, RegisteredWarden};
use wardens_protocol::params::parse_warden_list;

#[derive(Parser, Debug)]
#[command(name = "wardens-hub", version, about = "Shamir wardens hub")]
struct Args {
    /// Listen address (port 0 picks a free port).
    #[arg(long, default_value = "127.0.0.1:8700")]
    listen: SocketAddr,
    /// Directory of the sqlite database.
    #[arg(long)]
    data_dir: PathBuf,
    /// Warden registry file: one `<slh_pk hex> <display name>` per line.
    #[arg(long, required_unless_present = "downgrade_schema")]
    registry: Option<PathBuf>,
    /// Takes the database in `--data-dir` back to this schema version and exits: 17, from 18,
    /// with an empty ingest queue only (SPEC.md "Signals, timeouts and versions").
    #[arg(long, value_name = "VERSION")]
    downgrade_schema: Option<i64>,
    /// Organizer allowlist: one hex ML-DSA-65 public key per line, `#` comments. Without it
    /// (and without --allow-any-organizer) the hub creates no election.
    #[arg(long, conflicts_with = "allow_any_organizer")]
    organizers: Option<PathBuf>,
    /// Any organizer key may create elections. Development and tests only.
    #[arg(long)]
    allow_any_organizer: bool,
    /// Live elections one organizer may hold (default 16).
    #[arg(long)]
    max_live_elections_per_organizer: Option<usize>,
    /// Live elections on the hub (default 1000).
    #[arg(long)]
    max_live_elections: Option<usize>,
    /// Maximum envelopes per batch.
    #[arg(long)]
    max_batch: Option<u32>,
    /// Batches queued or in admission per election before a submission waits (default 16).
    #[arg(long)]
    max_queued_batches: Option<usize>,
    /// Longest wait for a queue slot before `Busy`, in milliseconds (default 5000).
    #[arg(long)]
    batch_queue_wait_ms: Option<u64>,
    /// Submissions per election waiting for a queue slot before `Busy` (default 16).
    #[arg(long)]
    max_batch_waiters: Option<usize>,
    /// Custody ack timeout per batch (default 30).
    #[arg(long)]
    ack_timeout_secs: Option<u64>,
    /// Key ceremony timeout (default 60).
    #[arg(long)]
    ceremony_timeout_secs: Option<u64>,
    /// Exclusion report timeout after close (default 30).
    #[arg(long)]
    report_timeout_secs: Option<u64>,
    /// Tally deadline after close (default 3600).
    #[arg(long)]
    tally_deadline_secs: Option<u64>,
    /// Grace after the theta-th partial (default 10).
    #[arg(long)]
    partial_grace_secs: Option<u64>,
    /// An origin whose pages may read the GET routes (repeatable; `*` for any). Without it the
    /// hub sends no CORS headers.
    #[arg(long = "cors-origin", value_name = "ORIGIN")]
    cors_origins: Vec<String>,
    /// An origin whose pages may call the POST routes (repeatable; `*` for any). Without it the
    /// POST routes send no CORS headers.
    #[arg(long = "cors-write-origin", value_name = "ORIGIN")]
    cors_write_origins: Vec<String>,
    /// Census, log and batch responses served at once, half of them kept for requests without
    /// an `Origin` header (default 4).
    #[arg(long)]
    heavy_reads: Option<usize>,
}

fn secs(v: Option<u64>, target: &mut Duration) {
    if let Some(s) = v {
        *target = Duration::from_secs(s);
    }
}

async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    if let Some(v) = args.downgrade_schema {
        if v != 17 {
            return Err(anyhow!("only --downgrade-schema 17 is supported"));
        }
        let db = args.data_dir.join("hub.db");
        wardens_hub::store::downgrade_to_17(&db)
            .with_context(|| format!("downgrading {}", db.display()))?;
        tracing::info!(db = %db.display(), "hub database is at schema 17");
        return Ok(());
    }
    let registry = args
        .registry
        .ok_or_else(|| anyhow!("--registry is required"))?;
    let text = std::fs::read_to_string(&registry)
        .with_context(|| format!("reading registry {}", registry.display()))?;
    let wardens: Vec<RegisteredWarden> = parse_warden_list(&text)
        .map_err(|e| anyhow!("registry {}: {e}", registry.display()))?
        .into_iter()
        .map(|(slh_pk, display_name)| RegisteredWarden {
            slh_pk,
            display_name,
        })
        .collect();
    if wardens.is_empty() {
        return Err(anyhow!("registry {} lists no warden", registry.display()));
    }
    let mut cfg = HubConfig::with_defaults(args.listen, args.data_dir, wardens);
    if let Some(n) = args.max_batch {
        cfg.max_batch = n;
    }
    if let Some(n) = args.max_queued_batches {
        cfg.max_queued_batches = n;
    }
    if let Some(ms) = args.batch_queue_wait_ms {
        cfg.batch_queue_wait = Duration::from_millis(ms);
    }
    if let Some(n) = args.max_batch_waiters {
        cfg.max_batch_waiters = n;
    }
    cfg.organizers = args.organizers;
    cfg.allow_any_organizer = args.allow_any_organizer;
    if let Some(n) = args.max_live_elections_per_organizer {
        cfg.max_live_elections_per_organizer = n;
    }
    if let Some(n) = args.max_live_elections {
        cfg.max_live_elections = n;
    }
    cfg.cors_origins = args.cors_origins;
    cfg.cors_write_origins = args.cors_write_origins;
    if let Some(n) = args.heavy_reads {
        cfg.heavy_reads = n;
    }
    let t = &mut cfg.timeouts;
    secs(args.ack_timeout_secs, &mut t.ack_timeout);
    secs(args.ceremony_timeout_secs, &mut t.ceremony_timeout);
    secs(args.report_timeout_secs, &mut t.report_timeout);
    secs(args.tally_deadline_secs, &mut t.tally_deadline);
    secs(args.partial_grace_secs, &mut t.partial_grace);
    let n = cfg.wardens.len();
    let hub = wardens_hub::run(cfg).await.context("starting the hub")?;
    tracing::info!(addr = %hub.addr, wardens = n, "wardens-hub running");
    stop_signal().await;
    tracing::info!("shutting down");
    hub.shutdown().await;
    Ok(())
}
