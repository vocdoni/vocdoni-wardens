//! `warden keygen --data-dir DIR` prints the SLH-DSA public key (hex) for the hub registry.
//! `warden run --data-dir DIR --hub URL --trusted FILE` runs the warden until SIGINT or SIGTERM.
//! `warden vacuum --data-dir DIR` rewrites a stopped warden's database (SPEC.md "Secrets and backups").
//! `warden check-upgrade` and `warden downgrade-schema [VERSION]` read or take back its schema.
#![forbid(unsafe_code)]
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use wardens_node::{WardenConfig, identity, run};
use wardens_protocol::params::{TrustedWardens, parse_warden_list};
use wardens_protocol::wire::hex32;

#[derive(Parser)]
#[command(name = "warden", about = "Wardens PoC: warden node")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Creates `<data-dir>/identity.key` if absent and prints its public key as hex.
    Keygen {
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Runs the warden against a hub.
    Run {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8700")]
        hub: String,
        /// Trusted warden list (`<slh_pk hex> <name>` per line); local config, never the hub.
        #[arg(long)]
        trusted: PathBuf,
        #[arg(long)]
        reconcile_secs: Option<u64>,
        #[arg(long)]
        http_timeout_secs: Option<u64>,
    },
    /// Offline, warden stopped: switches warden.db to incremental auto-vacuum and rewrites it.
    Vacuum {
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Offline: prints what this build would do to warden.db on start, without changing it.
    CheckUpgrade {
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Offline, warden stopped: takes warden.db back to `version` (default: one version back),
    /// 16 to 15 then 15 to 14 (SPEC.md "Signals, timeouts and versions").
    DowngradeSchema {
        #[arg(long)]
        data_dir: PathBuf,
        version: Option<i64>,
    },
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
    match Cli::parse().cmd {
        Cmd::Keygen { data_dir } => {
            let sk = identity::load_or_create(&data_dir).context("identity key")?;
            println!("{}", hex32(sk.public_key().as_bytes()));
        }
        Cmd::CheckUpgrade { data_dir } => {
            println!("warden.db: {}", wardens_node::check_upgrade(&data_dir)?);
        }
        Cmd::DowngradeSchema { data_dir, version } => {
            let v = wardens_node::downgrade_schema(&data_dir, version).context("downgrade")?;
            println!("warden.db is at schema {v}");
        }
        Cmd::Vacuum { data_dir } => {
            let v = wardens_node::vacuum(&data_dir).context("vacuum")?;
            println!("warden.db: {} -> {} bytes", v.before, v.after);
        }
        Cmd::Run {
            data_dir,
            hub,
            trusted,
            reconcile_secs,
            http_timeout_secs,
        } => {
            let text = std::fs::read_to_string(&trusted)
                .with_context(|| format!("reading {}", trusted.display()))?;
            let keys = parse_warden_list(&text).context("trusted warden list")?;
            let trusted = TrustedWardens::from_public_keys(keys.into_iter().map(|(pk, _)| pk))
                .context("trusted warden list")?;
            let mut config = WardenConfig::with_defaults(hub, data_dir, trusted);
            if let Some(s) = reconcile_secs {
                config.timeouts.reconcile_interval = Duration::from_secs(s);
            }
            if let Some(s) = http_timeout_secs {
                config.timeouts.http_timeout = Duration::from_secs(s);
            }
            let handle = run(config).await.context("starting warden")?;
            tracing::info!(warden_id = %hex32(&handle.warden_id), "warden running");
            stop_signal().await;
            tracing::info!("shutting down");
            handle.shutdown().await;
        }
    }
    Ok(())
}
