//! `warden-verified`: the stock `warden` subcommands with `--policy-dir`, a `StarkValidator`, the
//! tally-poc prover and the complaint prover and verifier always injected, plus `policy` to
//! inspect a policy file before installing it.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use circuit::validator::StarkValidator;
use clap::{Args, Parser, Subcommand};
use complaint::wardens::{WardensComplaintProver, WardensComplaintVerifier};
use tally_poc::wardens::WardensTallyProver;
use wardens_node::{WardenConfig, WardenHandle};
use wardens_protocol::params::{TrustedWardens, parse_warden_list};

use crate::policy::{PolicyDir, read_policy};

#[derive(Parser)]
#[command(
    name = "warden-verified",
    version,
    about = "Warden node for verified elections (ballot STARK, tally and complaint proofs)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Creates `<data-dir>/identity.key` if absent and prints its public key as hex.
    Keygen {
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Runs the warden against a hub.
    Run(RunArgs),
    /// Prints what a policy file commits to, for an out-of-band check before installing it.
    Policy {
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(Args, Debug, Clone)]
pub struct RunArgs {
    #[arg(long)]
    pub data_dir: PathBuf,
    #[arg(long, default_value = "http://127.0.0.1:8700")]
    pub hub: String,
    /// Trusted warden list (`<slh_pk hex> <name>` per line); local config, never the hub.
    #[arg(long)]
    pub trusted: PathBuf,
    /// Directory of `<election id hex>.policy` files, rescanned every `--policy-rescan-secs`.
    #[arg(long)]
    pub policy_dir: PathBuf,
    /// Policy directory rescan period in seconds.
    #[arg(long, default_value_t = 5)]
    pub policy_rescan_secs: u64,
    #[arg(long)]
    pub reconcile_secs: Option<u64>,
    #[arg(long)]
    pub http_timeout_secs: Option<u64>,
    /// Complaints proved at once (default: one per core while each gets 0.6 GiB free).
    #[arg(long)]
    pub complaint_threads: Option<usize>,
    /// How often a warden still proving at the close reports progress (default 10).
    #[arg(long)]
    pub progress_interval_secs: Option<u64>,
}

/// The warden config of `args` with `validator`, the tally prover and the complaint prover and
/// verifier.
pub fn warden_config(
    args: &RunArgs,
    validator: Arc<StarkValidator>,
) -> anyhow::Result<WardenConfig> {
    let text = std::fs::read_to_string(&args.trusted)
        .with_context(|| format!("reading {}", args.trusted.display()))?;
    let keys = parse_warden_list(&text).context("trusted warden list")?;
    let trusted = TrustedWardens::from_public_keys(keys.into_iter().map(|(pk, _)| pk))
        .context("trusted warden list")?;
    let mut cfg = WardenConfig::with_defaults(args.hub.clone(), args.data_dir.clone(), trusted);
    if let Some(s) = args.reconcile_secs {
        cfg.timeouts.reconcile_interval = Duration::from_secs(s);
    }
    if let Some(s) = args.http_timeout_secs {
        cfg.timeouts.http_timeout = Duration::from_secs(s);
    }
    if let Some(s) = args.progress_interval_secs {
        cfg.timeouts.progress_interval = Duration::from_secs(s);
    }
    if let Some(n) = args.complaint_threads {
        anyhow::ensure!(n > 0, "--complaint-threads must be > 0");
        cfg.complaint_threads = n;
    }
    cfg.validator = Some(validator);
    cfg.tally_prover = Some(Arc::new(WardensTallyProver));
    cfg.complaint_prover = Some(Arc::new(WardensComplaintProver));
    cfg.complaint_verifier = Some(Arc::new(WardensComplaintVerifier));
    Ok(cfg)
}

/// A running verified warden and its policy watcher.
pub struct VerifiedWarden {
    pub warden: WardenHandle,
    pub validator: Arc<StarkValidator>,
    watch: tokio::task::JoinHandle<()>,
}

impl VerifiedWarden {
    pub async fn shutdown(self) {
        self.watch.abort();
        self.warden.shutdown().await;
    }
}

/// Registers the policies already on disk, then starts the warden and the policy watcher.
pub async fn start(args: &RunArgs) -> anyhow::Result<VerifiedWarden> {
    anyhow::ensure!(
        args.policy_rescan_secs > 0,
        "--policy-rescan-secs must be > 0"
    );
    let validator = Arc::new(StarkValidator::new());
    let cfg = warden_config(args, validator.clone())?;
    let policies = Arc::new(PolicyDir::open(args.policy_dir.clone(), validator.clone())?);
    policies.scan_and_log().await;
    let warden = wardens_node::run(cfg).await.context("starting warden")?;
    let watch = policies.watch(Duration::from_secs(args.policy_rescan_secs));
    tracing::info!(
        warden_id = %hex::encode(warden.warden_id),
        "warden-verified running"
    );
    Ok(VerifiedWarden {
        warden,
        validator,
        watch,
    })
}

/// The `policy` subcommand's report: election, policy digest, committee shape and CSP key.
pub fn describe_policy(file: &std::path::Path) -> anyhow::Result<String> {
    let p = read_policy(file).with_context(|| format!("policy {}", file.display()))?;
    let w = &p.wardens;
    Ok(format!(
        "election       {}\npolicy digest  {}\nverified       {}\nnu / theta / q {} / {} / {}\n\
         census size    {}\nstart / end    {} / {}\nlanes          {}\n\
         csp key blake3 {}\nmode           {:?}\nmax weight     {}\n",
        hex::encode(w.election_id),
        hex::encode(p.digest()),
        w.verified(),
        w.nu,
        w.theta,
        w.quorum_q,
        w.census_size,
        w.start,
        w.end,
        w.num_fields,
        blake3::hash(p.csp_pk.as_bytes()).to_hex(),
        p.mode,
        p.max_weight,
    ))
}
