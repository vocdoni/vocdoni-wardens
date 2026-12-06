//! `warden-verified`: the stock `warden` subcommands with `--policy-dir`, a `StarkValidator`, the
//! zero prover and the selection, zero, tally and complaint provers and verifiers always injected,
//! plus `policy` to check a policy file and `policy sign` for the organizer.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use ballot::params::StarkElectionParams;
use circuit::validator::StarkValidator;
use clap::{Args, Parser, Subcommand};
use complaint::wardens::{WardensComplaintProver, WardensComplaintVerifier};
use selection::wardens::WardensSelectionVerifier;
use tally_poc::wardens::WardensTallyProver;
use wardens_node::{WardenConfig, WardenHandle};
use wardens_protocol::params::{TrustedWardens, parse_warden_list};
use zero::wardens::{WardensZeroProver, WardensZeroVerifier};

use crate::policy::{PolicyDir, read_organizer_key, read_policy, write_policy};

#[derive(Parser)]
#[command(
    name = "warden-verified",
    version,
    about = "Warden node for verified elections (ballot STARK, selection, zero, tally and \
             complaint proofs)"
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
    /// Checks a signed policy file and prints what it commits to and its signer; `sign` makes one.
    Policy(PolicyArgs),
}

#[derive(Args, Debug, Clone)]
#[command(args_conflicts_with_subcommands = true)]
pub struct PolicyArgs {
    /// Signed policy file to check and print.
    #[arg(long)]
    pub file: Option<PathBuf>,
    #[command(subcommand)]
    pub cmd: Option<PolicyCmd>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum PolicyCmd {
    /// Organizer side: signs an encoded policy and writes `<out-dir>/<election id hex>.policy`.
    Sign {
        /// Organizer key file: the 32-byte ML-DSA-65 seed as 64 hex digits.
        #[arg(long)]
        key: PathBuf,
        /// The policy as `StarkElectionParams::encode()` bytes.
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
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
    /// Directory of organizer-signed `<election id hex>.policy` files, rescanned periodically.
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

/// The warden config of `args` with `validator`, the zero, tally and complaint provers and the
/// selection, zero and complaint verifiers.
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
    cfg.zero_prover = Some(Arc::new(WardensZeroProver));
    cfg.zero_verifier = Some(Arc::new(WardensZeroVerifier));
    cfg.selection_verifier = Some(Arc::new(WardensSelectionVerifier));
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

/// `policy sign`: signs the encoded policy at `input` with the organizer key at `key` into
/// `out_dir`, refusing a key that is not the policy's organizer key.
pub fn sign_policy_file(key: &Path, input: &Path, out_dir: &Path) -> anyhow::Result<PathBuf> {
    let organizer = read_organizer_key(key)?;
    let bytes = std::fs::read(input).with_context(|| format!("reading {}", input.display()))?;
    let policy = StarkElectionParams::decode(&bytes).map_err(|e| anyhow::anyhow!("policy: {e}"))?;
    write_policy(out_dir, &policy, &organizer)
}

/// The `policy` report of a signed policy file that passed every loader check.
pub fn describe_policy(file: &Path) -> anyhow::Result<String> {
    let p = read_policy(file).with_context(|| format!("policy {}", file.display()))?;
    let (w, r) = (&p.wardens, &p.wardens.revotes);
    Ok(format!(
        "election       {}\npolicy digest  {}\nsigned by      organizer key blake3 {} (valid)\n\
         verified       {}\nnu / theta / q {} / {} / {}\ncensus size    {}\n\
         start / end    {} / {}\nlanes          {}\ncsp key blake3 {}\nmode           {:?}\n\
         max weight     {}\ndummies        {} (root {})\nepoch          {} s, {}..={} \
         dummies, intake {}\nmin selected   {}\n",
        hex::encode(w.election_id),
        hex::encode(p.digest()),
        blake3::hash(&w.organizer_pk).to_hex(),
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
        r.dummy_count,
        hex::encode(r.dummy_root),
        r.epoch_secs,
        r.dummies_min,
        r.dummies_max,
        r.max_epoch_intake,
        r.min_selected,
    ))
}
