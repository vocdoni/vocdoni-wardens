//! `warden`: the warden node with the `StarkValidator` and the complaint prover and verifier
//! injected; each election's policy comes from the hub at its key ceremony (SPEC.md "Ballot
//! policy").

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use wardens_circuit::validator::StarkValidator;
use wardens_complaint::wardens::{WardensComplaintProver, WardensComplaintVerifier};
use wardens_node::{Proofs, WardenConfig, WardenHandle};
use wardens_protocol::ElectionId;
use wardens_protocol::params::{TrustedWardens, parse_warden_list};

// `COMPLAINT_PROOF_MEMORY` is measured at the blowup-32 profile, the only one the prover makes;
// a profile with larger LDEs needs a larger slot.
const _: () = assert!(wardens_complaint::proof::COMPLAINT.fri.log_blowup == 5);

#[derive(Parser)]
#[command(
    name = "warden",
    version,
    about = "Wardens warden node (ballot STARK and complaint proofs)"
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
    /// Prints the policy stored for an election and what it commits to, its ballot rules digest
    /// included.
    Policy {
        #[arg(long)]
        data_dir: PathBuf,
        /// Election id, hex.
        #[arg(long, value_parser = parse_election)]
        election: ElectionId,
    },
    /// Offline, warden stopped: switches warden.db to incremental auto-vacuum and rewrites it.
    Vacuum {
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Offline, warden stopped: takes warden.db back to `version` (default: one version back), 18
    /// to 17 (refused while an election runs), 16 to 15 then 15 to 14. Schema 17 does not go
    /// back (SPEC.md "Rollback").
    DowngradeSchema {
        #[arg(long)]
        data_dir: PathBuf,
        version: Option<i64>,
    },
    /// Offline: prints what this build would do to warden.db on start, without changing it.
    CheckUpgrade {
        #[arg(long)]
        data_dir: PathBuf,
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
    #[arg(long)]
    pub reconcile_secs: Option<u64>,
    #[arg(long)]
    pub http_timeout_secs: Option<u64>,
    /// Slots of the proving budget for complaint proofs (default: one per core while each gets 1.25 GiB free).
    #[arg(long)]
    pub proving_slots: Option<usize>,
    /// How often a warden still proving at the close reports progress (default 10).
    #[arg(long)]
    pub progress_interval_secs: Option<u64>,
    /// A cache of the hub's body route, tried before the hub; repeatable, in order. `https`
    /// unless its host is loopback.
    #[arg(long = "body-mirror", value_name = "URL", value_parser = parse_url)]
    pub body_mirror: Vec<wardens_node::config::Url>,
}

fn parse_url(s: &str) -> Result<wardens_node::config::Url, String> {
    wardens_node::config::Url::parse(s).map_err(|e| e.to_string())
}

fn parse_election(s: &str) -> Result<ElectionId, String> {
    wardens_protocol::wire::parse_hex32(s).map_err(|e| e.to_string())
}

/// The warden config of `args` with `validator` and the complaint prover and verifier.
pub fn warden_config(
    args: &RunArgs,
    validator: Arc<StarkValidator>,
) -> anyhow::Result<WardenConfig> {
    let text = std::fs::read_to_string(&args.trusted)
        .with_context(|| format!("reading {}", args.trusted.display()))?;
    let keys = parse_warden_list(&text).context("trusted warden list")?;
    let trusted = TrustedWardens::from_public_keys(keys.into_iter().map(|(pk, _)| pk))
        .context("trusted warden list")?;
    let proofs = Proofs {
        validator,
        complaint_prover: Arc::new(WardensComplaintProver),
        complaint_verifier: Arc::new(WardensComplaintVerifier),
    };
    let mut cfg =
        WardenConfig::with_defaults(args.hub.clone(), args.data_dir.clone(), trusted, proofs);
    if let Some(s) = args.reconcile_secs {
        cfg.timeouts.reconcile_interval = Duration::from_secs(s);
    }
    if let Some(s) = args.http_timeout_secs {
        cfg.timeouts.http_timeout = Duration::from_secs(s);
    }
    if let Some(s) = args.progress_interval_secs {
        cfg.timeouts.progress_interval = Duration::from_secs(s);
    }
    if let Some(n) = args.proving_slots {
        anyhow::ensure!(n > 0, "--proving-slots must be > 0");
        cfg.proving_slots = n;
    }
    cfg.body_mirrors = args.body_mirror.clone();
    cfg.validate().context("--body-mirror")?;
    Ok(cfg)
}

/// A running warden and the validator holding its elections' policies.
pub struct Warden {
    pub warden: WardenHandle,
    pub validator: Arc<StarkValidator>,
}

impl Warden {
    pub async fn shutdown(self) {
        self.warden.shutdown().await;
    }
}

/// Starts the warden; it registers its stored policies before it connects.
pub async fn start(args: &RunArgs) -> anyhow::Result<Warden> {
    let validator = Arc::new(StarkValidator::new());
    let cfg = warden_config(args, validator.clone())?;
    let memory = wardens_node::config::available_memory();
    tracing::info!(
        proving_slots = cfg.proving_slots,
        available_bytes = memory.map(|m| m.0),
        memory_source = memory.map(|m| m.1),
        "proving slots"
    );
    let warden = wardens_node::run(cfg).await.context("starting warden")?;
    tracing::info!(
        warden_id = %hex::encode(warden.warden_id),
        "warden running"
    );
    Ok(Warden { warden, validator })
}
