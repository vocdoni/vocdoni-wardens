//! `wardens-hub-verified`: the stock `wardens-hub` flags plus `--policy-dir` and the verified
//! timers. Every election's ballots are checked, and its dummy ballots proved, with the circuit
//! of its registered policy, so an election without one admits no ballot and holds its epochs.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow};
use circuit::validator::StarkValidator;
use clap::Parser;
use complaint::wardens::WardensComplaintVerifier;
use selection::wardens::{WardensSelectionProver, WardensSelectionVerifier};
use tally_poc::wardens::WardensTallyVerifier;
use wardens_hub::{HubConfig, HubHandle, RegisteredWarden};
use wardens_protocol::params::parse_warden_list;
use zero::wardens::WardensZeroVerifier;

use crate::dummy::StarkDummyProver;
use crate::policy::PolicyDir;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "wardens-hub-verified",
    version,
    about = "Wardens hub for verified elections (ballot STARK, dummies, selection, zero, tally and \
             complaint proofs)"
)]
pub struct HubArgs {
    /// Listen address (port 0 picks a free port).
    #[arg(long, default_value = "127.0.0.1:8700")]
    pub listen: SocketAddr,
    /// Directory of the sqlite database.
    #[arg(long)]
    pub data_dir: PathBuf,
    /// Warden registry file: one `<slh_pk hex> <display name>` per line.
    #[arg(long)]
    pub registry: PathBuf,
    /// Directory of organizer-signed `<election id hex>.policy` files, rescanned periodically.
    #[arg(long)]
    pub policy_dir: PathBuf,
    /// Policy directory rescan period in seconds.
    #[arg(long, default_value_t = 5)]
    pub policy_rescan_secs: u64,
    /// Maximum envelopes per batch.
    #[arg(long)]
    pub max_batch: Option<u32>,
    /// Batches queued or in admission per election before a submission waits (default 16).
    #[arg(long)]
    pub max_queued_batches: Option<usize>,
    /// Longest wait for a queue slot before `Busy`, in milliseconds (default 5000).
    #[arg(long)]
    pub batch_queue_wait_ms: Option<u64>,
    /// Submissions per election waiting for a queue slot before `Busy` (default 16).
    #[arg(long)]
    pub max_batch_waiters: Option<usize>,
    /// Packages held in quarantine at once per election (default 10000).
    #[arg(long)]
    pub max_quarantine: Option<usize>,
    /// Held packages one warden's NACKs may keep without its complaint (default 1000).
    #[arg(long)]
    pub max_held_per_warden: Option<usize>,
    /// Unreversed NACK strikes at which a warden's NACKs are ignored (default 8).
    #[arg(long)]
    pub max_unproven_nacks: Option<u32>,
    /// First offers in a row a connected warden may leave unanswered before it is no longer
    /// waited for, until it answers an offer within `nack_grace` (default 3).
    #[arg(long)]
    pub silent_batches: Option<u32>,
    /// Custody ack timeout per batch (default 30).
    #[arg(long)]
    pub ack_timeout_secs: Option<u64>,
    /// Key ceremony timeout (default 60).
    #[arg(long)]
    pub ceremony_timeout_secs: Option<u64>,
    /// Ready report timeout after close (default 30).
    #[arg(long)]
    pub report_timeout_secs: Option<u64>,
    /// Latest freeze with a quorum of Ready messages, from the close (default 1800).
    #[arg(long)]
    pub ready_deadline_secs: Option<u64>,
    /// Tally deadline after close (default 3600).
    #[arg(long)]
    pub tally_deadline_secs: Option<u64>,
    /// Latest tally deadline an organizer extension may set, from the close (default 86400).
    #[arg(long)]
    pub max_tally_deadline_secs: Option<u64>,
    /// Grace after the theta-th partial (default 10).
    #[arg(long)]
    pub partial_grace_secs: Option<u64>,
    /// A NACKed package without a valid complaint is offered again after this (default 120).
    #[arg(long)]
    pub quarantine_timeout_secs: Option<u64>,
    /// Longest wait for unanswered wardens' NACKs after a custody quorum (default 10).
    #[arg(long)]
    pub nack_grace_secs: Option<u64>,
    /// A disconnected warden counts as down this long after it was last heard (default 30).
    #[arg(long)]
    pub reconnect_grace_secs: Option<u64>,
    /// Progress keeps a proving warden waited for only if it advanced within this (default 60).
    #[arg(long)]
    pub progress_stall_secs: Option<u64>,
    /// Latest selection proof after the freeze before the election fails (default 1800).
    #[arg(long)]
    pub selection_deadline_secs: Option<u64>,
}

fn secs(v: Option<u64>, target: &mut Duration) {
    if let Some(s) = v {
        *target = Duration::from_secs(s);
    }
}

/// The hub config of `args` with `validator`, the dummy prover over it, the selection prover and
/// the selection, zero, tally and complaint verifiers.
pub fn hub_config(args: &HubArgs, validator: Arc<StarkValidator>) -> anyhow::Result<HubConfig> {
    let text = std::fs::read_to_string(&args.registry)
        .with_context(|| format!("reading registry {}", args.registry.display()))?;
    let wardens: Vec<RegisteredWarden> = parse_warden_list(&text)
        .map_err(|e| anyhow!("registry {}: {e}", args.registry.display()))?
        .into_iter()
        .map(|(slh_pk, display_name)| RegisteredWarden {
            slh_pk,
            display_name,
        })
        .collect();
    anyhow::ensure!(
        !wardens.is_empty(),
        "registry {} lists no warden",
        args.registry.display()
    );
    let mut cfg = HubConfig::with_defaults(args.listen, args.data_dir.clone(), wardens);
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
    if let Some(n) = args.max_quarantine {
        cfg.max_quarantine = n;
    }
    if let Some(n) = args.max_held_per_warden {
        cfg.max_held_per_warden = n;
    }
    if let Some(n) = args.max_unproven_nacks {
        cfg.max_unproven_nacks = n;
    }
    if let Some(n) = args.silent_batches {
        cfg.silent_batches = n;
    }
    let t = &mut cfg.timeouts;
    secs(args.ack_timeout_secs, &mut t.ack_timeout);
    secs(args.ceremony_timeout_secs, &mut t.ceremony_timeout);
    secs(args.report_timeout_secs, &mut t.report_timeout);
    secs(args.ready_deadline_secs, &mut t.ready_deadline);
    secs(args.tally_deadline_secs, &mut t.tally_deadline);
    secs(args.max_tally_deadline_secs, &mut t.max_tally_deadline);
    secs(args.partial_grace_secs, &mut t.partial_grace);
    secs(args.quarantine_timeout_secs, &mut t.quarantine_timeout);
    secs(args.nack_grace_secs, &mut t.nack_grace);
    secs(args.reconnect_grace_secs, &mut t.reconnect_grace);
    secs(args.progress_stall_secs, &mut t.progress_stall);
    secs(args.selection_deadline_secs, &mut t.selection_deadline);
    cfg.dummy_prover = Some(Arc::new(StarkDummyProver::new(validator.clone())));
    cfg.validator = Some(validator);
    cfg.tally_verifier = Some(Arc::new(WardensTallyVerifier));
    cfg.complaint_verifier = Some(Arc::new(WardensComplaintVerifier));
    cfg.selection_prover = Some(Arc::new(WardensSelectionProver));
    cfg.selection_verifier = Some(Arc::new(WardensSelectionVerifier));
    cfg.zero_verifier = Some(Arc::new(WardensZeroVerifier));
    Ok(cfg)
}

/// A running verified hub and its policy watcher.
pub struct VerifiedHub {
    pub hub: HubHandle,
    pub validator: Arc<StarkValidator>,
    watch: tokio::task::JoinHandle<()>,
}

impl VerifiedHub {
    pub fn addr(&self) -> SocketAddr {
        self.hub.addr
    }

    pub async fn shutdown(self) {
        self.watch.abort();
        self.hub.shutdown().await;
    }
}

/// Registers the policies already on disk, so resumed elections check ballots from the first
/// one, then starts the hub and the policy watcher.
pub async fn start(args: &HubArgs) -> anyhow::Result<VerifiedHub> {
    anyhow::ensure!(
        args.policy_rescan_secs > 0,
        "--policy-rescan-secs must be > 0"
    );
    let validator = Arc::new(StarkValidator::new());
    let cfg = hub_config(args, validator.clone())?;
    let policies = Arc::new(PolicyDir::open(args.policy_dir.clone(), validator.clone())?);
    policies.scan_and_log().await;
    let n = cfg.wardens.len();
    let hub = wardens_hub::run(cfg).await.context("starting the hub")?;
    let watch = policies.watch(Duration::from_secs(args.policy_rescan_secs));
    tracing::info!(addr = %hub.addr, wardens = n, "wardens-hub-verified running");
    Ok(VerifiedHub {
        hub,
        validator,
        watch,
    })
}
