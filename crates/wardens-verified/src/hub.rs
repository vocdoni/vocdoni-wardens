//! `wardens-hub-verified`: the stock `wardens-hub` flags plus `--policy-dir` and the verified
//! timers. Every election's ballots are checked by the `StarkValidator`, so an election without
//! a registered policy admits no ballot.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow};
use clap::Parser;
use wardens_circuit::validator::StarkValidator;
use wardens_complaint::wardens::WardensComplaintVerifier;
use wardens_hub::{HubConfig, HubHandle, RegisteredWarden};
use wardens_protocol::params::parse_warden_list;

use crate::policy::PolicyDir;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "wardens-hub-verified",
    version,
    about = "Wardens hub for verified elections (ballot STARK and complaint proofs)"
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
    /// Organizer allowlist: one hex ML-DSA-65 public key per line, `#` comments. Without it
    /// (and without --allow-any-organizer) the hub creates no election.
    #[arg(long, conflicts_with = "allow_any_organizer")]
    pub organizers: Option<PathBuf>,
    /// Any organizer key may create elections. Development and tests only.
    #[arg(long)]
    pub allow_any_organizer: bool,
    /// Live elections one organizer may hold (default 16).
    #[arg(long)]
    pub max_live_elections_per_organizer: Option<usize>,
    /// Live elections on the hub (default 1000).
    #[arg(long)]
    pub max_live_elections: Option<usize>,
    /// Directory of `<election id hex>.policy` files, rescanned periodically.
    #[arg(long)]
    pub policy_dir: PathBuf,
    /// Policy directory rescan period in seconds.
    #[arg(long, default_value_t = 5)]
    pub policy_rescan_secs: u64,
    /// Maximum envelopes per batch.
    #[arg(long)]
    pub max_batch: Option<u32>,
    /// Longest wait for room for a request body, an admission seat or a large-read seat before
    /// `Busy`, in milliseconds (default 5000).
    #[arg(long)]
    pub admission_wait_ms: Option<u64>,
    /// Envelopes queued per election before submissions get `Busy` (default 1000000).
    #[arg(long)]
    pub max_queued_ballots: Option<u64>,
    /// Queued bytes per election before submissions get `Busy` (default 64 GiB).
    #[arg(long)]
    pub max_queued_bytes: Option<u64>,
    /// Queued bytes of all elections (default 80 % of the free space plus the bytes queued).
    #[arg(long)]
    pub max_queue_bytes_total: Option<u64>,
    /// Envelopes one voter may have queued at once (default 2).
    #[arg(long)]
    pub max_queued_per_voter: Option<u64>,
    /// How long a batch below --batch-fill waits for more envelopes, in milliseconds (default 250).
    #[arg(long)]
    pub batch_linger_ms: Option<u64>,
    /// Envelopes that form a batch without waiting (default --max-batch).
    #[arg(long)]
    pub batch_fill: Option<u32>,
    /// After the close, how long queued envelopes are still offered, in seconds (default 45, at
    /// most 50).
    #[arg(long)]
    pub close_drain_secs: Option<u64>,
    /// Seconds before `end` from which a batch is refused `Busy` if the queue could not drain
    /// by `end` plus the close drain (default 300).
    #[arg(long)]
    pub close_guard_secs: Option<u64>,
    /// Least logging rate, rows per second, the close guard assumes (default 20).
    #[arg(long)]
    pub close_guard_floor: Option<u32>,
    /// Ignored (the queue replaced it); removed in the next release.
    #[arg(long, hide = true)]
    pub max_queued_batches: Option<usize>,
    /// Ignored (the queue replaced it; see --admission-wait-ms); removed in the next release.
    #[arg(long, hide = true)]
    pub batch_queue_wait_ms: Option<u64>,
    /// Ignored (the queue replaced it); removed in the next release.
    #[arg(long, hide = true)]
    pub max_batch_waiters: Option<usize>,
    /// Packages held in quarantine at once per election (default 10000).
    #[arg(long)]
    pub max_quarantine: Option<usize>,
    /// Held packages beyond --max-quarantine before new batches get Busy (default 1000).
    #[arg(long)]
    pub max_parked: Option<usize>,
    /// Stored bytes of held packages at which new batches get Busy (default 4 GiB).
    #[arg(long)]
    pub max_held_bytes: Option<u64>,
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
    /// Packages of one voter rejected by valid complaints beyond which its packages are refused
    /// (default 3).
    #[arg(long)]
    pub max_rejected_per_voter: Option<u32>,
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
    /// Unverified elections only (unused here): least grace after the theta-th partial (default 60).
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
    /// An origin whose pages may read the GET routes (repeatable; `*` for any). Without it the
    /// hub sends no CORS headers.
    #[arg(long = "cors-origin", value_name = "ORIGIN")]
    pub cors_origins: Vec<String>,
    /// An origin whose pages may call the POST routes (repeatable; `*` for any). Without it the
    /// POST routes send no CORS headers.
    #[arg(long = "cors-write-origin", value_name = "ORIGIN")]
    pub cors_write_origins: Vec<String>,
    /// Census, log and batch responses served at once, half of them kept for requests without
    /// an `Origin` header (default 4).
    #[arg(long)]
    pub heavy_reads: Option<usize>,
}

fn secs(v: Option<u64>, target: &mut Duration) {
    if let Some(s) = v {
        *target = Duration::from_secs(s);
    }
}

/// The hub config of `args` with `validator`, the real complaint verifier and the policy route
/// fed from `validator`'s registered policies (never from the policy directory).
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
    for (flag, set) in [
        ("--max-queued-batches", args.max_queued_batches.is_some()),
        ("--batch-queue-wait-ms", args.batch_queue_wait_ms.is_some()),
        ("--max-batch-waiters", args.max_batch_waiters.is_some()),
    ] {
        if set {
            tracing::warn!(
                "{flag} is ignored: submissions are queued (SPEC.md \"Ingest queue\"); it goes in the next release"
            );
        }
    }
    if let Some(ms) = args.admission_wait_ms {
        cfg.admission_wait = Duration::from_millis(ms);
    }
    if let Some(n) = args.max_queued_ballots {
        cfg.max_queued_ballots = n;
    }
    if let Some(n) = args.max_queued_bytes {
        cfg.max_queued_bytes = n;
    }
    cfg.max_queue_bytes_total = args.max_queue_bytes_total;
    if let Some(n) = args.max_queued_per_voter {
        cfg.max_queued_per_voter = n;
    }
    if let Some(ms) = args.batch_linger_ms {
        cfg.batch_linger = Duration::from_millis(ms);
    }
    cfg.batch_fill = args.batch_fill;
    if let Some(s) = args.close_drain_secs {
        cfg.close_drain = Duration::from_secs(s);
    }
    secs(args.close_guard_secs, &mut cfg.close_guard);
    if let Some(n) = args.close_guard_floor {
        cfg.close_guard_floor = n;
    }
    cfg.organizers = args.organizers.clone();
    cfg.allow_any_organizer = args.allow_any_organizer;
    if let Some(n) = args.max_live_elections_per_organizer {
        cfg.max_live_elections_per_organizer = n;
    }
    if let Some(n) = args.max_live_elections {
        cfg.max_live_elections = n;
    }
    if let Some(n) = args.max_quarantine {
        cfg.max_quarantine = n;
    }
    if let Some(n) = args.max_parked {
        cfg.max_parked = n;
    }
    if let Some(n) = args.max_held_bytes {
        cfg.max_held_bytes = n;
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
    if let Some(n) = args.max_rejected_per_voter {
        cfg.max_rejected_per_voter = n;
    }
    cfg.cors_origins = args.cors_origins.clone();
    cfg.cors_write_origins = args.cors_write_origins.clone();
    if let Some(n) = args.heavy_reads {
        cfg.heavy_reads = n;
    }
    let t = &mut cfg.timeouts;
    secs(args.ack_timeout_secs, &mut t.ack_timeout);
    secs(args.ceremony_timeout_secs, &mut t.ceremony_timeout);
    secs(args.report_timeout_secs, &mut t.report_timeout);
    secs(args.ready_deadline_secs, &mut t.ready_deadline);
    secs(args.tally_deadline_secs, &mut t.tally_deadline);
    secs(args.partial_grace_secs, &mut t.partial_grace);
    secs(args.quarantine_timeout_secs, &mut t.quarantine_timeout);
    secs(args.nack_grace_secs, &mut t.nack_grace);
    secs(args.reconnect_grace_secs, &mut t.reconnect_grace);
    secs(args.progress_stall_secs, &mut t.progress_stall);
    let registered = validator.clone();
    cfg.policy_source = Some(Arc::new(move |id| {
        registered.get(id).map(|c| c.params().encode())
    }));
    cfg.validator = Some(validator);
    cfg.complaint_verifier = Some(Arc::new(WardensComplaintVerifier));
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
