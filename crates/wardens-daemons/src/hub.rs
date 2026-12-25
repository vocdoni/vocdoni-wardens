//! `wardens-hub`: every election's ballots are checked by the `StarkValidator` against the policy
//! its organizer sent with `CreateElection` (SPEC.md "Ballot policy").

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

#[derive(Parser, Debug, Clone)]
#[command(
    name = "wardens-hub",
    version,
    about = "Wardens hub (ballot STARK and complaint proofs)"
)]
pub struct HubArgs {
    /// Listen address (port 0 picks a free port).
    #[arg(long, default_value = "127.0.0.1:8700")]
    pub listen: SocketAddr,
    /// Directory of the sqlite database.
    #[arg(long)]
    pub data_dir: PathBuf,
    /// Warden registry file: one `<slh_pk hex> <display name>` per line.
    #[arg(long, required_unless_present_any = ["downgrade_schema", "vacuum", "check_upgrade", "check_bodies"])]
    pub registry: Option<PathBuf>,
    /// Takes the database in `--data-dir` back to this schema version and exits: 23 from 24
    /// while no live election created at 24 holds a ciphertext, 22 from 23
    /// while no election was created at 23 (the body files go back into hub.db), 20 from 21 with
    /// no group object, 19 from 20 once no live election holds a ballot, 18 from 19, or 17 from
    /// 18 with an empty ingest queue only. Schema 22 does not go back (SPEC.md "Rollback").
    #[arg(long, value_name = "VERSION")]
    pub downgrade_schema: Option<i64>,
    /// Offline, hub stopped: switches hub.db to incremental auto-vacuum, rewrites it and exits;
    /// refused while an election is not finished or failed (SPEC.md "Retention").
    #[arg(long, conflicts_with = "downgrade_schema")]
    pub vacuum: bool,
    /// Offline: prints what this build would do to hub.db on start without changing it, and
    /// exits; non-zero if it would refuse the file (SPEC.md "Signals, timeouts and versions").
    #[arg(long, conflicts_with_all = ["downgrade_schema", "vacuum"])]
    pub check_upgrade: bool,
    /// Offline: checks every ballot body of hub.db, or of one election (hex id), against its
    /// row's package digest, hashes every body file against its address and sizes every
    /// envelope file, lists any damage, stray file or missing file and exits non-zero if there
    /// is (SPEC.md "Ingest queue").
    #[arg(long, value_name = "ELECTION", num_args = 0..=1, default_missing_value = "",
        conflicts_with_all = ["downgrade_schema", "vacuum", "check_upgrade"])]
    pub check_bodies: Option<String>,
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
    /// Packages one voter key may queue at once before --voter-refill-secs paces it (default 10;
    /// 0 turns the limit off). Keep it generous: revoting is the voter's answer to coercion.
    #[arg(long)]
    pub voter_burst: Option<u32>,
    /// One more package per voter key per this many seconds once its burst is spent (default 60).
    #[arg(long)]
    pub voter_refill_secs: Option<u64>,
    /// How long a batch below --batch-fill waits for more envelopes, in milliseconds (default 250).
    #[arg(long)]
    pub batch_linger_ms: Option<u64>,
    /// Envelopes that form a batch without waiting (default --max-batch).
    #[arg(long)]
    pub batch_fill: Option<u32>,
    /// Least milliseconds between two batches that do not fill (default 2000; 0: off).
    #[arg(long)]
    pub batch_interval_ms: Option<u64>,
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
    /// Least wait after the theta-th partial for the other connected members, whose partials
    /// cross-check the result (default 60).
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
    /// Bytes of complaint and Ready answers written at once to one committee member, per
    /// election, apart from the public budget (default 16 MiB; 0: none).
    #[arg(long)]
    pub member_answer_bytes: Option<usize>,
    /// The oldest queued ballot is offered anyway this long after its announcement if q members
    /// have not reported it verified (default 2000).
    #[arg(long)]
    pub ready_wait_ms: Option<u64>,
    /// Ballot body reads served at once without a member's fetch token (default 8).
    #[arg(long)]
    pub body_reads: Option<usize>,
    /// Bytes per second of those reads, hub-wide, while an election takes ballots or drains and
    /// ballots are queued or a member read in the last 5 s (default 16 MiB/s).
    #[arg(long)]
    pub body_read_rate: Option<u64>,
    /// The same rate at other times (default: unlimited).
    #[arg(long)]
    pub body_read_rate_idle: Option<u64>,
    /// MiB of request bodies read or admitted at once, hub-wide (default 256, at least 64); the
    /// hub's memory for them is up to about twice this.
    #[arg(long)]
    pub body_budget_mib: Option<usize>,
    /// Bytes per second the background check of the body files reads, election by election
    /// (default 64 MiB/s; 0 does not pace).
    #[arg(long)]
    pub body_check_rate: Option<u64>,
    /// The background body check runs at start and then every this many seconds (default 86400;
    /// 0: at start only).
    #[arg(long)]
    pub body_check_period_secs: Option<u64>,
}

fn secs(v: Option<u64>, target: &mut Duration) {
    if let Some(s) = v {
        *target = Duration::from_secs(s);
    }
}

/// Runs the offline command of `args`, if it names one (`None` otherwise).
pub fn offline(args: &HubArgs) -> Option<anyhow::Result<()>> {
    let db = args.data_dir.join("hub.db");
    use wardens_hub::store;
    if let Some(v) = args.downgrade_schema {
        let r = match v {
            23 => store::downgrade_to_23(&db).map_err(Into::into),
            22 => store::downgrade_to_22(&db, store::MOVE_CHUNK_BYTES).map_err(Into::into),
            21 => Err(anyhow!(
                "schema 22 does not go back to 21: keep this build, or wipe the data directory \
                 and run the previous one"
            )),
            20 => store::downgrade_to_20(&db).map_err(Into::into),
            19 => store::downgrade_to_19(&db, store::MOVE_CHUNK_BYTES).map_err(Into::into),
            18 => store::downgrade_to_18(&db).map_err(Into::into),
            17 => store::downgrade_to_17(&db).map_err(Into::into),
            _ => Err(anyhow!(
                "only --downgrade-schema 23, 22, 20, 19, 18 or 17 is supported"
            )),
        };
        return Some(
            r.with_context(|| format!("downgrading {}", db.display()))
                .map(|()| {
                    tracing::info!(db = %db.display(), version = v, "hub database downgraded");
                }),
        );
    }
    if args.check_upgrade {
        return Some((|| {
            let c =
                store::check_upgrade(&db).with_context(|| format!("reading {}", db.display()))?;
            println!("hub.db: {c}");
            anyhow::ensure!(!c.refused(), "this build would refuse hub.db");
            Ok(())
        })());
    }
    if let Some(e) = &args.check_bodies {
        return Some((|| {
            let election = match e.as_str() {
                "" => None,
                hex => Some(
                    wardens_protocol::wire::parse_hex32(hex)
                        .map_err(|e| anyhow!("election: {e}"))?,
                ),
            };
            let problems = store::check_bodies(&db, election.as_ref())
                .with_context(|| format!("checking {}", db.display()))?;
            for p in &problems {
                println!("{p}");
            }
            anyhow::ensure!(
                problems.is_empty(),
                "{} damaged ballot bodies",
                problems.len()
            );
            println!("hub.db: every ballot body holds its package and matches its file");
            Ok(())
        })());
    }
    if args.vacuum {
        return Some((|| {
            let v = store::vacuum(&db).with_context(|| format!("vacuuming {}", db.display()))?;
            println!("hub.db: {} -> {} bytes", v.before, v.after);
            Ok(())
        })());
    }
    None
}

/// The hub config of `args` with `validator` and the real complaint verifier.
pub fn hub_config(args: &HubArgs, validator: Arc<StarkValidator>) -> anyhow::Result<HubConfig> {
    let registry = args
        .registry
        .as_ref()
        .ok_or_else(|| anyhow!("--registry is required"))?;
    let text = std::fs::read_to_string(registry)
        .with_context(|| format!("reading registry {}", registry.display()))?;
    let wardens: Vec<RegisteredWarden> = parse_warden_list(&text)
        .map_err(|e| anyhow!("registry {}: {e}", registry.display()))?
        .into_iter()
        .map(|(slh_pk, display_name)| RegisteredWarden {
            slh_pk,
            display_name,
        })
        .collect();
    anyhow::ensure!(
        !wardens.is_empty(),
        "registry {} lists no warden",
        registry.display()
    );
    let mut cfg = HubConfig::with_defaults(
        args.listen,
        args.data_dir.clone(),
        wardens,
        validator,
        Arc::new(WardensComplaintVerifier),
    );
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
    if let Some(n) = args.voter_burst {
        cfg.voter_burst = n;
    }
    secs(args.voter_refill_secs, &mut cfg.voter_refill);
    if let Some(ms) = args.batch_linger_ms {
        cfg.batch_linger = Duration::from_millis(ms);
    }
    cfg.batch_fill = args.batch_fill;
    if let Some(ms) = args.batch_interval_ms {
        cfg.batch_interval = Duration::from_millis(ms);
    }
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
    if let Some(n) = args.member_answer_bytes {
        cfg.member_answer_bytes = n;
    }
    if let Some(ms) = args.ready_wait_ms {
        cfg.ready_wait = Duration::from_millis(ms);
    }
    if let Some(n) = args.body_reads {
        cfg.body_reads = n;
    }
    if let Some(n) = args.body_read_rate {
        cfg.body_read_rate = n;
    }
    cfg.body_read_rate_idle = args.body_read_rate_idle;
    if let Some(n) = args.body_budget_mib {
        cfg.body_budget = n.saturating_mul(1 << 20);
    }
    if let Some(n) = args.body_check_rate {
        cfg.body_check_rate = n;
    }
    secs(args.body_check_period_secs, &mut cfg.body_check_period);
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
    Ok(cfg)
}

/// A running hub and the validator holding its elections' policies.
pub struct Hub {
    pub hub: HubHandle,
    pub validator: Arc<StarkValidator>,
}

impl Hub {
    pub fn addr(&self) -> SocketAddr {
        self.hub.addr
    }

    pub async fn shutdown(self) {
        self.hub.shutdown().await;
    }
}

/// Starts the hub; it registers the stored policies of its live elections before it serves.
pub async fn start(args: &HubArgs) -> anyhow::Result<Hub> {
    let validator = Arc::new(StarkValidator::new());
    let cfg = hub_config(args, validator.clone())?;
    let n = cfg.wardens.len();
    let hub = wardens_hub::run(cfg).await.context("starting the hub")?;
    tracing::info!(addr = %hub.addr, wardens = n, "wardens-hub running");
    Ok(Hub { hub, validator })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The limit flags reach the hub config.
    #[test]
    fn limit_flags_reach_the_config() {
        let dir = std::env::temp_dir().join(format!("hub-flags-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let registry = dir.join("registry");
        std::fs::write(&registry, format!("{} w1\n", "11".repeat(32))).unwrap();
        let args = HubArgs::try_parse_from([
            "wardens-hub",
            "--data-dir",
            dir.to_str().unwrap(),
            "--registry",
            registry.to_str().unwrap(),
            "--voter-burst",
            "0",
            "--voter-refill-secs",
            "5",
            "--body-check-rate",
            "1000",
            "--body-check-period-secs",
            "0",
            "--body-budget-mib",
            "512",
        ])
        .unwrap();
        let cfg = hub_config(&args, Arc::new(StarkValidator::new())).unwrap();
        assert_eq!(
            (cfg.voter_burst, cfg.voter_refill),
            (0, Duration::from_secs(5))
        );
        assert_eq!(cfg.body_check_rate, 1000);
        assert_eq!(cfg.body_check_period, Duration::ZERO);
        assert_eq!(cfg.body_budget, 512 << 20);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
