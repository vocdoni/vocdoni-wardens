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
    #[arg(long, required_unless_present_any = ["downgrade_schema", "vacuum", "check_upgrade", "check_bodies"])]
    registry: Option<PathBuf>,
    /// Takes the database in `--data-dir` back to this schema version and exits: 20 from 21 with
    /// no group object, 19 from 20 once no live election holds a ballot, 18 from 19, or 17 from
    /// 18 with an empty ingest queue only (SPEC.md "Signals, timeouts and versions").
    #[arg(long, value_name = "VERSION")]
    downgrade_schema: Option<i64>,
    /// Offline, hub stopped: switches hub.db to incremental auto-vacuum, rewrites it and exits;
    /// refused while an election is not finished or failed (SPEC.md "Retention").
    #[arg(long, conflicts_with = "downgrade_schema")]
    vacuum: bool,
    /// Offline: prints what this build would do to hub.db on start (schema migration, envelopes
    /// moved into bodies, free space needed) without changing it, and exits; non-zero if it
    /// would refuse the file (SPEC.md "Signals, timeouts and versions").
    #[arg(long, conflicts_with_all = ["downgrade_schema", "vacuum"])]
    check_upgrade: bool,
    /// Offline: checks every ballot body of hub.db, or of one election (hex id), against its
    /// row's package digest, lists any damage and exits non-zero if there is (SPEC.md "Ingest
    /// queue").
    #[arg(long, value_name = "ELECTION", num_args = 0..=1, default_missing_value = "",
        conflicts_with_all = ["downgrade_schema", "vacuum", "check_upgrade"])]
    check_bodies: Option<String>,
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
    /// Longest wait for room for a request body, an admission seat or a large-read seat before
    /// `Busy`, in milliseconds (default 5000).
    #[arg(long)]
    admission_wait_ms: Option<u64>,
    /// Envelopes queued per election before submissions get `Busy` (default 1000000).
    #[arg(long)]
    max_queued_ballots: Option<u64>,
    /// Queued bytes per election before submissions get `Busy` (default 64 GiB).
    #[arg(long)]
    max_queued_bytes: Option<u64>,
    /// Queued bytes of all elections (default 80 % of the free space plus the bytes queued).
    #[arg(long)]
    max_queue_bytes_total: Option<u64>,
    /// Envelopes one voter may have queued at once (default 2).
    #[arg(long)]
    max_queued_per_voter: Option<u64>,
    /// How long a batch below --batch-fill waits for more envelopes, in milliseconds (default 250).
    #[arg(long)]
    batch_linger_ms: Option<u64>,
    /// Envelopes that form a batch without waiting (default --max-batch).
    #[arg(long)]
    batch_fill: Option<u32>,
    /// After the close, how long queued envelopes are still offered, in seconds (default 45, at
    /// most 50).
    #[arg(long)]
    close_drain_secs: Option<u64>,
    /// Ignored (the queue replaced it); removed in the next release.
    #[arg(long, hide = true)]
    max_queued_batches: Option<usize>,
    /// Ignored (the queue replaced it; see --admission-wait-ms); removed in the next release.
    #[arg(long, hide = true)]
    batch_queue_wait_ms: Option<u64>,
    /// Ignored (the queue replaced it); removed in the next release.
    #[arg(long, hide = true)]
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
    /// Least grace after the theta-th partial for the other members (default 60).
    #[arg(long)]
    partial_grace_secs: Option<u64>,
    /// Unverified elections: longest wait after a custody quorum for the other connected
    /// members, in milliseconds (default 1000; 0 allowed).
    #[arg(long)]
    straggler_grace_ms: Option<u64>,
    /// Seconds before `end` from which a batch is refused `Busy` if the queue could not drain
    /// by `end` plus the close drain (default 300).
    #[arg(long)]
    close_guard_secs: Option<u64>,
    /// Least logging rate, rows per second, the close guard assumes (default 20).
    #[arg(long)]
    close_guard_floor: Option<u32>,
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
        let db = args.data_dir.join("hub.db");
        match v {
            20 => wardens_hub::store::downgrade_to_20(&db),
            19 => wardens_hub::store::downgrade_to_19(&db, wardens_hub::store::MOVE_CHUNK_BYTES),
            18 => wardens_hub::store::downgrade_to_18(&db),
            17 => wardens_hub::store::downgrade_to_17(&db),
            _ => {
                return Err(anyhow!(
                    "only --downgrade-schema 20, 19, 18 or 17 is supported"
                ));
            }
        }
        .with_context(|| format!("downgrading {}", db.display()))?;
        tracing::info!(db = %db.display(), version = v, "hub database downgraded");
        return Ok(());
    }
    if args.check_upgrade {
        let db = args.data_dir.join("hub.db");
        let c = wardens_hub::store::check_upgrade(&db)
            .with_context(|| format!("reading {}", db.display()))?;
        println!("hub.db: {c}");
        return if c.refused() {
            Err(anyhow!("this build would refuse hub.db"))
        } else {
            Ok(())
        };
    }
    if let Some(e) = &args.check_bodies {
        let db = args.data_dir.join("hub.db");
        let election = match e.as_str() {
            "" => None,
            hex => Some(
                wardens_protocol::wire::parse_hex32(hex).map_err(|e| anyhow!("election: {e}"))?,
            ),
        };
        let problems = wardens_hub::store::check_bodies(&db, election.as_ref())
            .with_context(|| format!("checking {}", db.display()))?;
        for p in &problems {
            println!("{p}");
        }
        return if problems.is_empty() {
            println!("hub.db: every ballot body holds its package");
            Ok(())
        } else {
            Err(anyhow!("{} damaged ballot bodies", problems.len()))
        };
    }
    if args.vacuum {
        let db = args.data_dir.join("hub.db");
        let v = wardens_hub::store::vacuum(&db)
            .with_context(|| format!("vacuuming {}", db.display()))?;
        println!("hub.db: {} -> {} bytes", v.before, v.after);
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
    secs(args.close_drain_secs, &mut cfg.close_drain);
    if let Some(ms) = args.straggler_grace_ms {
        cfg.straggler_grace = Duration::from_millis(ms);
    }
    secs(args.close_guard_secs, &mut cfg.close_guard);
    if let Some(n) = args.close_guard_floor {
        cfg.close_guard_floor = n;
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
