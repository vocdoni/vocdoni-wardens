//! `wardens-sim`: runs a complete election against a hub and wardens and reports metrics.
#![forbid(unsafe_code)]

mod build;
mod inprocess;
mod metrics;
mod processes;
mod procstat;
mod report;
mod stress;
mod stress_report;
mod workload;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};
use wardens_protocol::params::CensusEntry;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use wardens_ballot::params::StarkElectionParams;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_complaint::wardens::WardensComplaintVerifier;
use wardens_crypto::{UserSigningKey, WardenPublicKey};
use wardens_protocol::params::TrustedWardens;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::routes;
use wardens_sdk::metadata::{Layout, mode_of, parse_layout_spec};
use wardens_sdk::{
    ElectionSpec, HubClient, Organizer, RetryPolicy, Sequencer, Voter, load_trusted_wardens,
    verify_verified_election,
};

use crate::metrics::{DbSize, Metrics, aggregate_bench, check_share_bench, db_size};
use crate::report::{MachineInfo, Outcome, Report, RunParams, git_commit};
use crate::workload::Plan;

#[derive(Parser)]
#[command(
    name = "wardens-sim",
    about = "Shamir wardens voting simulator (lattice commitments)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    #[value(name = "in-process")]
    InProcess,
    #[value(name = "processes")]
    Processes,
}

#[derive(Subcommand)]
enum Cmd {
    /// Runs one election end to end and writes the markdown report.
    Run(RunArgs),
    /// Runs many elections in parallel on one multi-process cluster and writes a load report.
    Stress(stress::StressArgs),
}

#[derive(Parser)]
struct RunArgs {
    #[arg(long)]
    nu: u8,
    #[arg(long)]
    theta: u8,
    #[arg(long)]
    q: u8,
    /// Ballot layout and size, `<single|multiple|ranked|yesno>:<n>`; its mode is the election's.
    #[arg(long)]
    ballot: String,
    #[arg(long)]
    voters: usize,
    /// Fraction of voters that vote a second time after the first pass.
    #[arg(long, default_value_t = 0.10)]
    revote: f64,
    /// Ballots per submission; proven ballots are ~660 KB, so about 72 fit `MAX_BATCH_BYTES`.
    #[arg(long, default_value_t = 64)]
    batch: u32,
    #[arg(long, value_enum)]
    mode: Mode,
    #[arg(long, default_value = "target/release/wardens-hub")]
    hub_bin: PathBuf,
    #[arg(long, default_value = "target/release/warden")]
    warden_bin: PathBuf,
    /// Must not exist or must be empty.
    #[arg(long)]
    work_dir: PathBuf,
    /// Markdown report path.
    #[arg(long)]
    out: PathBuf,
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Hub ack timeout; generous because SLH-DSA signing is slow on a loaded machine.
    #[arg(long, default_value_t = 120)]
    ack_timeout_secs: u64,
    /// Ballots proved at once before submission (default: a quarter of the cores; each proof is
    /// multithreaded).
    #[arg(long)]
    build_threads: Option<usize>,
}

/// What the modes need to start a cluster.
pub struct ClusterOpts {
    /// Number of wardens to start.
    pub nu: u8,
    pub batch: u32,
    pub ack_timeout_secs: u64,
    /// Extra `wardens-hub` flags (processes mode only).
    pub hub_args: Vec<String>,
}

pub enum Backend {
    InProcess(inprocess::Running),
    Processes(processes::Running),
}

pub struct Cluster {
    pub hub_url: String,
    pub trusted_file: PathBuf,
    pub hub_dir: PathBuf,
    pub warden_dirs: Vec<PathBuf>,
    pub backend: Backend,
}

impl Cluster {
    async fn shutdown(self) {
        match self.backend {
            Backend::InProcess(r) => r.shutdown().await,
            Backend::Processes(r) => r.shutdown().await,
        }
    }
}

/// The `wardens-hub` argv (program name first) of a cluster in `work`; both backends use it, so
/// they start the same hub.
pub fn hub_argv(work: &Path, opts: &ClusterOpts, listen: &str) -> Vec<String> {
    let path = |p: &str| work.join(p).display().to_string();
    vec![
        "wardens-hub".into(),
        "--listen".into(),
        listen.into(),
        "--data-dir".into(),
        path("hub"),
        "--registry".into(),
        path("registry.txt"),
        "--max-batch".into(),
        opts.batch
            .max(wardens_protocol::wire::DEFAULT_MAX_BATCH)
            .to_string(),
        "--ack-timeout-secs".into(),
        opts.ack_timeout_secs.to_string(),
        // The simulator's organizers are throwaway keys.
        "--allow-any-organizer".into(),
    ]
}

/// The per-field tally of the hub's lane tally (the ballots are packed into lanes); empty if it
/// does not decode, so a wrong or missing tally never equals an expected one.
pub fn field_tally(policy: &StarkElectionParams, lanes: &[u64]) -> Vec<u64> {
    (policy.packing().decode_tally(policy.mode.num_fields, lanes)).unwrap_or_default()
}

/// Threads for the cheap per-voter work (key derivation), one per core.
pub fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// The ballots proved at once: `--build-threads`, else a quarter of the cores, as each proof is
/// already multithreaded.
pub fn build_threads(arg: Option<usize>) -> usize {
    arg.unwrap_or_else(|| cores() / 4).max(1)
}

/// Writes `registry.txt` and `trusted.txt` (`<slh_pk hex> <name>` per line) in `work`; both
/// binaries and the SDK read this format. Returns the trusted file path.
pub fn write_lists(work: &Path, keys: &[WardenPublicKey]) -> Result<PathBuf> {
    let mut text = String::new();
    for (i, pk) in keys.iter().enumerate() {
        text.push_str(&format!(
            "{} warden-{}\n",
            hex::encode(pk.as_bytes()),
            i + 1
        ));
    }
    std::fs::write(work.join("registry.txt"), &text)?;
    let trusted = work.join("trusted.txt");
    std::fs::write(&trusted, &text)?;
    Ok(trusted)
}

/// Waits until the hub is ready: a starting hub answers its health with another status.
pub async fn wait_health(hub_url: &str) -> Result<()> {
    let http = reqwest::Client::new();
    let url = format!("{hub_url}{}", routes::HEALTH);
    for _ in 0..200 {
        if let Ok(r) = http.get(&url).send().await
            && r.status().is_success()
            && let Ok(body) = r.bytes().await
            && serde_json::from_slice::<serde_json::Value>(&body).is_ok_and(|v| v["status"] == "ok")
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    bail!("hub at {hub_url} did not become healthy")
}

pub async fn wait_wardens(client: &HubClient, nu: usize) -> Result<()> {
    for _ in 0..600 {
        if let Ok(w) = client.wardens().await
            && w.wardens.iter().filter(|w| w.connected).count() >= nu
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    bail!("{nu} wardens did not connect to the hub")
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn sizes(cluster: &Cluster) -> Result<Vec<DbSize>> {
    let mut v = vec![db_size("hub", &cluster.hub_dir)?];
    for (i, d) in cluster.warden_dirs.iter().enumerate() {
        v.push(db_size(&format!("warden-{}", i + 1), d)?);
    }
    Ok(v)
}

pub fn prepare_work_dir(dir: &Path) -> Result<()> {
    if dir.exists() {
        let empty = std::fs::read_dir(dir)?.next().is_none();
        if !empty {
            bail!("work dir {} is not empty", dir.display());
        }
    }
    std::fs::create_dir_all(dir)?;
    Ok(())
}

/// Drives the election; returns the metrics and the outcome. The cluster stays up for the caller
/// to shut down.
async fn drive(
    args: &RunArgs,
    layout: &Layout,
    cluster: &Cluster,
    plan: &Plan,
    metrics: &mut Metrics,
) -> Result<Outcome> {
    let trusted: TrustedWardens = load_trusted_wardens(&cluster.trusted_file)?;
    let client = HubClient::new(&cluster.hub_url, Duration::from_secs(600))?;
    wait_wardens(&client, usize::from(args.nu)).await?;

    // The census; the keys are derived again, one per ballot, when each is built.
    let census: Vec<_> = build::par_map(
        plan.voter_seeds.len(),
        build_threads(args.build_threads),
        |i| {
            let sk = UserSigningKey::from_seed(plan.voter_seeds.get(i)?);
            Some(CensusEntry::unit(Voter::new(sk).voter_id()))
        },
    );

    let organizer = Organizer::new(
        UserSigningKey::generate(&mut wardens_crypto::os_rng()),
        client.clone(),
    );
    let now = now_secs();
    let spec = ElectionSpec {
        nu: args.nu,
        theta: args.theta,
        quorum_q: args.q,
        mode: mode_of(layout),
        max_weight: 1,
        start: now.saturating_sub(10),
        end: now + 24 * 3600,
        allow_theta_one: false,
        committee: None,
        organizer_nonce: None,
    };
    let policy = organizer.create_election(spec, census, &trusted).await?;
    let id = policy.wardens.election_id;
    let keys = organizer
        .wait_ready(&id, &trusted, Duration::from_secs(300))
        .await
        .context("key ceremony")?;

    // Prove every ballot before the timed submission phase, on all build threads.
    let (plan_b, keys_b, policy_b) = (plan.clone(), keys.clone(), policy.clone());
    let threads = build_threads(args.build_threads);
    let built = tokio::task::spawn_blocking(move || -> Result<_> {
        let circuit = ElectionCircuit::new(policy_b).map_err(|e| anyhow!("circuit setup: {e}"))?;
        build::build_all(&circuit, &keys_b, &plan_b, threads)
    })
    .await??;
    metrics.build_ms = built.build_ms;
    metrics.proof_bytes = built.proof_bytes;
    metrics.build_wall_secs = built.wall_secs;
    let envelopes = built.envelopes;
    metrics.ballots = envelopes.len();
    if let Some(e) = envelopes.first() {
        metrics.package_bytes = e.package.len();
        metrics.envelope_bytes = e.package.len() + e.voter_pk.len() + e.voter_sig.len();
    }

    // Submit in batches, sequentially; latency is submit -> every envelope logged and certified.
    let sequencer = Sequencer::new(client.clone(), trusted.clone());
    let retry = RetryPolicy {
        attempts: 5,
        backoff: Duration::from_millis(500),
    };
    let batch = args.batch as usize;
    let mut rest = envelopes;
    let phase = Instant::now();
    while !rest.is_empty() {
        let tail = rest.split_off(batch.min(rest.len()));
        let chunk = std::mem::replace(&mut rest, tail);
        let t = Instant::now();
        let fates = sequencer
            .submit_and_wait(&keys, chunk, retry, Duration::from_secs(600))
            .await?;
        if let Some(f) = fates
            .iter()
            .find(|f| !matches!(f, wardens_sdk::Fate::Logged { .. }))
        {
            bail!("a ballot was not logged: {f:?}");
        }
        metrics.ack_ms.push(t.elapsed().as_secs_f64() * 1e3);
    }
    metrics.submit_secs = phase.elapsed().as_secs_f64();

    metrics.db_before_close = sizes(cluster)?;

    // Close and wait for the terminal state.
    let t = Instant::now();
    organizer.close(&id).await?;
    let result = organizer.wait_result(&id, Duration::from_secs(900)).await?;
    metrics.tally_secs = t.elapsed().as_secs_f64();
    // Let the wardens destroy their seeds on the terminal push before sizing.
    tokio::time::sleep(Duration::from_secs(3)).await;
    metrics.db_final = sizes(cluster)?;

    let expected = plan.expected_tally();
    let hub_tally = result
        .result
        .as_ref()
        .map(|r| field_tally(&policy, &r.tally))
        .unwrap_or_default();
    let (verified, detail) =
        match verify_verified_election(&client, &id, &trusted, &WardensComplaintVerifier, None)
            .await
        {
            Ok(o) => (
                o.state == ElectionState::Finished && field_tally(&policy, &o.tally) == expected,
                format!(
                    "state {:?}, consistency {:?}, {} partials, {} excluded",
                    o.state, o.consistency, o.partials, o.excluded
                ),
            ),
            Err(e) => (false, format!("error: {e}")),
        };
    let ok = result.state == ElectionState::Finished && hub_tally == expected && verified;
    Ok(Outcome {
        expected,
        hub_tally,
        verified,
        verify_detail: detail,
        ok,
    })
}

async fn run(args: RunArgs) -> Result<Report> {
    if !(0.0..=1.0).contains(&args.revote) {
        bail!("--revote must be within 0..=1");
    }
    prepare_work_dir(&args.work_dir)?;
    let mut machine = MachineInfo::collect();
    let layout = parse_layout_spec(&args.ballot).map_err(|e| anyhow!("--ballot: {e}"))?;
    let plan = Plan::generate(args.seed, args.voters, &layout, args.revote);
    let opts = ClusterOpts {
        nu: args.nu,
        batch: args.batch,
        ack_timeout_secs: args.ack_timeout_secs,
        hub_args: Vec::new(),
    };
    let cluster = match args.mode {
        Mode::InProcess => inprocess::start(&args.work_dir, &opts).await?,
        Mode::Processes => {
            processes::start(&args.work_dir, &opts, &args.hub_bin, &args.warden_bin).await?
        }
    };

    let mut m = Metrics::default();
    let outcome = drive(&args, &layout, &cluster, &plan, &mut m).await;
    if let Backend::InProcess(r) = &cluster.backend {
        m.open_nodes = r.open_time();
        m.warden_bodies = Some(r.bodies());
    }
    cluster.shutdown().await;
    let outcome = outcome?;

    // Always benchmark check_share locally; in processes mode this is the only open time.
    let nf = u8::try_from(layout.num_fields).context("fields")?;
    let max_value = mode_of(&layout).max_value;
    m.open_bench = Some(check_share_bench(args.nu, args.theta, nf, max_value, 1000)?);
    m.aggregate_bench = Some(aggregate_bench(nf, 1000)?);
    machine.finish();
    let report = Report {
        date: report::today(),
        commit: git_commit(),
        params: RunParams {
            nu: args.nu,
            theta: args.theta,
            q: args.q,
            ballot: args.ballot.clone(),
            nf: layout.num_fields,
            max_value,
            build_threads: build_threads(args.build_threads),
            voters: args.voters,
            revote: args.revote,
            revote_ballots: plan.revotes(),
            batch: args.batch as usize,
            mode: match args.mode {
                Mode::InProcess => "in-process".into(),
                Mode::Processes => "processes".into(),
            },
            seed: args.seed,
            ack_timeout_secs: args.ack_timeout_secs,
        },
        machine,
        metrics: m,
        outcome,
    };
    let md = report.render();
    if let Some(parent) = args.out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&args.out, &md).with_context(|| format!("writing {}", args.out.display()))?;
    println!("{md}");
    Ok(report)
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    let r = match Cli::parse().cmd {
        Cmd::Run(args) => run(args).await.map(|r| r.outcome.ok),
        Cmd::Stress(args) => stress::run(args).await,
    };
    match r {
        Ok(true) => {
            println!("RESULT OK");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            println!("RESULT FAILED");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("RESULT FAILED: {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small `yesno:4` election in process: every ballot is proved for real and the hub's
    /// tally equals the expected one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_run_with_real_proofs_tallies_the_expected_votes() {
        let dir = std::env::temp_dir().join(format!("wardens-sim-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let work = dir.join("work");
        let out = dir.join("report.md");
        let args = RunArgs::parse_from([
            "run",
            "--nu=3",
            "--theta=2",
            "--q=2",
            "--ballot=yesno:4",
            "--voters=12",
            "--revote=0.25",
            "--mode=in-process",
            "--build-threads=2",
            &format!("--work-dir={}", work.display()),
            &format!("--out={}", out.display()),
        ]);
        let report = run(args).await.expect("run");
        let _ = std::fs::remove_dir_all(&dir);
        let o = &report.outcome;
        assert!(o.expected.iter().any(|&t| t > 0), "{:?}", o.expected);
        assert_eq!(o.hub_tally, o.expected);
        assert!(o.ok && o.verified, "{}", o.verify_detail);
        let m = &report.metrics;
        assert_eq!(m.ballots, 15);
        assert_eq!(m.proof_bytes.len(), 15);
        assert!(m.proof_bytes.iter().all(|&b| b > 0));
    }
}
