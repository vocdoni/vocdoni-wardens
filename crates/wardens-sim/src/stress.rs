//! `wardens-sim stress`: K elections in parallel on one cluster of N warden processes and one
//! hub process. Phases: key ceremonies, ballot building, submission, close and tally, verify.
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use wardens_protocol::params::CensusEntry;

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use rand::RngExt;
use tokio::sync::watch;
use wardens_ballot::params::StarkElectionParams;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_complaint::wardens::WardensComplaintVerifier;
use wardens_crypto::UserSigningKey;
use wardens_protocol::ElectionId;
use wardens_protocol::WardenId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::{TrustedWardens, warden_id};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::ErrorCode;

/// Waits until every envelope of `chunk` (queued by the hub) is logged and certified (SPEC.md
/// "Ingest queue"); the last batch that logged one.
async fn logged_batch(
    seq: &Sequencer,
    keys: &VerifiedKeySet,
    chunk: &[BallotEnvelope],
) -> Result<u32, SdkError> {
    let digests = (chunk.iter())
        .map(|e| wardens_sdk::receipt(&keys.params, e))
        .collect::<Result<Vec<_>, _>>()?;
    let fates = seq
        .wait_logged(&keys.params, &digests, Duration::from_secs(600))
        .await?;
    let mut last = 0;
    for f in fates {
        match f {
            wardens_sdk::Fate::Logged { batch_no, .. } => last = last.max(batch_no),
            _ => return Err(SdkError::InvalidInput("a queued ballot was not logged")),
        }
    }
    Ok(last)
}
use wardens_sdk::metadata::{Layout, mode_of, parse_layout_spec};
use wardens_sdk::{
    ElectionSpec, HubClient, Organizer, RetryPolicy, SdkError, Sequencer, Voter,
    load_trusted_wardens, verify_verified_election,
};

use crate::build::{Built, build_all, par_map};
use crate::metrics::{DbSize, db_size};
use crate::processes::{Running, StopSignal};
use crate::procstat::{Point, Sampler};
use crate::report::MachineInfo;
use crate::stress_report;
use crate::workload::Plan;
use crate::{Backend, ClusterOpts, now_secs, prepare_work_dir};

#[derive(Parser, Clone, Debug)]
pub struct StressArgs {
    /// Wardens in the cluster (N).
    #[arg(long, default_value_t = 5)]
    pub wardens: u8,
    /// Elections run in parallel (K).
    #[arg(long, default_value_t = 1)]
    pub elections: usize,
    #[arg(long)]
    pub nu: u8,
    #[arg(long)]
    pub theta: u8,
    #[arg(long)]
    pub q: u8,
    /// Ballot layout and size, `<single|multiple|ranked|yesno>:<n>`; its mode is every election's.
    #[arg(long, default_value = "yesno:8")]
    pub ballot: String,
    /// Voters per election.
    #[arg(long)]
    pub voters: usize,
    /// Fraction of voters that vote again after every first ballot of the election is in.
    #[arg(long, default_value_t = 0.0)]
    pub revote: f64,
    #[arg(long, default_value_t = 256)]
    pub batch: u32,
    /// Concurrent submitters (sequencers) per election.
    #[arg(long, default_value_t = 1)]
    pub submitters: usize,
    /// Election e gets wardens (e * stride + j) mod N for j < nu.
    #[arg(long, default_value_t = 1)]
    pub committee_stride: usize,
    /// Ballots proved at once before submission (default: a quarter of the cores; each proof is
    /// multithreaded).
    #[arg(long)]
    pub build_threads: Option<usize>,
    /// Base backoff after a failed submission attempt (jittered, doubled for non-Busy errors).
    #[arg(long, default_value_t = 100)]
    pub retry_backoff_ms: u64,
    #[arg(long, default_value_t = 2000)]
    pub max_attempts: u32,
    /// Submit each batch with one stock `Sequencer::submit_batch` call under
    /// `RetryPolicy::default()` instead of the loop above. A call that still fails is counted
    /// as `sdk call failed: <kind>` and the batch goes out again in a new call.
    #[arg(long)]
    pub sdk_retry: bool,
    /// Deadline of each phase (ceremony, submission, close to result).
    #[arg(long, default_value_t = 900)]
    pub phase_timeout_secs: u64,
    #[arg(long, default_value_t = 1000)]
    pub sample_ms: u64,
    /// `kind[:warden]@phase+secs[/down_secs]`, kind in kill-warden, term-warden, kill-hub,
    /// term-hub; phase in ceremony, submit, close. Example: `kill-warden:2@submit+10/5`.
    #[arg(long = "fault")]
    pub faults: Vec<String>,
    /// Extra flag passed to `wardens-hub` (repeatable), e.g. `--hub-arg=--max-queued-batches=8`.
    #[arg(long = "hub-arg", allow_hyphen_values = true)]
    pub hub_args: Vec<String>,
    #[arg(long, default_value = "target/release/wardens-hub")]
    pub hub_bin: PathBuf,
    #[arg(long, default_value = "target/release/warden")]
    pub warden_bin: PathBuf,
    /// Must not exist or must be empty.
    #[arg(long)]
    pub work_dir: PathBuf,
    /// Markdown report path; the JSON goes next to it with a `.json` extension.
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long, default_value_t = 1)]
    pub seed: u64,
    #[arg(long, default_value_t = 120)]
    pub ack_timeout_secs: u64,
    /// Free text shown in the report title.
    #[arg(long, default_value = "")]
    pub label: String,
}

impl StressArgs {
    /// The layout of `--ballot`; `run` has checked it, so a bad one reads as 0 here.
    fn layout(&self) -> Option<Layout> {
        parse_layout_spec(&self.ballot).ok()
    }

    pub fn nf(&self) -> usize {
        self.layout().map_or(0, |l| l.num_fields)
    }

    pub fn max_value(&self) -> u64 {
        self.layout().map_or(0, |l| mode_of(&l).max_value)
    }
}

/// One batch as the submitter saw it.
#[derive(Clone, Debug, Default)]
pub struct BatchRecord {
    pub size: usize,
    pub attempts: u32,
    /// Latency of the attempt that succeeded: HTTP submit to verified certificate.
    pub attempt_ms: f64,
    /// From the first attempt to success, retries and backoff included.
    pub total_ms: f64,
    /// Seconds since the submission phase started.
    pub committed_at: f64,
    pub batch_no: Option<u32>,
    pub ok: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ElectionStats {
    pub idx: usize,
    pub eid: String,
    pub committee: Vec<usize>,
    pub ballots: usize,
    pub revotes: usize,
    pub ceremony_secs: f64,
    pub submit_start: f64,
    pub submit_end: f64,
    pub batches: Vec<BatchRecord>,
    pub errors: BTreeMap<String, u64>,
    pub close_secs: f64,
    pub close_attempts: u32,
    pub state: String,
    pub verify_detail: String,
    pub expected: Vec<u64>,
    pub hub_tally: Vec<u64>,
    pub verified: bool,
    pub ok: bool,
    pub failure: Option<String>,
}

/// Phases a fault can be timed from, in run order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Ceremony,
    Submit,
    Close,
}

#[derive(Clone, Debug)]
pub struct FaultSpec {
    pub text: String,
    /// `None` for the hub.
    pub warden: Option<u8>,
    pub signal: StopSignal,
    pub phase: Phase,
    pub at: f64,
    pub down: f64,
}

#[derive(Clone, Debug, Default)]
pub struct FaultEvent {
    pub text: String,
    /// Seconds since the run started.
    pub down_at: Option<f64>,
    pub up_at: Option<f64>,
    /// Hub healthy and every warden connected (hub faults), or that warden connected.
    pub recovered_at: Option<f64>,
    pub note: String,
}

pub fn parse_fault(text: &str) -> Result<FaultSpec> {
    let (kind, when) = text
        .split_once('@')
        .ok_or_else(|| anyhow!("fault {text}: missing @"))?;
    let (kind, warden) = match kind.split_once(':') {
        Some((k, w)) => (k, Some(w.parse::<u8>().context("fault warden index")?)),
        None => (kind, None),
    };
    let (signal, is_hub) = match kind {
        "kill-warden" => (StopSignal::Kill, false),
        "term-warden" => (StopSignal::Term, false),
        "kill-hub" => (StopSignal::Kill, true),
        "term-hub" => (StopSignal::Term, true),
        _ => bail!("fault {text}: unknown kind {kind}"),
    };
    if is_hub == warden.is_some() {
        bail!("fault {text}: warden faults need :index, hub faults take none");
    }
    let (phase, rest) = when
        .split_once('+')
        .ok_or_else(|| anyhow!("fault {text}: expected phase+secs"))?;
    let phase = match phase {
        "ceremony" => Phase::Ceremony,
        "submit" => Phase::Submit,
        "close" => Phase::Close,
        _ => bail!("fault {text}: unknown phase {phase}"),
    };
    let (at, down) = match rest.split_once('/') {
        Some((a, d)) => (a.parse()?, d.parse()?),
        None => (rest.parse()?, 0.0),
    };
    Ok(FaultSpec {
        text: text.to_string(),
        warden,
        signal,
        phase,
        at,
        down,
    })
}

/// Everything the run collected; rendered by `stress_report`.
pub struct StressRun {
    pub args: StressArgs,
    pub commit: String,
    pub date: String,
    pub machine: MachineInfo,
    pub ceremony_phase: (f64, f64),
    pub build_phase: (f64, f64),
    pub submit_phase: (f64, f64),
    pub close_phase: (f64, f64),
    pub elections: Vec<ElectionStats>,
    /// Per ballot: build time with its proof, and the proof size.
    pub build_ms: Vec<f64>,
    pub proof_bytes: Vec<usize>,
    pub statuses: BTreeMap<String, u64>,
    pub points: Vec<Point>,
    pub faults: Vec<FaultEvent>,
    pub db_before_close: Vec<DbSize>,
    pub db_final: Vec<DbSize>,
    pub logs: Vec<stress_report::LogSummary>,
    pub error: Option<String>,
}

/// Counters shared by every task.
#[derive(Default)]
struct Shared {
    statuses: Mutex<BTreeMap<String, u64>>,
}

impl Shared {
    fn status(&self, key: String) {
        if let Ok(mut m) = self.statuses.lock() {
            *m.entry(key).or_default() += 1;
        }
    }
}

fn status_of(e: &SdkError) -> String {
    match e {
        SdkError::Api(a) => format!("{} {:?}", a.code.http_status(), a.code),
        SdkError::Http { status, .. } => format!("{status} (non-ApiError body)"),
        SdkError::Transport(_) => "transport error".into(),
        _ => "client-side error".into(),
    }
}

/// Error kind used in the per-election counters.
fn kind_of(e: &SdkError) -> String {
    match e {
        SdkError::Api(a) => match a.batch_errors.first() {
            Some((_, adm)) => format!("{:?}({adm:?})", a.code),
            None if a.code == ErrorCode::Busy => "Busy".into(),
            None => format!(
                "{:?}: {}",
                a.code,
                a.detail.chars().take(60).collect::<String>()
            ),
        },
        SdkError::Http { status, .. } => format!("http {status}"),
        SdkError::Transport(t) if t.is_connect() => "transport: connect".into(),
        SdkError::Transport(t) if t.is_timeout() => "transport: timeout".into(),
        SdkError::Transport(t) if t.is_body() || t.is_decode() => "transport: body".into(),
        SdkError::Transport(_) => "transport: other".into(),
        SdkError::Verify(v) => format!("verify: {v}"),
        other => other.to_string().chars().take(80).collect(),
    }
}

/// Errors that a retry cannot fix (or that must never be papered over).
fn is_fatal(e: &SdkError) -> bool {
    match e {
        SdkError::Transport(_) | SdkError::Http { .. } => false,
        SdkError::Api(a) => matches!(
            a.code,
            ErrorCode::BatchRejected
                | ErrorCode::BadRequest
                | ErrorCode::EmptyBatch
                | ErrorCode::BatchTooLarge
                | ErrorCode::BodyTooLarge
                | ErrorCode::BadSignature
                | ErrorCode::CensusMismatch
                | ErrorCode::Unauthorized
                | ErrorCode::NotFound
        ),
        _ => true,
    }
}

fn jittered(base: Duration) -> Duration {
    base.mul_f64(0.5 + wardens_crypto::os_rng().random::<f64>())
}

fn secs_since(t0: Instant) -> f64 {
    t0.elapsed().as_secs_f64()
}

/// One election after its ceremony.
struct Ready {
    idx: usize,
    eid: ElectionId,
    keys: Arc<VerifiedKeySet>,
    circuit: Arc<ElectionCircuit>,
    policy: StarkElectionParams,
    organizer: Arc<Organizer>,
    plan: Arc<Plan>,
}

/// Committee indices (0-based) of election `e`.
fn committee_of(e: usize, n: usize, nu: usize, stride: usize) -> Vec<usize> {
    (0..nu).map(|j| (e * stride + j) % n).collect()
}

#[allow(clippy::too_many_arguments)]
async fn ceremony(
    e: usize,
    args: &StressArgs,
    client: &HubClient,
    trusted: &TrustedWardens,
    ids: &[WardenId],
    plan: Arc<Plan>,
    layout: &Layout,
    census: Vec<wardens_protocol::VoterId>,
    t0: Instant,
) -> (ElectionStats, Option<Ready>) {
    let committee = committee_of(
        e,
        usize::from(args.wardens),
        usize::from(args.nu),
        args.committee_stride,
    );
    let mut st = ElectionStats {
        idx: e,
        committee: committee.iter().map(|i| i + 1).collect(),
        ..ElectionStats::default()
    };
    st.ballots = plan.ballots.len();
    st.revotes = plan.revotes();
    st.expected = plan.expected_tally();
    let organizer = Arc::new(Organizer::new(
        UserSigningKey::generate(&mut wardens_crypto::os_rng()),
        client.clone(),
    ));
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
        committee: Some(
            committee
                .iter()
                .filter_map(|i| ids.get(*i).copied())
                .collect(),
        ),
        organizer_nonce: None,
    };
    let start = Instant::now();
    let census = census.into_iter().map(CensusEntry::unit).collect();
    let params = match organizer.create_election(spec, census, trusted).await {
        Ok(p) => p,
        Err(e) => {
            st.failure = Some(format!("create: {e}"));
            return (st, None);
        }
    };
    let eid = params.wardens.election_id;
    st.eid = hex::encode(eid);
    let deadline = start + Duration::from_secs(args.phase_timeout_secs);
    let keys = loop {
        match client.election(&eid).await {
            Ok(info) => {
                if let ElectionState::Failed(_) = info.state {
                    st.failure = Some(format!("ceremony: {:?}", info.state));
                    st.state = format!("{:?}", info.state);
                    return (st, None);
                }
                if let Some(ks) = info.key_set {
                    match ks.verify(trusted, None) {
                        Ok(vks) if vks.params == params.wardens => break vks,
                        Ok(_) => {
                            st.failure = Some("ceremony: key set params differ".into());
                            return (st, None);
                        }
                        Err(e) => {
                            st.failure = Some(format!("ceremony: key set: {e}"));
                            return (st, None);
                        }
                    }
                }
            }
            Err(e) => {
                *st.errors
                    .entry(format!("ceremony poll: {}", kind_of(&e)))
                    .or_default() += 1
            }
        }
        if Instant::now() >= deadline {
            st.failure = Some("ceremony: timeout".into());
            return (st, None);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    st.ceremony_secs = start.elapsed().as_secs_f64();
    // The circuit's setup is per election and shared by every ballot proof of it.
    let policy = params.clone();
    let circuit = match tokio::task::spawn_blocking(move || ElectionCircuit::new(params)).await {
        Ok(Ok(c)) => Arc::new(c),
        other => {
            st.failure = Some(format!(
                "circuit setup: {:?}",
                other.err().map(|e| e.to_string())
            ));
            return (st, None);
        }
    };
    tracing::info!(
        election = e,
        secs = st.ceremony_secs,
        at = secs_since(t0),
        "ceremony done"
    );
    (
        st,
        Some(Ready {
            idx: e,
            eid,
            keys: Arc::new(keys),
            circuit,
            policy,
            organizer,
            plan,
        }),
    )
}

struct SubmitCtx {
    client: HubClient,
    trusted: TrustedWardens,
    shared: Arc<Shared>,
    args: StressArgs,
    t_submit: Instant,
}

/// Submits `chunks` with `submitters` concurrent tasks; returns the batch records and the error
/// counts.
async fn submit_chunks(
    ctx: Arc<SubmitCtx>,
    keys: Arc<VerifiedKeySet>,
    chunks: Vec<Vec<BallotEnvelope>>,
) -> (Vec<BatchRecord>, BTreeMap<String, u64>, Option<String>) {
    let queue = Arc::new(Mutex::new(VecDeque::from(chunks)));
    let mut tasks = Vec::new();
    for _ in 0..ctx.args.submitters.max(1) {
        let (queue, ctx, keys) = (queue.clone(), ctx.clone(), keys.clone());
        tasks.push(tokio::spawn(async move {
            let seq = Sequencer::new(ctx.client.clone(), ctx.trusted.clone());
            let once = RetryPolicy {
                attempts: 1,
                backoff: Duration::ZERO,
            };
            let deadline = Instant::now() + Duration::from_secs(ctx.args.phase_timeout_secs);
            let mut recs = Vec::new();
            let mut errs: BTreeMap<String, u64> = BTreeMap::new();
            let mut fatal = None;
            loop {
                let chunk = queue.lock().ok().and_then(|mut q| q.pop_front());
                let Some(chunk) = chunk else { break };
                let mut rec = BatchRecord {
                    size: chunk.len(),
                    ..BatchRecord::default()
                };
                let first = Instant::now();
                let mut backoff = Duration::from_millis(ctx.args.retry_backoff_ms);
                loop {
                    rec.attempts += 1;
                    let mut t = Instant::now();
                    let res = if ctx.args.sdk_retry {
                        let policy = RetryPolicy::default();
                        let mut retried = 0;
                        let r = seq
                            .enqueue_observed(&keys, chunk.clone(), policy, |e, wait| {
                                ctx.shared.status(status_of(e));
                                *errs.entry(kind_of(e)).or_default() += 1;
                                retried += 1;
                                t = Instant::now() + wait;
                            })
                            .await;
                        rec.attempts += retried;
                        if let Err(e) = &r {
                            *errs
                                .entry(format!("sdk call failed: {}", kind_of(e)))
                                .or_default() += 1;
                        }
                        r
                    } else {
                        seq.enqueue(&keys, chunk.clone(), once).await
                    };
                    let res = match res {
                        Ok(_) => logged_batch(&seq, &keys, &chunk).await,
                        Err(e) => Err(e),
                    };
                    match res {
                        Ok(batch_no) => {
                            ctx.shared.status("202 queued, logged".into());
                            rec.attempt_ms = t.elapsed().as_secs_f64() * 1e3;
                            rec.total_ms = first.elapsed().as_secs_f64() * 1e3;
                            rec.committed_at = secs_since(ctx.t_submit);
                            rec.batch_no = Some(batch_no);
                            rec.ok = true;
                            break;
                        }
                        Err(e) => {
                            ctx.shared.status(status_of(&e));
                            *errs.entry(kind_of(&e)).or_default() += 1;
                            if is_fatal(&e)
                                || rec.attempts >= ctx.args.max_attempts
                                || Instant::now() >= deadline
                            {
                                fatal = Some(format!(
                                    "batch gave up after {} attempts: {e}",
                                    rec.attempts
                                ));
                                rec.total_ms = first.elapsed().as_secs_f64() * 1e3;
                                break;
                            }
                            let busy = matches!(&e, SdkError::Api(a) if a.code == ErrorCode::Busy);
                            tokio::time::sleep(jittered(backoff)).await;
                            if !busy {
                                backoff = (backoff * 2).min(Duration::from_secs(2));
                            }
                        }
                    }
                }
                recs.push(rec);
                if fatal.is_some() {
                    break;
                }
            }
            (recs, errs, fatal)
        }));
    }
    let mut recs = Vec::new();
    let mut errs: BTreeMap<String, u64> = BTreeMap::new();
    let mut fatal = None;
    for t in tasks {
        match t.await {
            Ok((r, e, f)) => {
                recs.extend(r);
                for (k, v) in e {
                    *errs.entry(k).or_default() += v;
                }
                fatal = fatal.or(f);
            }
            Err(e) => fatal = Some(format!("submitter task: {e}")),
        }
    }
    (recs, errs, fatal)
}

/// Submission of one election: the first pass, then the revotes, each with the configured
/// number of submitters.
async fn submit_election(
    ctx: Arc<SubmitCtx>,
    r: &Ready,
    envelopes: Vec<BallotEnvelope>,
    st: &mut ElectionStats,
) {
    st.submit_start = secs_since(ctx.t_submit);
    if envelopes.len() != r.plan.ballots.len() {
        st.failure = Some(format!(
            "built {} of {} ballots (see the build error in the log)",
            envelopes.len(),
            r.plan.ballots.len()
        ));
        return;
    }
    let first_len = r.plan.ballots.iter().filter(|b| !b.revote).count();
    let mut envelopes = envelopes;
    let revotes = envelopes.split_off(first_len.min(envelopes.len()));
    let batch = ctx.args.batch.max(1) as usize;
    for part in [envelopes, revotes] {
        if part.is_empty() {
            continue;
        }
        // `--batch` caps the count; the split keeps each request under the hub's byte limits.
        let chunks: Vec<Vec<BallotEnvelope>> = part
            .chunks(batch)
            .flat_map(|c| wardens_sdk::split_for_submission(c.to_vec()))
            .collect();
        let (recs, errs, fatal) = submit_chunks(ctx.clone(), r.keys.clone(), chunks).await;
        st.batches.extend(recs);
        for (k, v) in errs {
            *st.errors.entry(k).or_default() += v;
        }
        if let Some(f) = fatal {
            st.failure = Some(f);
            break;
        }
    }
    st.submit_end = secs_since(ctx.t_submit);
}

/// Close (retried through hub restarts) and wait for a terminal state.
async fn close_election(
    client: &HubClient,
    shared: &Shared,
    r: &Ready,
    st: &mut ElectionStats,
    timeout: Duration,
) -> Option<ElectionState> {
    let start = Instant::now();
    let deadline = start + timeout;
    loop {
        st.close_attempts += 1;
        match r.organizer.close(&r.eid).await {
            Ok(_) => {
                shared.status("200 close".into());
                break;
            }
            Err(e) => {
                shared.status(status_of(&e));
                *st.errors
                    .entry(format!("close: {}", kind_of(&e)))
                    .or_default() += 1;
                if is_fatal(&e) || Instant::now() >= deadline {
                    st.failure = Some(format!("close: {e}"));
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    loop {
        match client.result(&r.eid).await {
            Ok(res) if res.state.is_terminal() => {
                st.close_secs = start.elapsed().as_secs_f64();
                st.hub_tally = res
                    .result
                    .map(|x| crate::field_tally(&r.policy, &x.tally))
                    .unwrap_or_default();
                st.state = format!("{:?}", res.state);
                return Some(res.state);
            }
            Ok(_) => {}
            Err(e) => {
                *st.errors
                    .entry(format!("result poll: {}", kind_of(&e)))
                    .or_default() += 1
            }
        }
        if Instant::now() >= deadline {
            st.failure = Some("close: no terminal state before the phase timeout".into());
            if let Ok(res) = client.result(&r.eid).await {
                st.state = format!("{:?} (not terminal)", res.state);
            }
            return None;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn sizes(hub_dir: &std::path::Path, warden_dirs: &[PathBuf]) -> Vec<DbSize> {
    let mut v = Vec::new();
    if let Ok(s) = db_size("hub", hub_dir) {
        v.push(s);
    }
    for (i, d) in warden_dirs.iter().enumerate() {
        if let Ok(s) = db_size(&format!("warden-{}", i + 1), d) {
            v.push(s);
        }
    }
    v
}

/// Waits until the hub answers health and lists the given wardens (all if `None`) connected.
async fn wait_recovered(
    client: &HubClient,
    hub_url: &str,
    warden: Option<WardenId>,
    n: usize,
) -> bool {
    if crate::wait_health(hub_url).await.is_err() {
        return false;
    }
    for _ in 0..1200 {
        if let Ok(w) = client.wardens().await {
            let up = match warden {
                Some(id) => w.wardens.iter().any(|x| x.warden_id == id && x.connected),
                None => w.wardens.iter().filter(|x| x.connected).count() >= n,
            };
            if up {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn run_fault(
    spec: FaultSpec,
    ev: Arc<Mutex<FaultEvent>>,
    running: Arc<tokio::sync::Mutex<Running>>,
    mut phase_rx: watch::Receiver<Option<(Phase, Instant)>>,
    client: HubClient,
    hub_url: String,
    ids: Vec<WardenId>,
    t0: Instant,
) {
    // Progress is written as it happens so a fault cut short by the end of the run still shows.
    let set = |f: &dyn Fn(&mut FaultEvent)| {
        if let Ok(mut e) = ev.lock() {
            f(&mut e);
        }
    };
    // Wait for the phase to start (phases only move forward).
    let start = loop {
        if let Some((p, at)) = *phase_rx.borrow()
            && p >= spec.phase
        {
            if p != spec.phase {
                set(&|e| e.note = "phase passed before the fault fired".into());
                return;
            }
            break at;
        }
        if phase_rx.changed().await.is_err() {
            set(&|e| e.note = "run ended before the phase".into());
            return;
        }
    };
    tokio::time::sleep_until((start + Duration::from_secs_f64(spec.at)).into()).await;
    let name = match spec.warden {
        Some(i) => format!("warden-{i}"),
        None => "hub".to_string(),
    };
    let t = secs_since(t0);
    set(&|e| e.down_at = Some(t));
    tracing::warn!(fault = %spec.text, "fault: stopping {name}");
    if let Err(err) = running.lock().await.stop(&name, spec.signal).await {
        set(&|e| e.note = format!("stop failed: {err}"));
        return;
    }
    tokio::time::sleep(Duration::from_secs_f64(spec.down)).await;
    if let Err(err) = running.lock().await.restart(&name) {
        set(&|e| e.note = format!("restart failed: {err}"));
        return;
    }
    let t = secs_since(t0);
    set(&|e| e.up_at = Some(t));
    tracing::warn!(fault = %spec.text, "fault: restarted {name}");
    let target = spec
        .warden
        .and_then(|i| ids.get(usize::from(i).saturating_sub(1)).copied());
    if wait_recovered(&client, &hub_url, target, ids.len()).await {
        let t = secs_since(t0);
        set(&|e| e.recovered_at = Some(t));
    } else {
        set(&|e| e.note = "did not recover within 120 s".into());
    }
}

pub async fn run(args: StressArgs) -> Result<bool> {
    if !(0.0..=1.0).contains(&args.revote) {
        bail!("--revote must be within 0..=1");
    }
    if args.nu > args.wardens {
        bail!("--nu must not exceed --wardens");
    }
    parse_layout_spec(&args.ballot).map_err(|e| anyhow!("--ballot: {e}"))?;
    let faults: Vec<FaultSpec> = args
        .faults
        .iter()
        .map(|f| parse_fault(f))
        .collect::<Result<_>>()?;
    for f in &faults {
        if f.warden.is_some_and(|w| w == 0 || w > args.wardens) {
            bail!("fault {}: no such warden", f.text);
        }
    }
    prepare_work_dir(&args.work_dir)?;
    let mut machine = MachineInfo::collect();
    let opts = ClusterOpts {
        nu: args.wardens,
        batch: args.batch,
        ack_timeout_secs: args.ack_timeout_secs,
        hub_args: args.hub_args.clone(),
    };
    let cluster =
        crate::processes::start(&args.work_dir, &opts, &args.hub_bin, &args.warden_bin).await?;
    let (hub_url, trusted_file, hub_dir, warden_dirs) = (
        cluster.hub_url.clone(),
        cluster.trusted_file.clone(),
        cluster.hub_dir.clone(),
        cluster.warden_dirs.clone(),
    );
    let Backend::Processes(running) = cluster.backend else {
        bail!("stress needs processes mode");
    };
    let running = Arc::new(tokio::sync::Mutex::new(running));
    let t0 = Instant::now();

    // /proc sampler.
    let points = Arc::new(Mutex::new(Vec::new()));
    let sampler = {
        let (running, points) = (running.clone(), points.clone());
        let every = Duration::from_millis(args.sample_ms.max(100));
        tokio::spawn(async move {
            let mut s = Sampler::default();
            let me = std::process::id();
            loop {
                let mut pids = running.lock().await.pids();
                pids.push(("sim".into(), me));
                let t = secs_since(t0);
                let pts = tokio::task::spawn_blocking(move || {
                    let r = s.sample(t, &pids);
                    (s, r)
                })
                .await;
                let Ok((back, pts)) = pts else { return };
                s = back;
                if let Ok(mut p) = points.lock() {
                    p.extend(pts);
                }
                tokio::time::sleep(every).await;
            }
        })
    };

    let result = drive(
        &args,
        &faults,
        &running,
        &hub_url,
        &trusted_file,
        &hub_dir,
        &warden_dirs,
        t0,
    )
    .await;
    sampler.abort();
    let _ = sampler.await;

    let (mut run, fault_tasks) = match result {
        Ok(v) => v,
        Err(e) => {
            if let Ok(r) = Arc::try_unwrap(running).map(tokio::sync::Mutex::into_inner) {
                r.shutdown().await;
            }
            return Err(e);
        }
    };
    for (t, ev) in fault_tasks {
        let finished = t.is_finished();
        t.abort();
        let mut ev = ev.lock().map(|e| e.clone()).unwrap_or_default();
        if !finished && ev.note.is_empty() {
            ev.note = "still running when the run ended".into();
        }
        run.faults.push(ev);
    }
    match Arc::try_unwrap(running) {
        Ok(r) => r.into_inner().shutdown().await,
        Err(_) => tracing::error!("cluster still shared at shutdown; processes are killed on drop"),
    }
    run.db_final = sizes(&hub_dir, &warden_dirs);
    run.points = points.lock().map(|p| p.clone()).unwrap_or_default();
    run.logs = stress_report::summarize_logs(&args.work_dir);
    machine.finish();
    run.machine = machine;
    let ok = run.error.is_none() && !run.elections.is_empty() && run.elections.iter().all(|e| e.ok);
    let md = stress_report::render(&run);
    if let Some(parent) = args.out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&args.out, &md).with_context(|| format!("writing {}", args.out.display()))?;
    let json_path = args.out.with_extension("json");
    std::fs::write(
        &json_path,
        serde_json::to_vec_pretty(&stress_report::json(&run))?,
    )
    .with_context(|| format!("writing {}", json_path.display()))?;
    println!("{}", stress_report::summary(&run));
    Ok(ok)
}

type FaultTasks = Vec<(tokio::task::JoinHandle<()>, Arc<Mutex<FaultEvent>>)>;

#[allow(clippy::too_many_arguments)]
async fn drive(
    args: &StressArgs,
    faults: &[FaultSpec],
    running: &Arc<tokio::sync::Mutex<Running>>,
    hub_url: &str,
    trusted_file: &std::path::Path,
    hub_dir: &std::path::Path,
    warden_dirs: &[PathBuf],
    t0: Instant,
) -> Result<(StressRun, FaultTasks)> {
    let trusted: TrustedWardens = load_trusted_wardens(trusted_file)?;
    let client = HubClient::new(hub_url, Duration::from_secs(600))?;
    crate::wait_wardens(&client, usize::from(args.wardens)).await?;
    // Warden ids in cluster order (warden-1 first), from the trusted file.
    let text = std::fs::read_to_string(trusted_file)?;
    let ids: Vec<WardenId> = wardens_protocol::params::parse_warden_list(&text)
        .map_err(|e| anyhow!("trusted list: {e}"))?
        .iter()
        .map(|(pk, _)| warden_id(pk))
        .collect();
    let shared = Arc::new(Shared::default());

    let (phase_tx, phase_rx) = watch::channel::<Option<(Phase, Instant)>>(None);
    let fault_tasks: FaultTasks = faults
        .iter()
        .map(|f| {
            let ev = Arc::new(Mutex::new(FaultEvent {
                text: f.text.clone(),
                ..FaultEvent::default()
            }));
            let task = tokio::spawn(run_fault(
                f.clone(),
                ev.clone(),
                running.clone(),
                phase_rx.clone(),
                client.clone(),
                hub_url.to_string(),
                ids.clone(),
                t0,
            ));
            (task, ev)
        })
        .collect();

    let mut run = StressRun {
        args: args.clone(),
        commit: crate::report::git_commit(),
        date: crate::report::today(),
        machine: MachineInfo::default(),
        ceremony_phase: (0.0, 0.0),
        build_phase: (0.0, 0.0),
        submit_phase: (0.0, 0.0),
        close_phase: (0.0, 0.0),
        elections: Vec::new(),
        build_ms: Vec::new(),
        proof_bytes: Vec::new(),
        statuses: BTreeMap::new(),
        points: Vec::new(),
        faults: Vec::new(),
        db_before_close: Vec::new(),
        db_final: Vec::new(),
        logs: Vec::new(),
        error: None,
    };

    let layout = parse_layout_spec(&args.ballot).map_err(|e| anyhow!("--ballot: {e}"))?;
    // 1. Plans and censuses, then the key ceremonies, all in parallel.
    let mut prepared = Vec::new();
    for e in 0..args.elections {
        let plan = Arc::new(Plan::generate(
            args.seed.wrapping_mul(1_000_003).wrapping_add(e as u64),
            args.voters,
            &layout,
            args.revote,
        ));
        let (p, threads) = (plan.clone(), crate::cores());
        let census = tokio::task::spawn_blocking(move || {
            par_map(p.voter_seeds.len(), threads, |i| {
                Some(Voter::new(UserSigningKey::from_seed(p.voter_seeds.get(i)?)).voter_id())
            })
        })
        .await?;
        prepared.push((plan, census));
    }
    let c0 = secs_since(t0);
    phase_tx.send_replace(Some((Phase::Ceremony, Instant::now())));
    let futs = prepared.into_iter().enumerate().map(|(e, (plan, census))| {
        let (args, client, trusted, ids) =
            (args.clone(), client.clone(), trusted.clone(), ids.clone());
        tokio::spawn(async move {
            ceremony(e, &args, &client, &trusted, &ids, plan, &layout, census, t0).await
        })
    });
    let mut stats = Vec::new();
    let mut ready = Vec::new();
    for f in futs.collect::<Vec<_>>() {
        let (st, r) = f.await?;
        stats.push(st);
        ready.extend(r);
    }
    run.ceremony_phase = (c0, secs_since(t0));
    println!(
        "ceremonies: {}/{} ready in {:.1} s",
        ready.len(),
        args.elections,
        run.ceremony_phase.1 - c0
    );

    // 2. Build every ballot before any is submitted.
    let b0 = secs_since(t0);
    let inputs: Vec<_> = ready
        .iter()
        .map(|r| (r.circuit.clone(), r.keys.clone(), r.plan.clone()))
        .collect();
    let threads = crate::build_threads(args.build_threads);
    // One election at a time: only `threads` voter keys (large ML-DSA keys) are live at once.
    let results = tokio::task::spawn_blocking(move || {
        inputs
            .iter()
            .map(|(c, k, p)| build_all(c, k, p, threads))
            .collect::<Vec<_>>()
    })
    .await?;
    let mut built: Vec<Vec<BallotEnvelope>> = Vec::new();
    for res in results {
        match res {
            Ok(Built {
                envelopes,
                build_ms,
                proof_bytes,
                ..
            }) => {
                run.build_ms.extend(build_ms);
                run.proof_bytes.extend(proof_bytes);
                built.push(envelopes);
            }
            Err(e) => {
                tracing::error!(%e, "ballot build failed");
                built.push(Vec::new());
            }
        }
    }
    run.build_phase = (b0, secs_since(t0));
    println!(
        "built and proved {} ballots in {:.1} s",
        built.iter().map(Vec::len).sum::<usize>(),
        run.build_phase.1 - b0
    );

    // 3. Submission, every election in parallel.
    let t_submit = Instant::now();
    let s0 = secs_since(t0);
    phase_tx.send_replace(Some((Phase::Submit, t_submit)));
    let ctx = Arc::new(SubmitCtx {
        client: client.clone(),
        trusted: trusted.clone(),
        shared: shared.clone(),
        args: args.clone(),
        t_submit,
    });
    let ready = Arc::new(ready);
    let mut handles = Vec::new();
    for (i, envs) in built.into_iter().enumerate() {
        let (ctx, ready) = (ctx.clone(), ready.clone());
        let mut st = ready
            .get(i)
            .and_then(|r| stats.get(r.idx))
            .cloned()
            .unwrap_or_default();
        handles.push(tokio::spawn(async move {
            if let Some(r) = ready.get(i) {
                submit_election(ctx, r, envs, &mut st).await;
            }
            st
        }));
    }
    for h in handles {
        let st = h.await?;
        let idx = st.idx;
        if let Some(slot) = stats.get_mut(idx) {
            *slot = st;
        }
    }
    run.submit_phase = (s0, secs_since(t0));
    println!("submission phase: {:.1} s", run.submit_phase.1 - s0);
    run.db_before_close = sizes(hub_dir, warden_dirs);

    // 4. Close every election in parallel and wait for the results.
    let cl0 = secs_since(t0);
    phase_tx.send_replace(Some((Phase::Close, Instant::now())));
    let mut handles = Vec::new();
    for i in 0..ready.len() {
        let (client, shared, ready) = (client.clone(), shared.clone(), ready.clone());
        let mut st = ready
            .get(i)
            .and_then(|r| stats.get(r.idx))
            .cloned()
            .unwrap_or_default();
        let timeout = Duration::from_secs(args.phase_timeout_secs);
        handles.push(tokio::spawn(async move {
            if let Some(r) = ready.get(i)
                && st.failure.is_none()
            {
                close_election(&client, &shared, r, &mut st, timeout).await;
            }
            st
        }));
    }
    for h in handles {
        let st = h.await?;
        let idx = st.idx;
        if let Some(slot) = stats.get_mut(idx) {
            *slot = st;
        }
    }
    run.close_phase = (cl0, secs_since(t0));
    println!("close phase: {:.1} s", run.close_phase.1 - cl0);

    // 5. Verify each election against the trusted list and the expected tally.
    for r in ready.iter() {
        let Some(st) = stats.get_mut(r.idx) else {
            continue;
        };
        match verify_verified_election(&client, &r.eid, &trusted, &WardensComplaintVerifier, None)
            .await
        {
            Ok(o) => {
                st.verified = o.state == ElectionState::Finished
                    && crate::field_tally(&r.policy, &o.tally) == st.expected;
                st.verify_detail = format!(
                    "state {:?}, consistency {:?}, {} partials, {} excluded",
                    o.state, o.consistency, o.partials, o.excluded
                );
            }
            Err(e) => st.verify_detail = format!("error: {e}"),
        }
        st.ok = st.failure.is_none()
            && st.state == "Finished"
            && st.hub_tally == st.expected
            && st.verified;
    }
    // Let the wardens act on the terminal push before the final sizes.
    tokio::time::sleep(Duration::from_secs(3)).await;
    run.elections = stats;
    run.statuses = shared
        .statuses
        .lock()
        .map(|m| m.clone())
        .unwrap_or_default();
    Ok((run, fault_tasks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faults_parse_and_committees_rotate() {
        let f = parse_fault("kill-warden:2@submit+10/5").unwrap();
        assert_eq!(
            (f.warden, f.signal, f.phase, f.at, f.down),
            (Some(2), StopSignal::Kill, Phase::Submit, 10.0, 5.0)
        );
        let f = parse_fault("term-hub@close+0.5").unwrap();
        assert_eq!(
            (f.warden, f.signal, f.phase, f.at, f.down),
            (None, StopSignal::Term, Phase::Close, 0.5, 0.0)
        );
        assert!(parse_fault("kill-hub:1@submit+1").is_err());
        assert!(parse_fault("kill-warden@submit+1").is_err());
        assert!(parse_fault("nap-warden:1@submit+1").is_err());
        assert_eq!(committee_of(0, 8, 5, 1), vec![0, 1, 2, 3, 4]);
        assert_eq!(committee_of(6, 8, 5, 1), vec![6, 7, 0, 1, 2]);
        assert_eq!(committee_of(1, 16, 16, 1).len(), 16);
    }
}
