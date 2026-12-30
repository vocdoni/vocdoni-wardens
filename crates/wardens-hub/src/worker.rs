//! One task per non-terminal election; every transition of that election goes through it
//! (D7.0). Every transition is one DB transaction and pushes happen only after the commit.
use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::Instant;
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, CustodyNack, batch_digest, log_head_next,
};
use wardens_protocol::ceremony::{WardenElectionKey, key_set_digest};
use wardens_protocol::complaint::{Ready, ReadyProgress, ReadyRefusal};
use wardens_protocol::counted::CountedTree;
use wardens_protocol::crypto::lattice::Matrix;
use wardens_protocol::freeze::{FreezeAck, FreezeCertificate, counted_set_digest};
use wardens_protocol::package::{CLOCK_SKEW, header_cast_at};
use wardens_protocol::params::{ElectionParams, MAX_TALLY_DEADLINE, SignedClose};
use wardens_protocol::proofs::ProofsTree;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{
    Abstain, CommitmentSums, Consistency, ElectionResult, FinalManifest, LoggedPackage,
    PartialResult, final_digests,
};
use wardens_protocol::wire::{
    ANNOUNCE_WINDOW, AdmissionError, ApiError, ErrorCode, HubToWarden, MAX_ANNOUNCE_ITEMS,
    MAX_BATCH_BYTES, QueueBlock, hex32,
};
use wardens_protocol::{Digest, ElectionId, WardenId};

use crate::admission::AdmittedBatch;
use crate::custody::{AckOutcome, InFlight, Members, Readiness, inside_window, member_bit};
use crate::error::{HubError, api_error};
use crate::sessions::{EncodedOffer, EncodedPush};
use crate::store::{self, HubStoreError};
use crate::{AppState, now_ms, now_secs};

pub enum ElectionCmd {
    WardenKey {
        from: WardenId,
        key: WardenElectionKey,
        reply: oneshot::Sender<HubToWarden>,
    },
    Ack {
        from: WardenId,
        ack: CustodyAck,
    },
    /// Verified elections: a warden's NACK of the batch in flight.
    Nack {
        from: WardenId,
        nack: CustodyNack,
    },
    /// Verified elections: an organizer-signed later tally deadline (signature checked).
    Extend {
        deadline_ms: i64,
        reply: oneshot::Sender<Result<i64, ApiError>>,
    },
    /// The organizer's close request; `sig` is already checked.
    Close {
        sig: SignedClose,
        reply: oneshot::Sender<Result<ElectionState, ApiError>>,
    },
    Partial {
        from: WardenId,
        partial: PartialResult,
        reply: oneshot::Sender<HubToWarden>,
    },
    Abstain {
        from: WardenId,
        abstain: Abstain,
        reply: oneshot::Sender<HubToWarden>,
    },
    FreezeAck {
        from: WardenId,
        ack: FreezeAck,
        reply: oneshot::Sender<HubToWarden>,
    },
    Ready {
        from: WardenId,
        ready: Ready,
        reply: oneshot::Sender<HubToWarden>,
    },
    /// A complaint already checked off the worker (`sessions::check_complaint`).
    Complaint {
        from: WardenId,
        index: u8,
        digest: Digest,
        proof: Vec<u8>,
        valid: Result<(), String>,
        reply: oneshot::Sender<HubToWarden>,
    },
    Progress {
        from: WardenId,
        progress: ReadyProgress,
        reply: oneshot::Sender<HubToWarden>,
    },
    WardenConnected {
        id: WardenId,
    },
    Tick,
    /// A warden's `Error` answer to push `frame`: a refused custody offer, say.
    Refusal {
        from: WardenId,
        frame: u64,
        code: ErrorCode,
        detail: String,
    },
    /// A member's report of announced bodies it verified, or could not (`EnvelopesChecked`).
    Checked {
        from: WardenId,
        verified: Vec<Digest>,
        failed: Vec<(Digest, ErrorCode)>,
    },
    /// A member's `BodiesMissing` answer to offer push `frame`: a delivery fault.
    Missing {
        from: WardenId,
        frame: u64,
        batch_no: u32,
        d_b: Digest,
        digests: Vec<Digest>,
    },
}

/// Commands queued for one worker. Senders never wait (`try_send`): a full queue answers `Busy`
/// to a warden, drops a tick, and makes a close wait (backpressure).
pub const WORKER_QUEUE: usize = 1024;

/// What the worker shows of its queue (`GET /queue`, `PackageStatus::Queued`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueueStats {
    /// The batch number in custody now.
    pub in_custody: Option<u32>,
    /// Failed offers of the batch being offered.
    pub failed_offers: u32,
    /// The last refusal a warden sent for an offer, as it sent it.
    pub last_refusal: Option<String>,
    pub blocked: Option<QueueBlock>,
    /// Rows logged per 1000 s over the current busy period (SPEC.md "Ingest queue"); `None`
    /// until a batch is logged after start-up.
    pub rate_milli: Option<u64>,
    /// The last custody round, from the offer to the commit (ms).
    pub round_ms: u64,
    /// When the last fresh batch formed: one that does not fill waits `batch_interval` from it.
    pub formed_at: Option<Instant>,
    /// Queued rows not verified by q connected members, as last counted (`rows_waiting_ready`).
    pub rows_waiting_ready: u64,
    /// Turns of the worker's run loop, for tests of its idle wait.
    #[cfg(feature = "test-hooks")]
    pub steps: u64,
}

/// A worker's inbox, the enqueue writer's wake-up and the worker's queue stats.
#[derive(Clone)]
pub struct WorkerHandle {
    pub cmds: mpsc::Sender<ElectionCmd>,
    /// Notified after envelopes of this election are queued.
    pub queued: Arc<Notify>,
    /// What the body route reads of this election (committee, voting window).
    pub(crate) body: Arc<crate::api::BodyGate>,
    stats: Arc<std::sync::Mutex<QueueStats>>,
}

impl WorkerHandle {
    pub fn stats(&self) -> QueueStats {
        self.stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set_stats(&self, f: impl FnOnce(&mut QueueStats)) {
        f(&mut self
            .stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner));
    }
}

/// Failed offers of one queue batch before it is split (SPEC.md "Ingest queue").
const ISOLATE_AFTER: u32 = 3;

/// Offers in a row that more than `nu - q` members name a body missing before the hub hashes its
/// own copy (SPEC.md "Batches").
const OWN_CHECK_AFTER: u32 = 3;

/// Least wait past a first offer's quorum for a late-marked member: below it a warden on a
/// slower link would be marked and its NACKs miss the commit (SPEC.md "Admission-time complaints").
const LATE_AFTER_FLOOR: std::time::Duration = std::time::Duration::from_secs(2);

/// A queue row as offered: `seq`, package digest, `body_hash` and body length.
type OfferedRow = (u64, Digest, Digest, u32);

/// Spawns the worker of `eid` and registers its handle in the app.
pub fn spawn_worker(app: AppState, eid: ElectionId) -> WorkerHandle {
    let (ctx, crx) = mpsc::channel(WORKER_QUEUE);
    let handle = WorkerHandle {
        cmds: ctx,
        queued: Arc::new(Notify::new()),
        body: Default::default(),
        stats: Default::default(),
    };
    app.insert_worker(eid, handle.clone());
    let task_app = app.clone();
    let h = handle.clone();
    let task = tokio::spawn(async move {
        match Worker::load(task_app.clone(), eid, h, crx).await {
            Ok(Some(mut w)) => w.run().await,
            Ok(None) => {}
            Err(e) => tracing::error!(election = %hex32(&eid), error = %e, "worker failed to load"),
        }
        task_app.remove_worker(&eid);
    });
    app.track(task);
    handle
}

/// Test-hooks crash point; compiled out entirely without the feature.
macro_rules! crash_point {
    ($w:expr, $p:ident) => {
        #[cfg(feature = "test-hooks")]
        $w.crash_point(crate::hooks::HubCrashPoint::$p)?;
    };
}

/// The worker stops: dead flag (kill, crash point, shutdown) or its inbox closed.
struct Stop;

type Step = Result<(), Stop>;

enum BatchEnd {
    Quorum,
    Timeout,
    /// More than `nu - q` members NACKed this offer and nothing could be removed: no quorum.
    NoQuorum,
    Failed,
    /// Verified elections: NACKed packages taken out of the offer; the rest is offered again.
    Removed(Vec<(Digest, Fate)>),
}

/// How an offer of a batch ended, for its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OfferEnd {
    /// The batch is in the log.
    Logged,
    /// Nothing was offered, or NACKs took every package out.
    Refused,
    /// Timeout, no quorum, or the ack round or the commit failed: the packages are where they
    /// were before the offer. `refused`: more than `nu - q` members refused it (NACK or `Error`).
    Failed { refused: bool },
}

/// What became of a NACKed package taken out of an offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    /// Held in quarantine.
    Held,
    /// The quarantine had no room: refused to the submitter.
    Refused,
    /// Re-admission: offered again alone, so it cannot keep the others from a quorum.
    Isolated,
    /// Listed only by NACKs that hold nothing while the offer could not reach q: held, due at
    /// once and offered alone.
    Parked,
    /// Rejected by a complaint while in the offer: never logged.
    Rejected,
}

fn werr(code: ErrorCode, detail: impl Into<String>) -> HubToWarden {
    HubToWarden::Error {
        code,
        detail: detail.into(),
    }
}

fn isolated(removed: &[(Digest, Fate)]) -> Vec<Digest> {
    removed
        .iter()
        .filter(|r| r.1 == Fate::Isolated)
        .map(|r| r.0)
        .collect()
}

/// Each of the `nu` committee indices' own ciphertexts out of a batch's per-package `ct`s, in
/// position order: what that member's offer carries besides the envelopes (SPEC.md "Custody").
/// A package without one gives an empty entry, which its warden refuses.
fn own_cts(nu: u8, batch_cts: &[Vec<Vec<u8>>]) -> Vec<Vec<Vec<u8>>> {
    (0..usize::from(nu))
        .map(|i| {
            (batch_cts.iter())
                .map(|cts| cts.get(i).cloned().unwrap_or_default())
                .collect()
        })
        .collect()
}

/// A queued row as the worker keeps it while it forms and offers a batch: its header fields,
/// not its envelope, which stays in its body (SPEC.md "Batches").
struct Row {
    seq: u64,
    digest: Digest,
    voter_id: wardens_protocol::VoterId,
    nonce: [u8; 32],
    cast_at: u64,
    cts: Vec<Vec<u8>>,
    body_hash: Digest,
    len: u32,
}

/// Queued rows as [`store::load_queued`] reads them, apart from the damaged ones, and the
/// commitment sums of the rows' packages.
type Loaded = Result<(Vec<Row>, Vec<store::Damaged>, CommitmentSums), HubError>;

/// [`store::load_queued`] of `seqs`, each package parsed into the sums and then dropped; one
/// that does not parse is damaged.
fn load_rows(
    c: &rusqlite::Connection,
    bodies: &dyn crate::bodies::BodyStore,
    params: &ElectionParams,
    seqs: &[u64],
) -> Result<(Vec<Row>, Vec<store::Damaged>, CommitmentSums), HubStoreError> {
    let eid = params.election_id;
    let (rows, mut damaged) = store::load_queued(c, bodies, &eid, seqs, params.nu)?;
    let mut sums = CommitmentSums::new(params);
    let mut out = Vec::with_capacity(rows.len());
    for q in rows {
        let parsed = wardens_protocol::package::parse_package(params, &q.envelope.package);
        if !parsed.is_ok_and(|p| sums.add(&p).is_ok()) {
            damaged.push(store::Damaged::Package(q.seq));
            continue;
        }
        out.push(Row {
            seq: q.seq,
            digest: q.digest,
            voter_id: q.voter_id,
            nonce: q.nonce,
            cast_at: header_cast_at(&q.envelope.package).unwrap_or(0),
            cts: q.cts,
            body_hash: q.body_hash,
            len: q.len,
        });
    }
    Ok((out, damaged, sums))
}

/// The one envelope [`store::envelopes_of`] read, or `None`, logged, if its body is gone or
/// damaged: the package is then neither held nor parked, as if its NACK had not listed it.
fn readable(
    r: Result<Vec<wardens_protocol::package::BallotEnvelope>, HubStoreError>,
) -> Option<wardens_protocol::package::BallotEnvelope> {
    match r {
        Ok(mut v) => v.pop(),
        Err(e) => {
            tracing::error!(error = %e, "envelope of a NACKed package not read");
            None
        }
    }
}

/// `base` plus `more`, warden by warden.
fn merged(base: &CommitmentSums, more: &CommitmentSums, nu: u8) -> Option<CommitmentSums> {
    let sums = (1..=nu)
        .map(|i| {
            let (mut s, m) = (base.warden(i)?.clone(), more.warden(i)?);
            (s.t0.len() == m.t0.len() && s.t1.len() == m.t1.len()).then_some(())?;
            s.t0.iter_mut().zip(&m.t0).for_each(|(a, b)| *a += *b);
            s.t1.iter_mut().zip(&m.t1).for_each(|(a, b)| *a += *b);
            Some(s)
        })
        .collect::<Option<Vec<_>>>()?;
    Some(CommitmentSums::from_parts(
        sums,
        base.count().checked_add(more.count())?,
    ))
}

/// True if `rows` and `damaged`, loaded ahead, are exactly the rows of `seqs`.
fn same_rows(rows: &[Row], damaged: &[store::Damaged], seqs: &[u64]) -> bool {
    let mut got: Vec<u64> = rows
        .iter()
        .map(|r| r.seq)
        .chain(damaged.iter().map(|d| d.seq()))
        .collect();
    let mut want = seqs.to_vec();
    got.sort_unstable();
    want.sort_unstable();
    got == want
}

/// True while the election has a queued row. Rows leave the queue by its worker only, so a non-empty
/// queue needs no more; an empty one is read again behind the writer, as an enqueue begun before
/// `end` may still be committing.
async fn queue_waiting(db: &store::Db, eid: ElectionId) -> Result<bool, HubError> {
    let nonempty = move |c: &rusqlite::Connection| store::queue_nonempty(c, &eid);
    match db.worker_query(nonempty).await {
        Ok(false) => db.read(nonempty).await,
        r => r,
    }
}

/// Sleeps until `at`, or forever without one.
async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

fn ms(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// The latest close of an election still holding quarantined packages: `tally_deadline` after
/// `from` (the close request or `end`, whichever is first), never past `MAX_TALLY_DEADLINE`,
/// when the wardens destroy their seeds (SPEC.md "Admission-time complaints").
fn drain_bound(from: i64, tally_deadline: std::time::Duration) -> i64 {
    let max = std::time::Duration::from_secs(MAX_TALLY_DEADLINE);
    from.saturating_add(ms(tally_deadline.min(max)))
}

struct Worker {
    app: AppState,
    eid: ElectionId,
    params: Arc<ElectionParams>,
    params_digest: Digest,
    organizer_sig: Vec<u8>,
    state: ElectionState,
    created_at: i64,
    closing_at: Option<i64>,
    /// When this worker froze the exclusion set (ms); not kept across a restart.
    tallying_at: Option<i64>,
    /// Rows logged and milliseconds of the current busy period, and the last commit.
    busy: (u64, u64),
    last_commit_at: Option<Instant>,
    theta_reached_at: Option<i64>,
    inflight: Option<InFlight>,
    close_pending: bool,
    close_waiters: Vec<oneshot::Sender<Result<ElectionState, ApiError>>>,
    handle: WorkerHandle,
    cmds: mpsc::Receiver<ElectionCmd>,
    /// Failed offers of the queue batch being offered (one composition).
    offer_fails: u32,
    /// Steps of the per-election backoff after failed queue offers, and the earliest next
    /// offer; a commit resets both, a new composition of the batch the steps.
    backoff_step: u32,
    next_offer_at: Option<Instant>,
    /// A batch below `batch_fill` waits until then for more envelopes.
    linger_until: Option<Instant>,
    /// When the last fresh batch formed: the next one that does not fill waits `batch_interval`.
    formed_at: Option<Instant>,
    /// The second half of the last split batch: offered next, so a fresh window cannot take the
    /// refused envelope into a full batch again.
    split_rest: Vec<u64>,
    /// The next window of the queue, read while a batch is in custody.
    prefetch: Option<tokio::task::JoinHandle<Loaded>>,
    /// Per committee index, the frame of its push of the offer in flight, and the indices that
    /// answered it with an `Error` (a stock warden's refusal of the whole offer), with its code.
    offer_frames: BTreeMap<u8, u64>,
    refused_offer: BTreeMap<u8, ErrorCode>,
    /// Indices that answered the offer in flight `BodiesMissing`, with the digests they named:
    /// an answer, not silence, and no ack to wait for.
    offer_missing: BTreeMap<u8, Vec<Digest>>,
    /// Verified elections after the close: manifest, final packages and keys, loaded once.
    close_ctx: Option<Arc<CloseCtx>>,
    /// Last Ready, complaint or progress from each committee index (ms), for the freeze rule.
    last_heard: BTreeMap<u8, i64>,
    /// Last message of any kind (progress included) from each index (ms): the reconnect grace.
    last_seen: BTreeMap<u8, i64>,
    /// Indices whose signed Ready or uploaded complaint failed its check: refused from then on.
    banned: std::collections::BTreeSet<u8>,
    /// When this worker started: after a hub restart every warden counts as heard from then.
    started_at: i64,
    /// Last `remaining` of each warden's progress and when it last went down (ms).
    progress: BTreeMap<u8, (u32, i64)>,
    /// The signed `issued_at` of each warden's last progress taken (ms).
    progress_issued: BTreeMap<u8, i64>,
    /// Organizer-extended tally deadline (unix ms).
    tally_deadline_at: Option<i64>,
    /// A quarantine timeout may have passed: re-admit from the run loop.
    readmit_due: bool,
    /// Per index: unreversed strikes (SPEC.md "Admission-time complaints"; persisted).
    strikes: BTreeMap<u8, u32>,
    /// Re-admission per held package: failed offers, next try (unix ms), offered alone only.
    backoff: std::collections::HashMap<Digest, (u32, i64, bool)>,
    /// Held packages due for re-admission, offered in windows; and those offered alone.
    readmit_queue: std::collections::VecDeque<Digest>,
    solo_queue: std::collections::VecDeque<Digest>,
    /// Per index: committed batches in a row it did not answer before commit.
    silent: BTreeMap<u8, u32>,
    /// Per index: first offers in a row it answered more than `late_after` after their quorum.
    /// At `silent_batches` it is marked late: waited for only `late_after`, never muted.
    late: BTreeMap<u8, u32>,
    /// First offers a late-marked member had not answered at their commit, with the end of
    /// `nack_grace` after their quorum: still unanswered then, each counts as silence.
    owed: Vec<(u8, u32, Digest, Instant)>,
    /// A complaint just rejected this held package (it may be in the offer).
    just_rejected: Option<Digest>,
    /// Offers of the last `nack_grace` (batch number, `D_b`, when a first offer reached q or a
    /// re-admission offer ended): a signed answer to one within `nack_grace` of that clears its
    /// warden's silent count, so a recovered warden is waited for again.
    recent: std::collections::VecDeque<(u32, Digest, Instant)>,
    /// The next re-admission step serves the alone queue first (the two alternate).
    solo_turn: bool,
    /// The accepted organizer close, if any: when (unix ms) and its signature.
    close_request: Option<(i64, SignedClose)>,
    /// The election's lattice matrix, expanded at the first partial.
    matrix: Option<Arc<Matrix>>,
    /// `Tallying`: the hub's counted-set digest and commitment sums, built at the verified
    /// freeze or at the first partial.
    sums: Option<(Digest, Arc<CommitmentSums>)>,
    /// A verified election's freeze is stored.
    freeze_stored: bool,
    /// The counted set computed at the freeze, until the commitment sums use it.
    counted: Option<Arc<Vec<LoggedPackage>>>,
    /// The commitment sums of every logged package, as last committed; `None` until loaded, and
    /// after a failed commit, whose outcome only the store knows.
    running: Option<CommitmentSums>,
    /// Announced rows and what the committee reported of them (SPEC.md "Batches").
    ready: Readiness,
    /// Rows were queued or left the queue since the last announcement; and when a member's pace
    /// lets the next one go out.
    announce_due: bool,
    announce_at: Option<Instant>,
    /// `first_seq + ANNOUNCE_WINDOW` as last read: no row from there on is announced until rows
    /// leave the queue.
    window_end: u64,
    /// Per digest of the last queue offer, the offers in a row that more than `nu - q` members
    /// named it missing; and those the last failed offer named so.
    missing_streak: std::collections::HashMap<Digest, u32>,
    named: Vec<Digest>,
}

/// Counts one offer in `AppInner::offers_in_flight` from its push to its commit or failure; any
/// return, error or cancellation of the offer drops it.
struct Offering(Arc<std::sync::atomic::AtomicUsize>);

impl Offering {
    fn new(n: &Arc<std::sync::atomic::AtomicUsize>) -> Offering {
        n.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Offering(n.clone())
    }
}

impl Drop for Offering {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// The rows of the next queue batch: those offered before, in order, or a window of queued
/// rows with the count of queued rows.
enum Pick {
    Again(Vec<u64>),
    /// The rows a split sent back to `queued`, offered before any fresh window.
    Rest(Vec<u64>),
    /// `(seq, received_at, package digest)` of the oldest queued rows, and the queued rows.
    Fresh(Vec<(u64, i64, Digest)>, u64),
}

/// What every Ready and complaint of a verified election is checked against.
struct CloseCtx {
    manifest: FinalManifest,
    finals: std::collections::BTreeSet<Digest>,
}

impl Worker {
    async fn load(
        app: AppState,
        eid: ElectionId,
        handle: WorkerHandle,
        cmds: mpsc::Receiver<ElectionCmd>,
    ) -> Result<Option<Worker>, HubError> {
        let Some((e, flags)) = app
            .db
            .worker_query(move |c| {
                let e = store::load_election(c, &eid)?;
                Ok(e.map(|e| {
                    let more = store::warden_flags(c, &eid)
                        .and_then(|f| Ok((f, store::close_request(c, &eid)?)));
                    (e, more)
                }))
            })
            .await?
        else {
            return Ok(None);
        };
        let (flags, close_request) = flags?;
        if e.state.is_terminal() {
            return Ok(None);
        }
        Ok(Some(Worker {
            ready: Readiness::new(e.params.nu),
            announce_due: true,
            announce_at: None,
            window_end: u64::MAX,
            missing_streak: Default::default(),
            named: Vec::new(),
            params_digest: e.params.digest(),
            params: Arc::new(e.params),
            organizer_sig: e.organizer_sig,
            state: e.state,
            created_at: e.created_at,
            closing_at: e.closing_at,
            tallying_at: None,
            busy: (0, 0),
            last_commit_at: None,
            theta_reached_at: e.theta_reached_at,
            app,
            eid,
            inflight: None,
            close_pending: close_request.is_some() && e.state == ElectionState::Ready,
            close_waiters: Vec::new(),
            handle,
            cmds,
            offer_fails: 0,
            backoff_step: 0,
            next_offer_at: None,
            linger_until: None,
            formed_at: None,
            split_rest: Vec::new(),
            prefetch: None,
            offer_frames: BTreeMap::new(),
            refused_offer: Default::default(),
            offer_missing: BTreeMap::new(),
            close_ctx: None,
            last_heard: BTreeMap::new(),
            last_seen: BTreeMap::new(),
            banned: flags.iter().filter(|(_, f)| f.1).map(|(i, _)| *i).collect(),
            started_at: now_ms(),
            progress: BTreeMap::new(),
            progress_issued: BTreeMap::new(),
            tally_deadline_at: e.tally_deadline_at,
            readmit_due: true,
            strikes: flags.iter().map(|(i, f)| (*i, f.0)).collect(),
            backoff: Default::default(),
            readmit_queue: Default::default(),
            solo_queue: Default::default(),
            silent: BTreeMap::new(),
            late: BTreeMap::new(),
            owed: Vec::new(),
            just_rejected: None,
            recent: Default::default(),
            solo_turn: false,
            close_request,
            matrix: None,
            sums: None,
            freeze_stored: false,
            counted: None,
            running: None,
        }))
    }

    async fn run(&mut self) {
        let queued = self.handle.queued.clone();
        while !self.state.is_terminal() {
            self.publish_body_gate();
            let formed_at = self.formed_at;
            self.handle.set_stats(|s| s.formed_at = formed_at);
            #[cfg(feature = "test-hooks")]
            self.handle.set_stats(|s| s.steps += 1);
            // The queue's timers mean nothing once the election takes no ballot: a passed one
            // would wake the loop at once on every turn.
            let wake = if self.state == ElectionState::Ready {
                [self.linger_until, self.next_offer_at, self.announce_at]
                    .into_iter()
                    .flatten()
                    .min()
            } else {
                None
            };
            let step = tokio::select! {
                biased;
                _ = self.app.dead.wait() => Err(Stop),
                cmd = self.cmds.recv() => match cmd {
                    Some(c) => self.handle(c).await,
                    None => Err(Stop),
                },
                _ = queued.notified() => {
                    self.announce_due = true;
                    Ok(())
                }
                _ = sleep_until(wake) => Ok(()),
            };
            if step.is_err() {
                return;
            }
            if self.after_step().await.is_err() {
                return;
            }
        }
        // Terminal: no ballot of it is checked again. The stored policy stays (audit core).
        self.app.validator.unregister(&self.eid);
    }

    fn eid_hex(&self) -> String {
        hex32(&self.eid)
    }

    /// Fires a test-hooks crash point: the hub dies (as after `kill`).
    #[cfg(feature = "test-hooks")]
    fn crash_point(&self, point: crate::hooks::HubCrashPoint) -> Step {
        if self.app.config.hooks.crash_at == Some(point) {
            tracing::warn!(?point, "test hook: simulated crash");
            self.app.crash();
            return Err(Stop);
        }
        Ok(())
    }

    /// Pushes to every connected committee member; returns how many got it. The message is
    /// encoded once and its bytes shared by every session.
    fn push_committee(&self, msg: &HubToWarden) -> usize {
        let Some(push) = EncodedPush::new(msg) else {
            return 0;
        };
        self.params
            .committee
            .iter()
            .filter(|m| self.app.sessions.push_encoded(m, &push).is_some())
            .count()
    }

    /// DB failure inside a transition: stop if the hub is dead, else log and carry on.
    fn db_failed(&self, what: &str, e: &HubError) -> Step {
        if matches!(e, HubError::Stopped) || self.app.dead.is_dead() {
            return Err(Stop);
        }
        tracing::error!(election = %self.eid_hex(), error = %e, "{what} failed");
        Ok(())
    }

    async fn handle(&mut self, cmd: ElectionCmd) -> Step {
        match cmd {
            ElectionCmd::WardenKey { from, key, reply } => {
                let r = self.on_key(from, key).await?;
                let _ = reply.send(r);
            }
            // No batch in flight: a late or stray ack, NACK or refusal.
            ElectionCmd::Refusal { .. } | ElectionCmd::Missing { .. } => {}
            ElectionCmd::Checked {
                from,
                verified,
                failed,
            } => self.on_checked(&from, &verified, &failed),
            ElectionCmd::Ack { from, ack } => self.late_ack(&from, &ack).await,
            ElectionCmd::Nack { from, nack } => self.late_nack(&from, &nack).await,
            ElectionCmd::Extend { deadline_ms, reply } => {
                let r = self.on_extend(deadline_ms).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::Close { sig, reply } => self.on_close(sig, reply).await?,
            ElectionCmd::Partial {
                from,
                partial,
                reply,
            } => {
                let r = self.on_partial(from, partial).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::Abstain {
                from,
                abstain,
                reply,
            } => {
                let r = self.on_abstain(from, abstain).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::FreezeAck { from, ack, reply } => {
                let r = self.on_freeze_ack(from, ack).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::Ready { from, ready, reply } => {
                let r = self.on_ready(from, ready).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::Complaint {
                from,
                index,
                digest,
                proof,
                valid,
                reply,
            } => {
                let r = self.on_complaint(from, index, digest, proof, valid).await?;
                let _ = reply.send(r);
            }
            ElectionCmd::Progress {
                from,
                progress,
                reply,
            } => {
                let r = self.on_progress(from, progress).await;
                let _ = reply.send(r);
            }
            ElectionCmd::WardenConnected { id } => self.on_connected(id).await?,
            ElectionCmd::Tick => self.on_tick().await?,
        }
        Ok(())
    }

    // ------------------------------------------------------------ key ceremony

    async fn on_key(
        &mut self,
        from: WardenId,
        key: WardenElectionKey,
    ) -> Result<HubToWarden, Stop> {
        if self.state != ElectionState::KeyCeremony {
            return Ok(werr(
                ErrorCode::InvalidState,
                format!("election is {:?}", self.state),
            ));
        }
        if self.params.member(key.index) != Some(&from) {
            return Ok(werr(
                ErrorCode::InvalidParams,
                "signer is not committee[index-1]",
            ));
        }
        let (params, digest, app) = (self.params.clone(), self.params_digest, self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            key.verify(&params, &digest, &app.registry.trusted)
                .map(|_| key)
        })
        .await;
        let key = match checked {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => return Ok(werr(ErrorCode::InvalidParams, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let (eid, nu, digest) = (self.eid, usize::from(self.params.nu), self.params_digest);
        let r = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                store::store_key(&tx, &eid, &key)?;
                let keys = store::keys(&tx, &eid)?;
                let ready = if keys.len() == nu {
                    let ksd = key_set_digest(&digest, &keys);
                    let genesis = wardens_protocol::batch::log_head_genesis(&eid, &digest, &ksd);
                    store::set_ready(&tx, &eid, &ksd, &genesis)?;
                    true
                } else {
                    false
                };
                tx.commit()?;
                Ok(ready)
            })
            .await;
        match r {
            Ok(true) => {
                tracing::info!(election = %self.eid_hex(), "key ceremony complete: Ready");
                self.state = ElectionState::Ready;
                Ok(HubToWarden::Ok)
            }
            Ok(false) => Ok(HubToWarden::Ok),
            Err(e) => {
                self.db_failed("store key", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    // ------------------------------------------------------------ batches

    /// Offers `batch` until it commits, times out, or NACKs empty it (SPEC.md "Admission-time
    /// complaints"); a re-admission batch is checked here, a queue batch in [`Self::check_rows`].
    /// Returns how it ended and the re-admitted packages NACKed again, to be offered alone.
    async fn submit_inner(
        &mut self,
        #[allow(unused_mut)] mut batch: AdmittedBatch,
        readmission: bool,
    ) -> Result<(OfferEnd, Vec<Digest>), Stop> {
        let (eid, formed) = (self.eid, Instant::now());
        let digests = batch.digests.clone();
        let voter_nonces: Vec<_> = batch
            .voter_ids
            .iter()
            .copied()
            .zip(batch.nonces.iter().copied())
            .collect();
        let (voters, cap) = (batch.voter_ids.clone(), self.params.voter_cap());
        let pre = self
            .app
            .db
            .worker_query(move |c| {
                let head = store::log_len_and_head(c, &eid)?;
                if !readmission {
                    return Ok((Vec::new(), head));
                }
                let mut dups = store::digest_or_nonce_in_log(c, &eid, &digests, &voter_nonces)?;
                // Nor is a package reusing the nonce of one ever quarantined (SPEC.md "Seed and
                // malformed claims").
                for (pos, (d, (v, n))) in digests.iter().zip(&voter_nonces).enumerate() {
                    let p = u32::try_from(pos).unwrap_or(u32::MAX);
                    if !dups.iter().any(|(q, _)| *q == p)
                        && store::nonce_in_quarantine(c, &eid, v, n, d)?
                    {
                        dups.push((p, AdmissionError::ReusedNonce));
                    }
                }
                // The voter cap, here only: this worker offers one batch at a time, so the log
                // and the held packages it counts cannot change under it.
                if dups.is_empty() {
                    dups = store::cap_refusals(c, &eid, &voters, cap)?;
                }
                Ok((dups, head))
            })
            .await;
        let (n, prev_head) = match pre {
            Ok((dups, _)) if !dups.is_empty() => {
                tracing::warn!(election = %self.eid_hex(), refused = dups.len(), "re-admission batch refused before its offer");
                return Ok((OfferEnd::Refused, Vec::new()));
            }
            Ok((_, head)) => head,
            Err(e) => {
                self.db_failed("batch pre-check", &e)?;
                return Ok((OfferEnd::Failed { refused: false }, Vec::new()));
            }
        };
        #[cfg(feature = "test-hooks")]
        if self.app.config.replay_logged && n > 0 {
            let (nu, bodies) = (self.params.nu, self.app.bodies.clone());
            let r = self
                .app
                .db
                .worker_query(move |c| {
                    let Some((_, envelopes)) = store::batch(c, &*bodies, &eid, 0)? else {
                        return Ok(None);
                    };
                    let Some(env) = envelopes.into_iter().next() else {
                        return Ok(None);
                    };
                    let d = wardens_protocol::package::pkg_digest(&env.package);
                    Ok(Some((env, d, store::package_cts(c, &eid, &d, nu)?)))
                })
                .await;
            if let Ok(Some((env, d, cts))) = r {
                let field = |at: usize| -> [u8; 32] {
                    let b = env.package.get(at..at + 32).unwrap_or_default();
                    b.try_into().unwrap_or([0; 32])
                };
                let (vid, nonce) = (field(33), field(65));
                let hash = wardens_protocol::body::body_bytes(&env)
                    .map(|b| wardens_protocol::body::body_hash(&b))
                    .unwrap_or_default();
                let env = wardens_protocol::package::BallotEnvelope {
                    validity_proof: None,
                    ..env
                };
                let cast_at = header_cast_at(&env.package).unwrap_or(0);
                batch.push(cast_at, d, hash, vid, nonce, cts);
                batch.sums = None;
            }
        }
        #[cfg(feature = "test-hooks")]
        if self.app.config.alter_offered_cd
            && let Some(d) = batch.digests.first().copied()
        {
            let bodies = self.app.bodies.clone();
            let read = (self.app.db)
                .worker_query(move |c| store::envelopes_of(c, &*bodies, &eid, &[d]))
                .await;
            if let Ok(mut envs) = read
                && let Some(mut e) = envs.pop()
                && let Some(b) = e.package.get_mut(wardens_protocol::package::HEADER_LEN)
                && let Some(first) = batch.digests.first_mut()
            {
                *b ^= 1;
                *first = wardens_protocol::package::pkg_digest(&e.package);
                batch.sums = None;
            }
        }
        let _offering = Offering::new(&self.app.offers_in_flight);
        let mut removed: Vec<(Digest, Fate)> = Vec::new();
        let mut spent = std::collections::BTreeSet::new();
        loop {
            let Ok(k) = u32::try_from(batch.len()) else {
                tracing::error!(election = %self.eid_hex(), "batch over u32 packages");
                return Ok((OfferEnd::Failed { refused: false }, Vec::new()));
            };
            if k == 0 {
                return Ok((OfferEnd::Refused, isolated(&removed)));
            }
            let d_b = batch_digest(&self.eid, &batch.digests);
            // Digest-only (SPEC.md "Custody"): each member fetches the bodies `body_hashes`
            // names. The ciphertexts are split per member and encoded off the executor, then move
            // back; the encoding is kept for members that reconnect.
            let offer = HubToWarden::CustodyOffer {
                election_id: self.eid,
                batch_no: n,
                prev_head,
                d_b,
                digests: batch.digests.clone(),
                body_hashes: batch.body_hashes.clone(),
                cts: Vec::new(),
            };
            let (nu, batch_cts) = (self.params.nu, std::mem::take(&mut batch.cts));
            #[cfg(feature = "test-hooks")]
            let alter = self.app.config.alter_offered_ct;
            let Ok((batch_cts, push)) = tokio::task::spawn_blocking(move || {
                #[allow(unused_mut)]
                let mut cts = own_cts(nu, &batch_cts);
                #[cfg(feature = "test-hooks")]
                if alter {
                    cts.iter_mut()
                        .for_each(|own| crate::hooks::flip_first(own.iter_mut()));
                }
                let push = EncodedOffer::new(&offer, &cts);
                (batch_cts, push)
            })
            .await
            else {
                tracing::error!(election = %self.eid_hex(), "offer encoding failed");
                return Ok((OfferEnd::Failed { refused: false }, Vec::new()));
            };
            batch.cts = batch_cts;
            let encoded_at = Instant::now();
            self.offer_frames.clear();
            self.refused_offer.clear();
            self.offer_missing.clear();
            if let Some(push) = &push {
                for (i, m) in (1..=self.params.nu).zip(&self.params.committee) {
                    if let Some(frame) = self.app.sessions.push_offer(m, push, i) {
                        self.offer_frames.insert(i, frame);
                    }
                }
            }
            let t = self.app.config.timeouts;
            self.inflight = Some(InFlight {
                batch_no: n,
                prev_head,
                d_b,
                k,
                batch: Arc::new(batch),
                acks: BTreeMap::new(),
                nacked: Default::default(),
                spent: std::mem::take(&mut spent),
                readmission,
                parked: BTreeMap::new(),
                offer: push,
                offered_at: Instant::now(),
                first_ack_at: None,
                quorum_at: None,
                // An alone re-admission offer waits at most nack_grace
                // (SPEC.md "Admission-time complaints").
                deadline: Instant::now()
                    + if readmission && k == 1 {
                        t.ack_timeout.min(t.nack_grace)
                    } else {
                        t.ack_timeout
                    },
            });
            crash_point!(self, AfterCustodyOffer);

            self.handle.set_stats(|s| s.in_custody = Some(n));
            let end = self.await_quorum().await;
            self.handle.set_stats(|s| s.in_custody = None);
            let end = end?;
            if readmission {
                self.note_offer(n, d_b, Instant::now());
            }
            match end {
                BatchEnd::Quorum => {
                    let Some(inf) = self.inflight.take() else {
                        return Ok((OfferEnd::Failed { refused: false }, isolated(&removed)));
                    };
                    let k = inf.k;
                    let since =
                        |t: Instant| crate::metrics::ms(t.saturating_duration_since(formed));
                    let mut phases = crate::metrics::BatchPhases {
                        election_id: crate::explorer::dto::Hex32::of(&self.eid),
                        batch_no: n,
                        k,
                        formed_ms: since(encoded_at),
                        offered_ms: since(inf.offered_at),
                        first_ack_ms: inf.first_ack_at.map(since),
                        quorum_ms: inf.quorum_at.map(since),
                        committed_ms: 0,
                        acks: u32::try_from(inf.acks.len()).unwrap_or(0),
                    };
                    let members: Vec<WardenId> = (inf.acks.keys())
                        .filter_map(|i| self.params.member(*i).copied())
                        .collect();
                    let end = self.commit(inf).await?;
                    if matches!(end, OfferEnd::Logged) {
                        self.note_logged(k, formed);
                        phases.committed_ms = since(Instant::now());
                        self.app.metrics.batch(phases);
                        members.iter().for_each(|m| self.app.metrics.ack(m));
                    }
                    return Ok((end, isolated(&removed)));
                }
                BatchEnd::Removed(out) => {
                    let Some(inf) = self.inflight.take() else {
                        return Ok((OfferEnd::Failed { refused: false }, isolated(&removed)));
                    };
                    spent = inf.spent;
                    let mut b = Arc::try_unwrap(inf.batch).unwrap_or_else(|a| (*a).clone());
                    self.park(&b, &inf.parked, &out).await?;
                    let gone: Vec<Digest> = out.iter().map(|r| r.0).collect();
                    b.retain(|d| !gone.contains(d));
                    tracing::info!(election = %self.eid_hex(), batch_no = n, removed = gone.len(), "NACKed packages taken out; offering the rest");
                    removed.extend(out);
                    batch = b;
                }
                end @ (BatchEnd::Timeout | BatchEnd::NoQuorum) => {
                    let refused = matches!(end, BatchEnd::NoQuorum) && self.refused_by_committee();
                    if !readmission {
                        self.named = self.named_missing();
                    }
                    self.inflight = None;
                    tracing::warn!(election = %self.eid_hex(), batch_no = n, no_quorum = matches!(end, BatchEnd::NoQuorum), refused, "insufficient custody");
                    return Ok((OfferEnd::Failed { refused }, isolated(&removed)));
                }
                BatchEnd::Failed => {
                    self.inflight = None;
                    tracing::error!(election = %self.eid_hex(), batch_no = n, "ack processing failed");
                    return Ok((OfferEnd::Failed { refused: false }, isolated(&removed)));
                }
            }
        }
    }

    /// True if more than `nu - q` members refused the offer in flight for its envelopes (a NACK,
    /// `BatchRejected` or `BadRequest`); a warden's other errors say nothing of the envelopes.
    fn refused_by_committee(&self) -> bool {
        let Some(inf) = self.inflight.as_ref() else {
            return false;
        };
        let refusers = (1..=self.params.nu)
            .filter(|i| {
                inf.nacked.contains(i)
                    || matches!(
                        self.refused_offer.get(i),
                        Some(ErrorCode::BatchRejected | ErrorCode::BadRequest)
                    )
            })
            .count();
        refusers > usize::from(self.params.nu.saturating_sub(self.params.quorum_q))
    }

    /// Holds the parked packages of `out` (SPEC.md "Admission-time complaints"), due at once and
    /// offered alone.
    async fn park(
        &mut self,
        batch: &AdmittedBatch,
        parked: &BTreeMap<Digest, i64>,
        out: &[(Digest, Fate)],
    ) -> Step {
        type ParkRow = (
            Digest,
            wardens_protocol::VoterId,
            [u8; 32],
            Vec<Vec<u8>>,
            i64,
        );
        let rows: Vec<ParkRow> = out
            .iter()
            .filter(|r| r.1 == Fate::Parked)
            .filter_map(|(d, _)| {
                let pos = batch.digests.iter().position(|x| x == d)?;
                let bits = parked.get(d).copied().unwrap_or(0);
                Some((
                    *d,
                    *batch.voter_ids.get(pos)?,
                    *batch.nonces.get(pos)?,
                    batch.cts.get(pos)?.clone(),
                    bits,
                ))
            })
            .collect();
        if rows.is_empty() {
            return Ok(());
        }
        let (eid, due) = (self.eid, now_ms().saturating_sub(self.quarantine_ms()));
        let digests: Vec<Digest> = rows.iter().map(|r| r.0).collect();
        let bodies = self.app.bodies.clone();
        let r = self
            .app
            .db
            .write(move |c| {
                let mut cancelled = Vec::new();
                for (d, voter_id, nonce, cts, bits) in &rows {
                    // Rare (a NACK the offer could not wait for): the envelope comes from its body.
                    let Some(envelope) = readable(store::envelopes_of(c, &*bodies, &eid, &[*d]))
                    else {
                        continue;
                    };
                    let envelope = &envelope;
                    let q = store::QuarantineIn {
                        digest: *d,
                        voter_id: *voter_id,
                        nonce: *nonce,
                        envelope,
                        cts,
                    };
                    cancelled.extend(store::park(c, &eid, &q, *bits, due)?);
                }
                Ok(cancelled)
            })
            .await;
        match r {
            Ok(cancelled) => {
                self.push_resolved(cancelled);
                for d in digests {
                    self.backoff.insert(d, (0, 0, true));
                    self.solo_queue.push_back(d);
                }
                crate::ingest::refresh(&self.app).await;
                Ok(())
            }
            Err(e) => self.db_failed("park packages", &e),
        }
    }

    fn quarantine_ms(&self) -> i64 {
        ms(self.app.config.timeouts.quarantine_timeout)
    }

    /// After every turn of the run loop with no batch in flight: re-admission offers and queue
    /// batches in turn, then, once the election stopped taking ballots, the end of the close drain
    /// and the close once no package is held.
    async fn after_step(&mut self) -> Step {
        if self.state != ElectionState::Ready || self.inflight.is_some() {
            return Ok(());
        }
        if self.announce_due || self.announce_at.is_some_and(|t| t <= Instant::now()) {
            self.announce().await?;
        }
        if self.readmit_due {
            self.readmit_due = false;
            self.queue_due().await?;
        }
        // One re-admission offer, then one queue batch: the two take turns, and a queue that
        // can offer nothing (blocked by these held packages, say) holds no turn.
        if !self.readmit_queue.is_empty() || !self.solo_queue.is_empty() {
            self.readmit_step().await?;
        }
        self.queue_step().await?;
        if !self.close_pending || self.state != ElectionState::Ready || self.inflight.is_some() {
            return Ok(());
        }
        let eid = self.eid;
        let waiting = match queue_waiting(&self.app.db, eid).await {
            Ok(w) => w,
            Err(e) => return self.db_failed("read the queue", &e),
        };
        if waiting {
            if now_ms() < self.drain_end() {
                // Answered now; the close runs once the queue is empty or the drain is over.
                for w in self.close_waiters.drain(..) {
                    let _ = w.send(Ok(self.state));
                }
                return Ok(());
            }
            let now = now_ms();
            match self
                .app
                .db
                .write(move |c| store::sweep(c, &eid, AdmissionError::ElectionClosed, now))
                .await
            {
                Ok(n) => {
                    tracing::warn!(election = %self.eid_hex(), refused = n, "close drain over: queued ballots refused");
                    crate::ingest::refresh(&self.app).await;
                }
                Err(e) => return self.db_failed("refuse the queue at the close", &e),
            }
            crash_point!(self, AfterQueueSweep);
        }
        let held = match self
            .app
            .db
            .worker_query(move |c| store::any_held(c, &eid))
            .await
        {
            Ok(h) => h,
            Err(e) => return self.db_failed("count held packages", &e),
        };
        let bound = drain_bound(self.closed_from(), self.app.config.timeouts.tally_deadline);
        if held && now_ms() < bound {
            // Answered now; the close runs from a later tick.
            for w in self.close_waiters.drain(..) {
                let _ = w.send(Ok(self.state));
            }
            return Ok(());
        }
        if held {
            tracing::error!(election = %self.eid_hex(), "closing with packages still held in quarantine (tally_deadline after the close request passed)");
        }
        self.do_close().await?;
        // Still `Ready` if the store failed (a full disk, say): the next tick tries again.
        self.close_pending = self.state == ElectionState::Ready;
        for w in self.close_waiters.drain(..) {
            let _ = w.send(Ok(self.state));
        }
        Ok(())
    }

    /// Tells the body route the committee and, while `Ready`, when the close drain ends.
    fn publish_body_gate(&self) {
        let until = if self.state == ElectionState::Ready {
            self.drain_end()
        } else {
            0
        };
        self.handle
            .body
            .publish(&self.params.committee, self.params.start, until);
        if self.state != ElectionState::Ready {
            self.handle.body.set_queue_busy(false);
        }
    }

    /// When the election stopped taking ballots (unix ms): the organizer close or `end`,
    /// whichever is first.
    fn closed_from(&self) -> i64 {
        let end_ms = i64::try_from(self.params.end.saturating_mul(1000)).unwrap_or(i64::MAX);
        self.close_request
            .as_ref()
            .map_or(end_ms, |(r, _)| (*r).min(end_ms))
    }

    /// The end of the close drain (unix ms): queued envelopes are offered until then.
    fn drain_end(&self) -> i64 {
        self.closed_from()
            .saturating_add(ms(self.app.config.close_drain))
    }

    /// Forms the next batch from the ingest queue and offers it (SPEC.md "Ingest queue", Batches):
    /// the offered rows again in order (same `D_b`), a split's rest, or the oldest window. Not
    /// below q connected, with the held caps full, in the backoff or after the close drain.
    async fn queue_step(&mut self) -> Step {
        self.linger_until = None;
        if let Some(t) = self.next_offer_at {
            if Instant::now() < t {
                return Ok(());
            }
            self.next_offer_at = None;
        }
        if self.close_pending && now_ms() >= self.drain_end() {
            return Ok(());
        }
        let c = &self.app.config;
        let (eid, max) = (self.eid, c.max_batch as usize);
        let bodies = self.app.bodies.clone();
        let rest = self.split_rest.clone();
        let held_bound = Some((
            c.max_quarantine.saturating_add(c.max_parked) as u64,
            c.max_held_bytes,
        ));
        let picked = self
            .app
            .db
            .worker_query(move |c| {
                // SPEC.md "Admission-time complaints": parked packages pass every hold cap, so
                // what the quarantine retains is bounded here, before anything is offered.
                let full = match held_bound {
                    Some((count, bytes)) => {
                        let (n, b) = store::held_retained(c, &eid)?;
                        n >= count || b >= bytes
                    }
                    None => false,
                };
                let again = store::offered_seqs(c, &eid)?;
                if !again.is_empty() {
                    return Ok((full, Pick::Again(again)));
                }
                if !rest.is_empty() {
                    return Ok((full, Pick::Rest(rest)));
                }
                let window = store::queue_window(c, &eid, max, MAX_BATCH_BYTES)?;
                // No row is offered here, so the oldest unlogged rows are the window's.
                let (_, heads) = store::announce_rows(c, &eid, 0, window.len())?;
                let digests: std::collections::HashMap<u64, Digest> =
                    heads.into_iter().map(|h| (h.0, h.1)).collect();
                let window = (window.into_iter())
                    .filter_map(|(seq, at)| Some((seq, at, *digests.get(&seq)?)))
                    .collect();
                Ok((full, Pick::Fresh(window, store::queued_rows(c, &eid)?)))
            })
            .await;
        let (held_full, pick) = match picked {
            Ok(p) => p,
            Err(e) => return self.db_failed("read the queue", &e),
        };
        let empty = matches!(&pick, Pick::Fresh(w, _) if w.is_empty());
        self.handle.body.set_queue_busy(!empty);
        if empty {
            self.handle.set_stats(|s| s.blocked = None);
            self.set_waiting(0);
            return Ok(());
        }
        let connected = (self.params.committee.iter())
            .filter(|m| self.app.sessions.is_connected(m))
            .count();
        let blocked = if connected < usize::from(self.params.quorum_q) {
            Some(QueueBlock::Committee)
        } else if held_full {
            Some(QueueBlock::HeldCaps)
        } else {
            None
        };
        self.handle.set_stats(|s| s.blocked = blocked);
        if blocked.is_some() {
            return Ok(());
        }
        let from_rest = matches!(pick, Pick::Rest(_));
        let seqs = match pick {
            Pick::Again(seqs) | Pick::Rest(seqs) => seqs,
            Pick::Fresh(window, queued) => match self.fresh_rows(window, queued).await? {
                Some(seqs) => seqs,
                None => return Ok(()),
            },
        };
        let prefetched = match self.prefetch.take() {
            Some(h) => match h.await {
                Ok(Ok((rows, damaged, sums))) if same_rows(&rows, &damaged, &seqs) => {
                    Some((rows, damaged, sums))
                }
                _ => None,
            },
            None => None,
        };
        let (rows, damaged, sums) = match prefetched {
            Some(loaded) => loaded,
            None => {
                let (s2, params) = (seqs.clone(), self.params.clone());
                match self
                    .app
                    .db
                    .query(move |c| load_rows(c, &*bodies, &params, &s2))
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return self.db_failed("load queued packages", &e),
                }
            }
        };
        let (logged, mut refused, keep) = match self.check_rows(&rows).await {
            Ok(r) => r,
            Err(e) => return self.db_failed("check queued packages", &e),
        };
        let damaged = self.unreadable(damaged).await?;
        if !damaged.is_empty() {
            tracing::error!(election = %self.eid_hex(), seqs = ?damaged, "queued packages with a damaged body or ciphertexts: CustodyRefused");
            refused.extend(damaged.iter().map(|s| (*s, AdmissionError::CustodyRefused)));
        }
        let gone: std::collections::HashSet<u64> = (logged.iter().copied())
            .chain(refused.iter().map(|r| r.0))
            .collect();
        self.ready.remove(
            rows.iter()
                .filter(|r| gone.contains(&r.seq))
                .map(|r| &r.digest),
        );
        let left = !logged.is_empty() || !refused.is_empty();
        let (k2, now) = (keep.clone(), now_ms());
        let marked = match self
            .app
            .db
            .write(move |c| store::offer(c, &eid, &k2, &logged, &refused, now))
            .await
        {
            Ok(m) => m,
            Err(e) => return self.db_failed("mark queued packages offered", &e),
        };
        if left {
            self.window_end = u64::MAX;
            crate::ingest::refresh(&self.app).await;
        }
        if from_rest {
            self.split_rest.clear();
        }
        if marked.is_empty() {
            // Rows left the queue: the next batch is formed at once, not at the next tick.
            if left || from_rest {
                self.handle.queued.notify_one();
            }
            return Ok(());
        }
        let mut by_seq: std::collections::HashMap<u64, Row> =
            rows.into_iter().map(|r| (r.seq, r)).collect();
        let mut batch = AdmittedBatch::with_capacity(marked.len());
        let mut offered: Vec<OfferedRow> = Vec::with_capacity(marked.len());
        for seq in &marked {
            if let Some(r) = by_seq.remove(seq) {
                offered.push((r.seq, r.digest, r.body_hash, r.len));
                batch.push(r.cast_at, r.digest, r.body_hash, r.voter_id, r.nonce, r.cts);
            }
        }
        // The loaded sums are the batch's only if it offers every loaded row.
        if by_seq.is_empty() && batch.len() == marked.len() {
            batch.sums = Some(sums);
        }
        self.start_prefetch();
        let (end, _) = self.submit_inner(batch, false).await?;
        // A commit, a hold or a refusal took rows out of the queue: the gauge follows.
        crate::ingest::refresh(&self.app).await;
        self.window_end = u64::MAX;
        match end {
            OfferEnd::Logged => {
                self.offer_fails = 0;
                self.backoff_step = 0;
                self.handle.set_stats(|s| s.failed_offers = 0);
                self.missing_streak.clear();
                self.ready.remove(offered.iter().map(|r| &r.1));
                // SPEC.md "Ingest queue": the next batch goes out right after the commit.
                self.handle.queued.notify_one();
            }
            OfferEnd::Failed { refused } => {
                if !self.own_check(&offered).await? {
                    self.offer_failed(refused).await?;
                }
            }
            OfferEnd::Refused => {
                self.ready.remove(offered.iter().map(|r| &r.1));
                self.handle.queued.notify_one();
            }
        }
        Ok(())
    }

    /// Committee indices of the connected members.
    fn connected_bits(&self) -> Members {
        (1..=self.params.nu)
            .zip(&self.params.committee)
            .filter(|(_, m)| self.app.sessions.is_connected(m))
            .fold(0, |bits, (i, _)| bits | member_bit(i))
    }

    /// This election's `rows_waiting_ready`; the gauge is the sum over every election.
    fn set_waiting(&self, rows: u64) {
        self.handle.set_stats(|s| s.rows_waiting_ready = rows);
        let total = (self.app.worker_handles().iter())
            .map(|h| h.stats().rows_waiting_ready)
            .sum();
        self.app.metrics.set_rows_waiting_ready(total);
    }

    /// The rows of a fresh batch (SPEC.md "Batches"): the longest gapless run of the oldest rows,
    /// each verified by q connected members, or the whole window once its oldest row waited
    /// `ready_wait` after its announcement; `None` while it waits. Rejected rows go first.
    async fn fresh_rows(
        &mut self,
        window: Vec<(u64, i64, Digest)>,
        queued: u64,
    ) -> Result<Option<Vec<u64>>, Stop> {
        let (q, nu) = (self.params.quorum_q, self.params.nu);
        let rejected: Vec<(u64, Digest)> = (window.iter())
            .filter(|w| self.ready.rejected(&w.2, nu.saturating_sub(q)))
            .map(|w| (w.0, w.2))
            .collect();
        if !rejected.is_empty() {
            self.refuse_rejected(rejected).await?;
            return Ok(None);
        }
        let connected = self.connected_bits();
        self.set_waiting(queued.saturating_sub(self.ready.ready_rows(connected, q)));
        let run: Vec<(u64, i64)> = (window.iter())
            .take_while(|w| self.ready.ready(&w.2, connected, q))
            .map(|w| (w.0, w.1))
            .collect();
        let c = &self.app.config;
        let Some(&(_, at)) = run.first() else {
            let Some(oldest) = window.first() else {
                return Ok(None);
            };
            // A row never announced (no member took the hint) counts from its arrival.
            let wait = match self.ready.announced_at(&oldest.2) {
                Some(t) => (t + c.ready_wait).saturating_duration_since(Instant::now()),
                None => {
                    let due = oldest.1.saturating_add(ms(c.ready_wait));
                    let left = u64::try_from(due.saturating_sub(now_ms())).unwrap_or(0);
                    std::time::Duration::from_millis(left)
                }
            };
            if !wait.is_zero() {
                self.linger_until = Some(Instant::now() + wait);
                return Ok(None);
            }
            tracing::debug!(election = %self.eid_hex(), seq = oldest.0, "oldest queued row not verified by q members after ready_wait: offered anyway");
            self.offer_fails = 0;
            self.formed_at = Some(Instant::now());
            return Ok(Some(window.into_iter().map(|w| w.0).collect()));
        };
        // Cut by count or bytes, or as large as `batch_fill`: full. Else it waits for more, until
        // its oldest envelope is `batch_linger` old and `batch_interval` passed since the last
        // fresh batch formed; the close drain waits for neither.
        let full = (run.len() == window.len() && (window.len() as u64) < queued)
            || run.len() >= c.fill() as usize;
        let due = at.saturating_add(ms(c.batch_linger));
        let now = now_ms();
        let linger = std::time::Duration::from_millis(u64::try_from(due - now).unwrap_or(0));
        let t = Instant::now();
        let until = (t + linger).max(self.formed_at.map_or(t, |f| f + c.batch_interval));
        if !full && !self.close_pending && until > t {
            self.linger_until = Some(until);
            return Ok(None);
        }
        self.offer_fails = 0;
        self.formed_at = Some(t);
        Ok(Some(run.into_iter().map(|r| r.0).collect()))
    }

    /// Refuses `CustodyRefused`, without an offer, rows that more than `nu - q` members found
    /// failing their checks (`BadSignature`, `BatchRejected`).
    async fn refuse_rejected(&mut self, rows: Vec<(u64, Digest)>) -> Step {
        let (eid, now) = (self.eid, now_ms());
        let refused: Vec<(u64, AdmissionError)> = (rows.iter())
            .map(|r| (r.0, AdmissionError::CustodyRefused))
            .collect();
        tracing::warn!(election = %self.eid_hex(), seqs = ?refused.iter().map(|r| r.0).collect::<Vec<_>>(), "queued rows rejected by more than nu - q members: CustodyRefused");
        let r = self
            .app
            .db
            .write(move |c| store::offer(c, &eid, &[], &[], &refused, now).map(drop))
            .await;
        if let Err(e) = r {
            return self.db_failed("refuse rejected rows", &e);
        }
        self.ready.remove(rows.iter().map(|r| &r.1));
        self.window_end = u64::MAX;
        crate::ingest::refresh(&self.app).await;
        self.handle.queued.notify_one();
        Ok(())
    }

    /// Of the rows that did not load, those to refuse: damaged ciphertexts, and bodies the hub's
    /// own check finds not intact. A body that reads intact now or fails to read stays queued.
    async fn unreadable(&mut self, damaged: Vec<store::Damaged>) -> Result<Vec<u64>, Stop> {
        let mut refuse = Vec::new();
        let mut bodies_of = Vec::new();
        for d in damaged {
            match d {
                store::Damaged::Cts(seq) | store::Damaged::Package(seq) => refuse.push(seq),
                store::Damaged::Body(seq) => bodies_of.push(seq),
            }
        }
        if bodies_of.is_empty() {
            return Ok(refuse);
        }
        let (eid, bodies) = (self.eid, self.app.bodies.clone());
        let checked = self
            .app
            .db
            .query(move |c| {
                let mut out = Vec::with_capacity(bodies_of.len());
                for seq in bodies_of {
                    let (_, row) = store::announce_rows(c, &eid, seq, 1)?;
                    if let Some(r) = row.first().filter(|r| r.0 == seq) {
                        out.push((seq, bodies.intact(&eid, &r.2, u64::from(r.3)).ok()));
                    }
                }
                Ok(out)
            })
            .await;
        match checked {
            Ok(rows) => {
                let keep: Vec<u64> = (rows.iter())
                    .filter(|r| r.1 != Some(false))
                    .map(|r| r.0)
                    .collect();
                if !keep.is_empty() {
                    tracing::warn!(election = %self.eid_hex(), seqs = ?keep, "queued bodies not read now: kept queued");
                }
                refuse.extend(rows.iter().filter(|r| r.1 == Some(false)).map(|r| r.0));
                Ok(refuse)
            }
            Err(e) => {
                self.db_failed("check unreadable bodies", &e)?;
                Ok(refuse)
            }
        }
    }

    /// The hub's own check after a failed queue offer (SPEC.md "Batches"): a body that more than
    /// `nu - q` members named missing in three offers in a row is hashed; a damaged one is refused
    /// `CustodyRefused` and the rest offered. Returns true if it refused any.
    async fn own_check(&mut self, offered: &[OfferedRow]) -> Result<bool, Stop> {
        let named: std::collections::HashSet<Digest> =
            std::mem::take(&mut self.named).into_iter().collect();
        let streak = std::mem::take(&mut self.missing_streak);
        let mut due = Vec::new();
        for row in offered.iter().filter(|r| named.contains(&r.1)) {
            let n = streak.get(&row.1).copied().unwrap_or(0) + 1;
            if n >= OWN_CHECK_AFTER {
                due.push(*row);
            } else {
                self.missing_streak.insert(row.1, n);
            }
        }
        if due.is_empty() {
            return Ok(false);
        }
        let (eid, bodies) = (self.eid, self.app.bodies.clone());
        let Ok(checked) = tokio::task::spawn_blocking(move || {
            (due.into_iter())
                .map(|r| (r, bodies.intact(&eid, &r.2, u64::from(r.3))))
                .collect::<Vec<_>>()
        })
        .await
        else {
            return Ok(false);
        };
        let mut bad: Vec<OfferedRow> = Vec::new();
        for (row, intact) in checked {
            match intact {
                Ok(true) => {
                    tracing::warn!(election = %self.eid_hex(), package = %hex32(&row.1), "body named missing in three offers but intact: a delivery fault")
                }
                Ok(false) => {
                    crate::store::BODY_CORRUPT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tracing::error!(election = %self.eid_hex(), package = %hex32(&row.1), seq = row.0, "the hub's copy of a queued body is damaged: CustodyRefused");
                    bad.push(row);
                }
                Err(e) => {
                    tracing::error!(election = %self.eid_hex(), package = %hex32(&row.1), error = %e, "body check failed")
                }
            }
        }
        if bad.is_empty() {
            return Ok(false);
        }
        let (now, refused): (i64, Vec<(u64, AdmissionError)>) = (
            now_ms(),
            (bad.iter())
                .map(|r| (r.0, AdmissionError::CustodyRefused))
                .collect(),
        );
        let r = self
            .app
            .db
            .write(move |c| store::offer(c, &eid, &[], &[], &refused, now).map(drop))
            .await;
        if let Err(e) = r {
            self.db_failed("refuse a damaged body", &e)?;
            return Ok(false);
        }
        self.ready.remove(bad.iter().map(|r| &r.1));
        self.window_end = u64::MAX;
        let mut rest: Vec<u64> = (offered.iter())
            .filter(|r| !bad.iter().any(|b| b.0 == r.0))
            .map(|r| r.0)
            .collect();
        let earlier: Vec<u64> = std::mem::take(&mut self.split_rest)
            .into_iter()
            .filter(|s| !rest.contains(s))
            .collect();
        rest.extend(earlier);
        self.split_rest = rest;
        // A new composition, offered from `offer_backoff` again.
        self.offer_fails = 0;
        self.backoff_step = 0;
        self.next_offer_at = Some(Instant::now() + self.app.config.timeouts.offer_backoff);
        self.handle.set_stats(|s| s.failed_offers = 0);
        crate::ingest::refresh(&self.app).await;
        Ok(true)
    }

    /// Reads the window after the batch just marked offered, while it is in custody.
    fn start_prefetch(&mut self) {
        let (db, eid, max, params) = (
            self.app.db.clone(),
            self.eid,
            self.app.config.max_batch as usize,
            self.params.clone(),
        );
        let bodies = self.app.bodies.clone();
        self.prefetch = Some(tokio::spawn(async move {
            db.query(move |c| {
                let seqs: Vec<u64> = store::queue_window(c, &eid, max, MAX_BATCH_BYTES)?
                    .into_iter()
                    .map(|w| w.0)
                    .collect();
                load_rows(c, &*bodies, &params, &seqs)
            })
            .await
        }));
    }

    /// The order-dependent checks of queued rows about to be offered, against the log and the
    /// quarantine as they are now: the rows already logged, the rows refused with their error,
    /// and the rows to offer, in order.
    async fn check_rows(
        &self,
        rows: &[Row],
    ) -> Result<(Vec<u64>, Vec<(u64, AdmissionError)>, Vec<u64>), HubError> {
        let eid = self.eid;
        let (max_rejected, cap) = (
            self.app.config.max_rejected_per_voter,
            self.params.voter_cap(),
        );
        let keys: Vec<(u64, Digest, wardens_protocol::VoterId, [u8; 32], u64)> = rows
            .iter()
            .map(|r| (r.seq, r.digest, r.voter_id, r.nonce, r.cast_at))
            .collect();
        self.app
            .db
            .worker_query(move |c| {
                let digests: Vec<Digest> = keys.iter().map(|k| k.1).collect();
                let nonces: Vec<_> = keys.iter().map(|k| (k.2, k.3)).collect();
                let in_log = store::digest_or_nonce_in_log(c, &eid, &digests, &nonces)?;
                let (mut logged, mut refused, mut rest) = (Vec::new(), Vec::new(), Vec::new());
                for (pos, k) in keys.iter().enumerate() {
                    let found = in_log
                        .iter()
                        .find(|(p, _)| *p as usize == pos)
                        .map(|(_, e)| *e);
                    let error = match found {
                        Some(AdmissionError::DuplicatePackage) => {
                            logged.push(k.0);
                            continue;
                        }
                        Some(e) => Some(e),
                        // SPEC.md "Seed and malformed claims": no nonce of a package ever held.
                        None if store::nonce_in_quarantine(c, &eid, &k.2, &k.3, &k.1)? => {
                            Some(AdmissionError::ReusedNonce)
                        }
                        None if store::in_quarantine(c, &eid, &k.1)? => {
                            Some(AdmissionError::DuplicatePackage)
                        }
                        None if store::rejected_count(c, &eid, &k.2)? >= max_rejected => {
                            Some(AdmissionError::TooManyRejected)
                        }
                        None => None,
                    };
                    match error {
                        Some(e) => refused.push((k.0, e)),
                        None => rest.push(k),
                    }
                }
                // SPEC.md "Ballot order", then the voter cap, over the rows still in.
                let voters: Vec<_> = rest.iter().map(|k| k.2).collect();
                let cast_ats: Vec<u64> = rest.iter().map(|k| k.4).collect();
                let behind = store::cast_at_refusals(c, &eid, &voters, &cast_ats)?;
                let mut out: Vec<Option<AdmissionError>> = vec![None; rest.len()];
                for (p, e) in behind {
                    if let Some(o) = out.get_mut(p as usize) {
                        *o = Some(e);
                    }
                }
                let left: Vec<usize> = (out.iter().enumerate())
                    .filter(|(_, o)| o.is_none())
                    .map(|(i, _)| i)
                    .collect();
                let left_voters: Vec<_> = left
                    .iter()
                    .filter_map(|i| voters.get(*i))
                    .copied()
                    .collect();
                for (p, e) in store::cap_refusals(c, &eid, &left_voters, cap)? {
                    if let Some(o) = left.get(p as usize).and_then(|i| out.get_mut(*i)) {
                        *o = Some(e);
                    }
                }
                let mut keep = Vec::new();
                for (k, o) in rest.iter().zip(out) {
                    match o {
                        Some(e) => refused.push((k.0, e)),
                        None => keep.push(k.0),
                    }
                }
                Ok((logged, refused, keep))
            })
            .await
    }

    /// A queue offer failed: the election backs off, doubling from `offer_backoff` up to
    /// `offer_backoff_max`. Only an offer the committee `refused` counts towards isolation (SPEC.md
    /// "Ingest queue"): silence or a hub failure never costs a ballot.
    async fn offer_failed(&mut self, refused: bool) -> Step {
        self.backoff_step = (self.backoff_step + 1).min(6);
        let t = self.app.config.timeouts;
        let wait = t
            .offer_backoff
            .saturating_mul(1 << (self.backoff_step - 1))
            .min(t.offer_backoff_max);
        self.next_offer_at = Some(Instant::now() + wait);
        self.handle
            .set_stats(|s| s.failed_offers = s.failed_offers.saturating_add(1));
        if !refused {
            return Ok(());
        }
        self.offer_fails += 1;
        if self.offer_fails < ISOLATE_AFTER {
            return Ok(());
        }
        let (eid, now) = (self.eid, now_ms());
        let seqs = match self
            .app
            .db
            .worker_query(move |c| store::offered_seqs(c, &eid))
            .await
        {
            Ok(s) => s,
            Err(e) => return self.db_failed("read the offered batch", &e),
        };
        let r = if seqs.len() > 1 {
            let (first, second) = seqs.split_at(seqs.len().div_ceil(2));
            let half = first.to_vec();
            self.split_rest = second.to_vec();
            tracing::warn!(election = %self.eid_hex(), offered = seqs.len(), kept = half.len(), "batch refused 3 times: offering its first half");
            self.app
                .db
                .write(move |c| store::offer(c, &eid, &half, &[], &[], now).map(drop))
                .await
        } else {
            let refusal = self.handle.stats().last_refusal;
            tracing::error!(election = %self.eid_hex(), ?refusal, "an envelope refused alone by the committee: CustodyRefused");
            self.app
                .db
                .write(move |c| {
                    store::refuse(c, &eid, &seqs, AdmissionError::CustodyRefused, now).map(drop)
                })
                .await
        };
        // A new composition backs off from `offer_backoff` again, its first offer included.
        self.offer_fails = 0;
        self.backoff_step = 0;
        self.next_offer_at = Some(Instant::now() + t.offer_backoff);
        self.handle.set_stats(|s| s.failed_offers = 0);
        match r {
            Ok(()) => {
                crate::ingest::refresh(&self.app).await;
                Ok(())
            }
            Err(e) => self.db_failed("split a refused batch", &e),
        }
    }

    /// Queues the packages held for `quarantine_timeout` whose backoff has passed and that are
    /// not queued yet.
    async fn queue_due(&mut self) -> Step {
        let (eid, now, timeout) = (self.eid, now_ms(), self.quarantine_ms());
        let held = match self
            .app
            .db
            .worker_query(move |c| store::held_since(c, &eid, now.saturating_sub(timeout)))
            .await
        {
            Ok(h) => h,
            Err(e) => return self.db_failed("load held packages", &e),
        };
        let live: std::collections::HashSet<Digest> = held.iter().copied().collect();
        self.backoff.retain(|d, _| live.contains(d));
        let queued: std::collections::HashSet<Digest> = self
            .readmit_queue
            .iter()
            .chain(&self.solo_queue)
            .copied()
            .collect();
        for d in held.into_iter().filter(|d| !queued.contains(d)) {
            match self.backoff.get(&d) {
                Some((_, next, _)) if *next > now => {}
                Some((_, _, true)) => self.solo_queue.push_back(d),
                _ => self.readmit_queue.push_back(d),
            }
        }
        Ok(())
    }

    /// One re-admission offer, from the alone queue and the window queue in turn, so neither
    /// starves the other. Packages not logged back off (SPEC.md "Admission-time complaints").
    async fn readmit_step(&mut self) -> Step {
        self.solo_turn = !self.solo_turn;
        if self.solo_turn {
            if !self.readmit_alone().await? {
                self.readmit_window().await?;
            }
        } else if !self.readmit_window().await? {
            self.readmit_alone().await?;
        }
        Ok(())
    }

    /// Offers the next held package of the alone queue; false if none was left.
    async fn readmit_alone(&mut self) -> Result<bool, Stop> {
        let (eid, nu) = (self.eid, self.params.nu);
        while let Some(d) = self.solo_queue.pop_front() {
            let bodies = self.app.bodies.clone();
            let one = match self
                .app
                .db
                .worker_query_bodies(move |c| {
                    store::load_held(c, &*bodies, &eid, &[d], usize::MAX, nu)
                })
                .await
            {
                Ok(h) => h,
                Err(e) => return self.db_failed("load held package", &e).map(|()| false),
            };
            if !one.is_empty() {
                self.offer_held(one, true).await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Offers the next window of the queue, cut by count and bytes; false if none was left.
    async fn readmit_window(&mut self) -> Result<bool, Stop> {
        let (eid, nu, max) = (
            self.eid,
            self.params.nu,
            (self.app.config.max_batch as usize).max(1),
        );
        while !self.readmit_queue.is_empty() {
            let window: Vec<Digest> = self.readmit_queue.iter().take(max).copied().collect();
            let (w2, bodies) = (window.clone(), self.app.bodies.clone());
            let held = match self
                .app
                .db
                .worker_query_bodies(move |c| {
                    let max = wardens_protocol::wire::MAX_BATCH_BYTES;
                    store::load_held(c, &*bodies, &eid, &w2, max, nu)
                })
                .await
            {
                Ok(h) => h,
                Err(e) => return self.db_failed("load held packages", &e).map(|()| false),
            };
            // Everything up to the last loaded digest leaves the queue (gone ones included).
            let upto = held
                .last()
                .and_then(|l| window.iter().position(|d| *d == l.digest))
                .map_or(window.len(), |p| p + 1);
            self.readmit_queue.drain(..upto);
            if !held.is_empty() {
                tracing::info!(election = %self.eid_hex(), count = held.len(), "re-admitting quarantined packages without a valid complaint");
                self.offer_held(held, false).await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// One re-admission offer of held packages, marked offered first. Packages not logged
    /// back off, doubling from `quarantine_timeout` up to 16 times it; the isolated ones are
    /// offered alone from then on.
    async fn offer_held(&mut self, held: Vec<store::Held>, alone: bool) -> Step {
        let eid = self.eid;
        let digests: Vec<Digest> = held.iter().map(|h| h.digest).collect();
        let d2 = digests.clone();
        if let Err(e) = self
            .app
            .db
            .write(move |c| store::mark_offered(c, &eid, &d2))
            .await
        {
            return self.db_failed("mark offered", &e);
        }
        let mut batch = AdmittedBatch::with_capacity(held.len());
        for h in held {
            batch.push(
                header_cast_at(&h.envelope.package).unwrap_or(0),
                h.digest,
                h.body_hash,
                h.voter_id,
                h.nonce,
                h.cts,
            );
        }
        let (end, isolated) = self.submit_inner(batch, true).await?;
        let logged = end == OfferEnd::Logged;
        let (now, base) = (now_ms(), self.quarantine_ms());
        for d in &digests {
            if isolated.contains(d) {
                self.backoff.insert(*d, (0, 0, true));
                self.solo_queue.push_back(*d);
            } else if logged {
                self.backoff.remove(d);
            } else {
                let e = self.backoff.entry(*d).or_insert((0, 0, alone));
                e.0 = e.0.saturating_add(1);
                e.1 = now.saturating_add(base.saturating_mul(1 << (e.0 - 1).min(4)));
                e.2 |= alone;
            }
        }
        if !logged {
            tracing::warn!(election = %self.eid_hex(), count = digests.len() - isolated.len(), "re-admission offer not logged; packages stay held and back off");
        }
        Ok(())
    }

    /// True while the offer in flight can still reach q acks: members that acked, plus those
    /// that have not NACKed it and are connected or away for less than `reconnect_grace` (a
    /// reconnect gets the offer again). Ticks re-check it, so an offer ends soon after the grace.
    fn quorum_possible(&self, inf: &InFlight) -> bool {
        let grace = self.app.config.timeouts.reconnect_grace;
        let silent_max = self.app.config.silent_batches;
        // A re-admission offer does not wait for a member flagged silent.
        let mute = |i: u8| inf.readmission && self.silent.get(&i).is_some_and(|n| *n >= silent_max);
        let possible = self
            .params
            .committee
            .iter()
            .enumerate()
            .filter(|(pos, m)| {
                let i = u8::try_from(pos + 1).unwrap_or(0);
                inf.acks.contains_key(&i)
                    || (!inf.nacked.contains(&i)
                        && !self.refused_offer.contains_key(&i)
                        && !self.offer_missing.contains_key(&i)
                        && !mute(i)
                        && self.app.sessions.connected_within(m, grace))
            })
            .count();
        possible >= usize::from(self.params.quorum_q)
    }

    /// An offer that cannot reach q: its parked packages come out (alone in a re-admission
    /// window), or it ends.
    fn no_quorum(&self) -> BatchEnd {
        let parked: Vec<(Digest, Fate)> = self.inflight.as_ref().map_or(Vec::new(), |inf| {
            let fate = if inf.readmission {
                Fate::Isolated
            } else {
                Fate::Parked
            };
            if inf.readmission && inf.batch.digests.len() < 2 {
                return Vec::new();
            }
            inf.parked
                .keys()
                .filter(|d| inf.batch.digests.contains(d))
                .map(|d| (*d, fate))
                .collect()
        });
        if parked.is_empty() {
            BatchEnd::NoQuorum
        } else {
            BatchEnd::Removed(parked)
        }
    }

    /// Close-time admission's rate (SPEC.md "Ingest queue"): rows logged over the time the queue
    /// was busy, counted from the previous commit when this batch formed within a second of it,
    /// else from its formation, which starts a new period.
    fn note_logged(&mut self, k: u32, formed: Instant) {
        let now = Instant::now();
        let from = match self.last_commit_at {
            Some(prev) if formed <= prev + std::time::Duration::from_secs(1) => prev,
            _ => {
                self.busy = (0, 0);
                formed
            }
        };
        let ms = |d: std::time::Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        self.busy.0 = self.busy.0.saturating_add(u64::from(k));
        self.busy.1 = self.busy.1.saturating_add(ms(now - from));
        self.last_commit_at = Some(now);
        let rate = self.busy.0.saturating_mul(1_000_000) / self.busy.1.max(1);
        let round = ms(now - formed);
        self.handle.set_stats(|s| {
            s.rate_milli = Some(rate);
            s.round_ms = round;
        });
    }

    /// Remembers an offer for late answers, dropping those older than `nack_grace`.
    fn note_offer(&mut self, batch_no: u32, d_b: Digest, at: Instant) {
        let grace = self.app.config.timeouts.nack_grace;
        self.recent.retain(|(_, _, t)| t.elapsed() < grace);
        self.recent.push_back((batch_no, d_b, at));
    }

    /// True if member `index` (as `from`) has a silent count and this answers a recent offer
    /// within `nack_grace`: had the hub waited for it, it would have counted.
    fn late_candidate(&self, from: &WardenId, index: u8, batch_no: u32, d_b: &Digest) -> bool {
        let grace = self.app.config.timeouts.nack_grace;
        let now = Instant::now();
        let owed =
            (self.owed.iter()).any(|o| (o.0, o.1, o.2) == (index, batch_no, *d_b) && now < o.3);
        self.params.member(index) == Some(from)
            && (owed
                || (self.silent.contains_key(&index)
                    && (self.recent.iter())
                        .any(|(n, d, at)| (*n, *d) == (batch_no, *d_b) && at.elapsed() < grace)))
    }

    /// A verified answer to a recent offer after its commit: no silence, and one more late
    /// answer if the offer was owed.
    fn answered_late(&mut self, index: u8, batch_no: u32, d_b: &Digest) {
        self.silent.remove(&index);
        let before = self.owed.len();
        self.owed
            .retain(|o| (o.0, o.1, o.2) != (index, batch_no, *d_b));
        if self.owed.len() < before {
            self.note_late(index);
        }
    }

    /// Member `i` answered first offers late `silent_batches` times in a row.
    fn is_late(&self, i: u8) -> bool {
        (self.late.get(&i)).is_some_and(|n| *n >= self.app.config.silent_batches)
    }

    fn note_late(&mut self, i: u8) {
        let max = self.app.config.silent_batches;
        let n = self.late.entry(i).or_insert(0);
        *n = n.saturating_add(1);
        if *n == max {
            tracing::warn!(election = %hex32(&self.eid), index = i, batches = *n, "warden answers first offers late; waited for only late_after past the quorum");
        }
    }

    /// How long after a first offer's quorum a late-marked member is waited for: twice the time
    /// from the offer to the quorum, within [`LATE_AFTER_FLOOR`] and `nack_grace`.
    fn late_after(&self, offered: Instant, quorum: Instant) -> std::time::Duration {
        let grace = self.app.config.timeouts.nack_grace;
        (quorum.saturating_duration_since(offered) * 2)
            .max(LATE_AFTER_FLOOR)
            .min(grace)
    }

    fn add_silence(&mut self, i: u8) {
        let n = self.silent.entry(i).or_insert(0);
        *n += 1;
        // Once per spell: from here on the member is not waited for.
        if *n == self.app.config.silent_batches {
            tracing::warn!(election = %hex32(&self.eid), index = i, batches = *n, "connected warden missing from certificates in a row; no longer waited for");
        }
    }

    /// Owed answers whose grace ended count as silence.
    fn settle_owed(&mut self) {
        let now = Instant::now();
        let due: Vec<u8> = (self.owed.iter())
            .filter(|o| o.3 <= now)
            .map(|o| o.0)
            .collect();
        self.owed.retain(|o| o.3 > now);
        for i in due {
            self.add_silence(i);
        }
    }

    /// A late ack: once its signature checks, its warden's silent count is cleared.
    async fn late_ack(&mut self, from: &WardenId, ack: &CustodyAck) {
        if !self.late_candidate(from, ack.index, ack.batch_no, &ack.d_b) {
            return;
        }
        let (params, app, a) = (self.params.clone(), self.app.clone(), ack.clone());
        let ok =
            tokio::task::spawn_blocking(move || a.verify(&params, &app.registry.trusted).is_ok());
        if matches!(ok.await, Ok(true)) {
            self.answered_late(ack.index, ack.batch_no, &ack.d_b);
        }
    }

    /// A late NACK, as [`Worker::late_ack`].
    async fn late_nack(&mut self, from: &WardenId, nack: &CustodyNack) {
        if !self.late_candidate(from, nack.index, nack.batch_no, &nack.d_b) {
            return;
        }
        let (params, app, n) = (self.params.clone(), self.app.clone(), nack.clone());
        let ok =
            tokio::task::spawn_blocking(move || n.verify(&params, &app.registry.trusted).is_ok());
        if matches!(ok.await, Ok(true)) {
            self.answered_late(nack.index, nack.batch_no, &nack.d_b);
        }
    }

    /// At a first offer's commit: an answer (`answered`: when) clears silence, and lateness unless
    /// more than `late_after` past the quorum `q`, which adds one. A connected member that did not
    /// answer adds silence; a late-marked one only once `nack_grace` ends unanswered (`owed`).
    fn count_silence(
        &mut self,
        answered: &BTreeMap<u8, Instant>,
        q: Instant,
        late_after: std::time::Duration,
    ) {
        self.settle_owed();
        let Some((batch_no, d_b)) = self.inflight.as_ref().map(|i| (i.batch_no, i.d_b)) else {
            return;
        };
        let due = q + self.app.config.timeouts.nack_grace;
        let members: Vec<(u8, bool)> = (self.params.committee.iter().enumerate())
            .map(|(pos, m)| {
                let i = u8::try_from(pos + 1).unwrap_or(0);
                (i, self.app.sessions.is_connected(m))
            })
            .collect();
        for (i, connected) in members {
            // A `BodiesMissing` answer is an answer: a delivery fault, not silence.
            if let Some(at) = answered.get(&i) {
                self.silent.remove(&i);
                if *at > q + late_after {
                    self.note_late(i);
                } else {
                    // In time: what it still owes for older offers no longer marks it late.
                    self.late.remove(&i);
                    self.owed.retain(|o| o.0 != i);
                }
            } else if connected && !self.nacks_ignored(i) {
                if self.is_late(i) {
                    self.owed.push((i, batch_no, d_b, due));
                } else {
                    self.add_silence(i);
                }
            }
        }
    }

    /// Ack loop of the batch in flight, until q acks cannot come or, after a first offer's
    /// quorum, `nack_grace` for members still answering. A timer that ran out acts only once the
    /// commands queued by then are handled, in order (SPEC.md "Admission-time complaints").
    async fn await_quorum(&mut self) -> Result<BatchEnd, Stop> {
        let mut quorum_at: Option<Instant> = None;
        // When each member answered, and how long after the quorum a late one is waited for.
        let mut answered: BTreeMap<u8, Instant> = BTreeMap::new();
        let mut late_after = std::time::Duration::ZERO;
        // The passed timer whose queued commands are being handled, with how many are left, and
        // the latest timer that may act. A snapshot: commands queued later cannot hold it off.
        let mut drain: Option<(Instant, usize)> = None;
        let mut drained_to: Option<Instant> = None;
        self.just_rejected = None;
        let silent_max = self.app.config.silent_batches;
        let queued = self.handle.queued.clone();
        let grace = match self.inflight.as_ref() {
            Some(inf) if inf.readmission => std::time::Duration::ZERO,
            _ => self.app.config.timeouts.nack_grace,
        };
        loop {
            let Some(deadline) = self.inflight.as_ref().map(|i| i.deadline) else {
                return Ok(BatchEnd::Failed);
            };
            if let Some(inf) = self.inflight.as_ref() {
                for i in 1..=self.params.nu {
                    if inf.acks.contains_key(&i)
                        || inf.nacked.contains(&i)
                        || self.offer_missing.contains_key(&i)
                    {
                        answered.entry(i).or_insert_with(Instant::now);
                    }
                }
            }
            let now = Instant::now();
            let passed = match quorum_at {
                None => Some(deadline).filter(|d| now >= *d),
                Some(q) => [q + grace, q + late_after].into_iter().find(|t| now >= *t),
            };
            match passed.filter(|t| drained_to < Some(*t)) {
                Some(t) => {
                    if drain.is_none_or(|d| d.0 != t) {
                        drain = Some((t, self.cmds.len()));
                    }
                    if drain == Some((t, 0)) {
                        (drain, drained_to) = (None, Some(t));
                    }
                }
                None => drain = None,
            }
            let settled = |t: Instant| drained_to >= Some(t);
            if quorum_at.is_none() && settled(deadline) {
                return Ok(BatchEnd::Timeout);
            }
            if let Some(q) = quorum_at {
                let all = self.inflight.as_ref().is_some_and(|inf| {
                    self.params.committee.iter().enumerate().all(|(pos, m)| {
                        let i = u8::try_from(pos + 1).unwrap_or(0);
                        inf.acks.contains_key(&i)
                            || inf.nacked.contains(&i)
                            || self.offer_missing.contains_key(&i)
                            || self.nacks_ignored(i)
                            || self.silent.get(&i).is_some_and(|n| *n >= silent_max)
                            || (self.is_late(i) && settled(q + late_after))
                            || !self.app.sessions.is_connected(m)
                    })
                });
                if all || settled(q + grace) {
                    // A re-admission offer has no grace: its commit says nothing of silence.
                    if let Some((n, d)) = self
                        .inflight
                        .as_ref()
                        .filter(|i| !i.readmission)
                        .map(|i| (i.batch_no, i.d_b))
                    {
                        self.note_offer(n, d, q);
                        self.count_silence(&answered, q, late_after);
                    }
                    return Ok(BatchEnd::Quorum);
                }
            }
            // After the quorum only the grace counts: a passed deadline would spin the loop.
            let wake = match quorum_at {
                Some(q) if Instant::now() < q + late_after => q + late_after,
                Some(q) => q + grace,
                None => deadline,
            };
            let announce_at = self.announce_at;
            tokio::select! {
                biased;
                _ = self.app.dead.wait() => return Err(Stop),
                // Acted on at the loop top, once the commands queued by then are handled.
                _ = tokio::time::sleep_until(wake), if drain.is_none() => {}
                // Announcements go on while a batch is in custody.
                _ = queued.notified() => self.announce().await?,
                _ = sleep_until(announce_at) => self.announce().await?,
                cmd = self.cmds.recv() => {
                    if let Some(d) = drain.as_mut() {
                        d.1 = d.1.saturating_sub(1);
                    }
                    match cmd {
                        None => return Err(Stop),
                        Some(ElectionCmd::Ack { from, ack }) => {
                            self.late_ack(&from, &ack).await;
                            let Some(mut inf) = self.inflight.take() else {
                                return Ok(BatchEnd::Failed);
                            };
                            let (params, app) = (self.params.clone(), self.app.clone());
                            let r = tokio::task::spawn_blocking(move || {
                                let o = inf.on_ack(&params, &app.registry.trusted, &from, ack);
                                (inf, o)
                            })
                            .await;
                            match r {
                                Ok((inf, outcome)) => {
                                    self.inflight = Some(inf);
                                    if outcome == AckOutcome::QuorumReached && quorum_at.is_none() {
                                        let q = Instant::now();
                                        quorum_at = Some(q);
                                        late_after = (self.inflight.as_ref())
                                            .map_or(grace, |i| self.late_after(i.offered_at, q))
                                            .min(grace);
                                    }
                                }
                                Err(_) => return Ok(BatchEnd::Failed),
                            }
                        }
                        Some(ElectionCmd::Nack { from, nack }) => {
                            self.late_nack(&from, &nack).await;
                            if let Some(out) = self.on_nack(from, nack).await? {
                                return Ok(BatchEnd::Removed(out));
                            }
                            // Checked after a NACK or a tick, never before the first answers are read.
                            if quorum_at.is_none() && self.inflight.as_ref().is_some_and(|i| !self.quorum_possible(i)) {
                                return Ok(self.no_quorum());
                            }
                        }
                        Some(ElectionCmd::Close { sig, reply }) => {
                            if self.state == ElectionState::Ready && now_secs() >= self.params.start {
                                self.accept_close(sig, reply).await?;
                            } else {
                                self.on_close(sig, reply).await?;
                            }
                        }
                        Some(ElectionCmd::Refusal { from, frame, code, detail }) => {
                            if self.on_refusal(&from, frame, code, detail)
                                && quorum_at.is_none()
                                && self.inflight.as_ref().is_some_and(|i| !self.quorum_possible(i))
                            {
                                return Ok(self.no_quorum());
                            }
                        }
                        Some(ElectionCmd::Missing { from, frame, batch_no, d_b, digests }) => {
                            if self.on_missing(&from, frame, batch_no, &d_b, digests)
                                && quorum_at.is_none()
                                && self.inflight.as_ref().is_some_and(|i| !self.quorum_possible(i))
                            {
                                return Ok(self.no_quorum());
                            }
                        }
                        Some(ElectionCmd::Tick) => {
                            if self.state == ElectionState::Ready && now_secs() >= self.params.end {
                                self.close_pending = true;
                            }
                            self.readmit_due = true;
                            if quorum_at.is_none() && self.inflight.as_ref().is_some_and(|i| !self.quorum_possible(i)) {
                                return Ok(self.no_quorum());
                            }
                        }
                        Some(other) => {
                            self.handle(other).await?;
                            // The rejection wins: a package rejected while offered is never logged.
                            if let Some(d) = self.just_rejected.take()
                                && self.inflight.as_ref().is_some_and(|i| i.batch.digests.contains(&d))
                            {
                                return Ok(BatchEnd::Removed(vec![(d, Fate::Rejected)]));
                            }
                        }
                    }
                }
            }
        }
    }

    /// A NACK of the batch in flight; a valid one of the current offer means its warden will not
    /// ack it. One NACK per warden and batch acts, none of a warden whose NACKs are ignored.
    /// Returns the packages taken out, or `None`.
    async fn on_nack(
        &mut self,
        from: WardenId,
        nack: CustodyNack,
    ) -> Result<Option<Vec<(Digest, Fate)>>, Stop> {
        let Some(inf) = self.inflight.as_ref() else {
            return Ok(None);
        };
        // A NACK of an earlier offer of this batch still acts on its packages that remain.
        if self.params.member(nack.index) != Some(&from)
            || (nack.batch_no, nack.prev_head) != (inf.batch_no, inf.prev_head)
        {
            return Ok(None);
        }
        let current = nack.d_b == inf.d_b;
        // An honest NACK lists distinct packages of its offer; an earlier offer of this batch
        // held at most `max_batch`. Refused before its signature is checked.
        let most = if current {
            inf.batch.digests.len()
        } else {
            self.app.config.max_batch as usize
        };
        if nack.bad.len() > most {
            tracing::warn!(election = %self.eid_hex(), index = nack.index, listed = nack.bad.len(), "custody NACK lists more packages than its offer; ignored");
            return Ok(None);
        }
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            nack.verify(&params, &app.registry.trusted).map(|()| nack)
        })
        .await;
        let Ok(Ok(nack)) = checked else {
            tracing::warn!(election = %self.eid_hex(), "invalid custody NACK ignored");
            return Ok(None);
        };
        let index = nack.index;
        let ignored = self.nacks_ignored(index);
        let Some(inf) = self.inflight.as_mut() else {
            return Ok(None);
        };
        if current {
            inf.nacked.insert(index);
        }
        let batch = inf.batch.clone();
        let positions: std::collections::HashMap<&Digest, usize> = batch
            .digests
            .iter()
            .enumerate()
            .map(|(p, d)| (d, p))
            .collect();
        if ignored || !inf.spent.insert(index) {
            // Holds nothing; taken out only if the offer can no longer reach q.
            for d in nack.bad.iter().filter(|d| positions.contains_key(d)) {
                *inf.parked.entry(*d).or_insert(0) |= store::bit(index);
            }
            return Ok(None);
        }
        let listed: Vec<usize> = nack
            .bad
            .iter()
            .filter_map(|d| positions.get(d).copied())
            .collect();
        drop(positions);
        if inf.readmission {
            // Already held: taken out to be offered alone, unless it is alone already.
            if batch.digests.len() < 2 || listed.is_empty() {
                return Ok(None);
            }
            return Ok(Some(
                listed
                    .iter()
                    .filter_map(|p| batch.digests.get(*p).map(|d| (*d, Fate::Isolated)))
                    .collect(),
            ));
        }
        let (eid, now) = (self.eid, now_ms());
        let (max, per_warden) = (
            self.app.config.max_quarantine,
            self.app.config.max_held_per_warden,
        );
        // The NACK path only: the envelopes come from their bodies, read off the writer. Only this
        // worker takes rows out of the queue, so they are still those it holds below.
        let (bodies, b2) = (self.app.bodies.clone(), batch.clone());
        let read = self
            .app
            .db
            .worker_query_bodies(move |c| {
                let envelope = |pos: usize| {
                    let d = b2.digests.get(pos)?;
                    let read = store::envelopes_of(c, &*bodies, &eid, &[*d]);
                    Some((pos, readable(read)?))
                };
                Ok(listed.into_iter().filter_map(envelope).collect::<Vec<_>>())
            })
            .await;
        let r = match read {
            Err(e) => Err(e),
            Ok(read) if read.is_empty() => return Ok(None),
            Ok(read) => {
                self.app
                    .db
                    .write(move |c| {
                        let packages: Vec<store::QuarantineIn> = (read.iter())
                            .filter_map(|(pos, envelope)| {
                                Some(store::QuarantineIn {
                                    digest: *batch.digests.get(*pos)?,
                                    voter_id: *batch.voter_ids.get(*pos)?,
                                    nonce: *batch.nonces.get(*pos)?,
                                    envelope,
                                    cts: batch.cts.get(*pos)?,
                                })
                            })
                            .collect();
                        let held =
                            store::hold_all(c, &eid, &packages, index, now, max, per_warden)?;
                        let (mut out, mut cancelled, mut capped) =
                            (Vec::new(), Vec::new(), Vec::new());
                        for (q, held) in packages.iter().zip(held) {
                            match held {
                                store::Hold::Held { cancelled: c } => {
                                    out.push((q.digest, Fate::Held));
                                    cancelled.extend(c);
                                }
                                store::Hold::Full => out.push((q.digest, Fate::Refused)),
                                store::Hold::WardenCap => capped.push(q.digest),
                            }
                        }
                        Ok((out, cancelled, capped))
                    })
                    .await
            }
        };
        match r {
            Ok((out, cancelled, capped)) => {
                self.push_resolved(cancelled);
                if let Some(inf) = self.inflight.as_mut() {
                    for d in capped {
                        *inf.parked.entry(d).or_insert(0) |= store::bit(index);
                    }
                }
                Ok((!out.is_empty()).then_some(out))
            }
            Err(e) => {
                self.db_failed("hold NACKed packages", &e)?;
                Ok(None)
            }
        }
    }

    /// A member's `Error` answer to its push of the offer in flight: it will not ack it. Returns
    /// whether it was that push.
    fn on_refusal(&mut self, from: &WardenId, frame: u64, code: ErrorCode, detail: String) -> bool {
        let Some(index) = self.params.index_of(from) else {
            return false;
        };
        if self.offer_frames.get(&index) != Some(&frame) {
            return false;
        }
        self.refused_offer.insert(index, code);
        tracing::warn!(election = %self.eid_hex(), index, ?code, %detail, "custody offer refused");
        let text: String = format!("warden {index}: {code:?}: {detail}")
            .chars()
            .take(512)
            .collect();
        self.handle.set_stats(|s| s.last_refusal = Some(text));
        true
    }

    /// A member's `BodiesMissing` answer to its push of the offer in flight: a delivery fault. It
    /// answers the offer, so it is no silence, but refuses nothing (SPEC.md "Batches"). Returns
    /// whether it was that push.
    fn on_missing(
        &mut self,
        from: &WardenId,
        frame: u64,
        batch_no: u32,
        d_b: &Digest,
        digests: Vec<Digest>,
    ) -> bool {
        let Some(index) = self.params.index_of(from) else {
            return false;
        };
        if self.offer_frames.get(&index) != Some(&frame) {
            return false;
        }
        let Some(inf) =
            (self.inflight.as_ref()).filter(|i| (i.batch_no, i.d_b) == (batch_no, *d_b))
        else {
            return false;
        };
        let n = digests.len();
        let offered: std::collections::HashSet<&Digest> = inf.batch.digests.iter().collect();
        let mut named: Vec<Digest> = digests
            .into_iter()
            .filter(|d| offered.contains(d))
            .collect();
        named.sort_unstable();
        named.dedup();
        self.offer_missing.insert(index, named);
        tracing::warn!(election = %self.eid_hex(), index, missing = n, "custody offer answered BodiesMissing");
        let text = format!("warden {index}: BodiesMissing: {n} bodies missing");
        self.handle.set_stats(|s| s.last_refusal = Some(text));
        true
    }

    /// The digests of the offer in flight that more than `nu - q` members named missing, in a
    /// `BodiesMissing` answer or reported `Unavailable`.
    fn named_missing(&self) -> Vec<Digest> {
        let Some(inf) = self.inflight.as_ref() else {
            return Vec::new();
        };
        let over = u32::from(self.params.nu.saturating_sub(self.params.quorum_q));
        let mut by: std::collections::HashMap<Digest, Members> = Default::default();
        for (i, ds) in &self.offer_missing {
            for d in ds {
                *by.entry(*d).or_default() |= member_bit(*i);
            }
        }
        (inf.batch.digests.iter())
            .filter(|d| {
                let named = by.get(*d).copied().unwrap_or(0) | self.ready.unavailable(d);
                named.count_ones() > over
            })
            .copied()
            .collect()
    }

    /// A member's report of announced bodies: digests not announced to it are ignored.
    fn on_checked(&mut self, from: &WardenId, verified: &[Digest], failed: &[(Digest, ErrorCode)]) {
        if self.state != ElectionState::Ready {
            return;
        }
        if let Some(index) = self.params.index_of(from) {
            self.ready.checked(index, verified, failed);
        }
    }

    /// Announces the unlogged rows inside the window to each connected member its pace allows,
    /// from where its last announcement ended (SPEC.md "Batches"); members at one point share a
    /// read and an encoding. Sets when to announce again.
    async fn announce(&mut self) -> Step {
        self.announce_due = false;
        self.announce_at = None;
        if self.state != ElectionState::Ready {
            return Ok(());
        }
        let now = Instant::now();
        let soonest = |a: Option<Instant>, b: Option<Instant>| match (a, b) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        };
        let mut due: BTreeMap<u64, Vec<(u8, WardenId)>> = BTreeMap::new();
        let mut later = None;
        for (i, m) in (1..=self.params.nu).zip(&self.params.committee) {
            if !self.app.sessions.is_connected(m) {
                continue;
            }
            match self.ready.due(i, now) {
                Some(from) if from < self.window_end => due.entry(from).or_default().push((i, *m)),
                Some(_) => {}
                None => later = soonest(later, self.ready.next_push_at(i)),
            }
        }
        for (from, members) in due {
            let eid = self.eid;
            let read = self
                .app
                .db
                .worker_query(move |c| store::announce_rows(c, &eid, from, MAX_ANNOUNCE_ITEMS))
                .await;
            let (first_seq, mut rows) = match read {
                Ok(r) => r,
                Err(e) => return self.db_failed("read rows to announce", &e),
            };
            self.ready.prune(first_seq);
            self.window_end = first_seq.saturating_add(ANNOUNCE_WINDOW);
            let more = rows.len() == MAX_ANNOUNCE_ITEMS;
            rows.retain(|r| inside_window(first_seq, r.0));
            if rows.is_empty() {
                continue;
            }
            let more = more && rows.len() == MAX_ANNOUNCE_ITEMS;
            let items = rows.iter().map(|r| (r.1, r.2, r.3, r.0)).collect();
            let Some(push) = EncodedPush::new(&HubToWarden::EnvelopesAvailable {
                election_id: eid,
                first_seq,
                items,
            }) else {
                continue;
            };
            let marks: Vec<(u64, Digest)> = rows.iter().map(|r| (r.0, r.1)).collect();
            for (i, m) in members {
                if self.app.sessions.push_hint(&m, &push).is_some() {
                    self.ready.announced(i, &marks, now);
                    if more {
                        later = soonest(later, Some(self.ready.next_push_at(i).unwrap_or(now)));
                    }
                } else {
                    // Its queue had no room: tried again in a second.
                    later = soonest(later, Some(now + std::time::Duration::from_secs(1)));
                }
            }
        }
        self.announce_at = later;
        Ok(())
    }

    /// A refused warden's NACKs, or those of one with `max_unproven_nacks` unreversed strikes,
    /// hold nothing.
    fn nacks_ignored(&self, index: u8) -> bool {
        self.banned.contains(&index)
            || self.strikes.get(&index).copied().unwrap_or(0) >= self.app.config.max_unproven_nacks
    }

    /// Tells the committee that these packages left quarantine without being logged.
    fn push_resolved(&self, digests: Vec<Digest>) {
        if !digests.is_empty() {
            self.push_committee(&HubToWarden::QuarantineResolved {
                election_id: self.eid,
                digests,
            });
        }
    }

    /// The running commitment sums with `batch`'s packages added, for its commit to store
    /// (SPEC.md "Commitment sums"); loaded from the store the first time.
    async fn running_with(
        &mut self,
        batch: Arc<AdmittedBatch>,
    ) -> Result<CommitmentSums, HubError> {
        let base = match &self.running {
            Some(s) => s.clone(),
            None => {
                let params = self.params.clone();
                self.app
                    .db
                    .query(move |c| store::running_sums(c, &params))
                    .await?
            }
        };
        let params = self.params.clone();
        if let Some(more) = &batch.sums {
            return merged(&base, more, params.nu)
                .ok_or(HubError::Store(HubStoreError::Corrupt("batch sums")));
        }
        // A batch with a package removed or added: its packages summed again from their bodies,
        // on a reader (as the window loads), since it reads every body file of the batch.
        let (eid, bodies) = (self.eid, self.app.bodies.clone());
        self.app
            .db
            .query(move |c| {
                let mut sums = base;
                for env in store::envelopes_of(c, &*bodies, &eid, &batch.digests)? {
                    let pkg = wardens_protocol::package::parse_package(&params, &env.package)
                        .map_err(|_| HubStoreError::Corrupt("admitted package"))?;
                    sums.add(&pkg)
                        .map_err(|_| HubStoreError::Corrupt("admitted package"))?;
                }
                Ok(sums)
            })
            .await
    }

    /// Logs the batch in flight; its packages leave the queue in the same transaction.
    async fn commit(&mut self, inf: InFlight) -> Result<OfferEnd, Stop> {
        let cert = CustodyCertificate {
            election_id: self.eid,
            batch_no: inf.batch_no,
            prev_head: inf.prev_head,
            d_b: inf.d_b,
            k: inf.k,
            acks: inf.acks.values().cloned().collect(),
        };
        let log_head = log_head_next(&inf.prev_head, inf.batch_no, &inf.d_b);
        let (eid, now, cap) = (self.eid, now_ms(), self.params.voter_cap());
        let (batch_no, d_b) = (inf.batch_no, inf.d_b);
        let c2 = cert.clone();
        let r = match self.running_with(inf.batch.clone()).await {
            Ok(running) => {
                let sums = running.encode();
                self.app
                    .db
                    .write(move |c| {
                        let held = std::time::Instant::now();
                        let dropped =
                            store::commit_batch(c, &eid, &inf, &c2, &log_head, now, cap, &sums)?;
                        let held = held.elapsed();
                        Ok((dropped, store::warden_flags(c, &eid)?, held))
                    })
                    .await
                    .map(|r| (r, running))
            }
            Err(e) => Err(e),
        };
        if r.is_err() {
            self.running = None;
        }
        match r {
            Ok(((dropped, flags, held), running)) => {
                self.app.metrics.commit_hold(held);
                self.running = Some(running);
                self.strikes = flags.into_iter().map(|(i, f)| (i, f.0)).collect();
                tracing::info!(election = %self.eid_hex(), batch_no, k = cert.k, "batch committed");
                self.push_committee(&HubToWarden::BatchCommitted {
                    election_id: self.eid,
                    batch_no,
                    d_b,
                    log_head,
                });
                self.push_resolved(dropped);
                Ok(OfferEnd::Logged)
            }
            Err(HubError::Store(HubStoreError::InvalidState(s))) => {
                tracing::error!(election = %self.eid_hex(), state = ?s, "batch not committed: the election is not open");
                Ok(OfferEnd::Failed { refused: false })
            }
            // Unreachable while `check_rows` holds (one batch in flight per election).
            Err(HubError::Store(HubStoreError::CastAtBehind { digest, min })) => {
                tracing::error!(election = %self.eid_hex(), "package cast before its voter's logged one at commit");
                self.refuse_digest(digest, AdmissionError::CastAtBehind { min })
                    .await?;
                Ok(OfferEnd::Failed { refused: false })
            }
            // Unreachable while `check_rows` holds (one batch in flight per election).
            Err(HubError::Store(HubStoreError::VoterCap(d))) => {
                tracing::error!(election = %self.eid_hex(), "voter cap reached at commit");
                self.refuse_digest(d, AdmissionError::VoterCapReached)
                    .await?;
                Ok(OfferEnd::Failed { refused: false })
            }
            Err(e) => {
                self.db_failed("commit batch", &e)?;
                Ok(OfferEnd::Failed { refused: false })
            }
        }
    }

    /// The queued envelope of `digest`, if any, out of the queue as `error`.
    async fn refuse_digest(&mut self, digest: Digest, error: AdmissionError) -> Step {
        let (eid, now) = (self.eid, now_ms());
        match self
            .app
            .db
            .write(move |c| store::refuse_digest(c, &eid, &digest, error, now))
            .await
        {
            Ok(()) => Ok(()),
            Err(e) => self.db_failed("refuse a queued package", &e),
        }
    }

    // ------------------------------------------------------------ close and freeze

    async fn on_close(
        &mut self,
        sig: SignedClose,
        reply: oneshot::Sender<Result<ElectionState, ApiError>>,
    ) -> Step {
        match self.state {
            // Run by `after_step`, once nothing is in flight.
            ElectionState::Ready if now_secs() >= self.params.start => {
                self.accept_close(sig, reply).await?;
            }
            ElectionState::Ready | ElectionState::KeyCeremony => {
                let _ = reply.send(Err(api_error(
                    ErrorCode::InvalidState,
                    format!("cannot close in {:?} before start", self.state),
                )));
            }
            s => {
                let _ = reply.send(Ok(s));
            }
        }
        Ok(())
    }

    /// An organizer close of an open election: persisted, so a restart during the close wait
    /// resumes it; run by `after_step`.
    async fn accept_close(
        &mut self,
        sig: SignedClose,
        reply: oneshot::Sender<Result<ElectionState, ApiError>>,
    ) -> Step {
        let (eid, now, s) = (self.eid, now_ms(), sig.clone());
        if let Err(e) = self
            .app
            .db
            .write(move |c| store::request_close(c, &eid, now, &s))
            .await
        {
            self.db_failed("store close request", &e)?;
            // Not durable, so not accepted: a restart would forget it. A stored one still stands.
            if self.close_request.is_none() {
                let _ = reply.send(Err(api_error(
                    ErrorCode::Internal,
                    "the close request could not be stored; send it again",
                )));
                return Ok(());
            }
        }
        self.close_request.get_or_insert((now, sig));
        self.close_pending = true;
        self.close_waiters.push(reply);
        Ok(())
    }

    /// The organizer's close signature that `TallyStart` carries, if the organizer closed.
    fn close_sig(&self) -> Option<SignedClose> {
        self.close_request.as_ref().map(|(_, sig)| sig.clone())
    }

    /// `Ready -> Closing`: store the manifest (refused while the queue holds a row), push
    /// `TallyStart` from the stored bytes.
    async fn do_close(&mut self) -> Step {
        let (eid, now) = (self.eid, now_ms());
        let r = self
            .app
            .db
            .write(move |c| {
                store::close_and_store_manifest(c, &eid, now)?;
                store::stored_manifest(c, &eid)?.ok_or(HubStoreError::NotFound)
            })
            .await;
        let manifest = match r {
            Ok(m) => m,
            Err(e) => return self.db_failed("close", &e),
        };
        self.state = ElectionState::Closing;
        self.closing_at = Some(now);
        (self.next_offer_at, self.linger_until) = (None, None);
        tracing::info!(election = %self.eid_hex(), batch_count = manifest.batch_count, "Closing");
        self.push_committee(&HubToWarden::TallyStart {
            manifest,
            close_sig: self.close_sig(),
        });
        crash_point!(self, AfterTallyStart);
        Ok(())
    }

    /// [`Self::precheck`] of a Ready. It marks nobody heard from: only a Ready stored as new does,
    /// so an unsigned or repeated one keeps no member waited for (SPEC.md "Freeze certificate").
    fn ready_precheck(&mut self, from: &WardenId, index: u8) -> Option<HubToWarden> {
        self.precheck(from, index, false, None)
    }

    /// Checks shared by Ready, complaint and progress: state, signer position, not refused
    /// earlier. `voting`: also while voting (complaints); `heard`: a sign of life
    /// (`Some(true)` also for the silence rule), `None` when the caller marks it after its checks.
    fn precheck(
        &mut self,
        from: &WardenId,
        index: u8,
        voting: bool,
        heard: Option<bool>,
    ) -> Option<HubToWarden> {
        let open = matches!(self.state, ElectionState::Closing | ElectionState::Tallying)
            || (voting && self.state == ElectionState::Ready);
        if !open {
            return Some(werr(
                ErrorCode::InvalidState,
                format!("election is {:?}", self.state),
            ));
        }
        if self.params.member(index) != Some(from) {
            return Some(werr(
                ErrorCode::Unauthorized,
                "signer is not committee[index-1]",
            ));
        }
        if self.banned.contains(&index) {
            return Some(werr(
                ErrorCode::BadRequest,
                "an earlier Ready or complaint of this warden failed its check",
            ));
        }
        let now = now_ms();
        if let Some(heard) = heard {
            self.last_seen.insert(index, now);
            if heard {
                self.last_heard.insert(index, now);
            }
        }
        None
    }

    /// The close context, loaded from the store once.
    async fn close_ctx(&mut self) -> Result<Option<Arc<CloseCtx>>, Stop> {
        if let Some(c) = &self.close_ctx {
            return Ok(Some(c.clone()));
        }
        let (eid, params) = (self.eid, self.params.clone());
        let r = self
            .app
            .db
            .worker_query(move |c| {
                let Some(manifest) = store::stored_manifest(c, &eid)? else {
                    return Ok(None);
                };
                let finals = final_digests(&params, &store::logged_packages(c, &eid)?)?;
                Ok(Some(CloseCtx { manifest, finals }))
            })
            .await;
        match r {
            Ok(c) => {
                self.close_ctx = c.map(Arc::new);
                Ok(self.close_ctx.clone())
            }
            Err(e) => {
                self.db_failed("load close context", &e)?;
                Ok(None)
            }
        }
    }

    /// A verified election's Ready, alone: signed over the stored manifest, final packages only;
    /// it counts once every listed complaint is stored with the signed proof digest. An
    /// identical re-send is answered at once, another Ready of the same warden is refused.
    async fn on_ready(&mut self, from: WardenId, ready: Ready) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.ready_precheck(&from, ready.index) {
            return Ok(e);
        }
        let (eid, index) = (self.eid, ready.index);
        match self
            .app
            .db
            .worker_query(move |c| store::stored_ready(c, &eid, index))
            .await
        {
            Ok(Some((stored, _, _))) if stored == ready => return Ok(HubToWarden::Ok),
            Ok(Some(_)) => {
                return Ok(werr(
                    ErrorCode::Conflict,
                    "this warden already sent another Ready",
                ));
            }
            Ok(None) => {}
            Err(e) => {
                self.db_failed("load Ready", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        }
        let Some(cx) = self.close_ctx().await? else {
            return Ok(werr(ErrorCode::InvalidState, "no manifest stored"));
        };
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            let r = ready.check(&params, &app.registry.trusted, &cx.manifest, &cx.finals);
            (ready, r)
        })
        .await;
        let ready = match checked {
            Ok((r, Ok(()))) => r,
            Ok((_, Err(why))) => {
                // An unsigned Ready says nothing about the warden; a signed bad list does.
                if matches!(why, ReadyRefusal::SignedInvalid(_)) {
                    self.ban(index).await?;
                }
                tracing::warn!(election = %self.eid_hex(), index, %why, "Ready refused");
                return Ok(werr(ErrorCode::BadRequest, format!("Ready refused: {why}")));
            }
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let now = now_ms();
        match self
            .app
            .db
            .write(move |c| {
                store::insert_ready(c, &ready, now).map(|(kept, done)| (kept == ready, done))
            })
            .await
        {
            Ok((ours, complete)) => {
                if ours {
                    self.last_seen.insert(index, now);
                    self.last_heard.insert(index, now);
                }
                if complete {
                    self.maybe_freeze().await?;
                }
            }
            Err(e) => {
                self.db_failed("store Ready", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        }
        Ok(HubToWarden::Ok)
    }

    /// A complaint uploaded at any time from voting on, checked off the worker
    /// (`sessions::check_complaint`): stored, it rejects a held package for good and may
    /// complete a stored Ready. One the verifier found invalid refuses its warden from then on.
    async fn on_complaint(
        &mut self,
        from: WardenId,
        index: u8,
        digest: Digest,
        proof: Vec<u8>,
        valid: Result<(), String>,
    ) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.precheck(&from, index, true, Some(true)) {
            return Ok(e);
        }
        if let Err(why) = valid {
            self.ban(index).await?;
            tracing::warn!(election = %self.eid_hex(), index, %why, "complaint refused; warden refused from now on");
            return Ok(werr(
                ErrorCode::BadRequest,
                format!("complaint refused: {why}"),
            ));
        }
        #[cfg(feature = "test-hooks")]
        if let Some(d) = self.app.config.complaint_store_delay {
            tokio::time::sleep(d).await;
        }
        let eid = self.eid;
        // The complaint and its effects are one transaction: a crash in between would leave a
        // stored complaint whose resend is answered without them.
        let r = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                if store::ready_flags(&tx, &eid, index)?.is_some_and(|(_, f)| f) {
                    return Ok(Err(werr(ErrorCode::InvalidState, "Ready already frozen")));
                }
                // One complaint per rejected package; none for one that left quarantine.
                if !store::logged_or_held(&tx, &eid, &digest)? {
                    return Ok(Err(werr(
                        ErrorCode::InvalidState,
                        "package is neither logged nor held: complaint no longer needed",
                    )));
                }
                let put = store::put_complaint(&tx, &eid, index, &digest, &proof)?;
                let rejected = store::reject_held(&tx, &eid, &digest, index)?;
                // A late proof of a re-admitted package clears that strike
                // (SPEC.md "Admission-time complaints").
                if put == store::Put::New {
                    store::reverse_strike(&tx, &eid, index, &digest)?;
                }
                let flags = store::warden_flags(&tx, &eid)?;
                let ready = store::ready_flags(&tx, &eid, index)?;
                tx.commit()?;
                Ok(Ok((rejected, ready, flags)))
            })
            .await;
        match r {
            Ok(Err(e)) => Ok(e),
            Ok(Ok((rejected, complete, flags))) => {
                self.strikes = flags.into_iter().map(|(i, f)| (i, f.0)).collect();
                if rejected {
                    tracing::info!(election = %self.eid_hex(), index, "quarantined package rejected by a valid complaint");
                    self.push_resolved(vec![digest]);
                    self.just_rejected = Some(digest);
                }
                if complete.is_some_and(|(c, _)| c) {
                    self.maybe_freeze().await?;
                }
                Ok(HubToWarden::Ok)
            }
            Err(e) => {
                self.db_failed("store complaint", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    /// An organizer-signed later tally deadline (signature checked by the API): after the
    /// close, before the current deadline, later than it, at most `MAX_TALLY_DEADLINE` after the
    /// close or `end`, whichever is first. Wardens keep the seed that long without being told.
    async fn on_extend(&mut self, deadline_ms: i64) -> Result<Result<i64, ApiError>, Stop> {
        let Some(closing_at) = self.closing_at else {
            return Ok(Err(api_error(
                ErrorCode::InvalidState,
                "election is not closed",
            )));
        };
        if !matches!(self.state, ElectionState::Closing | ElectionState::Tallying) {
            return Ok(Err(api_error(
                ErrorCode::InvalidState,
                format!("election is {:?}", self.state),
            )));
        }
        let current = self.tally_deadline(closing_at);
        if now_ms() >= current || deadline_ms <= current || deadline_ms > self.retention(closing_at)
        {
            return Ok(Err(api_error(
                ErrorCode::BadRequest,
                "the new deadline must be later than the current one, set before it, within MAX_TALLY_DEADLINE of the close or end",
            )));
        }
        let eid = self.eid;
        match self
            .app
            .db
            .write(move |c| store::set_tally_deadline(c, &eid, deadline_ms))
            .await
        {
            Ok(()) => {
                self.tally_deadline_at = Some(deadline_ms);
                tracing::info!(election = %self.eid_hex(), deadline_ms, "tally deadline extended");
                Ok(Ok(deadline_ms))
            }
            Err(e) => {
                self.db_failed("extend tally deadline", &e)?;
                Ok(Err(api_error(ErrorCode::Internal, e.to_string())))
            }
        }
    }

    /// Refuses warden `index` from now on (persisted).
    async fn ban(&mut self, index: u8) -> Step {
        if self.banned.insert(index) {
            let eid = self.eid;
            if let Err(e) = self.app.db.write(move |c| store::ban(c, &eid, index)).await {
                self.db_failed("store refused warden", &e)?;
            }
        }
        Ok(())
    }

    /// The tally deadline (unix ms): extended by the organizer, or `tally_deadline` after close.
    fn tally_deadline(&self, closing_at: i64) -> i64 {
        let d = self.tally_deadline_at.unwrap_or_else(|| {
            closing_at.saturating_add(ms(self.app.config.timeouts.tally_deadline))
        });
        d.min(self.retention(closing_at))
    }

    /// `MAX_TALLY_DEADLINE` after the close or `end`, whichever is first (unix ms): the wardens
    /// keep their seeds at least that long, so no tally deadline runs past it.
    fn retention(&self, closing_at: i64) -> i64 {
        let end_ms = i64::try_from(self.params.end.saturating_mul(1000)).unwrap_or(i64::MAX);
        let max = i64::try_from(MAX_TALLY_DEADLINE.saturating_mul(1000)).unwrap_or(i64::MAX);
        closing_at.min(end_ms).saturating_add(max)
    }

    /// A warden still proving: keeps the freeze waiting for it, up to `ready_deadline`.
    async fn on_progress(&mut self, from: WardenId, p: ReadyProgress) -> HubToWarden {
        if let Some(e) = self.precheck(&from, p.index, false, None) {
            return e;
        }
        // Only the warden's own signed word keeps the freeze waiting (ADV-10).
        let (params, app, p2) = (self.params.clone(), self.app.clone(), p.clone());
        let signed = tokio::task::spawn_blocking(move || p2.verify(&params, &app.registry.trusted));
        if !matches!(signed.await, Ok(Ok(()))) {
            return werr(
                ErrorCode::BadSignature,
                "progress not signed by this warden",
            );
        }
        // A replay is refused (SPEC.md "Freeze certificate"): each progress is newer than the
        // last one taken from its warden, and not older than `progress_stall` plus the clock
        // skew, so one captured before a hub restart soon stops counting too.
        let now = now_ms();
        let skew = i64::try_from(CLOCK_SKEW.saturating_mul(1000)).unwrap_or(i64::MAX);
        let at = i64::try_from(p.issued_at).unwrap_or(i64::MAX);
        let oldest = now
            .saturating_sub(ms(self.app.config.timeouts.progress_stall))
            .saturating_sub(skew);
        let stale = at < oldest
            || at > now.saturating_add(skew)
            || self.progress_issued.get(&p.index).is_some_and(|t| at <= *t);
        if stale {
            return werr(ErrorCode::BadRequest, "stale or replayed progress");
        }
        self.progress_issued.insert(p.index, at);
        self.last_seen.insert(p.index, now);
        // Progress counts only while `remaining` goes down (SPEC.md "Freeze certificate").
        let down = self
            .progress
            .get(&p.index)
            .is_none_or(|(prev, _)| p.remaining < *prev);
        if down {
            self.progress.insert(p.index, (p.remaining, now));
        }
        tracing::debug!(election = %self.eid_hex(), index = p.index, remaining = p.remaining, "proving progress");
        HubToWarden::Ok
    }

    /// Verified freeze rule (SPEC.md "Freeze certificate"): every member complete; or a quorum
    /// after `report_timeout` once the others are down, refused or silent for that long; or a
    /// quorum at `ready_deadline`. The freeze holds every complete Ready.
    async fn maybe_freeze(&mut self) -> Step {
        if self.state != ElectionState::Closing {
            return Ok(());
        }
        let eid = self.eid;
        let complete = match self
            .app
            .db
            .worker_query(move |c| store::complete_readys(c, &eid))
            .await
        {
            Ok(v) => v,
            Err(e) => return self.db_failed("count Ready messages", &e),
        };
        let (now, t) = (now_ms(), self.app.config.timeouts);
        let closing_at = self.closing_at.unwrap_or(now);
        let quorum = complete.len() >= self.params.freeze_quorum();
        let freeze = if complete.len() == usize::from(self.params.nu) {
            true
        } else if !quorum || now < closing_at.saturating_add(ms(t.report_timeout)) {
            false
        } else if now >= closing_at.saturating_add(ms(t.ready_deadline)) {
            true
        } else {
            // Waiting only for members alive: connected (or within reconnect_grace) and either
            // heard within report_timeout or with progress going down within progress_stall.
            (1..=self.params.nu)
                .filter(|i| !complete.contains(i))
                .all(|i| {
                    let connected = self
                        .params
                        .member(i)
                        .is_some_and(|m| self.app.sessions.is_connected(m));
                    let heard = self
                        .last_heard
                        .get(&i)
                        .copied()
                        .unwrap_or(closing_at.max(self.started_at));
                    let seen = self.last_seen.get(&i).copied().unwrap_or(heard).max(heard);
                    let down = !connected && now >= seen.saturating_add(ms(t.reconnect_grace));
                    let progressing = self
                        .progress
                        .get(&i)
                        .is_some_and(|(_, at)| now < at.saturating_add(ms(t.progress_stall)));
                    let silent = now >= heard.saturating_add(ms(t.report_timeout)) && !progressing;
                    down || silent || self.banned.contains(&i)
                })
        };
        if freeze {
            self.do_freeze().await?;
        }
        Ok(())
    }

    /// `Closing -> Tallying`: freeze `X` from the Ready quorum, store the freeze
    /// ([`Self::ensure_freeze`]) and push the freeze request.
    async fn do_freeze(&mut self) -> Step {
        let (eid, now) = (self.eid, now_ms());
        let r = self
            .app
            .db
            .write(move |c| {
                store::freeze_readys(c, &eid, now)?;
                store::stored_exclusion_set(c, &eid)?.ok_or(HubStoreError::NotFound)
            })
            .await;
        let set = match r {
            Ok(s) => s,
            Err(e) => return self.db_failed("freeze", &e),
        };
        self.state = ElectionState::Tallying;
        self.tallying_at = Some(now);
        tracing::info!(election = %self.eid_hex(), excluded = set.excluded.len(), "Tallying");
        crash_point!(self, AfterFreezeReadys);
        self.push_freeze_requests().await
    }

    // ------------------------------------------------------------ partials

    /// Checks shared by `PartialResult` and `Abstain`: state, signer position, tally inputs.
    fn tally_msg_precheck(&self, from: &WardenId, index: u8) -> Option<HubToWarden> {
        if self.state != ElectionState::Tallying {
            return Some(werr(
                ErrorCode::InvalidState,
                format!("election is {:?}", self.state),
            ));
        }
        if self.params.member(index) != Some(from) {
            return Some(werr(
                ErrorCode::Unauthorized,
                "signer is not committee[index-1]",
            ));
        }
        None
    }

    /// A partial, in both modes: signed over the stored set and the hub's own counted set (in a
    /// verified election also the certificate's), and opening the hub's commitment sums. A
    /// partial that fails the opening is recorded and counts as absent.
    async fn on_partial(&mut self, from: WardenId, p: PartialResult) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.tally_msg_precheck(&from, p.index) {
            return Ok(e);
        }
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            p.verify(&params, &app.registry.trusted).map(|_| p)
        })
        .await;
        let p = match checked {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => return Ok(werr(ErrorCode::BadSignature, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let (eid, index) = (self.eid, p.index);
        let bytes = match wardens_protocol::wire::encode(&p) {
            Ok(b) => b,
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let pre = self
            .app
            .db
            .worker_query(move |c| {
                let cert = store::freeze_certificate(c, &eid)?;
                Ok((
                    store::stored_exclusion_set(c, &eid)?,
                    cert,
                    store::partial_bytes(c, &eid, index)?,
                    store::is_rejected(c, &eid, index)?,
                    store::has_abstain(c, &eid, index)?,
                ))
            })
            .await;
        let (set, cert) = match pre {
            // A re-send of the accepted partial.
            Ok((_, _, Some(stored), _, _)) if stored == bytes => return Ok(HubToWarden::Ok),
            // Two signed partials of one index: a restored or rolled-back warden (SPEC.md
            // "Secrets and backups").
            Ok((_, _, Some(_), _, _)) => {
                tracing::error!(election = %self.eid_hex(), index, "a second, different partial; the first is kept");
                return Ok(werr(
                    ErrorCode::Conflict,
                    "this warden already published another partial",
                ));
            }
            Ok((_, _, _, true, _)) => {
                return Ok(werr(ErrorCode::BadRequest, "partial rejected earlier"));
            }
            Ok((_, _, _, _, true)) => {
                tracing::error!(election = %self.eid_hex(), index, "a partial after this warden's abstain; refused");
                return Ok(werr(ErrorCode::Conflict, "this warden already abstained"));
            }
            Ok((Some(set), cert, ..)) => (set, cert),
            Ok((None, ..)) => return Ok(werr(ErrorCode::InvalidState, "no exclusion set stored")),
            Err(e) => {
                self.db_failed("load tally inputs", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        };
        if set.manifest_head != p.manifest_head || set.exclusion_digest != p.exclusion_digest {
            return Ok(werr(
                ErrorCode::BadRequest,
                "(manifest_head, exclusion_digest) differ from the stored set",
            ));
        }
        let Some(certified) = cert.map(|c| c.freeze) else {
            return Ok(werr(ErrorCode::InvalidState, "no freeze certificate yet"));
        };
        let (digest, sums) = match self.commitment_sums().await {
            Ok(s) => s,
            Err(e) => {
                self.db_failed("build commitment sums", &e)?;
                return Ok(werr(ErrorCode::Internal, e.to_string()));
            }
        };
        // Rebuilt after a restart: the sums must be the certified ones too, or the hub would
        // finish an election the light check refuses (SPEC.md "Light receipt check").
        if certified.counted_set_digest != digest || certified.check_sums(&sums).is_err() {
            tracing::error!(election = %self.eid_hex(), "counted set or sums differ from the certificate");
            return Ok(werr(
                ErrorCode::Internal,
                "counted set or commitment sums differ from the certificate",
            ));
        }
        let matrix = match self.matrix().await {
            Ok(m) => m,
            Err(e) => return Ok(werr(ErrorCode::Internal, format!("lattice matrix: {e}"))),
        };
        let params = self.params.clone();
        let r = tokio::task::spawn_blocking(move || {
            let r = p.check_aggregate(&params, &matrix, &digest, &sums);
            (p, r)
        })
        .await;
        let p = match r {
            Ok((p, Ok(()))) => p,
            Ok((p, Err(e))) => return self.reject_partial(p, e.to_string()).await,
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let (now, theta) = (now_ms(), usize::from(self.params.theta));
        let res = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                store::insert_partial(&tx, &p, now)?;
                let reached = if store::partials(&tx, &eid)?.len() >= theta {
                    store::set_theta_reached(&tx, &eid, now)?
                } else {
                    None
                };
                tx.commit()?;
                Ok(reached)
            })
            .await;
        match res {
            Ok(reached) => {
                if reached.is_some() {
                    self.theta_reached_at = reached;
                    crash_point!(self, AfterThetaValidPartial);
                }
                // Finished now, not at the next tick, which may come after the deadline.
                self.maybe_finish().await?;
                Ok(HubToWarden::Ok)
            }
            Err(HubError::Store(HubStoreError::InvalidState(s))) => {
                Ok(werr(ErrorCode::InvalidState, format!("election is {s:?}")))
            }
            Err(HubError::Store(HubStoreError::Conflict(why))) => {
                Ok(werr(ErrorCode::Conflict, why))
            }
            Err(e) => {
                self.db_failed("store partial", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    /// The election's matrix, expanded once on the blocking pool.
    async fn matrix(&mut self) -> Result<Arc<Matrix>, String> {
        if let Some(m) = &self.matrix {
            return Ok(m.clone());
        }
        let eid = self.eid;
        let m = tokio::task::spawn_blocking(move || Matrix::for_election(&eid))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let m = Arc::new(m);
        self.matrix = Some(m.clone());
        Ok(m)
    }

    /// The counted set of the hub's own log and the frozen `X`, its digest and its commitment
    /// sums: built once per election, from the counted set of the freeze when this worker froze,
    /// as the running sums minus the logged packages outside the counted set.
    async fn commitment_sums(&mut self) -> Result<(Digest, Arc<CommitmentSums>), HubError> {
        if let Some(s) = &self.sums {
            return Ok(s.clone());
        }
        let (eid, params) = (self.eid, self.params.clone());
        let counted = match self.counted.take() {
            Some(c) => c,
            None => Arc::new(
                self.app
                    .db
                    .query(move |c| store::counted(c, &params))
                    .await?,
            ),
        };
        let digest = counted_set_digest(&eid, &counted);
        let (params, bodies) = (self.params.clone(), self.app.bodies.clone());
        let sums = self
            .app
            .db
            .query(move |c| store::counted_sums(c, &*bodies, &params, &counted))
            .await?;
        #[cfg(feature = "test-hooks")]
        self.app
            .sums_built
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let built = (digest, Arc::new(sums));
        self.sums = Some(built.clone());
        Ok(built)
    }

    /// Stores a verified election's freeze once, after its Ready messages are frozen: the
    /// counted set of the hub's log and `X`, its Merkle tree and its commitment sums, which
    /// every acking warden checks against its own (SPEC.md "Light receipt check").
    async fn ensure_freeze(&mut self) -> Result<(), HubError> {
        if self.freeze_stored {
            return Ok(());
        }
        let eid = self.eid;
        if self
            .app
            .db
            .worker_query(move |c| store::has_freeze(c, &eid))
            .await?
        {
            self.freeze_stored = true;
            return Ok(());
        }
        let counted = match &self.counted {
            Some(c) => c.clone(),
            None => {
                let params = self.params.clone();
                let c = Arc::new(
                    self.app
                        .db
                        .query(move |c| store::counted(c, &params))
                        .await?,
                );
                self.counted = Some(c.clone());
                c
            }
        };
        let pairs = self
            .app
            .db
            .query(move |c| store::counted_bodies(c, &eid))
            .await?;
        // Both trees take the counted set in digest order (SPEC.md "Light receipt check").
        let (tree, proofs) = tokio::task::spawn_blocking(move || {
            let tree = CountedTree::new(counted.iter().map(|p| p.digest));
            (tree, ProofsTree::new(pairs))
        })
        .await
        .map_err(|e| HubError::Join(e.to_string()))?;
        if proofs.count() != tree.count() {
            return Err(HubStoreError::Corrupt("proofs tree of another counted set").into());
        }
        let (digest, sums) = self.commitment_sums().await?;
        if digest != tree.digest(&eid) {
            return Err(HubStoreError::Corrupt("counted set changed during the freeze").into());
        }
        #[cfg(feature = "test-hooks")]
        if self
            .app
            .config
            .freeze_store_failures
            .try_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |n| n.checked_sub(1),
            )
            .is_ok()
        {
            return Err(HubStoreError::Corrupt("injected freeze store failure").into());
        }
        self.app
            .db
            .write(move |c| store::insert_freeze(c, &eid, &tree, &sums, Some(&proofs)))
            .await?;
        self.freeze_stored = true;
        Ok(())
    }

    async fn on_abstain(&mut self, from: WardenId, a: Abstain) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.tally_msg_precheck(&from, a.index) {
            return Ok(e);
        }
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            a.verify(&params, &app.registry.trusted).map(|_| a)
        })
        .await;
        let a = match checked {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => return Ok(werr(ErrorCode::BadSignature, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        let eid = self.eid;
        let res = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let set = store::stored_exclusion_set(&tx, &eid)?.ok_or(HubStoreError::NotFound)?;
                if set.manifest_head != a.manifest_head
                    || set.exclusion_digest != a.exclusion_digest
                    || store::freeze_certificate(&tx, &eid)?.is_none()
                {
                    return Ok(false);
                }
                store::insert_abstain(&tx, &a)?;
                tx.commit()?;
                Ok(true)
            })
            .await;
        match res {
            Ok(true) => Ok(HubToWarden::Ok),
            Ok(false) => Ok(werr(
                ErrorCode::BadRequest,
                "(manifest_head, exclusion_digest) differ from the stored set, or no freeze certificate",
            )),
            Err(HubError::Store(HubStoreError::InvalidState(s))) => {
                Ok(werr(ErrorCode::InvalidState, format!("election is {s:?}")))
            }
            Err(HubError::Store(HubStoreError::Conflict(why))) => {
                Ok(werr(ErrorCode::Conflict, why))
            }
            Err(e) => {
                self.db_failed("store abstain", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    // ------------------------------------------------------------ verified tally

    /// Pushes the stored freeze request to every committee member, encoded once off the
    /// executor (each member's own under a test-hooks freeze attack).
    async fn push_freeze_requests(&mut self) -> Step {
        if let Err(e) = self.ensure_freeze().await {
            return self.db_failed("store the freeze", &e);
        }
        #[cfg(feature = "test-hooks")]
        if self.app.config.freeze_attack.is_some() {
            for m in self.params.committee.clone() {
                self.push_freeze_request(&m).await?;
            }
            return Ok(());
        }
        let eid = self.eid;
        let req = match self
            .app
            .db
            .worker_query(move |c| store::freeze_request(c, &eid))
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(()),
            Err(e) => return self.db_failed("load freeze request", &e),
        };
        let msg = HubToWarden::FreezeRequest { request: req };
        let Ok(Some(push)) = tokio::task::spawn_blocking(move || EncodedPush::new(&msg)).await
        else {
            return Ok(());
        };
        for m in &self.params.committee {
            self.app.sessions.push_encoded(m, &push);
        }
        Ok(())
    }

    /// Pushes the stored freeze request to `member` (in chunks if large); stores the freeze
    /// first after a crash right after the Ready messages were frozen.
    async fn push_freeze_request(&mut self, member: &WardenId) -> Step {
        if let Err(e) = self.ensure_freeze().await {
            return self.db_failed("store the freeze", &e);
        }
        let eid = self.eid;
        let req = match self
            .app
            .db
            .worker_query(move |c| store::freeze_request(c, &eid))
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(()),
            Err(e) => return self.db_failed("load freeze request", &e),
        };
        #[cfg(feature = "test-hooks")]
        let req = match self.app.config.freeze_attack {
            Some(attack) => {
                let bodies = self.app.bodies.clone();
                let log = match self
                    .app
                    .db
                    .worker_query(move |c| {
                        let log = store::logged_packages(c, &eid)?;
                        let mut bytes = Vec::with_capacity(log.len());
                        store::counted_package_bytes(c, &*bodies, &eid, &log, |b| {
                            bytes.push(b.to_vec());
                            Ok(())
                        })?;
                        let mut hashes = std::collections::BTreeMap::new();
                        let mut out = Vec::with_capacity(log.len());
                        for (p, b) in log.into_iter().zip(bytes) {
                            if let std::collections::btree_map::Entry::Vacant(v) =
                                hashes.entry(p.batch_no)
                            {
                                v.insert(store::batch_body_hashes(c, &eid, p.batch_no)?);
                            }
                            let h = (hashes.get(&p.batch_no))
                                .and_then(|h| h.get(p.position as usize).copied())
                                .ok_or(HubStoreError::Corrupt("logged package"))?;
                            out.push((p, b, h));
                        }
                        Ok(out)
                    })
                    .await
                {
                    Ok(l) => l,
                    Err(e) => return self.db_failed("load log", &e),
                };
                let index = self.params.index_of(member).unwrap_or(0);
                crate::hooks::attack_freeze(attack, &self.params, index, req, &log)
            }
            None => req,
        };
        // `None` only over MAX_TRANSFER_BYTES (logged there): no certificate can form.
        if let Some(push) = EncodedPush::new(&HubToWarden::FreezeRequest { request: req }) {
            self.app.sessions.push_encoded(member, &push);
        }
        Ok(())
    }

    /// Reconnect of a member in a verified `Tallying` election: the freeze request if its ack
    /// is missing, and the certificate once it exists.
    async fn resend_freeze(&mut self, id: &WardenId, index: u8) -> Step {
        let eid = self.eid;
        let r = self
            .app
            .db
            .worker_query(move |c| {
                let acked = store::freeze_acks(c, &eid)?
                    .iter()
                    .any(|a| a.index == index);
                Ok((acked, store::freeze_certificate(c, &eid)?))
            })
            .await;
        let (acked, cert) = match r {
            Ok(v) => v,
            Err(e) => return self.db_failed("load freeze", &e),
        };
        if !acked {
            self.push_freeze_request(id).await?;
        }
        if let Some(certificate) = cert {
            self.app
                .sessions
                .push(id, HubToWarden::FreezeCertificate { certificate });
        }
        Ok(())
    }

    async fn on_freeze_ack(&mut self, from: WardenId, ack: FreezeAck) -> Result<HubToWarden, Stop> {
        if let Some(e) = self.tally_msg_precheck(&from, ack.index) {
            return Ok(e);
        }
        let (params, app) = (self.params.clone(), self.app.clone());
        let checked = tokio::task::spawn_blocking(move || {
            ack.verify(&params, &app.registry.trusted).map(|_| ack)
        })
        .await;
        let ack = match checked {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => return Ok(werr(ErrorCode::BadSignature, e.to_string())),
            Err(e) => return Ok(werr(ErrorCode::Internal, e.to_string())),
        };
        if let Err(e) = self.ensure_freeze().await {
            self.db_failed("store the freeze", &e)?;
            return Ok(werr(ErrorCode::Internal, e.to_string()));
        }
        let (eid, quorum) = (self.eid, self.params.freeze_quorum());
        let res = self
            .app
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let Some(freeze) = store::stored_freeze(&tx, &eid)? else {
                    return Ok(Err("no freeze stored"));
                };
                if ack.freeze != freeze {
                    return Ok(Err("ack is over another freeze"));
                }
                store::insert_freeze_ack(&tx, &ack)?;
                let acks = store::freeze_acks(&tx, &eid)?;
                if acks.len() < quorum || store::freeze_certificate(&tx, &eid)?.is_some() {
                    tx.commit()?;
                    return Ok(Ok(None));
                }
                let cert = FreezeCertificate { freeze, acks };
                store::store_certificate(&tx, &eid, &cert)?;
                tx.commit()?;
                Ok(Ok(Some(cert)))
            })
            .await;
        match res {
            Ok(Ok(Some(certificate))) => {
                tracing::info!(election = %self.eid_hex(), "freeze certificate complete");
                self.push_committee(&HubToWarden::FreezeCertificate { certificate });
                Ok(HubToWarden::Ok)
            }
            Ok(Ok(None)) => Ok(HubToWarden::Ok),
            Ok(Err(why)) => Ok(werr(ErrorCode::BadRequest, why)),
            Err(e) => {
                self.db_failed("store freeze ack", &e)?;
                Ok(werr(ErrorCode::Internal, e.to_string()))
            }
        }
    }

    /// Records a partial whose aggregate failed its check; it counts as absent.
    async fn reject_partial(&self, p: PartialResult, reason: String) -> Result<HubToWarden, Stop> {
        tracing::warn!(election = %self.eid_hex(), index = p.index, %reason, "partial rejected");
        let (now, why) = (now_ms(), reason.clone());
        if let Err(e) = self
            .app
            .db
            .write(move |c| store::insert_rejected(c, &p, &why, now))
            .await
        {
            self.db_failed("store rejected partial", &e)?;
        }
        Ok(werr(
            ErrorCode::BadRequest,
            format!("partial rejected: {reason}"),
        ))
    }

    // ------------------------------------------------------------ scheduler

    async fn on_tick(&mut self) -> Step {
        let (now, now_s) = (now_ms(), now_secs());
        let t = self.app.config.timeouts;
        match self.state {
            ElectionState::KeyCeremony => {
                if now >= self.created_at.saturating_add(ms(t.ceremony_timeout))
                    || now_s >= self.params.end
                {
                    return self.fail(FailReason::CeremonyTimeout).await;
                }
            }
            ElectionState::Ready if now_s >= self.params.end => self.close_pending = true,
            _ => {}
        }
        let closing_at = self.closing_at.unwrap_or(now);
        if self.state == ElectionState::Closing {
            self.maybe_freeze().await?;
        }
        if self.state == ElectionState::Ready {
            self.readmit_due = true;
        }
        // A quorum of partials stored before the deadline (its stamp is written with the theta-th)
        // still finishes after it, as after a restart.
        let deadline = self.tally_deadline(closing_at);
        let quorum_in_time = self.theta_reached_at.is_some_and(|t| t < deadline);
        if matches!(self.state, ElectionState::Closing | ElectionState::Tallying)
            && now >= deadline
            && !quorum_in_time
        {
            return self.fail(FailReason::TallyTimeout).await;
        }
        // A freeze whose store failed after the Ready messages were frozen is stored and pushed
        // from the tick, so connected wardens that never reconnect still get it.
        if self.state == ElectionState::Tallying && !self.freeze_stored {
            self.push_freeze_requests().await?;
        }
        if self.state == ElectionState::Tallying {
            self.maybe_finish().await?;
        }
        Ok(())
    }

    async fn maybe_finish(&mut self) -> Step {
        let eid = self.eid;
        match self
            .app
            .db
            .worker_query(move |c| {
                let cert = store::freeze_certificate(c, &eid)?;
                Ok(cert
                    .is_some_and(|c| c.freeze.counted_set_digest == counted_set_digest(&eid, &[])))
            })
            .await
        {
            Ok(true) => return self.finish_empty().await,
            Ok(false) => {}
            Err(e) => return self.db_failed("load freeze certificate", &e),
        }
        let partials = match self
            .app
            .db
            .worker_query(move |c| store::partials(c, &eid))
            .await
        {
            Ok(p) => p,
            Err(e) => return self.db_failed("load partials", &e),
        };
        if partials.len() < usize::from(self.params.theta) {
            return Ok(());
        }
        let now = now_ms();
        let reached = match self.theta_reached_at {
            Some(t) => t,
            None => {
                // Recovered after a restart: the theta-th partial is in, the stamp is not.
                match self
                    .app
                    .db
                    .write(move |c| store::set_theta_reached(c, &eid, now))
                    .await
                {
                    Ok(t) => {
                        self.theta_reached_at = t;
                        t.unwrap_or(now)
                    }
                    Err(e) => return self.db_failed("theta stamp", &e),
                }
            }
        };
        if !self
            .partial_grace_over(now, reached, partials.len())
            .await?
        {
            return Ok(());
        }
        match crate::tally::compute_result(&self.params, &partials) {
            Ok(result) => {
                let started = Instant::now();
                let r = self
                    .app
                    .db
                    .write(move |c| store::finish(c, &eid, &result))
                    .await;
                match r {
                    Ok(()) => {
                        let ms = crate::metrics::ms(started.elapsed());
                        tracing::info!(election = %self.eid_hex(), partials = partials.len(), terminal_ms = ms, "Finished");
                        self.app.purge_wake.notify_one();
                        self.state = ElectionState::Finished;
                        self.push_committee(&HubToWarden::Finished {
                            election_id: self.eid,
                        });
                        Ok(())
                    }
                    Err(e) => self.db_failed("finish", &e),
                }
            }
            Err(reason) => self.fail(reason).await,
        }
    }

    /// Theta partials in since `reached`: whether to finish now. Later partials run the
    /// cross-check behind `Inconsistent`, so members still connected are waited for up to the
    /// `partial_grace` bound of SPEC.md "Election states".
    async fn partial_grace_over(
        &self,
        now: i64,
        reached: i64,
        partials: usize,
    ) -> Result<bool, Stop> {
        let eid = self.eid;
        let answered = match self
            .app
            .db
            .worker_query(move |c| store::tally_answers(c, &eid))
            .await
        {
            Ok(a) => a,
            Err(e) => {
                self.db_failed("load tally answers", &e)?;
                return Ok(false);
            }
        };
        let t = self.app.config.timeouts;
        let waited: Vec<u8> = (1..=self.params.nu)
            .filter(|i| !answered.contains(i))
            .filter(|i| {
                (self.params.member(*i))
                    .is_some_and(|m| self.app.sessions.connected_within(m, t.reconnect_grace))
            })
            .collect();
        let closing_at = self.closing_at.unwrap_or(reached);
        let grace = ms(t.partial_grace).max(reached.saturating_sub(closing_at).saturating_mul(2));
        let until = reached
            .saturating_add(grace)
            .min(self.tally_deadline(closing_at));
        if !waited.is_empty() && now < until {
            return Ok(false);
        }
        tracing::info!(election = %self.eid_hex(), grace_ms = grace, waited_for = ?waited, partials, "partial grace over: finishing");
        Ok(true)
    }

    /// A verified election whose certified counted set is empty: a zero tally, no partial
    /// needed.
    async fn finish_empty(&mut self) -> Step {
        let eid = self.eid;
        let result = ElectionResult {
            election_id: eid,
            tally: vec![0; usize::from(self.params.num_fields)],
            consistency: Consistency::Consistent,
        };
        let started = Instant::now();
        match self
            .app
            .db
            .write(move |c| store::finish(c, &eid, &result))
            .await
        {
            Ok(()) => {
                let ms = crate::metrics::ms(started.elapsed());
                tracing::info!(election = %self.eid_hex(), terminal_ms = ms, "Finished: empty counted set");
                self.app.purge_wake.notify_one();
                self.state = ElectionState::Finished;
                self.push_committee(&HubToWarden::Finished {
                    election_id: self.eid,
                });
                Ok(())
            }
            Err(e) => self.db_failed("finish", &e),
        }
    }

    async fn fail(&mut self, reason: FailReason) -> Step {
        let eid = self.eid;
        let started = Instant::now();
        match self
            .app
            .db
            .write(move |c| store::fail(c, &eid, reason))
            .await
        {
            Ok(state) => {
                let ms = crate::metrics::ms(started.elapsed());
                tracing::warn!(election = %self.eid_hex(), ?state, terminal_ms = ms, "election failed");
                self.app.purge_wake.notify_one();
                self.state = state;
                if let ElectionState::Failed(reason) = state {
                    self.push_committee(&HubToWarden::ElectionFailed {
                        election_id: self.eid,
                        reason,
                    });
                }
                Ok(())
            }
            Err(e) => self.db_failed("fail", &e),
        }
    }

    // ------------------------------------------------------------ reconnects

    /// Re-sends by state, from stored bytes only.
    async fn on_connected(&mut self, id: WardenId) -> Step {
        let Some(index) = self.params.index_of(&id) else {
            return Ok(());
        };
        let eid = self.eid;
        match self.state {
            ElectionState::KeyCeremony => {
                match self
                    .app
                    .db
                    .worker_query(move |c| store::keys(c, &eid))
                    .await
                {
                    Ok(keys) if !keys.iter().any(|k| k.index == index) => {
                        self.app.sessions.push(
                            &id,
                            HubToWarden::KeyCeremonyRequest {
                                params: (*self.params).clone(),
                                organizer_sig: self.organizer_sig.clone(),
                            },
                        );
                    }
                    Ok(_) => {}
                    Err(e) => self.db_failed("load keys", &e)?,
                }
            }
            ElectionState::Ready => {
                if let Some(push) = self
                    .inflight
                    .as_ref()
                    .filter(|inf| !inf.acks.contains_key(&index))
                    .and_then(|inf| inf.offer.as_ref())
                    && let Some(frame) = self.app.sessions.push_offer(&id, push, index)
                {
                    self.offer_frames.insert(index, frame);
                    self.refused_offer.remove(&index);
                    self.offer_missing.remove(&index);
                }
                // SPEC.md "Batches": a connect gets the unlogged rows inside the window again.
                self.ready.rewind(index, 0);
                self.announce().await?;
            }
            ElectionState::Closing | ElectionState::Tallying => {
                let r = self
                    .app
                    .db
                    .worker_query(move |c| store::stored_manifest(c, &eid))
                    .await;
                match r {
                    Ok(m) => {
                        if let Some(manifest) = m {
                            let close_sig = self.close_sig();
                            self.app.sessions.push(
                                &id,
                                HubToWarden::TallyStart {
                                    manifest,
                                    close_sig,
                                },
                            );
                        }
                        if self.state == ElectionState::Tallying {
                            self.resend_freeze(&id, index).await?;
                        }
                    }
                    Err(e) => self.db_failed("load tally inputs", &e)?,
                }
            }
            ElectionState::Finished | ElectionState::Failed(_) => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn a_cancelled_offer_gives_its_count_back() {
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let held = n.clone();
        let offer = tokio::spawn(async move {
            let _offering = super::Offering::new(&held);
            std::future::pending::<()>().await;
        });
        while n.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        offer.abort();
        let _ = offer.await;
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    use super::*;
    use std::time::Duration;

    /// The close does not take the queue for empty while an enqueue is committing a row.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_enqueue_still_committing_holds_the_close() {
        let dir = std::env::temp_dir().join(format!("hub-close-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (path, eid) = (dir.join("hub.db"), [4u8; 32]);
        let conn = store::open(&path).unwrap();
        conn.execute(
            "INSERT INTO elections (election_id, params, organizer_sig, state, created_at)
             VALUES (?1, x'00', x'00', 'ready', 0)",
            [eid.as_slice()],
        )
        .unwrap();
        let db = store::Db::new(conn, Arc::default())
            .with_worker_readers(vec![store::open_reader(&path).unwrap()]);
        assert!(!queue_waiting(&db, eid).await.unwrap());
        let (started, enqueuing) = std::sync::mpsc::channel();
        let w = db.clone();
        let enqueue = tokio::spawn(async move {
            w.write(move |c| {
                let tx = c.transaction()?;
                tx.execute("UPDATE elections SET queued_rows = 1", [])?;
                started.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(1));
                Ok(tx.commit()?)
            })
            .await
        });
        tokio::task::spawn_blocking(move || enqueuing.recv().unwrap())
            .await
            .unwrap();
        assert!(queue_waiting(&db, eid).await.unwrap());
        enqueue.await.unwrap().unwrap();
        drop(db);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_drain_never_outlives_the_seeds() {
        let max = i64::try_from(MAX_TALLY_DEADLINE * 1000).unwrap();
        assert_eq!(drain_bound(5, Duration::from_secs(60)), 60_005);
        assert_eq!(
            drain_bound(5, Duration::from_secs(MAX_TALLY_DEADLINE + 1)),
            5 + max
        );
        assert_eq!(drain_bound(5, Duration::MAX), 5 + max);
    }
}
