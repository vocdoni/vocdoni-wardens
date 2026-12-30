//! Hub configuration (admin config only; wardens are never self-registered, D2).
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use wardens_ballot::validator::PolicyValidator;
use wardens_crypto::WardenPublicKey;
use wardens_protocol::complaint::ComplaintVerifier;
use wardens_protocol::wire::DEFAULT_MAX_BATCH;

/// Default of [`HubConfig::admission_wait`]: well inside the SDK's 60 s retry budget.
pub const DEFAULT_ADMISSION_WAIT: Duration = Duration::from_secs(5);

/// Longest [`HubConfig::close_drain`]: 10 s under the wardens' close skew (`CLOSE_SKEW`, 60 s),
/// after which a warden refuses an offer of packages it never saw.
pub const MAX_CLOSE_DRAIN: Duration = Duration::from_secs(50);

/// Default of [`HubConfig::transfer_budget`]: three of the largest warden messages, as one
/// session holds at most a third.
pub const DEFAULT_TRANSFER_BUDGET: usize = 3 * crate::sessions::MAX_WARDEN_TRANSFER;

/// Default of [`HubConfig::max_live_elections_per_organizer`].
pub const DEFAULT_MAX_LIVE_ELECTIONS_PER_ORGANIZER: usize = 16;

/// Default of [`HubConfig::max_live_elections`].
pub const DEFAULT_MAX_LIVE_ELECTIONS: usize = 1_000;

/// Parses an organizer allowlist: one hex ML-DSA-65 public key per line; blank lines and
/// anything after `#` are ignored. Every key must decode.
pub fn parse_organizer_list(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let bad = |what: &str| format!("line {}: {what}", n + 1);
        if line.len() != 2 * wardens_crypto::USER_PK_LEN {
            return Err(bad("not an ML-DSA-65 public key in hex"));
        }
        let pk = (0..line.len())
            .step_by(2)
            .map(|i| {
                line.get(i..i + 2)
                    .and_then(|b| u8::from_str_radix(b, 16).ok())
            })
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(|| bad("not hex"))?;
        wardens_crypto::UserPublicKey::from_bytes(&pk).map_err(|_| bad("not a public key"))?;
        out.push(pk);
    }
    Ok(out)
}

/// Default of [`HubConfig::heavy_reads`].
pub const DEFAULT_HEAVY_READS: usize = 4;

/// Default of [`HubConfig::body_read_timeout`].
pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// Default of [`HubConfig::body_budget`]: four of the largest request bodies.
pub const DEFAULT_BODY_BUDGET: usize = 4 * wardens_protocol::wire::MAX_BODY_BYTES;

/// Default of [`HubConfig::batch_interval`].
pub const DEFAULT_BATCH_INTERVAL: Duration = Duration::from_secs(2);

/// Default of [`HubConfig::ready_wait`].
pub const DEFAULT_READY_WAIT: Duration = Duration::from_secs(2);

/// Default of [`HubConfig::member_answer_bytes`]: a freeze check fetches 4 complaints of up to
/// 4 MiB at once.
pub const DEFAULT_MEMBER_ANSWER_BYTES: usize = 16 << 20;

/// Default of [`HubConfig::body_reads`].
pub const DEFAULT_BODY_READS: usize = 8;

/// Default of [`HubConfig::body_read_rate`]: 16 MiB/s, which leaves the members about 100 MB/s
/// of a 1 GbE link.
pub const DEFAULT_BODY_READ_RATE: u64 = 16 << 20;

/// One registry entry: a warden identity key and a display name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredWarden {
    pub slh_pk: WardenPublicKey,
    pub display_name: String,
}

/// Every timeout of the D7.0 state machine and the session layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HubTimeouts {
    /// Custody acks for one batch (D6.6).
    pub ack_timeout: Duration,
    /// `KeyCeremony` -> `Failed{CeremonyTimeout}`.
    pub ceremony_timeout: Duration,
    /// `Closing` -> freeze with a freeze quorum of Ready messages. Every close with a committee
    /// member down waits this long, so it is kept short (default 30 s); it must still exceed the
    /// Ready time of the slowest healthy warden, proving its complaints included (SPEC.md
    /// "Limits", Sizing).
    pub report_timeout: Duration,
    /// From the close, the latest freeze with a quorum of Ready messages
    /// while connected wardens still report proving progress (SPEC.md "Limits", Sizing). Keep
    /// it well below `tally_deadline`, which must also cover the acks and the partials.
    pub ready_deadline: Duration,
    /// `Closing`/`Tallying` -> `Failed{TallyTimeout}`, measured from entering `Closing`. It
    /// covers the acks and the wardens' re-decapsulation of the counted set. It never runs past
    /// `MAX_TALLY_DEADLINE` after the close or `end`, whichever is first.
    pub tally_deadline: Duration,
    /// Least wait after the theta-th valid partial for the other connected members, so later
    /// partials cross-check the result (SPEC.md "Election states").
    pub partial_grace: Duration,
    /// Scheduler period.
    pub tick: Duration,
    /// Deadline for the warden's `SessionAuth`.
    pub auth_timeout: Duration,
    /// A chunked message whose next chunk does not arrive within this is dropped with its
    /// session.
    pub transfer_idle: Duration,
    /// A chunked message not complete within this from its first chunk is dropped too.
    pub transfer_deadline: Duration,
    /// Verified elections: a package held in quarantine without a valid complaint for this
    /// long is offered again (SPEC.md "Admission-time complaints").
    pub quarantine_timeout: Duration,
    /// Verified elections: after a custody quorum, the batch commits once every connected member
    /// whose NACK still counts has answered, or after this (default 10 s): a slow honest NACK is
    /// not missed, at the price of this delay per batch while one connected warden stays silent.
    pub nack_grace: Duration,
    /// Verified close: a disconnected warden counts as down only this long after it was last
    /// heard.
    pub reconnect_grace: Duration,
    /// Verified close: progress keeps a warden waited for only if `remaining` went down within
    /// this.
    pub progress_stall: Duration,
    /// After a failed offer of a queue batch, the election waits this long before the next
    /// offer, doubling after each failure up to `offer_backoff_max`; a commit or a new
    /// composition of the batch resets it (SPEC.md "Ingest queue").
    pub offer_backoff: Duration,
    pub offer_backoff_max: Duration,
}

impl Default for HubTimeouts {
    fn default() -> Self {
        HubTimeouts {
            ack_timeout: Duration::from_secs(30),
            ceremony_timeout: Duration::from_secs(60),
            report_timeout: Duration::from_secs(30),
            ready_deadline: Duration::from_secs(1800),
            tally_deadline: Duration::from_secs(3600),
            partial_grace: Duration::from_secs(60),
            tick: Duration::from_secs(1),
            auth_timeout: Duration::from_secs(10),
            transfer_idle: Duration::from_secs(60),
            transfer_deadline: Duration::from_secs(900),
            quarantine_timeout: Duration::from_secs(120),
            nack_grace: Duration::from_secs(10),
            reconnect_grace: Duration::from_secs(30),
            progress_stall: Duration::from_secs(60),
            offer_backoff: Duration::from_secs(1),
            offer_backoff_max: Duration::from_secs(30),
        }
    }
}

/// Hub configuration. Outside tests it is built with [`HubConfig::with_defaults`] followed by
/// field assignments, never with a struct literal (the `hooks` field exists only under
/// `test-hooks`).
#[derive(Clone)]
pub struct HubConfig {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    pub wardens: Vec<RegisteredWarden>,
    pub max_batch: u32,
    /// Longest wait for room in `body_budget`, an admission seat or a heavy-read seat before
    /// `Busy` (default 5 s).
    pub admission_wait: Duration,
    /// Envelopes queued per election (default 1,000,000); over it a submission is `Busy`.
    pub max_queued_ballots: u64,
    /// Queued bytes per election, `envelope_bytes` of the public form (default 64 GiB).
    pub max_queued_bytes: u64,
    /// Queued bytes of every election together; `None` (default): 80 % of the data directory's
    /// free bytes plus the bytes queued, recomputed every 5 s.
    pub max_queue_bytes_total: Option<u64>,
    /// Bytes per second the background body check reads (default 64 MiB/s; 0 does not pace).
    pub body_check_rate: u64,
    /// The background body check runs at start and then this often (default 24 h; 0: at start
    /// only).
    pub body_check_period: Duration,
    /// Envelopes one voter may have queued at once (default 2); beyond it `VoterQueueFull`.
    pub max_queued_per_voter: u64,
    /// Packages one voter key may queue at once before the refill paces it (default 10; 0 turns
    /// the limiter off). Generous on purpose: revoting is the voter's answer to coercion.
    pub voter_burst: u32,
    /// One more package of a voter key per this long once its burst is spent (default 60 s).
    pub voter_refill: Duration,
    /// A batch smaller than `batch_fill` waits until its oldest envelope is this old (default
    /// 250 ms), so lone ballots share a custody round.
    pub batch_linger: Duration,
    /// Envelopes that form a batch at once (default `None`: `max_batch`).
    pub batch_fill: Option<u32>,
    /// A fresh batch that does not fill forms at most this long after the previous one (default
    /// 2 s), so moderate rates make fewer, larger batches; 0 turns it off.
    pub batch_interval: Duration,
    /// After the election stops taking ballots, envelopes still queued are offered for at most
    /// this long (default 45 s, at most [`MAX_CLOSE_DRAIN`]); the rest are refused
    /// `ElectionClosed`.
    pub close_drain: Duration,
    pub timeouts: HubTimeouts,
    /// Bytes of HTTP request bodies being read or admitted at once, hub-wide (default 256 MiB,
    /// at least one 64 MiB body); a body that finds no room within `admission_wait` is `Busy`.
    pub body_budget: usize,
    /// Longest time a request body may take to arrive, from its headers (default 120 s, a
    /// 64 MiB body at about 4.5 Mbit/s); a slower or stalled upload is refused and its share of
    /// `body_budget` freed. Close and extension bodies get at most 10 s, from their own budget.
    pub body_read_timeout: Duration,
    /// Refused request bodies read on in the background at once, hub-wide (default 8), so a
    /// proxy gets the refusal and not a reset; with none free the body is dropped unread.
    pub refusal_drains: usize,
    /// A census, log or batch response holds its heavy-read seat until it is written; one not
    /// written within this plus its size at `heavy_write_rate` is cut off and its seat freed
    /// (default 10 s).
    pub heavy_write_timeout: Duration,
    /// Slowest write, in bytes per second, a heavy response is given time for (default 1 MiB/s).
    pub heavy_write_rate: u64,
    /// Bytes of complaint and Ready answers written at once to one committee member's fetch
    /// token, per election (default 16 MiB), apart from the public 128 MiB; beyond it the
    /// member shares the public budget. 0 turns member rooms off.
    pub member_answer_bytes: usize,
    /// Census, log and batch responses served at once (default 4); half of them, rounded down,
    /// only to requests without browser headers (`Origin`, `Sec-Fetch-*`), so browsers cannot
    /// take every seat.
    pub heavy_reads: usize,
    /// Largest `GET /log` answer without `limit` (default `MAX_LOG_BYTES`, no flag); a longer
    /// one is refused `BodyTooLarge` before it is built, and read in pages instead.
    pub max_log_bytes: usize,
    /// Largest `GET /log?from=&limit=` page (default `MAX_BODY_BYTES`, no flag).
    pub log_page_bytes: usize,
    /// Origins allowed to read the GET routes cross-origin (`*`: any); empty, no CORS headers.
    pub cors_origins: Vec<String>,
    /// Origins allowed to call the POST routes cross-origin (`*`: any); empty, no CORS headers.
    /// Never applies to the warden WebSocket.
    pub cors_write_origins: Vec<String>,
    /// SQLite VM instructions one explorer request may run before it is answered busy
    /// (default 20 million).
    pub explorer_work_budget: u64,
    /// Bytes all sessions together may hold in open chunked transfers (default about 186 MiB);
    /// one session holds at most a third, and a transfer that does not fit is answered `Busy`.
    pub transfer_budget: usize,
    /// Verified elections: packages held in quarantine at once per election (default 10,000);
    /// beyond it a NACKed package is refused to its submitter (`QuarantineFull`).
    pub max_quarantine: usize,
    /// Verified elections: held packages beyond `max_quarantine` (default 1,000). Parked packages
    /// pass every hold cap, so once the election holds `max_quarantine + max_parked` packages,
    /// or `max_held_bytes`, a new batch is answered `Busy` until re-admission drains them.
    pub max_parked: usize,
    /// Verified elections: stored bytes of held packages (default 4 GiB) at which new batches
    /// are answered `Busy`, as for `max_parked`.
    pub max_held_bytes: u64,
    /// Verified elections: held packages one warden's NACKs may keep without its complaint
    /// (default 1,000); beyond it its NACK holds nothing, and the package is parked only if the
    /// offer can no longer reach q.
    pub max_held_per_warden: usize,
    /// Verified elections: unreversed strikes (packages it NACKed, re-admitted and logged without
    /// its valid complaint; default 8) at which a warden's NACKs are ignored.
    pub max_unproven_nacks: u32,
    /// First offers in a row a connected warden may leave unanswered before it is no longer
    /// waited for, until it answers an offer within `nack_grace` (default 3).
    pub silent_batches: u32,
    /// Close-time admission (SPEC.md "Ingest queue"): this long before `end` (default 300 s) a
    /// request is refused `Busy` once the queue could not drain by `end + close_drain`.
    pub close_guard: Duration,
    /// Least logging rate, rows per second, the close-time admission assumes (default 20).
    pub close_guard_floor: u32,
    /// Verified elections: packages of one voter rejected by valid complaints (default 3)
    /// beyond which its packages are refused (`TooManyRejected`).
    pub max_rejected_per_voter: u32,
    /// The organizer allowlist file ([`parse_organizer_list`]): only these keys create
    /// elections. Without it every creation is refused, unless `allow_any_organizer`.
    pub organizers: Option<PathBuf>,
    /// Any organizer key may create elections: development and tests only (logged at start).
    /// Excludes `organizers`.
    pub allow_any_organizer: bool,
    /// Non-terminal elections one organizer key may hold (default 16).
    pub max_live_elections_per_organizer: usize,
    /// Non-terminal elections on the hub (default 1,000).
    pub max_live_elections: usize,
    /// Checks every ballot proof against the election's policy, registered at its creation and
    /// again at each start.
    pub validator: Arc<dyn PolicyValidator>,
    /// Checks the complaint proofs of every Ready.
    pub complaint_verifier: Arc<dyn ComplaintVerifier>,
    /// Shortest time from a rerun amendment's post to its election's `start` (default 24 h,
    /// SPEC.md "Election groups"); tests shorten it.
    pub group_amend_lead: Duration,
    /// Group manifests may name `http` hubs on loopback hosts: development and tests only.
    pub group_loopback_http: bool,
    /// The oldest queued row is offered anyway once it waited this long after its announcement
    /// without being reported verified by q members (default 2 s).
    pub ready_wait: Duration,
    /// Body reads served at once to requests without a member's fetch token (default 8).
    pub body_reads: usize,
    /// Bytes per second of those reads, hub-wide, while an election takes ballots or drains and
    /// ballots are queued or a member read a body in the last 5 s (default 16 MiB/s).
    pub body_read_rate: u64,
    /// The same rate at other times; `None` (default): unlimited.
    pub body_read_rate_idle: Option<u64>,
    #[cfg(feature = "test-hooks")]
    pub hooks: crate::hooks::HubHooks,
    /// Test hook: the body store every reader uses instead of the hub's own. Kept out of
    /// `HubHooks`, which callers build as a struct literal.
    #[cfg(feature = "test-hooks")]
    pub bodies_override: Option<Arc<dyn crate::bodies::BodyStore>>,
    /// Test hook: startup pause after the store is open and before persisted elections are
    /// resumed, so a test acts while the hub is still starting. Kept out of `HubHooks`, which
    /// callers build as a struct literal.
    #[cfg(feature = "test-hooks")]
    pub recovery_delay: Option<Duration>,
    /// Test hook: each migrating step of the start-up waits this long first, so a test reads
    /// `/v1/health` during a migration. Kept out of `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub migration_delay: Option<Duration>,
    /// Test hook: no purge runs, so a test reads what a terminal election recorded before it
    /// (SPEC.md "Retention"). Kept out of `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub hold_purge: bool,
    /// Test hook: a dishonest hub that flips one bit of the first package's own ciphertext in
    /// every member's custody offer, the public form left alone. Kept out of `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub alter_offered_ct: bool,
    /// Test hook: a dishonest hub that flips one bit of the first package's `cd_1` in every
    /// custody offer (after admission, with `D_b` recomputed). Kept out of `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub alter_offered_cd: bool,
    /// Test hook: a dishonest hub's answer to every catch-up fetch of own ciphertexts. Kept out
    /// of `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub tamper_catch_up_cts: Option<crate::hooks::CatchUpTamper>,
    /// Test hook: a dishonest hub's freeze request in verified elections. Kept out of
    /// `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub freeze_attack: Option<crate::hooks::FreezeAttack>,
    /// Test hook: a dishonest hub that appends the first package of batch 0 (and its proof) to
    /// every later custody offer, replaying a voter's earlier ballot. Kept out of `HubHooks`.
    #[cfg(feature = "test-hooks")]
    pub replay_logged: bool,
    /// Test hook: a dishonest hub that skips admission and offers every submitted envelope
    /// unchecked. Kept out of `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub skip_admission: bool,
    /// Test hook: the next this many stores of a verified freeze fail, as a transient store
    /// error would. Kept out of `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub freeze_store_failures: Arc<std::sync::atomic::AtomicU32>,
    /// Test hook: every explorer query holds its connection this long first, so a test can fill
    /// the explorer's admission. Kept out of `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub explorer_query_delay: Option<Duration>,
    /// Test hook: runs inside each `incremental_vacuum` step, holding the writer, with its page
    /// limit. Kept out of `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub slow_vacuum_step: Option<Arc<dyn Fn(i64) + Send + Sync>>,
    /// Test hook: the same inside each purge step of ciphertext rows, with its row limit.
    #[cfg(feature = "test-hooks")]
    pub slow_cts_step: Option<Arc<dyn Fn(i64) + Send + Sync>>,
    /// Test hook: an election worker waits this long before it stores a complaint, as it does
    /// on a contended writer, reading no command meanwhile. Kept out of `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub complaint_store_delay: Option<Duration>,
}

impl fmt::Debug for HubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("HubConfig");
        d.field("listen", &self.listen)
            .field("data_dir", &self.data_dir)
            .field("wardens", &self.wardens)
            .field("max_batch", &self.max_batch)
            .field("admission_wait", &self.admission_wait)
            .field("max_queued_ballots", &self.max_queued_ballots)
            .field("max_queued_bytes", &self.max_queued_bytes)
            .field("max_queue_bytes_total", &self.max_queue_bytes_total)
            .field("max_queued_per_voter", &self.max_queued_per_voter)
            .field("body_check_rate", &self.body_check_rate)
            .field("body_check_period", &self.body_check_period)
            .field("voter_burst", &self.voter_burst)
            .field("voter_refill", &self.voter_refill)
            .field("batch_linger", &self.batch_linger)
            .field("batch_fill", &self.batch_fill)
            .field("batch_interval", &self.batch_interval)
            .field("close_drain", &self.close_drain)
            .field("timeouts", &self.timeouts)
            .field("body_budget", &self.body_budget)
            .field("body_read_timeout", &self.body_read_timeout)
            .field("refusal_drains", &self.refusal_drains)
            .field("heavy_write_timeout", &self.heavy_write_timeout)
            .field("heavy_write_rate", &self.heavy_write_rate)
            .field("member_answer_bytes", &self.member_answer_bytes)
            .field("heavy_reads", &self.heavy_reads)
            .field("max_log_bytes", &self.max_log_bytes)
            .field("log_page_bytes", &self.log_page_bytes)
            .field("cors_origins", &self.cors_origins)
            .field("cors_write_origins", &self.cors_write_origins)
            .field("explorer_work_budget", &self.explorer_work_budget)
            .field("transfer_budget", &self.transfer_budget)
            .field("max_quarantine", &self.max_quarantine)
            .field("max_parked", &self.max_parked)
            .field("max_held_bytes", &self.max_held_bytes)
            .field("max_held_per_warden", &self.max_held_per_warden)
            .field("max_unproven_nacks", &self.max_unproven_nacks)
            .field("silent_batches", &self.silent_batches)
            .field("close_guard", &self.close_guard)
            .field("close_guard_floor", &self.close_guard_floor)
            .field("max_rejected_per_voter", &self.max_rejected_per_voter)
            .field("organizers", &self.organizers)
            .field("allow_any_organizer", &self.allow_any_organizer)
            .field(
                "max_live_elections_per_organizer",
                &self.max_live_elections_per_organizer,
            )
            .field("max_live_elections", &self.max_live_elections)
            .field("validator", &"<validator>")
            .field("complaint_verifier", &"<complaint verifier>")
            .field("ready_wait", &self.ready_wait)
            .field("body_reads", &self.body_reads)
            .field("body_read_rate", &self.body_read_rate)
            .field("body_read_rate_idle", &self.body_read_rate_idle);
        #[cfg(feature = "test-hooks")]
        d.field("hooks", &self.hooks)
            .field("bodies_override", &self.bodies_override.is_some())
            .field("recovery_delay", &self.recovery_delay)
            .field("migration_delay", &self.migration_delay)
            .field("hold_purge", &self.hold_purge)
            .field("alter_offered_ct", &self.alter_offered_ct)
            .field("alter_offered_cd", &self.alter_offered_cd)
            .field("tamper_catch_up_cts", &self.tamper_catch_up_cts)
            .field("freeze_attack", &self.freeze_attack)
            .field("replay_logged", &self.replay_logged)
            .field("skip_admission", &self.skip_admission)
            .field("freeze_store_failures", &self.freeze_store_failures)
            .field("explorer_query_delay", &self.explorer_query_delay)
            .field("slow_vacuum_step", &self.slow_vacuum_step.is_some())
            .field("slow_cts_step", &self.slow_cts_step.is_some())
            .field("complaint_store_delay", &self.complaint_store_delay);
        d.finish()
    }
}

impl HubConfig {
    pub fn with_defaults(
        listen: SocketAddr,
        data_dir: PathBuf,
        wardens: Vec<RegisteredWarden>,
        validator: Arc<dyn PolicyValidator>,
        complaint_verifier: Arc<dyn ComplaintVerifier>,
    ) -> Self {
        HubConfig {
            listen,
            data_dir,
            wardens,
            max_batch: DEFAULT_MAX_BATCH,
            admission_wait: DEFAULT_ADMISSION_WAIT,
            max_queued_ballots: 1_000_000,
            max_queued_bytes: 64 << 30,
            max_queue_bytes_total: None,
            max_queued_per_voter: 2,
            body_check_rate: 64 << 20,
            body_check_period: Duration::from_secs(24 * 3600),
            voter_burst: 10,
            voter_refill: Duration::from_secs(60),
            batch_linger: Duration::from_millis(250),
            batch_fill: None,
            batch_interval: DEFAULT_BATCH_INTERVAL,
            close_drain: Duration::from_secs(45),
            timeouts: HubTimeouts::default(),
            body_budget: DEFAULT_BODY_BUDGET,
            body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
            refusal_drains: 8,
            heavy_write_timeout: Duration::from_secs(10),
            heavy_write_rate: 1 << 20,
            member_answer_bytes: DEFAULT_MEMBER_ANSWER_BYTES,
            heavy_reads: DEFAULT_HEAVY_READS,
            max_log_bytes: wardens_protocol::wire::MAX_LOG_BYTES,
            log_page_bytes: wardens_protocol::wire::MAX_BODY_BYTES,
            cors_origins: Vec::new(),
            cors_write_origins: Vec::new(),
            explorer_work_budget: crate::explorer::DEFAULT_WORK_BUDGET,
            transfer_budget: DEFAULT_TRANSFER_BUDGET,
            max_quarantine: 10_000,
            max_parked: 1_000,
            max_held_bytes: 4 << 30,
            max_held_per_warden: 1_000,
            max_unproven_nacks: 8,
            silent_batches: 3,
            close_guard: Duration::from_secs(300),
            close_guard_floor: 20,
            max_rejected_per_voter: 3,
            organizers: None,
            allow_any_organizer: false,
            max_live_elections_per_organizer: DEFAULT_MAX_LIVE_ELECTIONS_PER_ORGANIZER,
            max_live_elections: DEFAULT_MAX_LIVE_ELECTIONS,
            validator,
            complaint_verifier,
            group_amend_lead: Duration::from_secs(wardens_protocol::group::AMEND_LEAD),
            group_loopback_http: false,
            ready_wait: DEFAULT_READY_WAIT,
            body_reads: DEFAULT_BODY_READS,
            body_read_rate: DEFAULT_BODY_READ_RATE,
            body_read_rate_idle: None,
            #[cfg(feature = "test-hooks")]
            hooks: crate::hooks::HubHooks::default(),
            #[cfg(feature = "test-hooks")]
            bodies_override: None,
            #[cfg(feature = "test-hooks")]
            recovery_delay: None,
            #[cfg(feature = "test-hooks")]
            migration_delay: None,
            #[cfg(feature = "test-hooks")]
            hold_purge: false,
            #[cfg(feature = "test-hooks")]
            alter_offered_ct: false,
            #[cfg(feature = "test-hooks")]
            alter_offered_cd: false,
            #[cfg(feature = "test-hooks")]
            tamper_catch_up_cts: None,
            #[cfg(feature = "test-hooks")]
            freeze_attack: None,
            #[cfg(feature = "test-hooks")]
            replay_logged: false,
            #[cfg(feature = "test-hooks")]
            skip_admission: false,
            #[cfg(feature = "test-hooks")]
            freeze_store_failures: Default::default(),
            #[cfg(feature = "test-hooks")]
            explorer_query_delay: None,
            #[cfg(feature = "test-hooks")]
            slow_vacuum_step: None,
            #[cfg(feature = "test-hooks")]
            slow_cts_step: None,
            #[cfg(feature = "test-hooks")]
            complaint_store_delay: None,
        }
    }

    /// The sqlite file inside `data_dir`.
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("hub.db")
    }

    /// Envelopes that form a batch at once: `batch_fill`, at most `max_batch`.
    pub fn fill(&self) -> u32 {
        self.batch_fill
            .unwrap_or(self.max_batch)
            .clamp(1, self.max_batch.max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A complaint verifier for a config no test runs.
    struct NoComplaints;

    impl ComplaintVerifier for NoComplaints {
        fn verify(
            &self,
            _: &wardens_protocol::params::ElectionParams,
            _: u8,
            _: &[u8],
            _: &wardens_crypto::Ciphertext,
            _: &wardens_crypto::Digest,
            _: &wardens_protocol::complaint::ComplaintClaim,
            _: &[u8],
        ) -> Result<(), wardens_protocol::complaint::ComplaintError> {
            Err(wardens_protocol::complaint::ComplaintError::Invalid(
                "unused".into(),
            ))
        }
    }

    #[test]
    fn defaults() {
        let t = HubTimeouts::default();
        assert_eq!(t.report_timeout, Duration::from_secs(30));
        assert_eq!(t.ack_timeout, Duration::from_secs(30));
        let c = HubConfig::with_defaults(
            "127.0.0.1:0".parse().unwrap(),
            PathBuf::from("unused"),
            Vec::new(),
            Arc::new(wardens_ballot::testing::DigestBoundProof::new()),
            Arc::new(NoComplaints),
        );
        assert_eq!(c.admission_wait, Duration::from_secs(5));
        assert_eq!(c.member_answer_bytes, 16 << 20);
        assert_eq!(
            (
                c.max_queued_ballots,
                c.max_queued_bytes,
                c.max_queue_bytes_total
            ),
            (1_000_000, 64 << 30, None)
        );
        assert_eq!(c.max_queued_per_voter, 2);
        assert_eq!(
            (c.batch_linger, c.fill(), c.close_drain),
            (Duration::from_millis(250), 1024, Duration::from_secs(45))
        );
        assert_eq!(c.max_batch, 1024);
        assert_eq!(c.batch_interval, Duration::from_secs(2));
        assert_eq!(
            (c.close_guard, c.close_guard_floor),
            (Duration::from_secs(300), 20)
        );
        assert_eq!(c.timeouts, t);
        assert_eq!(
            (c.organizers.as_ref(), c.allow_any_organizer),
            (None, false)
        );
        assert_eq!(
            (c.max_live_elections_per_organizer, c.max_live_elections),
            (16, 1_000)
        );
        assert_eq!((c.heavy_reads, c.cors_origins.len()), (4, 0));
        assert_eq!(
            (
                c.ready_wait,
                c.body_reads,
                c.body_read_rate,
                c.body_read_rate_idle
            ),
            (Duration::from_secs(2), 8, 16 << 20, None)
        );
    }

    #[test]
    fn organizer_lists_take_hex_keys_and_comments_only() {
        let mut rng = wardens_crypto::os_rng();
        let mut pk = || {
            wardens_crypto::UserSigningKey::generate(&mut rng)
                .public_key()
                .as_bytes()
                .to_vec()
        };
        let (a, b) = (pk(), pk());
        let hex = |k: &[u8]| k.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let text = format!("# organizers\n\n{}\n  {}  # second\n", hex(&a), hex(&b));
        assert_eq!(parse_organizer_list(&text).unwrap(), vec![a.clone(), b]);
        assert!(parse_organizer_list("# none\n").unwrap().is_empty());
        let short = hex(&a[1..]);
        assert!(parse_organizer_list(&short).unwrap_err().contains("line 1"));
        let mut not_hex = hex(&a);
        not_hex.replace_range(0..2, "zz");
        let e = parse_organizer_list(&format!("\n{not_hex}")).unwrap_err();
        assert!(e.contains("line 2") && e.contains("hex"), "{e}");
    }
}
