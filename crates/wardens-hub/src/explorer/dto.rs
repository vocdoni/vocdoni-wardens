//! The explorer's response types: an allow-listed projection of public data, built field by
//! field, never a stored blob. Ids and bytes are lowercase hex, protocol u64 values that are
//! not counts are decimal strings, signed times RFC 3339 UTC, keys camelCase.
use serde::Serialize;
use utoipa::ToSchema;
use wardens_protocol::params::{ElectionParams, Eligibility};
use wardens_protocol::state::{ElectionState, FailReason};

/// A 32-byte id or digest, lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[schema(
    pattern = "^[0-9a-f]{64}$",
    example = "3f1c9a0b5e2d4c6f8a7b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f"
)]
pub struct Hex32(pub String);

/// Bytes of any length, lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[schema(pattern = "^([0-9a-f]{2})*$", example = "0a1b2c")]
pub struct HexBytes(pub String);

/// A protocol u64 as a canonical decimal string (no sign, exponent or leading zero), exact
/// beyond 2^53.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[schema(pattern = "^(0|[1-9][0-9]*)$", example = "76861433640456465")]
pub struct Decimal(pub String);

/// A signed time (unix seconds) as RFC 3339 UTC, second precision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[schema(format = DateTime, example = "2026-12-16T10:00:00Z")]
pub struct Time(pub String);

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(2 * bytes.len());
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

impl Hex32 {
    pub fn of(b: &[u8; 32]) -> Hex32 {
        Hex32(hex(b))
    }
}

impl HexBytes {
    pub fn of(b: &[u8]) -> HexBytes {
        HexBytes(hex(b))
    }
}

impl Decimal {
    pub fn of(v: u64) -> Decimal {
        Decimal(v.to_string())
    }
}

impl Time {
    /// `secs` as `YYYY-MM-DDTHH:MM:SSZ` (proleptic Gregorian, H. Hinnant's civil_from_days).
    pub fn of(secs: u64) -> Time {
        let (days, rem) = (secs / 86_400, secs % 86_400);
        let z = i128::from(days) + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i128::from(month <= 2);
        Time(format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            rem / 3_600,
            rem % 3_600 / 60,
            rem % 60
        ))
    }
}

/// vocdoni-node's pagination: pages are 0-based, `lastPage` is 0 for an empty list.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Pagination {
    #[schema(minimum = 0, example = 42)]
    pub total_items: u64,
    #[schema(minimum = 0, example = 0, required = true)]
    pub previous_page: Option<u64>,
    #[schema(minimum = 0, example = 1)]
    pub current_page: u64,
    #[schema(minimum = 0, example = 2, required = true)]
    pub next_page: Option<u64>,
    #[schema(minimum = 0, example = 2)]
    pub last_page: u64,
}

/// An election's state; `failed` is any failure (see `failure`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StateName {
    KeyCeremony,
    Ready,
    Closing,
    Tallying,
    Finished,
    Failed,
}

impl StateName {
    pub fn of(s: ElectionState) -> StateName {
        match s {
            ElectionState::KeyCeremony => StateName::KeyCeremony,
            ElectionState::Ready => StateName::Ready,
            ElectionState::Closing => StateName::Closing,
            ElectionState::Tallying => StateName::Tallying,
            ElectionState::Finished => StateName::Finished,
            ElectionState::Failed(_) => StateName::Failed,
        }
    }

    /// The stored `state` values this name covers.
    pub fn db_states(self) -> &'static [&'static str] {
        match self {
            StateName::KeyCeremony => &["key_ceremony"],
            StateName::Ready => &["ready"],
            StateName::Closing => &["closing"],
            StateName::Tallying => &["tallying"],
            StateName::Finished => &["finished"],
            StateName::Failed => &[
                "failed_ceremony_timeout",
                "failed_tally_timeout",
                "failed_inconsistent",
            ],
        }
    }

    pub fn parse(s: &str) -> Option<StateName> {
        Some(match s {
            "key_ceremony" => StateName::KeyCeremony,
            "ready" => StateName::Ready,
            "closing" => StateName::Closing,
            "tallying" => StateName::Tallying,
            "finished" => StateName::Finished,
            "failed" => StateName::Failed,
            _ => return None,
        })
    }
}

/// Why a failed election failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    CeremonyTimeout,
    TallyTimeout,
    Inconsistent,
}

impl Failure {
    pub fn of(s: ElectionState) -> Option<Failure> {
        match s {
            ElectionState::Failed(FailReason::CeremonyTimeout) => Some(Failure::CeremonyTimeout),
            ElectionState::Failed(FailReason::TallyTimeout) => Some(Failure::TallyTimeout),
            ElectionState::Failed(FailReason::Inconsistent) => Some(Failure::Inconsistent),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EligibilityKind {
    Census,
    Csp,
}

/// Elections per state.
#[derive(Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StateCounts {
    pub key_ceremony: u64,
    pub ready: u64,
    pub closing: u64,
    pub tallying: u64,
    pub finished: u64,
    pub failed: u64,
}

impl StateCounts {
    pub fn add(&mut self, s: StateName, n: u64) {
        let slot = match s {
            StateName::KeyCeremony => &mut self.key_ceremony,
            StateName::Ready => &mut self.ready,
            StateName::Closing => &mut self.closing,
            StateName::Tallying => &mut self.tallying,
            StateName::Finished => &mut self.finished,
            StateName::Failed => &mut self.failed,
        };
        *slot += n;
    }
}

/// `GET /info`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Info {
    /// The hub-warden session protocol version.
    #[schema(example = 12)]
    pub protocol_version: u16,
    /// The ballot envelope format version.
    #[schema(example = 2)]
    pub envelope_version: u8,
    #[schema(example = 18)]
    pub hub_schema_version: u32,
    /// Registered wardens.
    pub wardens: u32,
    /// Registered wardens with an open session now.
    pub wardens_connected: u32,
    pub elections: StateCounts,
}

/// One election of the list.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ElectionSummary {
    pub election_id: Hex32,
    pub state: StateName,
    pub start: Time,
    pub end: Time,
    #[schema(minimum = 1, maximum = 16)]
    pub nu: u8,
    #[schema(minimum = 1, maximum = 16)]
    pub theta: u8,
    #[schema(minimum = 1, maximum = 16)]
    pub quorum_q: u8,
    #[schema(minimum = 1, maximum = 64)]
    pub num_fields: u8,
    pub max_value: Decimal,
    pub eligibility: EligibilityKind,
    pub organizer_pk: HexBytes,
    /// Committed batches.
    pub batch_count: u64,
    /// Logged packages, superseded and excluded ones included (`SUM(k)` over the batches).
    pub ballot_count: u64,
    /// Distinct voters in the log.
    pub voter_count: u64,
    /// The stored description's title as this hub reads it, unchecked; `null` without a
    /// description or a plain title of at most 120 characters. Readers check the document
    /// (`GET /elections/{electionId}/metadata`) before trusting it.
    #[schema(required = true, max_length = 120)]
    pub title: Option<String>,
}

impl ElectionSummary {
    pub fn new(
        p: &ElectionParams,
        state: ElectionState,
        counts: [u64; 3],
        title: Option<String>,
    ) -> ElectionSummary {
        let [batch_count, ballot_count, voter_count] = counts;
        ElectionSummary {
            election_id: Hex32::of(&p.election_id),
            state: StateName::of(state),
            start: Time::of(p.start),
            end: Time::of(p.end),
            nu: p.nu,
            theta: p.theta,
            quorum_q: p.quorum_q,
            num_fields: p.num_fields,
            max_value: Decimal::of(p.max_value),
            eligibility: match p.eligibility {
                Eligibility::Census { .. } => EligibilityKind::Census,
                Eligibility::Csp { .. } => EligibilityKind::Csp,
            },
            organizer_pk: HexBytes::of(&p.organizer_pk),
            batch_count,
            ballot_count,
            voter_count,
            title,
        }
    }
}

/// `GET /elections`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ElectionsPage {
    pub elections: Vec<ElectionSummary>,
    pub pagination: Pagination,
}

/// A census election's eligibility.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CensusEligibility {
    pub root: Hex32,
    #[schema(minimum = 1, maximum = 1_000_000)]
    pub size: u32,
}

/// A CSP election's eligibility.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CspEligibility {
    pub csp_pk: HexBytes,
    pub max_voters: u32,
}

/// Who may vote.
#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EligibilityParams {
    Census(CensusEligibility),
    Csp(CspEligibility),
}

/// Every field of the organizer-signed `ElectionParams`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Params {
    pub version: u8,
    pub election_id: Hex32,
    pub organizer_nonce: Hex32,
    pub nu: u8,
    pub theta: u8,
    pub quorum_q: u8,
    pub num_fields: u8,
    pub max_value: Decimal,
    pub start: Time,
    pub end: Time,
    pub flags: u8,
    pub organizer_pk: HexBytes,
    pub eligibility: EligibilityParams,
    pub ballot_rules: Hex32,
    /// Warden ids; committee index `i` is entry `i - 1`.
    pub committee: Vec<Hex32>,
}

impl Params {
    pub fn of(p: &ElectionParams) -> Params {
        Params {
            version: p.version,
            election_id: Hex32::of(&p.election_id),
            organizer_nonce: Hex32::of(&p.organizer_nonce),
            nu: p.nu,
            theta: p.theta,
            quorum_q: p.quorum_q,
            num_fields: p.num_fields,
            max_value: Decimal::of(p.max_value),
            start: Time::of(p.start),
            end: Time::of(p.end),
            flags: p.flags,
            organizer_pk: HexBytes::of(&p.organizer_pk),
            eligibility: match &p.eligibility {
                Eligibility::Census { root, size } => {
                    EligibilityParams::Census(CensusEligibility {
                        root: Hex32::of(root),
                        size: *size,
                    })
                }
                Eligibility::Csp { csp_pk, max_voters } => EligibilityParams::Csp(CspEligibility {
                    csp_pk: HexBytes::of(csp_pk.as_bytes()),
                    max_voters: *max_voters,
                }),
            },
            ballot_rules: Hex32::of(&p.ballot_rules),
            committee: p.committee.iter().map(Hex32::of).collect(),
        }
    }
}

/// A committee member.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CommitteeMember {
    #[schema(minimum = 1, maximum = 16)]
    pub index: u8,
    pub warden_id: Hex32,
    /// The hub registry's name; empty for a warden no longer registered.
    pub display_name: String,
}

/// A step of an election's life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TimelineStepName {
    Created,
    Ready,
    Closing,
    Tallying,
    Finished,
    Failed,
}

/// When the hub saw a step, by its own clock; unsigned.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TimelineStep {
    pub step: TimelineStepName,
    /// Unix milliseconds.
    #[schema(minimum = 0, example = 1_797_000_000_000u64)]
    pub at: u64,
}

/// `GET /elections/{electionId}/activity`: logged packages per equal time bucket, by the cast
/// time each voter signed (revotes included).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Activity {
    /// The election's `start`, unix seconds.
    pub from: u64,
    /// `min(now, end + clock skew)`, unix seconds; `from` before the start.
    pub to: u64,
    /// Bucket `i` counts casts in `[from + i·bucketSeconds, from + (i+1)·bucketSeconds)`.
    #[schema(minimum = 1)]
    pub bucket_seconds: u64,
    pub counts: Vec<u64>,
}

/// `GET /elections/{electionId}`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ElectionDetail {
    #[serde(flatten)]
    pub summary: ElectionSummary,
    pub params: Params,
    /// The canonical params bytes the organizer signed.
    pub params_hex: HexBytes,
    #[schema(required = true)]
    pub failure: Option<Failure>,
    pub committee: Vec<CommitteeMember>,
    /// Set once the key ceremony completed.
    #[schema(required = true)]
    pub key_set_digest: Option<Hex32>,
    /// The log head (the genesis head before any batch); `null` before the key ceremony.
    #[schema(required = true)]
    pub log_head: Option<Hex32>,
    /// Set once the election is closed.
    #[schema(required = true)]
    pub manifest_head: Option<Hex32>,
    /// Packages held in quarantine now.
    pub quarantined_count: u64,
    /// Packages in the ingest queue now, offered ones included.
    pub queued_count: u64,
    /// Age of the oldest of them, in milliseconds; `null` when none is queued.
    #[schema(required = true)]
    pub oldest_queued_age_ms: Option<u64>,
    /// `null` before the exclusion set exists.
    #[schema(required = true)]
    pub excluded_count: Option<u64>,
    /// Stored complaints against logged packages.
    pub complaint_count: u64,
    /// The steps the hub recorded, in order; `ready` and the end are missing for changes made
    /// before this hub kept them.
    pub timeline: Vec<TimelineStep>,
    /// The election ended and its purge ran: refusals, the quarantine and the complaints not
    /// behind an exclusion are not kept, so their counts read 0 and a package the log does not
    /// hold reads `unknown` (SPEC.md "Retention").
    pub pruned: bool,
    /// The group the election's description claims; `null` for an election outside any group.
    #[schema(required = true)]
    pub group: Option<ElectionGroup>,
    /// The proof suite of the stored policy; `null` when the hub holds no readable policy.
    #[schema(required = true)]
    pub proof_suite: Option<ProofSuite>,
}

/// The proof suite an election's ballot and complaint proofs are made under.
#[derive(Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProofSuite {
    /// The suite's two bytes in hex.
    #[schema(example = "b6c6", pattern = "^[0-9a-f]{4}$")]
    pub suite: String,
    /// An earlier suite: its proofs are still verified, and no new election takes it.
    pub legacy: bool,
}

/// A registered warden; informational, never a trust anchor.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Warden {
    pub warden_id: Hex32,
    pub slh_pk: HexBytes,
    pub display_name: String,
    pub connected: bool,
    /// Committees this warden is on.
    pub election_count: u64,
    /// Start of the open session, unix ms; `null` when not connected.
    #[schema(required = true)]
    pub connected_since: Option<u64>,
    /// When the hub last recorded this warden, unix ms: now while connected, else the end of its
    /// last session, or its start if the hub stopped uncleanly; `null` if never.
    #[schema(required = true)]
    pub last_seen: Option<u64>,
}

/// `GET /wardens`.
#[derive(Debug, Serialize, ToSchema)]
pub struct WardensPage {
    pub wardens: Vec<Warden>,
    pub pagination: Pagination,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HitKind {
    Election,
    Ballot,
}

/// A search hit: an election, or a package known to this election (logged, quarantined or
/// rejected).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SearchHit {
    #[serde(rename = "type")]
    pub kind: HitKind,
    pub election_id: Hex32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkg_digest: Option<Hex32>,
}

/// `GET /search`.
#[derive(Debug, Serialize, ToSchema)]
pub struct SearchResult {
    pub hits: Vec<SearchHit>,
}

/// A log entry.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Batch {
    pub batch_no: u32,
    pub prev_head: Hex32,
    /// `D_b`, the batch digest the custody acks sign.
    pub d_b: Hex32,
    /// Packages in the batch.
    #[schema(minimum = 1, maximum = 4096)]
    pub k: u32,
    pub log_head: Hex32,
    /// Acks in the custody certificate.
    #[schema(minimum = 1, maximum = 16)]
    pub signer_count: u32,
}

/// `GET /elections/{electionId}/batches`.
#[derive(Debug, Serialize, ToSchema)]
pub struct BatchesPage {
    pub batches: Vec<Batch>,
    pub pagination: Pagination,
}

/// `GET /elections/{electionId}/batches/{batchNo}`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BatchDetail {
    #[serde(flatten)]
    pub batch: Batch,
    /// Committee indices of the certificate's acks, in its order.
    pub signer_indices: Vec<u8>,
}

/// A logged package of a batch. The flags are the hub's current view, not a verification.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BatchBallot {
    pub position: u32,
    pub pkg_digest: Hex32,
    pub voter_id: Hex32,
    /// The voter-signed cast time.
    pub cast_at: Time,
    /// Length of the stored public package (no proof, no delivery ciphertext).
    pub size_bytes: u64,
    /// Another logged package of this voter ranks higher by `(castAt, batchNo, position)`.
    pub superseded: bool,
    /// In the exclusion set; `null` before it exists.
    #[schema(required = true)]
    pub excluded: Option<bool>,
    /// In the counted set (final for its voter, not excluded); `null` before `finished`.
    #[schema(required = true)]
    pub counted: Option<bool>,
}

/// `GET /elections/{electionId}/batches/{batchNo}/ballots`.
#[derive(Debug, Serialize, ToSchema)]
pub struct BallotsPage {
    pub ballots: Vec<BatchBallot>,
    pub pagination: Pagination,
}

/// A logged package, with its public header and the per-warden ciphertext digests.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoggedBallot {
    pub batch_no: u32,
    pub position: u32,
    pub voter_id: Hex32,
    pub cast_at: Time,
    pub size_bytes: u64,
    /// The package format version.
    pub version: u8,
    pub nonce: Hex32,
    /// The eligibility weight the voter signed.
    pub weight: Decimal,
    /// `cd_i = H("kem-ct", ct_i)` of committee index `i`, entry `i - 1`.
    pub cds: Vec<Hex32>,
    pub superseded: bool,
    #[schema(required = true)]
    pub excluded: Option<bool>,
    #[schema(required = true)]
    pub counted: Option<bool>,
}

/// A held package rejected for good by a warden's valid complaint (the proof is not served).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RejectedBallot {
    #[schema(minimum = 1, maximum = 16)]
    pub rejected_by: u8,
    /// `H("complaint-proof", proof)` of the rejecting complaint.
    #[schema(required = true)]
    pub complaint_proof_digest: Option<Hex32>,
}

/// A package in the election's ingest queue, not logged yet.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QueuedBallot {
    /// At most this many packages of the election are queued before it.
    pub position: u64,
    /// When the hub queued it.
    pub since: Time,
}

/// A package taken out of the ingest queue without being logged.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RefusedBallot {
    /// The `AdmissionError` name, `ElectionClosed` or `CustodyRefused` say.
    #[schema(example = "ElectionClosed")]
    pub reason: String,
    pub at: Time,
}

/// `GET /elections/{electionId}/ballots/{pkgDigest}`: what became of a receipt, as the hub
/// reports it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BallotStatus {
    Logged(LoggedBallot),
    /// Held in quarantine; nothing more is served.
    Quarantined,
    Rejected(RejectedBallot),
    Queued(QueuedBallot),
    Refused(RefusedBallot),
    /// Not a package this election logged, holds, rejected, queues or refused.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConsistencyName {
    /// More than theta partials, all on one polynomial.
    Consistent,
    /// Exactly theta partials: nothing to cross-check them against.
    NoCrossCheck,
}

/// A warden's partial result.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Partial {
    #[schema(minimum = 1, maximum = 16)]
    pub index: u8,
    /// Its share of each field's sum.
    pub sums: Vec<Decimal>,
    pub counted_set_digest: Hex32,
}

/// A warden's signed abstention.
#[derive(Debug, Serialize, ToSchema)]
pub struct AbstainEntry {
    #[schema(minimum = 1, maximum = 16)]
    pub index: u8,
}

/// The election's freeze: the exclusion set and counted set a quorum of wardens certified.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FreezeView {
    pub counted_set_digest: Hex32,
    pub sums_digest: Hex32,
    /// Committee indices of the frozen Ready messages.
    pub ready_indices: Vec<u8>,
    /// Committee indices whose freeze acks are stored.
    pub ack_indices: Vec<u8>,
    /// The freeze certificate is complete.
    pub certified: bool,
    /// Root of the counted bodies' proofs tree; `null` for a freeze made before protocol 14.
    #[schema(required = true)]
    pub proofs_root: Option<Hex32>,
}

/// `GET /elections/{electionId}/result`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResultView {
    pub state: StateName,
    #[schema(required = true)]
    pub failure: Option<Failure>,
    /// Per field, once `finished`.
    #[schema(required = true)]
    pub tally: Option<Vec<Decimal>>,
    #[schema(required = true)]
    pub consistency: Option<ConsistencyName>,
    pub partials: Vec<Partial>,
    pub abstains: Vec<AbstainEntry>,
    /// `null` before the exclusion set exists.
    #[schema(required = true)]
    pub excluded_count: Option<u64>,
    /// Ballots counted: distinct voters minus those whose final package is excluded; `null`
    /// before the exclusion set exists.
    #[schema(required = true)]
    pub counted_count: Option<u64>,
    #[schema(required = true)]
    pub exclusion_digest: Option<Hex32>,
    /// Verified elections, once frozen.
    #[schema(required = true)]
    pub freeze: Option<FreezeView>,
}

/// An excluded package.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Exclusion {
    pub pkg_digest: Hex32,
}

/// `GET /elections/{electionId}/exclusions`: empty before the exclusion set exists.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExclusionsPage {
    pub exclusions: Vec<Exclusion>,
    pub pagination: Pagination,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ComplaintKind {
    /// Blob tag 0x03: a proven decapsulation whose seed does not open the commitment.
    Seed,
    /// Blob tag 0x04: a proven malformed ciphertext.
    Malformed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ComplaintPackageStatus {
    Logged,
    Excluded,
}

/// A stored complaint against a logged package (the proof is not served).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Complaint {
    #[schema(minimum = 1, maximum = 16)]
    pub index: u8,
    pub pkg_digest: Hex32,
    /// `H("complaint-proof", proof)`.
    pub proof_digest: Hex32,
    pub kind: ComplaintKind,
    pub package_status: ComplaintPackageStatus,
}

/// `GET /elections/{electionId}/complaints`: complaints of quarantine-only packages are not
/// listed.
#[derive(Debug, Serialize, ToSchema)]
pub struct ComplaintsPage {
    pub complaints: Vec<Complaint>,
    pub pagination: Pagination,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_rfc3339_utc() {
        for (secs, want) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_700_000_000, "2023-11-14T22:13:20Z"),
            (4_107_542_399, "2100-02-28T23:59:59Z"),
            (253_402_300_799, "9999-12-31T23:59:59Z"),
        ] {
            assert_eq!(Time::of(secs).0, want, "{secs}");
        }
    }

    #[test]
    fn values_beyond_2_pow_53_stay_exact() {
        let v = 76_861_433_640_456_465u64;
        assert_eq!(
            serde_json::to_string(&Decimal::of(v)).unwrap(),
            "\"76861433640456465\""
        );
        assert_eq!(Decimal::of(u64::MAX).0, "18446744073709551615");
        assert_eq!(hex(&[0, 0xab, 0xff]), "00abff");
    }
}

/// The group an election's stored shard (v4) description claims (SPEC.md "Election groups").
/// `manifestDigest` is set once this hub checked and stored a manifest (or an amendment) that
/// lists the election; readers still compare it with the digest they pinned.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ElectionGroup {
    pub group_id: Hex32,
    pub shard: u16,
    pub shards: u16,
    /// 0 for the original election, `k` for the k-th rerun.
    pub attempt: u16,
    #[schema(required = true)]
    pub manifest_digest: Option<Hex32>,
    /// A checked manifest is stored here: the shard takes ballots from its `start`.
    pub published: bool,
}

/// How a group's voters are split.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupRule {
    Hash,
    District,
}

/// One shard of a manifest; `state` is set when this hub holds the election.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GroupShard {
    pub index: u16,
    pub election_id: Hex32,
    pub census_root: Hex32,
    pub census_size: u32,
    pub params_digest: Hex32,
    pub urls: Vec<String>,
    #[schema(required = true)]
    pub state: Option<StateName>,
}

/// A manifest this hub holds, as signed; hub-reported until a reader checks the signature and
/// pins the digest.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GroupManifestView {
    pub manifest_digest: Hex32,
    pub start: Time,
    pub end: Time,
    pub rule: GroupRule,
    pub roll_size: u64,
    pub shards: Vec<GroupShard>,
    /// The manifest's canonical bytes and the organizer's signature over them.
    pub manifest_hex: HexBytes,
    pub signature_hex: HexBytes,
}

/// Why a shard was rerun, as the organizer stated it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AmendCauseName {
    Failed,
    NoManifest,
    ClosedEarly,
    Unavailable,
}

/// A rerun amendment this hub holds.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GroupAmendView {
    pub manifest_digest: Hex32,
    pub index: u16,
    pub attempt: u16,
    pub prev_election_id: Hex32,
    pub cause: AmendCauseName,
    pub election_id: Hex32,
    pub urls: Vec<String>,
    pub amend_hex: HexBytes,
    pub signature_hex: HexBytes,
}

/// `GET /explorer/v1/groups/{groupId}`: every manifest and amendment this hub holds for a group.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GroupView {
    pub group_id: Hex32,
    pub manifests: Vec<GroupManifestView>,
    pub amendments: Vec<GroupAmendView>,
}
