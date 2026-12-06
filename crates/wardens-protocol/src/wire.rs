//! Wire types (D9), pinned here so hub, node and SDK can be built in parallel.
//!
//! HTTP bodies and WebSocket binary frames are postcard 1.x. Digests never depend on the wire
//! format: every signature and hash is over the D3 canonical bytes.
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::batch::{CustodyAck, CustodyCertificate, CustodyNack, LogEntryInfo};
use crate::ceremony::{ElectionKeySet, FlagKeyAck, WardenElectionKey};
use crate::complaint::{Ready, ReadyProgress};
use crate::error::DecodeError;
use crate::freeze::{FreezeAck, FreezeCertificate, FreezeRequest};
use crate::package::BallotEnvelope;
use crate::params::ElectionParams;
use crate::state::{ElectionState, FailReason};
use crate::tally::{
    Abstain, ElectionResult, ExclusionReport, ExclusionSet, FinalManifest, PartialResult,
};
use crate::{Digest, ElectionId, VoterId, WardenId};

/// Version of the hub-warden session protocol, exchanged in the handshake; a mismatch is refused
/// at connect with `ErrorCode::ProtocolVersion` instead of failing mid-election.
pub const PROTOCOL_VERSION: u16 = 3;
/// Maximum HTTP request body, and default limit of a client's HTTP response (64 MiB).
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Data bytes of one [`Chunk`]. Hub and wardens send any larger message in chunks (README
/// "Limits"), so no WebSocket message exceeds [`MAX_WS_MESSAGE_BYTES`].
pub const CHUNK_BYTES: usize = 8 * 1024 * 1024;
/// Largest WebSocket message and frame either side accepts: one chunk with its framing.
pub const MAX_WS_MESSAGE_BYTES: usize = CHUNK_BYTES + 64 * 1024;
/// Largest message sent in chunks (its encoding). Below sqlite's default 1e9-byte blob limit, so
/// a stored message fits one row.
pub const MAX_TRANSFER_BYTES: usize = 768 * 1024 * 1024;
pub const DEFAULT_MAX_BATCH: u32 = 512;
/// Hard upper bound on the packages of one batch (`K`), whatever a hub's configured
/// `max_batch`: a warden refuses a `CustodyOffer` with more before storing anything.
pub const MAX_BATCH_PACKAGES: u32 = 4096;
/// Largest validity proof a verified election admits (the STARK wire's `MAX_PROOF_BYTES`).
pub const MAX_PROOF_BYTES: usize = 8 * 1024 * 1024;
/// Cap on [`verified_batch_bytes`] of one verified batch. Its custody offer and its catch-up
/// `BatchResponse` (plus a certificate of at most 16 acks) stay far below the 64 MiB body and
/// 65 MiB WebSocket limits.
pub const MAX_VERIFIED_BATCH_BYTES: usize = 48 * 1024 * 1024;
/// Largest tally proof. A proven partial (proof, sums, signature) stays under
/// [`MAX_TRANSFER_BYTES`]; clients read `GET /tally-proofs/{index}` up to this size.
pub const MAX_TALLY_PROOF_BYTES: usize = 512 * 1024 * 1024;
/// Largest complaint proof (as the ballot proof cap).
pub const MAX_COMPLAINT_PROOF_BYTES: usize = 8 * 1024 * 1024;
/// Batches queued per election, admission in progress included, before a submission waits.
pub const DEFAULT_MAX_QUEUED_BATCHES: usize = 16;
/// `Retry-After` (seconds) the hub sends with every retryable 503 but `Busy`.
pub const RETRY_AFTER_SECS: u64 = 1;
/// Range of the random `Retry-After` (seconds) sent with `Busy`, so that refused sequencers
/// do not all retry at the same moment.
pub const BUSY_RETRY_AFTER_SECS: std::ops::RangeInclusive<u64> = 1..=3;
pub const CONTENT_TYPE: &str = "application/octet-stream";

/// Route templates (axum 0.8 `{param}` syntax) and client path builders.
pub mod routes {
    use super::hex32;
    use crate::ElectionId;

    pub const HEALTH: &str = "/v1/health";
    pub const ELECTIONS: &str = "/v1/elections";
    pub const ELECTION: &str = "/v1/elections/{id}";
    pub const CENSUS: &str = "/v1/elections/{id}/census";
    pub const BATCHES: &str = "/v1/elections/{id}/batches";
    pub const BATCH: &str = "/v1/elections/{id}/batches/{n}";
    pub const BATCH_PACKAGES: &str = "/v1/elections/{id}/batches/{n}/packages";
    pub const CLOSE: &str = "/v1/elections/{id}/close";
    pub const LOG: &str = "/v1/elections/{id}/log";
    pub const MANIFEST: &str = "/v1/elections/{id}/manifest";
    pub const EXCLUSIONS: &str = "/v1/elections/{id}/exclusions";
    pub const RESULT: &str = "/v1/elections/{id}/result";
    pub const FREEZE: &str = "/v1/elections/{id}/freeze";
    pub const TALLY_PROOF: &str = "/v1/elections/{id}/tally-proofs/{index}";
    pub const COMPLAINT: &str = "/v1/elections/{id}/complaints/{index}/{digest}";
    pub const READY: &str = "/v1/elections/{id}/readys/{index}";
    pub const READY_STATUS: &str = "/v1/elections/{id}/readys/{index}/status";
    pub const PACKAGE: &str = "/v1/elections/{id}/packages/{digest}";
    pub const ZERO_PACKAGES: &str = "/v1/elections/{id}/zero-packages";
    pub const SELECTION: &str = "/v1/elections/{id}/selection";
    pub const EXTEND: &str = "/v1/elections/{id}/extend";
    pub const WARDENS: &str = "/v1/wardens";
    pub const SESSION: &str = "/v1/wardens/session";

    pub fn election(id: &ElectionId) -> String {
        format!("/v1/elections/{}", hex32(id))
    }
    pub fn census(id: &ElectionId) -> String {
        format!("{}/census", election(id))
    }
    pub fn batches(id: &ElectionId) -> String {
        format!("{}/batches", election(id))
    }
    pub fn batch(id: &ElectionId, n: u32) -> String {
        format!("{}/batches/{n}", election(id))
    }
    pub fn batch_packages(id: &ElectionId, n: u32) -> String {
        format!("{}/batches/{n}/packages", election(id))
    }
    pub fn close(id: &ElectionId) -> String {
        format!("{}/close", election(id))
    }
    pub fn log(id: &ElectionId) -> String {
        format!("{}/log", election(id))
    }
    pub fn manifest(id: &ElectionId) -> String {
        format!("{}/manifest", election(id))
    }
    pub fn exclusions(id: &ElectionId) -> String {
        format!("{}/exclusions", election(id))
    }
    pub fn result(id: &ElectionId) -> String {
        format!("{}/result", election(id))
    }
    pub fn freeze(id: &ElectionId) -> String {
        format!("{}/freeze", election(id))
    }
    pub fn tally_proof(id: &ElectionId, index: u8) -> String {
        format!("{}/tally-proofs/{index}", election(id))
    }
    pub fn complaint(id: &ElectionId, index: u8, digest: &[u8; 32]) -> String {
        format!("{}/complaints/{index}/{}", election(id), hex32(digest))
    }
    pub fn ready(id: &ElectionId, index: u8) -> String {
        format!("{}/readys/{index}", election(id))
    }
    pub fn ready_status(id: &ElectionId, index: u8) -> String {
        format!("{}/readys/{index}/status", election(id))
    }
    pub fn zero_packages(id: &ElectionId) -> String {
        format!("{}/zero-packages", election(id))
    }
    pub fn selection(id: &ElectionId) -> String {
        format!("{}/selection", election(id))
    }
    pub fn package(id: &ElectionId, digest: &[u8; 32]) -> String {
        format!("{}/packages/{}", election(id), hex32(digest))
    }
    pub fn extend(id: &ElectionId) -> String {
        format!("{}/extend", election(id))
    }
}

/// Lowercase hex of a 32-byte id (path segments, file names).
pub fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Strict inverse of [`hex32`] (64 lowercase or uppercase hex digits).
pub fn parse_hex32(s: &str) -> Result<[u8; 32], DecodeError> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(DecodeError::InvalidValue("hex id"));
    }
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (o, pair) in out.iter_mut().zip(pairs) {
        let s = core::str::from_utf8(pair).map_err(|_| DecodeError::InvalidValue("hex id"))?;
        *o = u8::from_str_radix(s, 16).map_err(|_| DecodeError::InvalidValue("hex id"))?;
    }
    Ok(out)
}

/// postcard encode.
pub fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, DecodeError> {
    postcard::to_allocvec(v).map_err(|e| DecodeError::Postcard(e.to_string()))
}

/// Strict postcard decode: trailing bytes are an error. Never panics; serde caps
/// pre-allocation and postcard checks byte lengths against the remaining input.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, DecodeError> {
    let (v, rest) =
        postcard::take_from_bytes::<T>(bytes).map_err(|e| DecodeError::Postcard(e.to_string()))?;
    if rest.is_empty() {
        Ok(v)
    } else {
        Err(DecodeError::TrailingBytes)
    }
}

/// Bytes of a custody offer besides its packages and proofs (ids, digests, lengths), rounded up.
pub const BATCH_FRAMING_BYTES: usize = 1024;

/// Upper bound of one package and its proof in an encoded offer: two varint lengths included.
pub fn batch_item_bytes(package_len: usize, proof_len: usize) -> usize {
    package_len.saturating_add(proof_len).saturating_add(20)
}

/// Upper bound of the encoded size of a custody offer with these `(package, proof)` lengths.
pub fn verified_batch_bytes(items: impl IntoIterator<Item = (usize, usize)>) -> usize {
    items
        .into_iter()
        .fold(BATCH_FRAMING_BYTES, |acc, (pkg, proof)| {
            acc.saturating_add(batch_item_bytes(pkg, proof))
        })
}

/// Reads the envelope count of an encoded [`SubmitBatch`] without decoding any envelope
/// (AC-E20: `K > max_batch` is rejected before any package is parsed).
pub fn peek_envelope_count(body: &[u8]) -> Result<u64, DecodeError> {
    let rest = body.get(32..).ok_or(DecodeError::Truncated)?;
    let mut value: u64 = 0;
    for (i, b) in rest.iter().take(10).enumerate() {
        let chunk = u64::from(b & 0x7f);
        let shift = 7 * u32::try_from(i).map_err(|_| DecodeError::InvalidValue("varint"))?;
        value |= chunk
            .checked_shl(shift)
            .ok_or(DecodeError::InvalidValue("varint"))?;
        if b & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(DecodeError::InvalidValue("varint"))
}

// ---------------------------------------------------------------- errors

/// Error codes shared by HTTP responses and WebSocket `Error` frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    BadRequest,
    BodyTooLarge,
    BatchTooLarge,
    EmptyBatch,
    NotFound,
    InvalidParams,
    BadSignature,
    ElectionExists,
    CensusMismatch,
    CommitteeNotConnected,
    InvalidState,
    NotOpen,
    BatchRejected,
    Busy,
    InsufficientCustody,
    Conflict,
    ConflictingTallyInput,
    Unauthorized,
    Internal,
    /// The hub is shutting down; the request may succeed once it is back.
    /// Last so the postcard index of every older code is unchanged.
    Unavailable,
    /// The other side speaks another session protocol version (handshake).
    ProtocolVersion,
}

impl ErrorCode {
    pub fn http_status(self) -> u16 {
        match self {
            ErrorCode::BadRequest
            | ErrorCode::EmptyBatch
            | ErrorCode::InvalidParams
            | ErrorCode::BadSignature
            | ErrorCode::CensusMismatch
            | ErrorCode::ProtocolVersion => 400,
            ErrorCode::Unauthorized => 401,
            ErrorCode::NotFound => 404,
            ErrorCode::ElectionExists
            | ErrorCode::CommitteeNotConnected
            | ErrorCode::InvalidState
            | ErrorCode::NotOpen
            | ErrorCode::Conflict
            | ErrorCode::ConflictingTallyInput => 409,
            ErrorCode::BodyTooLarge | ErrorCode::BatchTooLarge => 413,
            ErrorCode::BatchRejected => 422,
            ErrorCode::Busy | ErrorCode::InsufficientCustody | ErrorCode::Unavailable => 503,
            ErrorCode::Internal => 500,
        }
    }

    /// Transient: the same request may succeed later. The hub answers these with 503 and a
    /// `Retry-After` header.
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            ErrorCode::Busy | ErrorCode::InsufficientCustody | ErrorCode::Unavailable
        )
    }
}

/// Why one envelope of a batch was rejected at admission (D6.2, AC-E11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionError {
    /// Wrong length, version or a non-canonical field element; in a verified election also an
    /// envelope without a handle opening or with a voter key or signature.
    Malformed,
    WrongElection,
    /// `package.handle != H("voter-id", voter_pk)`; verified: the opening does not give it.
    VoterIdMismatch,
    /// The voter id is not in the census (verified: nor in the dummy list).
    NotInCensus,
    BadVoterSignature,
    InvalidProof,
    /// `pkgDigest` repeats within the batch or the committed log. A verified election answers
    /// every repeat, of a digest or of `(handle, nonce)`, with this one code at the epoch end.
    DuplicatePackage,
    /// `(handle, nonce)` repeats within the batch or the committed log (other elections).
    ReusedNonce,
    /// Verified elections: a warden could not open the package; it is held in quarantine until
    /// a complaint rejects it or `quarantine_timeout` re-admits it (`GET /packages/{digest}`).
    Quarantined,
    /// Verified elections: a warden could not open the package and the quarantine had no room
    /// for it; it is neither logged nor held and may be submitted again later.
    QuarantineFull,
}

/// Body of every non-2xx HTTP response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: ErrorCode,
    pub detail: String,
    /// `(position, error)` for `BatchRejected`; empty otherwise.
    pub batch_errors: Vec<(u32, AdmissionError)>,
}

// ---------------------------------------------------------------- WebSocket

/// One piece of a message whose encoding exceeds [`CHUNK_BYTES`]. Every chunk of a message
/// travels in a frame with that message's id, in order (see `transfer`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chunk {
    /// Encoded length of the whole message, the same in every chunk.
    pub total: u64,
    /// `H("transfer", message)`, the same in every chunk; checked on reassembly.
    pub digest: Digest,
    pub offset: u64,
    pub data: Vec<u8>,
}

/// One binary WebSocket frame. A response repeats the request `id`; unknown ids are dropped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame<T> {
    pub id: u64,
    pub msg: T,
}

/// Hub -> warden.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HubToWarden {
    /// First frame of every connection: a fresh 32-byte challenge.
    Challenge {
        challenge: [u8; 32],
        protocol: u16,
    },
    /// Sent once the session signature is accepted; election data only after this.
    SessionAccepted {
        warden_id: WardenId,
    },
    KeyCeremonyRequest {
        params: ElectionParams,
        organizer_sig: Vec<u8>,
    },
    CustodyOffer {
        election_id: ElectionId,
        batch_no: u32,
        prev_head: Digest,
        d_b: Digest,
        packages: Vec<Vec<u8>>,
        /// Verified elections: the validity proof of each package, same order. Empty otherwise.
        proofs: Vec<Vec<u8>>,
    },
    BatchCommitted {
        election_id: ElectionId,
        batch_no: u32,
        d_b: Digest,
        log_head: Digest,
    },
    TallyStart {
        manifest: FinalManifest,
    },
    ExclusionSet {
        set: ExclusionSet,
    },
    Finished {
        election_id: ElectionId,
    },
    ElectionFailed {
        election_id: ElectionId,
        reason: FailReason,
    },
    /// Positive response to a warden-initiated frame.
    Ok,
    Error {
        code: ErrorCode,
        detail: String,
    },
    /// Verified elections, instead of `ExclusionSet`: every warden checks it and acks once.
    FreezeRequest {
        request: FreezeRequest,
    },
    /// Verified elections: the acks of a freeze quorum; a warden publishes only after it.
    FreezeCertificate {
        certificate: FreezeCertificate,
    },
    Chunk(Chunk),
    /// Verified elections: these quarantined packages were rejected by a valid complaint; the
    /// other wardens' complaints against them are no longer needed.
    QuarantineResolved {
        election_id: ElectionId,
        digests: Vec<Digest>,
    },
    /// Verified elections, key ceremony: the full key set, to deal this warden's zero package
    /// to (RC1); answered with `ZeroPackage`.
    ZeroDeal {
        key_set: ElectionKeySet,
    },
    /// Verified elections, key ceremony: warden `index`'s flag-key encapsulation `ct` (to its
    /// election key) and the tag `hf_i` it must open to; answered with `FlagKeyAck`.
    FlagKey {
        election_id: ElectionId,
        index: u8,
        ct: Vec<u8>,
        tag: Digest,
    },
}

/// Warden -> hub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WardenToHub {
    /// Answer to `Challenge` (tag `session`).
    SessionAuth {
        slh_pk: Vec<u8>,
        sig: Vec<u8>,
        protocol: u16,
    },
    ElectionKey(WardenElectionKey),
    CustodyAck(CustodyAck),
    ExclusionReport(ExclusionReport),
    PartialResult(PartialResult),
    Abstain(Abstain),
    /// Positive response to a hub push that needs no payload (e.g. `BatchCommitted`).
    Ok,
    /// Negative response to a hub push, e.g. `Conflict` or `ConflictingTallyInput`.
    Error {
        code: ErrorCode,
        detail: String,
    },
    FreezeAck(FreezeAck),
    /// Verified elections: a partial signed with `create_proven` and its tally proof.
    ProvenPartial {
        partial: PartialResult,
        proof: Vec<u8>,
    },
    /// Verified elections, instead of `ExclusionReport`: the warden's signed list alone; each
    /// complaint proof travels as its own `Complaint`.
    Ready(Ready),
    Chunk(Chunk),
    /// Verified elections: one complaint proof of warden `index` against package `digest`.
    Complaint {
        election_id: ElectionId,
        index: u8,
        digest: Digest,
        proof: Vec<u8>,
    },
    /// Verified elections: complaints still being proved before the Ready can be signed.
    Progress(ReadyProgress),
    /// Verified elections, instead of `CustodyAck`: packages of the offer that do not open.
    CustodyNack(CustodyNack),
    /// Verified elections: the flag-key tag opened (answer to `FlagKey`).
    FlagKeyAck(FlagKeyAck),
    /// Verified elections: this warden's signed zero package (answer to `ZeroDeal`).
    ZeroPackage(crate::zero::ZeroPackage),
}

// ---------------------------------------------------------------- HTTP

/// `POST /v1/elections`. `dummies` (verified elections only) carries the secret material of
/// every dummy voter, whose ids the hub derives and checks against `dummy_root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateElection {
    pub params: ElectionParams,
    pub census: Vec<VoterId>,
    pub organizer_sig: Vec<u8>,
    pub dummies: Vec<DummyMaterial>,
}

/// A dummy voter's enrolment secret `sk_v` and CSP credential: the hub proves dummy ballots
/// with them, keeps them privately, and deletes them once the election is over.
#[derive(
    Clone, PartialEq, Eq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
pub struct DummyMaterial {
    pub sk: [u8; 32],
    pub credential: Vec<u8>,
}

impl core::fmt::Debug for DummyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DummyMaterial(<redacted>)")
    }
}

impl DummyMaterial {
    /// `voter_id = SHAKE256(76 02 08 00 || sk)[0..32]`.
    pub fn voter_id(&self) -> VoterId {
        crate::crypto::voter_id_from_secret(&self.sk)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateElectionResponse {
    pub election_id: ElectionId,
    pub state: ElectionState,
}

/// `GET /v1/elections/{id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElectionInfo {
    pub params: ElectionParams,
    pub organizer_sig: Vec<u8>,
    pub state: ElectionState,
    pub key_set: Option<ElectionKeySet>,
    pub batch_count: u32,
    pub log_head: Option<Digest>,
    /// Verified elections: each warden's signed flag-key tag, index order, once all are in.
    pub flag_keys: Vec<FlagKeyAck>,
}

/// `GET /v1/elections/{id}/census`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CensusResponse {
    pub census: Vec<VoterId>,
    /// Verified elections: the sorted dummy voter ids (`dummy_root`); empty otherwise.
    pub dummies: Vec<VoterId>,
}

/// `POST /v1/elections/{id}/batches`. Field order is load-bearing for [`peek_envelope_count`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitBatch {
    pub election_id: ElectionId,
    pub envelopes: Vec<BallotEnvelope>,
}

/// One committed batch holding submitted packages: its certificate, its log head and the
/// digest of each slot in order (`D_b` recomputes from them).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedBatch {
    pub certificate: CustodyCertificate,
    pub log_head: Digest,
    pub digests: Vec<Digest>,
}

/// 200 response of `POST /batches`: the submitted packages are in the log. Outside verified
/// elections `batches` is the one batch of exactly the submitted packages; a verified election
/// answers at the end of the epoch with every batch of that epoch holding one of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchCommittedResponse {
    pub batches: Vec<CommittedBatch>,
    /// Verified elections: submitted packages a warden could not open, held in quarantine and
    /// in no batch (their first-offer slot holds a hold marker instead).
    pub quarantined: Vec<Digest>,
    /// Verified elections: submitted packages a warden could not open that the quarantine had
    /// no room for; in no batch and not held.
    pub refused: Vec<Digest>,
    /// Submitted packages found logged by an earlier batch, verified against the log. Only the
    /// SDK fills it, on a retry; the hub sends it empty.
    pub already_logged: Vec<Digest>,
}

/// `GET /v1/elections/{id}/packages/{digest}`: what became of a submitted package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackageStatus {
    Unknown,
    Logged {
        batch_no: u32,
        position: u32,
    },
    /// Held: the listed committee indices could not open it; a complaint or the quarantine
    /// timeout decides.
    Quarantined {
        nacked_by: Vec<u8>,
    },
    /// Rejected for good by a valid complaint of warden `index` (checkable with the SDK).
    Rejected {
        index: u8,
        proof: Vec<u8>,
    },
}

/// `POST /v1/elections/{id}/extend`: an organizer-signed later `tally_deadline`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendTallyDeadline {
    pub election_id: ElectionId,
    /// Unix seconds; later than the current deadline, at most `max_tally_deadline` after close.
    pub tally_deadline: u64,
    pub organizer_sig: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendResponse {
    pub tally_deadline: u64,
}

/// `POST /v1/elections/{id}/close`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseElection {
    pub election_id: ElectionId,
    pub organizer_sig: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseResponse {
    pub state: ElectionState,
}

/// `GET /v1/elections/{id}/log`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogResponse {
    pub entries: Vec<LogEntryInfo>,
}

/// `GET /v1/elections/{id}/batches/{n}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchResponse {
    pub entry: LogEntryInfo,
    pub packages: Vec<Vec<u8>>,
    /// As in `CustodyOffer`: one proof per package in verified elections, else empty.
    pub proofs: Vec<Vec<u8>>,
}

/// `GET /v1/elections/{id}/batches/{n}/packages`: as `BatchResponse`, without the proofs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPackagesResponse {
    pub entry: LogEntryInfo,
    pub packages: Vec<Vec<u8>>,
}

/// `GET /v1/elections/{id}/manifest` (404 `NotFound` before close).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestResponse {
    pub manifest: FinalManifest,
}

/// `GET /v1/elections/{id}/exclusions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionsResponse {
    /// Reports stored at the freeze; `X` is exactly their union.
    pub frozen_reports: Vec<ExclusionReport>,
    /// Reports that arrived after the freeze (diagnosis only, never change `X`).
    pub late_reports: Vec<ExclusionReport>,
    pub set: Option<ExclusionSet>,
}

/// `GET /v1/elections/{id}/result`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultResponse {
    pub state: ElectionState,
    pub result: Option<ElectionResult>,
    pub partials: Vec<PartialResult>,
    pub abstains: Vec<Abstain>,
}

/// `GET /v1/elections/{id}/freeze`: verified elections, once the exclusion set is frozen. The
/// Ready messages are served one by one (`GET /readys/{index}`), so this stays small.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeResponse {
    pub summary: Option<FreezeSummary>,
    pub certificate: Option<FreezeCertificate>,
}

/// A [`FreezeRequest`] with only the indices of its Ready messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeSummary {
    pub manifest: FinalManifest,
    pub set: ExclusionSet,
    pub ready_indices: Vec<u8>,
    pub selection_digest: Digest,
    pub flag_digest: Digest,
    pub n_selected: u32,
    pub zero_set: Vec<(u8, Digest)>,
}

impl FreezeSummary {
    pub fn of(r: &FreezeRequest) -> FreezeSummary {
        FreezeSummary {
            manifest: r.manifest.clone(),
            set: r.set.clone(),
            ready_indices: r.readys.iter().map(|x| x.index).collect(),
            selection_digest: r.selection_digest,
            flag_digest: r.flag_digest,
            n_selected: r.n_selected,
            zero_set: r.zero_set.clone(),
        }
    }

    /// The request, given the Ready of each index in `ready_indices`, in that order.
    pub fn with_readys(self, readys: Vec<Ready>) -> Option<FreezeRequest> {
        let same = readys.len() == self.ready_indices.len()
            && readys
                .iter()
                .zip(&self.ready_indices)
                .all(|(r, i)| r.index == *i);
        same.then_some(FreezeRequest {
            manifest: self.manifest,
            set: self.set,
            readys,
            selection_digest: self.selection_digest,
            flag_digest: self.flag_digest,
            n_selected: self.n_selected,
            zero_set: self.zero_set,
        })
    }
}

/// `GET /v1/elections/{id}/readys/{index}`: the stored Ready of a warden.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyResponse {
    pub ready: Ready,
    /// Every listed complaint is stored and checked.
    pub complete: bool,
}

/// `GET /v1/elections/{id}/readys/{index}/status`: what a warden still has to upload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyStatus {
    pub stored: bool,
    pub complete: bool,
    /// Listed packages whose complaint is not stored with the signed proof digest.
    pub missing: Vec<Digest>,
}

/// `GET /v1/elections/{id}/tally-proofs/{index}`: the proof of an accepted partial (404 without).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TallyProofResponse {
    pub index: u8,
    pub proof: Vec<u8>,
}

/// `GET /v1/elections/{id}/complaints/{index}/{digest}`: a complaint of a stored Ready.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplaintResponse {
    pub index: u8,
    pub digest: Digest,
    pub proof: Vec<u8>,
}

/// `GET /v1/elections/{id}/zero-packages`: every dealer's signed zero package, by dealer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroPackagesResponse {
    pub packages: Vec<crate::zero::ZeroPackage>,
}

/// `GET /v1/elections/{id}/selection`: the hub's published selection, once the exclusion set
/// is frozen (404 before).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionResponse {
    pub output: crate::selection::SelectionOutput,
}

/// `GET /v1/wardens` (informational only; never a trust anchor).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardenInfo {
    pub warden_id: WardenId,
    pub slh_pk: Vec<u8>,
    pub display_name: String,
    pub connected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardensResponse {
    pub wardens: Vec<WardenInfo>,
}
