//! Wire types (D9), pinned here so hub, node and SDK can be built in parallel.
//!
//! HTTP bodies and WebSocket binary frames are postcard 1.x. Digests never depend on the wire
//! format: every signature and hash is over the D3 canonical bytes.
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::batch::{CustodyAck, CustodyNack, LogEntryInfo};
use crate::ceremony::{ElectionKeySet, WardenElectionKey};
use crate::complaint::{Ready, ReadyProgress};
use crate::counted::{CountedProof, LeafPath};
use crate::error::DecodeError;
use crate::freeze::{FreezeAck, FreezeCertificate, FreezeRequest};
use crate::group::SignedGroupObject;
use crate::package::BallotEnvelope;
use crate::params::{CensusEntry, ElectionParams, SignedClose};
use crate::state::{ElectionState, FailReason};
use crate::tally::{Abstain, ElectionResult, ExclusionSet, FinalManifest, PartialResult};
use crate::{Digest, ElectionId, WardenId};

/// Version of the hub-warden session protocol, exchanged in the handshake; a mismatch is refused
/// at connect with `ErrorCode::ProtocolVersion` instead of failing mid-election. Clients send it
/// with every ballot submission in [`PROTOCOL_HEADER`].
pub const PROTOCOL_VERSION: u16 = 14;
/// HTTP header of `POST /v1/elections` and `POST /v1/elections/{id}/batches` holding
/// [`PROTOCOL_VERSION`] in decimal: a request without it, or with another value, is refused
/// before its body is read.
pub const PROTOCOL_HEADER: &str = "wardens-protocol";
/// Maximum HTTP request body, and default limit of a client's HTTP response (64 MiB).
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Largest `GET /log` answer without `limit` a hub builds and a native client reads (1 GiB); a
/// longer log is read in pages (SPEC.md "Limits").
pub const MAX_LOG_BYTES: usize = 1 << 30;
/// Most entries in one `GET /log?from=&limit=` page. A hub also cuts a page before it would pass
/// [`MAX_BODY_BYTES`], so a page may hold fewer entries than asked.
pub const MAX_LOG_PAGE: u32 = 1024;
/// Data bytes of one [`Chunk`]. Hub and wardens send any larger message in chunks (SPEC.md
/// "Limits"), so no WebSocket message exceeds [`MAX_WS_MESSAGE_BYTES`].
pub const CHUNK_BYTES: usize = 8 * 1024 * 1024;
/// Largest WebSocket message and frame either side accepts: one chunk with its framing.
pub const MAX_WS_MESSAGE_BYTES: usize = CHUNK_BYTES + 64 * 1024;
/// Largest message sent in chunks (its encoding). Below sqlite's default 1e9-byte blob limit, so
/// a stored message fits one row.
pub const MAX_TRANSFER_BYTES: usize = 768 * 1024 * 1024;
/// A hub's default `max_batch`: at ν = 5 it binds before `MAX_BATCH_BYTES`, at ν = 16 the cap
/// binds at about 350 envelopes.
pub const DEFAULT_MAX_BATCH: u32 = 1024;
/// Hard upper bound on the packages of one batch (`K`), whatever a hub's configured
/// `max_batch`: a warden refuses a `CustodyOffer` with more before storing anything.
pub const MAX_BATCH_PACKAGES: u32 = 4096;
/// Largest validity proof a verified election admits, the ballot STARK's cap
/// (`wardens_circuit::wire::MAX_PROOF_BYTES` is this constant): twice the largest honest proof,
/// 1.82 MB, rounded up to a power of two.
pub const MAX_PROOF_BYTES: usize = 4 * 1024 * 1024;
/// Cap on [`batch_public_bytes`] of one batch (envelopes without their proofs), in every
/// election, so its `BatchResponse` (plus body hashes and at most 16 acks) stays below the
/// 64 MiB body limit. Proofs travel one body at a time.
pub const MAX_BATCH_BYTES: usize = 60 * 1024 * 1024;
/// Largest proof inside a complaint blob: the complaint crate's `MAX_COMPLAINT_PROOF_BYTES`
/// (4 MiB, pinned by a test there).
pub const MAX_COMPLAINT_INNER_PROOF_BYTES: usize = 4 << 20;
/// Largest complaint blob: its tag, the 1,088-byte ciphertext, the 32-byte seed and a proof of
/// at most `MAX_COMPLAINT_INNER_PROOF_BYTES`; 4,195,425 bytes. Far below one chunk.
pub const MAX_COMPLAINT_PROOF_BYTES: usize =
    1 + wardens_crypto::CT_LEN + 32 + MAX_COMPLAINT_INNER_PROOF_BYTES;
/// `Retry-After` (seconds) the hub sends with every retryable 503 but `Busy`.
pub const RETRY_AFTER_SECS: u64 = 1;
/// Range of the random `Retry-After` (seconds) sent with `Busy`, so that refused clients do not
/// all retry at the same moment.
pub const BUSY_RETRY_AFTER_SECS: std::ops::RangeInclusive<u64> = 2..=5;
pub const CONTENT_TYPE: &str = "application/octet-stream";
/// Unlogged queue rows the hub announces per election, oldest first, and the unfetched
/// announced items a warden keeps per election.
pub const ANNOUNCE_WINDOW: u64 = 4 * MAX_BATCH_PACKAGES as u64;
/// Items of one `EnvelopesAvailable`.
pub const MAX_ANNOUNCE_ITEMS: usize = 1024;
/// Digests of one `EnvelopesChecked`, `verified` and `failed` together.
pub const MAX_CHECKED_ITEMS: usize = 1024;
/// `EnvelopesAvailable` pushes, and `EnvelopesChecked` replies, per second and election.
pub const MAX_PUSHES_PER_SEC: u32 = 4;
/// How long a warden fetches the bodies an offer names before it answers `BodiesMissing`;
/// below the hub's 30 s `ack_timeout`.
pub const OFFER_FETCH_WAIT: std::time::Duration = std::time::Duration::from_secs(20);
/// HTTP header carrying a member's fetch token (hex) on a body read.
pub const FETCH_TOKEN_HEADER: &str = "wardens-fetch";

/// Route templates (axum 0.8 `{param}` syntax) and client path builders.
pub mod routes {
    use super::hex32;
    use crate::{Digest, ElectionId};

    pub const HEALTH: &str = "/v1/health";
    pub const ELECTIONS: &str = "/v1/elections";
    pub const ELECTION: &str = "/v1/elections/{id}";
    pub const CENSUS: &str = "/v1/elections/{id}/census";
    pub const BATCHES: &str = "/v1/elections/{id}/batches";
    pub const BATCH: &str = "/v1/elections/{id}/batches/{n}";
    pub const BATCH_PACKAGES: &str = "/v1/elections/{id}/batches/{n}/packages";
    pub const BATCH_DIGESTS: &str = "/v1/elections/{id}/batches/{n}/digests";
    pub const QUEUE: &str = "/v1/elections/{id}/queue";
    pub const CLOSE: &str = "/v1/elections/{id}/close";
    pub const LOG: &str = "/v1/elections/{id}/log";
    pub const MANIFEST: &str = "/v1/elections/{id}/manifest";
    pub const EXCLUSIONS: &str = "/v1/elections/{id}/exclusions";
    pub const RESULT: &str = "/v1/elections/{id}/result";
    pub const FREEZE: &str = "/v1/elections/{id}/freeze";
    pub const SUMS: &str = "/v1/elections/{id}/sums";
    pub const COUNTED: &str = "/v1/elections/{id}/counted/{digest}";
    pub const COMPLAINT: &str = "/v1/elections/{id}/complaints/{index}/{digest}";
    pub const READY: &str = "/v1/elections/{id}/readys/{index}";
    pub const READY_STATUS: &str = "/v1/elections/{id}/readys/{index}/status";
    pub const PACKAGE: &str = "/v1/elections/{id}/packages/{digest}";
    pub const EXTEND: &str = "/v1/elections/{id}/extend";
    /// The ballot policy the election was created with (raw encoding, untrusted until checked
    /// against the signed params).
    pub const POLICY: &str = "/v1/elections/{id}/policy";
    /// The election's description document (SPEC.md "Election metadata"), raw JSON bytes.
    pub const METADATA: &str = "/v1/elections/{id}/metadata";
    pub const WARDENS: &str = "/v1/wardens";
    pub const SESSION: &str = "/v1/wardens/session";
    /// POST a group manifest, amendment or result for this election; GET its group objects.
    pub const GROUP: &str = "/v1/elections/{id}/group";
    /// Every manifest and amendment a hub holds for a group id.
    pub const GROUPS: &str = "/v1/groups/{groupId}";
    /// A ballot body by its address (`crate::body`): public, no listing.
    pub const BODY: &str = "/v1/elections/{id}/bodies/{body_hash}";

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
    pub fn batch_digests(id: &ElectionId, n: u32) -> String {
        format!("{}/batches/{n}/digests", election(id))
    }
    pub fn queue(id: &ElectionId) -> String {
        format!("{}/queue", election(id))
    }
    pub fn close(id: &ElectionId) -> String {
        format!("{}/close", election(id))
    }
    pub fn log(id: &ElectionId) -> String {
        format!("{}/log", election(id))
    }
    /// One page of the log: at most `limit` entries from batch `from` (SPEC.md "Limits").
    pub fn log_page(id: &ElectionId, from: u32, limit: u32) -> String {
        format!("{}/log?from={from}&limit={limit}", election(id))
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
    pub fn sums(id: &ElectionId) -> String {
        format!("{}/sums", election(id))
    }
    pub fn counted(id: &ElectionId, digest: &[u8; 32]) -> String {
        format!("{}/counted/{}", election(id), hex32(digest))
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
    pub fn package(id: &ElectionId, digest: &[u8; 32]) -> String {
        format!("{}/packages/{}", election(id), hex32(digest))
    }
    pub fn extend(id: &ElectionId) -> String {
        format!("{}/extend", election(id))
    }
    pub fn policy(id: &ElectionId) -> String {
        format!("{}/policy", election(id))
    }
    pub fn metadata(id: &ElectionId) -> String {
        format!("{}/metadata", election(id))
    }
    pub fn group(id: &ElectionId) -> String {
        format!("{}/group", election(id))
    }
    pub fn groups(group_id: &[u8; 32]) -> String {
        format!("/v1/groups/{}", hex32(group_id))
    }
    pub fn body(id: &ElectionId, body_hash: &Digest) -> String {
        format!("{}/bodies/{}", election(id), hex32(body_hash))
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

/// Accepts exactly the bytes it is built over, byte for byte, without buffering the encoding.
struct Exact<'a>(&'a [u8]);

impl postcard::ser_flavors::Flavor for Exact<'_> {
    type Output = bool;

    fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
        self.0 = self
            .0
            .strip_prefix(data)
            .ok_or(postcard::Error::SerializeBufferFull)?;
        Ok(())
    }

    fn try_push(&mut self, data: u8) -> postcard::Result<()> {
        self.try_extend(&[data])
    }

    fn finalize(self) -> postcard::Result<bool> {
        Ok(self.0.is_empty())
    }
}

/// Strict postcard decode: trailing bytes are an error, and so is any input that is not the
/// canonical encoding of the value it decodes to (a padded varint, say). Never panics; serde caps
/// pre-allocation and postcard checks byte lengths against the remaining input.
pub fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, DecodeError> {
    let (v, rest) =
        postcard::take_from_bytes::<T>(bytes).map_err(|e| DecodeError::Postcard(e.to_string()))?;
    if !rest.is_empty() {
        return Err(DecodeError::TrailingBytes);
    }
    if postcard::serialize_with_flavor(&v, Exact(bytes)) != Ok(true) {
        return Err(DecodeError::InvalidValue("non-canonical encoding"));
    }
    Ok(v)
}

/// [`decode`] of a value at the front of `bytes`, returning the bytes after it: the prefix must
/// be the value's canonical encoding.
pub(crate) fn decode_prefix<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
) -> Result<(T, &[u8]), DecodeError> {
    let (v, rest) =
        postcard::take_from_bytes::<T>(bytes).map_err(|e| DecodeError::Postcard(e.to_string()))?;
    let prefix = bytes
        .get(..bytes.len() - rest.len())
        .ok_or(DecodeError::Truncated)?;
    if postcard::serialize_with_flavor(&v, Exact(prefix)) != Ok(true) {
        return Err(DecodeError::InvalidValue("non-canonical encoding"));
    }
    Ok((v, rest))
}

/// Bytes of a batch's envelope list besides its envelopes (ids, digests, counts), rounded up.
pub const BATCH_FRAMING_BYTES: usize = 1024;

/// Upper bound of one encoded envelope: its version byte, package, voter key, signature, proof
/// and CSP signature, with five varint lengths and two option tags. The whole body, for the
/// queue caps and the SDK's request cut.
pub fn envelope_bytes(e: &BallotEnvelope) -> usize {
    public_envelope_bytes(e).saturating_add(e.validity_proof.as_ref().map_or(0, Vec::len))
}

/// [`envelope_bytes`] without the proof: what [`MAX_BATCH_BYTES`] counts.
pub fn public_envelope_bytes(e: &BallotEnvelope) -> usize {
    e.package
        .len()
        .saturating_add(e.voter_pk.len())
        .saturating_add(e.voter_sig.len())
        .saturating_add(e.csp_sig.as_ref().map_or(0, Vec::len))
        .saturating_add(53)
}

/// Upper bound of the encoded size of these envelopes with their proofs and framing.
pub fn batch_bytes<'a>(envelopes: impl IntoIterator<Item = &'a BallotEnvelope>) -> usize {
    envelopes.into_iter().fold(BATCH_FRAMING_BYTES, |acc, e| {
        acc.saturating_add(envelope_bytes(e))
    })
}

/// Upper bound of the encoded size of these envelopes without their proofs, with framing: the
/// count [`MAX_BATCH_BYTES`] caps.
pub fn batch_public_bytes<'a>(envelopes: impl IntoIterator<Item = &'a BallotEnvelope>) -> usize {
    envelopes.into_iter().fold(BATCH_FRAMING_BYTES, |acc, e| {
        acc.saturating_add(public_envelope_bytes(e))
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

/// Error codes shared by HTTP responses and WebSocket `Error` frames. Postcard encodes the
/// variant index: append new codes at the end, never reorder or remove one.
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
    /// A warden could not fetch the bodies an offer names: a delivery fault, never a refusal of
    /// the ballots (`WardenToHub::BodiesMissing` names them).
    BodiesMissing,
    /// `CreateElection`: the policy's estimated prover memory is over the voter's browser
    /// budget (`wardens_ballot::cost::WASM_PROVER_BUDGET_BYTES`).
    ProverBudget,
}

impl ErrorCode {
    pub fn http_status(self) -> u16 {
        match self {
            ErrorCode::BadRequest
            | ErrorCode::EmptyBatch
            | ErrorCode::InvalidParams
            | ErrorCode::BadSignature
            | ErrorCode::CensusMismatch
            | ErrorCode::ProtocolVersion
            | ErrorCode::ProverBudget => 400,
            ErrorCode::Unauthorized => 401,
            ErrorCode::NotFound => 404,
            ErrorCode::ElectionExists
            | ErrorCode::CommitteeNotConnected
            | ErrorCode::InvalidState
            | ErrorCode::NotOpen
            | ErrorCode::Conflict
            | ErrorCode::ConflictingTallyInput
            | ErrorCode::BodiesMissing => 409,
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

/// Why one envelope of a batch was rejected at admission (D6.2, AC-E11). Postcard encodes the
/// variant index: append new errors at the end, never reorder or remove one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionError {
    /// Wrong length, version or a non-canonical field element.
    Malformed,
    WrongElection,
    /// `package.voter_id != H("voter-id", voter_pk)`.
    VoterIdMismatch,
    NotInCensus,
    BadVoterSignature,
    InvalidProof,
    /// `pkgDigest` repeats within the batch or the committed log.
    DuplicatePackage,
    /// `(voter_id, nonce)` repeats within the batch or the committed log.
    ReusedNonce,
    /// Verified elections: a warden could not open the package; it is held in quarantine until
    /// a complaint rejects it or `quarantine_timeout` re-admits it (`GET /packages/{digest}`).
    Quarantined,
    /// Verified elections: a warden could not open the package and the quarantine had no room
    /// for it; it is neither logged nor held and may be submitted again later.
    QuarantineFull,
    /// Verified elections: this voter already has `max_rejected_per_voter` packages rejected by
    /// a valid complaint (no honest package ever is); its packages are refused.
    TooManyRejected,
    /// CSP mode: the envelope carries no credential signature.
    NoCredential,
    /// CSP mode: the credential signature has another length or does not verify under the
    /// params' CSP key over `eid || voter_id || weight` of the package.
    BadCredential,
    /// The voter cap is reached: this voter id is new and `N` distinct voter ids are logged or
    /// held already.
    VoterCapReached,
    /// The package weight is not the census or credential weight.
    WeightMismatch,
    /// The package `cast_at` is before `start`, after `end + CLOCK_SKEW`, or more than
    /// `CLOCK_SKEW` ahead of the checker's clock (SPEC.md "Ballot order").
    CastAtOutOfWindow,
    /// The package `cast_at` is below `min`, the latest `cast_at` of this voter's logged or held
    /// packages, so it could never be counted: sign it again cast at `min` or later.
    CastAtBehind {
        min: u64,
    },
    /// The election stopped taking ballots while this one was queued, and the close drain ended
    /// before it was logged.
    ElectionClosed,
    /// Offered alone, it was refused by the committee in every try while a quorum was connected.
    CustodyRefused,
    /// This voter already has `max_queued_per_voter` ballots queued: wait for one to settle.
    VoterQueueFull,
    /// This voter key spent its burst of queued packages (`--voter-burst`): it may cast again
    /// in `retry_after_ms` (SPEC.md "Ingest queue"). The rest of the request is judged as usual.
    VoterRateLimited {
        retry_after_ms: u64,
    },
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
        /// Grants the member's seats on the body route (`FETCH_TOKEN_HEADER`); fresh per
        /// connect.
        fetch_token: [u8; 32],
    },
    KeyCeremonyRequest {
        params: ElectionParams,
        organizer_sig: Vec<u8>,
    },
    /// Digest-only: a warden checks each package from the body `body_hashes` names, which it
    /// verified on arrival or fetches now (SPEC.md "Custody").
    CustodyOffer {
        election_id: ElectionId,
        batch_no: u32,
        prev_head: Digest,
        d_b: Digest,
        /// Package digests, in position order.
        digests: Vec<Digest>,
        /// The address of each package's body, in position order.
        body_hashes: Vec<Digest>,
        /// The recipient's own `ct_i` of each package, in position order: each hashes to the
        /// `cd_i` of the recipient's slot. Last, so the fields before it are encoded once for
        /// the whole committee.
        cts: Vec<Vec<u8>>,
    },
    BatchCommitted {
        election_id: ElectionId,
        batch_no: u32,
        d_b: Digest,
        log_head: Digest,
    },
    TallyStart {
        manifest: FinalManifest,
        /// The organizer's signed close request, when the organizer closed; a warden accepts
        /// a close without it only from `params.end` on.
        close_sig: Option<SignedClose>,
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
    /// Every warden checks it and acks once.
    FreezeRequest {
        request: FreezeRequest,
    },
    /// Verified elections: the acks of a freeze quorum; a warden publishes only after it.
    FreezeCertificate {
        certificate: FreezeCertificate,
    },
    Chunk(Chunk),
    /// Verified elections: these quarantined packages left quarantine without being logged
    /// (rejected or superseded); their complaints are no longer needed.
    QuarantineResolved {
        election_id: ElectionId,
        digests: Vec<Digest>,
    },
    /// Answer to `FetchCiphertexts`: the requester's own `ct_i` of each package of the logged
    /// batch, with its `pkgDigest`, in position order. `index` is the requester's, taken from
    /// its session identity (SPEC.md "Custody").
    Ciphertexts {
        election_id: ElectionId,
        batch_no: u32,
        d_b: Digest,
        index: u8,
        cts: Vec<(Digest, Vec<u8>)>,
    },
    /// A hint: queued packages a member may fetch and check before their offer, as `(package
    /// digest, body_hash, body length, seq)` in queue order. `first_seq` is the `seq` of the
    /// oldest unlogged queued row.
    EnvelopesAvailable {
        election_id: ElectionId,
        first_seq: u64,
        items: Vec<(Digest, Digest, u32, u64)>,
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
    /// The warden's signed list alone; each complaint proof travels as its own `Complaint`.
    Ready(Ready),
    Chunk(Chunk),
    /// Verified elections: one complaint blob (claim and proof) of warden `index` against
    /// package `digest`, signed over `complaint::upload_body`.
    Complaint {
        election_id: ElectionId,
        index: u8,
        digest: Digest,
        proof: Vec<u8>,
        sig: Vec<u8>,
    },
    /// Verified elections: complaints still being proved before the Ready can be signed.
    Progress(ReadyProgress),
    /// Verified elections, instead of `CustodyAck`: packages of the offer that do not open.
    CustodyNack(CustodyNack),
    /// Catch-up: this warden's own ciphertexts of logged batch `batch_no`, which it checked
    /// against `d_b`; answered by `Ciphertexts` on the authenticated session only.
    FetchCiphertexts {
        election_id: ElectionId,
        batch_no: u32,
        d_b: Digest,
    },
    /// Announced packages whose body this warden verified and recorded, or could not; `failed`
    /// codes are `BadSignature`, `BatchRejected`, `InvalidState` or `Unavailable`.
    EnvelopesChecked {
        election_id: ElectionId,
        verified: Vec<Digest>,
        failed: Vec<(Digest, ErrorCode)>,
    },
    /// Answer to a `CustodyOffer`, instead of an ack: the packages whose body this warden could
    /// not fetch within `OFFER_FETCH_WAIT`.
    BodiesMissing {
        election_id: ElectionId,
        batch_no: u32,
        d_b: Digest,
        digests: Vec<Digest>,
    },
}

// ---------------------------------------------------------------- HTTP

/// `POST /v1/elections`. `policy` is last: the hub reads the params off the front of the body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateElection {
    pub params: ElectionParams,
    pub census: Vec<CensusEntry>,
    pub organizer_sig: Vec<u8>,
    /// `StarkElectionParams::encode` of the election's ballot policy, at most `MAX_POLICY_LEN`
    /// (8,192) bytes; `ballot_rules` in the signed params binds it, so it carries no signature.
    pub policy: Vec<u8>,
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
    /// As in `TallyStart`, for a warden that missed it.
    pub close_sig: Option<SignedClose>,
}

/// The kind of a stored group object (SPEC.md "Election groups").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupKind {
    Manifest,
    Amend,
    Result,
}

/// One group object a hub serves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupObject {
    pub kind: GroupKind,
    pub object: SignedGroupObject,
}

/// `POST /v1/elections/{id}/group`: an amendment or a result travels with the manifest it
/// names, so a hub that holds no shard of the group yet can check it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupPost {
    Manifest(SignedGroupObject),
    Amend {
        manifest: SignedGroupObject,
        amend: SignedGroupObject,
    },
    Result {
        manifest: SignedGroupObject,
        result: SignedGroupObject,
    },
}

/// `GET /v1/elections/{id}/group` and `GET /v1/groups/{groupId}`, oldest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupObjectsResponse {
    pub objects: Vec<GroupObject>,
}

/// `GET /v1/elections/{id}/census`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CensusResponse {
    pub census: Vec<CensusEntry>,
}

/// `POST /v1/elections/{id}/batches`. Field order is load-bearing for [`peek_envelope_count`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitBatch {
    pub election_id: ElectionId,
    pub envelopes: Vec<BallotEnvelope>,
}

/// What became of one envelope of a `POST /batches` (SPEC.md "Ingest queue").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubmitOutcome {
    /// Stored in the election's queue; `seq` is its place in the election's arrival order.
    Queued { seq: u64 },
    /// The same package is queued already, at `seq`.
    AlreadyQueued { seq: u64 },
    /// The same package is in the log.
    AlreadyLogged { batch_no: u32, position: u32 },
    /// Not stored.
    Refused { error: AdmissionError },
}

/// 202 response of `POST /batches`: one outcome per envelope, in request order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitResponse {
    pub outcomes: Vec<SubmitOutcome>,
}

/// Why the hub forms no batch from a non-empty queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueueBlock {
    /// Verified elections: the quarantine retains its bound of held packages.
    HeldCaps,
    /// Fewer than `quorum_q` committee members are connected.
    Committee,
}

/// `GET /v1/elections/{id}/queue`: counts only, never a package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueStatus {
    /// Envelopes waiting for an offer.
    pub queued: u64,
    /// Envelopes of the batch being offered (in custody, or between tries).
    pub offered: u64,
    /// Stored bytes of both, public form only (`envelope_bytes`).
    pub queued_bytes: u64,
    /// Age of the oldest envelope of either, in milliseconds.
    pub oldest_age_ms: Option<u64>,
    /// The batch number in custody now.
    pub in_custody: Option<u32>,
    /// Packages logged in the last 60 seconds.
    pub logged_last_minute: u64,
    /// Failed offers of the batch being offered.
    pub failed_offers: u32,
    /// The last refusal a warden sent for an offer, as it sent it.
    pub last_refusal: Option<String>,
    pub blocked: Option<QueueBlock>,
}

/// `GET /v1/elections/{id}/batches/{n}/digests`: a log entry and its package digests in position
/// order, enough to check that a ballot is in it (`CustodyCertificate::verify_with_digests`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchDigestsResponse {
    pub entry: LogEntryInfo,
    pub digests: Vec<Digest>,
    /// The address of each package's body, in position order.
    pub body_hashes: Vec<Digest>,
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
    /// In the election's queue: `ahead` bounds the envelopes queued before it, `since_ms` is when
    /// it was queued (unix ms) and `retry_after_ms` the soonest a client should ask again.
    Queued {
        seq: u64,
        ahead: u64,
        since_ms: u64,
        retry_after_ms: u64,
        blocked: Option<QueueBlock>,
    },
    /// Taken out of the queue without being logged, at `at_ms` (unix ms).
    Refused {
        error: AdmissionError,
        at_ms: u64,
    },
}

/// `POST /v1/elections/{id}/extend`: an organizer-signed later `tally_deadline`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendTallyDeadline {
    pub election_id: ElectionId,
    /// Unix seconds; later than the current deadline, at most `MAX_TALLY_DEADLINE` after the close or `end`.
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
    /// Signed over `election_id || issued_at`; refused if `issued_at` is before `start`.
    pub close: SignedClose,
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

/// `GET /v1/elections/{id}/batches/{n}`: the public envelopes, every `validity_proof` `None`;
/// each proof is in the body `body_hashes` names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchResponse {
    pub entry: LogEntryInfo,
    /// In position order.
    pub envelopes: Vec<BallotEnvelope>,
    /// The address of each envelope's body, in position order.
    pub body_hashes: Vec<Digest>,
}

/// `GET /v1/elections/{id}/batches/{n}/packages`: the same as [`BatchResponse`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPackagesResponse {
    pub entry: LogEntryInfo,
    pub envelopes: Vec<BallotEnvelope>,
    pub body_hashes: Vec<Digest>,
}

/// `GET /v1/elections/{id}/manifest` (404 `NotFound` before close).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestResponse {
    pub manifest: FinalManifest,
}

/// `GET /v1/elections/{id}/exclusions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionsResponse {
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
    pub counted_set_digest: Digest,
    pub sums_digest: Digest,
    /// `None` for a freeze made before protocol 14, which has no request form now.
    pub proofs_root: Option<Digest>,
}

impl FreezeSummary {
    pub fn of(r: &FreezeRequest) -> FreezeSummary {
        FreezeSummary {
            manifest: r.manifest.clone(),
            set: r.set.clone(),
            ready_indices: r.readys.iter().map(|x| x.index).collect(),
            counted_set_digest: r.counted_set_digest,
            sums_digest: r.sums_digest,
            proofs_root: Some(r.proofs_root),
        }
    }

    /// The request, given the Ready of each index in `ready_indices`, in that order; `None` for
    /// other indices or a summary from before protocol 14.
    pub fn with_readys(self, readys: Vec<Ready>) -> Option<FreezeRequest> {
        let same = readys.len() == self.ready_indices.len()
            && readys
                .iter()
                .zip(&self.ready_indices)
                .all(|(r, i)| r.index == *i);
        let proofs_root = self.proofs_root.filter(|_| same)?;
        Some(FreezeRequest {
            manifest: self.manifest,
            set: self.set,
            readys,
            counted_set_digest: self.counted_set_digest,
            sums_digest: self.sums_digest,
            proofs_root,
        })
    }
}

/// `GET /v1/elections/{id}/sums`: verified elections, once frozen. `sums` is the
/// `CommitmentSums` encoding the freeze's `sums_digest` covers (SPEC.md "Light receipt check").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SumsResponse {
    pub sums: Vec<u8>,
}

/// `GET /v1/elections/{id}/counted/{digest}`: verified elections, once frozen. Membership of a
/// package digest in the frozen counted set, or its absence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountedProofResponse {
    pub proof: CountedProof,
    /// `None` for an absent package or an election frozen before protocol 14.
    pub body: Option<CountedBody>,
}

/// A counted package's body and its leaf in the frozen proofs tree (`crate::proofs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountedBody {
    pub body_hash: Digest,
    pub proofs_path: LeafPath,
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

/// `GET /v1/elections/{id}/complaints/{index}/{digest}`: a complaint of a stored Ready.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplaintResponse {
    pub index: u8,
    pub digest: Digest,
    pub proof: Vec<u8>,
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
