//! Typed SDK errors.
use thiserror::Error;
use wardens_ballot::params::PolicyError;
use wardens_crypto::CryptoError;
use wardens_protocol::credential::CredentialError;
use wardens_protocol::error::{
    CeremonyError, CustodyError, DecodeError, PackageError, ParamsError, TallyError,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{AdmissionError, ApiError};

/// A check of hub-supplied data against the local trust anchor failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VerifyError {
    #[error("key set: {0}")]
    KeySet(CeremonyError),
    #[error("params: {0}")]
    Params(#[from] ParamsError),
    #[error("custody: {0}")]
    Custody(#[from] CustodyError),
    #[error("tally: {0}")]
    Tally(#[from] TallyError),
    #[error("data belongs to another election")]
    WrongElection,
    #[error("key set params differ from the params this client created")]
    ParamsMismatch,
    #[error("log head {computed:?} does not match the manifest head")]
    HeadMismatch { computed: [u8; 32] },
    #[error("log holds {got} batches, manifest says {expected}")]
    BatchCountMismatch { got: usize, expected: u32 },
    #[error("certificate log head does not follow from its prev_head, batch_no and D_b")]
    CertHead,
    #[error("no exclusion set published")]
    MissingExclusionSet,
    #[error("exclusion set is bound to another manifest head")]
    ManifestHeadMismatch,
    #[error("tally of field {field} is {value}, above the bound {bound} honest ballots allow")]
    TallyOutOfRange {
        field: usize,
        value: u64,
        bound: u128,
    },
    #[error("theta is {theta}: a single warden could open every ballot (see VoterPolicy)")]
    ThetaBelowTwo { theta: u8 },
    #[error("partial or abstain from index {0} is bound to other inputs")]
    InputsMismatch(u8),
    #[error("election is not in a verifiable terminal state: {0:?}")]
    NotVerifiable(ElectionState),
    #[error("a finished election has no result")]
    MissingResult,
    #[error("a failed election must not carry a result")]
    UnexpectedResult,
    #[error("published result does not match the partials")]
    ResultMismatch,
    #[error("failed state claimed but the partials are consistent")]
    FailureNotProven,
    #[error("no freeze certificate published")]
    MissingFreezeCertificate,
    #[error("no freeze request published")]
    MissingFreezeRequest,
    #[error("freeze certificate does not match the manifest, exclusion set or counted set")]
    FreezeMismatch,
    #[error("batch {0}: packages do not match K or D_b of the log")]
    BatchDataMismatch(u32),
    #[error("batch {batch_no} position {position}: package does not parse")]
    MalformedPackage { batch_no: u32, position: u32 },
    /// A published partial does not open its warden's commitment sum over the counted set.
    #[error("aggregate of index {index}: {reason}")]
    BadAggregate { index: u8, reason: String },
    #[error("index {0} published more than one partial or abstain")]
    DuplicateRecord(u8),
    #[error("batch {batch_no} position {position}: package digest or (voter_id, nonce) repeats")]
    RepeatedPackage { batch_no: u32, position: u32 },
    #[error("batch {batch_no}: {reason}")]
    BallotProof { batch_no: u32, reason: String },
    /// No body is served for a counted package: no verdict on its proof (`incomplete`).
    #[error("body of counted package {} not served", hex::encode(.digest))]
    BodyMissing { digest: [u8; 32] },
    /// No listing of an excluded package has its complaint served as signed (not found, or
    /// other bytes): no verdict on the exclusion (`incomplete`).
    #[error("complaint of excluded package {} not served", hex::encode(.digest))]
    ComplaintMissing { digest: [u8; 32] },
    /// The hub lists a body for a counted package other than the one the freeze bound, and that
    /// body's proof verifies.
    #[error("counted package {} listed with a body other than the frozen one", hex::encode(.digest))]
    Substituted { digest: [u8; 32] },
    /// The body served for a counted package does not hash to its address, does not decode, or
    /// is not that package signed by its voter.
    #[error("body of counted package {}: {reason}", hex::encode(.digest))]
    BadBody { digest: [u8; 32], reason: String },
    /// A logged package whose voter is not in the census or did not sign it.
    #[error("batch {batch_no} position {position}: {error:?}")]
    Ineligible {
        batch_no: u32,
        position: u32,
        error: wardens_protocol::wire::AdmissionError,
    },
    /// The organizer's create signature does not cover the served params: they, and with them
    /// the committee and θ, are not the organizer's (SPEC.md "Who is trusted for what").
    #[error("params are not signed by the organizer: {0}")]
    OrganizerSignature(ParamsError),
}

/// Why a logged receipt package is not counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NotCounted {
    #[error("a later package of the same voter replaced it")]
    Superseded,
    /// A warden proved it unopenable with a valid complaint.
    #[error("it is in the exclusion set")]
    Excluded,
    /// Light check: the certified counted set does not hold it; the full check says whether
    /// it was not logged, superseded or excluded.
    #[error("it is not in the certified counted set")]
    NotInCountedSet,
}

/// Outcome of `verify_ballot_counted` other than counted.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReceiptError {
    #[error("verification: {0}")]
    Verify(#[from] VerifyError),
    #[error("the receipt package is not in the log")]
    NotFound,
    #[error("the receipt package is logged but not counted: {0}")]
    NotCounted(NotCounted),
    #[error("the election is {0:?}: no verified tally")]
    NoTally(ElectionState),
    /// Light check: the authenticated params are not the receipt's. The receipt is unsigned, so
    /// this proves nothing about the hub's data.
    #[error("the receipt's params are not the election's authenticated params")]
    ReceiptParams,
}

#[derive(Debug, Error)]
pub enum SdkError {
    #[error("transport: {0}")]
    Transport(reqwest::Error),
    /// Non-2xx response whose body is not an `ApiError` (e.g. a proxy or framework error page).
    #[error("http {status}: {body}")]
    Http { status: u16, body: String },
    #[error("hub error {:?}: {}", .0.code, .0.detail)]
    Api(ApiError),
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),
    #[error("verification: {0}")]
    Verify(#[from] VerifyError),
    #[error("params: {0}")]
    Params(#[from] ParamsError),
    /// The ballot policy is refused: an invalid mode, a packing over 24 lanes, or policy bytes
    /// that do not bind the election's signed params.
    #[error("ballot policy: {0}")]
    Policy(#[from] PolicyError),
    #[error("package: {0}")]
    Package(#[from] PackageError),
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("trusted warden file: {0}")]
    TrustedFile(String),
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    #[error("credential: {0}")]
    Credential(#[from] CredentialError),
    #[error("committee needs {needed} trusted connected wardens, hub reports {available}")]
    CommitteeUnavailable { needed: usize, available: usize },
    #[error("the election has no key set yet")]
    KeySetNotReady,
    #[error("the election has no manifest yet: it is not closed")]
    NotClosed,
    #[error("election failed: {0:?}")]
    ElectionFailed(ElectionState),
    #[error("timed out waiting for {0}")]
    Timeout(&'static str),
    /// The hub's response body exceeded the client's cap for that route.
    #[error("hub response larger than {limit} bytes")]
    ResponseTooLarge { limit: usize },
    /// A verification code names params other than the election's: it is not this election's
    /// receipt, which says nothing about the hub's data (the code is unsigned).
    #[error("receipt_params_mismatch: the code's params are not the election's")]
    ReceiptCodeParams,
    /// A background fetch task panicked or was cancelled.
    #[error("fetch task: {0}")]
    Task(String),
}

impl SdkError {
    /// Busy, insufficient custody, a stopping hub and connection errors are worth retrying
    /// (SPEC.md "What if wardens are down?"), and so is a 408, 502 to 504 or 520 to 524 without
    /// an `ApiError` body, as a proxy or a hub answering with a code this build does not know
    /// sends: a submission sent again is idempotent (SPEC.md "Ingest queue").
    pub fn is_retryable(&self) -> bool {
        match self {
            SdkError::Transport(_) => true,
            SdkError::Api(e) => e.code.is_retryable(),
            SdkError::Http { status, .. } => matches!(status, 408 | 502..=504 | 520..=524),
            _ => false,
        }
    }

    /// The bound of a `CastAtBehind` refusal: a ballot of this voter is logged or held cast at
    /// `min`, so one cast earlier could never count (SPEC.md "Ballot order").
    pub fn cast_at_behind(&self) -> Option<u64> {
        let SdkError::Api(e) = self else {
            return None;
        };
        e.batch_errors.iter().find_map(|(_, a)| match a {
            AdmissionError::CastAtBehind { min } => Some(*min),
            _ => None,
        })
    }
}
