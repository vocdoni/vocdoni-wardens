//! Typed protocol errors. Every decoder returns one of these and never panics.
use thiserror::Error;
use wardens_crypto::CryptoError;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DecodeError {
    #[error("input truncated")]
    Truncated,
    #[error("trailing bytes after the encoded value")]
    TrailingBytes,
    #[error("non-canonical field element")]
    NonCanonicalField,
    #[error("declared length {len} exceeds limit {max}")]
    LengthTooLarge { len: u64, max: u64 },
    #[error("invalid value: {0}")]
    InvalidValue(&'static str),
    #[error("postcard: {0}")]
    Postcard(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParamsError {
    #[error("unsupported params version")]
    Version,
    #[error("nu out of range 1..=16")]
    Nu,
    #[error("theta out of range 1..=nu")]
    Theta,
    #[error("theta = 1 requires the allow_theta_one flag")]
    ThetaOneNotAllowed,
    #[error("quorum_q out of range theta..=nu")]
    Quorum,
    #[error("num_fields out of range 1..=16")]
    NumFields,
    #[error("max_value must be >= 1")]
    MaxValue,
    #[error("census_size must be in 1..=1_000_000")]
    CensusSize,
    #[error("max_value * census_size must be < p")]
    TallyOverflow,
    #[error("unknown flag bits")]
    Flags,
    #[error("start must be < end")]
    Window,
    #[error("end must be <= start + MAX_ELECTION_DURATION (366 days) and <= i64::MAX")]
    Duration,
    #[error("election already ended (end <= now)")]
    Expired,
    #[error("organizer public key has the wrong length")]
    OrganizerKey,
    #[error("election_id does not recompute")]
    ElectionId,
    #[error("committee length must equal nu")]
    CommitteeSize,
    #[error("duplicate committee member")]
    DuplicateMember,
    #[error("duplicate committee signing key")]
    DuplicateKey,
    #[error("committee member is not a trusted warden")]
    UntrustedWarden,
    #[error("census is not sorted strictly ascending")]
    CensusOrder,
    #[error("census does not match census_root / census_size")]
    CensusMismatch,
    #[error("organizer signature: {0}")]
    Signature(CryptoError),
    #[error("revote params must be zero outside a verified election")]
    Revotes,
    #[error("a verified election needs nu >= 3 theta - 2")]
    LivenessMargin,
    #[error("dummy_count must be in 1..=1_000_000")]
    Dummies,
    #[error("dummy list is not sorted strictly ascending")]
    DummyOrder,
    #[error("dummy list does not match dummy_root / dummy_count")]
    DummyMismatch,
    #[error(
        "epoch_secs must be in 1..=86400, 1 <= dummies_min < dummies_max <= 1024 and \
         max_epoch_intake in 1..=65536"
    )]
    Epoch,
    #[error("min_selected must be in 1..=census_size")]
    MinSelected,
    #[error("census_size + dummy_count must be at most 2^20 (selection cap)")]
    SelectionCap,
    #[error("a dummy voter id is in the census")]
    DummyInCensus,
    #[error(
        "epochs x (max_epoch_intake + dummies_max) over the window and the close margin exceed the 2^16 entry cap"
    )]
    EntryCapacity,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CeremonyError {
    #[error("params: {0}")]
    Params(#[from] ParamsError),
    #[error("warden is not in the committee")]
    NotInCommittee,
    #[error("key for election {0:?} does not match")]
    WrongElection([u8; 32]),
    #[error("key index {0} out of range or misplaced")]
    BadIndex(u8),
    #[error("committee member at this index is not trusted")]
    UntrustedSigner,
    #[error("encapsulation key: {0}")]
    EncapsKey(CryptoError),
    #[error("signature: {0}")]
    Signature(CryptoError),
    #[error("key set must hold exactly nu keys")]
    KeyCount,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PackageError {
    #[error("package length: expected {expected}, got {got}")]
    Length { expected: usize, got: usize },
    #[error("unsupported package version {0}")]
    Version(u8),
    #[error("package election_id does not match the election")]
    WrongElection,
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),
    #[error("vote vector must have num_fields entries")]
    VoteCount,
    #[error("vote value above max_value")]
    VoteOutOfRange,
    #[error("key set must hold nu encapsulation keys")]
    KeyCount,
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OpenError {
    /// Bad KEM ciphertext or `h_i` toward this warden (D4 opening).
    #[error("bad transport toward this warden")]
    BadTransport,
    #[error("warden index out of range")]
    Index,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CustodyError {
    #[error("ack index {0} out of range")]
    BadIndex(u8),
    #[error("committee member is not trusted")]
    UntrustedSigner,
    #[error("ack fields do not match the certificate")]
    AckMismatch,
    #[error("ack signature: {0}")]
    Signature(CryptoError),
    #[error("only {got} distinct committee positions acked, quorum is {quorum}")]
    InsufficientQuorum { got: usize, quorum: u8 },
    #[error("batch digest does not recompute from the packages")]
    DigestMismatch,
    #[error("package count does not match K")]
    CountMismatch,
    #[error("log entry {0} is not at the expected position")]
    LogPosition(u32),
    #[error("log entry {0} breaks the head chain")]
    HeadChain(u32),
    #[error("certificate does not match log entry {0}")]
    CertNotInLog(u32),
    #[error("wrong election")]
    WrongElection,
    #[error("empty batch")]
    EmptyBatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TallyError {
    #[error("need at least theta partials")]
    NotEnoughPartials,
    #[error("duplicate partial index {0}")]
    DuplicateIndex(u8),
    #[error("partial has the wrong number of fields")]
    FieldCount,
    #[error("partial value is not a canonical field element")]
    NonCanonical,
    #[error("partials do not lie on one polynomial")]
    Inconsistent,
    #[error("partials disagree on (manifest_head, exclusion_digest)")]
    MismatchedInputs,
    #[error("exclusion set is not sorted/unique or its digest does not recompute")]
    BadExclusionSet,
    #[error("message index {0} out of range")]
    BadIndex(u8),
    #[error("committee member is not trusted")]
    UntrustedSigner,
    #[error("signature: {0}")]
    Signature(CryptoError),
    #[error("crypto: {0}")]
    Crypto(CryptoError),
    #[error("{got} exclusion reports, theta is {theta}")]
    TooFewReports { got: usize, theta: u8 },
    #[error("exclusion set does not follow from the reports")]
    ExclusionMismatch,
    #[error("the selection is not the one the freeze names")]
    SelectionMismatch,
    #[error("selection: {0}")]
    Selection(String),
    #[error("the zero set is not every dealt zero package outside the exclusion set")]
    ZeroSetMismatch,
    #[error("{got} valid zero packages, at least theta = {need} are needed")]
    TooFewZeroPackages { got: usize, need: usize },
    #[error("n_selected {got} is below min_selected {min}")]
    BelowMinSelected { got: u32, min: u32 },
    #[error("zero package of dealer {dealer}: {reason}")]
    BadZeroPackage { dealer: u8, reason: String },
    #[error("freeze ack is over another freeze")]
    FreezeMismatch,
    #[error("freeze certificate holds {got} acks, it needs {need} to nu")]
    IncompleteCertificate { got: usize, need: usize },
    #[error("{got} Ready messages, the freeze quorum is {need}")]
    TooFewReadys { got: usize, need: usize },
    #[error("Ready of index {index} lists {digest:02x?}, which is not a logged package")]
    NotFinal { index: u8, digest: [u8; 32] },
    #[error("complaint of index {index} against {digest:02x?}: {reason}")]
    BadComplaint {
        index: u8,
        digest: [u8; 32],
        reason: String,
    },
}
