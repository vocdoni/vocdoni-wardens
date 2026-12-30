//! Typed protocol errors. Every decoder returns one of these and never panics.
use thiserror::Error;
use wardens_crypto::CryptoError;
use wardens_crypto::lattice::LatticeError;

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
    #[error("num_fields out of range 1..=64")]
    NumFields,
    #[error("max_value must be >= 1")]
    MaxValue,
    #[error("census must hold 1..=1_000_000 entries")]
    CensusSize,
    #[error("voter cap (census size or max_voters) must be in 1..=1_000_000")]
    VoterCap,
    #[error("max_value * voter cap must be < p")]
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
    #[error("census weight is 0 or over MAX_CENSUS_WEIGHT")]
    CensusWeight,
    #[error("census does not match the params' census root and size, or a CSP election has one")]
    CensusMismatch,
    #[error("a census weight is above max_weight {0}")]
    AboveMaxWeight(u64),
    #[error("organizer signature: {0}")]
    Signature(CryptoError),
    #[error("close issued before start, or more than CLOCK_SKEW ahead of this clock")]
    CloseTime,
    #[error("FLAG_VERIFIED unset: every election is verified")]
    NotVerified,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CeremonyError {
    #[error("params: {0}")]
    Params(#[from] ParamsError),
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
    #[error("weight outside 1..=MAX_CENSUS_WEIGHT")]
    Weight,
    #[error("key set must hold nu encapsulation keys")]
    KeyCount,
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("commitment: {0}")]
    Commitment(LatticeError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OpenError {
    /// The commitment toward this warden does not open under the seed of its decapsulated key
    /// (D4 opening).
    #[error("bad transport toward this warden")]
    BadTransport,
    #[error("warden index out of range")]
    Index,
    /// The ciphertext given does not hash to the package's `cd_i`: a delivery fault, never a
    /// claim about the voter (SPEC.md "Custody").
    #[error("ciphertext does not match the package's cd_i")]
    CtMismatch,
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
    #[error("{got} acks, more than the {nu} committee members")]
    TooManyAcks { got: usize, nu: u8 },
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
    #[error("exclusion set does not follow from the Ready messages")]
    ExclusionMismatch,
    #[error("counted set digest does not recompute from the log and the exclusion set")]
    CountedSetMismatch,
    #[error("freeze ack is over another freeze")]
    FreezeMismatch,
    #[error("freeze certificate holds {got} acks, it needs {need} to nu")]
    IncompleteCertificate { got: usize, need: usize },
    #[error("{got} Ready messages, the freeze quorum is {need}")]
    TooFewReadys { got: usize, need: usize },
    #[error("Ready of index {index} lists {digest:02x?}, which is not a final package of the log")]
    NotFinal { index: u8, digest: [u8; 32] },
    #[error("complaint of index {index} against {digest:02x?}: {reason}")]
    BadComplaint {
        index: u8,
        digest: [u8; 32],
        reason: String,
    },
    /// An earlier version's complaint with no ballot policy to admit it: no verdict.
    #[error(
        "complaint of index {index} against {digest:02x?}: the election's ballot policy is \
         needed to check it"
    )]
    ComplaintNeedsPolicy { index: u8, digest: [u8; 32] },
    #[error("aggregate of index {index}: {reason}")]
    BadAggregate { index: u8, reason: String },
    #[error("the log holds {voters} distinct voter ids, over the voter cap {cap}")]
    VoterCap { voters: usize, cap: u32 },
    #[error("commitment sums do not match the freeze")]
    SumsMismatch,
    #[error("counted-set proof does not open the counted-set digest")]
    BadCountedProof,
    #[error("a freeze without a proofs root is verified, never signed")]
    LegacyFreeze,
    #[error("proofs root does not recompute from the counted bodies")]
    ProofsRootMismatch,
}
