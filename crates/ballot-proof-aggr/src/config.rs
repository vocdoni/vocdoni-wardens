//! Aggregate profile and version byte (STATEMENT.md "Profiles"). One chunk of `C =
//! 2^chunk_log2` slots is proven per STARK; `version` is the body profile byte inside the
//! aggregate, distinct from [`AGGREGATE_VERSION`], the wire's first byte.

use ballot_sumcheck_proof::prover::VerifyError;
use wardens_circuit::config::{BALLOT_PROFILE, ConfigError, FriProfile};
use wardens_circuit::stark::StarkError;

use crate::wire::WireError;

/// Version byte of an `AggregateProof` (SPEC.md "Version constants"): the first byte of every
/// encoded aggregate, refused by the decoder when different.
pub const AGGREGATE_VERSION: u8 = 0x81;

/// The chunk's geometry plus a STARK profile. `stark` and `batch_pow_bits` are informational:
/// the aggregator proves with `ProverConfig::from_os()` and verifies with `PublicConfig::new()`
/// until the chunk's trace cells are measured and `security.rs` picks a FRI profile at the
/// chunk's `log_trace_length`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AggrProfile {
    pub name: &'static str,
    /// Body profile byte; distinct from [`AGGREGATE_VERSION`] so a second profile reuses the
    /// same wire format.
    pub version: u8,
    /// Log2 of the chunk's slot count `C`; a chunk carries at most `2^chunk_log2` ballots.
    pub chunk_log2: usize,
    /// Informational until the chunk's trace cells are measured and a FRI profile is chosen.
    pub stark: FriProfile,
    /// Informational until the profile search.
    pub batch_pow_bits: usize,
}

/// The one profile built: chunk size `2^7 = 128`, the lowest above
/// `wardens_circuit::config::MIN_TABLE_HEIGHT`. `stark` and `batch_pow_bits` are
/// informational (the aggregator uses `ProverConfig::from_os()` and `PublicConfig::new()`).
pub const DEFAULT_PROFILE: AggrProfile = AggrProfile {
    name: "aggr-v1",
    version: 0x01,
    chunk_log2: 7,
    stark: BALLOT_PROFILE,
    batch_pow_bits: 23,
};

/// Why an aggregate operation failed.
#[derive(Debug, thiserror::Error)]
pub enum AggrError {
    /// Profile byte inside the body differs from the verifier's.
    #[error("aggregate profile mismatch: proof byte {got:#x}, profile {expected:#x}")]
    Profile { expected: u8, got: u8 },
    /// Ballot count does not fit the chunk cap.
    #[error("aggregate chunk carries {got} ballots, at most {cap} allowed")]
    Shape { cap: usize, got: usize },
    /// Proof's `params_digest` field does not match the verifier's policy digest.
    #[error("params digest does not match the verifier's")]
    ParamsDigestMismatch,
    /// Proof's `count` disagrees with the caller's ballot list length.
    #[error("count field disagrees with ballot list length")]
    CountMismatch,
    /// A ballot proof failed the split verifier at the named slot.
    #[error("ballot at slot {slot} failed record extraction: {source}")]
    Record {
        slot: usize,
        #[source]
        source: VerifyError,
    },
    /// The chunk STARK refused the proof, or setup failed.
    #[error(transparent)]
    Stark(#[from] StarkError),
    /// Wire decoding failed.
    #[error(transparent)]
    Wire(#[from] WireError),
    /// Prover config could not be seeded (OS entropy failure).
    #[error(transparent)]
    Config(#[from] ConfigError),
}
