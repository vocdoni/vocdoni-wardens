//! Pluggable ballot validity (D6.2). The protocol ships no validator: the daemons inject the
//! ballot STARK's, tests a fake (`wardens_ballot::testing::DigestBoundProof`).
use thiserror::Error;

use crate::package::Package;
use crate::params::{CensusEntry, ElectionParams};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidityError {
    #[error("invalid validity proof: {0}")]
    Invalid(String),
}

pub trait BallotValidator: Send + Sync {
    /// `weight` is the voter's eligibility weight; a proof made for another weight must fail. A
    /// validator refuses `params` whose `ballot_rules` are not the rules it checks.
    fn check(
        &self,
        params: &ElectionParams,
        package: &Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError>;

    /// Whether this validator serves an election with `params`. The hub refuses to create, and a
    /// warden to key, an election it does not serve, before any ballot or key exists.
    fn serves(&self, params: &ElectionParams) -> Result<(), ValidityError>;

    /// The largest weight a ballot of `params` may carry, `None` if it serves no such election:
    /// a census with a heavier voter is refused at creation and at the key ceremony.
    fn max_weight(&self, params: &ElectionParams) -> Option<u64>;

    /// This validator's own check of a census election's census, run with `max_weight` at
    /// creation and at the key ceremony (SPEC.md "Eligibility and election setup order").
    fn check_census(
        &self,
        params: &ElectionParams,
        census: &[CensusEntry],
    ) -> Result<(), ValidityError>;
}

/// Ceiling of the threads a batch check verifies ballot proofs on; `parallel::threads` takes the
/// smaller of it and the machine's parallelism, so a large host does not oversubscribe memory.
pub const MAX_PROOF_THREADS: usize = 32;
