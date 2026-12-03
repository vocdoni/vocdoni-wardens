//! Pluggable ballot validity (D6.2). Milestone 1 ships only `NoProofValidator`.
use thiserror::Error;

use crate::package::Package;
use crate::params::ElectionParams;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidityError {
    #[error("this validator does not accept validity proofs")]
    UnexpectedProof,
    #[error("invalid validity proof: {0}")]
    Invalid(String),
}

pub trait BallotValidator: Send + Sync {
    fn check(
        &self,
        params: &ElectionParams,
        package: &Package,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError>;
}

/// Accepts every well-formed package that carries no proof (honest-voter milestone).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoProofValidator;

impl BallotValidator for NoProofValidator {
    fn check(
        &self,
        _params: &ElectionParams,
        _package: &Package,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        match proof {
            None => Ok(()),
            Some(_) => Err(ValidityError::UnexpectedProof),
        }
    }
}
