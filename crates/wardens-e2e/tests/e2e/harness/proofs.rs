//! Stand-in ballot proofs for verified elections: a proof is a tagged hash of the package
//! digest, so it binds every byte of the package (and so `e`) like the real ballot STARK.
use std::sync::Arc;

use wardens_protocol::package::{BallotEnvelope, PACKAGE_VERSION, Package, pkg_digest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::validator::{BallotValidator, ValidityError};

/// The proof the test validator accepts for these package bytes.
pub fn test_proof(package: &[u8]) -> Vec<u8> {
    wardens_crypto::h("e2e-test-proof", &[&pkg_digest(package)]).to_vec()
}

/// Attaches the valid test proof to every envelope.
pub fn with_proofs(mut envs: Vec<BallotEnvelope>) -> Vec<BallotEnvelope> {
    for e in &mut envs {
        e.validity_proof = Some(test_proof(&e.package));
    }
    envs
}

/// The CanonicalPackage bytes of a parsed package (inverse of `parse_package`).
fn canonical(p: &Package) -> Vec<u8> {
    let mut out = vec![PACKAGE_VERSION];
    out.extend_from_slice(&p.election_id);
    out.extend_from_slice(&p.voter_id);
    out.extend_from_slice(&p.nonce);
    for e in &p.e {
        out.extend_from_slice(&e.to_le_bytes());
    }
    for ct in &p.cts {
        out.extend_from_slice(ct.as_bytes());
    }
    for h in &p.h {
        out.extend_from_slice(h);
    }
    out
}

/// Accepts a proof iff it equals [`test_proof`] of the package.
pub struct DigestProofValidator;

impl BallotValidator for DigestProofValidator {
    fn check(
        &self,
        _params: &ElectionParams,
        package: &Package,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        match proof {
            Some(p) if p == test_proof(&canonical(package)).as_slice() => Ok(()),
            Some(_) => Err(ValidityError::Invalid(
                "proof is not for this package".into(),
            )),
            None => Err(ValidityError::Invalid("missing proof".into())),
        }
    }
}

/// A careless hub's validator: every ballot passes, with or without a proof.
pub struct AcceptAllValidator;

impl BallotValidator for AcceptAllValidator {
    fn check(
        &self,
        _params: &ElectionParams,
        _package: &Package,
        _proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        Ok(())
    }
}

pub fn digest_validator() -> Option<Arc<dyn BallotValidator>> {
    Some(Arc::new(DigestProofValidator))
}
