//! Stand-in proofs for verified elections. A ballot proof hashes the package digest and the
//! census weight, so it binds both like the real ballot STARK.
use std::sync::Arc;

use wardens_crypto::Digest;
use wardens_protocol::package::{BallotEnvelope, PACKAGE_VERSION, Package, pkg_digest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::validator::{BallotValidator, ValidityError};

/// The proof the test validator accepts for these package bytes of a voter of weight 1.
pub fn test_proof(package: &[u8]) -> Vec<u8> {
    test_proof_for(package, 1)
}

/// The proof the test validator accepts for these package bytes and census weight.
pub fn test_proof_for(package: &[u8], weight: u64) -> Vec<u8> {
    wardens_crypto::h(
        "e2e-test-proof",
        &[&pkg_digest(package), &weight.to_le_bytes()],
    )
    .to_vec()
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
    for (ct, c) in p.cts.iter().zip(&p.commitments) {
        out.extend_from_slice(ct.as_bytes());
        c.write(&mut out);
    }
    out
}

/// Accepts a proof iff it equals [`test_proof_for`] of the package and weight.
pub struct DigestProofValidator;

impl BallotValidator for DigestProofValidator {
    fn check(
        &self,
        _params: &ElectionParams,
        package: &Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        match proof {
            Some(p) if p == test_proof_for(&canonical(package), weight).as_slice() => Ok(()),
            Some(_) => Err(ValidityError::Invalid(
                "proof is not for this package".into(),
            )),
            None => Err(ValidityError::Invalid("missing proof".into())),
        }
    }
}

/// Accepts a proof that starts with [`test_proof_for`] of the package and weight: lets a test
/// pad proofs.
pub struct PrefixProofValidator;

impl BallotValidator for PrefixProofValidator {
    fn check(
        &self,
        _params: &ElectionParams,
        package: &Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        match proof {
            Some(p) if p.starts_with(&test_proof_for(&canonical(package), weight)) => Ok(()),
            _ => Err(ValidityError::Invalid(
                "proof is not for this package".into(),
            )),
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
        _weight: u64,
        _proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        Ok(())
    }
}

pub fn digest_validator() -> Option<Arc<dyn BallotValidator>> {
    Some(Arc::new(DigestProofValidator))
}

/// The test complaint prover, taking `.0` per proof (a slow warden).
pub struct SlowComplaintProver(pub std::time::Duration);

impl wardens_protocol::complaint::ComplaintProver for SlowComplaintProver {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        seed: &wardens_crypto::KemSeed,
        ek: &[u8],
        ct: &wardens_crypto::Ciphertext,
        ctx: &Digest,
    ) -> Result<
        (wardens_protocol::complaint::ComplaintClaim, Vec<u8>),
        wardens_protocol::complaint::ComplaintError,
    > {
        std::thread::sleep(self.0);
        wardens_protocol::complaint_testing::TagComplaintProver
            .prove(params, index, seed, ek, ct, ctx)
    }
}
