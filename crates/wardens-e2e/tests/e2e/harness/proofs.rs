//! Stand-in proofs for verified elections. A ballot proof hashes the package digest and the
//! census weight, so it binds both like the real ballot STARK.
use std::sync::Arc;

use wardens_crypto::Digest;
use wardens_protocol::package::{
    BallotEnvelope, Package, PackageLayout, full_pkg_digest, pkg_digest,
};
use wardens_protocol::params::{ElectionParams, Eligibility, PARAMS_VERSION};

/// `pkgDigest` (over the public form) of full-form `package` bytes: the receipt of a ballot the
/// tests built. Its shape is read off its length, which fixes `nu <= 16` and `nf <= 64` (a full
/// slot is 11,328 + 8·nf bytes); bytes of no shape get the digest of their raw bytes.
pub fn digest_of(package: &[u8]) -> Digest {
    let eid: Option<[u8; 32]> = package.get(1..33).and_then(|b| b.try_into().ok());
    for nu in 1..=16u8 {
        for nf in 1..=64u8 {
            let layout = PackageLayout {
                nu: usize::from(nu),
                nf: usize::from(nf),
            };
            if let Some(eid) = eid
                && layout.len() == package.len()
            {
                let params = ElectionParams {
                    version: PARAMS_VERSION,
                    election_id: eid,
                    organizer_nonce: [0; 32],
                    nu,
                    theta: 1,
                    quorum_q: 1,
                    num_fields: nf,
                    max_value: 1,
                    start: 0,
                    end: 1,
                    flags: 0,
                    organizer_pk: Vec::new(),
                    eligibility: Eligibility::Census {
                        root: [0; 32],
                        size: 1,
                    },
                    ballot_rules: [0; 32],
                    committee: Vec::new(),
                };
                if let Ok(d) = full_pkg_digest(&params, package) {
                    return d;
                }
            }
        }
    }
    pkg_digest(package)
}
use wardens_protocol::validator::{BallotValidator, ValidityError};

/// The proof the test validator accepts for these package bytes of a voter of weight 1.
pub fn test_proof(package: &[u8]) -> Vec<u8> {
    test_proof_for(package, 1)
}

/// The proof the test validator accepts for these full-form package bytes and census weight.
pub fn test_proof_for(package: &[u8], weight: u64) -> Vec<u8> {
    proof_of_digest(&digest_of(package), weight)
}

fn proof_of_digest(digest: &Digest, weight: u64) -> Vec<u8> {
    wardens_crypto::h("e2e-test-proof", &[digest, &weight.to_le_bytes()]).to_vec()
}

/// Attaches the valid test proof to every envelope.
pub fn with_proofs(mut envs: Vec<BallotEnvelope>) -> Vec<BallotEnvelope> {
    for e in &mut envs {
        e.validity_proof = Some(test_proof(&e.package));
    }
    envs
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
            Some(p) if p == proof_of_digest(&package.digest(), weight).as_slice() => Ok(()),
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
            Some(p) if p.starts_with(&proof_of_digest(&package.digest(), weight)) => Ok(()),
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
