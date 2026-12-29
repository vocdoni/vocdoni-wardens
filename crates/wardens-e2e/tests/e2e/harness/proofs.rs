//! The shared fake ballot proof (`wardens_ballot::testing`), bound to the election, the package
//! digest and the census weight like the real ballot STARK, and validators that check it
//! otherwise.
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
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::testing::{DigestBoundProof, fake_proof};
use wardens_ballot::validator::PolicyValidator;
use wardens_protocol::validator::{BallotValidator, ValidityError};

/// The fake proof (`wardens_ballot::testing`) of full-form `package` bytes at census `weight`.
pub fn proof_for(params: &ElectionParams, package: &[u8], weight: u64) -> Vec<u8> {
    fake_proof(&params.election_id, &digest_of(package), weight)
}

/// `envs` without their proofs.
pub fn without_proofs(mut envs: Vec<BallotEnvelope>) -> Vec<BallotEnvelope> {
    for e in &mut envs {
        e.validity_proof = None;
    }
    envs
}

/// A proof check other than the fake's exact match; registration, `serves`, `max_weight` and
/// `check_census` stay [`DigestBoundProof`]'s, so policies are checked as in production.
#[derive(Clone, Copy)]
pub enum ProofCheck {
    /// A careless hub: every ballot of a registered election passes, with or without a proof.
    AcceptAll,
    /// A proof that starts with the fake proof passes: lets a test pad proofs.
    Prefix,
}

pub struct Special {
    check: ProofCheck,
    fake: DigestBoundProof,
}

/// A validator of `check` over a fresh registry.
pub fn special(check: ProofCheck) -> Arc<dyn PolicyValidator> {
    Arc::new(Special {
        check,
        fake: DigestBoundProof::new(),
    })
}

impl BallotValidator for Special {
    fn check(
        &self,
        params: &ElectionParams,
        package: &Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        self.fake.serves(params)?;
        let want = fake_proof(&params.election_id, &package.digest(), weight);
        match (self.check, proof) {
            (ProofCheck::AcceptAll, _) => Ok(()),
            (ProofCheck::Prefix, Some(p)) if p.starts_with(&want) => Ok(()),
            (ProofCheck::Prefix, _) => Err(ValidityError::Invalid(
                "proof is not for this package".into(),
            )),
        }
    }

    fn serves(&self, params: &ElectionParams) -> Result<(), ValidityError> {
        self.fake.serves(params)
    }

    fn max_weight(&self, params: &ElectionParams) -> Option<u64> {
        self.fake.max_weight(params)
    }

    fn check_census(
        &self,
        params: &ElectionParams,
        census: &[wardens_protocol::params::CensusEntry],
    ) -> Result<(), ValidityError> {
        self.fake.check_census(params, census)
    }
}

impl PolicyValidator for Special {
    fn register(&self, policy: &StarkElectionParams) -> Result<(), ValidityError> {
        self.fake.register(policy)
    }

    fn unregister(&self, election_id: &wardens_protocol::ElectionId) {
        self.fake.unregister(election_id)
    }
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
