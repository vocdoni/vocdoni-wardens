//! Stand-in ballot and tally proofs for verified elections. A ballot proof is a tagged hash of
//! the package digest, so it binds every byte of the package (and so `e`) like the real ballot
//! STARK; a tally proof reveals its witness (`wardens_protocol::testing`).
use std::sync::Arc;

use wardens_crypto::{Digest, Fp, SharedKey};
use wardens_protocol::package::{BallotEnvelope, PACKAGE_VERSION, Package, pkg_digest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::tally_proof::{TallyProofError, TallyProver, TallyStatement, TallyVerifier};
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
    out.extend_from_slice(&p.handle);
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

/// Accepts a proof that starts with [`test_proof`] of the package: lets a test pad proofs.
pub struct PrefixProofValidator;

impl BallotValidator for PrefixProofValidator {
    fn check(
        &self,
        _params: &ElectionParams,
        package: &Package,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        match proof {
            Some(p) if p.starts_with(&test_proof(&canonical(package))) => Ok(()),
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
        _proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        Ok(())
    }
}

pub fn digest_validator() -> Option<Arc<dyn BallotValidator>> {
    Some(Arc::new(DigestProofValidator))
}

pub use wardens_protocol::testing::{WitnessTallyProver, WitnessTallyVerifier};

const PADDED: &[u8; 8] = b"PADDING!";

/// The witness proof padded to `.0` bytes, followed by its length and a marker.
pub struct PaddedTallyProver(pub usize);

impl TallyProver for PaddedTallyProver {
    fn prove(
        &self,
        st: &TallyStatement<'_>,
        keys: &[SharedKey],
        zero_keys: &[SharedKey],
        flag_key: &Digest,
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let mut p = WitnessTallyProver.prove(st, keys, zero_keys, flag_key, sums)?;
        let n = p.len() as u64;
        p.resize(self.0, 0xAB);
        p.extend_from_slice(&n.to_le_bytes());
        p.extend_from_slice(PADDED);
        Ok(p)
    }
}

/// [`WitnessTallyVerifier`] that strips the padding of [`PaddedTallyProver`] first.
pub struct PaddedTallyVerifier;

impl TallyVerifier for PaddedTallyVerifier {
    fn verify(
        &self,
        st: &TallyStatement<'_>,
        sums: &[Fp],
        proof: &[u8],
    ) -> Result<(), TallyProofError> {
        let inner = match proof.strip_suffix(PADDED.as_slice()) {
            Some(rest) => {
                let (body, len) = rest.split_at(rest.len().saturating_sub(8));
                let n = u64::from_le_bytes(len.try_into().unwrap_or([0xFF; 8]));
                body.get(..n as usize)
                    .ok_or(TallyProofError::Invalid("bad padding".into()))?
            }
            None => proof,
        };
        WitnessTallyVerifier.verify(st, sums, inner)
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
        h: &Digest,
    ) -> Result<Vec<u8>, wardens_protocol::complaint::ComplaintError> {
        std::thread::sleep(self.0);
        wardens_protocol::complaint_testing::TagComplaintProver
            .prove(params, index, seed, ek, ct, ctx, h)
    }
}

/// A warden's prover that returns bytes no verifier accepts.
pub struct GarbageTallyProver;

impl TallyProver for GarbageTallyProver {
    fn prove(
        &self,
        _: &TallyStatement<'_>,
        _: &[SharedKey],
        _: &[SharedKey],
        _: &Digest,
        _: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        Ok(vec![0xA5; 64])
    }
}

/// Holds `prove` until `gate` holds (polled every 50 ms, at most 120 s), then proves with the
/// witness prover. Orders a warden's partial after an observable state instead of a grace
/// period, or keeps it proving for as long as a test needs.
pub struct GatedProver {
    pub gate: Arc<dyn Fn() -> bool + Send + Sync>,
    /// How many `prove` calls started.
    pub entered: Arc<std::sync::atomic::AtomicUsize>,
}

impl GatedProver {
    pub fn new(gate: impl Fn() -> bool + Send + Sync + 'static) -> GatedProver {
        GatedProver {
            gate: Arc::new(gate),
            entered: Arc::default(),
        }
    }
}

impl TallyProver for GatedProver {
    fn prove(
        &self,
        st: &TallyStatement<'_>,
        keys: &[SharedKey],
        zero_keys: &[SharedKey],
        flag_key: &Digest,
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        self.entered
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !(self.gate)() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        WitnessTallyProver.prove(st, keys, zero_keys, flag_key, sums)
    }
}

pub fn witness_prover() -> Option<Arc<dyn TallyProver>> {
    Some(Arc::new(WitnessTallyProver))
}

pub fn witness_verifier() -> Option<Arc<dyn TallyVerifier>> {
    Some(Arc::new(WitnessTallyVerifier))
}
