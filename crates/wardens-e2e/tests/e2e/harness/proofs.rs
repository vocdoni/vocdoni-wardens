//! Stand-in ballot and tally proofs for verified elections. A ballot proof is a tagged hash of
//! the package digest and the voter's weight, so it binds every byte of the package (and so
//! `e`) and the census weight like the real ballot STARK; a tally proof reveals its witness
//! (see `WitnessTallyProver`).
use std::sync::Arc;

use wardens_crypto::{Digest, Fp, SharedKey, warden_stream};
use wardens_protocol::package::{BallotEnvelope, PACKAGE_VERSION, Package, pkg_digest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::tally_proof::{TallyEntry, TallyProofError, TallyProver, TallyVerifier};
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

/// A tally "proof" that reveals its witness: the counted-set digest, then every `K_v`. The
/// verifier recomputes each `X_v`, checks `h_v` and the sum, so a wrong sum is caught exactly
/// as a sound proof would catch it. Test-only: it hides nothing.
pub struct WitnessTallyProver;

impl TallyProver for WitnessTallyProver {
    fn prove(
        &self,
        _params: &ElectionParams,
        _index: u8,
        counted_set_digest: &Digest,
        _entries: &[TallyEntry],
        keys: &[SharedKey],
        _sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let mut out = counted_set_digest.to_vec();
        for k in keys {
            out.extend_from_slice(k.as_bytes());
        }
        Ok(out)
    }
}

pub struct WitnessTallyVerifier;

impl TallyVerifier for WitnessTallyVerifier {
    fn verify(
        &self,
        params: &ElectionParams,
        index: u8,
        counted_set_digest: &Digest,
        entries: &[TallyEntry],
        sums: &[Fp],
        proof: &[u8],
    ) -> Result<(), TallyProofError> {
        let bad = |why: &str| Err(TallyProofError::Invalid(why.into()));
        let Some((csd, keys)) = proof.split_first_chunk::<32>() else {
            return bad("short proof");
        };
        if csd != counted_set_digest || keys.len() != 32 * entries.len() {
            return bad("proof is for another counted set");
        }
        let nf = usize::from(params.num_fields);
        let mut total = vec![Fp::ZERO; nf];
        let (keys, _) = keys.as_chunks::<32>();
        for (entry, k) in entries.iter().zip(keys) {
            let key = SharedKey::from_bytes(*k);
            let (h, mask) = warden_stream(&key, &entry.ctx, index, nf);
            if h != entry.h {
                return bad("h does not match the key");
            }
            for ((t, e), m) in total.iter_mut().zip(&entry.e).zip(mask.iter()) {
                *t += *e - *m;
            }
        }
        if total != sums {
            return bad("sum does not match the entries");
        }
        Ok(())
    }
}

const PADDED: &[u8; 8] = b"PADDING!";

/// The witness proof padded to `.0` bytes, followed by its length and a marker.
pub struct PaddedTallyProver(pub usize);

impl TallyProver for PaddedTallyProver {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        counted_set_digest: &Digest,
        entries: &[TallyEntry],
        keys: &[SharedKey],
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let mut p =
            WitnessTallyProver.prove(params, index, counted_set_digest, entries, keys, sums)?;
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
        params: &ElectionParams,
        index: u8,
        counted_set_digest: &Digest,
        entries: &[TallyEntry],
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
        WitnessTallyVerifier.verify(params, index, counted_set_digest, entries, sums, inner)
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
        _params: &ElectionParams,
        _index: u8,
        _counted_set_digest: &Digest,
        _entries: &[TallyEntry],
        _keys: &[SharedKey],
        _sums: &[Fp],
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
        params: &ElectionParams,
        index: u8,
        counted_set_digest: &Digest,
        entries: &[TallyEntry],
        keys: &[SharedKey],
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        self.entered
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !(self.gate)() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        WitnessTallyProver.prove(params, index, counted_set_digest, entries, keys, sums)
    }
}

pub fn witness_prover() -> Option<Arc<dyn TallyProver>> {
    Some(Arc::new(WitnessTallyProver))
}

pub fn witness_verifier() -> Option<Arc<dyn TallyVerifier>> {
    Some(Arc::new(WitnessTallyVerifier))
}
