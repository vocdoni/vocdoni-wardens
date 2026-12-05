//! Proven complaints of verified elections (README "Verified tally"). A warden that cannot open
//! its share of a final package proves so in zero knowledge and lists the package in its signed
//! `Ready`; a package is excluded only with such a proof. This repository ships no proof
//! system; one implements both traits. Every public input is rebuilt by the checker from the
//! logged package and the verified key set, never taken from the prover.
use std::collections::BTreeSet;

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wardens_crypto::{Ciphertext, Digest, KemSeed, WardenSigningKey, ballot_ctx, h};

use crate::ElectionId;
use crate::encoding::Writer;
use crate::error::TallyError;
use crate::package::Package;
use crate::params::{ElectionParams, TrustedWardens};
use crate::tags::{hash as ht, sig as st};
use crate::tally::{FinalManifest, verify_warden_sig};
use crate::wire::MAX_COMPLAINT_PROOF_BYTES;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ComplaintError {
    #[error("complaint proof over MAX_COMPLAINT_PROOF_BYTES")]
    TooLarge,
    #[error("no complaint verifier configured")]
    NoVerifier,
    #[error("invalid complaint proof: {0}")]
    Invalid(String),
    #[error("complaint prover failed: {0}")]
    Prover(String),
}

/// Warden side. Proves, with the ML-KEM-768 decapsulation key of `seed` private, that warden
/// `index`'s decapsulation of `ct` gives no `K` with `SHAKE256(76 02 04 i || K || ctx)[0..32]
/// == h` (relation C1 of the proven-complaints design). `ek` is the warden's signed key.
pub trait ComplaintProver: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        seed: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        h: &Digest,
    ) -> Result<Vec<u8>, ComplaintError>;
}

/// Hub, warden and verifier side of [`ComplaintProver`].
pub trait ComplaintVerifier: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn verify(
        &self,
        params: &ElectionParams,
        index: u8,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        h: &Digest,
        proof: &[u8],
    ) -> Result<(), ComplaintError>;
}

/// `(ct_i, ctx, h_i)` of warden `index` in a parsed package; `None` outside the committee.
pub fn complaint_inputs(index: u8, pkg: &Package) -> Option<(&Ciphertext, Digest, &Digest)> {
    let i = usize::from(index).checked_sub(1)?;
    let ctx = ballot_ctx(&pkg.election_id, &pkg.voter_id, &pkg.nonce);
    Some((pkg.cts.get(i)?, ctx, pkg.h.get(i)?))
}

/// `H("complaint-proof", proof)`: what a `Ready` signs for each complaint.
pub fn complaint_digest(proof: &[u8]) -> Digest {
    h(ht::COMPLAINT_PROOF, &[proof])
}

/// The size cap, then `verifier` (none: refused): the one entry point of hub, wardens and SDK.
pub fn verify_complaint(
    verifier: Option<&dyn ComplaintVerifier>,
    params: &ElectionParams,
    index: u8,
    ek: &[u8],
    pkg: &Package,
    proof: &[u8],
) -> Result<(), ComplaintError> {
    if proof.len() > MAX_COMPLAINT_PROOF_BYTES {
        return Err(ComplaintError::TooLarge);
    }
    let verifier = verifier.ok_or(ComplaintError::NoVerifier)?;
    let (ct, ctx, hi) = complaint_inputs(index, pkg)
        .ok_or_else(|| ComplaintError::Invalid("index outside the committee".into()))?;
    verifier.verify(params, index, ek, ct, &ctx, hi, proof)
}

/// Warden `index` is still proving `remaining` complaints before it can sign its Ready. Sent on
/// the authenticated session, so the hub keeps waiting for a warden that makes progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyProgress {
    pub election_id: ElectionId,
    pub index: u8,
    pub manifest_head: Digest,
    pub remaining: u32,
}

/// One complaint: `proof` hashes to the digest signed in `entry` and verifies against `ek`
/// (warden `index`'s key from a verified key set) and the logged package `pkg`.
pub fn check_entry(
    params: &ElectionParams,
    index: u8,
    entry: &ReadyEntry,
    ek: &[u8],
    pkg: &Package,
    proof: &[u8],
    verifier: Option<&dyn ComplaintVerifier>,
) -> Result<(), TallyError> {
    let bad = |reason: &dyn core::fmt::Display| TallyError::BadComplaint {
        index,
        digest: entry.digest,
        reason: reason.to_string(),
    };
    if complaint_digest(proof) != entry.proof_digest {
        return Err(bad(&"proof is not the signed one"));
    }
    verify_complaint(verifier, params, index, ek, pkg, proof).map_err(|e| bad(&e))
}

/// One listed package of a [`Ready`] and the digest of its complaint proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyEntry {
    pub digest: Digest,
    pub proof_digest: Digest,
}

/// Body of tag `ready`: `election_id || i || batch_count || manifest_head || count ||
/// (pkgDigest || proof_digest)*`, sorted by `pkgDigest`.
pub fn ready_body(
    election_id: &ElectionId,
    index: u8,
    batch_count: u32,
    manifest_head: &Digest,
    unopenable: &[ReadyEntry],
) -> Vec<u8> {
    let mut w = Writer::with_capacity(73 + 64 * unopenable.len());
    w.raw(election_id)
        .u8(index)
        .u32(batch_count)
        .raw(manifest_head)
        .len_prefix(unopenable.len());
    for e in unopenable {
        w.raw(&e.digest).raw(&e.proof_digest);
    }
    w.finish()
}

/// Warden `index`'s signed list `L_i` of the final packages of the manifest log it cannot open,
/// each with the digest of its complaint proof. A warden signs one per election.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ready {
    pub election_id: ElectionId,
    pub index: u8,
    pub batch_count: u32,
    pub manifest_head: Digest,
    pub unopenable: Vec<ReadyEntry>,
    pub sig: Vec<u8>,
}

impl Ready {
    /// Sorts `unopenable` by package digest; a repeated digest is a caller error.
    pub fn create<R: CryptoRng + ?Sized>(
        manifest: &FinalManifest,
        index: u8,
        mut unopenable: Vec<ReadyEntry>,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<Ready, wardens_crypto::CryptoError> {
        unopenable.sort_unstable_by_key(|e| e.digest);
        let body = ready_body(
            &manifest.election_id,
            index,
            manifest.batch_count,
            &manifest.manifest_head,
            &unopenable,
        );
        let sig = sk.sign(st::READY, &body, rng)?;
        Ok(Ready {
            election_id: manifest.election_id,
            index,
            batch_count: manifest.batch_count,
            manifest_head: manifest.manifest_head,
            unopenable,
            sig,
        })
    }

    pub fn digests(&self) -> impl Iterator<Item = &Digest> {
        self.unopenable.iter().map(|e| &e.digest)
    }

    /// Bound to `manifest`, a sorted list of distinct packages that are all in `finals` (the
    /// final package of each voter in the manifest log), and signed by committee `index`.
    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
        manifest: &FinalManifest,
        finals: &BTreeSet<Digest>,
    ) -> Result<(), TallyError> {
        if self.election_id != params.election_id
            || manifest.election_id != params.election_id
            || (self.batch_count, self.manifest_head)
                != (manifest.batch_count, manifest.manifest_head)
            || !self
                .unopenable
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.digest < b.digest))
        {
            return Err(TallyError::MismatchedInputs);
        }
        if let Some(d) = self.digests().find(|d| !finals.contains(*d)) {
            return Err(TallyError::NotFinal {
                index: self.index,
                digest: *d,
            });
        }
        let body = ready_body(
            &self.election_id,
            self.index,
            self.batch_count,
            &self.manifest_head,
            &self.unopenable,
        );
        verify_warden_sig(params, trusted, self.index, st::READY, &body, &self.sig)
    }

    pub fn entry(&self, digest: &Digest) -> Option<&ReadyEntry> {
        self.unopenable
            .binary_search_by_key(digest, |e| e.digest)
            .ok()
            .and_then(|i| self.unopenable.get(i))
    }
}
