//! Proven complaints of verified elections (SPEC.md "Verified tally"). A warden whose share of a
//! final package does not open proves so in zero knowledge and lists the package in its signed
//! `Ready`; a package is excluded only with such a proof. This crate ships no proof system;
//! wardens-complaint implements both traits. Every public input is rebuilt from the logged
//! public package and the verified key set, except `ct`, which comes from the blob and is
//! accepted only once it hashes to that package's `cd_i`.
//!
//! A complaint is one blob (D7): `0x03 || ct_i || seed || proof`, a proven decapsulation whose
//! public seed does not open the commitment, or `0x04 || ct_i || proof`, a proven malformed
//! ciphertext, which excludes the package on its own (R14). The public package holds only
//! `cd_i = H("kem-ct", ct_i)`, so the blob carries the ciphertext it is about.
use std::collections::BTreeSet;

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use wardens_crypto::lattice::{Commitment, Matrix, opens};
use wardens_crypto::{
    CT_LEN, Ciphertext, Digest, KemDecapsKey, KemSeed, WardenSigningKey, ballot_ctx, h,
    lattice_seed,
};
use zeroize::Zeroize;

use crate::ElectionId;
use crate::encoding::Writer;
use crate::error::TallyError;
use crate::package::{Package, kem_ct_digest};
use crate::params::{ElectionParams, TrustedWardens};
use crate::tags::{hash as ht, sig as st};
use crate::tally::{FinalManifest, verify_warden_sig};
use crate::wire::{MAX_COMPLAINT_INNER_PROOF_BYTES, MAX_COMPLAINT_PROOF_BYTES};

/// Blob tag of [`ComplaintClaim::Seed`]. The tags `0x01` and `0x02` of the blob without its
/// ciphertext are retired: refused, never reused.
pub const BLOB_SEED: u8 = 0x03;
/// Blob tag of [`ComplaintClaim::Malformed`].
pub const BLOB_MALFORMED: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ComplaintError {
    #[error("complaint blob over MAX_COMPLAINT_PROOF_BYTES")]
    TooLarge,
    #[error("no complaint verifier configured")]
    NoVerifier,
    #[error("invalid complaint proof: {0}")]
    Invalid(String),
    #[error("complaint prover failed: {0}")]
    Prover(String),
    #[error("the claimed seed opens the commitment: no complaint")]
    Opens,
    #[error("malformed complaint blob")]
    Blob,
    /// The verifier could not check the proof (a caught panic, a setup error): no verdict on
    /// the complaint or its warden.
    #[error("complaint check failed: {0}")]
    Internal(String),
    /// The proof is of an earlier complaint version, which only the election's ballot policy can
    /// admit, and none is bound: no verdict on the complaint.
    #[error("the election's ballot policy is needed to check this complaint")]
    NeedsPolicy,
}

/// What a complaint proves about warden `i`'s slot. `Seed(s)`: FIPS 203 decapsulation of `ct_i`
/// with the warden's key gives `K`, and `s = lattice_seed(K, ctx, i)`. `Malformed`: `ct_i` is
/// not a valid encryption, whatever `K` its implicit rejection yields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComplaintClaim {
    Seed([u8; 32]),
    Malformed,
}

/// `0x03 || ct || seed || proof` or `0x04 || ct || proof`.
pub fn encode_complaint(claim: &ComplaintClaim, ct: &Ciphertext, proof: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + CT_LEN + 32 + proof.len());
    match claim {
        ComplaintClaim::Seed(s) => {
            out.push(BLOB_SEED);
            out.extend_from_slice(ct.as_bytes());
            out.extend_from_slice(s);
        }
        ComplaintClaim::Malformed => {
            out.push(BLOB_MALFORMED);
            out.extend_from_slice(ct.as_bytes());
        }
    }
    out.extend_from_slice(proof);
    out
}

/// Strict decode of [`encode_complaint`]: a known tag, a whole ciphertext, a whole seed for a
/// seed claim, and a non-empty proof of at most `MAX_COMPLAINT_INNER_PROOF_BYTES`.
pub fn decode_complaint(
    blob: &[u8],
) -> Result<(ComplaintClaim, Ciphertext, &[u8]), ComplaintError> {
    let (&tag, rest) = blob.split_first().ok_or(ComplaintError::Blob)?;
    if tag != BLOB_SEED && tag != BLOB_MALFORMED {
        return Err(ComplaintError::Blob);
    }
    let (ct, rest) = rest
        .split_first_chunk::<CT_LEN>()
        .ok_or(ComplaintError::Blob)?;
    let ct = Ciphertext::from_slice(ct).map_err(|_| ComplaintError::Blob)?;
    let (claim, proof) = if tag == BLOB_SEED {
        let (seed, proof) = rest.split_first_chunk::<32>().ok_or(ComplaintError::Blob)?;
        (ComplaintClaim::Seed(*seed), proof)
    } else {
        (ComplaintClaim::Malformed, rest)
    };
    if proof.is_empty() || proof.len() > MAX_COMPLAINT_INNER_PROOF_BYTES {
        return Err(ComplaintError::Blob);
    }
    Ok((claim, ct, proof))
}

/// Warden side. Proves, with the ML-KEM-768 decapsulation key of `seed` private, the claim it
/// returns about warden `index`'s ciphertext `ct` (see [`ComplaintClaim`]). `ek` is the warden's
/// signed key. Use it through [`prove_complaint`], which refuses to publish a false claim.
pub trait ComplaintProver: Send + Sync {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        seed: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
    ) -> Result<(ComplaintClaim, Vec<u8>), ComplaintError>;
}

/// Hub, warden and verifier side of [`ComplaintProver`]: the proof of `claim` alone.
pub trait ComplaintVerifier: Send + Sync {
    /// Binds the election's ballot `policy` bytes to its authenticated `params` before its
    /// complaints are checked, for a verifier whose accepted proofs depend on the election's
    /// suite. A verifier of one suite ignores it.
    fn bind_policy(&self, _params: &ElectionParams, _policy: &[u8]) -> Result<(), ComplaintError> {
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify(
        &self,
        params: &ElectionParams,
        index: u8,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        claim: &ComplaintClaim,
        proof: &[u8],
    ) -> Result<(), ComplaintError>;
}

/// `(cd_i, ctx, commitment_i)` of warden `index` in a parsed package; `None` outside the
/// committee.
pub fn complaint_inputs(index: u8, pkg: &Package) -> Option<(Digest, Digest, &Commitment)> {
    let i = usize::from(index).checked_sub(1)?;
    let ctx = ballot_ctx(&pkg.election_id, &pkg.voter_id, &pkg.nonce);
    Some((pkg.cd(index)?, ctx, pkg.commitments.get(i)?))
}

/// `H("complaint-proof", blob)`: what a `Ready` signs for each complaint.
pub fn complaint_digest(blob: &[u8]) -> Digest {
    h(ht::COMPLAINT_PROOF, &[blob])
}

/// Warden `index`'s complaint blob against `pkg` about its own `ct`, which must hash to `cd_i`. A
/// `Seed` claim only for its own decapsulated seed that does not open the commitment; a
/// `Malformed` claim whatever its fallback key opens. No key or seed of it is ever encoded.
#[allow(clippy::too_many_arguments)]
pub fn prove_complaint(
    prover: &dyn ComplaintProver,
    params: &ElectionParams,
    matrix: &Matrix,
    index: u8,
    seed: &KemSeed,
    ek: &[u8],
    pkg: &Package,
    ct: &Ciphertext,
) -> Result<Vec<u8>, ComplaintError> {
    let (cd, ctx, c) = complaint_inputs(index, pkg)
        .ok_or_else(|| ComplaintError::Invalid("index outside the committee".into()))?;
    if kem_ct_digest(ct) != cd {
        return Err(ComplaintError::Invalid(
            "ciphertext does not hash to the package's cd_i".into(),
        ));
    }
    // A seed that opens the commitment is never published: refuse before spending a proof on it.
    // A ciphertext Decaps rejects gives a pseudorandom fallback seed, which opens only with
    // negligible probability.
    let own = lattice_seed(&KemDecapsKey::from_seed(seed).decaps(ct), &ctx, index);
    if opens(matrix, &own, &c.t0) {
        return Err(ComplaintError::Opens);
    }
    let (mut claim, proof) = prover.prove(params, index, seed, ek, ct, &ctx)?;
    if let ComplaintClaim::Seed(s) = &mut claim
        && !bool::from(s.ct_eq(&*own))
    {
        s.zeroize();
        return Err(ComplaintError::Prover(
            "seed claim is not the warden's decapsulation".into(),
        ));
    }
    Ok(encode_complaint(&claim, ct, &proof))
}

/// The size cap, the blob, its ciphertext against `cd_i` of the logged public package (before
/// any proof is checked), the proof (no verifier: refused), and for a `Seed` claim the public
/// check that the seed does not open the commitment: the one entry point of hub, wardens and
/// SDK. A `Malformed` claim excludes on its proof alone.
#[allow(clippy::too_many_arguments)]
pub fn verify_complaint(
    verifier: Option<&dyn ComplaintVerifier>,
    params: &ElectionParams,
    matrix: &Matrix,
    index: u8,
    ek: &[u8],
    pkg: &Package,
    blob: &[u8],
) -> Result<(), ComplaintError> {
    if blob.len() > MAX_COMPLAINT_PROOF_BYTES {
        return Err(ComplaintError::TooLarge);
    }
    let (claim, ct, proof) = decode_complaint(blob)?;
    let (cd, ctx, c) = complaint_inputs(index, pkg)
        .ok_or_else(|| ComplaintError::Invalid("index outside the committee".into()))?;
    // SPEC.md "Complaint proving": the blob's ciphertext is the package's, or the complaint is
    // about something else.
    if kem_ct_digest(&ct) != cd {
        return Err(ComplaintError::Invalid(
            "ciphertext does not hash to the package's cd_i".into(),
        ));
    }
    let verifier = verifier.ok_or(ComplaintError::NoVerifier)?;
    if let ComplaintClaim::Seed(s) = &claim
        && opens(matrix, s, &c.t0)
    {
        return Err(ComplaintError::Opens);
    }
    verifier.verify(params, index, ek, &ct, &ctx, &claim, proof)
}

/// Warden `index` is still proving `remaining` complaints before it can sign its Ready. Signed,
/// so only the warden itself keeps the hub waiting for it, not whoever holds its session; the
/// signed `issued_at` (unix ms) lets the hub refuse a replayed one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyProgress {
    pub election_id: ElectionId,
    pub index: u8,
    pub manifest_head: Digest,
    pub remaining: u32,
    pub issued_at: u64,
    pub sig: Vec<u8>,
}

/// Body of tag `ready-progress`: `election_id || i || manifest_head || remaining || issued_at`.
pub fn progress_body(
    election_id: &ElectionId,
    index: u8,
    manifest_head: &Digest,
    remaining: u32,
    issued_at: u64,
) -> Vec<u8> {
    let mut w = Writer::with_capacity(77);
    w.raw(election_id)
        .u8(index)
        .raw(manifest_head)
        .u32(remaining)
        .u64(issued_at);
    w.finish()
}

impl ReadyProgress {
    pub fn create<R: CryptoRng + ?Sized>(
        manifest: &FinalManifest,
        index: u8,
        remaining: u32,
        issued_at: u64,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<ReadyProgress, wardens_crypto::CryptoError> {
        let (eid, head) = (manifest.election_id, manifest.manifest_head);
        let sig = sk.sign(
            st::READY_PROGRESS,
            &progress_body(&eid, index, &head, remaining, issued_at),
            rng,
        )?;
        Ok(ReadyProgress {
            election_id: eid,
            index,
            manifest_head: head,
            remaining,
            issued_at,
            sig,
        })
    }

    /// Of `params`' election and signed by committee `index`.
    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), TallyError> {
        if self.election_id != params.election_id {
            return Err(TallyError::MismatchedInputs);
        }
        let body = progress_body(
            &self.election_id,
            self.index,
            &self.manifest_head,
            self.remaining,
            self.issued_at,
        );
        verify_warden_sig(
            params,
            trusted,
            self.index,
            st::READY_PROGRESS,
            &body,
            &self.sig,
        )
    }
}

/// Body of tag `complaint-upload`: `election_id || i || pkgDigest || H("complaint-proof",
/// blob)`. The hub refuses a warden only on a blob it signed this way (SPEC.md
/// "Admission-time complaints").
pub fn upload_body(election_id: &ElectionId, index: u8, digest: &Digest, blob: &[u8]) -> Vec<u8> {
    let mut w = Writer::with_capacity(97);
    w.raw(election_id)
        .u8(index)
        .raw(digest)
        .raw(&complaint_digest(blob));
    w.finish()
}

/// Warden `index`'s signature over the upload of complaint `blob` against package `digest`.
pub fn sign_upload<R: CryptoRng + ?Sized>(
    election_id: &ElectionId,
    index: u8,
    digest: &Digest,
    blob: &[u8],
    sk: &WardenSigningKey,
    rng: &mut R,
) -> Result<Vec<u8>, wardens_crypto::CryptoError> {
    sk.sign(
        st::COMPLAINT_UPLOAD,
        &upload_body(election_id, index, digest, blob),
        rng,
    )
}

/// The upload of `blob` is signed by committee `index` of `params`' election.
pub fn verify_upload(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    index: u8,
    digest: &Digest,
    blob: &[u8],
    sig: &[u8],
) -> Result<(), TallyError> {
    let body = upload_body(&params.election_id, index, digest, blob);
    verify_warden_sig(params, trusted, index, st::COMPLAINT_UPLOAD, &body, sig)
}

/// One complaint: `blob` hashes to the digest signed in `entry` and verifies against `ek`
/// (warden `index`'s key from a verified key set) and the logged package `pkg`.
#[allow(clippy::too_many_arguments)]
pub fn check_entry(
    params: &ElectionParams,
    matrix: &Matrix,
    index: u8,
    entry: &ReadyEntry,
    ek: &[u8],
    pkg: &Package,
    blob: &[u8],
    verifier: Option<&dyn ComplaintVerifier>,
) -> Result<(), TallyError> {
    let bad = |reason: &dyn core::fmt::Display| TallyError::BadComplaint {
        index,
        digest: entry.digest,
        reason: reason.to_string(),
    };
    if complaint_digest(blob) != entry.proof_digest {
        return Err(bad(&"proof is not the signed one"));
    }
    verify_complaint(verifier, params, matrix, index, ek, pkg, blob).map_err(|e| match e {
        ComplaintError::NeedsPolicy => TallyError::ComplaintNeedsPolicy {
            index,
            digest: entry.digest,
        },
        e => bad(&e),
    })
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

/// Why [`Ready::check`] refused a Ready.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadyRefusal {
    /// Of another election, or not signed by committee `index`: nothing is known of its warden.
    #[error("unauthenticated Ready: {0}")]
    Unauthenticated(TallyError),
    /// Signed by committee `index` for this election, but bound to another manifest, not sorted
    /// and distinct, or listing a package that is not final.
    #[error("signed Ready is invalid: {0}")]
    SignedInvalid(TallyError),
}

impl ReadyRefusal {
    pub fn into_error(self) -> TallyError {
        match self {
            ReadyRefusal::Unauthenticated(e) | ReadyRefusal::SignedInvalid(e) => e,
        }
    }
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
        self.check(params, trusted, manifest, finals)
            .map_err(ReadyRefusal::into_error)
    }

    /// [`Ready::verify`], the signature first: only a Ready its warden signed for this election
    /// can be [`ReadyRefusal::SignedInvalid`], the one refusal that says something about it.
    pub fn check(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
        manifest: &FinalManifest,
        finals: &BTreeSet<Digest>,
    ) -> Result<(), ReadyRefusal> {
        if self.election_id != params.election_id {
            return Err(ReadyRefusal::Unauthenticated(TallyError::MismatchedInputs));
        }
        let body = ready_body(
            &self.election_id,
            self.index,
            self.batch_count,
            &self.manifest_head,
            &self.unopenable,
        );
        verify_warden_sig(params, trusted, self.index, st::READY, &body, &self.sig)
            .map_err(ReadyRefusal::Unauthenticated)?;
        if manifest.election_id != params.election_id
            || (self.batch_count, self.manifest_head)
                != (manifest.batch_count, manifest.manifest_head)
            || !self
                .unopenable
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.digest < b.digest))
        {
            return Err(ReadyRefusal::SignedInvalid(TallyError::MismatchedInputs));
        }
        if let Some(d) = self.digests().find(|d| !finals.contains(*d)) {
            return Err(ReadyRefusal::SignedInvalid(TallyError::NotFinal {
                index: self.index,
                digest: *d,
            }));
        }
        Ok(())
    }

    pub fn entry(&self, digest: &Digest) -> Option<&ReadyEntry> {
        self.unopenable
            .binary_search_by_key(digest, |e| e.digest)
            .ok()
            .and_then(|i| self.unopenable.get(i))
    }
}
