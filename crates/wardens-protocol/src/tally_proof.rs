//! Pluggable tally proofs of verified elections (README "Verified tally"). This repository ships
//! no proof system; one implements both traits. Every public input is rebuilt by the checking
//! party from its own copy of the log, never taken from the prover.
use thiserror::Error;
use wardens_crypto::{Digest, Fp, SharedKey, ballot_ctx, h};

use crate::error::PackageError;
use crate::package::{Package, parse_package};
use crate::params::ElectionParams;
use crate::tags::hash as ht;
use crate::wire::MAX_TALLY_PROOF_BYTES;

/// One counted package as warden `i` sees it: `ctx`, its `e_{i,1..nf}` lanes and `h_i`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TallyEntry {
    pub ctx: Digest,
    pub e: Vec<Fp>,
    pub h: Digest,
}

impl TallyEntry {
    /// Warden `index`'s entry of a parsed package; `None` for an index outside the committee.
    pub fn from_package(params: &ElectionParams, index: u8, pkg: &Package) -> Option<TallyEntry> {
        let nf = usize::from(params.num_fields);
        let i = usize::from(index).checked_sub(1)?;
        Some(TallyEntry {
            ctx: ballot_ctx(&pkg.election_id, &pkg.voter_id, &pkg.nonce),
            e: pkg.e.get(i * nf..(i + 1) * nf)?.to_vec(),
            h: *pkg.h.get(i)?,
        })
    }
}

/// The [`TallyEntry`] of warden `index` for these package bytes (strict parse).
pub fn tally_entry(
    params: &ElectionParams,
    index: u8,
    package: &[u8],
) -> Result<TallyEntry, PackageError> {
    let pkg = parse_package(params, package)?;
    TallyEntry::from_package(params, index, &pkg).ok_or(PackageError::KeyCount)
}

/// `H("tally-proof", proof)`: what a proven partial signs instead of the proof bytes.
pub fn proof_digest(proof: &[u8]) -> Digest {
    h(ht::TALLY_PROOF, &[proof])
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TallyProofError {
    #[error("tally proof over MAX_TALLY_PROOF_BYTES")]
    TooLarge,
    #[error("invalid tally proof: {0}")]
    Invalid(String),
    #[error("tally prover failed: {0}")]
    Prover(String),
}

/// Warden side. Proves, with `keys` private, that for every entry `v`:
/// `X_v = SHAKE256(76 02 04 i || K_v || ctx_v)`, `h_v = X_v[0..32]`, and
/// `sums = Σ_v (e_v - mask(X_v))`. `keys[v]` is the decapsulated key of `entries[v]`.
pub trait TallyProver: Send + Sync {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        counted_set_digest: &Digest,
        entries: &[TallyEntry],
        keys: &[SharedKey],
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError>;
}

/// Hub and verifier side of [`TallyProver`].
pub trait TallyVerifier: Send + Sync {
    fn verify(
        &self,
        params: &ElectionParams,
        index: u8,
        counted_set_digest: &Digest,
        entries: &[TallyEntry],
        sums: &[Fp],
        proof: &[u8],
    ) -> Result<(), TallyProofError>;
}

/// The size cap, then `verifier`: the one entry point the hub and the SDK use.
pub fn verify_tally_proof(
    verifier: &dyn TallyVerifier,
    params: &ElectionParams,
    index: u8,
    counted_set_digest: &Digest,
    entries: &[TallyEntry],
    sums: &[Fp],
    proof: &[u8],
) -> Result<(), TallyProofError> {
    if proof.len() > MAX_TALLY_PROOF_BYTES {
        return Err(TallyProofError::TooLarge);
    }
    verifier.verify(params, index, counted_set_digest, entries, sums, proof)
}
