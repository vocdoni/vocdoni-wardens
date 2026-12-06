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
            ctx: ballot_ctx(&pkg.election_id, &pkg.handle, &pkg.nonce),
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

/// A valid zero package as warden `i` sees it: its dealer `d`, its nonce and its entry. The
/// proof shows `ctx = ballot_ctx(eid, zero_handle(eid, d), nonce)` and theta..=nu distinct dealers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroEntry {
    pub dealer: u8,
    pub nonce: [u8; 32],
    pub entry: TallyEntry,
}

impl ZeroEntry {
    /// Warden `index`'s zero entry of dealer `dealer`'s parsed package.
    pub fn from_package(
        params: &ElectionParams,
        index: u8,
        dealer: u8,
        pkg: &Package,
    ) -> Option<ZeroEntry> {
        Some(ZeroEntry {
            dealer,
            nonce: pkg.nonce,
            entry: TallyEntry::from_package(params, index, pkg)?,
        })
    }
}

/// A non-excluded logged ballot entry `k` with warden `i`'s masked flag `f~_{k,i}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlaggedEntry {
    pub k: u32,
    pub entry: TallyEntry,
    pub flag: Fp,
}

/// The public inputs of warden `index`'s tally proof v2 (RM3), rebuilt by every checker:
/// context `T` = the freeze digest, the flagged entries in log order, the valid zero packages'
/// entries (with dealer and nonce) in dealer order and the flag-key tag `hf_i`.
pub struct TallyStatement<'a> {
    pub params: &'a ElectionParams,
    pub index: u8,
    pub freeze_digest: &'a Digest,
    pub entries: &'a [FlaggedEntry],
    pub zero_entries: &'a [ZeroEntry],
    pub flag_tag: &'a Digest,
}

/// Warden side, v2. Proves with the keys private that `h` and `e - mask(K)` hold for every
/// entry and zero entry, that `Kf_i` gives `hf_i`, and that
/// `sums = Σ (f~_k - pad_i(k)) (e_k - mask_k) + Σ (z_d - mask_d)`.
pub trait TallyProver: Send + Sync {
    fn prove(
        &self,
        statement: &TallyStatement<'_>,
        keys: &[SharedKey],
        zero_keys: &[SharedKey],
        flag_key: &Digest,
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError>;
}

/// Hub and verifier side of [`TallyProver`].
pub trait TallyVerifier: Send + Sync {
    fn verify(
        &self,
        statement: &TallyStatement<'_>,
        sums: &[Fp],
        proof: &[u8],
    ) -> Result<(), TallyProofError>;
}

/// The size cap, then `verifier`: the one entry point the hub and the SDK use.
pub fn verify_tally_proof(
    verifier: &dyn TallyVerifier,
    statement: &TallyStatement<'_>,
    sums: &[Fp],
    proof: &[u8],
) -> Result<(), TallyProofError> {
    if proof.len() > MAX_TALLY_PROOF_BYTES {
        return Err(TallyProofError::TooLarge);
    }
    verifier.verify(statement, sums, proof)
}
