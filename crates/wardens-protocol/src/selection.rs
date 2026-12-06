//! The hub's selection (hidden revotes spec, "Selection proof"; R1, RH3, RM1, RH2): over every
//! logged ballot entry `k` (0-based, log order, zero packages left out) the hub proves which
//! entries count, `b_k = last_k * (1 - dummy_k)` (RM1: independent of X), `last_k` taken over
//! the whole log by `(voter_id, seq_k)` with `seq_k` the hub's private intake sequence number,
//! and publishes per entry and warden the masked flag `f~_{k,i} = F_k(i) + pad_i(k)` with
//! `F_k(0) = b_k`, and `n_selected = sum of b_k over the entries outside X`. The tally skips
//! the entries in X, so an excluded last ballot leaves its voter uncounted. This repository
//! ships no proof system; a proof system implements both traits.
use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wardens_crypto::{Digest, Fp, h};

use crate::encoding::Writer;
use crate::package::HandleOpening;
use crate::params::ElectionParams;
use crate::tags::hash as ht;
use crate::{ElectionId, VoterId};

/// Largest selection proof the hub serves and a verifier reads: above the about 340 MB
/// extrapolated for 2^16 entries at nu = 16 (not measured; the proof system is injected).
pub const MAX_SELECTION_PROOF_BYTES: usize = 512 * 1024 * 1024;

/// Largest `GET /selection` body: the proof cap plus one flag per entry and warden at the caps.
pub const MAX_SELECTION_RESPONSE_BYTES: usize = MAX_SELECTION_PROOF_BYTES
    + crate::params::MAX_SELECTION_ENTRIES as usize * crate::params::MAX_NU as usize * 10
    + 64;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SelectionError {
    #[error("selection proof over MAX_SELECTION_PROOF_BYTES")]
    TooLarge,
    #[error("invalid selection proof: {0}")]
    Invalid(String),
    #[error("selection prover failed: {0}")]
    Prover(String),
    #[error("selection proving cancelled")]
    Cancelled,
}

/// One logged ballot entry as the selection sees it; its index in the list is `k`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionEntry {
    pub handle: Digest,
    /// In the frozen exclusion set.
    pub excluded: bool,
}

/// The public inputs, rebuilt by every checker from its own copy of the log.
pub struct SelectionStatement<'a> {
    pub params: &'a ElectionParams,
    pub entries: &'a [SelectionEntry],
    /// The sorted census and dummy lists (their roots are in the params).
    pub census: &'a [VoterId],
    pub dummies: &'a [VoterId],
    /// `hf_i` of committee index `i` at position `i - 1`.
    pub flag_tags: &'a [Digest],
}

/// The hub's private inputs: each entry's opening and intake sequence number `seq_k` (R1: the
/// order of one voter's packages is the hub's intake order, not public), each warden's `Kf_i`
/// (index order) and a fresh seed the prover derives the flag polynomials' coefficients from.
pub struct SelectionWitness<'a> {
    pub openings: &'a [HandleOpening],
    pub seqs: &'a [u64],
    pub flag_keys: &'a [Digest],
    pub seed: &'a [u8; 32],
    /// Set when the election ends or the deadline passes: a prover must poll it and return
    /// [`SelectionError::Cancelled`], so the hub can drop and zeroize the witness.
    pub cancel: &'a std::sync::atomic::AtomicBool,
}

/// What the hub publishes: `flags[k * nu + (i - 1)] = f~_{k,i}`, `n_selected` and the proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionOutput {
    pub flags: Vec<u64>,
    pub n_selected: u32,
    pub proof: Vec<u8>,
}

impl SelectionOutput {
    /// The flags as canonical field elements; `None` if one is not canonical.
    pub fn field_flags(&self) -> Option<Vec<Fp>> {
        self.flags.iter().map(|v| Fp::from_canonical(*v)).collect()
    }

    /// Warden `index`'s flag of entry `k`.
    pub fn flag(&self, nu: u8, k: usize, index: u8) -> Option<Fp> {
        let i = usize::from(index).checked_sub(1)?;
        let at = k.checked_mul(usize::from(nu))?.checked_add(i)?;
        Fp::from_canonical(*self.flags.get(at)?)
    }
}

/// A prover must poll [`SelectionWitness::cancel`] and return soon after it is set: until it
/// returns, the hub cannot drop the witness or the election key's clone (L6).
pub trait SelectionProver: Send + Sync {
    fn prove(
        &self,
        statement: &SelectionStatement<'_>,
        witness: &SelectionWitness<'_>,
    ) -> Result<SelectionOutput, SelectionError>;
}

pub trait SelectionVerifier: Send + Sync {
    fn verify(
        &self,
        statement: &SelectionStatement<'_>,
        flags: &[Fp],
        n_selected: u32,
        proof: &[u8],
    ) -> Result<(), SelectionError>;
}

/// The checks every party makes before the injected verifier: the proof under its cap, at most
/// 2^16 entries, one canonical flag per entry and warden, then `verifier`.
pub fn verify_selection(
    verifier: &dyn SelectionVerifier,
    statement: &SelectionStatement<'_>,
    output: &SelectionOutput,
) -> Result<(), SelectionError> {
    if output.proof.len() > MAX_SELECTION_PROOF_BYTES {
        return Err(SelectionError::TooLarge);
    }
    if statement.entries.len() > crate::params::MAX_SELECTION_ENTRIES as usize {
        return Err(SelectionError::Invalid(
            "more entries than the 2^16 cap".into(),
        ));
    }
    let want = statement
        .entries
        .len()
        .checked_mul(usize::from(statement.params.nu));
    if Some(output.flags.len()) != want
        || statement.flag_tags.len() != usize::from(statement.params.nu)
    {
        return Err(SelectionError::Invalid(
            "one flag per entry and warden".into(),
        ));
    }
    let flags = output
        .field_flags()
        .ok_or_else(|| SelectionError::Invalid("non-canonical flag".into()))?;
    verifier.verify(statement, &flags, output.n_selected, &output.proof)
}

/// The rule the proof shows, from the openings and sequence numbers: `b_k` per entry (X plays
/// no part). `None` if an opening does not give its handle, names an id in neither list, or a
/// sequence repeats.
pub fn selected(
    statement: &SelectionStatement<'_>,
    openings: &[HandleOpening],
    seqs: &[u64],
) -> Option<Vec<bool>> {
    let n = statement.entries.len();
    if openings.len() != n || seqs.len() != n || seqs.iter().collect::<HashSet<_>>().len() != n {
        return None;
    }
    let eid = &statement.params.election_id;
    let census: HashSet<&VoterId> = statement.census.iter().collect();
    let dummies: HashSet<&VoterId> = statement.dummies.iter().collect();
    let mut last: BTreeMap<VoterId, (u64, usize)> = BTreeMap::new();
    for (k, ((e, o), seq)) in statement.entries.iter().zip(openings).zip(seqs).enumerate() {
        if o.handle(eid) != e.handle
            || !(census.contains(&o.voter_id) || dummies.contains(&o.voter_id))
        {
            return None;
        }
        match last.get(&o.voter_id) {
            Some((s, _)) if s > seq => {}
            _ => {
                last.insert(o.voter_id, (*seq, k));
            }
        }
    }
    let lasts: HashSet<usize> = last.values().map(|(_, k)| *k).collect();
    Some(
        openings
            .iter()
            .enumerate()
            .map(|(k, o)| lasts.contains(&k) && !dummies.contains(&o.voter_id))
            .collect(),
    )
}

/// `n_selected`: the selected entries outside X.
pub fn count_selected(entries: &[SelectionEntry], b: &[bool]) -> u32 {
    let n = entries
        .iter()
        .zip(b)
        .filter(|(e, b)| **b && !e.excluded)
        .count();
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// `H("selection-proof", proof)`.
pub fn selection_digest(proof: &[u8]) -> Digest {
    h(ht::SELECTION_PROOF, &[proof])
}

/// `H("flag-data", eid || entries || nu || flags as u64 LE)`.
pub fn flag_data_digest(election_id: &ElectionId, nu: u8, flags: &[u64]) -> Digest {
    let entries = flags.len() / usize::from(nu.max(1));
    let mut w = Writer::with_capacity(41 + 8 * flags.len());
    w.raw(election_id).len_prefix(entries).u8(nu);
    for f in flags {
        w.u64(*f);
    }
    h(ht::FLAG_DATA, &[&w.finish()])
}

/// The selection entries of a log given as its packages in log order, with the frozen exclusion
/// set. `None` if a package does not parse.
pub fn selection_entries<'a>(
    params: &ElectionParams,
    packages: impl IntoIterator<Item = &'a [u8]>,
    excluded: &std::collections::BTreeSet<Digest>,
) -> Option<Vec<SelectionEntry>> {
    packages
        .into_iter()
        .map(|bytes| {
            let pkg = crate::package::parse_package(params, bytes).ok()?;
            Some(SelectionEntry {
                handle: pkg.handle,
                excluded: excluded.contains(&crate::package::pkg_digest(bytes)),
            })
        })
        .collect()
}
