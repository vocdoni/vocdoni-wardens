//! `Aggregator::{new, prove, verify}` over a chunk of ballots. Records are extracted by the
//! split verifier, then bound through a preprocessed-traces digest (`REC-DIGEST` gates its
//! transcript absorption); shape checks on the liveness column sit behind `REC-LIVE`. Algebraic
//! checks are not in this table; the record table only asserts that the AIR sees the same
//! records the verifier built.

use ballot_sumcheck_proof::config::Profile;
use ballot_sumcheck_proof::pcs::whir::WhirPcs;
use ballot_sumcheck_proof::prover::Prover;
use ballot_sumcheck_proof::record::{BallotRecord, RecordLayout};
use blake3::Hasher;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::public::words_le;
use wardens_circuit::config::{ProverConfig, PublicConfig, Val};
use wardens_circuit::stark;
use wardens_protocol::package::Package;

use crate::config::{AggrError, AggrProfile};
use crate::groups;
use crate::record_table::RecordTable;
use crate::wire::{AggregateProof, decode_aggregate, encode_aggregate};

/// Derive-key context for the preprocessed-traces digest; crate-local so the domain stays
/// outside `wardens_protocol::tags`.
const DIGEST_CONTEXT: &str = "vocdoni-wardens aggregate v1 preprocessed";

/// The aggregator: carries the inner split-verifier prover, the policy's `params_digest`
/// (the 32 bytes whose `words_le` the ballot transcript absorbs) and the chunk profile.
pub struct Aggregator {
    inner: Prover<WhirPcs>,
    params_digest: [u8; 32],
    profile: AggrProfile,
    record_len: usize,
    #[cfg_attr(not(test), allow(dead_code))]
    layout: RecordLayout,
}

impl Aggregator {
    /// Builds an aggregator for a policy and a (profile, aggregate-profile) pair. `new` is
    /// cheap: the `Prover` validates the policy once and caches the election's lattice
    /// matrix.
    pub fn new(
        params: StarkElectionParams,
        ballot_profile: Profile,
        profile: AggrProfile,
    ) -> Result<Self, AggrError> {
        let params_digest = params.digest();
        let inner = Prover::<WhirPcs>::with_profile(params, ballot_profile).map_err(|e| {
            AggrError::Record {
                slot: 0,
                source: ballot_sumcheck_proof::prover::VerifyError::Policy(e.to_string()),
            }
        })?;
        let layout = RecordLayout::new(&inner.layout, ballot_profile, &inner.params.mode);
        let record_len = layout.total;
        Ok(Self {
            inner,
            params_digest,
            profile,
            record_len,
            layout,
        })
    }

    /// Runs `verify_record` on every ballot in order; the first failure becomes
    /// `AggrError::Record`. Each returned record has its slot index written.
    pub fn records(
        &self,
        ballots: &[(Package, u64, &[u8])],
    ) -> Result<Vec<BallotRecord>, AggrError> {
        let mut out = Vec::with_capacity(ballots.len());
        for (b, (pkg, weight, bytes)) in ballots.iter().enumerate() {
            let mut rec = self
                .inner
                .verify_record(pkg, *weight, bytes)
                .map_err(|source| AggrError::Record { slot: b, source })?;
            rec.set_slot(b as u64);
            out.push(rec);
        }
        Ok(out)
    }

    /// Proves a chunk: extracts the records, builds the table, absorbs its digest through
    /// the vendored digest mode, then proves with the OS-seeded prover config.
    pub fn prove(
        &self,
        chunk_index: u64,
        ballots: &[(Package, u64, &[u8])],
    ) -> Result<Vec<u8>, AggrError> {
        let cap = 1usize << self.profile.chunk_log2;
        if ballots.len() > cap {
            return Err(AggrError::Shape {
                cap,
                got: ballots.len(),
            });
        }
        let records = self.records(ballots)?;
        let count = u32::try_from(records.len()).map_err(|_| AggrError::Shape {
            cap,
            got: records.len(),
        })?;
        let mut live_raw = vec![Val::ZERO; cap];
        for cell in live_raw.iter_mut().take(records.len()) {
            *cell = Val::ONE;
        }
        self.prove_with_values(chunk_index, records, live_raw, count)
    }

    /// Verifies an encoded aggregate. Decodes, checks the shape and the params digest, runs
    /// `verify_record` on the caller's ballots, rebuilds the table and the digest, calls the
    /// chunk STARK's verifier.
    pub fn verify(
        &self,
        chunk_index: u64,
        ballots: &[(Package, u64, &[u8])],
        aggregate: &[u8],
    ) -> Result<(), AggrError> {
        let proof = decode_aggregate(aggregate)?;
        if proof.profile != self.profile.version {
            return Err(AggrError::Profile {
                expected: self.profile.version,
                got: proof.profile,
            });
        }
        if proof.params_digest != self.params_digest {
            return Err(AggrError::ParamsDigestMismatch);
        }
        if proof.chunk_index != chunk_index {
            // A different chunk index is bound through the public values; refuse before the
            // STARK walks.
            return Err(AggrError::Shape {
                cap: 0,
                got: proof.chunk_index as usize,
            });
        }
        let cap = 1usize << self.profile.chunk_log2;
        let count = proof.count as usize;
        if ballots.len() != count {
            return Err(AggrError::CountMismatch);
        }
        if count > cap {
            return Err(AggrError::Shape { cap, got: count });
        }
        let records = self.records(ballots)?;
        let mut live_raw = vec![Val::ZERO; cap];
        for cell in live_raw.iter_mut().take(records.len()) {
            *cell = Val::ONE;
        }
        self.verify_with_values(chunk_index, &records, &live_raw, proof.count, &proof)
    }

    /// Honest-aggregator body after extraction. Shared with the `#[cfg(test)] prove_with_records`
    /// hook so negative tests can feed tampered records or raw liveness columns.
    fn prove_with_values(
        &self,
        chunk_index: u64,
        records: Vec<BallotRecord>,
        live_raw: Vec<Val>,
        count: u32,
    ) -> Result<Vec<u8>, AggrError> {
        let table = RecordTable::new(
            &records,
            &live_raw,
            self.profile.chunk_log2,
            self.record_len,
        )?;
        let digest = digest_of_preprocessed(&table);
        let cap = 1usize << self.profile.chunk_log2;
        let airs = [table.clone()];
        let heights = [cap];
        let pd = stark::setup_with_digest(
            &PublicConfig::new(),
            &airs,
            &heights,
            &[0],
            digest_for_transcript(digest),
            true,
        )?;
        let main_trace = RowMajorMatrix::new_col(
            (0..cap)
                .map(|b| *live_raw.get(b).unwrap_or(&Val::ZERO))
                .collect(),
        );
        let pvs = public_values(
            &self.params_digest,
            self.profile.version,
            chunk_index,
            count,
        );
        let cfg = ProverConfig::from_os()?;
        let proof = stark::prove(&cfg, &pd, &airs, &[main_trace], &[pvs])?;
        let body = AggregateProof {
            profile: self.profile.version,
            params_digest: self.params_digest,
            chunk_index,
            count,
            stark: proof,
        };
        Ok(encode_aggregate(&body)?)
    }

    fn verify_with_values(
        &self,
        chunk_index: u64,
        records: &[BallotRecord],
        live_raw: &[Val],
        count: u32,
        proof: &AggregateProof,
    ) -> Result<(), AggrError> {
        let cap = 1usize << self.profile.chunk_log2;
        let table = RecordTable::new(records, live_raw, self.profile.chunk_log2, self.record_len)?;
        let digest = digest_of_preprocessed(&table);
        let airs = [table];
        let heights = [cap];
        let vd = stark::setup_with_digest(
            &PublicConfig::new(),
            &airs,
            &heights,
            &[0],
            digest_for_transcript(digest),
            false,
        )?;
        let pvs = public_values(
            &self.params_digest,
            self.profile.version,
            chunk_index,
            count,
        );
        stark::verify(
            &PublicConfig::new(),
            &vd.common,
            &airs,
            &heights,
            &proof.stark,
            &[pvs],
        )?;
        Ok(())
    }

    /// Test-only hook: prove with caller-supplied records and a raw liveness column
    /// (`Val`, not `bool`). Honest callers pass records from `self.records(...)` and
    /// `live_raw[b] = 1` for `b < count`; malicious tests can flip words, clear live cells
    /// or write non-boolean values to drive the negative and kill tests of `groups`.
    #[cfg(test)]
    pub(crate) fn prove_with_records(
        &self,
        chunk_index: u64,
        records: Vec<BallotRecord>,
        live_raw: Vec<Val>,
        count: u32,
    ) -> Result<Vec<u8>, AggrError> {
        self.prove_with_values(chunk_index, records, live_raw, count)
    }

    /// Test-only hook: verify against caller-supplied records and liveness column, so
    /// `with_disabled` kill tests can pass the same tampered column on both sides.
    #[cfg(test)]
    pub(crate) fn verify_with_records(
        &self,
        chunk_index: u64,
        records: &[BallotRecord],
        live_raw: &[Val],
        aggregate: &[u8],
    ) -> Result<(), AggrError> {
        let proof = decode_aggregate(aggregate)?;
        if proof.profile != self.profile.version {
            return Err(AggrError::Profile {
                expected: self.profile.version,
                got: proof.profile,
            });
        }
        if proof.params_digest != self.params_digest {
            return Err(AggrError::ParamsDigestMismatch);
        }
        self.verify_with_values(chunk_index, records, live_raw, proof.count, &proof)
    }

    /// Exposes the record layout so tests can pick words without re-deriving the offsets.
    #[cfg(test)]
    pub(crate) fn layout(&self) -> &RecordLayout {
        &self.layout
    }

    /// Exposes the chunk cap for tests.
    #[cfg(test)]
    pub(crate) fn chunk_cap(&self) -> usize {
        1usize << self.profile.chunk_log2
    }

    /// Exposes the inner split-verifier prover so tests can build honest ballot proofs
    /// without re-deriving the policy.
    #[cfg(test)]
    pub(crate) fn inner_ref(&self) -> &Prover<WhirPcs> {
        &self.inner
    }
}

/// Twelve public values: eight `params_digest` words, the profile byte, `chunk_index` low
/// and high 32 bits, `count` (spec §Chunking). The verifier builds them from its own inputs;
/// the AIR never reads them.
pub(crate) fn public_values(
    params_digest: &[u8; 32],
    profile: u8,
    chunk_index: u64,
    count: u32,
) -> Vec<Val> {
    let mut out = Vec::with_capacity(crate::record_table::NUM_PUBLIC_VALUES);
    for w in words_le(params_digest) {
        out.push(Val::from_u64(w));
    }
    out.push(Val::from_u64(u64::from(profile)));
    out.push(Val::from_u64(chunk_index & 0xFFFF_FFFF));
    out.push(Val::from_u64(chunk_index >> 32));
    out.push(Val::from_u64(u64::from(count)));
    out
}

/// Blake3 derive-key digest of the chunk's preprocessed trace: for every instance `i` in
/// order with a preprocessed trace, `i as u64 LE || width as u64 LE || height as u64 LE ||
/// every cell as canonical u64 LE, row-major`.
pub(crate) fn digest_of_preprocessed(table: &RecordTable) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DIGEST_CONTEXT);
    let m = &table.records;
    let width = m.width as u64;
    let height = (m.values.len() / m.width) as u64;
    h.update(&0u64.to_le_bytes());
    h.update(&width.to_le_bytes());
    h.update(&height.to_le_bytes());
    for v in &m.values {
        h.update(&v.as_canonical_u64().to_le_bytes());
    }
    *h.finalize().as_bytes()
}

/// The digest the transcript absorbs. `REC-DIGEST` off (tests only) replaces both sides with
/// the all-zero digest, so a tampered trace no longer diverges the transcript.
#[inline]
fn digest_for_transcript(digest: [u8; 32]) -> [u8; 32] {
    if groups::on("REC-DIGEST") {
        digest
    } else {
        [0u8; 32]
    }
}
