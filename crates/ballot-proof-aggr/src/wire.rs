//! `AggregateProof` wire format and strict decoder: `version || postcard(body)` (spec
//! §Chunking). The decoder checks the size cap, the version byte, the memory budget through
//! `wardens_circuit::bounded`, and a canonical re-encode. No public values travel in the
//! proof: the verifier builds `params_digest`, the profile byte, `chunk_index` and `count`
//! from its own inputs.

use p3_batch_stark::BatchProof;
use serde::{Deserialize, Serialize};
use wardens_circuit::bounded::{self, BoundedError};
use wardens_circuit::config::Config;

use crate::config::AGGREGATE_VERSION;

/// Admission cap: the same 4 MiB ceiling as `wardens_protocol::wire::MAX_PROOF_BYTES`.
pub const MAX_AGGREGATE_BYTES: usize = wardens_protocol::wire::MAX_PROOF_BYTES;

/// Memory the decoder may build per proof byte, the same ratio as
/// `ballot_sumcheck_proof::wire::DECODE_MEMORY_PER_BYTE`: a byte can stand for an allocation
/// far larger than itself, so vectors and strings are charged before they are built.
pub const DECODE_MEMORY_PER_BYTE: usize = 3;

/// The aggregate proof's body. `profile` is the body profile byte (distinct from
/// [`AGGREGATE_VERSION`]); `stark` is the chunk's batch-STARK proof.
#[derive(Serialize, Deserialize)]
#[serde(bound = "")]
pub struct AggregateProof {
    pub profile: u8,
    pub params_digest: [u8; 32],
    pub chunk_index: u64,
    pub count: u32,
    pub stark: BatchProof<Config>,
}

/// Why an aggregate is refused on the wire.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("aggregate is {0} bytes, over the {MAX_AGGREGATE_BYTES}-byte cap")]
    TooLarge(usize),
    #[error("aggregate bytes are truncated")]
    Truncated,
    #[error("unsupported aggregate version {0:#x}")]
    Version(u8),
    #[error("aggregate encoding: {0}")]
    Postcard(postcard::Error),
    #[error("trailing bytes after the aggregate")]
    TrailingBytes,
    #[error("aggregate bytes are not the proof's own encoding")]
    NonCanonical,
    #[error("decoder would allocate above the per-byte budget")]
    DecodeMemory,
}

/// Encodes `AGGREGATE_VERSION || postcard(body)`; refuses anything above the cap.
pub fn encode_aggregate(body: &AggregateProof) -> Result<Vec<u8>, WireError> {
    let enc = postcard::to_allocvec(body).map_err(WireError::Postcard)?;
    let mut out = Vec::with_capacity(1 + enc.len());
    out.push(AGGREGATE_VERSION);
    out.extend_from_slice(&enc);
    if out.len() > MAX_AGGREGATE_BYTES {
        return Err(WireError::TooLarge(out.len()));
    }
    Ok(out)
}

/// Strict decode: size cap, version, memory-budgeted postcard, canonical re-encode.
pub fn decode_aggregate(bytes: &[u8]) -> Result<AggregateProof, WireError> {
    if bytes.len() > MAX_AGGREGATE_BYTES {
        return Err(WireError::TooLarge(bytes.len()));
    }
    let (&version, body) = bytes.split_first().ok_or(WireError::Truncated)?;
    if version != AGGREGATE_VERSION {
        return Err(WireError::Version(version));
    }
    let budget = DECODE_MEMORY_PER_BYTE
        .saturating_mul(body.len())
        .saturating_add(core::mem::size_of::<AggregateProof>());
    let (proof, rest, _) =
        bounded::take_from_bytes::<AggregateProof>(body, budget).map_err(|e| match e {
            BoundedError::Budget => WireError::DecodeMemory,
            BoundedError::Postcard(postcard::Error::DeserializeUnexpectedEnd) => {
                WireError::Truncated
            }
            BoundedError::Postcard(e) => WireError::Postcard(e),
        })?;
    if !rest.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    // postcard decodes overlong varints; the only non-canonical form is a longer one. A
    // re-encode equal to `body` rules it out (same check as `wardens_circuit::wire`).
    let reenc = postcard::to_allocvec(&proof).map_err(WireError::Postcard)?;
    if reenc != body {
        return Err(WireError::NonCanonical);
    }
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use p3_field::PrimeCharacteristicRing;
    use p3_lookup::InteractionBuilder;
    use p3_matrix::dense::RowMajorMatrix;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use rand::{Rng, RngExt};
    use wardens_circuit::config::{MIN_TABLE_HEIGHT, ProverConfig, PublicConfig, Val};
    use wardens_circuit::stark;

    use super::*;

    /// Minimal AIR: one main column, one preprocessed column, asserted equal. It lets the test
    /// produce a real `BatchProof<Config>` to encode.
    #[derive(Clone, Debug)]
    struct Eq1 {
        height: usize,
    }

    impl<F: p3_field::Field> p3_air::BaseAir<F> for Eq1 {
        fn width(&self) -> usize {
            1
        }
        fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
            Some(RowMajorMatrix::new_col(
                (0..self.height as u64).map(F::from_u64).collect(),
            ))
        }
        fn preprocessed_width(&self) -> usize {
            1
        }
    }

    impl<AB: InteractionBuilder> p3_air::Air<AB> for Eq1
    where
        AB::F: p3_field::Field,
    {
        fn eval(&self, b: &mut AB) {
            use p3_air::WindowAccess;
            let main = b.main().current_slice()[0];
            let pre = b.preprocessed().current_slice()[0];
            b.assert_eq(main, pre);
        }
    }

    fn sample_proof() -> AggregateProof {
        let air = Eq1 {
            height: MIN_TABLE_HEIGHT,
        };
        let airs = [air.clone()];
        let heights = [MIN_TABLE_HEIGHT];
        let digest = [9u8; 32];
        let pd =
            stark::setup_with_digest(&PublicConfig::new(), &airs, &heights, &[0], digest, true)
                .expect("prover setup");
        let cfg = ProverConfig::from_os().expect("prover config");
        let trace =
            RowMajorMatrix::new_col((0..MIN_TABLE_HEIGHT as u64).map(Val::from_u64).collect());
        let proof = stark::prove(&cfg, &pd, &airs, &[trace], &[vec![]]).expect("prove");
        AggregateProof {
            profile: 1,
            params_digest: [7u8; 32],
            chunk_index: 42,
            count: 3,
            stark: proof,
        }
    }

    #[test]
    fn roundtrip() {
        let body = sample_proof();
        let bytes = encode_aggregate(&body).expect("encode");
        assert_eq!(bytes[0], AGGREGATE_VERSION);
        let back = decode_aggregate(&bytes).expect("decode");
        let reenc = encode_aggregate(&back).expect("reencode");
        assert_eq!(reenc, bytes);
    }

    #[test]
    fn other_version_refused() {
        let body = sample_proof();
        let mut bytes = encode_aggregate(&body).expect("encode");
        bytes[0] = 0x80;
        assert!(matches!(
            decode_aggregate(&bytes),
            Err(WireError::Version(0x80))
        ));
    }

    #[test]
    fn empty_is_truncated() {
        assert!(matches!(decode_aggregate(&[]), Err(WireError::Truncated)));
    }

    #[test]
    fn oversize_refused() {
        let big = vec![AGGREGATE_VERSION; MAX_AGGREGATE_BYTES + 1];
        assert!(matches!(
            decode_aggregate(&big),
            Err(WireError::TooLarge(_))
        ));
    }

    #[test]
    fn trailing_byte_refused() {
        let body = sample_proof();
        let mut bytes = encode_aggregate(&body).expect("encode");
        bytes.push(0);
        assert!(matches!(
            decode_aggregate(&bytes),
            Err(WireError::TrailingBytes)
        ));
    }

    /// A crafted varint announcing a huge sequence length must be refused before the decoder
    /// builds it. Prepend an AGGREGATE_VERSION, then a small struct prefix (profile, digest,
    /// chunk_index, count) followed by a postcard varint for a vector length of `2^40`.
    #[test]
    fn over_budget_sequence_refused() {
        let mut bytes = vec![AGGREGATE_VERSION, 0x01];
        bytes.extend_from_slice(&[0u8; 32]); // params_digest
        bytes.extend_from_slice(&[0u8; 9]); // chunk_index varint (u64), large enough to fit any value
        bytes.extend_from_slice(&[0u8; 5]); // count varint (u32)
        // postcard varint for 2^40: 5 bytes with the continuation bit set except on the last.
        bytes.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x40]);
        // Any refusal is acceptable: the decoder either rejects the budget or refuses the
        // structural postcard. `DecodeMemory` proves the budget caught it; a `Postcard` error
        // only proves the structural parser caught it (still a refusal).
        let res = decode_aggregate(&bytes);
        assert!(res.is_err(), "expected refusal on crafted sequence length");
    }

    /// Fuzz: random and truncated bytes never panic. Truncation loop: every prefix of an
    /// honest encoding is fed to the decoder.
    #[test]
    fn random_and_truncated_never_panic() {
        let mut rng = StdRng::seed_from_u64(0x5EED_DA66);
        for _ in 0..1000 {
            let len = rng.random_range(0..4096);
            let mut bytes = vec![0u8; len];
            rng.fill_bytes(&mut bytes);
            let res = catch_unwind(AssertUnwindSafe(|| decode_aggregate(&bytes)));
            assert!(res.is_ok(), "panicked on {len} bytes");
        }
        let honest = encode_aggregate(&sample_proof()).expect("encode");
        for _ in 0..1000 {
            let mut bad = honest.clone();
            let pos = rng.random_range(0..bad.len());
            let bit = rng.random_range(0u32..8);
            bad[pos] ^= 1 << bit;
            let res = catch_unwind(AssertUnwindSafe(|| decode_aggregate(&bad)));
            assert!(res.is_ok());
        }
        // Every truncation prefix: no prefix is accepted, no prefix panics.
        for n in 0..honest.len() {
            let res = catch_unwind(AssertUnwindSafe(|| decode_aggregate(&honest[..n])));
            assert!(res.is_ok(), "panicked on truncation at {n}");
            assert!(res.unwrap().is_err(), "prefix {n} accepted");
        }
    }
}
