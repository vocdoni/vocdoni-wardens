//! Proof wire format and size caps: `PROOF_VERSION || postcard(BatchProof)`. Decoding checks the
//! size cap first and rejects trailing or missing bytes and non-canonical encodings.

use p3_batch_stark::config::Commitment;
use p3_batch_stark::{BatchCommitments, BatchProof};

use crate::bounded::{self, BoundedError};
use crate::config::Config;

/// The lattice ballot statement under the P16x4 profile. The bytes `0x01` to `0x06`,
/// `0x12` to `0x16`, `0xA5` and `0xB4` are reserved and refused; a proof with any other version
/// gets `WireError::Version`.
pub const PROOF_VERSION: u8 = 0xB5;
/// At least twice the largest honest proof (`largest_honest_proofs_fit_the_cap`); the protocol's
/// admission cap is the same constant.
pub const MAX_PROOF_BYTES: usize = wardens_protocol::wire::MAX_PROOF_BYTES;
/// Memory the decoder may build per proof byte (SPEC.md "Untrusted input"). Honest proofs need
/// about 1.5; without the bound a crafted proof makes postcard build about 24.
pub const DECODE_MEMORY_PER_BYTE: usize = 3;
// The ballot rules digest names this version.
const _: () = assert!(PROOF_VERSION == wardens_ballot::params::PROOF_SUITE[0]);

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("proof is {0} bytes, over the {MAX_PROOF_BYTES}-byte cap")]
    TooLarge(usize),
    #[error("proof bytes are truncated")]
    Truncated,
    #[error("unsupported proof version {0}")]
    Version(u8),
    #[error("proof encoding: {0}")]
    Postcard(postcard::Error),
    #[error("trailing bytes after the proof")]
    TrailingBytes,
    #[error("proof bytes are not the proof's own encoding")]
    NonCanonical,
    #[error("proof announces {0} instances")]
    InstanceCount(usize),
    #[error("proof would decode to more than {DECODE_MEMORY_PER_BYTE} bytes of memory per byte")]
    DecodeMemory,
}

/// Encodes `p` as `PROOF_VERSION || postcard(p)`.
pub fn encode_proof(p: &BatchProof<Config>) -> Result<Vec<u8>, WireError> {
    let body = postcard::to_allocvec(p).map_err(WireError::Postcard)?;
    let mut out = vec![PROOF_VERSION];
    out.extend_from_slice(&body);
    if out.len() > MAX_PROOF_BYTES {
        return Err(WireError::TooLarge(out.len()));
    }
    Ok(out)
}

/// The body after the size cap and the version byte.
fn body(bytes: &[u8]) -> Result<&[u8], WireError> {
    if bytes.len() > MAX_PROOF_BYTES {
        return Err(WireError::TooLarge(bytes.len()));
    }
    let (&version, body) = bytes.split_first().ok_or(WireError::Truncated)?;
    if version != PROOF_VERSION {
        return Err(WireError::Version(version));
    }
    Ok(body)
}

/// [`decode_proof`] for a statement of `instances` tables. The instance count is read right after
/// the commitments and checked before any instance is built: empty instances are the cheapest
/// bytes for a crafted proof to make the decoder allocate.
pub fn decode_proof_for(bytes: &[u8], instances: usize) -> Result<BatchProof<Config>, WireError> {
    let body = body(bytes)?;
    let (_, rest): (BatchCommitments<Commitment<Config>>, _) =
        postcard::take_from_bytes(body).map_err(WireError::Postcard)?;
    let (n, _): (usize, _) = postcard::take_from_bytes(rest).map_err(WireError::Postcard)?;
    if n != instances {
        return Err(WireError::InstanceCount(n));
    }
    decode_proof(bytes)
}

/// Decodes untrusted proof bytes.
pub fn decode_proof(bytes: &[u8]) -> Result<BatchProof<Config>, WireError> {
    let body = body(bytes)?;
    let (proof, remainder) = take_proof_body(body).map_err(|e| match e {
        BoundedError::Budget => WireError::DecodeMemory,
        BoundedError::Postcard(e) => WireError::Postcard(e),
    })?;
    if !remainder.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    if !is_canonical_length(&proof, body) {
        return Err(WireError::NonCanonical);
    }
    Ok(proof)
}

/// postcard-decodes a proof from the front of `body`, refusing before it is built any proof that
/// needs more than [`DECODE_MEMORY_PER_BYTE`] bytes of memory per byte of `body`.
pub fn take_proof_body(body: &[u8]) -> Result<(BatchProof<Config>, &[u8]), BoundedError> {
    let budget = DECODE_MEMORY_PER_BYTE
        .saturating_mul(body.len())
        .saturating_add(size_of::<BatchProof<Config>>());
    let (proof, rest, _) = bounded::take_from_bytes(body, budget)?;
    Ok((proof, rest))
}

/// Whether `body`, which decoded to `proof`, is as long as `proof`'s own encoding. That is the
/// [`Exact`] check: postcard's only non-canonical forms are overlong varints (its decoder refuses
/// bad bools, tags and varint tails, Goldilocks refuses values `>= p`, and no proof type
/// normalises), and no form is shorter, so any non-canonical body is longer.
fn is_canonical_length(proof: &BatchProof<Config>, body: &[u8]) -> bool {
    postcard::experimental::serialized_size(proof) == Ok(body.len())
}

/// A postcard flavor that compares what it is fed with `expected` and finalizes to whether the two
/// match exactly. postcard decodes overlong varints, so `serialize_with_flavor(&decoded,
/// Exact::new(bytes)) == Ok(true)` is what makes one value have one accepted byte string.
pub struct Exact<'a>(&'a [u8]);

impl<'a> Exact<'a> {
    pub fn new(expected: &'a [u8]) -> Self {
        Self(expected)
    }
}

impl postcard::ser_flavors::Flavor for Exact<'_> {
    type Output = bool;

    fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
        match self.0.strip_prefix(data) {
            Some(rest) => {
                self.0 = rest;
                Ok(())
            }
            None => Err(postcard::Error::SerializeBufferFull),
        }
    }

    fn try_push(&mut self, data: u8) -> postcard::Result<()> {
        self.try_extend(&[data])
    }

    fn finalize(self) -> postcard::Result<bool> {
        Ok(self.0.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use p3_batch_stark::CommonData;
    use rand::rngs::StdRng;
    use rand::{Rng, RngExt, SeedableRng};

    use super::*;
    use crate::config::{ProverConfig, PublicConfig};
    use crate::stark::{prove, setup, verify};
    use crate::toy::{Batch, Table, push_cube_pair};

    #[test]
    fn exact_flavor_matches_one_encoding() {
        let enc = |v: &(u64, Vec<u8>), b: &[u8]| postcard::serialize_with_flavor(v, Exact::new(b));
        let v = (3u64, vec![7u8, 8]);
        let bytes = postcard::to_allocvec(&v).unwrap();
        assert_eq!(bytes, [3, 2, 7, 8]);
        assert_eq!(enc(&v, &bytes), Ok(true));
        // The overlong varint postcard still decodes to the same value.
        let long = [0x83, 0x00, 2, 7, 8];
        assert_eq!(postcard::from_bytes::<(u64, Vec<u8>)>(&long).unwrap(), v);
        assert_ne!(enc(&v, &long), Ok(true));
        assert_ne!(enc(&v, &bytes[..3]), Ok(true));
        assert_eq!(enc(&v, &[3, 2, 7, 8, 0]), Ok(false));
    }

    struct Fixture {
        airs: Vec<Table>,
        heights: Vec<usize>,
        common: CommonData<Config>,
        bytes: Vec<u8>,
    }

    fn fixture() -> Fixture {
        let mut batch = Batch {
            airs: vec![],
            traces: vec![],
        };
        push_cube_pair(&mut batch, 128);
        let heights = batch.heights();
        let pd = setup(&PublicConfig::new(), &batch.airs, &heights).unwrap();
        let pvs = vec![vec![]; batch.airs.len()];
        let proof = prove(
            &ProverConfig::seeded(11),
            &pd,
            &batch.airs,
            &batch.traces,
            &pvs,
        )
        .unwrap();
        let bytes = encode_proof(&proof).unwrap();
        Fixture {
            airs: batch.airs,
            heights,
            common: pd.common,
            bytes,
        }
    }

    impl Fixture {
        /// Decodes and verifies `bytes`; `Err(())` if any step panicked.
        fn check(&self, bytes: &[u8]) -> Result<Result<(), String>, ()> {
            catch_unwind(AssertUnwindSafe(|| {
                let proof = decode_proof(bytes).map_err(|e| e.to_string())?;
                let pvs = vec![vec![]; self.airs.len()];
                verify(
                    &PublicConfig::new(),
                    &self.common,
                    &self.airs,
                    &self.heights,
                    &proof,
                    &pvs,
                )
                .map_err(|e| e.to_string())
            }))
            .map_err(|_| ())
        }

        fn assert_rejected(&self, bytes: &[u8], what: &str) {
            match self.check(bytes) {
                Ok(Err(_)) => {}
                Ok(Ok(())) => panic!("{what}: accepted"),
                Err(()) => panic!("{what}: panicked"),
            }
        }
    }

    #[test]
    fn valid_proof_round_trips_and_verifies() {
        let f = fixture();
        assert_eq!(f.bytes[0], PROOF_VERSION);
        assert!(matches!(f.check(&f.bytes), Ok(Ok(()))));
    }

    #[test]
    fn truncated_proofs_are_rejected() {
        let f = fixture();
        let n = f.bytes.len();
        for cut in [0, 1, 2, n / 2, n - 8, n - 1] {
            f.assert_rejected(&f.bytes[..cut], &format!("cut at {cut}"));
        }
    }

    #[test]
    fn oversize_proof_is_rejected_before_decoding() {
        let f = fixture();
        let mut big = f.bytes.clone();
        big.resize(MAX_PROOF_BYTES + 1, 0);
        assert!(matches!(
            decode_proof(&big),
            Err(WireError::TooLarge(n)) if n == MAX_PROOF_BYTES + 1
        ));
        f.assert_rejected(&big, "oversize");
    }

    #[test]
    fn trailing_byte_is_rejected() {
        let f = fixture();
        let mut bytes = f.bytes.clone();
        bytes.push(0);
        assert!(matches!(
            decode_proof(&bytes),
            Err(WireError::TrailingBytes)
        ));
    }

    /// The last `degree_bits` (17 bytes before the end, ahead of the two PoW witnesses) spelled
    /// as a two-byte varint decodes to the same proof and is refused.
    #[test]
    fn overlong_varint_is_rejected() {
        let f = fixture();
        let at = f.bytes.len() - 18;
        assert!(f.bytes[at] < 0x80, "a one-byte varint");
        let mut long = f.bytes[..at].to_vec();
        long.extend([f.bytes[at] | 0x80, 0x00]);
        long.extend_from_slice(&f.bytes[at + 1..]);
        let last = |b: &[u8]| {
            postcard::from_bytes::<BatchProof<Config>>(&b[1..])
                .unwrap()
                .degree_bits
                .last()
                .copied()
        };
        assert_eq!(last(&long), last(&f.bytes));
        assert!(matches!(decode_proof(&long), Err(WireError::NonCanonical)));
    }

    /// The length check agrees with the byte-exact [`Exact`] oracle on the honest proof, on a
    /// lengthened byte (an overlong varint where it is one) at every position and on random byte
    /// mutations, whenever the result still decodes.
    #[test]
    fn canonical_length_check_matches_the_exact_oracle() {
        let f = fixture();
        let body = &f.bytes[1..];
        let verdicts = |b: &[u8]| -> Option<(bool, bool)> {
            let (p, rest) = postcard::take_from_bytes::<BatchProof<Config>>(b).ok()?;
            let b = &b[..b.len() - rest.len()];
            let exact = postcard::serialize_with_flavor(&p, Exact::new(b)) == Ok(true);
            Some((is_canonical_length(&p, b), exact))
        };
        assert_eq!(verdicts(body), Some((true, true)));
        let mut overlong = 0;
        for at in 0..body.len() {
            let mut long = body[..at].to_vec();
            long.extend([body[at] | 0x80, 0x00]);
            long.extend_from_slice(&body[at + 1..]);
            if let Some((len, exact)) = verdicts(&long) {
                assert_eq!(len, exact, "overlong at {at}");
                overlong += usize::from(!exact);
            }
        }
        assert!(overlong > 0, "no overlong encoding decoded");
        let mut rng = StdRng::seed_from_u64(0x5eed_0003);
        let mut decoded = 0;
        for _ in 0..3000 {
            let mut b = body.to_vec();
            let pos = rng.random_range(0..b.len());
            b[pos] ^= rng.random_range(1..=255u8);
            if let Some((len, exact)) = verdicts(&b) {
                assert_eq!(len, exact, "mutation at {pos}");
                decoded += 1;
            }
        }
        assert!(decoded > 0);
    }

    #[test]
    fn wrong_version_is_rejected() {
        let f = fixture();
        // The reserved version bytes and two never used.
        let earlier = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x12, 0x13, 0x14, 0x15, 0x16, 0xA5, 0xB4,
        ];
        for v in earlier.into_iter().chain([0, 0xff]) {
            let mut bytes = f.bytes.clone();
            bytes[0] = v;
            assert!(matches!(decode_proof(&bytes), Err(WireError::Version(x)) if x == v));
        }
    }

    #[test]
    fn single_byte_mutations_are_rejected_without_panic() {
        let f = fixture();
        let mut rng = StdRng::seed_from_u64(0x5eed_0001);
        for i in 0..1000 {
            let mut bytes = f.bytes.clone();
            let pos = rng.random_range(0..bytes.len());
            bytes[pos] ^= rng.random_range(1..=255u8);
            f.assert_rejected(&bytes, &format!("mutation {i} at {pos}"));
        }
    }

    #[test]
    fn random_buffers_are_rejected_without_panic() {
        let f = fixture();
        let mut rng = StdRng::seed_from_u64(0x5eed_0002);
        for i in 0..100 {
            let len = rng.random_range(0..2 * f.bytes.len());
            let mut bytes = vec![0u8; len];
            rng.fill_bytes(&mut bytes);
            if let Some(b) = bytes.first_mut().filter(|_| i % 2 == 0) {
                *b = PROOF_VERSION;
            }
            f.assert_rejected(&bytes, &format!("buffer {i}"));
        }
    }
}
