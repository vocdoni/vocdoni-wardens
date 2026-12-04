//! Proof wire format and size caps. L0/Dev: `PROOF_VERSION || postcard(BatchProof)`. Levels with
//! public extras: `PROOF_VERSION || u32 LE proof length || postcard(BatchProof) || extras`.
//! Decoding checks the size cap first and rejects trailing or missing bytes.

use p3_batch_stark::BatchProof;

use crate::config::Config;

pub const PROOF_VERSION: u8 = 1;
pub const MAX_PROOF_BYTES: usize = 8 << 20;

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
    #[error("extras are {got} bytes, expected {expected}")]
    ExtrasLength { expected: usize, got: usize },
}

/// Encodes `p`, framed with its length when `extras` is present.
pub fn encode_proof(p: &BatchProof<Config>, extras: Option<&[u8]>) -> Result<Vec<u8>, WireError> {
    let body = postcard::to_allocvec(p).map_err(WireError::Postcard)?;
    let mut out = vec![PROOF_VERSION];
    if extras.is_some() {
        let len = u32::try_from(body.len()).map_err(|_| WireError::TooLarge(body.len()))?;
        out.extend_from_slice(&len.to_le_bytes());
    }
    out.extend_from_slice(&body);
    out.extend_from_slice(extras.unwrap_or_default());
    if out.len() > MAX_PROOF_BYTES {
        return Err(WireError::TooLarge(out.len()));
    }
    Ok(out)
}

/// Decodes untrusted proof bytes. `extras_len` is fixed by the verifier's policy level: `None`
/// for the unframed format, `Some(n)` for exactly `n` bytes of extras after the framed proof.
pub fn decode_proof(
    bytes: &[u8],
    extras_len: Option<usize>,
) -> Result<(BatchProof<Config>, Vec<u8>), WireError> {
    if bytes.len() > MAX_PROOF_BYTES {
        return Err(WireError::TooLarge(bytes.len()));
    }
    let (&version, rest) = bytes.split_first().ok_or(WireError::Truncated)?;
    if version != PROOF_VERSION {
        return Err(WireError::Version(version));
    }
    let (body, extras) = match extras_len {
        None => (rest, &[][..]),
        Some(n) => {
            let (len, rest) = rest.split_first_chunk::<4>().ok_or(WireError::Truncated)?;
            let len =
                usize::try_from(u32::from_le_bytes(*len)).map_err(|_| WireError::Truncated)?;
            let (body, extras) = rest.split_at_checked(len).ok_or(WireError::Truncated)?;
            if extras.len() != n {
                return Err(WireError::ExtrasLength {
                    expected: n,
                    got: extras.len(),
                });
            }
            (body, extras)
        }
    };
    let (proof, remainder) = postcard::take_from_bytes(body).map_err(WireError::Postcard)?;
    if !remainder.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    Ok((proof, extras.to_vec()))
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
        let bytes = encode_proof(&proof, None).unwrap();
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
                let (proof, _) = decode_proof(bytes, None).map_err(|e| e.to_string())?;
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
    fn framed_extras_round_trip_and_are_exact() {
        let f = fixture();
        let (proof, _) = decode_proof(&f.bytes, None).unwrap();
        let extras = [7u8; 48];
        let framed = encode_proof(&proof, Some(&extras)).unwrap();
        let (_, got) = decode_proof(&framed, Some(48)).unwrap();
        assert_eq!(got, extras);
        for n in [0, 47, 49] {
            assert!(decode_proof(&framed, Some(n)).is_err(), "extras_len {n}");
        }
        assert!(decode_proof(&framed, None).is_err());
        // A length prefix that disagrees with the body.
        for delta in [-1i64, 1] {
            let mut bad = framed.clone();
            let len = u32::from_le_bytes(bad[1..5].try_into().unwrap());
            let len = u32::try_from(i64::from(len) + delta).unwrap();
            bad[1..5].copy_from_slice(&len.to_le_bytes());
            assert!(decode_proof(&bad, Some(48)).is_err(), "delta {delta}");
        }
        assert!(decode_proof(&f.bytes, Some(0)).is_err());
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
            decode_proof(&big, None),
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
            decode_proof(&bytes, None),
            Err(WireError::TrailingBytes)
        ));
    }

    #[test]
    fn wrong_version_is_rejected() {
        let f = fixture();
        for v in [0, 2, 0xff] {
            let mut bytes = f.bytes.clone();
            bytes[0] = v;
            assert!(matches!(decode_proof(&bytes, None), Err(WireError::Version(x)) if x == v));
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
