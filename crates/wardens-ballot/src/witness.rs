//! Witness encoding of the ballot statement: the voter's [`PackageWitness`] as bytes for the
//! WASM prover.
//!
//! `0x03 || nonce (32) || L u8 || per lane: θ u8 || θ coefficients (u64 LE, canonical) ||
//! ν u8 || ν seeds (32 bytes)`. Decoding is strict: exact length, one θ for every lane; each
//! warden's `r` is expanded again from its seed.
use wardens_crypto::lattice::expand_r;
use wardens_crypto::{FP_BYTES, Fp};
use wardens_protocol::package::PackageWitness;
use wardens_protocol::params::{MAX_FIELDS, MAX_NU};
use zeroize::Zeroizing;

pub const WITNESS_VERSION: u8 = 0x03;
/// Bytes of one opening seed.
const SEED_LEN: usize = 32;

/// Why witness bytes are refused. Carries no witness byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WitnessError {
    #[error("unknown witness version")]
    Version,
    #[error("witness bytes are truncated or too long")]
    Length,
    #[error("lane, coefficient or seed count out of range")]
    Shape,
    #[error("non-canonical field element")]
    NonCanonical,
}

/// A count as one byte; a count above 255 is written as 0, which decoding refuses.
fn count(n: usize) -> u8 {
    u8::try_from(n).unwrap_or(0)
}

pub fn encode_witness(w: &PackageWitness) -> Zeroizing<Vec<u8>> {
    let coeffs: usize = w.coeffs.iter().map(|c| 1 + FP_BYTES * c.len()).sum();
    let len = 1 + 32 + 1 + coeffs + 1 + SEED_LEN * w.seeds.len();
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    out.push(WITNESS_VERSION);
    out.extend_from_slice(&w.nonce);
    out.push(count(w.coeffs.len()));
    for lane in &w.coeffs {
        out.push(count(lane.len()));
        for c in lane.iter() {
            out.extend_from_slice(&c.to_le_bytes());
        }
    }
    out.push(count(w.seeds.len()));
    for s in &w.seeds {
        out.extend_from_slice(s.as_ref());
    }
    out
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WitnessError> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(WitnessError::Length)?;
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, WitnessError> {
        self.take(1)?.first().copied().ok_or(WitnessError::Length)
    }
}

pub fn decode_witness(b: &[u8]) -> Result<PackageWitness, WitnessError> {
    let mut r = Reader(b);
    if r.u8()? != WITNESS_VERSION {
        return Err(WitnessError::Version);
    }
    let nonce: [u8; 32] = r.take(32)?.try_into().map_err(|_| WitnessError::Length)?;
    let lanes = r.u8()?;
    if lanes == 0 || lanes > MAX_FIELDS {
        return Err(WitnessError::Shape);
    }
    let mut theta = None;
    let mut coeffs = Vec::with_capacity(usize::from(lanes));
    for _ in 0..lanes {
        let t = r.u8()?;
        if t == 0 || t > MAX_NU || theta.is_some_and(|th| th != t) {
            return Err(WitnessError::Shape);
        }
        theta = Some(t);
        let mut lane = Zeroizing::new(Vec::with_capacity(usize::from(t)));
        for _ in 0..t {
            let c = Fp::from_le_slice(r.take(FP_BYTES)?).map_err(|_| WitnessError::NonCanonical)?;
            lane.push(c);
        }
        coeffs.push(lane);
    }
    let nu = r.u8()?;
    if nu == 0 || nu > MAX_NU {
        return Err(WitnessError::Shape);
    }
    let mut seeds = Vec::with_capacity(usize::from(nu));
    for _ in 0..nu {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(r.take(SEED_LEN)?);
        seeds.push(seed);
    }
    if !r.0.is_empty() {
        return Err(WitnessError::Length);
    }
    let r = seeds.iter().map(|s| expand_r(s)).collect();
    Ok(PackageWitness {
        nonce,
        coeffs,
        seeds,
        r,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn witness() -> PackageWitness {
        let seeds: Vec<_> = (0..5u8).map(|i| Zeroizing::new([i; 32])).collect();
        PackageWitness {
            nonce: [7; 32],
            coeffs: (0..2u64)
                .map(|l| {
                    Zeroizing::new(
                        (0..3u64)
                            .map(|i| Fp::from_canonical(l * 10 + i).unwrap())
                            .collect(),
                    )
                })
                .collect(),
            r: seeds.iter().map(|s| expand_r(s)).collect(),
            seeds,
        }
    }

    fn same(a: &PackageWitness, b: &PackageWitness) -> bool {
        a.nonce == b.nonce
            && a.coeffs.len() == b.coeffs.len()
            && a.coeffs.iter().zip(&b.coeffs).all(|(x, y)| **x == **y)
            && a.seeds.len() == b.seeds.len()
            && a.seeds.iter().zip(&b.seeds).all(|(x, y)| **x == **y)
            && a.r.len() == b.r.len()
            && a.r.iter().zip(&b.r).all(|(x, y)| **x == **y)
    }

    #[test]
    fn round_trip() {
        let w = witness();
        let bytes = encode_witness(&w);
        assert_eq!(bytes.len(), 1 + 32 + 1 + 2 * (1 + 24) + 1 + 160);
        assert!(same(&decode_witness(&bytes).unwrap(), &w));
    }

    /// Decoding expands `r` from the seeds rather than trusting any `r` the encoder held.
    #[test]
    fn decode_expands_r_from_the_seeds() {
        let mut w = witness();
        w.r[1][0] = w.r[1][0].wrapping_add(1);
        let back = decode_witness(&encode_witness(&w)).unwrap();
        assert_eq!(*back.r[1], *expand_r(&w.seeds[1]));
        assert_ne!(*back.r[1], *w.r[1]);
    }

    #[test]
    fn strict_decode() {
        let bytes = encode_witness(&witness()).to_vec();
        let err = |b: &[u8]| decode_witness(b).err();
        for cut in 0..bytes.len() {
            assert!(err(&bytes[..cut]).is_some(), "cut {cut}");
        }
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(err(&long), Some(WitnessError::Length));
        let mut b = bytes.clone();
        b[33] = 0;
        assert_eq!(err(&b), Some(WitnessError::Shape));
        // Second lane claims θ = 2 while the first has 3.
        let mut b = bytes.clone();
        b[34 + 25] = 2;
        assert_eq!(err(&b), Some(WitnessError::Shape));
        // First coefficient set to p.
        let mut b = bytes.clone();
        b[35..43].copy_from_slice(&wardens_crypto::P.to_le_bytes());
        assert_eq!(err(&b), Some(WitnessError::NonCanonical));
        let mut b = bytes;
        let nu_at = 34 + 2 * 25;
        b[nu_at] = 0;
        assert_eq!(err(&b), Some(WitnessError::Shape));
    }

    /// Witness bytes of the earlier versions (keys instead of seeds) are refused before any
    /// other field is read.
    #[test]
    fn old_witness_versions_are_refused() {
        let bytes = encode_witness(&witness()).to_vec();
        assert_eq!(bytes[0], 0x03);
        for v in [0x01, 0x02, 0x04] {
            let mut b = bytes.clone();
            b[0] = v;
            assert_eq!(decode_witness(&b).err(), Some(WitnessError::Version), "{v}");
        }
    }

    #[test]
    fn ragged_witness_does_not_decode() {
        let mut w = witness();
        w.coeffs[1].pop();
        assert_eq!(
            decode_witness(&encode_witness(&w)).err(),
            Some(WitnessError::Shape)
        );
    }
}
