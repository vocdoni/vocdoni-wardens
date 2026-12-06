//! Witness of the ballot statement: the voter's [`VoterWitness`], and its bytes for the WASM
//! prover.
//!
//! `0x02 || nonce (32) || sk_v (32) || rho (32) || L u8 || per lane: θ u8 || θ coefficients
//! (u64 LE, canonical) || ν u8 || ν keys (32 bytes)`. Decoding is strict: exact length, one θ
//! for every lane.
use wardens_crypto::kem::SHARED_KEY_LEN;
use wardens_crypto::{FP_BYTES, Fp, SharedKey};
use wardens_protocol::package::PackageWitness;
use wardens_protocol::params::{MAX_FIELDS, MAX_NU};
use zeroize::{Zeroize, Zeroizing};

use crate::handle::HandleSecret;

pub const WITNESS_VERSION: u8 = 0x02;

/// Everything the voter proves a ballot from, besides the credential: the package witness and
/// the handle's private inputs.
pub struct VoterWitness {
    pub package: PackageWitness,
    pub handle: HandleSecret,
}

impl core::fmt::Debug for VoterWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VoterWitness(<redacted>)")
    }
}

/// Why witness bytes are refused. Carries no witness byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WitnessError {
    #[error("unknown witness version")]
    Version,
    #[error("witness bytes are truncated or too long")]
    Length,
    #[error("lane, coefficient or key count out of range")]
    Shape,
    #[error("non-canonical field element")]
    NonCanonical,
}

/// A count as one byte; a count above 255 is written as 0, which decoding refuses.
fn count(n: usize) -> u8 {
    u8::try_from(n).unwrap_or(0)
}

pub fn encode_witness(vw: &VoterWitness) -> Zeroizing<Vec<u8>> {
    let w = &vw.package;
    let coeffs: usize = w.coeffs.iter().map(|c| 1 + FP_BYTES * c.len()).sum();
    let len = 1 + 3 * 32 + 1 + coeffs + 1 + SHARED_KEY_LEN * w.keys.len();
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    out.push(WITNESS_VERSION);
    out.extend_from_slice(&w.nonce);
    out.extend_from_slice(&vw.handle.sk_v);
    out.extend_from_slice(&vw.handle.rho);
    out.push(count(w.coeffs.len()));
    for lane in &w.coeffs {
        out.push(count(lane.len()));
        for c in lane.iter() {
            out.extend_from_slice(&c.to_le_bytes());
        }
    }
    out.push(count(w.keys.len()));
    for k in &w.keys {
        out.extend_from_slice(k.as_bytes());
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

    fn array(&mut self) -> Result<[u8; 32], WitnessError> {
        self.take(32)?.try_into().map_err(|_| WitnessError::Length)
    }
}

pub fn decode_witness(b: &[u8]) -> Result<VoterWitness, WitnessError> {
    let mut r = Reader(b);
    if r.u8()? != WITNESS_VERSION {
        return Err(WitnessError::Version);
    }
    let nonce = r.array()?;
    let handle = HandleSecret {
        sk_v: r.array()?,
        rho: r.array()?,
    };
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
    let mut keys = Vec::with_capacity(usize::from(nu));
    for _ in 0..nu {
        let mut k: [u8; SHARED_KEY_LEN] = r
            .take(SHARED_KEY_LEN)?
            .try_into()
            .map_err(|_| WitnessError::Length)?;
        keys.push(SharedKey::from_bytes(k));
        k.zeroize();
    }
    if !r.0.is_empty() {
        return Err(WitnessError::Length);
    }
    Ok(VoterWitness {
        package: PackageWitness {
            nonce,
            coeffs,
            keys,
        },
        handle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn witness() -> VoterWitness {
        let package = PackageWitness {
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
            keys: (0..5u8).map(|i| SharedKey::from_bytes([i; 32])).collect(),
        };
        let handle = HandleSecret {
            sk_v: [8; 32],
            rho: [9; 32],
        };
        VoterWitness { package, handle }
    }

    fn same(a: &VoterWitness, b: &VoterWitness) -> bool {
        let (h, k) = (&a.handle, &b.handle);
        let (a, b) = (&a.package, &b.package);
        (h.sk_v, h.rho) == (k.sk_v, k.rho)
            && a.nonce == b.nonce
            && a.coeffs.len() == b.coeffs.len()
            && a.coeffs.iter().zip(&b.coeffs).all(|(x, y)| **x == **y)
            && a.keys.len() == b.keys.len()
            && a.keys
                .iter()
                .zip(&b.keys)
                .all(|(x, y)| x.as_bytes() == y.as_bytes())
    }

    #[test]
    fn round_trip() {
        let w = witness();
        let bytes = encode_witness(&w);
        assert_eq!(bytes.len(), 1 + 96 + 1 + 2 * (1 + 24) + 1 + 160);
        assert_eq!(
            (&bytes[33..65], &bytes[65..97]),
            (&[8; 32][..], &[9; 32][..])
        );
        assert!(same(&decode_witness(&bytes).unwrap(), &w));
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
        // Version 0x01 (no sk_v or rho) and the next one.
        for v in [1, 3] {
            let mut b = bytes.clone();
            b[0] = v;
            assert_eq!(err(&b), Some(WitnessError::Version));
        }
        let mut b = bytes.clone();
        b[97] = 0;
        assert_eq!(err(&b), Some(WitnessError::Shape));
        // Second lane claims θ = 2 while the first has 3.
        let mut b = bytes.clone();
        b[98 + 25] = 2;
        assert_eq!(err(&b), Some(WitnessError::Shape));
        // First coefficient set to p.
        let mut b = bytes.clone();
        b[99..107].copy_from_slice(&wardens_crypto::P.to_le_bytes());
        assert_eq!(err(&b), Some(WitnessError::NonCanonical));
        let mut b = bytes;
        let nu_at = 98 + 2 * 25;
        b[nu_at] = 0;
        assert_eq!(err(&b), Some(WitnessError::Shape));
    }

    #[test]
    fn ragged_witness_does_not_decode() {
        let mut w = witness();
        w.package.coeffs[1].pop();
        assert_eq!(
            decode_witness(&encode_witness(&w)).err(),
            Some(WitnessError::Shape)
        );
    }
}
