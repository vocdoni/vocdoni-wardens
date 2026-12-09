//! Goldilocks prime field, p = 2^64 - 2^32 + 1 (spec D2).
//!
//! `Fp` always holds a canonical value < p. The byte encoding is 8 bytes little-endian;
//! non-canonical bytes are a decode error. Arithmetic and reduction are branch-free (R6).
use core::fmt;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};
use rand_core::CryptoRng;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use crate::error::CryptoError;

/// The Goldilocks prime.
pub const P: u64 = 0xFFFF_FFFF_0000_0001;
/// Encoded size of one field element.
pub const FP_BYTES: usize = 8;
/// `2^64 mod p`.
const EPSILON: u64 = 0xFFFF_FFFF;

/// All ones when `b`, else zero.
const fn mask(b: bool) -> u64 {
    0u64.wrapping_sub(b as u64)
}

/// Adds p back after a borrow: `a − b mod p` from `(x, br) = a.overflowing_sub(b)`, for `a, b < p`
/// and for `b = p`.
const fn sub_fix(x: u64, br: bool) -> u64 {
    x.wrapping_add(P & mask(br))
}

/// `x mod p` without division: `2^64 ≡ ε` and `2^96 ≡ −1`.
fn reduce128(x: u128) -> u64 {
    let lo = x as u64;
    let hi = (x >> 64) as u64;
    let (hh, hl) = (hi >> 32, hi & EPSILON);
    let (t0, br) = lo.overflowing_sub(hh);
    // On a borrow t0 ≥ 2^64 − 2^32 + 1 > ε, so this does not wrap.
    let t0 = t0.wrapping_sub(EPSILON & mask(br));
    let t1 = hl * EPSILON;
    let (t2, c) = t0.overflowing_add(t1);
    // On a carry t2 ≤ 2^64 − 2^33, so adding ε does not wrap.
    let t2 = t2.wrapping_add(EPSILON & mask(c));
    let (t3, br) = t2.overflowing_sub(P);
    u64::conditional_select(&t3, &t2, Choice::from(u8::from(br)))
}

/// A canonical Goldilocks field element.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Zeroize)]
pub struct Fp(u64);

impl fmt::Debug for Fp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fp({})", self.0)
    }
}

impl Fp {
    pub const ZERO: Fp = Fp(0);
    pub const ONE: Fp = Fp(1);

    /// Returns `None` when `v >= p`.
    pub const fn from_canonical(v: u64) -> Option<Fp> {
        if v < P { Some(Fp(v)) } else { None }
    }

    /// Reduces any u64 modulo p.
    pub const fn from_u64_reduced(v: u64) -> Fp {
        let (t, br) = v.overflowing_sub(P);
        Fp(sub_fix(t, br))
    }

    /// Reduces any u128 modulo p (used by the mask stream, D3).
    pub fn from_u128_reduced(v: u128) -> Fp {
        Fp(reduce128(v))
    }

    /// `x mod p` for a signed integer.
    pub const fn from_signed(x: i64) -> Fp {
        Fp((x as u64).wrapping_add(P & ((x >> 63) as u64)))
    }

    /// The canonical representative in [0, p).
    pub const fn value(self) -> u64 {
        self.0
    }

    pub const fn to_le_bytes(self) -> [u8; FP_BYTES] {
        self.0.to_le_bytes()
    }

    /// Strict decode: rejects values >= p.
    pub fn from_le_bytes(b: [u8; FP_BYTES]) -> Result<Fp, CryptoError> {
        Fp::from_canonical(u64::from_le_bytes(b)).ok_or(CryptoError::NonCanonicalField)
    }

    /// Strict decode from a slice that must be exactly 8 bytes.
    pub fn from_le_slice(b: &[u8]) -> Result<Fp, CryptoError> {
        let arr: [u8; FP_BYTES] = b.try_into().map_err(|_| CryptoError::InvalidLength {
            what: "field element",
            expected: FP_BYTES,
            got: b.len(),
        })?;
        Fp::from_le_bytes(arr)
    }

    pub fn pow(self, mut e: u64) -> Fp {
        let mut base = self;
        let mut acc = Fp::ONE;
        while e > 0 {
            if e & 1 == 1 {
                acc *= base;
            }
            base *= base;
            e >>= 1;
        }
        acc
    }

    /// Multiplicative inverse (Fermat), `None` for zero.
    pub fn inverse(self) -> Option<Fp> {
        if self.0 == 0 {
            None
        } else {
            Some(self.pow(P - 2))
        }
    }

    /// Uniform sample by rejection from 64 random bits.
    pub fn random<R: CryptoRng + ?Sized>(rng: &mut R) -> Fp {
        loop {
            let v = rng.next_u64();
            if v < P {
                return Fp(v);
            }
        }
    }
}

impl From<u8> for Fp {
    fn from(v: u8) -> Fp {
        Fp(u64::from(v))
    }
}

impl ConstantTimeEq for Fp {
    fn ct_eq(&self, other: &Fp) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl ConditionallySelectable for Fp {
    fn conditional_select(a: &Fp, b: &Fp, choice: Choice) -> Fp {
        Fp(u64::conditional_select(&a.0, &b.0, choice))
    }
}

impl Add for Fp {
    type Output = Fp;
    fn add(self, rhs: Fp) -> Fp {
        // a, b < p, so the true sum is < 2p and one subtraction of p suffices; on a carry the
        // wrapped value minus p is the result.
        let (s, c) = self.0.overflowing_add(rhs.0);
        let (t, br) = s.overflowing_sub(P);
        let wrap = Choice::from(u8::from(c | !br));
        Fp(u64::conditional_select(&s, &t, wrap))
    }
}

impl Sub for Fp {
    type Output = Fp;
    fn sub(self, rhs: Fp) -> Fp {
        let (d, br) = self.0.overflowing_sub(rhs.0);
        Fp(sub_fix(d, br))
    }
}

impl Neg for Fp {
    type Output = Fp;
    fn neg(self) -> Fp {
        Fp::ZERO - self
    }
}

impl Mul for Fp {
    type Output = Fp;
    fn mul(self, rhs: Fp) -> Fp {
        Fp(reduce128(u128::from(self.0) * u128::from(rhs.0)))
    }
}

impl AddAssign for Fp {
    fn add_assign(&mut self, rhs: Fp) {
        *self = *self + rhs;
    }
}

impl SubAssign for Fp {
    fn sub_assign(&mut self, rhs: Fp) {
        *self = *self - rhs;
    }
}

impl MulAssign for Fp {
    fn mul_assign(&mut self, rhs: Fp) {
        *self = *self * rhs;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(x: u128) -> u64 {
        (x % u128::from(P)) as u64
    }

    #[test]
    fn reduce128_edge_cases() {
        let p = u128::from(P);
        let e = u128::from(EPSILON);
        for x in [
            0,
            1,
            p - 1,
            p,
            p + 1,
            (p - 1) * (p - 1),
            u128::MAX,
            1 << 96,
            (1 << 96) - 1,
            (1 << 96) + 1,
            1 << 64,
            (1 << 64) - 1,
            u128::from(u64::MAX) * u128::from(u64::MAX),
            e << 64,
            (e << 64) | u128::from(u64::MAX),
            (u128::from(u64::MAX) << 64) | e,
            u128::from(u64::MAX) << 64,
        ] {
            assert_eq!(reduce128(x), reference(x), "{x:#x}");
        }
    }
}
