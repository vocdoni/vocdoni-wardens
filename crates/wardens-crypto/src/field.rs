//! Goldilocks prime field, p = 2^64 - 2^32 + 1 (spec D2).
//!
//! `Fp` always holds a canonical value < p. The byte encoding is 8 bytes little-endian;
//! non-canonical bytes are a decode error.
use core::fmt;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};
use rand_core::CryptoRng;
use zeroize::Zeroize;

use crate::error::CryptoError;

/// The Goldilocks prime.
pub const P: u64 = 0xFFFF_FFFF_0000_0001;
/// Encoded size of one field element.
pub const FP_BYTES: usize = 8;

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
        if v >= P { Fp(v - P) } else { Fp(v) }
    }

    /// Reduces any u128 modulo p (used by the mask stream, D3).
    pub const fn from_u128_reduced(v: u128) -> Fp {
        Fp((v % (P as u128)) as u64)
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

impl Add for Fp {
    type Output = Fp;
    fn add(self, rhs: Fp) -> Fp {
        // a, b < p, so the true sum is < 2p and one conditional subtraction suffices.
        // On u64 overflow the wrapped value plus 2^64 is >= p, and wrapping_sub(P) yields it - p.
        let (s, carry) = self.0.overflowing_add(rhs.0);
        if carry || s >= P {
            Fp(s.wrapping_sub(P))
        } else {
            Fp(s)
        }
    }
}

impl Sub for Fp {
    type Output = Fp;
    fn sub(self, rhs: Fp) -> Fp {
        let (d, borrow) = self.0.overflowing_sub(rhs.0);
        if borrow { Fp(d.wrapping_add(P)) } else { Fp(d) }
    }
}

impl Neg for Fp {
    type Output = Fp;
    fn neg(self) -> Fp {
        if self.0 == 0 { self } else { Fp(P - self.0) }
    }
}

impl Mul for Fp {
    type Output = Fp;
    fn mul(self, rhs: Fp) -> Fp {
        Fp::from_u128_reduced(u128::from(self.0) * u128::from(rhs.0))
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
