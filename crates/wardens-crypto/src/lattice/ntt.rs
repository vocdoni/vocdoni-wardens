//! Negacyclic NTT over `F_p[X]/(X^256 + 1)`: Cooley-Tukey with bit-reversed powers of a primitive
//! 512-th root `PSI`, so pointwise products of transforms are ring products. The output order of
//! [`ntt`] (slot `e` holds the evaluation at `PSI^(2·bitrev8(e)+1)`) is the wire's NTT form.
use super::{D, Poly};
use crate::field::{Fp, P};

/// `TWO_ADIC_GENERATORS[9]` of Plonky3's Goldilocks: a primitive 512-th root of unity.
const PSI_RAW: u64 = 0x1905_d02a_5c41_1f4e;
pub const PSI: Fp = Fp::from_u64_reduced(PSI_RAW);
/// `ZETAS[k] = PSI^bitrev8(k)`.
pub const ZETAS: [Fp; D] = zetas(false);
/// `ZETAS_INV[k] = ZETAS[k]^(−1)`.
pub const ZETAS_INV: [Fp; D] = zetas(true);
/// `2^(−1) = (p + 1) / 2`.
const INV2: Fp = Fp::from_u64_reduced(P.div_ceil(2));

/// Compile-time table builder: `%` and indexing run in const evaluation only.
#[allow(clippy::indexing_slicing)]
const fn zetas(inverse: bool) -> [Fp; D] {
    const fn mul(a: u64, b: u64) -> u64 {
        ((a as u128 * b as u128) % P as u128) as u64
    }
    let mut out = [Fp::ZERO; D];
    let mut k = 0;
    while k < D {
        let e = (k as u8).reverse_bits() as u32;
        // PSI^(−e) = PSI^(512 − e).
        let mut n = if inverse { 512 - e } else { e };
        let (mut base, mut acc) = (PSI_RAW, 1u64);
        while n > 0 {
            if n & 1 == 1 {
                acc = mul(acc, base);
            }
            base = mul(base, base);
            n >>= 1;
        }
        out[k] = Fp::from_u64_reduced(acc);
        k += 1;
    }
    out
}

/// In-place forward transform; layer `l` uses `ZETAS[2^l + b]` for butterfly block `b`.
pub fn ntt(a: &mut Poly) {
    for l in 0..8 {
        let len = D >> (l + 1);
        let zetas = ZETAS.iter().skip(1 << l);
        for (block, z) in a.chunks_exact_mut(2 * len).zip(zetas) {
            let (lo, hi) = block.split_at_mut(len);
            for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = *z * *y;
                *y = *x - t;
                *x += t;
            }
        }
    }
}

/// In-place inverse of [`ntt`], including the factor `1/256`.
pub fn intt(a: &mut Poly) {
    for l in (0..8).rev() {
        let len = D >> (l + 1);
        let zetas = ZETAS_INV.iter().skip(1 << l);
        for (block, zi) in a.chunks_exact_mut(2 * len).zip(zetas) {
            let zi = *zi * INV2;
            let (lo, hi) = block.split_at_mut(len);
            for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                let (u, v) = (*x, *y);
                *x = (u + v) * INV2;
                *y = (u - v) * zi;
            }
        }
    }
}

/// `acc += x ⊙ y`, slot by slot.
pub fn pointwise_acc(acc: &mut Poly, x: &Poly, y: &Poly) {
    for (a, (x, y)) in acc.iter_mut().zip(x.iter().zip(y.iter())) {
        *a += *x * *y;
    }
}
