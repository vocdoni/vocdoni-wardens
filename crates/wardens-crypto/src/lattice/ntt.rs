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
/// `256^(−1) = p − (p − 1) / 256`, since `256 · (p − 1) / 256 = −1`.
const INV_D: Fp = Fp::from_u64_reduced(P - (P - 1) / D as u64);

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

/// In-place inverse of [`ntt`]: unscaled Gentleman-Sande layers, then one factor `1/256`.
pub fn intt(a: &mut Poly) {
    for l in (0..8).rev() {
        let len = D >> (l + 1);
        let zetas = ZETAS_INV.iter().skip(1 << l);
        for (block, zi) in a.chunks_exact_mut(2 * len).zip(zetas) {
            let (lo, hi) = block.split_at_mut(len);
            for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                let (u, v) = (*x, *y);
                *x = u + v;
                *y = (u - v) * *zi;
            }
        }
    }
    for x in a.iter_mut() {
        *x *= INV_D;
    }
}

/// `acc += x ⊙ y`, slot by slot.
pub fn pointwise_acc(acc: &mut Poly, x: &Poly, y: &Poly) {
    for (a, (x, y)) in acc.iter_mut().zip(x.iter().zip(y.iter())) {
        *a += *x * *y;
    }
}

#[cfg(test)]
mod tests {
    use rand::rngs::ChaCha20Rng;
    use rand::{RngExt, SeedableRng};

    use super::*;

    /// The inverse that halves at every layer, which [`intt`] must match exactly.
    fn halving_intt(a: &mut Poly) {
        let inv2 = Fp::from_u64_reduced(P.div_ceil(2));
        for l in (0..8).rev() {
            let len = D >> (l + 1);
            let zetas = ZETAS_INV.iter().skip(1 << l);
            for (block, zi) in a.chunks_exact_mut(2 * len).zip(zetas) {
                let zi = *zi * inv2;
                let (lo, hi) = block.split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                    let (u, v) = (*x, *y);
                    *x = (u + v) * inv2;
                    *y = (u - v) * zi;
                }
            }
        }
    }

    #[test]
    fn inv_d_inverts_256() {
        assert_eq!(INV_D * Fp::from_u64_reduced(256), Fp::ONE);
    }

    #[test]
    fn intt_matches_the_halving_inverse() {
        let mut inputs: Vec<Poly> = (0..D)
            .map(|i| core::array::from_fn(|j| if i == j { Fp::ONE } else { Fp::ZERO }))
            .collect();
        inputs.push([Fp::from_u64_reduced(P - 1); D]);
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        inputs
            .extend((0..200).map(|_| core::array::from_fn(|_| Fp::from_u64_reduced(rng.random()))));
        for x in inputs {
            let (mut a, mut b) = (x, x);
            intt(&mut a);
            halving_intt(&mut b);
            assert_eq!(a, b);
        }
    }
}
