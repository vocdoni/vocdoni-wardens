//! Goldilocks evaluation of a polynomial of `Z[X]/(X^256 + 1)` at the 256 roots `ψ^(2k+1)` of
//! `X^256 + 1`, the AIR constants of the complaint's ring identities (`wardens_complaint::cpoly`).
use wardens_crypto::P;

/// Coefficients of a polynomial of `Z[X]/(X^256 + 1)`.
pub const N: usize = 256;

/// `ψ = 7^((p−1)/512)`, a primitive 512th root of unity, so `ψ^256 = −1`.
pub const PSI: u64 = 1_803_076_106_186_727_246;

const EPSILON: u64 = 0xFFFF_FFFF; // 2^64 mod p

/// `a + b mod p` for canonical inputs.
fn gl_add(a: u64, b: u64) -> u64 {
    let (s, carry) = a.overflowing_add(b);
    if carry || s >= P {
        s.wrapping_sub(P)
    } else {
        s
    }
}

/// `a − b mod p` for canonical inputs.
fn gl_sub(a: u64, b: u64) -> u64 {
    let (d, borrow) = a.overflowing_sub(b);
    if borrow { d.wrapping_add(P) } else { d }
}

/// `x mod p` for any u128, using `2^64 ≡ 2^32 − 1` and `2^96 ≡ −1`.
fn reduce128(x: u128) -> u64 {
    let lo = x as u64;
    let hi = (x >> 64) as u64;
    let hi_hi = hi >> 32;
    let hi_lo = hi & EPSILON;
    let (mut t0, borrow) = lo.overflowing_sub(hi_hi);
    if borrow {
        t0 = t0.wrapping_sub(EPSILON);
    }
    let t1 = hi_lo * EPSILON;
    let (s, carry) = t0.overflowing_add(t1);
    let s = s.wrapping_add(EPSILON * u64::from(carry));
    if s >= P { s - P } else { s }
}

/// `a·b mod p` for canonical inputs.
fn gl_mul(a: u64, b: u64) -> u64 {
    reduce128(u128::from(a) * u128::from(b))
}

fn gl_pow(mut base: u64, mut e: u64) -> u64 {
    let mut acc = 1;
    while e > 0 {
        if e & 1 == 1 {
            acc = gl_mul(acc, base);
        }
        base = gl_mul(base, base);
        e >>= 1;
    }
    acc
}

/// `w_k = ψ^(2k+1)` for k < 256, the roots of `X^256 + 1`.
pub fn roots() -> [u64; N] {
    let psi2 = gl_mul(PSI, PSI);
    let mut out = [0u64; N];
    let mut w = PSI;
    for r in out.iter_mut() {
        *r = w;
        w = gl_mul(w, psi2);
    }
    out
}

/// `f(ψ^(2k+1))` for every k, for a polynomial given by its field coefficients: a twist by `ψ^m`
/// followed by a radix-2 DFT with `ω = ψ^2`.
pub fn eval_at_roots(f: &[u64; N]) -> [u64; N] {
    let mut a = [0u64; N];
    let mut tw = 1;
    for (m, x) in f.iter().enumerate() {
        // Bit-reversed load so the in-place butterflies produce natural order.
        let r = (m as u8).reverse_bits() as usize;
        if let Some(slot) = a.get_mut(r) {
            *slot = gl_mul(*x, tw);
        }
        tw = gl_mul(tw, PSI);
    }
    let mut len = 2;
    while len <= N {
        let w_len = gl_pow(gl_mul(PSI, PSI), (N / len) as u64);
        for chunk in a.chunks_exact_mut(len) {
            let (lo, hi) = chunk.split_at_mut(len / 2);
            let mut w = 1;
            for (u, v) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = gl_mul(*v, w);
                *v = gl_sub(*u, t);
                *u = gl_add(*u, t);
                w = gl_mul(w, w_len);
            }
        }
        len *= 2;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use wardens_crypto::Fp;

    fn rng() -> StdRng {
        StdRng::seed_from_u64(0x5eed_0006)
    }

    /// Horner evaluation of `f` at `x`, the direct reference for `eval_at_roots`.
    fn eval_direct(f: &[u64; N], x: u64) -> u64 {
        f.iter().rev().fold(0, |acc, &c| gl_add(gl_mul(acc, x), c))
    }

    #[test]
    fn psi_is_a_primitive_512th_root() {
        assert_eq!(gl_pow(7, (P - 1) / 512), PSI);
        assert_eq!(gl_pow(PSI, 256), P - 1);
        assert_eq!(gl_pow(PSI, 512), 1);
        let w = roots();
        for (k, wk) in w.iter().enumerate() {
            assert_eq!(*wk, gl_pow(PSI, 2 * k as u64 + 1));
            assert_eq!(gl_pow(*wk, 256), P - 1, "root {k} of X^256 + 1");
        }
    }

    #[test]
    fn field_ops_equal_wardens_fp() {
        let mut r = rng();
        let edge = [
            0,
            1,
            2,
            EPSILON,
            EPSILON + 1,
            P - 2,
            P - 1,
            1 << 63,
            (1 << 32) + 7,
        ];
        let mut vals: Vec<u64> = edge.to_vec();
        vals.extend((0..200).map(|_| r.next_u64() % P));
        for &a in &vals {
            for &b in &vals {
                let (fa, fb) = (
                    Fp::from_canonical(a).unwrap(),
                    Fp::from_canonical(b).unwrap(),
                );
                assert_eq!(gl_mul(a, b), (fa * fb).value());
                assert_eq!(gl_add(a, b), (fa + fb).value());
                assert_eq!(gl_sub(a, b), (fa - fb).value());
            }
        }
    }

    fn random_poly(r: &mut StdRng) -> [u64; N] {
        core::array::from_fn(|_| r.next_u64() % P)
    }

    #[test]
    fn eval_at_roots_equals_horner() {
        let mut r = rng();
        let w = roots();
        for _ in 0..8 {
            let f = random_poly(&mut r);
            let e = eval_at_roots(&f);
            for k in 0..N {
                assert_eq!(e[k], eval_direct(&f, w[k]));
            }
        }
    }
}
