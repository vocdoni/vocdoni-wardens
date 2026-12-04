//! Integer-exact ring identities in `Z[X]/(X^256 + 1)`, checked by evaluation at the 256 roots
//! `ψ^(2k+1)` of `X^256 + 1` in Goldilocks, as T_poly's accumulators do (spec R-MLDSA, audit F10).
//! The check is exact over Z because every coefficient of the difference is below `p/2`.
use wardens_crypto::P;
use zeroize::Zeroizing;

use crate::mldsa_ref::{K, L, N};

/// `ψ = 7^((p−1)/512)`, a primitive 512th root of unity, so `ψ^256 = −1`.
pub const PSI: u64 = 1_803_076_106_186_727_246;

const EPSILON: u64 = 0xFFFF_FFFF; // 2^64 mod p

/// `a + b mod p` for canonical inputs.
pub fn gl_add(a: u64, b: u64) -> u64 {
    let (s, carry) = a.overflowing_add(b);
    if carry || s >= P {
        s.wrapping_sub(P)
    } else {
        s
    }
}

/// `a − b mod p` for canonical inputs.
pub fn gl_sub(a: u64, b: u64) -> u64 {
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
pub fn gl_mul(a: u64, b: u64) -> u64 {
    reduce128(u128::from(a) * u128::from(b))
}

pub fn gl_pow(mut base: u64, mut e: u64) -> u64 {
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

/// The signed integer `v` as a field element; `|v| < p` always holds for i64 inputs of interest.
pub fn gl_from_i64(v: i64) -> u64 {
    if v >= 0 {
        reduce128(u128::from(v.unsigned_abs()))
    } else {
        gl_sub(0, reduce128(u128::from(v.unsigned_abs())))
    }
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

/// Horner evaluation of `f` at `x`, the direct reference for `eval_at_roots`.
pub fn eval_direct(f: &[u64; N], x: u64) -> u64 {
    f.iter().rev().fold(0, |acc, &c| gl_add(gl_mul(acc, x), c))
}

/// The F10 accumulators: for every (i, k), `D = 0` on row 0, `D' = D·w_k + E` on rows 0..254,
/// and `D·w_k + E = 0` on row 255, where row r holds coefficient `m = 255 − r` and
/// `E = Σ_j Â[i][j][k]·z_j[m] − T̂[i][k]·c[m] − u_i[m]`. `a_eval` is laid out `[i][j][k]`,
/// `t_eval` `[i][k]`; wrong lengths return false.
pub fn identity_holds_at_roots(
    a_eval: &[u64],
    t_eval: &[u64],
    z: &[[i32; N]; L],
    c: &[i8; N],
    u: &[[i64; N]; K],
) -> bool {
    if a_eval.len() != K * L * N || t_eval.len() != K * N {
        return false;
    }
    let w = roots();
    let zf: Zeroizing<Vec<[u64; N]>> = Zeroizing::new(
        z.iter()
            .map(|zj| zj.map(|v| gl_from_i64(i64::from(v))))
            .collect(),
    );
    let cf = Zeroizing::new(c.map(|v| gl_from_i64(i64::from(v))));
    for (i, ui) in u.iter().enumerate() {
        let uf = Zeroizing::new(ui.map(gl_from_i64));
        for (k, &wk) in w.iter().enumerate() {
            let a_ik: Vec<u64> = (0..L)
                .map(|j| a_eval.get((i * L + j) * N + k).copied().unwrap_or(0))
                .collect();
            let t_ik = t_eval.get(i * N + k).copied().unwrap_or(0);
            let mut d = 0u64;
            for r in 0..N {
                let m = N - 1 - r;
                let mut e = 0u64;
                for (a, zj) in a_ik.iter().zip(zf.iter()) {
                    e = gl_add(e, gl_mul(*a, zj.get(m).copied().unwrap_or(0)));
                }
                e = gl_sub(e, gl_mul(t_ik, cf.get(m).copied().unwrap_or(0)));
                e = gl_sub(e, uf.get(m).copied().unwrap_or(0));
                d = gl_add(gl_mul(d, wk), e);
            }
            // After the row-255 step `d` is the last-row expression `D·w_k + E`.
            if d != 0 {
                return false;
            }
        }
    }
    true
}

/// Negacyclic product in `Z[X]/(X^256 + 1)` with exact i64 arithmetic (callers keep it < 2^63).
pub fn negacyclic_mul_add(acc: &mut [i64; N], a: &[i64; N], b: &[i64; N]) {
    for (x, &ax) in a.iter().enumerate() {
        if ax == 0 {
            continue;
        }
        for (y, &by) in b.iter().enumerate() {
            let p = ax * by;
            if x + y < N {
                if let Some(s) = acc.get_mut(x + y) {
                    *s += p;
                }
            } else if let Some(s) = acc.get_mut(x + y - N) {
                *s -= p;
            }
        }
    }
}

/// `Y_i = Σ_j A_ij·z_j − c·t1_i·2^13` over Z (schoolbook), with A and `t1·2^13` in [0, q).
pub fn lattice_y(
    a_coeff: &[[[u32; N]; L]; K],
    t1_2d: &[[u32; N]; K],
    z: &[[i32; N]; L],
    c: &[i8; N],
) -> [[i64; N]; K] {
    let zi: Zeroizing<Vec<[i64; N]>> =
        Zeroizing::new(z.iter().map(|zj| zj.map(i64::from)).collect());
    let ci = Zeroizing::new(c.map(i64::from));
    let mut y = [[0i64; N]; K];
    for ((yi, ai), ti) in y.iter_mut().zip(a_coeff.iter()).zip(t1_2d.iter()) {
        for (aij, zj) in ai.iter().zip(zi.iter()) {
            negacyclic_mul_add(yi, &aij.map(i64::from), zj);
        }
        let mut ct = Zeroizing::new([0i64; N]);
        negacyclic_mul_add(&mut ct, &ci, &ti.map(i64::from));
        for (v, s) in yi.iter_mut().zip(ct.iter()) {
            *v -= s;
        }
    }
    y
}

/// The schoolbook reference of `identity_holds_at_roots`: `Y_i == u_i` exactly over Z.
pub fn identity_holds_schoolbook(
    a_coeff: &[[[u32; N]; L]; K],
    t1_2d: &[[u32; N]; K],
    z: &[[i32; N]; L],
    c: &[i8; N],
    u: &[[i64; N]; K],
) -> bool {
    lattice_y(a_coeff, t1_2d, z, c) == *u
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mldsa_ref::{GAMMA2, Q, QUOT_BOUND, Z_BOUND, decompose};
    use rand::{Rng, RngExt, SeedableRng, rngs::StdRng};
    use wardens_crypto::Fp;

    fn rng() -> StdRng {
        StdRng::seed_from_u64(0x5eed_0006)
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
        for v in [0i64, 1, -1, i64::MAX, i64::MIN, -(Q - 1), 1 << 55] {
            let want = Fp::from_u128_reduced((i128::from(v).rem_euclid(P as i128)) as u128);
            assert_eq!(gl_from_i64(v), want.value());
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

    struct Case {
        a: Box<[[[u32; N]; L]; K]>,
        t: [[u32; N]; K],
        z: [[i32; N]; L],
        c: [i8; N],
    }

    impl Case {
        fn evals(&self) -> (Vec<u64>, Vec<u64>) {
            let mut a_eval = Vec::new();
            for ai in self.a.iter() {
                for aij in ai {
                    a_eval.extend(eval_at_roots(&aij.map(u64::from)));
                }
            }
            let t_eval = self
                .t
                .iter()
                .flat_map(|ti| eval_at_roots(&ti.map(u64::from)))
                .collect();
            (a_eval, t_eval)
        }

        /// The honest `u = r1·2γ2 + r0 + q·Q` with `(r1, r0) = decompose(Y mod q)`.
        fn honest_u(&self) -> [[i64; N]; K] {
            let y = lattice_y(&self.a, &self.t, &self.z, &self.c);
            y.map(|yi| {
                yi.map(|v| {
                    let (r1, r0) = decompose(v.rem_euclid(Q) as u32);
                    let red = i64::from(r1) * 2 * GAMMA2 + i64::from(r0);
                    let quot = (v - red) / Q;
                    assert_eq!(red + quot * Q, v);
                    assert!(quot.abs() <= QUOT_BOUND);
                    v
                })
            })
        }
    }

    fn random_case(r: &mut StdRng) -> Case {
        let mut c = [0i8; N];
        for _ in 0..49 {
            c[r.random_range(0..N)] = if r.random::<bool>() { 1 } else { -1 };
        }
        Case {
            a: Box::new(core::array::from_fn(|_| {
                core::array::from_fn(|_| core::array::from_fn(|_| r.random_range(0..Q as u32)))
            })),
            t: core::array::from_fn(|_| core::array::from_fn(|_| r.random_range(0..1024u32) << 13)),
            z: core::array::from_fn(|_| {
                core::array::from_fn(|_| r.random_range(-Z_BOUND as i32..=Z_BOUND as i32))
            }),
            c,
        }
    }

    /// Every coefficient at its extreme, `c` with τ = 49 entries: |Y[255]| reaches the bound
    /// 5,621,889,181,016,064.
    fn boundary_case(sign: i32) -> Case {
        let mut c = [0i8; N];
        c[..49].fill(-(sign as i8));
        Case {
            a: Box::new([[[Q as u32 - 1; N]; L]; K]),
            t: [[1023 << 13; N]; K],
            z: [[sign * Z_BOUND as i32; N]; L],
            c,
        }
    }

    #[test]
    fn identity_at_roots_equals_schoolbook() {
        let mut r = rng();
        let mut cases: Vec<Case> = (0..6).map(|_| random_case(&mut r)).collect();
        cases.push(boundary_case(1));
        cases.push(boundary_case(-1));
        for case in &cases {
            let (a_eval, t_eval) = case.evals();
            let u = case.honest_u();
            assert!(identity_holds_schoolbook(
                &case.a, &case.t, &case.z, &case.c, &u
            ));
            assert!(identity_holds_at_roots(
                &a_eval, &t_eval, &case.z, &case.c, &u
            ));
            // A change of q (same residue, quotient off by one) breaks the integer identity.
            for (i, m, delta) in [(0, 0, 1), (5, 0, -1), (3, 0, Q), (2, 255, Q), (1, 77, -Q)] {
                let mut bad = u;
                bad[i][m] += delta;
                assert!(!identity_holds_schoolbook(
                    &case.a, &case.t, &case.z, &case.c, &bad
                ));
                assert!(!identity_holds_at_roots(
                    &a_eval, &t_eval, &case.z, &case.c, &bad
                ));
            }
            // Coefficient m = 0 alone, the one a "D = 0 on the last row" boundary would drop.
            let mut z0 = case.z;
            z0[4][0] = if z0[4][0] == 0 { 1 } else { -z0[4][0] };
            assert!(!identity_holds_schoolbook(
                &case.a, &case.t, &z0, &case.c, &u
            ));
            assert!(!identity_holds_at_roots(&a_eval, &t_eval, &z0, &case.c, &u));
        }
    }

    #[test]
    fn boundary_y_matches_the_spec_bound() {
        let case = boundary_case(1);
        let y = lattice_y(&case.a, &case.t, &case.z, &case.c);
        let max = y.iter().flatten().map(|v| v.abs()).max().unwrap();
        assert_eq!(max, 5_621_889_181_016_064);
        assert!(max < 1 << 53);
    }

    #[test]
    fn wrong_lengths_are_false() {
        let case = boundary_case(1);
        let (a_eval, t_eval) = case.evals();
        let u = case.honest_u();
        assert!(!identity_holds_at_roots(
            &a_eval[1..],
            &t_eval,
            &case.z,
            &case.c,
            &u
        ));
        assert!(!identity_holds_at_roots(
            &a_eval,
            &t_eval[1..],
            &case.z,
            &case.c,
            &u
        ));
    }
}
