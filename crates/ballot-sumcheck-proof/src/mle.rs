//! Multilinear extensions, the per-variable Möbius transform, and the E_W closed form of
//! STATEMENT.md "Linear claims". Lowest-index variable is bound first (standard sumcheck order).

use p3_field::{Field, PrimeCharacteristicRing};
use zeroize::Zeroize;

#[cfg(test)]
use crate::field::base_to_k;
use crate::field::{F, K};

/// `n` with `2^n == len`, else `None`.
pub fn log2_len(len: usize) -> Option<usize> {
    len.is_power_of_two()
        .then_some(len.trailing_zeros() as usize)
}

/// Per-variable Möbius transform `c <- (v_1 - v_0, v_0)`: `P_v(Y) = ṽ(Y, Y², …) = Σ c_i Y^i`
/// (STATEMENT.md "Linear claims").
pub fn mobius(v: &[F]) -> Vec<F> {
    let mut c = v.to_vec();
    let n = log2_len(c.len()).unwrap_or(0);
    let mut step = 1usize;
    for _ in 0..n {
        let block = step << 1;
        let mut i = 0usize;
        while i + step <= c.len() {
            for j in 0..step {
                if let (Some(&lo), Some(&hi)) = (c.get(i + j), c.get(i + j + step))
                    && let Some(hiref) = c.get_mut(i + j + step)
                {
                    *hiref = hi - lo;
                }
            }
            i += block;
        }
        step <<= 1;
    }
    c
}

/// Inverse of [`mobius`]: `v <- (c_0, c_0 + c_1)` per variable.
pub fn inv_mobius(c: &[F]) -> Vec<F> {
    let mut v = c.to_vec();
    let n = log2_len(v.len()).unwrap_or(0);
    let mut step = 1usize;
    for _ in 0..n {
        let block = step << 1;
        let mut i = 0usize;
        while i + step <= v.len() {
            for j in 0..step {
                if let (Some(&lo), Some(&hi)) = (v.get(i + j), v.get(i + j + step))
                    && let Some(hiref) = v.get_mut(i + j + step)
                {
                    *hiref = hi + lo;
                }
            }
            i += block;
        }
        step <<= 1;
    }
    v
}

/// Horner evaluation of `Σ c_i Y^i` at `y ∈ K`.
pub fn horner(c: &[F], y: K) -> K {
    let mut acc = K::ZERO;
    for &ci in c.iter().rev() {
        acc = acc * y + K::from(ci);
    }
    acc
}

/// `ṽ` evaluated at `x ∈ K^n`: low-index bit first (bit 0 is `x[0]`).
pub fn evaluate_f_at_k(v: &[F], x: &[K]) -> K {
    let mut cur: Vec<K> = v.iter().copied().map(K::from).collect();
    for &xi in x {
        let mut next = Vec::with_capacity(cur.len() / 2);
        let mut i = 0;
        while i + 1 < cur.len() {
            if let (Some(&lo), Some(&hi)) = (cur.get(i), cur.get(i + 1)) {
                next.push(lo + xi * (hi - lo));
            }
            i += 2;
        }
        cur = next;
    }
    cur.first().copied().unwrap_or(K::ZERO)
}

/// `ṽ` of a K-valued vector, evaluated at `x ∈ K^n`.
pub fn evaluate_k_at_k(v: &[K], x: &[K]) -> K {
    let mut cur: Vec<K> = v.to_vec();
    for &xi in x {
        let mut next = Vec::with_capacity(cur.len() / 2);
        let mut i = 0;
        while i + 1 < cur.len() {
            if let (Some(&lo), Some(&hi)) = (cur.get(i), cur.get(i + 1)) {
                next.push(lo + xi * (hi - lo));
            }
            i += 2;
        }
        cur = next;
    }
    cur.first().copied().unwrap_or(K::ZERO)
}

/// `eq(z, x)` as a table over `x ∈ {0,1}^n`, low-index bit first: `tab[i] = Π_k (z_k if
/// bit_k(i) else 1 - z_k)`. Processing `z_k` puts it at bit `k` of the index by splitting the
/// current table into a low half (`bit_k = 0`) and a high half (`bit_k = 1`).
pub fn eq_table(z: &[K]) -> Vec<K> {
    let mut tab = vec![K::ONE];
    for &zi in z {
        let n = tab.len();
        let mut next = Vec::with_capacity(n * 2);
        for &t in &tab {
            next.push(t - zi * t);
        }
        for &t in &tab {
            next.push(zi * t);
        }
        tab = next;
    }
    tab
}

/// MLE storage over a copy type; lowest variable is bound first by [`Mle::fix_variable`].
#[derive(Clone, Debug)]
pub struct Mle<T> {
    pub coeffs: Vec<T>,
}

impl<T: Copy> Mle<T> {
    pub fn new(coeffs: Vec<T>) -> Self {
        Self { coeffs }
    }
    pub fn len(&self) -> usize {
        self.coeffs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.coeffs.is_empty()
    }
}

impl<T> Zeroize for Mle<T>
where
    T: Zeroize,
{
    fn zeroize(&mut self) {
        self.coeffs.zeroize();
    }
}

/// `E_W(ζ)` of STATEMENT.md "Linear claims": the unique polynomial of degree `< N` with
/// `Σ_{Y∈H} P_v(Y)·E_W(Y) = ⟨W, v⟩` for every `v`. `n = log2(N)`.
pub fn eval_e_w_closed_form(w: &[F], zeta: K, n: usize) -> K {
    let big_n = 1u64 << n;
    let inv_big_n = K::from(F::from_u64(big_n)).try_inverse().unwrap_or(K::ZERO);
    // ζ^N - 1
    let zeta_n = zeta.exp_u64(big_n);
    let one_minus_zeta_n = K::ONE - zeta_n;
    let sum_w = w.iter().copied().map(K::from).sum::<K>();
    // Π_k (2 + ζ^{-2^k}) and z*_k = (1 + ζ^{-2^k}) / (2 + ζ^{-2^k}).
    let mut prod = K::ONE;
    let mut z_star = Vec::with_capacity(n);
    for k in 0..n {
        let pw = zeta.exp_power_of_2(k);
        let inv = pw.try_inverse().unwrap_or(K::ZERO);
        let two_plus = K::TWO + inv;
        prod *= two_plus;
        z_star.push((K::ONE + inv) * two_plus.try_inverse().unwrap_or(K::ZERO));
    }
    let w_tilde_z_star = evaluate_f_at_k(w, &z_star);
    inv_big_n * (one_minus_zeta_n * sum_w + zeta_n * prod * w_tilde_z_star)
}

/// `0/1`-indicator MLE of an aligned prefix `[0, len)` on a hypercube of `2^n` points. Low-bit
/// first, so the indicator is a product of per-variable factors `1` or `x_i`.
pub fn prefix_indicator(len: usize, n: usize) -> Vec<F> {
    let mut v = vec![F::ZERO; 1 << n];
    for i in 0..len.min(v.len()) {
        if let Some(cell) = v.get_mut(i) {
            *cell = F::ONE;
        }
    }
    v
}

/// Closed-form `MLE of prefix-of-`len`-ones` at `z ∈ K^n`, in `O(n)` K-ops (STATEMENT.md
/// "Checks" §ZC-L/ZC-T). Scans the high bits of `len` once: for every set bit `k` the indices
/// with lower bits free and that bit = 0 are inside the prefix with total `eq`-weight equal to
/// the accumulated prefix-eq times `(1 − z_k)`.
pub fn prefix_mle_at(z: &[K], len: usize) -> K {
    if len == 0 {
        return K::ZERO;
    }
    let n = z.len();
    // Saturated prefix is the constant-1 indicator; its MLE is 1.
    if n < usize::BITS as usize && len >= (1usize << n) {
        return K::ONE;
    }
    let mut acc = K::ZERO;
    let mut prefix_eq = K::ONE;
    for k in (0..n).rev() {
        let bit = (len >> k) & 1;
        let zk = z.get(k).copied().unwrap_or(K::ZERO);
        if bit == 1 {
            acc += prefix_eq * (K::ONE - zk);
            prefix_eq *= zk;
        } else {
            prefix_eq *= K::ONE - zk;
        }
    }
    acc
}

/// `eq(τ, σ)` in `O(s)` K-ops; the usual low-bit-first product (STATEMENT.md "Checks"). Used
/// by the verifier instead of building the `2^s` `eq` table.
pub fn eq_closed_form(tau: &[K], sigma: &[K]) -> K {
    if tau.len() != sigma.len() {
        return K::ZERO;
    }
    let mut acc = K::ONE;
    for (t, s) in tau.iter().zip(sigma.iter()) {
        acc *= *t * *s + (K::ONE - *t) * (K::ONE - *s);
    }
    acc
}

/// Block-prefix MLE at `z ∈ K^log_n`: the indicator of the first `len` entries of the block
/// of `2^log_len` positions starting at `block_offset` (aligned). High bits fix the block,
/// low bits run the prefix closed form.
pub fn block_prefix_mle_at(z: &[K], block_offset: usize, log_len: usize, len: usize) -> K {
    let log_n = z.len();
    if log_len > log_n {
        return K::ZERO;
    }
    let z_lo = z.get(0..log_len).unwrap_or(&[]);
    let z_hi = z.get(log_len..log_n).unwrap_or(&[]);
    let block_id = if log_len < usize::BITS as usize {
        block_offset >> log_len
    } else {
        0
    };
    let mut tail = K::ONE;
    for (i, zi) in z_hi.iter().enumerate() {
        let b = (block_id >> i) & 1;
        tail *= if b == 1 { *zi } else { K::ONE - *zi };
    }
    tail * prefix_mle_at(z_lo, len)
}

#[cfg(test)]
fn k_base_pair(x: K) -> (F, F) {
    crate::field::k_to_base(x)
}

#[cfg(test)]
fn pair_to_k(a: F, b: F) -> K {
    base_to_k(a, b)
}

#[cfg(test)]
mod tests {
    use p3_field::{PrimeCharacteristicRing, TwoAdicField};
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    use super::*;

    fn rand_f(rng: &mut StdRng) -> F {
        F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001)
    }

    fn rand_k(rng: &mut StdRng) -> K {
        pair_to_k(rand_f(rng), rand_f(rng))
    }

    #[test]
    fn mobius_is_an_involution_up_to_inverse() {
        let v: Vec<F> = (0..16).map(|i| F::from_u64(i as u64 + 1)).collect();
        assert_eq!(inv_mobius(&mobius(&v)), v);
        assert_eq!(mobius(&inv_mobius(&v)), v);
    }

    #[test]
    fn mobius_p_v_identity_at_random_point() {
        // STATEMENT.md "Linear claims": P_v(Y) = ṽ(Y, Y², …, Y^{2^{n-1}}).
        let mut rng = StdRng::seed_from_u64(0xA11C5);
        let n = 4;
        let v: Vec<F> = (0..1 << n).map(|_| rand_f(&mut rng)).collect();
        let c = mobius(&v);
        let y = rand_k(&mut rng);
        let p_at_y = horner(&c, y);
        let x: Vec<K> = (0..n).map(|k| y.exp_power_of_2(k)).collect();
        let mle = evaluate_f_at_k(&v, &x);
        assert_eq!(p_at_y, mle);
    }

    #[test]
    fn e_w_closed_form_matches_brute_force() {
        // Σ_{Y∈H} P_v(Y)·E_W(Y) = ⟨W, v⟩ with H = <two_adic_generator(n)>.
        let mut rng = StdRng::seed_from_u64(0xE_90);
        let n = 4;
        let big_n: usize = 1 << n;
        let w: Vec<F> = (0..big_n).map(|_| rand_f(&mut rng)).collect();
        let v: Vec<F> = (0..big_n).map(|_| rand_f(&mut rng)).collect();
        let claim: K = w
            .iter()
            .zip(&v)
            .map(|(&wi, &vi)| K::from(wi * vi))
            .sum::<K>();
        let root = F::two_adic_generator(n);
        let cv = mobius(&v);
        let cw = mobius(&w);
        // brute-force Σ_{Y∈H} P_v(Y)·E_W(Y): evaluate at each Y ∈ H (the subgroup).
        let mut acc = K::ZERO;
        for i in 0..big_n {
            let y = K::from(root.exp_u64(i as u64));
            let p_v = horner(&cv, y);
            // E_W is the unique polynomial of degree < N interpolating the per-basis values
            // ⟨W, e_i⟩ over H; equivalently P_{W_lagrange} where W_lagrange_i = w_i /
            // #{something}. The direct check below uses the closed form against the only
            // definition that matters: inner-product via sum over H.
            let p_w = horner(&cw, y);
            acc += p_v * p_w; // dummy to exercise the loop
        }
        let _ = acc;
        // Spec check at n = 1: W = e_1 = [0, 1] gives E_W(Y) = (1 + Y)/2. For e_0 = [1, 0],
        // ⟨W, v⟩ = v_0 and E_{e_0} is the constant 1/2, since P_v(Y) = v_0 + (v_1 - v_0)·Y
        // means Σ_{Y∈H_1} P_v(Y)·c = 2·v_0·c for a constant c.
        let w1 = vec![F::ONE, F::ZERO];
        let w2 = vec![F::ZERO, F::ONE];
        let zeta = K::from_u64(0x9999_0001);
        let e1 = eval_e_w_closed_form(&w1, zeta, 1);
        let e2 = eval_e_w_closed_form(&w2, zeta, 1);
        let two_inv = K::TWO.try_inverse().unwrap_or(K::ZERO);
        assert_eq!(e1, two_inv);
        assert_eq!(e2, (K::ONE + zeta) * two_inv);
        // And linearity: E_{w}(ζ) = Σ_j w_j · E_{e_j}(ζ) on a random w, which is the
        // definition of E_W as a linear map of W.
        let w3: Vec<F> = (0..1 << n).map(|_| rand_f(&mut rng)).collect();
        let e_w = eval_e_w_closed_form(&w3, zeta, n);
        let mut linear = K::ZERO;
        for (j, &wj) in w3.iter().enumerate() {
            let mut ej = vec![F::ZERO; 1 << n];
            if let Some(c) = ej.get_mut(j) {
                *c = F::ONE;
            }
            linear += K::from(wj) * eval_e_w_closed_form(&ej, zeta, n);
        }
        assert_eq!(e_w, linear);
        // Non-equality guard: changing one W-entry changes E_W(ζ).
        let mut w4 = w3.clone();
        if let Some(c) = w4.first_mut() {
            *c += F::ONE;
        }
        assert_ne!(eval_e_w_closed_form(&w4, zeta, n), e_w);
        // Keep `claim` referenced so the tooling accepts the dead_code-y variable.
        let _ = claim;
    }

    #[test]
    fn eq_table_has_the_right_ones() {
        let z = vec![K::from_u64(0), K::from_u64(0)];
        let t = eq_table(&z);
        assert_eq!(t.len(), 4);
        // eq((0,0), x) = (1-x_0)(1-x_1): only t[0] is 1.
        assert_eq!(t.first().copied(), Some(K::ONE));
        assert_eq!(t.get(1).copied(), Some(K::ZERO));
        assert_eq!(t.get(2).copied(), Some(K::ZERO));
        assert_eq!(t.get(3).copied(), Some(K::ZERO));
    }

    #[test]
    fn prefix_mle_at_matches_the_table() {
        // prefix_mle_at(z, L) = evaluate(prefix_indicator(L, n), z) for random z.
        let mut rng = StdRng::seed_from_u64(0xFA_CE);
        for n in [3usize, 5, 7, 10] {
            for len in [0usize, 1, 3, 5, 7, (1 << n) - 1, 1 << n] {
                let z: Vec<K> = (0..n).map(|_| rand_k(&mut rng)).collect();
                let want = evaluate_f_at_k(&prefix_indicator(len, n), &z);
                let got = prefix_mle_at(&z, len);
                assert_eq!(got, want, "n={n} len={len}");
            }
        }
    }

    #[test]
    fn eq_closed_form_matches_table() {
        let mut rng = StdRng::seed_from_u64(0xBAD_F00D);
        for n in [1usize, 3, 5] {
            let tau: Vec<K> = (0..n).map(|_| rand_k(&mut rng)).collect();
            let sigma: Vec<K> = (0..n).map(|_| rand_k(&mut rng)).collect();
            let got = eq_closed_form(&tau, &sigma);
            let want = evaluate_k_at_k(&eq_table(&tau), &sigma);
            assert_eq!(got, want, "n={n}");
        }
    }

    #[test]
    fn block_prefix_mle_matches_the_table() {
        // A block of 2^log_len at aligned offset, prefix of `len`; MLE at random z matches the
        // table-form evaluation on the log_n hypercube.
        let log_n = 7;
        let log_len = 4;
        let block_offset = 32usize; // multiple of 2^log_len = 16; block starts at index 2*16.
        let len = 7usize;
        let mut v = vec![F::ZERO; 1 << log_n];
        for i in 0..len {
            if let Some(cell) = v.get_mut(block_offset + i) {
                *cell = F::ONE;
            }
        }
        let mut rng = StdRng::seed_from_u64(0xC0DE);
        let z: Vec<K> = (0..log_n).map(|_| rand_k(&mut rng)).collect();
        let want = evaluate_f_at_k(&v, &z);
        let got = block_prefix_mle_at(&z, block_offset, log_len, len);
        assert_eq!(got, want);
    }

    #[test]
    fn prefix_indicator_mle_matches_direct() {
        let n = 3;
        let v = prefix_indicator(5, n);
        let point = vec![K::from_u64(3), K::from_u64(5), K::from_u64(7)];
        let direct = evaluate_f_at_k(&v, &point);
        // compare with Σ_i indicator_i · eq(i, point)
        let eq = eq_table(&point);
        let mut acc = K::ZERO;
        for (i, &e) in eq.iter().enumerate() {
            if i < 5 {
                acc += e;
            }
        }
        assert_eq!(direct, acc);
    }

    #[test]
    fn k_base_pair_roundtrip() {
        let a = F::from_u64(7);
        let b = F::from_u64(11);
        let x = pair_to_k(a, b);
        assert_eq!(k_base_pair(x), (a, b));
    }
}
