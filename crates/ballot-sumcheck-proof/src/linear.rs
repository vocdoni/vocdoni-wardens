//! Linear claims and U-LIN batching (STATEMENT.md "Linear claims and U-LIN"). A claim is a
//! public linear functional `A` on a committed column `f`. The verifier knows `A` through its
//! `Ã` evaluation and `Σ_x A(x)`; the prover's weight vectors `W_w`, `W_h`, `W_R` combine the
//! per-column claims linearly with transcript γ-powers.
//!
//! The univariate sumcheck collapses the batch into one identity at `ζ ∈ K`:
//! `a_w(ζ)·P_w(ζ) + a_h(ζ)·P_h(ζ) + a_R(ζ)·P_R(ζ) = q(ζ)·(ζ^N − 1) + ζ·g(ζ) + C/N`
//! with `a_y = E_{W_y}`. The prover commits `(q, g)`.

use p3_field::{Field, PrimeCharacteristicRing, TwoAdicField};

use crate::field::K;
use crate::mle::{eq_table, evaluate_k_at_k};

/// Where a claim lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    W,
    H,
    R,
}

/// One linear functional on a committed column (STATEMENT.md "Linear claims"). The verifier
/// uses `evaluate_tilde` and `sum`; the prover uses `tabulate` to build the batched weight
/// vector. `Map` is left to the caller because it leans on `linmap::tabulate_m_rho`.
#[derive(Clone, Debug)]
pub enum Claim {
    /// `Ã(u) = eq(z, u)`; `Σ = 1`.
    Eval { z: Vec<K> },
    /// `Ã(u) = Σ_j coeff_j·eq(j, u)`; `Σ = Σ coeff_j`.
    Sparse {
        entries: Vec<(usize, K)>,
        n_log: usize,
    },
    /// First `len` entries set to `coeff`; `Σ = coeff·len`.
    Prefix { len: usize, coeff: K, n_log: usize },
    /// `Ã(u) = M̃(ρ, u)` — filled in by the caller through `linmap`.
    Map,
}

impl Claim {
    pub fn sum(&self) -> K {
        match self {
            Claim::Eval { .. } => K::ONE,
            Claim::Sparse { entries, .. } => entries.iter().map(|(_, c)| *c).sum(),
            Claim::Prefix { len, coeff, .. } => *coeff * K::from_u64(*len as u64),
            Claim::Map => K::ZERO,
        }
    }

    pub fn evaluate_tilde(&self, u: &[K]) -> K {
        match self {
            Claim::Eval { z } => {
                if z.len() != u.len() {
                    return K::ZERO;
                }
                let mut acc = K::ONE;
                for (zi, ui) in z.iter().zip(u.iter()) {
                    acc *= *zi * *ui + (K::ONE - *zi) * (K::ONE - *ui);
                }
                acc
            }
            Claim::Sparse { entries, n_log } => {
                let big_n = 1usize << n_log;
                let mut v = vec![K::ZERO; big_n];
                for &(idx, coeff) in entries {
                    if let Some(c) = v.get_mut(idx) {
                        *c += coeff;
                    }
                }
                evaluate_k_at_k(&v, u)
            }
            Claim::Prefix { len, coeff, n_log } => {
                let big_n = 1usize << n_log;
                let mut v = vec![K::ZERO; big_n];
                for c in v.iter_mut().take(*len) {
                    *c = *coeff;
                }
                evaluate_k_at_k(&v, u)
            }
            Claim::Map => K::ZERO,
        }
    }

    /// Materialise `A(x)` over the hypercube `{0,1}^{n_log}`. Used by the prover to build
    /// `W_w`, `W_h`, `W_R`.
    pub fn tabulate(&self, n_log: usize) -> Vec<K> {
        let big_n = 1usize << n_log;
        match self {
            Claim::Eval { z } => eq_table(z),
            Claim::Sparse { entries, .. } => {
                let mut v = vec![K::ZERO; big_n];
                for &(idx, c) in entries {
                    if let Some(cell) = v.get_mut(idx) {
                        *cell += c;
                    }
                }
                v
            }
            Claim::Prefix { len, coeff, .. } => {
                let mut v = vec![K::ZERO; big_n];
                for c in v.iter_mut().take(*len) {
                    *c = *coeff;
                }
                v
            }
            Claim::Map => vec![K::ZERO; big_n],
        }
    }
}

/// `E_W(ζ)` closed form (STATEMENT.md "Linear claims"). `W` is `K`-valued; `log_n` fixes `N`.
pub fn eval_e_w_k(w: &[K], zeta: K, log_n: usize) -> K {
    let big_n = 1u64 << log_n;
    let inv_n = K::from_u64(big_n).try_inverse().unwrap_or(K::ZERO);
    let zeta_n = zeta.exp_u64(big_n);
    let sum_w: K = w.iter().copied().sum();
    let mut prod = K::ONE;
    let mut z_star = Vec::with_capacity(log_n);
    for k in 0..log_n {
        let pw = zeta.exp_power_of_2(k);
        let inv = pw.try_inverse().unwrap_or(K::ZERO);
        let two_plus = K::TWO + inv;
        prod *= two_plus;
        z_star.push((K::ONE + inv) * two_plus.try_inverse().unwrap_or(K::ZERO));
    }
    let w_tilde_z_star = evaluate_k_at_k(w, &z_star);
    inv_n * ((K::ONE - zeta_n) * sum_w + zeta_n * prod * w_tilde_z_star)
}

/// Explicit `E_W` coefficient vector of length `N` (STATEMENT.md "Linear claims"):
/// `E_W = (1/N)[Ŵ[0] + Σ_{i≥1} Ŵ[i]·Y^{N−i}]` with `Ŵ_0 = W(0) + W(1)`, `Ŵ_1 = W(1)`
/// applied low-bit-first per variable.
pub fn e_w_coeffs(w: &[K]) -> Vec<K> {
    let n = w.len();
    if !n.is_power_of_two() {
        return vec![];
    }
    let log_n = n.trailing_zeros() as usize;
    let mut c = w.to_vec();
    let mut step = 1usize;
    for _ in 0..log_n {
        let block = step << 1;
        let mut i = 0usize;
        while i + step <= c.len() {
            for j in 0..step {
                if let (Some(&lo), Some(&hi)) = (c.get(i + j), c.get(i + j + step))
                    && let Some(cell) = c.get_mut(i + j)
                {
                    *cell = lo + hi;
                }
            }
            i += block;
        }
        step <<= 1;
    }
    let inv_n = K::from_u64(n as u64).try_inverse().unwrap_or(K::ZERO);
    let mut e = vec![K::ZERO; n];
    if let (Some(dest), Some(src)) = (e.get_mut(0), c.first()) {
        *dest = *src * inv_n;
    }
    for i in 1..n {
        if let (Some(dest), Some(src)) = (e.get_mut(n - i), c.get(i)) {
            *dest = *src * inv_n;
        }
    }
    e
}

/// Möbius transform on K: per variable, `(v_0, v_1) → (v_0, v_1 − v_0)`.
pub fn mobius_k(w: &[K]) -> Vec<K> {
    let n = w.len();
    if !n.is_power_of_two() {
        return vec![];
    }
    let log_n = n.trailing_zeros() as usize;
    let mut c = w.to_vec();
    let mut step = 1usize;
    for _ in 0..log_n {
        let block = step << 1;
        let mut i = 0usize;
        while i + step <= c.len() {
            for j in 0..step {
                if let (Some(&lo), Some(&hi)) = (c.get(i + j), c.get(i + j + step))
                    && let Some(cell) = c.get_mut(i + j + step)
                {
                    *cell = hi - lo;
                }
            }
            i += block;
        }
        step <<= 1;
    }
    c
}

/// Schoolbook O(n²) multiplication of two K-coefficient polynomials.
pub fn mul_poly_k(a: &[K], b: &[K]) -> Vec<K> {
    let n = a.len();
    let m = b.len();
    if n == 0 || m == 0 {
        return vec![];
    }
    let mut out = vec![K::ZERO; n + m - 1];
    for (i, &ai) in a.iter().enumerate() {
        if ai == K::ZERO {
            continue;
        }
        for (j, &bj) in b.iter().enumerate() {
            if let Some(cell) = out.get_mut(i + j) {
                *cell += ai * bj;
            }
        }
    }
    out
}

/// Polynomial multiplication via two radix-2 FFTs of length `2 next_pow2(n_out)` in `K`.
pub fn mul_poly_k_fft(a: &[K], b: &[K]) -> Vec<K> {
    let na = a.len();
    let nb = b.len();
    if na == 0 || nb == 0 {
        return vec![];
    }
    let out_len = na + nb - 1;
    let fft_len = out_len.next_power_of_two();
    let log_len = fft_len.trailing_zeros() as usize;
    let mut aa = vec![K::ZERO; fft_len];
    let mut bb = vec![K::ZERO; fft_len];
    for (i, &x) in a.iter().enumerate() {
        if let Some(c) = aa.get_mut(i) {
            *c = x;
        }
    }
    for (i, &x) in b.iter().enumerate() {
        if let Some(c) = bb.get_mut(i) {
            *c = x;
        }
    }
    fft_k(&mut aa, log_len, false);
    fft_k(&mut bb, log_len, false);
    for i in 0..fft_len {
        let av = aa.get(i).copied().unwrap_or(K::ZERO);
        let bv = bb.get(i).copied().unwrap_or(K::ZERO);
        if let Some(cell) = aa.get_mut(i) {
            *cell = av * bv;
        }
    }
    fft_k(&mut aa, log_len, true);
    aa.truncate(out_len);
    aa
}

/// Iterative Cooley-Tukey radix-2 FFT in `K`. `inverse` divides by `len` and uses the
/// inverse root.
pub fn fft_k(data: &mut [K], log_len: usize, inverse: bool) {
    let n = 1usize << log_len;
    if data.len() != n {
        return;
    }
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            data.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let half = len >> 1;
        let log_this = len.trailing_zeros() as usize;
        let root = if inverse {
            K::two_adic_generator(log_this)
                .try_inverse()
                .unwrap_or(K::ZERO)
        } else {
            K::two_adic_generator(log_this)
        };
        for start in (0..n).step_by(len) {
            let mut w = K::ONE;
            for k in 0..half {
                let u = data.get(start + k).copied().unwrap_or(K::ZERO);
                let v = data.get(start + k + half).copied().unwrap_or(K::ZERO) * w;
                if let Some(c) = data.get_mut(start + k) {
                    *c = u + v;
                }
                if let Some(c) = data.get_mut(start + k + half) {
                    *c = u - v;
                }
                w *= root;
            }
        }
        len <<= 1;
    }
    if inverse {
        let inv_n = K::from_u64(n as u64).try_inverse().unwrap_or(K::ZERO);
        for c in data.iter_mut() {
            *c *= inv_n;
        }
    }
}

/// Output of [`qg_decomposition`]: `(q, g, s, c)` coefficient vectors and the degree witness.
pub type QgDecomposition = (Vec<K>, Vec<K>, Vec<K>, K);

/// `p = Σ_y a_y · p_y`, then `q = p_hi` and `g = (r − r_0)/Y` with `r = p_lo + p_hi` and
/// `r_0 = C/N`; also returns `s = (Y²·g) mod Z_H = Y²·g − c·Z_H` and `c = g_{N−2}`. The
/// PCS alone bounds a committed column at deg ≤ N (p3's FRI tests the quotient, not the
/// column), so U-LIN also checks `s(ζ) = ζ²·g(ζ) − c·(ζ^N − 1)` (STATEMENT.md "Checks"
/// §U-LIN) to force `deg g ≤ N − 2`. Returns `None` on a length mismatch.
pub fn qg_decomposition(
    ay: &[&[K]],
    py: &[&[K]],
    c_over_n_val: K,
    n: usize,
) -> Option<QgDecomposition> {
    if !n.is_power_of_two() {
        return None;
    }
    let mut p = vec![K::ZERO; 2 * n - 1];
    for (ac, pc) in ay.iter().zip(py.iter()) {
        if ac.len() != n || pc.len() != n {
            return None;
        }
        let prod = mul_poly_k_fft(ac, pc);
        for (dst, src) in p.iter_mut().zip(prod.iter()) {
            *dst += *src;
        }
    }
    let mut r = vec![K::ZERO; n];
    let mut q = vec![K::ZERO; n];
    for (i, dst) in r.iter_mut().enumerate() {
        *dst = p.get(i).copied().unwrap_or(K::ZERO);
    }
    for i in n..2 * n - 1 {
        let hi = p.get(i).copied().unwrap_or(K::ZERO);
        if let Some(cell) = r.get_mut(i - n) {
            *cell += hi;
        }
        if let Some(cell) = q.get_mut(i - n) {
            *cell = hi;
        }
    }
    // Early mismatch between r[0] and C/N means the claimed values don't match the
    // committed witness; the honest prover's own identity check at ζ (and the verifier's)
    // still catches it, so we return the decomposition anyway to let callers pass bad
    // proofs to a verifier for negative-test coverage.
    let _ = r.first().copied().unwrap_or(K::ZERO);
    let _ = c_over_n_val;
    let mut g = vec![K::ZERO; n];
    for (i, dst) in g.iter_mut().take(n - 1).enumerate() {
        *dst = r.get(i + 1).copied().unwrap_or(K::ZERO);
    }
    // Shifted copy s of Y²·g, reduced mod Z_H. Honest g has deg ≤ N−2 (top slot zero),
    // so the Y^N contribution folds to the constant g_{N−2}=c and there is no Y^{N+1}
    // term. The verifier's identity `s(ζ) = ζ²·g(ζ) − c·(ζ^N − 1)` pinned at random ζ
    // bounds deg g at N−2 (STATEMENT.md "Checks" §U-LIN).
    let c = g.get(n - 2).copied().unwrap_or(K::ZERO);
    let mut s = vec![K::ZERO; n];
    for i in 0..n.saturating_sub(2) {
        if let (Some(dst), Some(src)) = (s.get_mut(i + 2), g.get(i)) {
            *dst = *src;
        }
    }
    if let Some(dst) = s.get_mut(0) {
        *dst += c;
    }
    Some((q, g, s, c))
}

/// Horner on K coefficients.
pub fn horner_k(c: &[K], y: K) -> K {
    let mut acc = K::ZERO;
    for &ci in c.iter().rev() {
        acc = acc * y + ci;
    }
    acc
}

/// Verifier identity check at `ζ`.
#[allow(clippy::too_many_arguments)]
pub fn ulin_identity(
    a_w: K,
    p_w: K,
    a_h: K,
    p_h: K,
    a_r: K,
    p_r: K,
    q_zeta: K,
    g_zeta: K,
    c_over_n_val: K,
    zeta: K,
    n: u64,
) -> bool {
    let lhs = a_w * p_w + a_h * p_h + a_r * p_r;
    let z_h = zeta.exp_u64(n) - K::ONE;
    let rhs = q_zeta * z_h + zeta * g_zeta + c_over_n_val;
    lhs == rhs
}

/// Degree check of `g` (STATEMENT.md "Checks" §U-LIN): `s = Y²·g − c·Z_H` as polynomials,
/// combined with the PCS bound `deg s ≤ N`, forces `deg g ≤ N − 2`, the slack the Aurora
/// `Σ_{Y∈H} Y·g(Y) = 0` step needs.
pub fn g_degree_identity(s_zeta: K, g_zeta: K, c: K, zeta: K, n: u64) -> bool {
    s_zeta == zeta * zeta * g_zeta - c * (zeta.exp_u64(n) - K::ONE)
}

/// Convenience for `C / N`.
pub fn c_over_n(c: K, n: usize) -> K {
    let inv_n = K::from_u64(n as u64).try_inverse().unwrap_or(K::ZERO);
    c * inv_n
}

#[cfg(test)]
mod tests {
    use p3_field::{PrimeCharacteristicRing, TwoAdicField};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::field::{F, K};
    use crate::mle::{horner, mobius};

    fn rand_k(rng: &mut StdRng) -> K {
        use rand::RngExt;
        let a = F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001);
        let b = F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001);
        crate::field::base_to_k(a, b)
    }

    #[test]
    fn e_w_coeffs_match_the_closed_form_at_zeta() {
        // Horner(E_W, ζ) == eval_e_w_k(W, ζ) for several log_n.
        for log_n in 1..=4 {
            let mut rng = StdRng::seed_from_u64(0x33 + log_n as u64);
            let n = 1usize << log_n;
            let w: Vec<K> = (0..n).map(|_| rand_k(&mut rng)).collect();
            let zeta = rand_k(&mut rng);
            let e = e_w_coeffs(&w);
            let via_horner = horner_k(&e, zeta);
            let via_closed = eval_e_w_k(&w, zeta, log_n);
            assert_eq!(via_horner, via_closed, "log_n={log_n}");
        }
    }

    #[test]
    fn e_w_sum_over_h_times_p_v_equals_inner_product() {
        // Σ_{Y∈H} P_v(Y)·E_W(Y) = ⟨W, v⟩ for F-valued v, K-valued W.
        for log_n in 1..=4 {
            let mut rng = StdRng::seed_from_u64(0x55 + log_n as u64);
            let n = 1usize << log_n;
            let w: Vec<K> = (0..n).map(|_| rand_k(&mut rng)).collect();
            let v: Vec<F> = (0..n)
                .map(|_| {
                    use rand::RngExt;
                    F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001)
                })
                .collect();
            let claim: K = w.iter().zip(&v).map(|(w, v)| *w * K::from(*v)).sum();
            let root = F::two_adic_generator(log_n);
            let cv = mobius(&v);
            let e_w = e_w_coeffs(&w);
            let mut acc = K::ZERO;
            for i in 0..n {
                let y = K::from(root.exp_u64(i as u64));
                acc += horner(&cv, y) * horner_k(&e_w, y);
            }
            assert_eq!(acc, claim, "log_n={log_n}");
        }
    }

    #[test]
    fn mul_poly_k_fft_matches_direct() {
        let mut rng = StdRng::seed_from_u64(0xFFF);
        for n in [2usize, 4, 8, 16] {
            let a: Vec<K> = (0..n).map(|_| rand_k(&mut rng)).collect();
            let b: Vec<K> = (0..n).map(|_| rand_k(&mut rng)).collect();
            let direct = mul_poly_k(&a, &b);
            let fft = mul_poly_k_fft(&a, &b);
            for (i, (d, f)) in direct.iter().zip(&fft).enumerate() {
                assert_eq!(*d, *f, "n={n} i={i}");
            }
        }
    }

    #[test]
    fn qg_decomposition_satisfies_identity_and_rejects_a_wrong_c() {
        // On N = 16: random weights a_y and columns p_y for the three columns.
        let mut rng = StdRng::seed_from_u64(0x900D);
        let log_n = 4;
        let n = 1usize << log_n;
        let make_vec = |rng: &mut StdRng| -> Vec<K> { (0..n).map(|_| rand_k(rng)).collect() };
        let aw = make_vec(&mut rng);
        let ah = make_vec(&mut rng);
        let ar = make_vec(&mut rng);
        let pw = make_vec(&mut rng);
        let ph = make_vec(&mut rng);
        let pr = make_vec(&mut rng);
        let root = K::two_adic_generator(log_n);
        let mut capital_c = K::ZERO;
        for i in 0..n {
            let y = root.exp_u64(i as u64);
            capital_c += horner_k(&aw, y) * horner_k(&pw, y)
                + horner_k(&ah, y) * horner_k(&ph, y)
                + horner_k(&ar, y) * horner_k(&pr, y);
        }
        let c_n = c_over_n(capital_c, n);
        let (q, g, s, c) = qg_decomposition(
            &[aw.as_slice(), ah.as_slice(), ar.as_slice()],
            &[pw.as_slice(), ph.as_slice(), pr.as_slice()],
            c_n,
            n,
        )
        .expect("decomposition");
        let zeta = rand_k(&mut rng);
        let aw_z = horner_k(&aw, zeta);
        let ah_z = horner_k(&ah, zeta);
        let ar_z = horner_k(&ar, zeta);
        let pw_z = horner_k(&pw, zeta);
        let ph_z = horner_k(&ph, zeta);
        let pr_z = horner_k(&pr, zeta);
        let q_z = horner_k(&q, zeta);
        let g_z = horner_k(&g, zeta);
        let s_z = horner_k(&s, zeta);
        assert!(ulin_identity(
            aw_z, pw_z, ah_z, ph_z, ar_z, pr_z, q_z, g_z, c_n, zeta, n as u64
        ));
        assert!(g_degree_identity(s_z, g_z, c, zeta, n as u64));
        let wrong = c_n + K::ONE;
        assert!(!ulin_identity(
            aw_z, pw_z, ah_z, ph_z, ar_z, pr_z, q_z, g_z, wrong, zeta, n as u64
        ));
        // The degree gate refuses a wrong c: an honest s does not match ζ²·g(ζ) − (c+1)·Z_H.
        assert!(!g_degree_identity(s_z, g_z, c + K::ONE, zeta, n as u64));
    }

    #[test]
    fn claim_tabulate_matches_evaluate_tilde() {
        // The MLE of the tabulated vector, evaluated at a point, matches `evaluate_tilde`.
        let n_log = 4;
        let mut rng = StdRng::seed_from_u64(0xBABE);
        let u: Vec<K> = (0..n_log).map(|_| rand_k(&mut rng)).collect();
        let z: Vec<K> = (0..n_log).map(|_| rand_k(&mut rng)).collect();

        let c = Claim::Eval { z: z.clone() };
        let v = c.tabulate(n_log);
        assert_eq!(evaluate_k_at_k(&v, &u), c.evaluate_tilde(&u));

        let s = Claim::Sparse {
            entries: vec![(1, K::from_u64(7)), (3, K::from_u64(11))],
            n_log,
        };
        let v = s.tabulate(n_log);
        assert_eq!(evaluate_k_at_k(&v, &u), s.evaluate_tilde(&u));

        let p = Claim::Prefix {
            len: 5,
            coeff: K::from_u64(3),
            n_log,
        };
        let v = p.tabulate(n_log);
        assert_eq!(evaluate_k_at_k(&v, &u), p.evaluate_tilde(&u));
    }
}
