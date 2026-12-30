//! Zero-check (STATEMENT.md "Checks"): proves that `act(x) · C(cols(x)) = 0` on
//! `{0,1}^s` by the sumcheck of `eq(τ,x)·act(x)·Σ_m γ^m·C_m(cols(x)) + λ·g(x)` (Xie et al.
//! 2019, "Libra"). Column-MLE form: the state owns the column MLE tables (bound in place,
//! low-bit first) and interpolates them per round through `(lo, hi)` pairs; the constraint
//! closure takes K-valued column values at a round point `t` and returns one K per batched
//! constraint, kept away from the sumcheck machinery. Degree is 4 for a degree-2
//! constraint in cols (eq linear in x_i, act linear, constraint quadratic).
//!
//! The Libra mask `g(x) = c_0 + Σ_i Σ_{k=1..d} c_{i,k}·x_i^k` has its own per-round
//! polynomial; the claim is `λ·G_S` with
//! `G_S = 2^s·c_0 + 2^{s-1}·Σ c_{i,k}` (see `sumcheck::libra_mask_sum`). The verifier
//! receives the column values at `σ`, recomputes `eq(τ,σ)·act̃(σ)·Σ_m γ^m·C_m(col vals) +
//! λ·g(σ)` and checks it against the sumcheck's final value.

use p3_field::PrimeCharacteristicRing;

use crate::field::K;
use crate::mle::{eq_table, evaluate_k_at_k};
use crate::sumcheck::{self, Proof, RoundEvals, SumcheckError};
use crate::transcript::Transcript;

/// Zero-check proof: inner sumcheck plus the final column MLE evaluations at `σ ∈ K^s`.
/// Each entry is one column's `ṽ(σ)`; the caller binds these through U-LIN as
/// `BlockEval`/`Eval` claims on the committed columns (STATEMENT.md "Checks").
#[derive(Clone, Debug)]
pub struct ZeroCheckProof {
    pub sumcheck: Proof,
    /// `c̃_j(σ)` for every column `j` passed to [`prove`].
    pub final_evals: Vec<K>,
}

/// Libra mask coefficients `(c_0, c_{i,k})` for a zero-check over `s` variables, degree `d`.
/// Stored as `c_0` and a flat `s · d` matrix with row `i` and column `k-1`.
#[derive(Clone, Debug, Default)]
pub struct Mask {
    pub c0: K,
    /// Row-major `s × d`: `coeffs[i*d + k-1] = c_{i,k}`.
    pub coeffs: Vec<K>,
    pub s: usize,
    pub d: usize,
}

impl Mask {
    pub fn zero(s: usize, d: usize) -> Self {
        Self {
            c0: K::ZERO,
            coeffs: vec![K::ZERO; s * d],
            s,
            d,
        }
    }

    /// `g(x) = c_0 + Σ_i Σ_{k=1..d} c_{i,k}·x_i^k` at a point in `K^s`.
    pub fn evaluate(&self, x: &[K]) -> K {
        let mut acc = self.c0;
        for (i, xi) in x.iter().enumerate() {
            let mut xp = *xi;
            for k in 0..self.d {
                acc += xp * self.coeffs.get(i * self.d + k).copied().unwrap_or(K::ZERO);
                xp *= *xi;
            }
        }
        acc
    }

    /// `G_S = Σ_{x∈{0,1}^s} g(x)` (see `sumcheck::libra_mask_sum`).
    pub fn sum(&self) -> K {
        sumcheck::libra_mask_sum(self.c0, &self.coeffs, self.s)
    }
}

/// Column-MLE zero-check state. Each column is a K-table of length `2^s`; `eq` and `act` are
/// public K-tables of the same size. The constraint closure returns one K value per
/// batched constraint for a single row of column values.
pub struct ColumnState<CFn: Fn(&[K]) -> Vec<K>> {
    pub cols: Vec<Vec<K>>,
    pub eq: Vec<K>,
    pub act: Vec<K>,
    pub gamma_powers: Vec<K>,
    pub constraint: CFn,
    pub lambda: K,
    pub mask: Mask,
    /// Bound round challenges `r_0, …, r_{i-1}` (grows per round).
    pub r: Vec<K>,
    /// Running cache of `Σ_{j<i} Σ_k c_{j,k}·r_j^k` for the per-round Libra term.
    pub past_mask_sum: K,
    /// Running cache of `Σ_{j>i} Σ_k c_{j,k}` for the per-round Libra term (future vars).
    pub future_mask_sum: K,
    pub s: usize,
    pub d: usize,
}

impl<CFn: Fn(&[K]) -> Vec<K>> ColumnState<CFn> {
    /// Fresh state. `past_mask_sum` starts at 0, `future_mask_sum` at `Σ_{j≥0} Σ_k c_{j,k}`.
    pub fn new(
        cols: Vec<Vec<K>>,
        eq: Vec<K>,
        act: Vec<K>,
        gamma_powers: Vec<K>,
        constraint: CFn,
        lambda: K,
        mask: Mask,
    ) -> Self {
        let future_mask_sum: K = mask.coeffs.iter().copied().sum();
        let s = mask.s;
        let d = mask.d;
        Self {
            cols,
            eq,
            act,
            gamma_powers,
            constraint,
            lambda,
            mask,
            r: Vec::with_capacity(s),
            past_mask_sum: K::ZERO,
            future_mask_sum,
            s,
            d,
        }
    }

    /// Current round index.
    fn round(&self) -> usize {
        self.r.len()
    }

    /// Libra mask round univariate evaluated at `X = t`. `future_mask_sum` tracks `Σ_{j≥i}
    /// Σ_k c_{j,k}` at the start of round `i`; the "future" term of `s_i` wants
    /// `Σ_{j>i} Σ_k c_{j,k}`, so we peel off row `i`'s coefficients locally.
    fn mask_round_at(&self, t: K) -> K {
        let i = self.round();
        if i >= self.s {
            return K::ZERO;
        }
        // Σ_k c_{i,k}·X^k and Σ_k c_{i,k}.
        let mut cur_x = t;
        let mut c_at_x = K::ZERO;
        let mut row_sum = K::ZERO;
        for k in 0..self.d {
            let c = self
                .mask
                .coeffs
                .get(i * self.d + k)
                .copied()
                .unwrap_or(K::ZERO);
            c_at_x += cur_x * c;
            row_sum += c;
            cur_x *= t;
        }
        let two_s_i_1 = K::from_u64(1u64 << (self.s - i - 1));
        let main = two_s_i_1 * (self.mask.c0 + self.past_mask_sum + c_at_x);
        if i + 1 < self.s {
            let two_s_i_2 = K::from_u64(1u64 << (self.s - i - 2));
            let future_proper = self.future_mask_sum - row_sum;
            main + two_s_i_2 * future_proper
        } else {
            main
        }
    }
}

impl<CFn: Fn(&[K]) -> Vec<K>> RoundEvals for ColumnState<CFn> {
    fn round_evals(&self, d: usize) -> Vec<K> {
        let mut out = vec![K::ZERO; d + 1];
        let n_cols = self.cols.len();
        let half = self.eq.len() / 2;
        let mut col_vals = vec![K::ZERO; n_cols];
        for ti in 0..=d {
            let t = K::from_u64(ti as u64);
            let mut acc = K::ZERO;
            for p in 0..half {
                let lo_idx = 2 * p;
                let hi_idx = lo_idx + 1;
                let eq_lo = self.eq.get(lo_idx).copied().unwrap_or(K::ZERO);
                let eq_hi = self.eq.get(hi_idx).copied().unwrap_or(K::ZERO);
                let eq_t = eq_lo + t * (eq_hi - eq_lo);
                if eq_t == K::ZERO {
                    continue;
                }
                let act_lo = self.act.get(lo_idx).copied().unwrap_or(K::ZERO);
                let act_hi = self.act.get(hi_idx).copied().unwrap_or(K::ZERO);
                let act_t = act_lo + t * (act_hi - act_lo);
                if act_t == K::ZERO {
                    continue;
                }
                for (j, c) in self.cols.iter().enumerate() {
                    let lo = c.get(lo_idx).copied().unwrap_or(K::ZERO);
                    let hi = c.get(hi_idx).copied().unwrap_or(K::ZERO);
                    if let Some(cell) = col_vals.get_mut(j) {
                        *cell = lo + t * (hi - lo);
                    }
                }
                let cs = (self.constraint)(&col_vals);
                let mut c_sum = K::ZERO;
                for (m, &cm) in cs.iter().enumerate() {
                    c_sum += self.gamma_powers.get(m).copied().unwrap_or(K::ZERO) * cm;
                }
                acc += eq_t * act_t * c_sum;
            }
            // Libra mask contribution at this X = t.
            acc += self.lambda * self.mask_round_at(t);
            if let Some(cell) = out.get_mut(ti) {
                *cell = acc;
            }
        }
        out
    }

    fn bind(&mut self, r: K) {
        bind_in_place(&mut self.eq, r);
        bind_in_place(&mut self.act, r);
        for c in &mut self.cols {
            bind_in_place(c, r);
        }
        // Update the Libra caches: add Σ_k c_{i,k}·r^k to past_mask_sum, subtract Σ_k c_{i,k}
        // from future_mask_sum.
        let i = self.round();
        if i < self.s {
            let mut x_pow = r;
            let mut this_x_sum = K::ZERO;
            let mut this_const_sum = K::ZERO;
            for k in 0..self.d {
                let c = self
                    .mask
                    .coeffs
                    .get(i * self.d + k)
                    .copied()
                    .unwrap_or(K::ZERO);
                this_x_sum += c * x_pow;
                this_const_sum += c;
                x_pow *= r;
            }
            self.past_mask_sum += this_x_sum;
            self.future_mask_sum -= this_const_sum;
        }
        self.r.push(r);
    }

    fn final_value(&self) -> K {
        let eq_s = self.eq.first().copied().unwrap_or(K::ZERO);
        let act_s = self.act.first().copied().unwrap_or(K::ZERO);
        let col_vals: Vec<K> = self
            .cols
            .iter()
            .map(|c| c.first().copied().unwrap_or(K::ZERO))
            .collect();
        let cs = (self.constraint)(&col_vals);
        let mut c_sum = K::ZERO;
        for (m, &cm) in cs.iter().enumerate() {
            c_sum += self.gamma_powers.get(m).copied().unwrap_or(K::ZERO) * cm;
        }
        eq_s * act_s * c_sum + self.lambda * self.mask.evaluate(&self.r)
    }
}

/// Folds the lowest variable to `r`; the previous table (witness columns are secret) is
/// overwritten before it drops (STATEMENT.md "Zero knowledge").
fn bind_in_place(v: &mut Vec<K>, r: K) {
    let mut out = Vec::with_capacity(v.len() / 2);
    let mut j = 0;
    while j + 1 < v.len() {
        let lo = v.get(j).copied().unwrap_or(K::ZERO);
        let hi = v.get(j + 1).copied().unwrap_or(K::ZERO);
        out.push(lo + r * (hi - lo));
        j += 2;
    }
    crate::field::wipe_k(v);
    *v = out;
}

/// Compute `[1, γ, γ², …, γ^{m-1}]`.
pub fn gamma_powers(gamma: K, m: usize) -> Vec<K> {
    let mut p = Vec::with_capacity(m);
    let mut cur = K::ONE;
    for _ in 0..m {
        p.push(cur);
        cur *= gamma;
    }
    p
}

/// Honest prover. Returns the zero-check proof and the drawn point `σ ∈ K^s`.
#[allow(clippy::too_many_arguments)]
pub fn prove<CFn: Fn(&[K]) -> Vec<K>>(
    cols: Vec<Vec<K>>,
    act: &[K],
    tau: &[K],
    gamma: K,
    constraint: CFn,
    m_constraints: usize,
    d_total: usize,
    lambda: K,
    mask: Mask,
    transcript: &mut Transcript,
    label: &'static [u8],
) -> (ZeroCheckProof, Vec<K>) {
    prove_weighted(
        cols,
        act,
        eq_table(tau),
        gamma,
        constraint,
        m_constraints,
        d_total,
        lambda,
        mask,
        K::ZERO,
        transcript,
        label,
    )
}

/// Plain sum: `Σ_x act(x)·C(x) = claim_base` with no `eq` weight (STATEMENT.md "Checks"
/// §SC-SUM), Libra-masked like a zero-check.
#[allow(clippy::too_many_arguments)]
pub fn prove_sum<CFn: Fn(&[K]) -> Vec<K>>(
    cols: Vec<Vec<K>>,
    act: &[K],
    s: usize,
    gamma: K,
    constraint: CFn,
    m_constraints: usize,
    d_total: usize,
    lambda: K,
    mask: Mask,
    claim_base: K,
    transcript: &mut Transcript,
    label: &'static [u8],
) -> (ZeroCheckProof, Vec<K>) {
    prove_weighted(
        cols,
        act,
        vec![K::ONE; 1usize << s],
        gamma,
        constraint,
        m_constraints,
        d_total,
        lambda,
        mask,
        claim_base,
        transcript,
        label,
    )
}

/// `Σ_x weight(x)·act(x)·Σ_m γ^m C_m(x) + λ·Σ_x g(x) = claim_base + λ·G_S`, the common form
/// of the zero-checks (`weight = eq(τ, ·)`, `claim_base = 0`) and of SC-SUM (`weight = 1`).
#[allow(clippy::too_many_arguments)]
fn prove_weighted<CFn: Fn(&[K]) -> Vec<K>>(
    cols: Vec<Vec<K>>,
    act: &[K],
    weight: Vec<K>,
    gamma: K,
    constraint: CFn,
    m_constraints: usize,
    d_total: usize,
    lambda: K,
    mask: Mask,
    claim_base: K,
    transcript: &mut Transcript,
    label: &'static [u8],
) -> (ZeroCheckProof, Vec<K>) {
    let s = mask.s;
    let gp = gamma_powers(gamma, m_constraints);
    let claim = claim_base + lambda * mask.sum();
    let mut state = ColumnState::new(cols, weight, act.to_vec(), gp, constraint, lambda, mask);
    let (sc, challenges) = sumcheck::prove(&mut state, claim, s, d_total, transcript, label);
    let final_evals: Vec<K> = state
        .cols
        .iter()
        .map(|c| c.first().copied().unwrap_or(K::ZERO))
        .collect();
    (
        ZeroCheckProof {
            sumcheck: sc,
            final_evals,
        },
        challenges,
    )
}

/// Verifier. Rebuilds the sumcheck's last value from `final_evals`, `eq(τ,σ)`, the act
/// evaluation the caller supplies (`BlockEval` on `act`), γ, λ and `g(σ)` and compares to
/// `proof.sumcheck.final_value`. Returns the drawn point `σ ∈ K^s`.
#[allow(clippy::too_many_arguments)]
pub fn verify<CFn: Fn(&[K]) -> Vec<K>>(
    proof: &ZeroCheckProof,
    tau: &[K],
    gamma: K,
    constraint: CFn,
    m_constraints: usize,
    d_total: usize,
    lambda: K,
    g_sum: K,
    g_at_sigma: K,
    act_at_sigma: K,
    transcript: &mut Transcript,
    label: &'static [u8],
) -> Result<Vec<K>, SumcheckError> {
    let claim = lambda * g_sum;
    let sigma = sumcheck::verify(
        &proof.sumcheck,
        claim,
        tau.len(),
        d_total,
        transcript,
        label,
    )?;
    let eq_s = evaluate_k_at_k(&eq_table(tau), &sigma);
    final_check(
        proof,
        eq_s,
        gamma,
        constraint,
        m_constraints,
        lambda,
        g_at_sigma,
        act_at_sigma,
    )?;
    Ok(sigma)
}

/// The last step of a verified sumcheck: `weight(σ)·act(σ)·Σ γ^m C_m(evals) + λ·g(σ)` must
/// be the prover's final value (`weight(σ) = eq(τ, σ)` for a zero-check, `1` for SC-SUM).
#[allow(clippy::too_many_arguments)]
pub fn final_check<CFn: Fn(&[K]) -> Vec<K>>(
    proof: &ZeroCheckProof,
    weight_at_sigma: K,
    gamma: K,
    constraint: CFn,
    m_constraints: usize,
    lambda: K,
    g_at_sigma: K,
    act_at_sigma: K,
) -> Result<(), SumcheckError> {
    let cs = constraint(&proof.final_evals);
    let gp = gamma_powers(gamma, m_constraints);
    if cs.len() != gp.len() {
        return Err(SumcheckError::ConstraintCount);
    }
    let mut c_sum = K::ZERO;
    for (&g, &cm) in gp.iter().zip(cs.iter()) {
        c_sum += g * cm;
    }
    let expected = weight_at_sigma * act_at_sigma * c_sum + lambda * g_at_sigma;
    if expected != proof.sumcheck.final_value {
        return Err(SumcheckError::FinalValue);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    use super::*;
    use crate::config::B16;
    use crate::mle::evaluate_k_at_k;

    fn rand_k(rng: &mut StdRng) -> K {
        K::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001)
    }

    /// Builds the act indicator table: all ones on the hypercube.
    fn all_ones_act(s: usize) -> Vec<K> {
        vec![K::ONE; 1 << s]
    }

    #[test]
    fn column_zerocheck_accepts_a_zero_constraint() {
        // Two columns c0, c1 with c0 = c1 everywhere; constraint C(cols) = c0 - c1 is zero.
        let mut rng = StdRng::seed_from_u64(0xA0);
        let s = 4;
        let n = 1 << s;
        let c0: Vec<K> = (0..n).map(|_| rand_k(&mut rng)).collect();
        let c1 = c0.clone();
        let tau: Vec<K> = (0..s).map(|_| rand_k(&mut rng)).collect();
        let gamma = rand_k(&mut rng);
        let lambda = rand_k(&mut rng);
        let mask = Mask::zero(s, 4);
        let g_sum = mask.sum();
        let mut tp = Transcript::new(B16);
        let (proof, _) = prove(
            vec![c0.clone(), c1.clone()],
            &all_ones_act(s),
            &tau,
            gamma,
            |cols| {
                vec![
                    cols.first().copied().unwrap_or(K::ZERO)
                        - cols.get(1).copied().unwrap_or(K::ZERO),
                ]
            },
            1,
            4,
            lambda,
            mask.clone(),
            &mut tp,
            b"ZC",
        );
        let mut tv = Transcript::new(B16);
        let res = verify(
            &proof,
            &tau,
            gamma,
            |cols| {
                vec![
                    cols.first().copied().unwrap_or(K::ZERO)
                        - cols.get(1).copied().unwrap_or(K::ZERO),
                ]
            },
            1,
            4,
            lambda,
            g_sum,
            mask.evaluate(
                &proof
                    .sumcheck
                    .rounds
                    .iter()
                    .map(|_| K::ZERO)
                    .collect::<Vec<_>>(),
            ),
            K::ONE,
            &mut tv,
            b"ZC",
        );
        // g_at_sigma must be g(σ); we don't know σ until we rerun verify. Easier: extract σ.
        let _ = res; // we recompute below
        let mut tv2 = Transcript::new(B16);
        let sigma = sumcheck::verify(&proof.sumcheck, lambda * g_sum, s, 4, &mut tv2, b"ZC")
            .expect("sumcheck");
        // Final-value cross-check: eq(τ,σ)·1·(C_m sum) + λ·g(σ).
        let eq_s = evaluate_k_at_k(&eq_table(&tau), &sigma);
        let col0 = proof.final_evals.first().copied().unwrap_or(K::ZERO);
        let col1 = proof.final_evals.get(1).copied().unwrap_or(K::ZERO);
        let c_sum = col0 - col1;
        let expected = eq_s * K::ONE * c_sum + lambda * mask.evaluate(&sigma);
        assert_eq!(expected, proof.sumcheck.final_value);
    }

    #[test]
    fn column_zerocheck_rejects_a_non_zero_constraint() {
        // Column c has one nonzero entry; constraint C(c) = c is nonzero. The sumcheck's
        // first consistency check catches it (claim is 0, prover sends s0(0)+s0(1) != 0).
        let mut rng = StdRng::seed_from_u64(0xB0);
        let s = 3;
        let n = 1 << s;
        let mut c: Vec<K> = (0..n).map(|_| K::ZERO).collect();
        if let Some(cell) = c.get_mut(2) {
            *cell = K::ONE;
        }
        let tau: Vec<K> = (0..s).map(|_| rand_k(&mut rng)).collect();
        let gamma = rand_k(&mut rng);
        let lambda = K::ZERO; // no mask: the pure zero-check must reject.
        let mask = Mask::zero(s, 4);
        let g_sum = mask.sum();
        let mut tp = Transcript::new(B16);
        let (proof, _) = prove(
            vec![c.clone()],
            &all_ones_act(s),
            &tau,
            gamma,
            |cols| vec![cols.first().copied().unwrap_or(K::ZERO)],
            1,
            4,
            lambda,
            mask.clone(),
            &mut tp,
            b"ZC",
        );
        let mut tv = Transcript::new(B16);
        let res = verify(
            &proof,
            &tau,
            gamma,
            |cols| vec![cols.first().copied().unwrap_or(K::ZERO)],
            1,
            4,
            lambda,
            g_sum,
            K::ZERO,
            K::ONE,
            &mut tv,
            b"ZC",
        );
        assert!(res.is_err());
    }

    #[test]
    fn libra_masked_zerocheck_transcript_differs_from_mask_free() {
        // Same zero-column input and same transcript seed; the mask-free prove and the
        // masked prove produce different round polynomials because the Libra term enters.
        let mut rng = StdRng::seed_from_u64(0xC0);
        let s = 3;
        let n = 1 << s;
        let c: Vec<K> = vec![K::ZERO; n];
        let tau: Vec<K> = (0..s).map(|_| rand_k(&mut rng)).collect();
        let gamma = K::ONE;
        let lambda = rand_k(&mut rng);

        // Mask-free (zero Libra mask, λ chosen but irrelevant since mask = 0).
        let mut tp0 = Transcript::new(B16);
        let (p0, _) = prove(
            vec![c.clone()],
            &all_ones_act(s),
            &tau,
            gamma,
            |cols| vec![cols.first().copied().unwrap_or(K::ZERO)],
            1,
            4,
            lambda,
            Mask::zero(s, 4),
            &mut tp0,
            b"ZC",
        );

        // Masked Libra with random coefficients.
        let c0 = rand_k(&mut rng);
        let coeffs: Vec<K> = (0..s * 4).map(|_| rand_k(&mut rng)).collect();
        let mask = Mask {
            c0,
            coeffs,
            s,
            d: 4,
        };
        let mut tp1 = Transcript::new(B16);
        let (p1, _) = prove(
            vec![c.clone()],
            &all_ones_act(s),
            &tau,
            gamma,
            |cols| vec![cols.first().copied().unwrap_or(K::ZERO)],
            1,
            4,
            lambda,
            mask,
            &mut tp1,
            b"ZC",
        );
        let first0 = p0
            .sumcheck
            .rounds
            .first()
            .and_then(|r| r.evals.first())
            .copied()
            .unwrap_or(K::ZERO);
        let first1 = p1
            .sumcheck
            .rounds
            .first()
            .and_then(|r| r.evals.first())
            .copied()
            .unwrap_or(K::ZERO);
        assert_ne!(first0, first1);
    }

    #[test]
    fn tampered_final_eval_is_refused() {
        // A column with constraint c = 0 passes; tamper `final_evals` so the verifier's
        // recomputed final value disagrees with the sumcheck's final value.
        let mut rng = StdRng::seed_from_u64(0xD0);
        let s = 3;
        let n = 1 << s;
        let c: Vec<K> = vec![K::ZERO; n];
        let tau: Vec<K> = (0..s).map(|_| rand_k(&mut rng)).collect();
        let gamma = K::ONE;
        let mask = Mask::zero(s, 4);
        let g_sum = mask.sum();
        let mut tp = Transcript::new(B16);
        let (mut proof, _) = prove(
            vec![c.clone()],
            &all_ones_act(s),
            &tau,
            gamma,
            |cols| vec![cols.first().copied().unwrap_or(K::ZERO)],
            1,
            4,
            K::ZERO,
            mask.clone(),
            &mut tp,
            b"ZC",
        );
        if let Some(cell) = proof.final_evals.first_mut() {
            *cell += K::ONE;
        }
        let mut tv = Transcript::new(B16);
        let res = verify(
            &proof,
            &tau,
            gamma,
            |cols| vec![cols.first().copied().unwrap_or(K::ZERO)],
            1,
            4,
            K::ZERO,
            g_sum,
            K::ZERO,
            K::ONE,
            &mut tv,
            b"ZC",
        );
        assert!(res.is_err());
    }
}
