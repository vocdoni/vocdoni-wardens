//! Generic degree-`d` sumcheck over `{0,1}^s` (Xie et al. 2019, "Libra"). Each round sends the
//! `d+1` evaluations of a `K` univariate; the verifier interpolates to the round challenge.
//! The Libra mask of STATEMENT.md "Zero knowledge": a random `g(x) = c_0 + Σ_i
//! Σ_{k=1..d} c_{i,k} x_i^k` with `G = Σ_x g(x) = 2^s c_0 + 2^{s-1} Σ_{i,k} c_{i,k}`; the
//! zero-check runs on `f + λ·g` with claim `λ·G`.

use p3_field::{Field, PrimeCharacteristicRing};

use crate::field::K;
use crate::transcript::Transcript;

/// One round's `d+1` evaluations of the univariate.
#[derive(Clone, Debug)]
pub struct Round {
    pub evals: Vec<K>,
}

/// Sumcheck proof: one round per variable, final evaluation claim at the drawn point.
#[derive(Clone, Debug)]
pub struct Proof {
    pub rounds: Vec<Round>,
    pub final_value: K,
}

/// What a verified sumcheck exposed, for an outer verifier that re-checks the same folds:
/// the claim, every round's `d+1` evaluations, the round challenges the transcript drew and
/// the final value.
#[derive(Clone, Debug)]
pub struct SumcheckTrace {
    pub label: &'static [u8],
    pub degree: usize,
    pub claim: K,
    pub rounds: Vec<Vec<K>>,
    pub challenges: Vec<K>,
    pub final_value: K,
}

/// Why a sumcheck is refused. Not exposed as a wire type; the outer decoder returns a
/// `VerifyError` that embeds the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SumcheckError {
    #[error("round {round}: s_i(0) + s_i(1) != previous")]
    Consistency { round: usize },
    #[error("round {round}: too few evaluations sent")]
    Shape { round: usize },
    #[error("final value does not match the claimed oracle evaluation")]
    FinalValue,
    #[error("the constraint closure returned another number of constraints than batched")]
    ConstraintCount,
}

/// Lagrange interpolation at `x` of a degree-`d` polynomial whose evaluations at
/// `{0, 1, ..., d}` are `evals` (unisolvent). The denominators `Π_{j≠i}(i−j)` are batched
/// through Montgomery's trick, one field inverse per call; a zero product yields `K::ZERO`.
pub fn interpolate(evals: &[K], x: K) -> K {
    let n = evals.len();
    if n == 0 {
        return K::ZERO;
    }
    let mut den: Vec<K> = Vec::with_capacity(n);
    for i in 0..n {
        let mut d = K::ONE;
        for j in 0..n {
            if j == i {
                continue;
            }
            if i >= j {
                d *= K::from_u64((i - j) as u64);
            } else {
                d *= -K::from_u64((j - i) as u64);
            }
        }
        den.push(d);
    }
    let mut prefix: Vec<K> = Vec::with_capacity(n);
    let mut cur = K::ONE;
    for d in &den {
        cur *= *d;
        prefix.push(cur);
    }
    let total_inv = match prefix.last().copied().and_then(|v| v.try_inverse()) {
        Some(v) => v,
        None => return K::ZERO,
    };
    let mut inv_den = vec![K::ZERO; n];
    let mut suffix = total_inv;
    for i in (0..n).rev() {
        let prev = if i == 0 {
            K::ONE
        } else {
            prefix.get(i - 1).copied().unwrap_or(K::ONE)
        };
        if let Some(cell) = inv_den.get_mut(i) {
            *cell = suffix * prev;
        }
        suffix *= den.get(i).copied().unwrap_or(K::ONE);
    }
    let mut out = K::ZERO;
    for i in 0..n {
        let mut num = K::ONE;
        for j in 0..n {
            if j == i {
                continue;
            }
            num *= x - K::from_u64(j as u64);
        }
        if let (Some(&ei), Some(&id_i)) = (evals.get(i), inv_den.get(i)) {
            out += ei * num * id_i;
        }
    }
    out
}

/// Prover state: owns `s` MLE storages over `K`, updated in place. The round polynomial is
/// computed by a callback; this keeps the generic sumcheck ignorant of the constraint shape.
pub trait RoundEvals {
    /// Returns the `d+1` evaluations at `t = 0, 1, …, d` of the current round's univariate.
    fn round_evals(&self, d: usize) -> Vec<K>;
    /// Fixes the current variable to `r`.
    fn bind(&mut self, r: K);
    /// Final value `f(r_0, …, r_{s-1})` once every variable is bound.
    fn final_value(&self) -> K;
}

/// Honest prover. Returns the proof and the drawn round challenges in order.
pub fn prove<E: RoundEvals>(
    state: &mut E,
    claim: K,
    s: usize,
    d: usize,
    transcript: &mut Transcript,
    label: &'static [u8],
) -> (Proof, Vec<K>) {
    transcript.label(label);
    transcript.observe_k(claim);
    let mut rounds = Vec::with_capacity(s);
    let mut challenges = Vec::with_capacity(s);
    for _ in 0..s {
        let evals = state.round_evals(d);
        for &e in &evals {
            transcript.observe_k(e);
        }
        let r = transcript.sample_k();
        state.bind(r);
        rounds.push(Round { evals });
        challenges.push(r);
    }
    let final_value = state.final_value();
    transcript.observe_k(final_value);
    (
        Proof {
            rounds,
            final_value,
        },
        challenges,
    )
}

/// Verifier. Returns the drawn round challenges on success.
pub fn verify(
    proof: &Proof,
    claim: K,
    s: usize,
    d: usize,
    transcript: &mut Transcript,
    label: &'static [u8],
) -> Result<Vec<K>, SumcheckError> {
    transcript.label(label);
    transcript.observe_k(claim);
    if proof.rounds.len() != s {
        return Err(SumcheckError::Shape { round: 0 });
    }
    let mut expected = claim;
    let mut challenges = Vec::with_capacity(s);
    for (i, round) in proof.rounds.iter().enumerate() {
        if round.evals.len() != d + 1 {
            return Err(SumcheckError::Shape { round: i });
        }
        for &e in &round.evals {
            transcript.observe_k(e);
        }
        let sum01 = round.evals.first().copied().unwrap_or(K::ZERO)
            + round.evals.get(1).copied().unwrap_or(K::ZERO);
        if sum01 != expected {
            return Err(SumcheckError::Consistency { round: i });
        }
        let r = transcript.sample_k();
        expected = interpolate(&round.evals, r);
        challenges.push(r);
    }
    transcript.observe_k(proof.final_value);
    if expected != proof.final_value {
        return Err(SumcheckError::FinalValue);
    }
    transcript.record(SumcheckTrace {
        label,
        degree: d,
        claim,
        rounds: proof.rounds.iter().map(|r| r.evals.clone()).collect(),
        challenges: challenges.clone(),
        final_value: proof.final_value,
    });
    Ok(challenges)
}

/// Libra mask sum (STATEMENT.md "Zero knowledge"). `G = Σ_{x∈{0,1}^s} g(x) =
/// 2^s · c_0 + 2^{s-1} · Σ_{i,k} c_{i,k}`.
pub fn libra_mask_sum(c0: K, cs: &[K], s: usize) -> K {
    let two_s = K::from_u64(1u64 << s);
    let two_s_minus_1 = K::from_u64(1u64 << s.saturating_sub(1));
    let sum_cs: K = cs.iter().copied().sum();
    two_s * c0 + two_s_minus_1 * sum_cs
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeCharacteristicRing;
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    use super::*;
    use crate::config::B16;
    use crate::field::K;
    use crate::mle::evaluate_k_at_k;

    /// Toy state: f(x) = v·eq(τ, x) with v in K^N (one MLE of a zero-check batch).
    struct Toy {
        cur: Vec<K>,
    }

    impl RoundEvals for Toy {
        fn round_evals(&self, d: usize) -> Vec<K> {
            // Bind the lowest variable first (consistent with `evaluate_f_at_k`): pair
            // (cur[2j], cur[2j+1]). f linear in x_0 so d = 1 is enough.
            let mut out = vec![K::ZERO; d + 1];
            let mut j = 0;
            while j + 1 < self.cur.len() {
                if let (Some(&lo), Some(&hi)) = (self.cur.get(j), self.cur.get(j + 1)) {
                    for (ti, out_t) in out.iter_mut().enumerate() {
                        let t = K::from_u64(ti as u64);
                        *out_t += lo + t * (hi - lo);
                    }
                }
                j += 2;
            }
            out
        }
        fn bind(&mut self, r: K) {
            let mut next = Vec::with_capacity(self.cur.len() / 2);
            let mut j = 0;
            while j + 1 < self.cur.len() {
                if let (Some(&lo), Some(&hi)) = (self.cur.get(j), self.cur.get(j + 1)) {
                    next.push(lo + r * (hi - lo));
                }
                j += 2;
            }
            self.cur = next;
        }
        fn final_value(&self) -> K {
            self.cur.first().copied().unwrap_or(K::ZERO)
        }
    }

    fn rand_k(rng: &mut StdRng) -> K {
        K::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001)
    }

    #[test]
    fn roundtrip_degree_one() {
        let s = 4;
        let mut rng = StdRng::seed_from_u64(0x0123);
        let v: Vec<K> = (0..1 << s).map(|_| rand_k(&mut rng)).collect();
        let claim: K = v.iter().copied().sum();
        let mut pst = Toy { cur: v.clone() };
        let mut tp = Transcript::new(B16);
        let (proof, _) = prove(&mut pst, claim, s, 1, &mut tp, b"TOY");
        let mut tv = Transcript::new(B16);
        let res = verify(&proof, claim, s, 1, &mut tv, b"TOY");
        assert!(res.is_ok(), "{res:?}");
        // final_value is ṽ at the drawn point: both sides see the same transcript.
        let drawn = res.unwrap();
        assert_eq!(evaluate_k_at_k(&v, &drawn), proof.final_value);
    }

    #[test]
    fn wrong_claim_is_refused() {
        let s = 3;
        let mut rng = StdRng::seed_from_u64(0xABCD);
        let v: Vec<K> = (0..1 << s).map(|_| rand_k(&mut rng)).collect();
        let claim: K = v.iter().copied().sum();
        let mut pst = Toy { cur: v.clone() };
        let mut tp = Transcript::new(B16);
        let (proof, _) = prove(&mut pst, claim, s, 1, &mut tp, b"TOY");
        let wrong = claim + K::ONE;
        let mut tv = Transcript::new(B16);
        // The verifier absorbs the wrong claim; its sumcheck round challenges then differ, so
        // the first sum01 check fails because the prover evaluated at the right ones.
        let res = verify(&proof, wrong, s, 1, &mut tv, b"TOY");
        assert!(
            matches!(res, Err(SumcheckError::Consistency { .. })),
            "{res:?}"
        );
    }

    #[test]
    fn libra_mask_sum_matches_brute_force() {
        // g(x) = c_0 + Σ_i Σ_{k=1..d} c_{i,k} x_i^k. On x ∈ {0,1}^s, x_i^k = x_i for every k
        // ≥ 1. So g(x) = c_0 + Σ_i x_i · (Σ_k c_{i,k}); Σ_x g(x) = 2^s c_0 + 2^{s-1} Σ_{i,k}
        // c_{i,k}, which is what `libra_mask_sum` returns.
        let s = 4;
        let d = 3;
        let mut rng = StdRng::seed_from_u64(7);
        let c0 = K::from_u64(rng.random::<u64>() % 7919);
        let cs: Vec<K> = (0..s * d)
            .map(|_| K::from_u64(rng.random::<u64>() % 7919))
            .collect();
        let formula = libra_mask_sum(c0, &cs, s);
        // brute force
        let mut brute = K::ZERO;
        for mask in 0..1u64 << s {
            let mut v = c0;
            for i in 0..s {
                let bit = (mask >> i) & 1;
                if bit == 1 {
                    for k in 0..d {
                        v += cs.get(i * d + k).copied().unwrap_or(K::ZERO);
                    }
                }
            }
            brute += v;
        }
        assert_eq!(formula, brute);
    }

    #[test]
    fn interpolate_matches_direct_lagrange_at_degrees_1_to_5() {
        // At random x the batched-inverse result matches a direct Lagrange evaluation with one
        // inverse per node (the oracle).
        fn direct(evals: &[K], x: K) -> K {
            let n = evals.len();
            let mut out = K::ZERO;
            for (i, &ei) in evals.iter().enumerate() {
                let mut num = K::ONE;
                let mut den = K::ONE;
                for j in 0..n {
                    if j == i {
                        continue;
                    }
                    num *= x - K::from_u64(j as u64);
                    if i >= j {
                        den *= K::from_u64((i - j) as u64);
                    } else {
                        den *= -K::from_u64((j - i) as u64);
                    }
                }
                out += ei * num * den.try_inverse().unwrap_or(K::ZERO);
            }
            out
        }
        let mut rng = StdRng::seed_from_u64(0xDA7A);
        for d in 1u64..=5 {
            let evals: Vec<K> = (0..=d).map(|_| rand_k(&mut rng)).collect();
            let x = rand_k(&mut rng);
            assert_eq!(interpolate(&evals, x), direct(&evals, x), "d={d}");
        }
    }

    #[test]
    fn interpolate_matches_polynomial() {
        // y = 3x^2 + 5x + 7 at x = 0, 1, 2; interpolate at x = 11.
        let evals = vec![K::from_u64(7), K::from_u64(15), K::from_u64(29)];
        let got = interpolate(&evals, K::from_u64(11));
        let expect = K::from_u64(3 * 121 + 5 * 11 + 7);
        assert_eq!(got, expect);
    }
}
