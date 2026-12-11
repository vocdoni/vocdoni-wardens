//! Ligero behind the [`Pcs`] trait (STATEMENT.md "PCS backends" §Ligero). The coefficient
//! vector `c = mobius(v)` of a column is cut into `m = ⌈N/ℓ⌉` rows of `ℓ` coefficients; each
//! row gets `t` uniformly random pad coefficients (`t` = opened columns), so the `ℓ' = ℓ + t`
//! coefficients define a polynomial of degree `< ℓ'` whose evaluations on the coset
//! `7·H_{ℓ'·2^{log_blowup}}` are the row's Reed–Solomon codeword: any `t` positions of a row
//! are then independent of its data (the pad columns of the Vandermonde matrix are
//! invertible at `t` distinct nonzero points). A Merkle leaf is one position of every row of
//! the round.
//!
//! `P_v(ζ) = Σ_i c_i ζ^i` splits by `i = r·ℓ + j` into `Σ_r ζ^{rℓ} Σ_j c_{r,j} ζ^j = aᵀ C b`,
//! so the opening sends `u_eval = Σ_v β^v Σ_r a_r·C_v[r]` (all columns of all rounds
//! batched with powers of `β`) and the proximity vector `u_prox = Σ_{v,r} r_{v,r}·C_v[r]`
//! with uniformly random `r_{v,r}`, both of length `ℓ'`, and opens `t` positions of every
//! round. The verifier checks `⟨u_eval[..ℓ], (ζ^j)_j⟩ = Σ β^v y_v` and, at every opened
//! position, that the two combinations of the opened codeword symbols equal the codewords
//! of `u_eval` and `u_prox` there.

use std::sync::Mutex;

use p3_challenger::{CanSampleBits, FieldChallenger, GrindingChallenger};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};

use super::merkle::{
    BaseTree, LayerOpening, Trees, coset_evals_base, coset_point, coset_shift, eval_coeffs,
    leaf_value, powers,
};
use super::{Pcs, PcsError, column_shape, pow_point};
use crate::config::{Backend, Challenger, Commitment, Profile};
use crate::field::{F, K};
use crate::mle::{evaluate_f_at_k, mobius};

/// The Ligero backend.
pub struct LigeroPcs {
    profile: Profile,
    trees: Trees,
    pads: Mutex<StdRng>,
}

/// One committed round: the hypercube columns, their padded coefficient rows and the tree.
pub struct ProverData {
    columns: Vec<Vec<F>>,
    /// `rows[col][r]`: `ℓ'` coefficients (data then pad).
    rows: Vec<Vec<Vec<F>>>,
    log_n: usize,
    tree: BaseTree,
}

/// The Ligero opening (STATEMENT.md "PCS backends" §Ligero).
#[derive(Clone, Serialize, Deserialize)]
pub struct LigeroProof {
    pub u_eval: Vec<K>,
    pub u_prox: Vec<K>,
    pub pow_witness: F,
    /// The `t` opened positions of every round.
    pub openings: Vec<LayerOpening<F>>,
}

/// Row shape for `N = 2^log_n` and `t` opened columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// Data coefficients per row.
    pub row_len: usize,
    /// `row_len + t`, a power of two.
    pub padded_len: usize,
    pub rows: usize,
    pub log_code: usize,
}

/// `ℓ' = 2^lrl` minimising the proof-size estimate `32·ℓ' + 88·t·N/(ℓ' − t)` (the two `K`
/// vectors plus the opened symbols of the crate's eleven columns), then `ℓ = ℓ' − t`. A
/// small `N` gets a single zero-padded row rather than no shape. `None` only when `t = 0`.
pub fn shape(profile: &Profile, log_n: usize) -> Option<Shape> {
    let t = profile.num_queries;
    let n = 1usize << log_n;
    let lrl_min = usize::BITS as usize - t.leading_zeros() as usize;
    let mut best: Option<(u128, Shape)> = None;
    for lrl in 1..=log_n.max(lrl_min) {
        let padded = 1usize << lrl;
        if padded <= t {
            continue;
        }
        let row_len = padded - t;
        let rows = n.div_ceil(row_len);
        let cost = 32u128 * padded as u128 + 88u128 * t as u128 * n as u128 / row_len as u128;
        let s = Shape {
            row_len,
            padded_len: padded,
            rows,
            log_code: lrl + profile.log_blowup,
        };
        if best.is_none_or(|(c, _)| cost < c) {
            best = Some((cost, s));
        }
    }
    best.map(|(_, s)| s)
}

/// Total row vectors of `rounds` (round-major, column-major within a round).
fn row_count(cols_per_round: &[usize], rows: usize) -> usize {
    cols_per_round.iter().sum::<usize>() * rows
}

impl Pcs for LigeroPcs {
    const BACKEND: Backend = Backend::Ligero;
    type ProverData = ProverData;
    type Proof = LigeroProof;

    fn new(profile: Profile, seed: [u8; 32]) -> Self {
        let pad_seed = blake3::derive_key("vocdoni-wardens sumcheck v0 ligero pads", &seed);
        Self {
            profile,
            trees: Trees::new(seed),
            pads: Mutex::new(StdRng::from_seed(pad_seed)),
        }
    }

    fn commit(&self, columns: &[&[F]]) -> Result<(Commitment, Self::ProverData), PcsError> {
        let (n, log_n) = column_shape(columns)?;
        let sh = shape(&self.profile, log_n).ok_or(PcsError::Shape)?;
        let t = self.profile.num_queries;
        let shift = coset_shift();
        let mut rows: Vec<Vec<Vec<F>>> = Vec::with_capacity(columns.len());
        let mut codewords: Vec<Vec<F>> = Vec::with_capacity(columns.len() * sh.rows);
        {
            let mut rng = self.pads.lock().map_err(|_| PcsError::Commit)?;
            for col in columns {
                let c = mobius(col);
                let mut col_rows = Vec::with_capacity(sh.rows);
                for r in 0..sh.rows {
                    let mut row = Vec::with_capacity(sh.padded_len);
                    let start = r * sh.row_len;
                    let end = (start + sh.row_len).min(n);
                    row.extend_from_slice(c.get(start..end).unwrap_or(&[]));
                    row.resize(sh.row_len, F::ZERO);
                    for _ in 0..t {
                        row.push(F::from_u64(rng.random::<u64>() % F::ORDER_U64));
                    }
                    codewords.push(coset_evals_base(&row, sh.log_code, shift));
                    col_rows.push(row);
                }
                rows.push(col_rows);
            }
        }
        let refs: Vec<&[F]> = codewords.iter().map(Vec::as_slice).collect();
        let (root, tree) = self.trees.commit_base(&refs, sh.log_code, 0)?;
        Ok((
            root,
            ProverData {
                columns: columns.iter().map(|c| c.to_vec()).collect(),
                rows,
                log_n,
                tree,
            },
        ))
    }

    fn open(
        &self,
        rounds: &[&Self::ProverData],
        zeta: K,
        ch: &mut Challenger,
    ) -> Result<(Vec<Vec<K>>, Self::Proof), PcsError> {
        let log_n = rounds
            .first()
            .map(|r| r.log_n)
            .ok_or(PcsError::EmptyRound)?;
        if rounds.iter().any(|r| r.log_n != log_n) {
            return Err(PcsError::Shape);
        }
        let sh = shape(&self.profile, log_n).ok_or(PcsError::Shape)?;
        let z = pow_point(zeta, log_n);

        let opened: Vec<Vec<K>> = rounds
            .iter()
            .map(|r| r.columns.iter().map(|c| evaluate_f_at_k(c, &z)).collect())
            .collect();
        for v in opened.iter().flatten() {
            ch.observe_algebra_element(*v);
        }
        let beta: K = ch.sample_algebra_element();
        let cols_total: usize = rounds.iter().map(|r| r.columns.len()).sum();
        let betas = powers(beta, cols_total);
        let r_coefs: Vec<K> = (0..cols_total * sh.rows)
            .map(|_| ch.sample_algebra_element())
            .collect();

        // a_r = ζ^{rℓ}.
        let a = powers(zeta.exp_u64(sh.row_len as u64), sh.rows);
        let mut u_eval = vec![K::ZERO; sh.padded_len];
        let mut u_prox = vec![K::ZERO; sh.padded_len];
        let mut flat_col = 0usize;
        for pd in rounds {
            for col_rows in &pd.rows {
                let bc = betas.get(flat_col).copied().unwrap_or(K::ZERO);
                for (r, row) in col_rows.iter().enumerate() {
                    let ce = bc * a.get(r).copied().unwrap_or(K::ZERO);
                    let cp = r_coefs
                        .get(flat_col * sh.rows + r)
                        .copied()
                        .unwrap_or(K::ZERO);
                    for ((ue, up), x) in u_eval.iter_mut().zip(u_prox.iter_mut()).zip(row.iter()) {
                        *ue += ce * *x;
                        *up += cp * *x;
                    }
                }
                flat_col += 1;
            }
        }
        for v in u_eval.iter().chain(u_prox.iter()) {
            ch.observe_algebra_element(*v);
        }

        let pow_witness = ch.grind(self.profile.query_pow_bits);
        let positions: Vec<usize> = (0..self.profile.num_queries)
            .map(|_| ch.sample_bits(sh.log_code))
            .collect();
        let openings = rounds
            .iter()
            .map(|r| self.trees.open_base(&r.tree, &positions))
            .collect();
        Ok((
            opened,
            LigeroProof {
                u_eval,
                u_prox,
                pow_witness,
                openings,
            },
        ))
    }

    fn verify(
        &self,
        rounds: &[(Commitment, Vec<K>)],
        log_n: usize,
        zeta: K,
        proof: &Self::Proof,
        ch: &mut Challenger,
    ) -> Result<(), PcsError> {
        if rounds.is_empty() {
            return Err(PcsError::EmptyRound);
        }
        let sh = shape(&self.profile, log_n).ok_or(PcsError::Shape)?;
        let cols_per_round: Vec<usize> = rounds.iter().map(|(_, v)| v.len()).collect();
        let cols_total: usize = cols_per_round.iter().sum();
        if proof.u_eval.len() != sh.padded_len
            || proof.u_prox.len() != sh.padded_len
            || proof.openings.len() != rounds.len()
        {
            return Err(PcsError::Verify("shape"));
        }

        let claimed: Vec<K> = rounds.iter().flat_map(|(_, v)| v.iter().copied()).collect();
        for v in &claimed {
            ch.observe_algebra_element(*v);
        }
        let beta: K = ch.sample_algebra_element();
        let betas = powers(beta, cols_total);
        let r_coefs: Vec<K> = (0..row_count(&cols_per_round, sh.rows))
            .map(|_| ch.sample_algebra_element())
            .collect();
        for v in proof.u_eval.iter().chain(proof.u_prox.iter()) {
            ch.observe_algebra_element(*v);
        }
        if !ch.check_witness(self.profile.query_pow_bits, proof.pow_witness) {
            return Err(PcsError::Verify("pow"));
        }
        let positions: Vec<usize> = (0..self.profile.num_queries)
            .map(|_| ch.sample_bits(sh.log_code))
            .collect();

        // Evaluation: ⟨u_eval[..ℓ], (ζ^j)⟩ = Σ β^v y_v.
        let want: K = claimed.iter().zip(betas.iter()).map(|(y, b)| *y * *b).sum();
        let data = proof.u_eval.get(..sh.row_len).unwrap_or(&[]);
        if eval_coeffs(data, zeta) != want {
            return Err(PcsError::Verify("evaluation"));
        }

        // Column consistency at every opened position.
        let a = powers(zeta.exp_u64(sh.row_len as u64), sh.rows);
        let shift = coset_shift();
        let mut round_rows: Vec<&[Vec<F>]> = Vec::with_capacity(rounds.len());
        for (((root, _), opening), &cols) in rounds
            .iter()
            .zip(proof.openings.iter())
            .zip(cols_per_round.iter())
        {
            round_rows.push(self.trees.verify_base(
                root,
                cols * sh.rows,
                1usize << sh.log_code,
                &positions,
                opening,
            )?);
        }
        for (q, &p) in positions.iter().enumerate() {
            let x = K::from(coset_point(shift, sh.log_code, p));
            let want_eval = eval_coeffs(&proof.u_eval, x);
            let want_prox = eval_coeffs(&proof.u_prox, x);
            let mut got_eval = K::ZERO;
            let mut got_prox = K::ZERO;
            let mut flat_col = 0usize;
            for (rows, &cols) in round_rows.iter().zip(cols_per_round.iter()) {
                let row = rows.get(q).ok_or(PcsError::Verify("leaf"))?;
                let width = cols * sh.rows;
                for c in 0..cols {
                    let bc = betas.get(flat_col).copied().unwrap_or(K::ZERO);
                    for r in 0..sh.rows {
                        let v = leaf_value(row, width, 0, c * sh.rows + r)
                            .ok_or(PcsError::Verify("leaf"))?;
                        got_eval += bc * a.get(r).copied().unwrap_or(K::ZERO) * v;
                        got_prox += r_coefs
                            .get(flat_col * sh.rows + r)
                            .copied()
                            .unwrap_or(K::ZERO)
                            * v;
                    }
                    flat_col += 1;
                }
            }
            if got_eval != want_eval || got_prox != want_prox {
                return Err(PcsError::Verify("column"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LIGERO_B4, LIGERO_B16};
    use crate::pcs::basefold::tests::{roundtrip, verify_with};

    #[test]
    fn shape_picks_the_cheapest_power_of_two_row() {
        let s = shape(&LIGERO_B16, 15).unwrap();
        assert_eq!(
            (s.padded_len, s.row_len, s.rows, s.log_code),
            (2048, 2002, 17, 15)
        );
        let s = shape(&LIGERO_B16, 17).unwrap();
        assert_eq!((s.padded_len, s.rows), (4096, 33));
        let s = shape(&LIGERO_B4, 15).unwrap();
        assert_eq!(s.padded_len, 4096);
        // Rows always cover N.
        for log_n in 6..=17 {
            for p in [LIGERO_B16, LIGERO_B4] {
                let s = shape(&p, log_n).unwrap();
                assert!(s.rows * s.row_len >= 1 << log_n);
                assert!(s.padded_len > p.num_queries);
            }
        }
    }

    #[test]
    fn roundtrip_three_rounds_both_profiles() {
        for (profile, seed) in [(LIGERO_B16, 1u64), (LIGERO_B4, 2)] {
            let _ = roundtrip::<LigeroPcs>(profile, 10, seed);
        }
    }

    #[test]
    fn neg_tampered_claimed_value_rejected() {
        let (mut rounds, zeta, proof) = roundtrip::<LigeroPcs>(LIGERO_B16, 10, 3);
        rounds[0].1[1] += K::ONE;
        assert!(verify_with::<LigeroPcs>(LIGERO_B16, 10, &rounds, zeta, &proof).is_err());
    }

    #[test]
    fn neg_tampered_u_eval_rejected() {
        let (rounds, zeta, mut proof) = roundtrip::<LigeroPcs>(LIGERO_B16, 10, 4);
        proof.u_eval[5] += K::ONE;
        assert!(verify_with::<LigeroPcs>(LIGERO_B16, 10, &rounds, zeta, &proof).is_err());
    }

    #[test]
    fn neg_tampered_u_prox_rejected() {
        let (rounds, zeta, mut proof) = roundtrip::<LigeroPcs>(LIGERO_B16, 10, 5);
        let last = proof.u_prox.len() - 1;
        proof.u_prox[last] += K::ONE;
        assert!(verify_with::<LigeroPcs>(LIGERO_B16, 10, &rounds, zeta, &proof).is_err());
    }

    #[test]
    fn neg_tampered_opened_symbol_rejected() {
        let (rounds, zeta, mut proof) = roundtrip::<LigeroPcs>(LIGERO_B16, 10, 6);
        proof.openings[2].rows[3][0] += F::ONE;
        assert!(verify_with::<LigeroPcs>(LIGERO_B16, 10, &rounds, zeta, &proof).is_err());
    }

    #[test]
    fn neg_wrong_pow_rejected() {
        let (rounds, zeta, mut proof) = roundtrip::<LigeroPcs>(LIGERO_B16, 10, 7);
        proof.pow_witness += F::ONE;
        assert!(verify_with::<LigeroPcs>(LIGERO_B16, 10, &rounds, zeta, &proof).is_err());
    }

    /// Two commits of the same column differ in every opened symbol: the row pads make
    /// the codeword fresh per commit (the hiding argument of STATEMENT.md "Zero knowledge").
    #[test]
    fn row_pads_make_codewords_fresh() {
        let col = crate::pcs::basefold::tests::rand_col(1 << 10, 11);
        let pcs = LigeroPcs::new(LIGERO_B16, [5; 32]);
        let (_, a) = pcs.commit(&[&col]).unwrap();
        let (_, b) = pcs.commit(&[&col]).unwrap();
        assert_eq!(
            a.rows[0][0][..a.rows[0][0].len() - 46],
            b.rows[0][0][..b.rows[0][0].len() - 46]
        );
        assert_ne!(a.rows[0][0], b.rows[0][0]);
    }
}
