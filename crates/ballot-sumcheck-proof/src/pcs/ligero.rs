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
//! and `ṽ(r) = Σ_i c_i·Π_{j ∈ i} r_j` at a multilinear point splits the same way with `ℓ` a
//! power of two (`a_row` and `b_j` the monomials of `r_hi` and `r_lo`), so the opening sends `u_eval = Σ_v β^v Σ_r a_r·C_v[r]` (all columns of all rounds
//! batched with powers of `β`) and the proximity vector `u_prox = Σ_{v,r} r_{v,r}·C_v[r]`
//! with uniformly random `r_{v,r}`, both of length `ℓ'`, and opens `t` positions of every
//! round. The verifier checks `⟨u_eval[..ℓ], (ζ^j)_j⟩ = Σ β^v y_v` and, at every opened
//! position, that the two combinations of the opened codeword symbols equal the codewords
//! of `u_eval` and `u_prox` there.

use std::sync::Mutex;

use p3_challenger::{CanSampleBits, FieldChallenger, GrindingChallenger};
use p3_field::PrimeCharacteristicRing;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};

use super::merkle::{
    BaseTree, LayerOpening, Trees, coset_evals_base, coset_evals_ext, coset_shift, leaf_value,
    powers,
};
use super::{Pcs, PcsError, Point, column_shape};
use crate::config::{Backend, Challenger, Commitment, Profile};
use crate::field::{F, K, wipe_f};
use crate::mle::{evaluate_f_at_k, mobius};

/// Test-only tamper of the prover: commits or absorbs data that is Merkle- and
/// transcript-consistent but off the protocol, so the negative tests of the proximity
/// checks reach them instead of dying at the PoW or Merkle stage (STATEMENT.md "Tests").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tamper {
    /// Adds one to every symbol of the first committed row: a row off the code.
    RowOffCode,
    /// Adds one to the first claimed value before it is absorbed.
    Claim,
}

#[cfg(test)]
thread_local! {
    static TAMPER: core::cell::RefCell<Option<Tamper>> = const { core::cell::RefCell::new(None) };
}

/// Runs `body` with `t` active on this thread.
#[cfg(test)]
pub fn with_tamper<R>(t: Tamper, body: impl FnOnce() -> R) -> R {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            TAMPER.with(|c| *c.borrow_mut() = None);
        }
    }
    TAMPER.with(|c| *c.borrow_mut() = Some(t));
    let _g = Guard;
    body()
}

#[cfg(test)]
fn tamper() -> Option<Tamper> {
    TAMPER.with(|c| *c.borrow())
}

#[cfg(not(test))]
fn tamper() -> Option<Tamper> {
    None
}

/// The Ligero backend.
pub struct LigeroPcs {
    profile: Profile,
    trees: Trees,
    pads: Mutex<StdRng>,
}

/// One committed round: the hypercube columns, their padded coefficient rows and the tree.
/// Columns and rows are wiped on drop; the codewords inside p3's tree are not reachable.
pub struct ProverData {
    columns: Vec<Vec<F>>,
    /// `rows[col][r]`: `ℓ'` coefficients (data then pad).
    rows: Vec<Vec<Vec<F>>>,
    log_n: usize,
    tree: BaseTree,
}

impl Drop for ProverData {
    fn drop(&mut self) {
        for c in self.columns.iter_mut() {
            wipe_f(c);
        }
        for row in self.rows.iter_mut().flatten() {
            wipe_f(row);
        }
    }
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
    /// Data coefficients per row, `ℓ = 2^log_row`.
    pub row_len: usize,
    pub log_row: usize,
    /// Live data coefficients of a row: `min(ℓ, N)`.
    pub data_len: usize,
    /// `ℓ + t`.
    pub padded_len: usize,
    pub rows: usize,
    /// Code length `2^log_code = ℓ·2^log_blowup`; the rate is `(ℓ + t)/2^log_code`.
    pub log_code: usize,
}

/// Row weights `a_r` and in-row weights `b_j` of the opened functional on the coefficient
/// rows: `ζ^{rℓ}` and `ζ^j` at a Möbius point; at a multilinear point `r` the value
/// `ṽ(r) = Σ_i c_i·Π_{j ∈ i} r_j` weights coefficient `i` by the monomial of its bits, which
/// splits into the monomials of `r_hi` (row index, the high `log N − log ℓ` bits) and `r_lo`.
fn functional(point: &Point, sh: &Shape, log_n: usize) -> Option<(Vec<K>, Vec<K>)> {
    match point {
        Point::Mobius(z) => Some((
            powers(z.exp_u64(sh.row_len as u64), sh.rows),
            powers(*z, sh.data_len),
        )),
        Point::Multilinear(r) => {
            if r.len() != log_n {
                return None;
            }
            let (r_lo, r_hi) = r.split_at(sh.log_row.min(log_n));
            Some((monomial_table(r_hi), monomial_table(r_lo)))
        }
    }
}

/// `tab[i] = Π_{j: bit_j(i) = 1} r_j`, low bit first: the coefficient-form twin of `eq_table`.
fn monomial_table(r: &[K]) -> Vec<K> {
    let mut tab = vec![K::ONE];
    for &rj in r {
        let hi: Vec<K> = tab.iter().map(|t| *t * rj).collect();
        tab.extend(hi);
    }
    tab
}

/// `ℓ = 2^log_row` minimising the proof-size estimate `32·(ℓ + t) + 40·t·⌈N/ℓ⌉` (the two
/// `K` vectors plus the opened symbols of the five columns the multilinear binding opens),
/// with `ℓ > t` so the padded row fits the code. A small `N` gets a single zero-padded row.
/// `None` when `t = 0`.
pub fn shape(profile: &Profile, log_n: usize) -> Option<Shape> {
    let t = profile.num_queries;
    if t == 0 {
        return None;
    }
    let n = 1usize << log_n;
    let lrl_min = usize::BITS as usize - t.leading_zeros() as usize;
    let mut best: Option<(u128, Shape)> = None;
    for lrl in lrl_min..=log_n.max(lrl_min) {
        let row_len = 1usize << lrl;
        let rows = n.div_ceil(row_len).max(1);
        let padded = row_len + t;
        let cost = 32u128 * padded as u128 + 40u128 * t as u128 * rows as u128;
        let s = Shape {
            row_len,
            log_row: lrl,
            data_len: row_len.min(n),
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
    const MULTILINEAR: bool = true;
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
                        row.push(rng.random::<F>());
                    }
                    let mut cw = coset_evals_base(&row, sh.log_code, shift);
                    if codewords.is_empty() && tamper() == Some(Tamper::RowOffCode) {
                        for x in cw.iter_mut() {
                            *x += F::ONE;
                        }
                    }
                    codewords.push(cw);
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
        point: &Point,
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
        let z = point.coords(log_n).ok_or(PcsError::Shape)?;
        let (a, _) = functional(point, &sh, log_n).ok_or(PcsError::Shape)?;

        let mut opened: Vec<Vec<K>> = rounds
            .iter()
            .map(|r| r.columns.iter().map(|c| evaluate_f_at_k(c, &z)).collect())
            .collect();
        if tamper() == Some(Tamper::Claim)
            && let Some(y) = opened.first_mut().and_then(|r| r.first_mut())
        {
            *y += K::ONE;
        }
        for v in opened.iter().flatten() {
            ch.observe_algebra_element(*v);
        }
        let beta: K = ch.sample_algebra_element();
        let cols_total: usize = rounds.iter().map(|r| r.columns.len()).sum();
        let betas = powers(beta, cols_total);
        let r_coefs: Vec<K> = (0..cols_total * sh.rows)
            .map(|_| ch.sample_algebra_element())
            .collect();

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
        point: &Point,
        proof: &Self::Proof,
        ch: &mut Challenger,
    ) -> Result<(), PcsError> {
        if rounds.is_empty() {
            return Err(PcsError::EmptyRound);
        }
        let sh = shape(&self.profile, log_n).ok_or(PcsError::Shape)?;
        let (a, b) = functional(point, &sh, log_n).ok_or(PcsError::Shape)?;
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
        let data = proof.u_eval.get(..sh.data_len).unwrap_or(&[]);
        let got: K = data.iter().zip(b.iter()).map(|(u, b)| *u * *b).sum();
        if crate::groups::on("PCS-LIGERO-EVAL") && got != want {
            return Err(PcsError::Verify("evaluation"));
        }

        // Column consistency at every opened position.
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
        // The codewords of `u_eval` and `u_prox` on the whole domain with one DFT each,
        // instead of Horner at every opened position.
        let e_eval = coset_evals_ext(&proof.u_eval, sh.log_code, shift);
        let e_prox = coset_evals_ext(&proof.u_prox, sh.log_code, shift);
        for (q, &p) in positions.iter().enumerate() {
            let want_eval = e_eval.get(p).copied().ok_or(PcsError::Verify("position"))?;
            let want_prox = e_prox.get(p).copied().ok_or(PcsError::Verify("position"))?;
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
            if crate::groups::on("PCS-LIGERO-COLUMN")
                && (got_eval != want_eval || got_prox != want_prox)
            {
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
    use crate::pcs::basefold::tests::{attempt, roundtrip, roundtrip_at, verify_with};

    #[test]
    fn shape_picks_the_cheapest_power_of_two_row() {
        let s = shape(&LIGERO_B16, 15).unwrap();
        assert_eq!(
            (s.padded_len, s.row_len, s.rows, s.log_code),
            (1070, 1024, 32, 14)
        );
        let s = shape(&LIGERO_B16, 17).unwrap();
        assert_eq!((s.padded_len, s.rows), (2094, 64));
        // Rows always cover N and the padded row fits the code.
        for log_n in 6..=17 {
            for p in [LIGERO_B16, LIGERO_B4] {
                let s = shape(&p, log_n).unwrap();
                assert!(s.rows * s.row_len >= 1 << log_n);
                assert!(s.row_len > p.num_queries);
                assert!(s.padded_len <= 1 << s.log_code);
                assert_eq!(s.data_len, s.row_len.min(1 << log_n));
            }
        }
    }

    #[test]
    fn roundtrip_three_rounds_both_profiles() {
        for (profile, seed) in [(LIGERO_B16, 1u64), (LIGERO_B4, 2)] {
            let _ = roundtrip::<LigeroPcs>(profile, 10, seed);
            let _ = roundtrip_at::<LigeroPcs>(profile, 10, seed + 20, true);
            // One zero-padded row: ℓ > N.
            let _ = roundtrip_at::<LigeroPcs>(profile, 5, seed + 30, true);
        }
    }

    #[test]
    fn neg_tampered_claimed_value_rejected() {
        let (mut rounds, point, proof) = roundtrip::<LigeroPcs>(LIGERO_B16, 10, 3);
        rounds[0].1[1] += K::ONE;
        assert!(verify_with::<LigeroPcs>(LIGERO_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_tampered_u_eval_rejected() {
        let (rounds, point, mut proof) = roundtrip::<LigeroPcs>(LIGERO_B16, 10, 4);
        proof.u_eval[5] += K::ONE;
        assert!(verify_with::<LigeroPcs>(LIGERO_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_tampered_u_prox_rejected() {
        let (rounds, point, mut proof) = roundtrip::<LigeroPcs>(LIGERO_B16, 10, 5);
        let last = proof.u_prox.len() - 1;
        proof.u_prox[last] += K::ONE;
        assert!(verify_with::<LigeroPcs>(LIGERO_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_tampered_opened_symbol_rejected() {
        let (rounds, point, mut proof) = roundtrip::<LigeroPcs>(LIGERO_B16, 10, 6);
        proof.openings[2].rows[3][0] += F::ONE;
        assert!(verify_with::<LigeroPcs>(LIGERO_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_wrong_pow_rejected() {
        let (rounds, point, mut proof) = roundtrip::<LigeroPcs>(LIGERO_B16, 10, 7);
        proof.pow_witness += F::ONE;
        assert!(verify_with::<LigeroPcs>(LIGERO_B16, 10, &rounds, &point, &proof).is_err());
    }

    /// A committed row off the code is Merkle-valid, so only the column check refuses it.
    #[test]
    fn neg_row_off_code_is_refused_by_the_column_check() {
        let (_, res) = with_tamper(Tamper::RowOffCode, || {
            attempt::<LigeroPcs>(LIGERO_B16, 10, 40, true)
        });
        assert!(matches!(res, Err(PcsError::Verify("column"))));
    }

    #[test]
    fn kill_column_check_off_passes_row_off_code() {
        crate::groups::with_disabled(&["PCS-LIGERO-COLUMN"], || {
            let (_, res) = with_tamper(Tamper::RowOffCode, || {
                attempt::<LigeroPcs>(LIGERO_B16, 10, 41, true)
            });
            res.expect("verify accepts with PCS-LIGERO-COLUMN off");
        });
    }

    /// A wrong claimed value with honest `u_eval` passes every column and is refused by
    /// the evaluation check alone.
    #[test]
    fn neg_wrong_claim_is_refused_by_the_evaluation_check() {
        let (_, res) = with_tamper(Tamper::Claim, || {
            attempt::<LigeroPcs>(LIGERO_B16, 10, 42, true)
        });
        assert!(matches!(res, Err(PcsError::Verify("evaluation"))));
    }

    #[test]
    fn kill_evaluation_check_off_passes_wrong_claim() {
        crate::groups::with_disabled(&["PCS-LIGERO-EVAL"], || {
            let (_, res) = with_tamper(Tamper::Claim, || {
                attempt::<LigeroPcs>(LIGERO_B16, 10, 43, true)
            });
            res.expect("verify accepts with PCS-LIGERO-EVAL off");
        });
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
