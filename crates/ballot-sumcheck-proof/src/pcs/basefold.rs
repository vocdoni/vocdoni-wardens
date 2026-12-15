//! Basefold behind the [`Pcs`] trait (STATEMENT.md "PCS backends" §Basefold): the
//! Reed–Solomon instance, where the multilinear `ṽ` is committed as the codeword of its
//! coefficient form `P_v(Y) = Σ c_i Y^i` on the coset `7·H_{N·2^{log_blowup}}`, and the
//! opening of `ṽ(z)` at `z = (ζ^{2^j})_j` interleaves the sumcheck of
//! `Σ_b f(b)·eq(z, b)` with FRI-style folds driven by the sumcheck challenges: fixing `X_0`
//! to `r` in the coefficient form is the fold `f'(x²) = (f(x) + f(−x))/2 + r·(f(x) −
//! f(−x))/(2x)` of the codeword.
//!
//! All columns of all rounds are batched with powers of one challenge `β` (claimed values
//! are absorbed first). The sumcheck runs `n − log_final_poly_len` rounds; the codeword is
//! committed after the first `k_0` folds and then every `k` folds (`Profile::log_first_fold`,
//! `max_log_arity`), the last `2^{log_final_poly_len}` coefficients are sent in the clear,
//! and the verifier checks the sumcheck's final claim against
//! `eq(z_head, r)·f̃_final(z_tail)`. Queries open the input leaves (one `2^{k_0}`-coset of
//! every column), fold them with the challenges and follow the folded value through every
//! committed layer down to the final polynomial. Every layer's leaves are opened for all
//! queries at once with a pruned multi-proof, as p3's FRI does.

use p3_challenger::{CanObserve, CanSampleBits, FieldChallenger, GrindingChallenger};
use p3_field::PrimeCharacteristicRing;
use serde::{Deserialize, Serialize};

use super::merkle::{
    BaseTree, ExtTree, LayerOpening, Trees, batch_columns, coset_evals_base, coset_point,
    coset_shift, eval_coeffs, eval_coeffs_multilinear, eval_round, fold_codeword, fold_leaf,
    fold_table, leaf_value, powers, round_poly,
};
use super::{Pcs, PcsError, Point, column_shape};
use crate::config::{Backend, Challenger, Commitment, Profile};
use crate::field::{F, K, wipe_f, wipe_k};
use crate::linear::mobius_k;
use crate::mle::{eq_closed_form, eq_table, evaluate_f_at_k, mobius};

/// Test-only tamper of the prover: commits or absorbs data that is Merkle- and
/// transcript-consistent but off the protocol, so the negative tests of the proximity
/// checks reach them instead of dying at the PoW or Merkle stage (STATEMENT.md "Tests").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tamper {
    /// Commits the first fold layer off by one (the honest codeword keeps folding): not
    /// the fold of the input, and not what the next layer folds from.
    FoldLayer,
    /// Adds `X_0 − z_tail[0]` to the final polynomial: the sumcheck's final claim still
    /// holds, the queried domain points do not.
    FinalPoly,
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

/// The Basefold backend.
pub struct BasefoldPcs {
    profile: Profile,
    trees: Trees,
}

/// One committed round: the hypercube columns (for the sumcheck) and their codeword tree.
/// The columns are wiped on drop; the codeword inside p3's tree is not reachable.
pub struct ProverData {
    columns: Vec<Vec<F>>,
    log_n: usize,
    tree: BaseTree,
}

impl Drop for ProverData {
    fn drop(&mut self) {
        for c in self.columns.iter_mut() {
            wipe_f(c);
        }
    }
}

/// The Basefold opening (STATEMENT.md "PCS backends" §Basefold).
#[derive(Clone, Serialize, Deserialize)]
pub struct BasefoldProof {
    /// `h_i(0), h_i(1), h_i(2)` per sumcheck round.
    pub rounds: Vec<[K; 3]>,
    /// Roots of the folded codewords, one per committed step after the first.
    pub fold_commits: Vec<Commitment>,
    /// The last `2^{log_final_poly_len}` coefficients.
    pub final_poly: Vec<K>,
    pub pow_witness: F,
    /// Queried input leaves, one layer per committed round.
    pub inputs: Vec<LayerOpening<F>>,
    /// Queried leaves of every committed fold layer.
    pub folds: Vec<LayerOpening<K>>,
}

/// Variables folded per committed step: `k_0` first, then `k`, until `log_final_poly_len`
/// remain. `None` when `n ≤ log_final_poly_len`.
pub fn schedule(profile: &Profile, log_n: usize) -> Option<Vec<usize>> {
    let total = log_n.checked_sub(profile.log_final_poly_len)?;
    if total == 0 || profile.log_first_fold == 0 || profile.max_log_arity == 0 {
        return None;
    }
    let mut steps = Vec::new();
    let mut left = total;
    let first = profile.log_first_fold.min(left);
    steps.push(first);
    left -= first;
    while left > 0 {
        let k = profile.max_log_arity.min(left);
        steps.push(k);
        left -= k;
    }
    Some(steps)
}

/// `(leaf, slot)` of one query in each committed fold layer: the point index stays the same
/// through a fold (the leaf of a `2^k`-coset lands on index `j` of the next domain) and is
/// split into the layer's leaf (low bits) and slot (high bits).
fn fold_leaves(idx: usize, log_l0: usize, steps: &[usize]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut cur = idx;
    let mut log_l = log_l0 - steps.first().copied().unwrap_or(0);
    for &k in steps.iter().skip(1) {
        let log_m = log_l - k;
        let leaf = cur & ((1usize << log_m) - 1);
        let slot = cur >> log_m;
        out.push((leaf, slot));
        cur = leaf;
        log_l = log_m;
    }
    out
}

/// Per committed fold layer, the leaf of every query (`fold_leaves` transposed).
fn query_layer_leaves(indices: &[usize], log_l0: usize, steps: &[usize]) -> Vec<Vec<usize>> {
    let layers = steps.len().saturating_sub(1);
    let mut out = vec![Vec::with_capacity(indices.len()); layers];
    for &idx in indices {
        for (layer, (leaf, _)) in fold_leaves(idx, log_l0, steps).into_iter().enumerate() {
            if let Some(v) = out.get_mut(layer) {
                v.push(leaf);
            }
        }
    }
    out
}

impl Pcs for BasefoldPcs {
    const BACKEND: Backend = Backend::Basefold;
    const MULTILINEAR: bool = true;
    type ProverData = ProverData;
    type Proof = BasefoldProof;

    fn new(profile: Profile, seed: [u8; 32]) -> Self {
        Self {
            profile,
            trees: Trees::new(seed),
        }
    }

    fn commit(&self, columns: &[&[F]]) -> Result<(Commitment, Self::ProverData), PcsError> {
        let (_, log_n) = column_shape(columns)?;
        let steps = schedule(&self.profile, log_n).ok_or(PcsError::Shape)?;
        let log_l0 = log_n + self.profile.log_blowup;
        let shift = coset_shift();
        let codewords: Vec<Vec<F>> = columns
            .iter()
            .map(|c| coset_evals_base(&mobius(c), log_l0, shift))
            .collect();
        let refs: Vec<&[F]> = codewords.iter().map(Vec::as_slice).collect();
        let k0 = steps.first().copied().unwrap_or(0);
        let (root, tree) = self.trees.commit_base(&refs, log_l0, k0)?;
        Ok((
            root,
            ProverData {
                columns: columns.iter().map(|c| c.to_vec()).collect(),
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
        let steps = schedule(&self.profile, log_n).ok_or(PcsError::Shape)?;
        let k0 = steps.first().copied().unwrap_or(0);
        let log_l0 = log_n + self.profile.log_blowup;
        let shift = coset_shift();
        let z = point.coords(log_n).ok_or(PcsError::Shape)?;

        // Claimed values, absorbed before β.
        let opened: Vec<Vec<K>> = rounds
            .iter()
            .map(|r| r.columns.iter().map(|c| evaluate_f_at_k(c, &z)).collect())
            .collect();
        for v in opened.iter().flatten() {
            ch.observe_algebra_element(*v);
        }
        let beta: K = ch.sample_algebra_element();

        // Batched hypercube table and batched codeword (read back from the leaf matrices).
        let all_cols: Vec<&[F]> = rounds
            .iter()
            .flat_map(|r| r.columns.iter().map(Vec::as_slice))
            .collect();
        let mut f_table = batch_columns(&all_cols, beta);
        let betas = powers(beta, all_cols.len());
        let m0 = 1usize << (log_l0 - k0);
        let mut f_code = vec![K::ZERO; 1usize << log_l0];
        let mut col_base = 0usize;
        for r in rounds {
            let cols = r.columns.len();
            let mat = self.trees.base_matrix(&r.tree).ok_or(PcsError::Open)?;
            for (j, row) in mat.row_slices().enumerate() {
                for slot in 0..(1usize << k0) {
                    for c in 0..cols {
                        let v = leaf_value(row, cols, slot, c).ok_or(PcsError::Open)?;
                        let coef = betas.get(col_base + c).copied().unwrap_or(K::ZERO);
                        if let Some(dst) = f_code.get_mut(j + slot * m0) {
                            *dst += coef * v;
                        }
                    }
                }
            }
            col_base += cols;
        }
        let mut w_table = eq_table(&z);

        // Sumcheck rounds with the codeword folded alongside; commit at step boundaries.
        let mut rs: Vec<K> = Vec::with_capacity(log_n);
        let mut round_msgs = Vec::with_capacity(log_n);
        let mut fold_trees: Vec<ExtTree> = Vec::new();
        let mut fold_commits: Vec<Commitment> = Vec::new();
        let mut final_poly: Vec<K> = Vec::new();
        let mut cur_shift = shift;
        let mut cur_log_l = log_l0;
        for (si, &ks) in steps.iter().enumerate() {
            for _ in 0..ks {
                let h = round_poly(&f_table, &w_table);
                for v in h {
                    ch.observe_algebra_element(v);
                }
                let r: K = ch.sample_algebra_element();
                let next_table = fold_table(&f_table, r);
                wipe_k(&mut f_table);
                f_table = next_table;
                w_table = fold_table(&w_table, r);
                let next_code = fold_codeword(&f_code, cur_shift, cur_log_l, r);
                wipe_k(&mut f_code);
                f_code = next_code;
                cur_shift = cur_shift.square();
                cur_log_l -= 1;
                rs.push(r);
                round_msgs.push(h);
            }
            if let Some(&next_k) = steps.get(si + 1) {
                // The tamper commits an off-by-one copy of the first layer only; the
                // honest codeword keeps folding so just the fold-consistency check fires.
                let committed: Vec<K> = if si == 0 && tamper() == Some(Tamper::FoldLayer) {
                    f_code.iter().map(|x| *x + K::ONE).collect()
                } else {
                    f_code.clone()
                };
                let (root, tree) = self.trees.commit_ext(&committed, cur_log_l, next_k)?;
                ch.observe(root.clone());
                fold_commits.push(root);
                fold_trees.push(tree);
            } else {
                final_poly = mobius_k(&f_table);
                if tamper() == Some(Tamper::FinalPoly) {
                    let z0 = z
                        .get(log_n - self.profile.log_final_poly_len)
                        .copied()
                        .unwrap_or(K::ZERO);
                    if let Some(c0) = final_poly.first_mut() {
                        *c0 -= z0;
                    }
                    if let Some(c1) = final_poly.get_mut(1) {
                        *c1 += K::ONE;
                    }
                }
                for v in &final_poly {
                    ch.observe_algebra_element(*v);
                }
            }
        }

        wipe_k(&mut f_table);
        wipe_k(&mut f_code);
        let pow_witness = ch.grind(self.profile.query_pow_bits);
        let log_m0 = log_l0 - k0;
        let indices: Vec<usize> = (0..self.profile.num_queries)
            .map(|_| ch.sample_bits(log_m0))
            .collect();
        let inputs = rounds
            .iter()
            .map(|r| self.trees.open_base(&r.tree, &indices))
            .collect();
        let layer_leaves = query_layer_leaves(&indices, log_l0, &steps);
        let folds = fold_trees
            .iter()
            .zip(layer_leaves.iter())
            .map(|(tree, leaves)| self.trees.open_ext(tree, leaves))
            .collect();

        Ok((
            opened,
            BasefoldProof {
                rounds: round_msgs,
                fold_commits,
                final_poly,
                pow_witness,
                inputs,
                folds,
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
        let steps = schedule(&self.profile, log_n).ok_or(PcsError::Shape)?;
        let k0 = steps.first().copied().unwrap_or(0);
        let log_l0 = log_n + self.profile.log_blowup;
        let lfpl = self.profile.log_final_poly_len;
        let n_rounds = log_n - lfpl;
        let shift = coset_shift();
        let z = point.coords(log_n).ok_or(PcsError::Shape)?;
        if proof.rounds.len() != n_rounds
            || proof.final_poly.len() != 1usize << lfpl
            || proof.fold_commits.len() + 1 != steps.len()
            || proof.inputs.len() != rounds.len()
            || proof.folds.len() != proof.fold_commits.len()
        {
            return Err(PcsError::Verify("shape"));
        }

        // Claimed values, then β and the batched claim.
        let claimed: Vec<K> = rounds.iter().flat_map(|(_, v)| v.iter().copied()).collect();
        for v in &claimed {
            ch.observe_algebra_element(*v);
        }
        let beta: K = ch.sample_algebra_element();
        let betas = powers(beta, claimed.len());
        let mut claim: K = claimed.iter().zip(betas.iter()).map(|(y, b)| *y * *b).sum();

        // Sumcheck rounds; commitments and the final polynomial at the step boundaries.
        let mut rs: Vec<K> = Vec::with_capacity(n_rounds);
        let mut round_iter = proof.rounds.iter();
        for (si, &ks) in steps.iter().enumerate() {
            for _ in 0..ks {
                let h = round_iter.next().ok_or(PcsError::Verify("rounds"))?;
                if h[0] + h[1] != claim {
                    return Err(PcsError::Verify("sumcheck round"));
                }
                for v in h {
                    ch.observe_algebra_element(*v);
                }
                let r: K = ch.sample_algebra_element();
                claim = eval_round(h, r);
                rs.push(r);
            }
            if si + 1 < steps.len() {
                let root = proof
                    .fold_commits
                    .get(si)
                    .ok_or(PcsError::Verify("fold commits"))?;
                ch.observe(root.clone());
            } else {
                for v in &proof.final_poly {
                    ch.observe_algebra_element(*v);
                }
            }
        }
        let (z_head, z_tail) = z.split_at(n_rounds);
        let expect =
            eq_closed_form(z_head, &rs) * eval_coeffs_multilinear(&proof.final_poly, z_tail);
        if claim != expect {
            return Err(PcsError::Verify("sumcheck final"));
        }

        if !ch.check_witness(self.profile.query_pow_bits, proof.pow_witness) {
            return Err(PcsError::Verify("pow"));
        }

        // Query indices, then every layer's multi-opening, then the fold chain per query.
        let log_m0 = log_l0 - k0;
        let indices: Vec<usize> = (0..self.profile.num_queries)
            .map(|_| ch.sample_bits(log_m0))
            .collect();
        let mut input_rows: Vec<&[Vec<F>]> = Vec::with_capacity(rounds.len());
        for ((root, values), opening) in rounds.iter().zip(proof.inputs.iter()) {
            let cols = values.len();
            input_rows.push(self.trees.verify_base(
                root,
                cols << k0,
                1usize << log_m0,
                &indices,
                opening,
            )?);
        }
        let layer_leaves = query_layer_leaves(&indices, log_l0, &steps);
        let mut fold_rows: Vec<&[Vec<K>]> = Vec::with_capacity(proof.folds.len());
        let mut layer_log_l = log_m0;
        for (((root, opening), leaves), &k) in proof
            .fold_commits
            .iter()
            .zip(proof.folds.iter())
            .zip(layer_leaves.iter())
            .zip(steps.iter().skip(1))
        {
            fold_rows.push(self.trees.verify_ext(
                root,
                1usize << k,
                1usize << (layer_log_l - k),
                leaves,
                opening,
            )?);
            layer_log_l -= k;
        }

        for (q, &idx) in indices.iter().enumerate() {
            // Batched input coset.
            let mut coset = vec![K::ZERO; 1usize << k0];
            let mut col_base = 0usize;
            for ((_, values), rows) in rounds.iter().zip(input_rows.iter()) {
                let cols = values.len();
                let row = rows.get(q).ok_or(PcsError::Verify("leaf"))?;
                for (slot, dst) in coset.iter_mut().enumerate() {
                    for c in 0..cols {
                        let v = leaf_value(row, cols, slot, c).ok_or(PcsError::Verify("leaf"))?;
                        let coef = betas.get(col_base + c).copied().unwrap_or(K::ZERO);
                        *dst += coef * v;
                    }
                }
                col_base += cols;
            }
            let x0 = coset_point(shift, log_l0, idx);
            let mut val = fold_leaf(&coset, x0, log_l0, rs.get(..k0).unwrap_or(&[]))
                .ok_or(PcsError::Verify("fold"))?;
            let mut off = k0;
            let mut cur_shift = shift.exp_power_of_2(k0);
            let mut cur_idx = idx;
            let mut cur_log_l = log_m0;
            for (((leaf, slot), rows), &k) in fold_leaves(idx, log_l0, &steps)
                .into_iter()
                .zip(fold_rows.iter())
                .zip(steps.iter().skip(1))
            {
                let row = rows.get(q).ok_or(PcsError::Verify("leaf"))?;
                if crate::groups::on("PCS-BASEFOLD-FOLD") && row.get(slot).copied() != Some(val) {
                    return Err(PcsError::Verify("fold consistency"));
                }
                let x0 = coset_point(cur_shift, cur_log_l, leaf);
                val = fold_leaf(row, x0, cur_log_l, rs.get(off..off + k).unwrap_or(&[]))
                    .ok_or(PcsError::Verify("fold"))?;
                off += k;
                cur_shift = cur_shift.exp_power_of_2(k);
                cur_idx = leaf;
                cur_log_l -= k;
            }
            let x = coset_point(cur_shift, cur_log_l, cur_idx);
            if crate::groups::on("PCS-BASEFOLD-FINAL")
                && eval_coeffs(&proof.final_poly, K::from(x)) != val
            {
                return Err(PcsError::Verify("final poly"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use p3_challenger::{CanObserve, FieldChallenger};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::config::{BASEFOLD_B4, BASEFOLD_B16};
    use crate::pcs::fri::new_challenger;

    pub(crate) fn rand_col(n: usize, seed: u64) -> Vec<F> {
        use rand::RngExt;
        let mut rng = StdRng::seed_from_u64(seed);
        (0..n)
            .map(|_| F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001))
            .collect()
    }

    /// Rounds, point and proof of one [`roundtrip`].
    pub(crate) type Roundtrip<P> = (Vec<(Commitment, Vec<K>)>, Point, <P as Pcs>::Proof);

    /// Three rounds of (3, 2, 6) columns at `N = 2^log_n`, opened and verified with fresh
    /// transcripts; returns the proof and the claimed values for tamper tests.
    pub(crate) fn roundtrip<P: Pcs>(profile: Profile, log_n: usize, seed: u64) -> Roundtrip<P> {
        roundtrip_at::<P>(profile, log_n, seed, false)
    }

    /// A Möbius point, or a uniformly random multilinear point when `multilinear` (the
    /// collapse path of `Prover<P>`), drawn from the transcript.
    pub(crate) fn sample_point(ch: &mut Challenger, log_n: usize, multilinear: bool) -> Point {
        if multilinear {
            Point::Multilinear((0..log_n).map(|_| ch.sample_algebra_element()).collect())
        } else {
            Point::Mobius(ch.sample_algebra_element())
        }
    }

    /// [`roundtrip`] at either kind of point; the verifier must accept and the claimed
    /// values are checked against the Möbius / multilinear values.
    pub(crate) fn roundtrip_at<P: Pcs>(
        profile: Profile,
        log_n: usize,
        seed: u64,
        multilinear: bool,
    ) -> Roundtrip<P> {
        let (rt, res) = attempt::<P>(profile, log_n, seed, multilinear);
        res.unwrap();
        let (rounds, point, _) = &rt;
        let n = 1usize << log_n;
        for (ri, (_, vals)) in rounds.iter().enumerate() {
            for (c, v) in vals.iter().enumerate() {
                let col = rand_col(n, seed * 100 + (ri * 10 + c) as u64);
                let z = point.coords(log_n).unwrap();
                assert_eq!(*v, evaluate_f_at_k(&col, &z));
            }
        }
        rt
    }

    /// Commits three rounds of (3, 2, 6) columns, opens and verifies with fresh
    /// transcripts; returns the proof and the verifier's result (for the tamper tests).
    pub(crate) fn attempt<P: Pcs>(
        profile: Profile,
        log_n: usize,
        seed: u64,
        multilinear: bool,
    ) -> (Roundtrip<P>, Result<(), PcsError>) {
        let n = 1usize << log_n;
        let pcs = P::new(profile, [seed as u8; 32]);
        let widths = [3usize, 2, 6];
        let mut tp = new_challenger();
        tp.observe(F::from_u64(u64::from(profile.version)));
        let mut data = Vec::new();
        let mut roots = Vec::new();
        for (ri, w) in widths.iter().enumerate() {
            let cols: Vec<Vec<F>> = (0..*w)
                .map(|c| rand_col(n, seed * 100 + (ri * 10 + c) as u64))
                .collect();
            let refs: Vec<&[F]> = cols.iter().map(Vec::as_slice).collect();
            let (root, pd) = pcs.commit(&refs).unwrap();
            tp.observe(root.clone());
            roots.push(root);
            data.push(pd);
        }
        let point = sample_point(&mut tp, log_n, multilinear);
        let refs: Vec<&P::ProverData> = data.iter().collect();
        let (opened, proof) = pcs.open(&refs, &point, &mut tp).unwrap();

        let mut tv = new_challenger();
        tv.observe(F::from_u64(u64::from(profile.version)));
        for r in &roots {
            tv.observe(r.clone());
        }
        let point_v = sample_point(&mut tv, log_n, multilinear);
        assert_eq!(point, point_v);
        let rounds: Vec<(Commitment, Vec<K>)> = roots.into_iter().zip(opened).collect();
        let res = pcs.verify(&rounds, log_n, &point_v, &proof, &mut tv);
        ((rounds, point, proof), res)
    }

    /// Verifies `proof` against `rounds` with a fresh transcript.
    pub(crate) fn verify_with<P: Pcs>(
        profile: Profile,
        log_n: usize,
        rounds: &[(Commitment, Vec<K>)],
        point: &Point,
        proof: &P::Proof,
    ) -> Result<(), PcsError> {
        let pcs = P::new(profile, [9; 32]);
        let mut tv = new_challenger();
        tv.observe(F::from_u64(u64::from(profile.version)));
        for (r, _) in rounds {
            tv.observe(r.clone());
        }
        let _ = sample_point(&mut tv, log_n, matches!(point, Point::Multilinear(_)));
        pcs.verify(rounds, log_n, point, proof, &mut tv)
    }

    #[test]
    fn schedule_folds_first_then_arity_until_final() {
        assert_eq!(schedule(&BASEFOLD_B16, 10), Some(vec![2, 2, 2]));
        let p = Profile {
            log_first_fold: 3,
            max_log_arity: 4,
            ..BASEFOLD_B16
        };
        assert_eq!(schedule(&p, 15), Some(vec![3, 4, 4]));
        assert_eq!(schedule(&p, 17), Some(vec![3, 4, 4, 2]));
        assert_eq!(schedule(&p, 4), None);
    }

    #[test]
    fn roundtrip_three_rounds_both_profiles() {
        for (profile, seed) in [(BASEFOLD_B16, 1u64), (BASEFOLD_B4, 2)] {
            let _ = roundtrip::<BasefoldPcs>(profile, 10, seed);
            let _ = roundtrip_at::<BasefoldPcs>(profile, 10, seed + 20, true);
        }
    }

    /// A committed fold layer that is not the fold of the input is Merkle-valid and keeps
    /// every later layer consistent, so only the fold-consistency check refuses it.
    #[test]
    fn neg_fold_layer_is_refused_by_the_fold_check() {
        let (_, res) = with_tamper(Tamper::FoldLayer, || {
            attempt::<BasefoldPcs>(BASEFOLD_B16, 10, 50, false)
        });
        assert!(matches!(res, Err(PcsError::Verify("fold consistency"))));
    }

    #[test]
    fn kill_fold_check_off_passes_fold_layer() {
        crate::groups::with_disabled(&["PCS-BASEFOLD-FOLD"], || {
            let (_, res) = with_tamper(Tamper::FoldLayer, || {
                attempt::<BasefoldPcs>(BASEFOLD_B16, 10, 51, false)
            });
            res.expect("verify accepts with PCS-BASEFOLD-FOLD off");
        });
    }

    /// A final polynomial shifted by `X_0 − z_tail[0]` keeps the sumcheck's final claim and
    /// is refused by the per-query final-polynomial check alone.
    #[test]
    fn neg_final_poly_shift_is_refused_by_the_final_check() {
        let (_, res) = with_tamper(Tamper::FinalPoly, || {
            attempt::<BasefoldPcs>(BASEFOLD_B16, 10, 52, false)
        });
        assert!(matches!(res, Err(PcsError::Verify("final poly"))));
    }

    #[test]
    fn kill_final_check_off_passes_final_poly_shift() {
        crate::groups::with_disabled(&["PCS-BASEFOLD-FINAL"], || {
            let (_, res) = with_tamper(Tamper::FinalPoly, || {
                attempt::<BasefoldPcs>(BASEFOLD_B16, 10, 53, false)
            });
            res.expect("verify accepts with PCS-BASEFOLD-FINAL off");
        });
    }

    #[test]
    fn neg_tampered_claimed_value_rejected() {
        let (mut rounds, point, proof) = roundtrip::<BasefoldPcs>(BASEFOLD_B16, 10, 3);
        rounds[2].1[4] += K::ONE;
        assert!(verify_with::<BasefoldPcs>(BASEFOLD_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_tampered_round_polynomial_rejected() {
        let (rounds, point, mut proof) = roundtrip::<BasefoldPcs>(BASEFOLD_B16, 10, 4);
        proof.rounds[3][1] += K::ONE;
        assert!(verify_with::<BasefoldPcs>(BASEFOLD_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_tampered_final_poly_rejected() {
        let (rounds, point, mut proof) = roundtrip::<BasefoldPcs>(BASEFOLD_B16, 10, 5);
        proof.final_poly[0] += K::ONE;
        assert!(verify_with::<BasefoldPcs>(BASEFOLD_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_tampered_fold_leaf_rejected() {
        let (rounds, point, mut proof) = roundtrip::<BasefoldPcs>(BASEFOLD_B16, 10, 6);
        proof.folds[0].rows[0][1] += K::ONE;
        assert!(verify_with::<BasefoldPcs>(BASEFOLD_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_tampered_input_leaf_rejected() {
        let (rounds, point, mut proof) = roundtrip::<BasefoldPcs>(BASEFOLD_B16, 10, 8);
        proof.inputs[1].rows[2][0] += F::ONE;
        assert!(verify_with::<BasefoldPcs>(BASEFOLD_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_wrong_pow_rejected() {
        let (rounds, point, mut proof) = roundtrip::<BasefoldPcs>(BASEFOLD_B16, 10, 7);
        proof.pow_witness += F::ONE;
        assert!(verify_with::<BasefoldPcs>(BASEFOLD_B16, 10, &rounds, &point, &proof).is_err());
    }
}
