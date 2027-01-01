//! WHIR behind the [`Pcs`] trait (STATEMENT.md "PCS backends" §WHIR). Same commitment as
//! Basefold (Reed–Solomon codeword of the coefficient form on `7·H_{N·2^{log_blowup}}`,
//! coset-grouped leaves), and the opening is Basefold's sumcheck-with-folds with the three
//! WHIR changes:
//!
//! - the domain only halves per round (`L_{i+1} = L_i²`), so folding `k` variables improves
//!   the rate by `2^{k−1}` and round `i` needs `t_i = ⌈t_0·log_blowup / log2(1/ρ_i)⌉`
//!   queries instead of `t_0`;
//! - after each committed fold the verifier samples an out-of-domain point `z_ood` and the
//!   prover answers `ĝ_{i+1}(z_ood)`;
//! - the queried values are not re-opened in the next layer: a query at the `2^{k_i}`-coset
//!   of `x` folds to `ĝ_{i+1}(y)` with `y = x^{2^{k_i}}`, which is the multilinear value
//!   `g̃_{i+1}(y, y², …)`, so it joins the out-of-domain claim as one more `eq`-constraint
//!   of the next sumcheck, weighted by powers of a fresh `γ`.
//!
//! The weight is always a list of `(coef, point)` pairs for the verifier and their `eq`
//! tables summed for the prover; after the last round the prover sends the final
//! coefficients, the queries of the last layer are checked against them directly and the
//! sumcheck claim against `Σ_c coef_c·f̃_final(point_c)`.

use p3_challenger::{CanObserve, CanSampleBits, FieldChallenger, GrindingChallenger};
use p3_field::PrimeCharacteristicRing;
use serde::{Deserialize, Serialize};

use super::basefold::schedule;
use super::merkle::{
    BaseTree, ExtTree, LayerOpening, Trees, batch_columns, coset_evals_base, coset_evals_ext,
    coset_point, coset_shift, eval_coeffs, eval_coeffs_multilinear, eval_round, fold_coeffs,
    fold_leaf, fold_table, leaf_value, powers, round_poly,
};
use super::{Pcs, PcsError, Point, column_shape, pow_point};
use crate::config::{Backend, Challenger, Commitment, OOD_SAMPLES, Profile};
use crate::field::{F, K, wipe_f, wipe_k};
use crate::linear::mobius_k;
use crate::mle::{eq_closed_form, eq_table, evaluate_f_at_k, mobius};

/// Test-only tamper of the prover: commits or absorbs data that is Merkle- and
/// transcript-consistent but off the protocol, so the negative tests of the proximity
/// checks reach them instead of dying at the PoW or Merkle stage (STATEMENT.md "Tests").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tamper {
    /// Adds one to every value of the last committed layer: its queries no longer match
    /// the final polynomial.
    LastLayer,
    /// Adds `2·X(X − 1)` to the last round polynomial: `h(0) + h(1)` is kept, `h(r)` is
    /// not, so only the final claim check refuses.
    LastRound,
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

/// The WHIR backend.
pub struct WhirPcs {
    profile: Profile,
    trees: Trees,
}

/// One committed round: the hypercube columns and the codeword tree. The columns are wiped
/// on drop; the codeword inside p3's tree is not reachable.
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

/// The WHIR opening (STATEMENT.md "PCS backends" §WHIR).
#[derive(Clone, Serialize, Deserialize)]
pub struct WhirProof {
    /// Grinding witness before `β` (`Profile::batch_pow_bits`).
    pub beta_pow: F,
    /// `f̂_0(z_ood)` of the batched input at each out-of-domain sample.
    pub ood0: [K; OOD_SAMPLES],
    /// Grinding witness before `γ_0`.
    pub gamma0_pow: F,
    /// One entry per step of the fold schedule.
    pub rounds: Vec<WhirRound>,
    /// The last `2^{log_final_poly_len}` coefficients.
    pub final_poly: Vec<K>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WhirRound {
    /// `h(0), h(1), h(2)` per sumcheck round of this step.
    pub sumcheck: Vec<[K; 3]>,
    /// Grinding witness before each folding challenge (`Round::fold_pow` bits).
    pub fold_pow: Vec<F>,
    /// Root of the next layer's codeword; absent in the last round.
    pub commit: Option<Commitment>,
    /// `ĝ_{i+1}(z_ood)` at each out-of-domain sample; absent in the last round.
    pub ood: Option<[K; OOD_SAMPLES]>,
    /// Grinding witness before the query positions (`Profile::query_pow_bits`).
    pub query_pow: F,
    /// Grinding witness before `γ_i`; absent in the last round.
    pub gamma_pow: Option<F>,
    /// Round 0 only: the queried input leaves of every committed round.
    pub inputs: Vec<LayerOpening<F>>,
    /// Rounds after the first: the queried leaves of this round's layer.
    pub leaves: Option<LayerOpening<K>>,
}

/// Per-round geometry: layer `i` is a codeword of `2^{n_i}` coefficients on a domain of
/// `2^{log_l}` points, folded by `k` variables with `fold_pow` grinding bits before each
/// folding challenge and tested with `queries` queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Round {
    pub n: usize,
    pub log_l: usize,
    pub k: usize,
    pub queries: usize,
    pub fold_pow: usize,
}

/// The rounds of `profile` at `N = 2^log_n` (`None` when `n ≤ log_final_poly_len`): round 0
/// draws `num_queries`, later rounds their `query_schedule` entry (the last one repeated);
/// `fold_pow_bits` is read the same way (STATEMENT.md "Profiles").
pub fn rounds(profile: &Profile, log_n: usize) -> Option<Vec<Round>> {
    let steps = schedule(profile, log_n)?;
    let lb = profile.log_blowup;
    let mut out = Vec::with_capacity(steps.len());
    let mut n = log_n;
    let mut log_l = log_n + lb;
    for (i, k) in steps.into_iter().enumerate() {
        let queries = match i {
            0 => profile.num_queries,
            _ => profile
                .query_schedule
                .get(i - 1)
                .or(profile.query_schedule.last())
                .copied()
                .unwrap_or(profile.num_queries),
        }
        .max(1);
        let fold_pow = profile
            .fold_pow_bits
            .get(i)
            .or(profile.fold_pow_bits.last())
            .copied()
            .unwrap_or(0);
        out.push(Round {
            n,
            log_l,
            k,
            queries,
            fold_pow,
        });
        n -= k;
        log_l -= 1;
    }
    Some(out)
}

/// Verifier-side weight: `Σ_c coef_c·eq(point_c, ·)`.
struct Constraints {
    items: Vec<(K, Vec<K>)>,
}

impl Constraints {
    /// Fixes the first `rs.len()` variables of every constraint to `rs`.
    fn fold(&mut self, rs: &[K]) {
        for (coef, point) in &mut self.items {
            let (head, tail) = point.split_at(rs.len().min(point.len()));
            *coef *= eq_closed_form(head, rs);
            *point = tail.to_vec();
        }
    }

    fn push(&mut self, coef: K, point: Vec<K>) {
        self.items.push((coef, point));
    }

    /// `Σ_c coef_c·f̃(point_c)` for the final coefficient vector.
    fn apply(&self, final_poly: &[K]) -> K {
        self.items
            .iter()
            .map(|(coef, point)| *coef * eval_coeffs_multilinear(final_poly, point))
            .sum()
    }
}

/// `(x_0, y)` of query `idx` on layer `(shift, log_l)` folded by `k`: the base point and
/// the folded point `x_0^{2^k}`.
fn query_points(shift: F, log_l: usize, k: usize, idx: usize) -> (F, F) {
    let x0 = coset_point(shift, log_l, idx);
    (x0, x0.exp_power_of_2(k))
}

impl Pcs for WhirPcs {
    const BACKEND: Backend = Backend::Whir;
    const MULTILINEAR: bool = true;
    type ProverData = ProverData;
    type Proof = WhirProof;

    fn new(profile: Profile, seed: [u8; 32]) -> Self {
        Self {
            profile,
            trees: Trees::new(seed),
        }
    }

    fn commit(&self, columns: &[&[F]]) -> Result<(Commitment, Self::ProverData), PcsError> {
        let (_, log_n) = column_shape(columns)?;
        let rounds = rounds(&self.profile, log_n).ok_or(PcsError::Shape)?;
        let first = rounds.first().ok_or(PcsError::Shape)?;
        let shift = coset_shift();
        let codewords: Vec<Vec<F>> = columns
            .iter()
            .map(|c| coset_evals_base(&mobius(c), first.log_l, shift))
            .collect();
        let refs: Vec<&[F]> = codewords.iter().map(Vec::as_slice).collect();
        let (root, tree) = self.trees.commit_base(&refs, first.log_l, first.k)?;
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
        inputs: &[&Self::ProverData],
        point: &Point,
        ch: &mut Challenger,
    ) -> Result<(Vec<Vec<K>>, Self::Proof), PcsError> {
        let log_n = inputs
            .first()
            .map(|r| r.log_n)
            .ok_or(PcsError::EmptyRound)?;
        if inputs.iter().any(|r| r.log_n != log_n) {
            return Err(PcsError::Shape);
        }
        let rounds = rounds(&self.profile, log_n).ok_or(PcsError::Shape)?;
        let shift = coset_shift();
        let z = point.coords(log_n).ok_or(PcsError::Shape)?;

        // Claimed values, β, batched tables, the initial out-of-domain sample.
        let opened: Vec<Vec<K>> = inputs
            .iter()
            .map(|r| r.columns.iter().map(|c| evaluate_f_at_k(c, &z)).collect())
            .collect();
        for v in opened.iter().flatten() {
            ch.observe_algebra_element(*v);
        }
        let beta_pow = ch.grind(self.profile.batch_pow_bits);
        let beta: K = ch.sample_algebra_element();
        let all_cols: Vec<&[F]> = inputs
            .iter()
            .flat_map(|r| r.columns.iter().map(Vec::as_slice))
            .collect();
        let betas = powers(beta, all_cols.len());
        let mut table = batch_columns(&all_cols, beta);
        let mut coeffs = mobius_k(&table);
        let mut w_table = eq_table(&z);
        let z_ood0 = sample_ood(ch);
        let ood0 = z_ood0.map(|z| eval_coeffs(&coeffs, z));
        for y in ood0 {
            ch.observe_algebra_element(y);
        }
        let gamma0_pow = ch.grind(self.profile.batch_pow_bits);
        let gamma0: K = ch.sample_algebra_element();
        for (g, z) in powers(gamma0, OOD_SAMPLES + 1).iter().skip(1).zip(z_ood0) {
            add_eq(&mut w_table, *g, &pow_point(z, log_n));
        }

        let mut proof_rounds: Vec<WhirRound> = Vec::with_capacity(rounds.len());
        let mut final_poly: Vec<K> = Vec::new();
        let mut cur_tree: Option<ExtTree> = None;
        let mut cur_shift = shift;
        for (i, rd) in rounds.iter().enumerate() {
            // k_i sumcheck rounds, each folding challenge behind its grind.
            let mut rs = Vec::with_capacity(rd.k);
            let mut sumcheck = Vec::with_capacity(rd.k);
            let mut fold_pow = Vec::with_capacity(rd.k);
            for j in 0..rd.k {
                let mut h = round_poly(&table, &w_table);
                if tamper() == Some(Tamper::LastRound) && i + 1 == rounds.len() && j + 1 == rd.k {
                    h[2] += K::TWO;
                }
                for v in h {
                    ch.observe_algebra_element(v);
                }
                fold_pow.push(ch.grind(rd.fold_pow));
                let r: K = ch.sample_algebra_element();
                let next_table = fold_table(&table, r);
                wipe_k(&mut table);
                table = next_table;
                w_table = fold_table(&w_table, r);
                let next_coeffs = fold_coeffs(&coeffs, r);
                wipe_k(&mut coeffs);
                coeffs = next_coeffs;
                rs.push(r);
                sumcheck.push(h);
            }
            let n_next = rd.n - rd.k;

            // Next layer: commit, out-of-domain sample; or the final polynomial.
            let next = rounds.get(i + 1);
            let mut next_tree = None;
            let (commit, ood, z_ood) = if let Some(nx) = next {
                let mut code = coset_evals_ext(&coeffs, nx.log_l, cur_shift.square());
                if tamper() == Some(Tamper::LastLayer) && rounds.get(i + 2).is_none() {
                    for x in code.iter_mut() {
                        *x += K::ONE;
                    }
                }
                let (root, tree) = self.trees.commit_ext(&code, nx.log_l, nx.k)?;
                ch.observe(root.clone());
                next_tree = Some(tree);
                let z_ood = sample_ood(ch);
                let y = z_ood.map(|z| eval_coeffs(&coeffs, z));
                for v in y {
                    ch.observe_algebra_element(v);
                }
                (Some(root), Some(y), Some(z_ood))
            } else {
                final_poly = coeffs.clone();
                for v in &final_poly {
                    ch.observe_algebra_element(*v);
                }
                (None, None, None)
            };

            // Queries on this round's layer.
            let query_pow = ch.grind(self.profile.query_pow_bits);
            let log_m = rd.log_l - rd.k;
            let positions: Vec<usize> = (0..rd.queries).map(|_| ch.sample_bits(log_m)).collect();
            let mut vals: Vec<K> = Vec::with_capacity(rd.queries);
            let mut ys: Vec<F> = Vec::with_capacity(rd.queries);
            let (input_openings, leaves) = if i == 0 {
                let openings: Vec<LayerOpening<F>> = inputs
                    .iter()
                    .map(|r| self.trees.open_base(&r.tree, &positions))
                    .collect();
                for (q, &idx) in positions.iter().enumerate() {
                    let rows: Vec<&[F]> = openings
                        .iter()
                        .map(|o| o.rows.get(q).map(Vec::as_slice).unwrap_or(&[]))
                        .collect();
                    let cols: Vec<usize> = inputs.iter().map(|r| r.columns.len()).collect();
                    let coset = batched_coset(&rows, &cols, rd.k, &betas)?;
                    let (x0, y) = query_points(cur_shift, rd.log_l, rd.k, idx);
                    vals.push(fold_leaf(&coset, x0, rd.log_l, &rs).ok_or(PcsError::Open)?);
                    ys.push(y);
                }
                (openings, None)
            } else {
                let tree = cur_tree.as_ref().ok_or(PcsError::Open)?;
                let opening = self.trees.open_ext(tree, &positions);
                for (q, &idx) in positions.iter().enumerate() {
                    let row = opening.rows.get(q).ok_or(PcsError::Open)?;
                    let (x0, y) = query_points(cur_shift, rd.log_l, rd.k, idx);
                    vals.push(fold_leaf(row, x0, rd.log_l, &rs).ok_or(PcsError::Open)?);
                    ys.push(y);
                }
                (Vec::new(), Some(opening))
            };
            for v in &vals {
                ch.observe_algebra_element(*v);
            }

            // Fold the query claims and the out-of-domain claim into the next weight.
            let mut gamma_pow = None;
            if let Some(z_ood) = z_ood {
                gamma_pow = Some(ch.grind(self.profile.batch_pow_bits));
                let gamma: K = ch.sample_algebra_element();
                let gammas = powers(gamma, rd.queries + OOD_SAMPLES + 1);
                let points = z_ood.iter().copied().chain(ys.iter().map(|y| K::from(*y)));
                for (g, pt) in gammas.iter().skip(1).zip(points) {
                    add_eq(&mut w_table, *g, &pow_point(pt, n_next));
                }
            }

            proof_rounds.push(WhirRound {
                sumcheck,
                fold_pow,
                commit,
                ood,
                query_pow,
                gamma_pow,
                inputs: input_openings,
                leaves,
            });
            cur_tree = next_tree;
            cur_shift = cur_shift.square();
        }

        wipe_k(&mut table);
        wipe_k(&mut coeffs);
        Ok((
            opened,
            WhirProof {
                beta_pow,
                ood0,
                gamma0_pow,
                rounds: proof_rounds,
                final_poly,
            },
        ))
    }

    fn verify(
        &self,
        inputs: &[(Commitment, Vec<K>)],
        log_n: usize,
        point: &Point,
        proof: &Self::Proof,
        ch: &mut Challenger,
    ) -> Result<(), PcsError> {
        self.walk(inputs, log_n, point, proof, ch, &mut NoSink, true)
    }
}

/// Reports every derived value of a WHIR transcript walk to the outer aggregate verifier
/// (STATEMENT.md §API). The record builder's implementation fills the WHIR section of
/// `BallotRecord` in transcript order; `NoSink` drops everything.
pub(crate) trait WhirSink {
    fn beta(&mut self, beta: K);
    fn ood0(&mut self, points: &[K; OOD_SAMPLES], answers: &[K; OOD_SAMPLES]);
    fn gamma0(&mut self, gamma0: K);
    fn round_poly(&mut self, round: usize, step: usize, h: [K; 3], r: K);
    fn ood(&mut self, round: usize, points: &[K; OOD_SAMPLES], answers: &[K; OOD_SAMPLES]);
    fn query(&mut self, round: usize, y_q: &[F], v_q: &[K]);
    fn gamma(&mut self, round: usize, gamma: K);
    fn final_poly(&mut self, poly: &[K]);
}

/// Drops every reported value: `verify` calls `walk` with this so the original behaviour is
/// unchanged and no record is built.
pub(crate) struct NoSink;

impl WhirSink for NoSink {
    fn beta(&mut self, _beta: K) {}
    fn ood0(&mut self, _points: &[K; OOD_SAMPLES], _answers: &[K; OOD_SAMPLES]) {}
    fn gamma0(&mut self, _gamma0: K) {}
    fn round_poly(&mut self, _round: usize, _step: usize, _h: [K; 3], _r: K) {}
    fn ood(&mut self, _round: usize, _points: &[K; OOD_SAMPLES], _answers: &[K; OOD_SAMPLES]) {}
    fn query(&mut self, _round: usize, _y_q: &[F], _v_q: &[K]) {}
    fn gamma(&mut self, _round: usize, _gamma: K) {}
    fn final_poly(&mut self, _poly: &[K]) {}
}

impl WhirPcs {
    /// Runs today's [`Pcs::verify`] body, reporting each derived value to `sink` and gating
    /// the algebraic checks on `check`. Transcript, grinding and Merkle checks always run:
    /// `verify` is `walk(.., &mut NoSink, true)`; the aggregate record builder calls it with
    /// `check = false` so an algebraic mismatch does not hide later hashing failures.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn walk(
        &self,
        inputs: &[(Commitment, Vec<K>)],
        log_n: usize,
        point: &Point,
        proof: &WhirProof,
        ch: &mut Challenger,
        sink: &mut dyn WhirSink,
        check: bool,
    ) -> Result<(), PcsError> {
        if inputs.is_empty() {
            return Err(PcsError::EmptyRound);
        }
        let rounds = rounds(&self.profile, log_n).ok_or(PcsError::Shape)?;
        let lfpl = self.profile.log_final_poly_len;
        if proof.rounds.len() != rounds.len() || proof.final_poly.len() != 1usize << lfpl {
            return Err(PcsError::Verify("shape"));
        }
        let shift = coset_shift();
        let z = point.coords(log_n).ok_or(PcsError::Shape)?;
        let cols: Vec<usize> = inputs.iter().map(|(_, v)| v.len()).collect();

        let claimed: Vec<K> = inputs.iter().flat_map(|(_, v)| v.iter().copied()).collect();
        for v in &claimed {
            ch.observe_algebra_element(*v);
        }
        let batch_pow = self.profile.batch_pow_bits;
        if !ch.check_witness(batch_pow, proof.beta_pow) {
            return Err(PcsError::Verify("pow"));
        }
        let beta: K = ch.sample_algebra_element();
        sink.beta(beta);
        let betas = powers(beta, claimed.len());
        let mut claim: K = claimed.iter().zip(betas.iter()).map(|(y, b)| *y * *b).sum();
        let z_ood0 = sample_ood(ch);
        for y in proof.ood0 {
            ch.observe_algebra_element(y);
        }
        sink.ood0(&z_ood0, &proof.ood0);
        if !ch.check_witness(batch_pow, proof.gamma0_pow) {
            return Err(PcsError::Verify("pow"));
        }
        let gamma0: K = ch.sample_algebra_element();
        sink.gamma0(gamma0);
        let mut constraints = Constraints {
            items: vec![(K::ONE, z)],
        };
        for ((g, z), y) in powers(gamma0, OOD_SAMPLES + 1)
            .iter()
            .skip(1)
            .zip(z_ood0)
            .zip(proof.ood0)
        {
            constraints.push(*g, pow_point(z, log_n));
            claim += *g * y;
        }

        let mut cur_shift = shift;
        let mut cur_root: Option<&Commitment> = None;
        for (i, (rd, pr)) in rounds.iter().zip(proof.rounds.iter()).enumerate() {
            if pr.sumcheck.len() != rd.k || pr.fold_pow.len() != rd.k {
                return Err(PcsError::Verify("sumcheck shape"));
            }
            let mut rs = Vec::with_capacity(rd.k);
            for (j, (h, &fw)) in pr.sumcheck.iter().zip(pr.fold_pow.iter()).enumerate() {
                if check && h[0] + h[1] != claim {
                    return Err(PcsError::Verify("sumcheck round"));
                }
                for v in h {
                    ch.observe_algebra_element(*v);
                }
                if !ch.check_witness(rd.fold_pow, fw) {
                    return Err(PcsError::Verify("pow"));
                }
                let r: K = ch.sample_algebra_element();
                sink.round_poly(i, j, *h, r);
                claim = eval_round(h, r);
                rs.push(r);
            }
            constraints.fold(&rs);
            let n_next = rd.n - rd.k;

            let last = i + 1 == rounds.len();
            let z_ood = match (last, &pr.commit, &pr.ood) {
                (false, Some(root), Some(y)) => {
                    ch.observe(root.clone());
                    let z_ood = sample_ood(ch);
                    for v in y {
                        ch.observe_algebra_element(*v);
                    }
                    sink.ood(i, &z_ood, y);
                    Some(z_ood)
                }
                (true, None, None) => {
                    for v in &proof.final_poly {
                        ch.observe_algebra_element(*v);
                    }
                    sink.final_poly(&proof.final_poly);
                    None
                }
                _ => return Err(PcsError::Verify("round shape")),
            };

            if !ch.check_witness(self.profile.query_pow_bits, pr.query_pow) {
                return Err(PcsError::Verify("pow"));
            }
            let log_m = rd.log_l - rd.k;
            let positions: Vec<usize> = (0..rd.queries).map(|_| ch.sample_bits(log_m)).collect();
            let mut vals: Vec<K> = Vec::with_capacity(rd.queries);
            let mut ys: Vec<F> = Vec::with_capacity(rd.queries);
            if i == 0 {
                if pr.inputs.len() != inputs.len() || pr.leaves.is_some() {
                    return Err(PcsError::Verify("round shape"));
                }
                let mut per_round: Vec<&[Vec<F>]> = Vec::with_capacity(inputs.len());
                for (((root, _), opening), &c) in
                    inputs.iter().zip(pr.inputs.iter()).zip(cols.iter())
                {
                    per_round.push(self.trees.verify_base(
                        root,
                        c << rd.k,
                        1usize << log_m,
                        &positions,
                        opening,
                    )?);
                }
                for (q, &idx) in positions.iter().enumerate() {
                    let rows: Vec<&[F]> = per_round
                        .iter()
                        .map(|rows| rows.get(q).map(Vec::as_slice).unwrap_or(&[]))
                        .collect();
                    let coset = batched_coset(&rows, &cols, rd.k, &betas)?;
                    let (x0, y) = query_points(cur_shift, rd.log_l, rd.k, idx);
                    vals.push(
                        fold_leaf(&coset, x0, rd.log_l, &rs).ok_or(PcsError::Verify("fold"))?,
                    );
                    ys.push(y);
                }
            } else {
                let root = cur_root.ok_or(PcsError::Verify("round shape"))?;
                let opening = pr.leaves.as_ref().ok_or(PcsError::Verify("round shape"))?;
                if !pr.inputs.is_empty() {
                    return Err(PcsError::Verify("round shape"));
                }
                let rows = self.trees.verify_ext(
                    root,
                    1usize << rd.k,
                    1usize << log_m,
                    &positions,
                    opening,
                )?;
                for (row, &idx) in rows.iter().zip(positions.iter()) {
                    let (x0, y) = query_points(cur_shift, rd.log_l, rd.k, idx);
                    vals.push(fold_leaf(row, x0, rd.log_l, &rs).ok_or(PcsError::Verify("fold"))?);
                    ys.push(y);
                }
            }
            for v in &vals {
                ch.observe_algebra_element(*v);
            }
            sink.query(i, &ys, &vals);

            match z_ood {
                Some(z_ood) => {
                    let gw = pr.gamma_pow.ok_or(PcsError::Verify("round shape"))?;
                    if !ch.check_witness(batch_pow, gw) {
                        return Err(PcsError::Verify("pow"));
                    }
                    let gamma: K = ch.sample_algebra_element();
                    sink.gamma(i, gamma);
                    let gammas = powers(gamma, rd.queries + OOD_SAMPLES + 1);
                    let y_ood = pr.ood.ok_or(PcsError::Verify("round shape"))?;
                    let claims = z_ood
                        .iter()
                        .copied()
                        .zip(y_ood)
                        .chain(ys.iter().map(|y| K::from(*y)).zip(vals.iter().copied()));
                    for (g, (pt, v)) in gammas.iter().skip(1).zip(claims) {
                        constraints.push(*g, pow_point(pt, n_next));
                        claim += *g * v;
                    }
                }
                None => {
                    if pr.gamma_pow.is_some() {
                        return Err(PcsError::Verify("round shape"));
                    }
                    if check {
                        for (y, v) in ys.iter().zip(vals.iter()) {
                            if crate::groups::on("PCS-WHIR-FINAL")
                                && eval_coeffs(&proof.final_poly, K::from(*y)) != *v
                            {
                                return Err(PcsError::Verify("final poly"));
                            }
                        }
                        if crate::groups::on("PCS-WHIR-SUM")
                            && constraints.apply(&proof.final_poly) != claim
                        {
                            return Err(PcsError::Verify("sumcheck final"));
                        }
                    }
                }
            }
            cur_root = pr.commit.as_ref();
            cur_shift = cur_shift.square();
        }
        Ok(())
    }
}

/// The out-of-domain points of one committed layer.
fn sample_ood(ch: &mut Challenger) -> [K; OOD_SAMPLES] {
    core::array::from_fn(|_| ch.sample_algebra_element())
}

/// Verifier-side values the aggregate verifier re-checks from the record (STATEMENT.md §API).
/// Every slice comes from the WHIR section of `BallotRecord`, in transcript order.
pub(crate) struct WhirAlgebra<'a> {
    pub claimed: &'a [K],
    pub point: &'a [K],
    pub beta: K,
    pub ood0_points: &'a [K; OOD_SAMPLES],
    pub ood0_answers: &'a [K; OOD_SAMPLES],
    pub gamma0: K,
    pub rounds: Vec<WhirAlgebraRound<'a>>,
    pub final_poly: &'a [K],
}

/// One round's record data the aggregate verifier re-reads.
pub(crate) struct WhirAlgebraRound<'a> {
    pub sumcheck: &'a [[K; 3]],
    pub folding_challenges: &'a [K],
    pub ood_points: Option<&'a [K; OOD_SAMPLES]>,
    pub ood_answers: Option<&'a [K; OOD_SAMPLES]>,
    pub y_q: &'a [F],
    pub v_q: &'a [K],
    pub gamma: Option<K>,
}

/// Re-runs the algebraic half of [`WhirPcs::walk`] from the recorded WHIR transcript
/// (STATEMENT.md §API): the per-round claim consistency, the final polynomial check and the
/// final sumcheck claim, all behind the same `groups::on` switches the live walk uses.
pub(crate) fn whir_algebra_from_record(
    profile: &Profile,
    log_n: usize,
    alg: &WhirAlgebra<'_>,
) -> Result<(), PcsError> {
    let rds = rounds(profile, log_n).ok_or(PcsError::Shape)?;
    if alg.rounds.len() != rds.len() {
        return Err(PcsError::Verify("shape"));
    }
    let lfpl = profile.log_final_poly_len;
    if alg.final_poly.len() != 1usize << lfpl {
        return Err(PcsError::Verify("shape"));
    }
    let betas = powers(alg.beta, alg.claimed.len());
    let mut claim: K = alg
        .claimed
        .iter()
        .zip(betas.iter())
        .map(|(y, b)| *y * *b)
        .sum();
    let mut constraints = Constraints {
        items: vec![(K::ONE, alg.point.to_vec())],
    };
    for ((g, z), y) in powers(alg.gamma0, OOD_SAMPLES + 1)
        .iter()
        .skip(1)
        .zip(alg.ood0_points.iter().copied())
        .zip(alg.ood0_answers.iter().copied())
    {
        constraints.push(*g, pow_point(z, log_n));
        claim += *g * y;
    }
    for (i, (rd, ar)) in rds.iter().zip(alg.rounds.iter()).enumerate() {
        if ar.sumcheck.len() != rd.k || ar.folding_challenges.len() != rd.k {
            return Err(PcsError::Verify("sumcheck shape"));
        }
        for (h, r) in ar.sumcheck.iter().zip(ar.folding_challenges.iter()) {
            if crate::groups::on("PCS-WHIR-SUM") && h[0] + h[1] != claim {
                return Err(PcsError::Verify("sumcheck round"));
            }
            claim = eval_round(h, *r);
        }
        constraints.fold(ar.folding_challenges);
        let n_next = rd.n - rd.k;
        let last = i + 1 == rds.len();
        if last {
            if ar.ood_points.is_some() || ar.ood_answers.is_some() || ar.gamma.is_some() {
                return Err(PcsError::Verify("round shape"));
            }
            if ar.y_q.len() != rd.queries || ar.v_q.len() != rd.queries {
                return Err(PcsError::Verify("round shape"));
            }
            for (y, v) in ar.y_q.iter().zip(ar.v_q.iter()) {
                if crate::groups::on("PCS-WHIR-FINAL")
                    && eval_coeffs(alg.final_poly, K::from(*y)) != *v
                {
                    return Err(PcsError::Verify("final poly"));
                }
            }
            if crate::groups::on("PCS-WHIR-SUM") && constraints.apply(alg.final_poly) != claim {
                return Err(PcsError::Verify("sumcheck final"));
            }
        } else {
            let z_ood = ar.ood_points.ok_or(PcsError::Verify("round shape"))?;
            let y_ood = ar.ood_answers.ok_or(PcsError::Verify("round shape"))?;
            let gamma = ar.gamma.ok_or(PcsError::Verify("round shape"))?;
            if ar.y_q.len() != rd.queries || ar.v_q.len() != rd.queries {
                return Err(PcsError::Verify("round shape"));
            }
            let gammas = powers(gamma, rd.queries + OOD_SAMPLES + 1);
            let claims = z_ood.iter().copied().zip(y_ood.iter().copied()).chain(
                ar.y_q
                    .iter()
                    .map(|y| K::from(*y))
                    .zip(ar.v_q.iter().copied()),
            );
            for (g, (pt, v)) in gammas.iter().skip(1).zip(claims) {
                constraints.push(*g, pow_point(pt, n_next));
                claim += *g * v;
            }
        }
    }
    Ok(())
}

/// `w += coef·eq(point, ·)` on the hypercube table.
fn add_eq(w: &mut [K], coef: K, point: &[K]) {
    for (dst, src) in w.iter_mut().zip(eq_table(point).iter()) {
        *dst += coef * *src;
    }
}

/// The `β`-batched `2^k`-coset of one query from the opened input rows (one row per
/// committed round, `cols[r]` columns each).
fn batched_coset(rows: &[&[F]], cols: &[usize], k: usize, betas: &[K]) -> Result<Vec<K>, PcsError> {
    let mut coset = vec![K::ZERO; 1usize << k];
    let mut col_base = 0usize;
    for (row, &c) in rows.iter().zip(cols.iter()) {
        for (slot, dst) in coset.iter_mut().enumerate() {
            for col in 0..c {
                let v = leaf_value(row, c, slot, col).ok_or(PcsError::Verify("leaf"))?;
                let coef = betas.get(col_base + col).copied().unwrap_or(K::ZERO);
                *dst += coef * v;
            }
        }
        col_base += c;
    }
    Ok(coset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{WHIR_B4, WHIR_B16};
    use crate::pcs::basefold::tests::{attempt, roundtrip, roundtrip_at, verify_with};

    #[test]
    fn rounds_halve_the_domain_and_scale_queries_by_rate() {
        let r = rounds(&WHIR_B16, 15).unwrap();
        let got: Vec<(usize, usize, usize, usize)> =
            r.iter().map(|x| (x.n, x.log_l, x.k, x.queries)).collect();
        // log2(1/ρ): 4, 5, 8, 11; the schedule holds 46·4/log2(1/ρ) rounded up.
        assert_eq!(
            got,
            vec![
                (15, 19, 2, 46),
                (13, 18, 4, 37),
                (9, 17, 4, 23),
                (5, 16, 1, 17)
            ]
        );
        let r = rounds(&WHIR_B4, 17).unwrap();
        assert_eq!(r[0].queries, 93);
        assert_eq!(r[1].queries, (93 * 2usize).div_ceil(3));
        assert!(rounds(&WHIR_B16, 4).is_none());
    }

    #[test]
    fn roundtrip_three_rounds_both_profiles() {
        for (profile, seed) in [(WHIR_B16, 1u64), (WHIR_B4, 2)] {
            let _ = roundtrip::<WhirPcs>(profile, 10, seed);
            let _ = roundtrip::<WhirPcs>(profile, 12, seed + 10);
            let _ = roundtrip_at::<WhirPcs>(profile, 11, seed + 20, true);
        }
    }

    /// The last committed layer off by a constant is Merkle-valid; its queries fold to
    /// values the final polynomial does not take, so only the final-polynomial check
    /// refuses.
    #[test]
    fn neg_last_layer_is_refused_by_the_final_check() {
        let (_, res) = with_tamper(Tamper::LastLayer, || {
            attempt::<WhirPcs>(WHIR_B16, 10, 60, true)
        });
        assert!(matches!(res, Err(PcsError::Verify("final poly"))));
    }

    #[test]
    fn kill_final_check_off_passes_last_layer() {
        crate::groups::with_disabled(&["PCS-WHIR-FINAL"], || {
            let (_, res) = with_tamper(Tamper::LastLayer, || {
                attempt::<WhirPcs>(WHIR_B16, 10, 61, true)
            });
            res.expect("verify accepts with PCS-WHIR-FINAL off");
        });
    }

    /// `2·X(X − 1)` added to the last round polynomial keeps every `h(0) + h(1)` check and
    /// moves the final claim, which only the final claim check refuses.
    #[test]
    fn neg_last_round_shift_is_refused_by_the_final_claim_check() {
        let (_, res) = with_tamper(Tamper::LastRound, || {
            attempt::<WhirPcs>(WHIR_B16, 10, 62, true)
        });
        assert!(matches!(res, Err(PcsError::Verify("sumcheck final"))));
    }

    #[test]
    fn kill_final_claim_check_off_passes_last_round_shift() {
        crate::groups::with_disabled(&["PCS-WHIR-SUM"], || {
            let (_, res) = with_tamper(Tamper::LastRound, || {
                attempt::<WhirPcs>(WHIR_B16, 10, 63, true)
            });
            res.expect("verify accepts with PCS-WHIR-SUM off");
        });
    }

    #[test]
    fn neg_tampered_claimed_value_rejected() {
        let (mut rounds, point, proof) = roundtrip::<WhirPcs>(WHIR_B16, 10, 3);
        rounds[1].1[0] += K::ONE;
        assert!(verify_with::<WhirPcs>(WHIR_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_tampered_ood_answer_rejected() {
        let (rounds, point, mut proof) = roundtrip::<WhirPcs>(WHIR_B16, 10, 4);
        proof.ood0[1] += K::ONE;
        assert!(verify_with::<WhirPcs>(WHIR_B16, 10, &rounds, &point, &proof).is_err());
        let (rounds, point, mut proof) = roundtrip::<WhirPcs>(WHIR_B16, 10, 5);
        if let Some(y) = proof.rounds[0].ood.as_mut() {
            y[0] += K::ONE;
        }
        assert!(verify_with::<WhirPcs>(WHIR_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_tampered_round_polynomial_rejected() {
        let (rounds, point, mut proof) = roundtrip::<WhirPcs>(WHIR_B16, 10, 6);
        proof.rounds[1].sumcheck[0][2] += K::ONE;
        assert!(verify_with::<WhirPcs>(WHIR_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_tampered_final_poly_rejected() {
        let (rounds, point, mut proof) = roundtrip::<WhirPcs>(WHIR_B16, 10, 7);
        proof.final_poly[3] += K::ONE;
        assert!(verify_with::<WhirPcs>(WHIR_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_tampered_leaf_rejected() {
        let (rounds, point, mut proof) = roundtrip::<WhirPcs>(WHIR_B16, 10, 8);
        proof.rounds[0].inputs[0].rows[0][0] += F::ONE;
        assert!(verify_with::<WhirPcs>(WHIR_B16, 10, &rounds, &point, &proof).is_err());
        let (rounds, point, mut proof) = roundtrip::<WhirPcs>(WHIR_B16, 10, 9);
        if let Some(l) = proof.rounds[1].leaves.as_mut() {
            l.rows[0][0] += K::ONE;
        }
        assert!(verify_with::<WhirPcs>(WHIR_B16, 10, &rounds, &point, &proof).is_err());
    }

    #[test]
    fn neg_wrong_pow_rejected() {
        let (rounds, point, mut proof) = roundtrip::<WhirPcs>(WHIR_B16, 10, 10);
        proof.rounds[1].query_pow += F::ONE;
        assert!(verify_with::<WhirPcs>(WHIR_B16, 10, &rounds, &point, &proof).is_err());
    }

    /// `WHIR_W6` with cheap grinds, so a test pays milliseconds for every grinding site.
    fn ground() -> Profile {
        Profile {
            query_pow_bits: 4,
            fold_pow_bits: &[3, 2],
            batch_pow_bits: 3,
            ..crate::config::WHIR_W6
        }
    }

    #[test]
    fn neg_wrong_fold_pow_rejected() {
        let p = ground();
        let (rounds, point, proof) = roundtrip::<WhirPcs>(p, 10, 11);
        for (i, j) in [(0usize, 0usize), (0, 3), (1, 0)] {
            let mut bad = proof.clone();
            bad.rounds[i].fold_pow[j] += F::ONE;
            assert!(
                matches!(
                    verify_with::<WhirPcs>(p, 10, &rounds, &point, &bad),
                    Err(PcsError::Verify("pow"))
                ),
                "fold grind {i}.{j}"
            );
        }
        let mut short = proof.clone();
        short.rounds[0].fold_pow.pop();
        assert!(verify_with::<WhirPcs>(p, 10, &rounds, &point, &short).is_err());
    }

    #[test]
    fn neg_wrong_batch_pow_rejected() {
        let p = ground();
        let (rounds, point, proof) = roundtrip::<WhirPcs>(p, 10, 12);
        let mut bad = proof.clone();
        bad.beta_pow += F::ONE;
        assert!(matches!(
            verify_with::<WhirPcs>(p, 10, &rounds, &point, &bad),
            Err(PcsError::Verify("pow"))
        ));
        let mut bad = proof.clone();
        bad.gamma0_pow += F::ONE;
        assert!(matches!(
            verify_with::<WhirPcs>(p, 10, &rounds, &point, &bad),
            Err(PcsError::Verify("pow"))
        ));
        let mut bad = proof.clone();
        if let Some(g) = bad.rounds[0].gamma_pow.as_mut() {
            *g += F::ONE;
        }
        assert!(matches!(
            verify_with::<WhirPcs>(p, 10, &rounds, &point, &bad),
            Err(PcsError::Verify("pow"))
        ));
    }
}
