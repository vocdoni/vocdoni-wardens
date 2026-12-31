//! Shared pieces of the folding backends (Basefold, WHIR) and of Ligero: salted Merkle trees
//! over `F` and `K` matrices through p3's `MerkleTreeHidingMmcs`, the coset-grouped leaf
//! layout, prover- and verifier-side folds, coset evaluation of coefficient vectors and the
//! degree-2 sumcheck round of `Σ_b f(b)·w(b)`.
//!
//! Leaf layout: a codeword of length `|L| = 2^log_l` on the coset `shift·H_L`, in natural
//! order, is committed with leaf `j < M = |L| / 2^k` holding the `2^k` values at
//! `x_{j + m·M}`, `m < 2^k`, entry `m·cols + col`. Those points are the coset
//! `x_j · ⟨ω_k⟩` of the `2^k`-th roots of unity, so a `k`-variable fold of one leaf lands on
//! the single point `x_j^{2^k}`, index `j` of the next domain `shift^{2^k}·H_{M}`.

use p3_blake3::Blake3;
use p3_commit::{ExtensionMmcs, Mmcs as P3Mmcs};
use p3_dft::{Radix2Bowers, TwoAdicSubgroupDft};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::PcsError;
use crate::config::{ChallengeMmcs, Commitment, Mmcs};
use crate::field::{F, K, base_to_k, k_to_base};

/// The coset shift every folding backend uses: p3's standard `F::GENERATOR`, so no
/// evaluation point is a root of unity and `x ≠ 0` everywhere.
pub fn coset_shift() -> F {
    F::GENERATOR
}

pub type BaseTree = <Mmcs as P3Mmcs<F>>::ProverData<RowMajorMatrix<F>>;
pub type ExtTree = <ChallengeMmcs as P3Mmcs<K>>::ProverData<RowMajorMatrix<K>>;
/// Pruned multi-query Merkle proof (salts per query, shared sibling frontier), the same
/// encoding p3's FRI uses, so proof sizes compare the schemes and not the path format.
pub type MultiProof = <Mmcs as P3Mmcs<F>>::MultiProof;

/// All queried leaves of one tree: one row per query plus the pruned proof.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "T: Serialize", deserialize = "T: DeserializeOwned"))]
pub struct LayerOpening<T> {
    pub rows: Vec<Vec<T>>,
    pub proof: MultiProof,
}

/// Salted Merkle trees over `F` and `K` matrices with the crate's hash.
pub struct Trees {
    base: Mmcs,
    ext: ChallengeMmcs,
}

impl Trees {
    pub fn new(seed: [u8; 32]) -> Self {
        let field_hash = SerializingHasher::new(Blake3);
        let compress = CompressionFunctionFromHasher::new(Blake3);
        let base = MerkleTreeHidingMmcs::new(field_hash, compress, 0, StdRng::from_seed(seed));
        let ext = ExtensionMmcs::new(base.clone());
        Self { base, ext }
    }

    /// Commits `columns`, each a natural-order codeword of length `2^log_l`, with the
    /// `2^log_k`-coset leaf layout. Returns the root, the tree and the leaf width.
    pub fn commit_base(
        &self,
        columns: &[&[F]],
        log_l: usize,
        log_k: usize,
    ) -> Result<(Commitment, BaseTree), PcsError> {
        let mat = coset_matrix(columns, log_l, log_k)?;
        Ok(self.base.commit_matrix(mat))
    }

    /// `commit_base` for one `K`-valued codeword.
    pub fn commit_ext(
        &self,
        column: &[K],
        log_l: usize,
        log_k: usize,
    ) -> Result<(Commitment, ExtTree), PcsError> {
        let mat = coset_matrix(&[column], log_l, log_k)?;
        Ok(self.ext.commit_matrix(mat))
    }

    /// Opens the leaves `leaves` (one per query, repeats allowed) of a base tree.
    pub fn open_base(&self, tree: &BaseTree, leaves: &[usize]) -> LayerOpening<F> {
        let (values, proof) = self.base.open_multi_batch(leaves, tree);
        LayerOpening {
            rows: values.into_iter().map(first_matrix).collect(),
            proof,
        }
    }

    pub fn open_ext(&self, tree: &ExtTree, leaves: &[usize]) -> LayerOpening<K> {
        let (values, proof) = self.ext.open_multi_batch(leaves, tree);
        LayerOpening {
            rows: values.into_iter().map(first_matrix).collect(),
            proof,
        }
    }

    /// Checks the opened leaves `leaves` of width `width` in a tree of `height` leaves and
    /// returns the rows, one per query.
    pub fn verify_base<'a>(
        &self,
        commit: &Commitment,
        width: usize,
        height: usize,
        leaves: &[usize],
        opening: &'a LayerOpening<F>,
    ) -> Result<&'a [Vec<F>], PcsError> {
        check_rows(&opening.rows, width, leaves.len())?;
        let dims = [p3_matrix::Dimensions { width, height }];
        let per_query: Vec<Vec<&[F]>> = opening.rows.iter().map(|r| vec![r.as_slice()]).collect();
        self.base
            .verify_multi_batch(commit, &dims, leaves, &per_query, &opening.proof)
            .map_err(|_| PcsError::Verify("merkle"))?;
        Ok(&opening.rows)
    }

    pub fn verify_ext<'a>(
        &self,
        commit: &Commitment,
        width: usize,
        height: usize,
        leaves: &[usize],
        opening: &'a LayerOpening<K>,
    ) -> Result<&'a [Vec<K>], PcsError> {
        check_rows(&opening.rows, width, leaves.len())?;
        let dims = [p3_matrix::Dimensions { width, height }];
        let per_query: Vec<Vec<&[K]>> = opening.rows.iter().map(|r| vec![r.as_slice()]).collect();
        self.ext
            .verify_multi_batch(commit, &dims, leaves, &per_query, &opening.proof)
            .map_err(|_| PcsError::Verify("merkle"))?;
        Ok(&opening.rows)
    }

    /// The committed leaf matrix of a base tree (coset layout), for the prover's reads.
    pub fn base_matrix<'a>(&self, tree: &'a BaseTree) -> Option<&'a RowMajorMatrix<F>> {
        self.base.get_matrices(tree).into_iter().next()
    }
}

fn first_matrix<T>(mut per_matrix: Vec<Vec<T>>) -> Vec<T> {
    if per_matrix.len() == 1 {
        per_matrix.pop().unwrap_or_default()
    } else {
        Vec::new()
    }
}

fn check_rows<T>(rows: &[Vec<T>], width: usize, count: usize) -> Result<(), PcsError> {
    if rows.len() != count || rows.iter().any(|r| r.len() != width) {
        return Err(PcsError::Verify("opened leaf shape"));
    }
    Ok(())
}

/// The coset-grouped leaf matrix of `columns` (module doc): height `M = 2^(log_l − log_k)`,
/// width `cols · 2^log_k`.
fn coset_matrix<T: Copy + Send + Sync + Default>(
    columns: &[&[T]],
    log_l: usize,
    log_k: usize,
) -> Result<RowMajorMatrix<T>, PcsError> {
    let l = 1usize << log_l;
    if log_k > log_l || columns.is_empty() || columns.iter().any(|c| c.len() != l) {
        return Err(PcsError::Shape);
    }
    let m = l >> log_k;
    let cols = columns.len();
    let width = cols << log_k;
    let mut flat = Vec::with_capacity(m * width);
    for j in 0..m {
        for slot in 0..(1usize << log_k) {
            for col in columns {
                flat.push(col.get(j + slot * m).copied().unwrap_or_default());
            }
        }
    }
    Ok(RowMajorMatrix::new(flat, width))
}

/// Reads value `m·cols + col` of a leaf row.
pub fn leaf_value<T: Copy>(row: &[T], cols: usize, slot: usize, col: usize) -> Option<T> {
    row.get(slot * cols + col).copied()
}

/// `shift · g^index` on the coset of size `2^log_l`.
pub fn coset_point(shift: F, log_l: usize, index: usize) -> F {
    shift * F::two_adic_generator(log_l).exp_u64(index as u64)
}

/// Prover-side fold by one variable of a natural-order codeword on `shift·H_L`:
/// `f'(x²) = (f(x) + f(−x))/2 + r·(f(x) − f(−x))/(2x)`, which maps the coefficient vector
/// `c` to `c'[i] = c[2i] + r·c[2i+1]`. Returns the codeword on `shift²·H_{L/2}`.
pub fn fold_codeword(f: &[K], shift: F, log_l: usize, r: K) -> Vec<K> {
    let half = f.len() / 2;
    let g = F::two_adic_generator(log_l);
    let mut x = shift;
    let mut out = Vec::with_capacity(half);
    for (lo, hi) in f.iter().take(half).zip(f.iter().skip(half)) {
        let sum = (*lo + *hi).halve();
        let diff = (*lo - *hi).halve() * x.inverse();
        out.push(sum + r * diff);
        x *= g;
    }
    out
}

/// Verifier-side fold of one leaf's `2^k` values (slot order) at base point `x0`, with the
/// `k` challenges `rs`. Returns the value at `x0^{2^k}`. `None` on a shape mismatch.
pub fn fold_leaf(values: &[K], x0: F, log_l: usize, rs: &[K]) -> Option<K> {
    let k = rs.len();
    if values.len() != 1usize << k || log_l < k {
        return None;
    }
    // ω_k = g^{M}, the primitive 2^k-th root of unity, with M = |L| / 2^k.
    let omega = F::two_adic_generator(k);
    // One field inverse per call: x0, the coset point. ω^{2^k}=1, so ω^{-1}=ω^{2^k−1};
    // ω_s^{-1} tracks by squaring, costing only base-field multiplications per slot.
    let omega_inv = omega.exp_u64((1u64 << k) - 1);
    let mut vals = values.to_vec();
    let mut base = x0;
    let mut base_inv = x0.try_inverse()?;
    let mut omega_s = omega;
    let mut omega_s_inv = omega_inv;
    for &r in rs {
        let half = vals.len() / 2;
        let mut next = Vec::with_capacity(half);
        let mut y = base;
        let mut y_inv = base_inv;
        for m in 0..half {
            let lo = *vals.get(m)?;
            let hi = *vals.get(m + half)?;
            let sum = (lo + hi).halve();
            let diff = (lo - hi).halve() * y_inv;
            next.push(sum + r * diff);
            y *= omega_s;
            y_inv *= omega_s_inv;
        }
        vals = next;
        base = base.square();
        base_inv = base_inv.square();
        omega_s = omega_s.square();
        omega_s_inv = omega_s_inv.square();
    }
    vals.first().copied()
}

/// Fixes the first variable of a hypercube table (low bit first) to `r`:
/// `t'[i] = t[2i] + r·(t[2i+1] − t[2i])`.
pub fn fold_table(t: &[K], r: K) -> Vec<K> {
    t.as_chunks::<2>()
        .0
        .iter()
        .map(|[lo, hi]| *lo + r * (*hi - *lo))
        .collect()
}

/// Fixes the first variable of a coefficient vector (monomial basis, bit 0 ↔ `X_0`) to
/// `r`: `c'[i] = c[2i] + r·c[2i+1]`.
pub fn fold_coeffs(c: &[K], r: K) -> Vec<K> {
    c.as_chunks::<2>()
        .0
        .iter()
        .map(|[lo, hi]| *lo + r * *hi)
        .collect()
}

/// Evaluations on `shift·H_{2^log_l}`, natural order, of the polynomial with base
/// coefficients `c` (zero-padded; `c.len() ≤ 2^log_l`).
pub fn coset_evals_base(c: &[F], log_l: usize, shift: F) -> Vec<F> {
    coset_evals_columns(&[c], log_l, shift)
}

/// [`coset_evals_base`] for `K` coefficients: the DFT is `F`-linear, so the two base
/// components run as two interleaved columns and come back as pairs.
pub fn coset_evals_ext(c: &[K], log_l: usize, shift: F) -> Vec<K> {
    let (a, b): (Vec<F>, Vec<F>) = c.iter().map(|x| k_to_base(*x)).unzip();
    coset_evals_columns(&[&a, &b], log_l, shift)
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[a, b]| base_to_k(*a, *b))
        .collect()
}

/// The kernel of both: `cols` coefficient vectors of one length `≤ 2^log_l`, evaluated on
/// `shift·H_L` and returned point-major (`out[p·cols + j]` is column `j` at point `p`).
///
/// With `N = 2^log_n ≥ len`, `shift·H_L` is the disjoint union of the `B = L/N` cosets
/// `s_b·H_N`, `s_b = shift·g_L^b`, point `m` of coset `b` being point `b + m·B`. Column
/// `(b, j)` of one `N`-row batch holds `c_j[i]·s_b^i`, so its row-major output is the natural order.
fn coset_evals_columns(cols: &[&[F]], log_l: usize, shift: F) -> Vec<F> {
    let l = 1usize << log_l;
    let n_cols = cols.len();
    let len = cols.iter().map(|c| c.len().min(l)).max().unwrap_or(0);
    if len == 0 {
        return vec![F::ZERO; l * n_cols];
    }
    let n = len.next_power_of_two();
    let b = l / n;
    let width = b * n_cols;
    let g_l = F::two_adic_generator(log_l);
    let mut starts: Vec<F> = Vec::with_capacity(b);
    let mut cur = shift;
    for _ in 0..b {
        starts.push(cur);
        cur *= g_l;
    }
    // Row `i` is `c_j[i]·s_b^i` for every `(b, j)`; `pow[b]` walks `s_b^i` down the rows.
    let mut pow = vec![F::ONE; b];
    let mut flat = vec![F::ZERO; n * width];
    for (i, row) in flat.chunks_exact_mut(width).enumerate() {
        for (chunk, p) in row.chunks_exact_mut(n_cols).zip(pow.iter()) {
            for (cell, col) in chunk.iter_mut().zip(cols) {
                *cell = col.get(i).copied().unwrap_or(F::ZERO) * *p;
            }
        }
        for (p, s) in pow.iter_mut().zip(&starts) {
            *p *= *s;
        }
    }
    Radix2Bowers
        .dft_batch(RowMajorMatrix::new(flat, width))
        .values
}

/// `Σ_i c_i·x^i` by Horner.
pub fn eval_coeffs(c: &[K], x: K) -> K {
    c.iter().rev().fold(K::ZERO, |acc, ci| acc * x + *ci)
}

/// Multilinear evaluation of a coefficient vector (monomial basis, bit `j` ↔ `X_j`) at `z`.
pub fn eval_coeffs_multilinear(c: &[K], z: &[K]) -> K {
    let mut cur = c.to_vec();
    for &zj in z {
        cur = fold_coeffs(&cur, zj);
    }
    cur.first().copied().unwrap_or(K::ZERO)
}

/// The degree-2 round polynomial of `Σ_b f(b)·w(b)` at `X ∈ {0, 1, 2}` for the first
/// variable of both tables.
pub fn round_poly(f: &[K], w: &[K]) -> [K; 3] {
    let mut h = [K::ZERO; 3];
    for ([f0, f1], [w0, w1]) in f.as_chunks::<2>().0.iter().zip(w.as_chunks::<2>().0) {
        h[0] += *f0 * *w0;
        h[1] += *f1 * *w1;
        h[2] += (f1.double() - *f0) * (w1.double() - *w0);
    }
    h
}

/// `h(r)` from `h(0), h(1), h(2)` by Lagrange interpolation. The `1/2` factors of `l_0, l_2`
/// are folded into `.halve()`, so no field inverse runs on the hot path.
pub fn eval_round(h: &[K; 3], r: K) -> K {
    let one = K::ONE;
    let two = K::TWO;
    let l0 = ((r - one) * (r - two)).halve();
    let l1 = -(r * (r - two));
    let l2 = (r * (r - one)).halve();
    h[0] * l0 + h[1] * l1 + h[2] * l2
}

/// `Σ_i β^i·cols[i]` over hypercube vectors of equal length.
pub fn batch_columns(cols: &[&[F]], beta: K) -> Vec<K> {
    let n = cols.first().map(|c| c.len()).unwrap_or(0);
    let mut out = vec![K::ZERO; n];
    let mut coef = K::ONE;
    for col in cols {
        for (dst, src) in out.iter_mut().zip(col.iter()) {
            *dst += coef * *src;
        }
        coef *= beta;
    }
    out
}

/// Powers `β^0, …, β^{count−1}`.
pub fn powers(beta: K, count: usize) -> Vec<K> {
    let mut out = Vec::with_capacity(count);
    let mut cur = K::ONE;
    for _ in 0..count {
        out.push(cur);
        cur *= beta;
    }
    out
}

/// `K` as `(a, b)` is the layout `BasedVectorSpace` exposes; kept here so the backends
/// never touch the basis directly.
pub fn k_dims() -> usize {
    <K as BasedVectorSpace<F>>::DIMENSION
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::mle::{evaluate_k_at_k, inv_mobius};

    fn rand_k(rng: &mut StdRng) -> K {
        use rand::RngExt;
        base_to_k(
            F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001),
            F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001),
        )
    }

    #[test]
    fn fold_codeword_matches_folded_coefficients() {
        let mut rng = StdRng::seed_from_u64(1);
        let n = 4usize;
        let log_l = n + 2;
        let c: Vec<K> = (0..1 << n).map(|_| rand_k(&mut rng)).collect();
        let shift = coset_shift();
        let code = coset_evals_ext(&c, log_l, shift);
        let r = rand_k(&mut rng);
        let folded = fold_codeword(&code, shift, log_l, r);
        let c2 = fold_coeffs(&c, r);
        let expect = coset_evals_ext(&c2, log_l - 1, shift.square());
        assert_eq!(folded, expect);
    }

    #[test]
    fn fold_leaf_matches_fold_codeword() {
        let mut rng = StdRng::seed_from_u64(2);
        let n = 5usize;
        let log_l = n + 1;
        let log_k = 3usize;
        let c: Vec<K> = (0..1 << n).map(|_| rand_k(&mut rng)).collect();
        let shift = coset_shift();
        let code = coset_evals_ext(&c, log_l, shift);
        let rs: Vec<K> = (0..log_k).map(|_| rand_k(&mut rng)).collect();
        let mut full = code.clone();
        let mut sh = shift;
        for (s, &r) in rs.iter().enumerate() {
            full = fold_codeword(&full, sh, log_l - s, r);
            sh = sh.square();
        }
        let m = (1usize << log_l) >> log_k;
        for j in 0..m {
            let leaf: Vec<K> = (0..1 << log_k).map(|slot| code[j + slot * m]).collect();
            let x0 = coset_point(shift, log_l, j);
            let got = fold_leaf(&leaf, x0, log_l, &rs).unwrap();
            assert_eq!(got, full[j], "leaf {j}");
        }
    }

    #[test]
    fn coset_matrix_groups_cosets_and_merkle_roundtrips() {
        let trees = Trees::new([3; 32]);
        let log_l = 6;
        let log_k = 2;
        let a: Vec<F> = (0..64).map(F::from_u64).collect();
        let b: Vec<F> = (0..64).map(|i| F::from_u64(1000 + i)).collect();
        let (root, tree) = trees.commit_base(&[&a, &b], log_l, log_k).unwrap();
        let opening = trees.open_base(&tree, &[5, 9, 5]);
        let rows = trees
            .verify_base(&root, 8, 16, &[5, 9, 5], &opening)
            .unwrap();
        for (row, leaf) in rows.iter().zip([5usize, 9, 5]) {
            for slot in 0..4 {
                assert_eq!(leaf_value(row, 2, slot, 0), Some(a[leaf + slot * 16]));
                assert_eq!(leaf_value(row, 2, slot, 1), Some(b[leaf + slot * 16]));
            }
        }
        assert!(
            trees
                .verify_base(&root, 8, 16, &[5, 9, 6], &opening)
                .is_err()
        );
        assert!(trees.verify_base(&root, 8, 16, &[5, 9], &opening).is_err());
    }

    #[test]
    fn fold_leaf_matches_the_per_slot_inverse_oracle() {
        // On each coset size the fold equals the direct per-slot formula with one inverse per
        // slot (the oracle).
        fn fold_leaf_oracle(values: &[K], x0: F, k: usize, rs: &[K]) -> K {
            let omega = F::two_adic_generator(k);
            let mut vals = values.to_vec();
            let mut base = x0;
            for (s, &r) in rs.iter().enumerate() {
                let half = vals.len() / 2;
                let mut next = Vec::with_capacity(half);
                let omega_s = omega.exp_power_of_2(s);
                let mut y = base;
                for m in 0..half {
                    let lo = vals[m];
                    let hi = vals[m + half];
                    let sum = (lo + hi).halve();
                    let diff = (lo - hi).halve() * y.inverse();
                    next.push(sum + r * diff);
                    y *= omega_s;
                }
                vals = next;
                base = base.square();
            }
            vals[0]
        }
        let mut rng = StdRng::seed_from_u64(0xBEEF);
        for k in 1usize..=4 {
            let log_l = k + 2;
            let values: Vec<K> = (0..1usize << k).map(|_| rand_k(&mut rng)).collect();
            let rs: Vec<K> = (0..k).map(|_| rand_k(&mut rng)).collect();
            let shift = coset_shift();
            let x0 = coset_point(shift, log_l, 3);
            let got = fold_leaf(&values, x0, log_l, &rs).unwrap();
            let expect = fold_leaf_oracle(&values, x0, k, &rs);
            assert_eq!(got, expect, "k={k}");
        }
    }

    #[test]
    fn round_poly_and_eval_round_agree_with_direct_sum() {
        let mut rng = StdRng::seed_from_u64(4);
        let f: Vec<K> = (0..8).map(|_| rand_k(&mut rng)).collect();
        let w: Vec<K> = (0..8).map(|_| rand_k(&mut rng)).collect();
        let h = round_poly(&f, &w);
        let total: K = f.iter().zip(w.iter()).map(|(a, b)| *a * *b).sum();
        assert_eq!(h[0] + h[1], total);
        let r = rand_k(&mut rng);
        let f2 = fold_table(&f, r);
        let w2 = fold_table(&w, r);
        let next: K = f2.iter().zip(w2.iter()).map(|(a, b)| *a * *b).sum();
        assert_eq!(eval_round(&h, r), next);
    }

    #[test]
    fn multilinear_coefficient_evaluation_matches_hypercube_form() {
        let mut rng = StdRng::seed_from_u64(5);
        let c: Vec<F> = (0..16).map(|i| F::from_u64(i * 7 + 1)).collect();
        let ck: Vec<K> = c.iter().copied().map(K::from).collect();
        let v = inv_mobius(&c);
        let vk: Vec<K> = v.iter().copied().map(K::from).collect();
        let z: Vec<K> = (0..4).map(|_| rand_k(&mut rng)).collect();
        assert_eq!(eval_coeffs_multilinear(&ck, &z), evaluate_k_at_k(&vk, &z));
        assert_eq!(k_dims(), 2);
    }

    /// Horner at every coset point, the oracle of `coset_evals_*` (natural order, zero-padded).
    fn naive_coset_evals(c: &[K], log_l: usize, shift: F) -> Vec<K> {
        let g = F::two_adic_generator(log_l);
        let mut x = shift;
        let mut out = Vec::with_capacity(1 << log_l);
        for _ in 0..(1usize << log_l) {
            let mut acc = K::ZERO;
            for &ci in c.iter().rev() {
                acc = acc * K::from(x) + ci;
            }
            out.push(acc);
            x *= g;
        }
        out
    }

    #[test]
    fn coset_evals_match_horner_on_every_point() {
        // Power-of-two and odd coefficient counts (Ligero rows are `ℓ + t` long), the
        // no-blowup case `N = L`, a one-coefficient constant, the `W6` blowup `B = 64` and the
        // largest `W5` re-encode `B = 512`; `sq` is the squared shift the WHIR re-encodes pass.
        let mut rng = StdRng::seed_from_u64(0x0D47);
        for &(len, log_l, sq) in &[
            (16usize, 4usize, false),
            (16, 6, false),
            (13, 6, true),
            (37, 8, false),
            (1, 3, true),
            (32, 9, false),
            (64, 12, true),
            (8, 12, false),
        ] {
            let shift = if sq {
                coset_shift().square()
            } else {
                coset_shift()
            };
            let ck: Vec<K> = (0..len).map(|_| rand_k(&mut rng)).collect();
            let want = naive_coset_evals(&ck, log_l, shift);
            assert_eq!(
                coset_evals_ext(&ck, log_l, shift),
                want,
                "ext len={len} log_l={log_l}"
            );
            let cf: Vec<F> = ck.iter().map(|x| k_to_base(*x).0).collect();
            let want_f: Vec<F> = naive_coset_evals(
                &cf.iter().map(|&a| K::from(a)).collect::<Vec<_>>(),
                log_l,
                shift,
            )
            .into_iter()
            .map(|v| k_to_base(v).0)
            .collect();
            assert_eq!(
                coset_evals_base(&cf, log_l, shift),
                want_f,
                "base len={len} log_l={log_l}"
            );
        }
    }

    #[test]
    fn coset_evals_match_p3_reference_dft() {
        // The former implementation: one full-size p3 DFT of the zero-padded coefficients.
        use p3_dft::Radix2DitParallel;
        let mut rng = StdRng::seed_from_u64(0x0D48);
        let (log_n, log_l) = (10usize, 14usize);
        let shift = coset_shift();
        let c: Vec<F> = (0..1usize << log_n)
            .map(|_| k_to_base(rand_k(&mut rng)).0)
            .collect();
        let mut padded = c.clone();
        padded.resize(1 << log_l, F::ZERO);
        let dft: Radix2DitParallel<F> = Radix2DitParallel::default();
        assert_eq!(
            coset_evals_base(&c, log_l, shift),
            dft.coset_dft(padded, shift)
        );
    }
}
