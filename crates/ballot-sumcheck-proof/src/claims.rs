//! U-LIN claims on the committed witness `w` for the three ballot zero-checks (STATEMENT.md
//! "Linear claims and U-LIN"). Each check contributes: one `Point` (BlockEval-style) claim
//! per column binding its `final_evals` entry to the block MLE at `σ_ZC` extended with the
//! block's prefix bits, and two `Sparse` claims on the `G` block for `g(σ)` and the mask sum
//! `G_S`. The ballot functionals (BAL-COST, BAL-MIN, BAL-MAX) and the DIF copies are
//! `Sparse` claims whose public values close the mode constraints.

use p3_field::PrimeCharacteristicRing;

use crate::ballot::{MaskWidths, ZC_T_S, ZcFShape, mask_widths};
use crate::field::{F, K, base_to_k};
use crate::layout::{Block, Layout};
use crate::mle::{block_prefix_mle_at, prefix_mle_at};
use wardens_ballot::mode::BallotMode;

/// One linear claim on `w`. `Point` uses `eq(z, ·)` (sum = 1); `Sparse` is a weighted index
/// list whose `evaluate_at(z_star)` and sum are O(n · nnz).
#[derive(Clone, Debug)]
pub enum WClaim {
    Point { z: Vec<K>, value: K },
    Sparse { entries: Vec<(usize, K)>, value: K },
}

impl WClaim {
    pub fn value(&self) -> K {
        match self {
            WClaim::Point { value, .. } | WClaim::Sparse { value, .. } => *value,
        }
    }
    pub fn sum(&self) -> K {
        match self {
            WClaim::Point { .. } => K::ONE,
            WClaim::Sparse { entries, .. } => entries.iter().map(|(_, c)| *c).sum(),
        }
    }
    /// `Ã(z_star)`: for `Point` this is `eq(z, z_star)`, for `Sparse` it is
    /// `Σ coeff · eq(idx, z_star)` with `eq(idx, z) = Π_k (z_k if bit_k(idx) else 1 − z_k)`.
    pub fn evaluate_at(&self, z_star: &[K]) -> K {
        match self {
            WClaim::Point { z, .. } => eq_point(z, z_star),
            WClaim::Sparse { entries, .. } => entries
                .iter()
                .map(|(idx, c)| *c * eq_index(*idx, z_star))
                .sum(),
        }
    }
    /// `A(x)` tabulated over `{0,1}^n` (used by the prover to build `W_w`). O(2^n) for
    /// `Point`, O(nnz) for `Sparse`.
    pub fn tabulate(&self, log_n: usize) -> Vec<K> {
        let n = 1usize << log_n;
        match self {
            WClaim::Point { z, .. } => {
                let mut tab = crate::mle::eq_table(z);
                if tab.len() < n {
                    tab.resize(n, K::ZERO);
                } else {
                    tab.truncate(n);
                }
                tab
            }
            WClaim::Sparse { entries, .. } => {
                let mut v = vec![K::ZERO; n];
                for (idx, c) in entries {
                    if let Some(cell) = v.get_mut(*idx) {
                        *cell += *c;
                    }
                }
                v
            }
        }
    }
}

/// `eq(z, u) = Π_i (z_i u_i + (1−z_i)(1−u_i))`.
pub fn eq_point(z: &[K], u: &[K]) -> K {
    if z.len() != u.len() {
        return K::ZERO;
    }
    let mut acc = K::ONE;
    for (zi, ui) in z.iter().zip(u.iter()) {
        acc *= *zi * *ui + (K::ONE - *zi) * (K::ONE - *ui);
    }
    acc
}

/// `eq(idx, z) = Π_k (z_k if bit_k(idx) else 1 − z_k)`.
pub fn eq_index(idx: usize, z: &[K]) -> K {
    let mut acc = K::ONE;
    for (k, zk) in z.iter().enumerate() {
        let bit = (idx >> k) & 1;
        acc *= if bit == 1 { *zk } else { K::ONE - *zk };
    }
    acc
}

/// `eq(z, ·)` table over `x ∈ {0,1}^{log_n}`, low-bit-first; `z.len() ≤ log_n`. Extra high
/// bits (when `z.len() < log_n`) are left free and get `K::ONE` by default.
pub fn eq_table_up_to(z: &[K], log_n: usize) -> Vec<K> {
    let _ = log_n;
    // Build the base-eq table over `z.len()` bits, then repeat it to fill `2^log_n`.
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
    let full = 1usize << log_n;
    if tab.len() < full {
        let base = tab.clone();
        while tab.len() < full {
            tab.extend_from_slice(&base);
        }
    }
    tab.truncate(full);
    tab
}

/// Concatenate `sigma` (block-local bits) with `block.offset / block.len` bits (K::ZERO /
/// K::ONE), low-bit-first, to produce the `log_n`-length `z` of a `BlockEval`-style claim.
pub fn full_point_z(sigma: &[K], block: Block, log_n: usize) -> Vec<K> {
    let log_block = block.len.trailing_zeros() as usize;
    let mut z = Vec::with_capacity(log_n);
    for i in 0..log_block {
        z.push(sigma.get(i).copied().unwrap_or(K::ZERO));
    }
    let prefix = if log_block < usize::BITS as usize {
        block.offset >> log_block
    } else {
        0
    };
    for i in 0..log_n.saturating_sub(log_block) {
        let bit = (prefix >> i) & 1;
        z.push(if bit == 1 { K::ONE } else { K::ZERO });
    }
    z
}

/// `u` of `K = F + u·F`: the second basis element.
pub fn k_unit() -> K {
    base_to_k(F::ZERO, F::ONE)
}

/// Sparse entries implementing `g(σ) = c_0 + Σ_i Σ_k c_{i,k}·σ_i^k` on the base entries of
/// the `G` block. Each K-valued mask coefficient `c = a + u·b` occupies two base cells
/// (STATEMENT.md "Zero knowledge").
pub fn g_sigma_entries(
    sigma: &[K],
    d: usize,
    g_off: usize,
    g_half: usize,
    base_k: usize,
) -> Vec<(usize, K)> {
    let mut e = Vec::with_capacity(2 * (1 + sigma.len() * d));
    e.push((g_off + base_k, K::ONE));
    e.push((g_off + g_half + base_k, k_unit()));
    for (i, si) in sigma.iter().enumerate() {
        let mut sk = *si;
        for k in 0..d {
            let k_idx = base_k + 1 + i * d + k;
            e.push((g_off + k_idx, sk));
            e.push((g_off + g_half + k_idx, k_unit() * sk));
            sk *= *si;
        }
    }
    e
}

/// Sparse entries implementing `G_S = 2^s·c_0 + 2^{s-1}·Σ_{i,k} c_{i,k}` on the base entries
/// of the `G` block (STATEMENT.md "Zero knowledge"). `s = 0` collapses to
/// `K::ZERO` with the convention from `libra_mask_sum`.
pub fn g_sum_entries(
    s: usize,
    d: usize,
    g_off: usize,
    g_half: usize,
    base_k: usize,
) -> Vec<(usize, K)> {
    let two_s = K::from_u64(1u64 << s);
    let two_sm1 = K::from_u64(1u64 << s.saturating_sub(1));
    let mut e = Vec::with_capacity(2 * (1 + s * d));
    e.push((g_off + base_k, two_s));
    e.push((g_off + g_half + base_k, k_unit() * two_s));
    for i in 0..s {
        for k in 0..d {
            let k_idx = base_k + 1 + i * d + k;
            e.push((g_off + k_idx, two_sm1));
            e.push((g_off + g_half + k_idx, k_unit() * two_sm1));
        }
    }
    e
}

/// Base offsets of the three ballot ZC masks inside the G block's K-index space.
pub fn mask_k_offsets(layout: &Layout, mode: &BallotMode) -> (usize, usize, usize) {
    let w = widths_for(layout, mode);
    (w.f_off, w.p_off, w.s_off)
}

/// Full `MaskWidths` for all five ZCs, keyed off `layout.n`'s `l_w`.
pub fn widths_for(layout: &Layout, mode: &BallotMode) -> MaskWidths {
    let fb = layout.v.len.trailing_zeros() as usize;
    let sb = layout.s.len.trailing_zeros() as usize;
    let pb = layout
        .dif
        .map(|b| b.len.trailing_zeros() as usize)
        .unwrap_or(0);
    let l_w = layout.n.trailing_zeros() as usize;
    mask_widths(mode, fb, pb, sb, l_w)
}

/// Per-ZC data the prover captured in the sumcheck round. `columns` are the live column
/// `Block`s in the documented order of the closure (STATEMENT.md "Checks" §ZC-F), used to
/// build the `BlockEval` claims on `w`. `g_at_sigma` is the Libra mask value at `σ` (the
/// Sparse claim value on the `G` block).
pub struct ZcRecord {
    pub sigma: Vec<K>,
    pub final_evals: Vec<K>,
    pub mask_sum: K,
    pub g_at_sigma: K,
    pub columns: Vec<Block>,
    pub mask_base_k: usize,
    pub mask_s: usize,
}

/// One linear claim on the `h` column (STATEMENT.md "Checks" §Lookup).
#[derive(Clone, Debug)]
pub enum HClaim {
    /// `Ã(u) = eq(z, u)`; sum = 1.
    Point { z: Vec<K>, value: K },
    /// Coefficient-weighted sum of block prefixes; MLE and sum are additive over `parts`.
    MultiPrefix { parts: Vec<PrefixPart>, value: K },
}

/// One aligned block prefix on the N hypercube: value `coeff` on the first `len` entries of
/// an aligned block starting at `block_offset` of size `2^log_len`, zero elsewhere.
#[derive(Clone, Debug)]
pub struct PrefixPart {
    pub block_offset: usize,
    pub log_len: usize,
    pub len: usize,
    pub coeff: K,
}

impl HClaim {
    pub fn value(&self) -> K {
        match self {
            HClaim::Point { value, .. } | HClaim::MultiPrefix { value, .. } => *value,
        }
    }
    pub fn sum(&self) -> K {
        match self {
            HClaim::Point { .. } => K::ONE,
            HClaim::MultiPrefix { parts, .. } => {
                let mut acc = K::ZERO;
                for p in parts {
                    acc += p.coeff * K::from_u64(p.len as u64);
                }
                acc
            }
        }
    }
    pub fn evaluate_at(&self, z_star: &[K]) -> K {
        match self {
            HClaim::Point { z, .. } => eq_point(z, z_star),
            HClaim::MultiPrefix { parts, .. } => {
                let mut acc = K::ZERO;
                for p in parts {
                    acc += p.coeff * block_prefix_mle_at(z_star, p.block_offset, p.log_len, p.len);
                }
                acc
            }
        }
    }
    /// Tabulate `A(x)` over `{0,1}^{log_n}` for the prover's `W_h` batching.
    pub fn tabulate(&self, log_n: usize) -> Vec<K> {
        let n = 1usize << log_n;
        match self {
            HClaim::Point { z, .. } => {
                let mut tab = crate::mle::eq_table(z);
                if tab.len() < n {
                    tab.resize(n, K::ZERO);
                } else {
                    tab.truncate(n);
                }
                tab
            }
            HClaim::MultiPrefix { parts, .. } => {
                let mut v = vec![K::ZERO; n];
                for p in parts {
                    for i in 0..p.len.min(1usize << p.log_len) {
                        if let Some(cell) = v.get_mut(p.block_offset + i) {
                            *cell += p.coeff;
                        }
                    }
                }
                v
            }
        }
    }
}

/// Keep `prefix_mle_at` reachable in case a caller wants a non-block prefix.
#[doc(hidden)]
pub fn _prefix_mle_sanity(z: &[K], len: usize) -> K {
    prefix_mle_at(z, len)
}

/// Build the ordered lists of U-LIN claims on `w` and on `h` (STATEMENT.md "Checks").
/// `σ` with `bit` appended as the top variable: the half of the `h` column (`0` the base
/// parts, `1` the `u` parts) at group point `σ`.
pub fn h_half_point(sigma: &[K], bit: K) -> Vec<K> {
    let mut z = sigma.to_vec();
    z.push(bit);
    z
}

/// `bit` prepended to `σ` as the low variable: the even (`0`) or odd (`1`) row of each pair
/// at group point `σ`.
pub fn pair_point(bit: K, sigma: &[K]) -> Vec<K> {
    let mut z = Vec::with_capacity(sigma.len() + 1);
    z.push(bit);
    z.extend_from_slice(sigma);
    z
}

/// The `h` list: the base and `u` halves of `h` at the ZC-G, ZC-T and SC-SUM points, and the
/// HT sum `Σ_v ht_v = S` as one MultiPrefix over both halves (STATEMENT.md "Checks" §SC-SUM).
pub fn build_h_claims(
    layout: &Layout,
    zc_g: &ZcRecord,
    zc_t: &ZcRecord,
    sc_sum: &ZcRecord,
    lookup_sum: K,
) -> Vec<HClaim> {
    let log_n = layout.n.trailing_zeros() as usize;
    let half = layout.n / 2;
    let u = k_unit();
    let mut out = Vec::new();
    for rec in [zc_g, sc_sum] {
        for (bit, idx) in [(K::ZERO, 0usize), (K::ONE, 1)] {
            out.push(HClaim::Point {
                z: h_half_point(&rec.sigma, bit),
                value: rec.final_evals.get(idx).copied().unwrap_or(K::ZERO),
            });
        }
    }
    // ZC-T: the HT block of `h` is the group-space block `layout.ht`.
    for (bit, idx) in [(K::ZERO, 0usize), (K::ONE, 1)] {
        let z = h_half_point(&full_point_z(&zc_t.sigma, layout.ht, log_n - 1), bit);
        out.push(HClaim::Point {
            z,
            value: zc_t.final_evals.get(idx).copied().unwrap_or(K::ZERO),
        });
    }
    let ht_log_len = layout.ht.len.trailing_zeros() as usize;
    out.push(HClaim::MultiPrefix {
        parts: vec![
            PrefixPart {
                block_offset: layout.ht.offset,
                log_len: ht_log_len,
                len: layout.ht.live,
                coeff: K::ONE,
            },
            PrefixPart {
                block_offset: half + layout.ht.offset,
                log_len: ht_log_len,
                len: layout.ht.live,
                coeff: u,
            },
        ],
        value: lookup_sum,
    });
    out
}

/// Build the full ordered list of U-LIN claims on `w`. ZC-F / ZC-P / ZC-S contribute block
/// evals plus the `g(σ)` and `G_S` sparse claims; BAL-COST, BAL-MIN, BAL-MAX and the DIF
/// copies carry the ballot functionals (STATEMENT.md "Checks").
#[allow(clippy::too_many_arguments)]
pub fn build_claims(
    layout: &Layout,
    mode: &BallotMode,
    weight: u64,
    zc_f: &ZcRecord,
    zc_p: Option<&ZcRecord>,
    zc_s: &ZcRecord,
    zc_g: &ZcRecord,
    zc_t: &ZcRecord,
    sc_sum: &ZcRecord,
) -> Vec<WClaim> {
    let log_n = layout.n.trailing_zeros() as usize;
    let g_off = layout.g.offset;
    let g_half = layout.g.len / 2;
    let d = crate::ballot::BALLOT_ZC_DEGREE;
    let mut out = Vec::new();
    // Column BlockEvals per ZC.
    for (rec, is_zc_f) in [(zc_f, true), (zc_s, false)].into_iter() {
        for (j, block) in rec.columns.iter().enumerate() {
            let z = full_point_z(&rec.sigma, *block, log_n);
            let value = rec.final_evals.get(j).copied().unwrap_or(K::ZERO);
            out.push(WClaim::Point { z, value });
        }
        let _ = is_zc_f;
    }
    if let Some(rec) = zc_p {
        for (j, block) in rec.columns.iter().enumerate() {
            let z = full_point_z(&rec.sigma, *block, log_n);
            let value = rec.final_evals.get(j).copied().unwrap_or(K::ZERO);
            out.push(WClaim::Point { z, value });
        }
    }
    // g(σ) and G_S Sparse claims on the G block, in order ZC-F, (ZC-P), ZC-S.
    let (f_base_k, p_base_k, s_base_k) = mask_k_offsets(layout, mode);
    out.push(WClaim::Sparse {
        entries: g_sigma_entries(&zc_f.sigma, d, g_off, g_half, f_base_k),
        value: zc_f.g_at_sigma,
    });
    out.push(WClaim::Sparse {
        entries: g_sum_entries(zc_f.mask_s, d, g_off, g_half, f_base_k),
        value: zc_f.mask_sum,
    });
    if let Some(rec) = zc_p {
        out.push(WClaim::Sparse {
            entries: g_sigma_entries(&rec.sigma, d, g_off, g_half, p_base_k),
            value: rec.g_at_sigma,
        });
        out.push(WClaim::Sparse {
            entries: g_sum_entries(rec.mask_s, d, g_off, g_half, p_base_k),
            value: rec.mask_sum,
        });
    }
    out.push(WClaim::Sparse {
        entries: g_sigma_entries(&zc_s.sigma, d, g_off, g_half, s_base_k),
        value: zc_s.g_at_sigma,
    });
    out.push(WClaim::Sparse {
        entries: g_sum_entries(zc_s.mask_s, d, g_off, g_half, s_base_k),
        value: zc_s.mask_sum,
    });
    // ZC-G and SC-SUM: the even and odd rows of each pair at σ (columns 2 and 3), plus
    // g(σ) and G_S Sparse claims on the G block.
    let widths = widths_for(layout, mode);
    for (rec, base_k) in [(zc_g, widths.l_off), (sc_sum, widths.sum_off)] {
        for (bit, idx) in [(K::ZERO, 2usize), (K::ONE, 3)] {
            out.push(WClaim::Point {
                z: pair_point(bit, &rec.sigma),
                value: rec.final_evals.get(idx).copied().unwrap_or(K::ZERO),
            });
        }
        out.push(WClaim::Sparse {
            entries: g_sigma_entries(&rec.sigma, d, g_off, g_half, base_k),
            value: rec.g_at_sigma,
        });
        out.push(WClaim::Sparse {
            entries: g_sum_entries(rec.mask_s, d, g_off, g_half, base_k),
            value: rec.mask_sum,
        });
    }
    // ZC-T: the MU column at (σ_T, prefix(MU)) (column 2), plus g(σ) and G_S.
    out.push(WClaim::Point {
        z: full_point_z(&zc_t.sigma, layout.mu, log_n),
        value: zc_t.final_evals.get(2).copied().unwrap_or(K::ZERO),
    });
    out.push(WClaim::Sparse {
        entries: g_sigma_entries(&zc_t.sigma, d, g_off, g_half, widths.t_off),
        value: zc_t.g_at_sigma,
    });
    out.push(WClaim::Sparse {
        entries: g_sum_entries(ZC_T_S, d, g_off, g_half, widths.t_off),
        value: zc_t.mask_sum,
    });
    // BAL-COST: cost = Σ v_j (e = 1) / Σ p2_j (e = 2) / Σ p3_j (e = 3).
    let cost_block = if mode.cost_exponent >= 3 {
        layout.p3
    } else if mode.cost_exponent >= 2 {
        layout.p2
    } else {
        Some(layout.v)
    };
    if let Some(block) = cost_block {
        let mut e: Vec<(usize, K)> = vec![(layout.s.offset, K::ONE)];
        for j in 0..layout.n_fields {
            e.push((block.offset + j, -K::ONE));
        }
        out.push(WClaim::Sparse {
            entries: e,
            value: K::ZERO,
        });
    }
    // BAL-MIN: cost − Σ 2^c clo_c = min_sum.
    {
        let mut e = vec![(layout.s.offset, K::ONE)];
        for c in 0..layout.cost_bits {
            e.push((layout.s.offset + 1 + c, -K::from_u64(1u64 << c)));
        }
        out.push(WClaim::Sparse {
            entries: e,
            value: K::from_u64(mode.min_value_sum),
        });
    }
    // BAL-MAX: cost + Σ 2^c chi_c = limit.
    {
        let mut e = vec![(layout.s.offset, K::ONE)];
        for c in 0..layout.cost_bits {
            e.push((
                layout.s.offset + 1 + layout.cost_bits + c,
                K::from_u64(1u64 << c),
            ));
        }
        let limit = if mode.cost_from_weight {
            weight
        } else {
            mode.max_value_sum
        };
        out.push(WClaim::Sparse {
            entries: e,
            value: K::from_u64(limit),
        });
    }
    // DIF copies: dif_{ab} − v_a + v_b = 0, only when `unique`.
    if let Some(dif) = layout.dif {
        let mut idx = 0usize;
        for a in 0..layout.n_fields {
            for b in (a + 1)..layout.n_fields {
                out.push(WClaim::Sparse {
                    entries: vec![
                        (dif.offset + idx, K::ONE),
                        (layout.v.offset + a, -K::ONE),
                        (layout.v.offset + b, K::ONE),
                    ],
                    value: K::ZERO,
                });
                idx += 1;
            }
        }
    }
    out
}

/// Live-row `Block` list of the ZC-F closure's columns in documented order (STATEMENT.md
/// "Checks" §ZC-F): `[V, VLO_c, VHI_c, P2?, P3?]`. Used both to extract column tables for
/// the prover and to build the `BlockEval` points for U-LIN.
pub fn zc_f_column_blocks(layout: &Layout, mode: &BallotMode) -> Vec<Block> {
    let _shape = ZcFShape::new(mode);
    let mut cols = vec![layout.v];
    for b in &layout.vlo {
        cols.push(*b);
    }
    for b in &layout.vhi {
        cols.push(*b);
    }
    if let Some(b) = layout.p2 {
        cols.push(b);
    }
    if let Some(b) = layout.p3 {
        cols.push(b);
    }
    cols
}

pub fn zc_p_column_blocks(layout: &Layout) -> Option<Vec<Block>> {
    Some(vec![layout.dif?, layout.inv?])
}

pub fn zc_s_column_blocks(layout: &Layout) -> Vec<Block> {
    vec![layout.s]
}

/// Full-domain "block" placeholder: offset 0, length N (STATEMENT.md "Checks"), so
/// `full_point_z` degenerates to `sigma` with no prefix bits.
pub fn full_n_block(layout: &Layout) -> Block {
    Block {
        offset: 0,
        live: layout.n,
        len: layout.n,
    }
}

/// ZC-T's `w` column: the MU block. The `h` halves and the public table `T` are not
/// blocks of `w`.
pub fn zc_t_column_blocks(layout: &Layout) -> Vec<Block> {
    vec![layout.mu]
}
