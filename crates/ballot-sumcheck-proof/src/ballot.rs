//! Ballot blocks of the witness vector and ZC-F/ZC-P/ZC-S constraint closures
//! (STATEMENT.md "Witness vector" and "Checks"). Raw column semantics mirror
//! `wardens_circuit::tables::ballot::ballot_trace` (STATEMENT.md "Checks").
//!
//! ZC-F column order is `[v, vlo_0..vlo_{lo_bits-1}, vhi_0..vhi_{hi_bits-1}, p2?, p3?]`
//! and row order is: the range row(s) first, then `p2 − v·v` and `p3 − p2·v` where
//! present. For generic `d ≥ 2` the range rows are the bit-booleanity rows for `vlo`
//! then `vhi`, then `v − min − Σ 2^c vlo_c`, then (if `vhi` is present) `max − v −
//! Σ 2^c vhi_c`. For `d = 1` the single row is `(v − min)(v − min − 1)`, for `d = 0`
//! it is `v − min`; both drop every bit row. ZC-P is `dif·inv − 1` and ZC-S is
//! `s·(s − 1)`.

use p3_field::{Field, PrimeCharacteristicRing};
use rand::RngExt;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;

use crate::field::{F, K, base_to_k, k_to_base};
use crate::layout::Layout;
use crate::zerocheck::Mask;

/// Why the ballot fill failed. Shape only; tampered values do not fail, they just produce
/// column cells that break the zero-checks (STATEMENT.md "Tests").
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BallotFillError {
    #[error("vote count does not match num_fields")]
    VoteCount,
}

/// Libra masks of the five zero-checks (STATEMENT.md "Zero knowledge"). ZC-P is
/// present only when `unique_values` holds; ZC-G and SC-SUM run over `log N − 1` group
/// variables, ZC-T over 9
/// (the lookup table width).
#[derive(Clone, Debug, Default)]
pub struct BallotMasks {
    pub zc_f: Mask,
    pub zc_p: Option<Mask>,
    pub zc_s: Mask,
    /// ZC-G over the `log N − 1` group variables.
    pub zc_g: Mask,
    pub zc_t: Mask,
    /// SC-SUM over the `log N − 1` group variables.
    pub sc_sum: Mask,
}

/// Which range-row shape ZC-F uses for the policy (STATEMENT.md "Checks" §ZC-F).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeShape {
    /// `v − min` on one row.
    Zero,
    /// `(v − min)(v − min − 1)` on one row.
    One,
    /// Bit booleanity for `vlo`, (optionally) `vhi`, the lower sum row, and (when
    /// `vhi` is present) the upper sum row.
    Generic { vhi_present: bool },
}

/// Shape of the ZC-F closure for one policy: enough to run the closure and to extract
/// the live columns from the witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZcFShape {
    pub lo_bits: usize,
    pub hi_bits: usize,
    pub has_p2: bool,
    pub has_p3: bool,
    pub range: RangeShape,
}

impl ZcFShape {
    /// Derives the shape from the mode.
    pub fn new(mode: &BallotMode) -> Self {
        let d = mode.max_value.saturating_sub(mode.min_value);
        let (lo_bits, hi_bits) = crate::layout::value_bits(mode);
        let range = match d {
            0 => RangeShape::Zero,
            1 => RangeShape::One,
            _ => RangeShape::Generic {
                vhi_present: hi_bits > 0,
            },
        };
        Self {
            lo_bits,
            hi_bits,
            has_p2: mode.cost_exponent >= 2,
            has_p3: mode.cost_exponent == 3,
            range,
        }
    }

    /// Column count: `v` plus every bit and power column that the mode brings.
    pub fn num_cols(&self) -> usize {
        1 + self.lo_bits + self.hi_bits + usize::from(self.has_p2) + usize::from(self.has_p3)
    }

    /// How many batched constraints the closure returns for this shape.
    pub fn num_constraints(&self) -> usize {
        let range_rows = match self.range {
            RangeShape::Zero | RangeShape::One => 1,
            RangeShape::Generic { vhi_present } => {
                self.lo_bits + self.hi_bits + 1 + usize::from(vhi_present)
            }
        };
        range_rows + usize::from(self.has_p2) + usize::from(self.has_p3)
    }
}

/// ZC-F constraint closure. `cols` is a row in the order `ZcFShape` documents. Every
/// entry of the returned vector is zero on a well-formed row (STATEMENT.md "Checks").
pub fn zc_f_closure(mode: &BallotMode) -> impl Fn(&[K]) -> Vec<K> + Clone {
    let shape = ZcFShape::new(mode);
    let min = K::from_u64(mode.min_value);
    let max = K::from_u64(mode.max_value);
    move |cols| {
        let mut out = Vec::with_capacity(shape.num_constraints());
        let v = cols.first().copied().unwrap_or(K::ZERO);
        let vlo_off = 1usize;
        let vhi_off = vlo_off + shape.lo_bits;
        let p2_off = vhi_off + shape.hi_bits;
        let p3_off = p2_off + usize::from(shape.has_p2);
        // Range rows.
        match shape.range {
            RangeShape::Zero => out.push(v - min),
            RangeShape::One => {
                let d1 = v - min;
                out.push(d1 * (d1 - K::ONE));
            }
            RangeShape::Generic { vhi_present } => {
                // vlo booleanity.
                for c in 0..shape.lo_bits {
                    let b = cols.get(vlo_off + c).copied().unwrap_or(K::ZERO);
                    out.push(b * (b - K::ONE));
                }
                // vhi booleanity.
                for c in 0..shape.hi_bits {
                    let b = cols.get(vhi_off + c).copied().unwrap_or(K::ZERO);
                    out.push(b * (b - K::ONE));
                }
                // Lower sum row: v - min - Σ 2^c vlo_c.
                let mut sum_lo = K::ZERO;
                for c in 0..shape.lo_bits {
                    let b = cols.get(vlo_off + c).copied().unwrap_or(K::ZERO);
                    sum_lo += K::from_u64(1u64 << c) * b;
                }
                out.push(v - min - sum_lo);
                // Upper sum row when vhi is present: max - v - Σ 2^c vhi_c.
                if vhi_present {
                    let mut sum_hi = K::ZERO;
                    for c in 0..shape.hi_bits {
                        let b = cols.get(vhi_off + c).copied().unwrap_or(K::ZERO);
                        sum_hi += K::from_u64(1u64 << c) * b;
                    }
                    out.push(max - v - sum_hi);
                }
            }
        }
        // p2 = v*v row.
        if shape.has_p2 {
            let p2 = cols.get(p2_off).copied().unwrap_or(K::ZERO);
            out.push(p2 - v * v);
        }
        // p3 = p2 * v row.
        if shape.has_p3 {
            let p2 = cols.get(p2_off).copied().unwrap_or(K::ZERO);
            let p3 = cols.get(p3_off).copied().unwrap_or(K::ZERO);
            out.push(p3 - p2 * v);
        }
        out
    }
}

/// ZC-P constraint closure: `dif·inv − 1`. Two columns in the order `[dif, inv]`.
pub fn zc_p_closure() -> impl Fn(&[K]) -> Vec<K> + Clone {
    |cols| {
        let d = cols.first().copied().unwrap_or(K::ZERO);
        let i = cols.get(1).copied().unwrap_or(K::ZERO);
        vec![d * i - K::ONE]
    }
}

/// ZC-S constraint closure: `s·(s − 1)`. One column.
pub fn zc_s_closure() -> impl Fn(&[K]) -> Vec<K> + Clone {
    |cols| {
        let s = cols.first().copied().unwrap_or(K::ZERO);
        vec![s * (s - K::ONE)]
    }
}

/// Sumcheck degree of every ballot zero-check: constraint degree 2 times the linear
/// `eq` and `act` terms (STATEMENT.md "Checks").
pub const BALLOT_ZC_DEGREE: usize = 4;

/// Round-polynomial degree of ZC-G: `eq` and `act` add one each to the degree-3 pair
/// constraint `(h_lo + u·h_hi)·(α − w_even)·(α − w_odd) − 1` (STATEMENT.md "Checks" §ZC-G).
pub const ZC_G_DEGREE: usize = BALLOT_ZC_DEGREE + 1;

/// `act` table over `{0,1}^fb` for ZC-F: ones on the first `n_fields` rows, zeros
/// after.
pub fn zc_f_act(layout: &Layout) -> Vec<F> {
    prefix_ones(layout.v.len, layout.n_fields)
}

/// `act` table over `{0,1}^pb` for ZC-P: ones on the first `n(n-1)/2` rows.
pub fn zc_p_act(layout: &Layout) -> Option<Vec<F>> {
    let dif = layout.dif?;
    let pairs = layout
        .n_fields
        .saturating_mul(layout.n_fields.saturating_sub(1))
        / 2;
    Some(prefix_ones(dif.len, pairs))
}

/// `act` table over `{0,1}^sb` for ZC-S: the bit entries only (`cost` at index 0 is
/// masked off, pads too).
pub fn zc_s_act(layout: &Layout) -> Vec<F> {
    let mut out = vec![F::ZERO; layout.s.len];
    let start = 1usize;
    let end = start + 2 * layout.cost_bits;
    for (i, cell) in out.iter_mut().enumerate() {
        if i >= start && i < end {
            *cell = F::ONE;
        }
    }
    out
}

fn prefix_ones(len: usize, live: usize) -> Vec<F> {
    let mut out = vec![F::ZERO; len];
    for i in 0..live.min(len) {
        if let Some(cell) = out.get_mut(i) {
            *cell = F::ONE;
        }
    }
    out
}

/// Fills V, VLO, VHI, P2, P3, DIF, INV and S from `votes` at `weight`. Returns the
/// `u64` cost (low 64 bits) that the S block carries; for a validated ballot it equals
/// `check_ballot`'s result. Tampered votes are not refused; their columns break their
/// zero-check (see STATEMENT.md "Checks").
pub fn fill_ballot_blocks(
    layout: &Layout,
    mode: &BallotMode,
    weight: u64,
    votes: &[u64],
    w_vec: &mut [F],
) -> Result<u64, BallotFillError> {
    if votes.len() != layout.n_fields {
        return Err(BallotFillError::VoteCount);
    }
    // V: raw votes (STATEMENT.md "Witness vector"; `weighted` only affects the packing).
    for (j, &v) in votes.iter().enumerate() {
        if let Some(cell) = w_vec.get_mut(layout.v.offset + j) {
            *cell = F::from_u64(v);
        }
    }
    // VLO and VHI as bit decompositions of `v − min` and `max − v` (wrapping on tamper).
    for (j, &v) in votes.iter().enumerate() {
        let lo_val = v.wrapping_sub(mode.min_value);
        let hi_val = mode.max_value.wrapping_sub(v);
        for (c, block) in layout.vlo.iter().enumerate() {
            let bit = (lo_val >> c) & 1;
            if let Some(cell) = w_vec.get_mut(block.offset + j) {
                *cell = F::from_u64(bit);
            }
        }
        for (c, block) in layout.vhi.iter().enumerate() {
            let bit = (hi_val >> c) & 1;
            if let Some(cell) = w_vec.get_mut(block.offset + j) {
                *cell = F::from_u64(bit);
            }
        }
    }
    // P2 = v·v, P3 = P2·v (STATEMENT.md "Checks"; P2 exists at `e ≥ 2`, P3 at `e = 3`).
    if let Some(block) = layout.p2 {
        for (j, &v) in votes.iter().enumerate() {
            let vf = F::from_u64(v);
            if let Some(cell) = w_vec.get_mut(block.offset + j) {
                *cell = vf * vf;
            }
        }
    }
    if let Some(block) = layout.p3 {
        for (j, &v) in votes.iter().enumerate() {
            let vf = F::from_u64(v);
            if let Some(cell) = w_vec.get_mut(block.offset + j) {
                *cell = vf * vf * vf;
            }
        }
    }
    // DIF, INV for every pair `a < b` (STATEMENT.md "Checks" `BAL-UNIQ`). A zero diff
    // leaves INV at zero and ZC-P flags the duplicate.
    if let (Some(dif), Some(inv)) = (layout.dif, layout.inv) {
        let mut idx = 0usize;
        for a in 0..layout.n_fields {
            for b in (a + 1)..layout.n_fields {
                let va = votes.get(a).copied().unwrap_or(0);
                let vb = votes.get(b).copied().unwrap_or(0);
                let d_f = F::from_u64(va) - F::from_u64(vb);
                let i_f = d_f.try_inverse().unwrap_or(F::ZERO);
                if let Some(cell) = w_vec.get_mut(dif.offset + idx) {
                    *cell = d_f;
                }
                if let Some(cell) = w_vec.get_mut(inv.offset + idx) {
                    *cell = i_f;
                }
                idx += 1;
            }
        }
    }
    // S: `cost` (one cell), then `cost_bits` bits of `cost − min_sum` and `cost_bits`
    // bits of `limit − cost` with `limit = weight` when `cost_from_weight` else
    // `max_value_sum` (STATEMENT.md "Checks").
    let cost_u64 = cost_of(mode, votes);
    let limit = if mode.cost_from_weight {
        weight
    } else {
        mode.max_value_sum
    };
    let lo_val = cost_u64.wrapping_sub(mode.min_value_sum);
    let hi_val = limit.wrapping_sub(cost_u64);
    if let Some(cell) = w_vec.get_mut(layout.s.offset) {
        *cell = F::from_u64(cost_u64);
    }
    for c in 0..layout.cost_bits {
        let bit = (lo_val >> c) & 1;
        if let Some(cell) = w_vec.get_mut(layout.s.offset + 1 + c) {
            *cell = F::from_u64(bit);
        }
    }
    for c in 0..layout.cost_bits {
        let bit = (hi_val >> c) & 1;
        if let Some(cell) = w_vec.get_mut(layout.s.offset + 1 + layout.cost_bits + c) {
            *cell = F::from_u64(bit);
        }
    }
    Ok(cost_u64)
}

/// `Σ v^e mod 2^64`; for a validated ballot the sum is below `2^62` so the u64 is
/// exact. A tampered ballot may wrap.
fn cost_of(mode: &BallotMode, votes: &[u64]) -> u64 {
    let e = mode.cost_exponent;
    let mut acc: u64 = 0;
    for &v in votes {
        let term = match e {
            1 => v,
            2 => v.wrapping_mul(v),
            3 => v.wrapping_mul(v).wrapping_mul(v),
            _ => 0,
        };
        acc = acc.wrapping_add(term);
    }
    acc
}

/// Variable count of ZC-T (STATEMENT.md "Checks" §ZC-T): the lookup table is 512 entries at
/// MU's address, live on the first 256.
pub const ZC_T_S: usize = 9;

/// Draws fresh Libra masks for all five zero-checks (STATEMENT.md "Masks and zero
/// knowledge"). K coefficients are laid out in G in check order F, P, S, L, T; each is
/// stored as two base entries, the first half of the G block holding the base components
/// and the second half the `u` components, at matching local offsets. `l_w = log N`.
pub fn fill_ballot_masks(
    layout: &Layout,
    mode: &BallotMode,
    l_w: usize,
    rng: &mut StdRng,
    w_vec: &mut [F],
) -> BallotMasks {
    let fb = log2_len(layout.v.len);
    let sb = log2_len(layout.s.len);
    let pb = layout.dif.map(|b| log2_len(b.len)).unwrap_or(0);
    let f_mask = random_mask(fb, BALLOT_ZC_DEGREE, rng);
    let p_mask = if mode.unique_values {
        Some(random_mask(pb, BALLOT_ZC_DEGREE, rng))
    } else {
        None
    };
    let s_mask = random_mask(sb, BALLOT_ZC_DEGREE, rng);
    let g_mask = random_mask(l_w.saturating_sub(1), BALLOT_ZC_DEGREE, rng);
    let t_mask = random_mask(ZC_T_S, BALLOT_ZC_DEGREE, rng);
    let sum_mask = random_mask(l_w.saturating_sub(1), BALLOT_ZC_DEGREE, rng);
    let widths = mask_widths(mode, fb, pb, sb, l_w);
    let g_half = layout.g.len / 2;
    write_mask(&f_mask, layout.g.offset, g_half, widths.f_off, w_vec);
    if let Some(ref pm) = p_mask {
        write_mask(pm, layout.g.offset, g_half, widths.p_off, w_vec);
    }
    write_mask(&s_mask, layout.g.offset, g_half, widths.s_off, w_vec);
    write_mask(&g_mask, layout.g.offset, g_half, widths.l_off, w_vec);
    write_mask(&t_mask, layout.g.offset, g_half, widths.t_off, w_vec);
    write_mask(&sum_mask, layout.g.offset, g_half, widths.sum_off, w_vec);
    BallotMasks {
        zc_f: f_mask,
        zc_p: p_mask,
        zc_s: s_mask,
        zc_g: g_mask,
        zc_t: t_mask,
        sc_sum: sum_mask,
    }
}

/// Reads the K coefficients of every ZC's mask back from the G block.
pub fn read_ballot_masks(layout: &Layout, unique: bool, l_w: usize, w_vec: &[F]) -> BallotMasks {
    let fb = log2_len(layout.v.len);
    let sb = log2_len(layout.s.len);
    let pb = layout.dif.map(|b| log2_len(b.len)).unwrap_or(0);
    let g_half = layout.g.len / 2;
    let mode_proxy = BallotMode {
        num_fields: 1,
        min_value: 0,
        max_value: 0,
        unique_values: unique,
        cost_exponent: 1,
        max_value_sum: 0,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    };
    let widths = mask_widths(&mode_proxy, fb, pb, sb, l_w);
    let f_mask = read_mask(
        layout.g.offset,
        g_half,
        widths.f_off,
        fb,
        BALLOT_ZC_DEGREE,
        w_vec,
    );
    let p_mask = if unique {
        Some(read_mask(
            layout.g.offset,
            g_half,
            widths.p_off,
            pb,
            BALLOT_ZC_DEGREE,
            w_vec,
        ))
    } else {
        None
    };
    let s_mask = read_mask(
        layout.g.offset,
        g_half,
        widths.s_off,
        sb,
        BALLOT_ZC_DEGREE,
        w_vec,
    );
    let g_mask = read_mask(
        layout.g.offset,
        g_half,
        widths.l_off,
        l_w.saturating_sub(1),
        BALLOT_ZC_DEGREE,
        w_vec,
    );
    let t_mask = read_mask(
        layout.g.offset,
        g_half,
        widths.t_off,
        ZC_T_S,
        BALLOT_ZC_DEGREE,
        w_vec,
    );
    let sum_mask = read_mask(
        layout.g.offset,
        g_half,
        widths.sum_off,
        l_w.saturating_sub(1),
        BALLOT_ZC_DEGREE,
        w_vec,
    );
    BallotMasks {
        zc_f: f_mask,
        zc_p: p_mask,
        zc_s: s_mask,
        zc_g: g_mask,
        zc_t: t_mask,
        sc_sum: sum_mask,
    }
}

/// Fixed K-slot offsets of the five ZC masks inside the G block (STATEMENT.md "Zero knowledge").
#[derive(Clone, Copy, Debug)]
pub struct MaskWidths {
    pub f_off: usize,
    pub p_off: usize,
    pub s_off: usize,
    /// ZC-G's slot (`log N − 1` variables).
    pub l_off: usize,
    pub t_off: usize,
    /// SC-SUM's slot (`log N − 1` variables).
    pub sum_off: usize,
    pub total: usize,
}

/// K-slot widths and cumulative offsets of each sumcheck's mask in G. `l_w = log N`
/// (ZC-G and SC-SUM run over `log N − 1` group variables), `d = BALLOT_ZC_DEGREE`.
pub fn mask_widths(mode: &BallotMode, fb: usize, pb: usize, sb: usize, l_w: usize) -> MaskWidths {
    let d = BALLOT_ZC_DEGREE;
    let f_w = d * fb + 1;
    let p_w = if mode.unique_values { d * pb + 1 } else { 1 };
    let s_w = d * sb + 1;
    let g_w = d * l_w.saturating_sub(1) + 1;
    let t_w = d * ZC_T_S + 1;
    let f_off = 0;
    let p_off = f_off + f_w;
    let s_off = p_off + p_w;
    let l_off = s_off + s_w;
    let t_off = l_off + g_w;
    let sum_off = t_off + t_w;
    MaskWidths {
        f_off,
        p_off,
        s_off,
        l_off,
        t_off,
        sum_off,
        total: sum_off + g_w,
    }
}

fn write_mask(mask: &Mask, g_off: usize, g_half: usize, base_k: usize, w_vec: &mut [F]) {
    write_k_at(w_vec, g_off, g_half, base_k, mask.c0);
    for (i, &c) in mask.coeffs.iter().enumerate() {
        write_k_at(w_vec, g_off, g_half, base_k + 1 + i, c);
    }
}

fn read_mask(g_off: usize, g_half: usize, base_k: usize, s: usize, d: usize, w_vec: &[F]) -> Mask {
    let c0 = read_k_at(w_vec, g_off, g_half, base_k);
    let mut coeffs = Vec::with_capacity(s * d);
    for i in 0..s * d {
        coeffs.push(read_k_at(w_vec, g_off, g_half, base_k + 1 + i));
    }
    Mask { c0, coeffs, s, d }
}

fn write_k_at(w_vec: &mut [F], g_off: usize, g_half: usize, k_idx: usize, x: K) {
    let (a, b) = k_to_base(x);
    if let Some(cell) = w_vec.get_mut(g_off + k_idx) {
        *cell = a;
    }
    if let Some(cell) = w_vec.get_mut(g_off + g_half + k_idx) {
        *cell = b;
    }
}

fn read_k_at(w_vec: &[F], g_off: usize, g_half: usize, k_idx: usize) -> K {
    let a = w_vec.get(g_off + k_idx).copied().unwrap_or(F::ZERO);
    let b = w_vec
        .get(g_off + g_half + k_idx)
        .copied()
        .unwrap_or(F::ZERO);
    base_to_k(a, b)
}

fn random_mask(s: usize, d: usize, rng: &mut StdRng) -> Mask {
    Mask {
        c0: rand_k(rng),
        coeffs: (0..s * d).map(|_| rand_k(rng)).collect(),
        s,
        d,
    }
}

fn rand_k(rng: &mut StdRng) -> K {
    base_to_k(rand_f(rng), rand_f(rng))
}

/// Uniform in `F`: Goldilocks's `StandardUniform` rejects draws at or above `p`, so no
/// residue is favoured (a plain `u64 % p` would double the weight of values below `2^32`).
fn rand_f(rng: &mut StdRng) -> F {
    rng.random::<F>()
}

fn log2_len(len: usize) -> usize {
    len.trailing_zeros() as usize
}

/// Fills every cell outside the live rows of the ballot blocks (and the G block's K
/// slots we populated) with uniform random values; leaves R, A and the caller-managed
/// PADW alone (STATEMENT.md "Witness vector": pads and gaps are the ZK pads).
///
/// `end` is the index past the last ballot block the caller wants padded (typically
/// `layout.g.offset + layout.g.len`). The range `[layout.v.offset, end)` is swept, and
/// any cell the fill left at `F::ZERO` is replaced by a fresh random `F`. This writes
/// the per-block pad rows and the alignment gaps between blocks in one pass.
pub fn fill_random_pads(
    layout: &Layout,
    mode: &BallotMode,
    l_w: usize,
    rng: &mut StdRng,
    w_vec: &mut [F],
) {
    let start = layout.v.offset;
    let end = layout.g.offset + layout.g.len;
    // Build the set of every cell the ballot fill already wrote: V and its bit
    // columns (n_fields cells each), P2/P3 live cells, DIF/INV live pairs, S live
    // entries, and the G-block K-coeffs we filled.
    let mut written = vec![false; end.saturating_sub(start).max(1)];
    let mark = |written: &mut [bool], addr: usize| {
        if let Some(cell) = written.get_mut(addr.saturating_sub(start)) {
            *cell = true;
        }
    };
    let mark_block = |written: &mut [bool], offset: usize, live: usize| {
        for j in 0..live {
            mark(written, offset + j);
        }
    };
    mark_block(&mut written, layout.v.offset, layout.n_fields);
    for b in &layout.vlo {
        mark_block(&mut written, b.offset, layout.n_fields);
    }
    for b in &layout.vhi {
        mark_block(&mut written, b.offset, layout.n_fields);
    }
    if let Some(b) = layout.p2 {
        mark_block(&mut written, b.offset, layout.n_fields);
    }
    if let Some(b) = layout.p3 {
        mark_block(&mut written, b.offset, layout.n_fields);
    }
    if let (Some(d), Some(i)) = (layout.dif, layout.inv) {
        let pairs = layout
            .n_fields
            .saturating_mul(layout.n_fields.saturating_sub(1))
            / 2;
        mark_block(&mut written, d.offset, pairs);
        mark_block(&mut written, i.offset, pairs);
    }
    mark_block(&mut written, layout.s.offset, 1 + 2 * layout.cost_bits);
    // G block: K-coefficients of ZC-F, ZC-P, ZC-S, ZC-G, ZC-T, SC-SUM in both halves (STATEMENT.md
    // "Masks and zero knowledge").
    let fb = log2_len(layout.v.len);
    let sb = log2_len(layout.s.len);
    let pb = layout.dif.map(|b| log2_len(b.len)).unwrap_or(0);
    let widths = mask_widths(mode, fb, pb, sb, l_w);
    let g_half = layout.g.len / 2;
    for k in 0..widths.total {
        mark(&mut written, layout.g.offset + k);
        mark(&mut written, layout.g.offset + g_half + k);
    }
    for addr in start..end {
        let is_written = written
            .get(addr.saturating_sub(start))
            .copied()
            .unwrap_or(false);
        if !is_written && let Some(cell) = w_vec.get_mut(addr) {
            *cell = rand_f(rng);
        }
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use wardens_ballot::params::StarkElectionParams;
    use wardens_ballot::testing::fixture_with_census;

    use super::*;
    use crate::config::B16;

    fn bench_mode() -> BallotMode {
        BallotMode {
            num_fields: 8,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 2,
            max_value_sum: 72,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        }
    }

    fn bench_policy() -> StarkElectionParams {
        fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1)
            .policy
            .clone()
    }

    fn fill_and_check(
        policy: &StarkElectionParams,
        weight: u64,
        votes: &[u64],
        seed: u64,
    ) -> (Layout, Vec<F>, BallotMasks, u64) {
        let layout = Layout::new(policy, B16).unwrap();
        let mut w_vec = vec![F::ZERO; layout.n];
        let cost = fill_ballot_blocks(&layout, &policy.mode, weight, votes, &mut w_vec).unwrap();
        let mut rng = StdRng::seed_from_u64(seed);
        let l_w = layout.n.trailing_zeros() as usize;
        let masks = fill_ballot_masks(&layout, &policy.mode, l_w, &mut rng, &mut w_vec);
        fill_random_pads(&layout, &policy.mode, l_w, &mut rng, &mut w_vec);
        (layout, w_vec, masks, cost)
    }

    /// Extract one row's ZC-F column values in the documented order.
    fn zc_f_cols_row(layout: &Layout, w_vec: &[F], j: usize) -> Vec<K> {
        let mut cols = Vec::new();
        let pick = |addr: usize| K::from(w_vec.get(addr).copied().unwrap_or(F::ZERO));
        cols.push(pick(layout.v.offset + j));
        for b in &layout.vlo {
            cols.push(pick(b.offset + j));
        }
        for b in &layout.vhi {
            cols.push(pick(b.offset + j));
        }
        if let Some(b) = layout.p2 {
            cols.push(pick(b.offset + j));
        }
        if let Some(b) = layout.p3 {
            cols.push(pick(b.offset + j));
        }
        cols
    }

    fn check_zc_f_on_live_rows(layout: &Layout, mode: &BallotMode, w_vec: &[F]) {
        let closure = zc_f_closure(mode);
        for j in 0..layout.n_fields {
            let cols = zc_f_cols_row(layout, w_vec, j);
            for (m, c) in closure(&cols).iter().enumerate() {
                assert_eq!(*c, K::ZERO, "ZC-F row {j} constraint {m} must be zero");
            }
        }
    }

    fn check_zc_p_on_live_rows(layout: &Layout, w_vec: &[F]) {
        let closure = zc_p_closure();
        if let (Some(dif), Some(inv)) = (layout.dif, layout.inv) {
            let pairs = layout.n_fields * (layout.n_fields - 1) / 2;
            for j in 0..pairs {
                let d = K::from(w_vec.get(dif.offset + j).copied().unwrap_or(F::ZERO));
                let i = K::from(w_vec.get(inv.offset + j).copied().unwrap_or(F::ZERO));
                let out = closure(&[d, i]);
                assert_eq!(out.first().copied().unwrap_or(K::ZERO), K::ZERO);
            }
        }
    }

    fn check_zc_s_on_live_rows(layout: &Layout, w_vec: &[F]) {
        let closure = zc_s_closure();
        let start = layout.s.offset + 1;
        let end = start + 2 * layout.cost_bits;
        for i in start..end {
            let s = K::from(w_vec.get(i).copied().unwrap_or(F::ZERO));
            assert_eq!(closure(&[s]).first().copied().unwrap_or(K::ZERO), K::ZERO);
        }
    }

    #[test]
    fn bench_fixture_fills_every_ballot_constraint_to_zero() {
        let p = bench_policy();
        let votes = [3u64, 1, 0, 2, 3, 3, 0, 1];
        let (layout, w_vec, masks, cost) = fill_and_check(&p, 7, &votes, 0xAA);
        check_zc_f_on_live_rows(&layout, &p.mode, &w_vec);
        check_zc_s_on_live_rows(&layout, &w_vec);
        // cost = Σ v² = 9+1+0+4+9+9+0+1 = 33, matches `check_ballot`.
        let want = wardens_ballot::mode::check_ballot(&p.mode, &votes, 7, p.max_weight).unwrap();
        assert_eq!(cost, want);
        // G block held the ZC-F and ZC-S masks that `fill_ballot_masks` just drew.
        let l_w = layout.n.trailing_zeros() as usize;
        let read = read_ballot_masks(&layout, false, l_w, &w_vec);
        assert_eq!(read.zc_f.c0, masks.zc_f.c0);
        assert_eq!(read.zc_f.coeffs, masks.zc_f.coeffs);
        assert_eq!(read.zc_s.c0, masks.zc_s.c0);
        assert_eq!(read.zc_s.coeffs, masks.zc_s.coeffs);
        // Column count matches the mode shape.
        let shape = ZcFShape::new(&p.mode);
        assert_eq!(shape.num_cols(), zc_f_cols_row(&layout, &w_vec, 0).len());
    }

    /// Pads past `n_fields` in a ballot column are random, not all zero.
    #[test]
    fn pad_rows_are_random_not_zero() {
        let p = bench_policy();
        let (layout, w_vec, _, _) = fill_and_check(&p, 7, &[3, 1, 0, 2, 3, 3, 0, 1], 0xBB);
        let mut any_non_zero = false;
        for j in layout.n_fields..layout.v.len {
            if w_vec.get(layout.v.offset + j).copied().unwrap_or(F::ZERO) != F::ZERO {
                any_non_zero = true;
            }
        }
        assert!(
            any_non_zero,
            "V pad rows should have random non-zero entries"
        );
    }

    /// The V block reflects the raw votes even when `weighted` is set (STATEMENT.md
    /// "Witness vector": `weighted` touches packing only).
    #[test]
    fn v_block_holds_raw_votes_under_weighted() {
        let p = bench_policy();
        let votes = [3u64, 1, 0, 2, 3, 3, 0, 1];
        let (layout, w_vec, _, _) = fill_and_check(&p, 7, &votes, 0xCC);
        for (j, &v) in votes.iter().enumerate() {
            assert_eq!(
                w_vec.get(layout.v.offset + j).copied().unwrap_or(F::ZERO),
                F::from_u64(v)
            );
        }
    }

    /// AC1 branches: `max=5, min=1` (vhi present), `min=max` (d=0), `unique`,
    /// `cost_from_weight` with `min_value_sum>0`, `θ=1`, and `n ∈ {7, 8}`.
    #[test]
    fn roundtrip_policy_branches_zero_their_constraints() {
        let branches: &[(u8, BallotMode, u64, Vec<u64>, u8)] = &[
            // max=5, min=1: hi_bits = bitlen(4) = 3, vhi present, vlo present.
            (
                3,
                BallotMode {
                    num_fields: 8,
                    min_value: 1,
                    max_value: 5,
                    unique_values: false,
                    cost_exponent: 1,
                    max_value_sum: 40,
                    min_value_sum: 8,
                    cost_from_weight: false,
                    weighted: false,
                },
                1,
                vec![1, 2, 3, 4, 5, 1, 2, 3],
                3,
            ),
            // min=max: d=0, single row `v - min`.
            (
                3,
                BallotMode {
                    num_fields: 4,
                    min_value: 2,
                    max_value: 2,
                    unique_values: false,
                    cost_exponent: 1,
                    max_value_sum: 8,
                    min_value_sum: 8,
                    cost_from_weight: false,
                    weighted: false,
                },
                1,
                vec![2, 2, 2, 2],
                3,
            ),
            // unique, e=3: DIF and INV present, P2 and P3 present.
            (
                3,
                BallotMode {
                    num_fields: 4,
                    min_value: 1,
                    max_value: 4,
                    unique_values: true,
                    cost_exponent: 3,
                    max_value_sum: 100,
                    min_value_sum: 100,
                    cost_from_weight: false,
                    weighted: false,
                },
                1,
                vec![1, 2, 3, 4],
                3,
            ),
            // cost_from_weight with min_value_sum > 0.
            (
                3,
                BallotMode {
                    num_fields: 7,
                    min_value: 0,
                    max_value: 3,
                    unique_values: false,
                    cost_exponent: 2,
                    max_value_sum: 63,
                    min_value_sum: 1,
                    cost_from_weight: true,
                    weighted: false,
                },
                10,
                vec![1, 0, 0, 0, 0, 0, 0],
                3,
            ),
            // θ=1 (needs the FLAG_ALLOW_THETA_ONE path), n=7, e=1.
            (
                1,
                BallotMode {
                    num_fields: 7,
                    min_value: 0,
                    max_value: 3,
                    unique_values: false,
                    cost_exponent: 1,
                    max_value_sum: 21,
                    min_value_sum: 0,
                    cost_from_weight: false,
                    weighted: false,
                },
                1,
                vec![1, 2, 3, 0, 1, 2, 3],
                3,
            ),
        ];
        for (theta, mode, weight, votes, nu) in branches {
            let p = fixture_with_census(*nu, *theta, *mode, 10, 2, 4, 42)
                .policy
                .clone();
            let votes_u64: Vec<u64> = votes.clone();
            let (layout, w_vec, _, cost) = fill_and_check(&p, *weight, &votes_u64, 0x30);
            check_zc_f_on_live_rows(&layout, &p.mode, &w_vec);
            check_zc_p_on_live_rows(&layout, &w_vec);
            check_zc_s_on_live_rows(&layout, &w_vec);
            let want =
                wardens_ballot::mode::check_ballot(&p.mode, &votes_u64, *weight, p.max_weight)
                    .unwrap();
            assert_eq!(
                cost, want,
                "cost in S[0] mismatches check_ballot for {mode:?}"
            );
        }
    }

    /// Tampered vote above `max_value`: ZC-F has at least one non-zero constraint on
    /// the tampered row. The fill accepts the bad vote; `check_ballot` would refuse
    /// it, which is exactly what the proof-time native check does.
    #[test]
    fn zc_f_detects_vote_above_max() {
        let p = bench_policy();
        let mut votes = [3u64, 1, 0, 2, 3, 3, 0, 1];
        if let Some(cell) = votes.get_mut(0) {
            *cell = 5; // max = 3, so 5 is outside the range.
        }
        let layout = Layout::new(&p, B16).unwrap();
        let mut w_vec = vec![F::ZERO; layout.n];
        fill_ballot_blocks(&layout, &p.mode, 7, &votes, &mut w_vec).unwrap();
        let cols = zc_f_cols_row(&layout, &w_vec, 0);
        let evals = zc_f_closure(&p.mode)(&cols);
        assert!(evals.iter().any(|c| *c != K::ZERO), "{evals:?}");
    }

    /// Act tables mark the live rows and zero out the pads (and `cost` for ZC-S).
    #[test]
    fn act_tables_mark_only_the_live_rows() {
        let p = bench_policy();
        let layout = Layout::new(&p, B16).unwrap();
        let fa = zc_f_act(&layout);
        for (i, cell) in fa.iter().enumerate() {
            let want = if i < layout.n_fields { F::ONE } else { F::ZERO };
            assert_eq!(*cell, want, "zc_f_act[{i}]");
        }
        let sa = zc_s_act(&layout);
        assert_eq!(sa.first().copied().unwrap_or(F::ONE), F::ZERO);
        for i in 1..=2 * layout.cost_bits {
            assert_eq!(
                sa.get(i).copied().unwrap_or(F::ZERO),
                F::ONE,
                "zc_s_act[{i}]"
            );
        }
        for i in 1 + 2 * layout.cost_bits..layout.s.len {
            assert_eq!(sa.get(i).copied().unwrap_or(F::ONE), F::ZERO);
        }
    }

    /// A duplicate vote with `unique_values` makes ZC-P non-zero on the duplicate's
    /// row (the DIF cell is zero so `dif·inv − 1 = −1`).
    #[test]
    fn zc_p_detects_a_duplicate_vote_under_unique() {
        let mode = BallotMode {
            num_fields: 4,
            min_value: 1,
            max_value: 4,
            unique_values: true,
            cost_exponent: 1,
            max_value_sum: 10,
            min_value_sum: 10,
            cost_from_weight: false,
            weighted: false,
        };
        let p = fixture_with_census(3, 3, mode, 10, 2, 4, 7).policy.clone();
        let votes = [1u64, 2, 2, 4]; // v_1 == v_2, so DIF of pair (1, 2) is zero.
        let layout = Layout::new(&p, B16).unwrap();
        let mut w_vec = vec![F::ZERO; layout.n];
        fill_ballot_blocks(&layout, &p.mode, 1, &votes, &mut w_vec).unwrap();
        let closure = zc_p_closure();
        let (dif, inv) = (layout.dif.unwrap(), layout.inv.unwrap());
        // Pair index of (a=1, b=2) with n = 4 is 3 (pairs 01, 02, 03, 12, 13, 23).
        let j = 3;
        let d = K::from(w_vec.get(dif.offset + j).copied().unwrap_or(F::ZERO));
        let i = K::from(w_vec.get(inv.offset + j).copied().unwrap_or(F::ZERO));
        let evals = closure(&[d, i]);
        assert_ne!(evals.first().copied().unwrap_or(K::ZERO), K::ZERO);
    }

    /// Mask coefficients are lifted to `F` through the pair encoding: the readback
    /// returns the same `K` elements that were drawn.
    #[test]
    fn mask_block_roundtrips_k_coefficients() {
        let p = bench_policy();
        let layout = Layout::new(&p, B16).unwrap();
        let mut w_vec = vec![F::ZERO; layout.n];
        let mut rng = StdRng::seed_from_u64(0xD0);
        let l_w = layout.n.trailing_zeros() as usize;
        let masks = fill_ballot_masks(&layout, &p.mode, l_w, &mut rng, &mut w_vec);
        let back = read_ballot_masks(&layout, p.mode.unique_values, l_w, &w_vec);
        assert_eq!(back.zc_f.c0, masks.zc_f.c0);
        assert_eq!(back.zc_f.coeffs, masks.zc_f.coeffs);
        assert_eq!(back.zc_s.c0, masks.zc_s.c0);
        assert_eq!(back.zc_s.coeffs, masks.zc_s.coeffs);
        assert!(back.zc_p.is_none());
    }

    /// `check_ballot`'s cost equals the S[0] cell for an honest witness. Compares the
    /// cell to `F::from_u64(check_ballot(..))`.
    #[test]
    fn s_block_cost_matches_check_ballot() {
        let p = bench_policy();
        let votes = [3u64, 1, 0, 2, 3, 3, 0, 1];
        let (layout, w_vec, _, cost) = fill_and_check(&p, 7, &votes, 0xEE);
        let want = wardens_ballot::mode::check_ballot(&p.mode, &votes, 7, p.max_weight).unwrap();
        assert_eq!(cost, want);
        let s0 = w_vec.get(layout.s.offset).copied().unwrap_or(F::ZERO);
        assert_eq!(s0, F::from_u64(want));
    }
}
