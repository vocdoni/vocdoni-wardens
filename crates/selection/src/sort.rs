//! T_sort (README §T_sort): the chunk's slice of the sorted list, strictly increasing in
//! `(w_0..w_7, seq)`, each step proven by a one-hot first-difference position and a 32-bit
//! difference in range-checked bytes. Row `n` holds the next chunk's first row when there is one.
//! `b = (1 − same)·(1 − dummy)`, `same` being the one-hot bit of position `seq`.

use std::sync::Arc;

use circuit::config::{Challenge, MIN_TABLE_HEIGHT};
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::Val;
use crate::groups;
use crate::hash::{
    BND_BUS, BND_FIRST, BND_LOOK, BYTE_BUS, DATA_BUS, TOT_BUS, TOT_SORT, le16, perm_exprs,
};
use crate::logup::{self, Challenges, coords, perm_fields};
use crate::native::words;
use crate::plan::{ChunkPublic, ENTRY_LIMBS, SORT_LIMBS};

pub const S_DATA: &str = "S-DATA";
pub const S_BOOL: &str = "S-BOOL";
pub const S_ORD: &str = "S-ORD";
pub const S_RANGE: &str = "S-RANGE";
pub const S_B: &str = "S-B";
pub const S_PERM: &str = "S-PERM";
/// `S-PERM`'s inverse check alone; off, the inverses still count in `s`.
pub const S_PERM_INV: &str = "S-PERM-INV";
pub const S_SUM: &str = "S-SUM";
pub const S_TOT: &str = "S-TOT";
pub const S_BND: &str = "S-BND";

/// Compared positions: the eight voter-id words, then `seq`.
pub const POS: usize = 9;
const SAME: usize = POS - 1;

// Main columns.
pub const WL: usize = 0;
pub const SEQL: usize = 16;
pub const DUMMY: usize = 18;
pub const BIT: usize = 19;
pub const E: usize = 20;
pub const D: usize = E + POS;
pub const IP: usize = D + 4;
pub const SUM: usize = IP + 2;
pub const SORT_WIDTH: usize = SUM + 2;

// Preprocessed columns.
const ACT: usize = 0;
const PAIR: usize = 1;
const FL: usize = 2;
const LK: usize = 3;
const SPOS: usize = 4;
const LROW: usize = 5;
/// `act` of the next row, stored shifted.
const ACTN: usize = 6;
pub const SORT_PRE_WIDTH: usize = 7;

/// One sorted row as the prover holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SortRow {
    pub vid: [u8; 32],
    pub seq: u32,
    pub dummy: bool,
    pub bit: bool,
}

impl SortRow {
    /// The 19 committed limbs.
    pub fn limbs(&self) -> [u16; SORT_LIMBS] {
        let mut l = [0u16; SORT_LIMBS];
        for (j, x) in l.iter_mut().take(16).enumerate() {
            *x = le16(&self.vid, j);
        }
        l[16] = self.seq as u16;
        l[17] = (self.seq >> 16) as u16;
        l[18] = u16::from(self.dummy) + 2 * u16::from(self.bit);
        l
    }

    /// The compared values `x_0..x_8`.
    pub fn key(&self) -> [u32; POS] {
        let w = words(&self.vid);
        core::array::from_fn(|j| if j < 8 { w[j] } else { self.seq })
    }
}

#[derive(Clone, Debug)]
pub struct SortAir {
    pub c: Arc<ChunkPublic>,
}

impl SortAir {
    /// `n` rows and the lookahead row.
    pub fn height(&self) -> usize {
        (self.c.n() + 1).next_power_of_two().max(MIN_TABLE_HEIGHT)
    }

    fn pair(&self, r: usize) -> bool {
        let n = self.c.n();
        r + 1 < n || (r + 1 == n && self.c.succ())
    }

    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let n = self.c.n();
        let h = self.height();
        let mut m = RowMajorMatrix::new(F::zero_vec(h * SORT_PRE_WIDTH), SORT_PRE_WIDTH);
        for (r, row) in m
            .values
            .as_chunks_mut::<SORT_PRE_WIDTH>()
            .0
            .iter_mut()
            .enumerate()
        {
            row[ACT] = F::from_bool(r < n);
            row[ACTN] = F::from_bool(r + 1 < n);
            row[PAIR] = F::from_bool(self.pair(r));
            row[FL] = F::from_bool(r == 0 && n > 0 && self.c.has_in());
            row[LK] = F::from_bool(r == n && self.c.succ());
            row[SPOS] = F::from_usize(ENTRY_LIMBS * n + SORT_LIMBS * r);
            row[LROW] = F::from_bool(r + 1 == h);
        }
        m
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let main = b.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let pv: Vec<AB::PublicVar> = b.public_values().to_vec();
        if local.len() < SORT_WIDTH
            || next.len() < SORT_WIDTH
            || pre.len() < SORT_PRE_WIDTH
            || pv.len() < logup::NUM_PVS
        {
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let k = |x: u64| AB::Expr::from_u64(x);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let p = |j: usize| e(pre[j]);
        let x = |row: &[AB::Var], j: usize| -> AB::Expr {
            let at = if j < 8 { WL + 2 * j } else { SEQL };
            e(row[at]) + e(row[at + 1]) * k(1 << 16)
        };
        let act = p(ACT);

        if groups::on(S_DATA) {
            for t in 0..SORT_LIMBS {
                let limb = if t < 18 {
                    e(local[WL + t])
                } else {
                    e(local[DUMMY]) + e(local[BIT]) * k(2)
                };
                let fields = [p(SPOS) + k(t as u64), limb];
                b.push_interaction(DATA_BUS, fields, Count::bounded(act.clone(), 1));
            }
        }
        if groups::on(S_BOOL) {
            b.assert_bool(e(local[DUMMY]));
        }
        if groups::on(S_ORD) {
            let mut sum = AB::Expr::ZERO;
            for j in 0..POS {
                b.assert_bool(e(local[E + j]));
                b.when(AB::Expr::ONE - p(PAIR)).assert_zero(e(local[E + j]));
                sum += e(local[E + j]);
            }
            b.when(p(PAIR)).assert_one(sum);
            // Positions before the first difference are equal.
            for i in 0..POS - 1 {
                let later: AB::Expr = (i + 1..POS).map(|j| e(local[E + j])).sum();
                b.when_transition()
                    .when(later)
                    .assert_eq(x(&next, i), x(&local, i));
            }
            // At the first difference the next value is larger: `next − cur − 1` in 32 bits.
            let diff: AB::Expr = (0..POS)
                .map(|j| e(local[E + j]) * (x(&next, j) - x(&local, j)))
                .sum();
            let bytes: AB::Expr = (0..4).map(|t| e(local[D + t]) * k(1 << (8 * t))).sum();
            b.when_transition().assert_eq(diff - p(PAIR), bytes);
        }
        if groups::on(S_RANGE) {
            for t in 0..4 {
                b.push_interaction(BYTE_BUS, [e(local[D + t])], Count::bounded(p(PAIR), 1));
            }
        }
        if groups::on(S_B) {
            let keep = (AB::Expr::ONE - e(local[E + SAME])) * (AB::Expr::ONE - e(local[DUMMY]));
            b.when(act.clone()).assert_eq(e(local[BIT]), keep);
        }
        let words: Vec<AB::Expr> = (0..8).map(|j| x(&local, j)).collect();
        if groups::on(S_PERM) && groups::on(S_PERM_INV) {
            let fields = perm_exprs::<AB>(&words, x(&local, 8), e(local[DUMMY]), e(local[BIT]));
            let inv = [e(local[IP]), e(local[IP + 1])];
            logup::assert_inverse(b, act.clone(), inv, &pv, &fields);
        }
        // Receives: `s` falls by `1/(γ − fp)` per sorted row.
        if groups::on(S_SUM) {
            let on = groups::on(S_PERM);
            let own = |row: &[AB::Var], q: usize| if on { e(row[IP + q]) } else { AB::Expr::ZERO };
            for q in 0..2 {
                b.when_first_row()
                    .assert_eq(e(local[SUM + q]), -(act.clone() * own(&local, q)));
                b.when_transition().assert_eq(
                    e(next[SUM + q]),
                    e(local[SUM + q]) - p(ACTN) * own(&next, q),
                );
            }
        }
        if groups::on(S_TOT) {
            let fields = [k(TOT_SORT), e(local[SUM]), e(local[SUM + 1])];
            b.push_interaction(TOT_BUS, fields, Count::bounded(p(LROW), 1));
        }
        if groups::on(S_BND) {
            for (tag, sel) in [(BND_FIRST, FL), (BND_LOOK, LK)] {
                let mut f = vec![k(tag)];
                f.extend(words.iter().cloned());
                f.push(x(&local, 8));
                b.push_interaction(BND_BUS, f, -Count::bounded(p(sel), 1));
            }
        }
    }
}

/// The first position where `b` differs from `a`, `SAME` if none (an invalid step then).
pub fn first_difference(a: &SortRow, b: &SortRow) -> usize {
    let (x, y) = (a.key(), b.key());
    (0..POS).find(|&j| x[j] != y[j]).unwrap_or(SAME)
}

pub fn sort_contrib(ch: &Challenges, r: &SortRow) -> Option<Challenge> {
    let f = perm_fields(
        &words(&r.vid),
        r.seq,
        Val::from_bool(r.dummy),
        Val::from_bool(r.bit),
    );
    let ip = ch.inverse(&f)?;
    Some(if groups::on(S_PERM) {
        -ip
    } else {
        Challenge::ZERO
    })
}

/// Full-width T_sort trace for `rows` and the optional lookahead; `pos[r]` overrides row `r`'s
/// first-difference position. Returns the trace, the total and each byte's count.
pub fn fill_sort(
    air: &SortAir,
    rows: &[SortRow],
    look: Option<SortRow>,
    pos: &[Option<usize>],
    ring: usize,
) -> (RowMajorMatrix<Val>, Challenge, [u64; 256]) {
    let ch = &air.c.ch;
    let width = SORT_WIDTH + ring;
    let h = air.height();
    let mut t = RowMajorMatrix::new(Val::zero_vec(h * width), width);
    let mut s = Challenge::ZERO;
    let mut bytes = [0u64; 256];
    let at = |r: usize| {
        rows.get(r)
            .copied()
            .or(if r == rows.len() { look } else { None })
    };
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        let Some(cur) = at(r) else { continue };
        for (j, l) in cur.limbs().into_iter().take(18).enumerate() {
            row[WL + j] = Val::from_u16(l);
        }
        row[DUMMY] = Val::from_bool(cur.dummy);
        row[BIT] = Val::from_bool(cur.bit);
        if r >= rows.len() {
            continue;
        }
        if air.pair(r)
            && let Some(nxt) = at(r + 1)
        {
            let j = pos
                .get(r)
                .copied()
                .flatten()
                .unwrap_or(first_difference(&cur, &nxt));
            row[E + j] = Val::ONE;
            let diff = Val::from_u32(nxt.key()[j]) - Val::from_u32(cur.key()[j]) - Val::ONE;
            let d = diff.as_canonical_u64();
            if d < 1 << 32 {
                for q in 0..4 {
                    let byte = (d >> (8 * q)) & 0xFF;
                    row[D + q] = Val::from_u64(byte);
                    if groups::on(S_RANGE) {
                        bytes[byte as usize] += 1;
                    }
                }
            } else {
                // Not 32 bits: the bytes cannot both sum right and pass the byte lookup.
                row[D] = diff;
            }
        }
        if let Some(ip) = sort_contrib(ch, &cur) {
            let f = perm_fields(&words(&cur.vid), cur.seq, row[DUMMY], row[BIT]);
            if let Some(inv) = ch.inverse(&f) {
                row[IP..IP + 2].copy_from_slice(&coords(inv));
            }
            s += ip;
        }
        row[SUM..SUM + 2].copy_from_slice(&coords(s));
    }
    // Rows past the last active one carry the total, so the last row sends it.
    let mut last = Challenge::ZERO;
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        if r < rows.len() {
            last = Challenge::from_basis_coefficients_fn(|q| row[SUM + q]);
        } else {
            row[SUM..SUM + 2].copy_from_slice(&coords(last));
        }
    }
    (t, s, bytes)
}
