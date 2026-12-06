//! T_census (README §T_census): the chunk's slice of the public table, census rows (flag 0) then
//! dummy rows (flag 1), each receiving the entries' `(voter_id, dummy)` messages with its
//! committed multiplicity `m`. T_range: the bytes 0..256 for T_sort's differences.

use std::sync::Arc;

use circuit::config::{Challenge, MIN_TABLE_HEIGHT};
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::Val;
use crate::groups;
use crate::hash::{BYTE_BUS, DATA_BUS, TOT_BUS, TOT_CENSUS, census_exprs};
use crate::logup::{self, Challenges, census_fields, coords};
use crate::native::words;
use crate::plan::{ChunkPublic, ENTRY_LIMBS, SORT_LIMBS};

pub const C_DATA: &str = "C-DATA";
pub const C_PAD: &str = "C-PAD";
pub const C_CEN: &str = "C-CEN";
/// `C-CEN`'s inverse check alone; off, the inverses still count in `s`.
pub const C_CEN_INV: &str = "C-CEN-INV";
pub const C_SUM: &str = "C-SUM";
pub const C_TOT: &str = "C-TOT";
pub const R_LOOK: &str = "R-LOOK";

// Main columns: `m` as two 16-bit limbs, the inverse, the running sum.
const ML: usize = 0;
const MH: usize = 1;
pub const IP: usize = 2;
pub const SUM: usize = 4;
pub const CENSUS_WIDTH: usize = 6;

// Preprocessed columns.
const ACT: usize = 0;
const W: usize = 1;
const FLAG: usize = 9;
const CPOS: usize = 10;
const LROW: usize = 11;
pub const CENSUS_PRE_WIDTH: usize = 12;

pub const RANGE_HEIGHT: usize = 256;

#[derive(Clone, Debug)]
pub struct CensusAir {
    pub c: Arc<ChunkPublic>,
}

impl CensusAir {
    pub fn height(&self) -> usize {
        self.c.nc().next_power_of_two().max(MIN_TABLE_HEIGHT)
    }

    /// Data position of row `r`'s `m`: after the entry and sorted limbs.
    fn cpos(&self, r: usize) -> usize {
        (ENTRY_LIMBS + SORT_LIMBS) * self.c.n() + 2 * r
    }

    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let h = self.height();
        let w = CENSUS_PRE_WIDTH;
        let mut m = RowMajorMatrix::new(F::zero_vec(h * w), w);
        for (r, row) in m.values.chunks_exact_mut(w).enumerate() {
            row[LROW] = F::from_bool(r + 1 == h);
            row[CPOS] = F::from_usize(self.cpos(r));
            let Some((id, flag)) = self.c.table.get(r) else {
                continue;
            };
            row[ACT] = F::ONE;
            for (j, x) in words(id).into_iter().enumerate() {
                row[W + j] = F::from_u32(x);
            }
            row[FLAG] = F::from_bool(*flag);
        }
        m
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let main = b.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let pv: Vec<AB::PublicVar> = b.public_values().to_vec();
        if local.len() < CENSUS_WIDTH
            || next.len() < CENSUS_WIDTH
            || pre.len() < CENSUS_PRE_WIDTH
            || pv.len() < logup::NUM_PVS
        {
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let k = |x: u64| AB::Expr::from_u64(x);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let p = |j: usize| e(pre[j]);
        let m = |row: &[AB::Var]| e(row[ML]) + e(row[MH]) * k(1 << 16);

        if groups::on(C_DATA) {
            for (t, col) in [ML, MH].into_iter().enumerate() {
                let fields = [p(CPOS) + k(t as u64), e(local[col])];
                b.push_interaction(DATA_BUS, fields, Count::bounded(p(ACT), 1));
            }
        }
        if groups::on(C_PAD) {
            b.when(AB::Expr::ONE - p(ACT)).assert_zero(m(&local));
        }
        if groups::on(C_CEN) && groups::on(C_CEN_INV) {
            let ids: Vec<AB::Expr> = (0..8).map(|j| p(W + j)).collect();
            let fields = census_exprs::<AB>(&ids, p(FLAG));
            let inv = [e(local[IP]), e(local[IP + 1])];
            logup::assert_inverse(b, p(ACT), inv, &pv, &fields);
        }
        // Receives: `s` falls by `m/(γ − fp)`; `m = 0` off the table (C-PAD).
        if groups::on(C_SUM) {
            let on = groups::on(C_CEN);
            let own = |row: &[AB::Var], q: usize| {
                if on {
                    m(row) * e(row[IP + q])
                } else {
                    AB::Expr::ZERO
                }
            };
            for q in 0..2 {
                b.when_first_row()
                    .assert_eq(e(local[SUM + q]), -own(&local, q));
                b.when_transition()
                    .assert_eq(e(next[SUM + q]), e(local[SUM + q]) - own(&next, q));
            }
        }
        if groups::on(C_TOT) {
            let fields = [k(TOT_CENSUS), e(local[SUM]), e(local[SUM + 1])];
            b.push_interaction(TOT_BUS, fields, Count::bounded(p(LROW), 1));
        }
    }
}

pub fn census_contrib(ch: &Challenges, id: &[u8; 32], flag: bool, m: u64) -> Option<Challenge> {
    let inv = ch.inverse(&census_fields(&words(id), Val::from_bool(flag)))?;
    Some(if groups::on(C_CEN) {
        -(inv * Val::from_u64(m))
    } else {
        Challenge::ZERO
    })
}

/// Full-width T_census trace for multiplicities `m` (one per table row of the chunk). `fix` puts
/// `m = 1` and that inverse on the first padding row, a cheat for the tests.
pub fn fill_census(
    air: &CensusAir,
    m: &[u64],
    fix: Option<Challenge>,
    ring: usize,
) -> (RowMajorMatrix<Val>, Challenge) {
    let ch = &air.c.ch;
    let width = CENSUS_WIDTH + ring;
    let h = air.height();
    let mut t = RowMajorMatrix::new(Val::zero_vec(h * width), width);
    let mut s = Challenge::ZERO;
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        if let (Some((id, flag)), Some(&mr)) = (air.c.table.get(r), m.get(r)) {
            row[ML] = Val::from_u64(mr & 0xFFFF);
            row[MH] = Val::from_u64(mr >> 16);
            if let Some(inv) = ch.inverse(&census_fields(&words(id), Val::from_bool(*flag))) {
                row[IP..IP + 2].copy_from_slice(&coords(inv));
            }
            if let Some(x) = census_contrib(ch, id, *flag, mr) {
                s += x;
            }
        } else if let Some(v) = fix.filter(|_| r == air.c.nc()) {
            row[ML] = Val::ONE;
            row[IP..IP + 2].copy_from_slice(&coords(v));
            if groups::on(C_CEN) {
                s -= v;
            }
        }
        row[SUM..SUM + 2].copy_from_slice(&coords(s));
    }
    (t, s)
}

#[derive(Clone, Debug)]
pub struct RangeAir;

impl RangeAir {
    pub fn preprocessed<F: Field>() -> RowMajorMatrix<F> {
        RowMajorMatrix::new((0..RANGE_HEIGHT).map(F::from_usize).collect(), 1)
    }

    pub fn eval<AB: InteractionBuilder>(b: &mut AB) {
        if !groups::on(R_LOOK) {
            return;
        }
        let v: AB::Expr = b.preprocessed().current_slice()[0].into();
        let m: AB::Expr = b.main().current_slice()[0].into();
        b.push_interaction(BYTE_BUS, [v], -Count::provided(m));
    }
}

/// T_range's multiplicities.
pub fn fill_range(counts: &[u64; 256], ring: usize) -> RowMajorMatrix<Val> {
    let width = 1 + ring;
    let mut t = RowMajorMatrix::new(Val::zero_vec(RANGE_HEIGHT * width), width);
    for (row, &c) in t.values.chunks_exact_mut(width).zip(counts) {
        row[0] = Val::from_u64(c);
    }
    t
}
