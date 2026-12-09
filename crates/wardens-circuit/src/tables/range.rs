//! T_range (STATEMENT.md §R-RANGE): row `t ≤ 2B` provides the value `t − B` on `range` with the
//! prover's multiplicity; other rows provide 0 with multiplicity 0 in an honest trace.

use p3_air::WindowAccess;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use wardens_crypto::lattice::BOUND;

use super::height;
use crate::blind::RING_MAIN;
use crate::bus::RANGE_BUS;
use crate::config::Val;
use crate::groups;
use crate::ring::lift;

pub const RANGE_TABLE: &str = "RANGE-TABLE";
/// Own preprocessed columns: the provided value.
pub const RANGE_PRE_WIDTH: usize = 1;
/// Own main columns: the multiplicity.
pub const RANGE_WIDTH: usize = 1;
/// `2B + 1` values, `−B..=B`.
const VALUES: usize = 2 * BOUND as usize + 1;

#[derive(Clone, Debug)]
pub struct RangeAir;

impl RangeAir {
    pub fn height(&self) -> usize {
        height(VALUES)
    }

    pub(crate) fn preprocessed(&self) -> RowMajorMatrix<Val> {
        let values = (0..self.height())
            .map(|t| {
                i8::try_from(t as i32 - BOUND)
                    .ok()
                    .filter(|_| t < VALUES)
                    .map_or(Val::ZERO, lift)
            })
            .collect();
        RowMajorMatrix::new_col(values)
    }

    pub(crate) fn eval<AB: InteractionBuilder<F = Val>>(&self, b: &mut AB) {
        if !groups::on(RANGE_TABLE) {
            return;
        }
        let mult = b.main().current_slice().first().copied();
        let value = b.preprocessed().current_slice().first().copied();
        let (Some(mult), Some(value)) = (mult, value) else {
            // Unreachable: every builder sizes the windows from the AIR. Fail closed anyway.
            b.assert_zero(<AB::Expr as PrimeCharacteristicRing>::ONE);
            return;
        };
        b.push_interaction(RANGE_BUS, [value], Count::provided(-mult.into()));
    }
}

/// T_range's trace: the multiplicity of each value among the coefficients `r` T_ntt holds and
/// the `zeros` coefficients of its padding rows. A value outside `[−B, B]` gets no entry, so the
/// bus then fails, as it must. The row index depends on `r`: not constant time.
pub fn range_trace(air: &RangeAir, r: &[i8], zeros: usize) -> RowMajorMatrix<Val> {
    let width = RANGE_WIDTH + RING_MAIN;
    let mut t = RowMajorMatrix::new(Val::zero_vec(air.height() * width), width);
    let mut count = vec![0u64; VALUES];
    for &x in r {
        let at = usize::try_from(i32::from(x) + BOUND).ok();
        if let Some(n) = at.and_then(|i| count.get_mut(i)) {
            *n += 1;
        }
    }
    if let Some(n) = count.get_mut(BOUND as usize) {
        *n += zeros as u64;
    }
    for (row, n) in t.values.chunks_exact_mut(width).zip(&count) {
        row[0] = Val::from_u64(*n);
    }
    count.fill(0);
    t
}
