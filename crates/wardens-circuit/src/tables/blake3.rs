//! T_blake3 (STATEMENT.md §BLAKE3): the upstream `Blake3Air`, unmodified, one compression per
//! row. The first `used` rows (a preprocessed selector fixed by the policy) send their 44 bus
//! words on `blake3`; T_tmss receives them with counter, length and flags from its own schedule.

use core::borrow::Borrow;

use ballot::blake3_ref::{BUS_WORDS, Compression, Scheduled};
use p3_air::{Air, WindowAccess};
use p3_blake3_air::{Blake3Air, Blake3Cols, NUM_BLAKE3_COLS};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::SubAirBuilder;

use crate::blake3_trace::fill_row;
use crate::blind::RING_MAIN;
use crate::bus::BLAKE3_BUS;
use crate::config::{MIN_TABLE_HEIGHT, Val};
use crate::groups;
use crate::tables::tmss::TmssError;

pub const B3_AIR: &str = "B3-AIR";
pub const B3_SEND: &str = "B3-SEND";

/// ν ≤ 16 and L ≤ 8 give at most 16·7 + 2 = 114 compressions.
pub const BLAKE3_HEIGHT: usize = MIN_TABLE_HEIGHT;
/// Own preprocessed columns: `used`.
pub const BLAKE3_PRE_WIDTH: usize = 1;
pub const BLAKE3_WIDTH: usize = NUM_BLAKE3_COLS;

/// The compression table of one statement; `used` is the number of scheduled compressions.
#[derive(Clone, Debug)]
pub struct Blake3Table {
    used: usize,
}

impl Blake3Table {
    pub fn new(used: usize) -> Result<Self, TmssError> {
        if used > BLAKE3_HEIGHT {
            return Err(TmssError::Shape);
        }
        Ok(Self { used })
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub(crate) fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        RowMajorMatrix::new_col(
            (0..BLAKE3_HEIGHT)
                .map(|r| F::from_bool(r < self.used))
                .collect(),
        )
    }

    pub(crate) fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        if groups::on(B3_AIR) {
            let mut sub = SubAirBuilder::<AB, Blake3Air, AB::Var>::new(b, 0..NUM_BLAKE3_COLS);
            Blake3Air {}.eval(&mut sub);
        }
        if !groups::on(B3_SEND) {
            return;
        }
        let main = b.main();
        let local = main.current_slice();
        let used = b.preprocessed().current_slice().first().copied();
        let (Some(cols), Some(used)) = (local.get(..NUM_BLAKE3_COLS), used) else {
            // Unreachable: every builder sizes the window from `width()`. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        };
        let cols: &Blake3Cols<AB::Var> = cols.borrow();
        // Words as Σ b_i·2^i (S0): `pack_bits_le` on 32 bits blows up the symbolic passes.
        let word = |bits: &[AB::Var; 32]| -> AB::Expr {
            (bits.iter().enumerate())
                .map(|(i, &x)| x.into() * AB::Expr::from_u32(1 << i))
                .sum()
        };
        let fields: Vec<AB::Expr> = (cols.chaining_values.iter().flatten())
            .chain(cols.inputs.iter())
            .chain([
                &cols.counter_low,
                &cols.counter_hi,
                &cols.block_len,
                &cols.flags,
            ])
            .chain(cols.outputs.iter().flatten())
            .map(word)
            .collect();
        debug_assert_eq!(fields.len(), BUS_WORDS);
        b.push_interaction(BLAKE3_BUS, fields, Count::bounded(used.into(), 1));
    }
}

/// Full-width trace of `Table::Blake3` (zero ring columns): one row per scheduled compression,
/// then valid all-zero compressions that send nothing.
pub fn blake3_trace(
    t: &Blake3Table,
    sched: &[Scheduled],
) -> Result<RowMajorMatrix<Val>, TmssError> {
    if sched.len() != t.used {
        return Err(TmssError::Schedule);
    }
    Ok(fill_blake3(sched.iter().map(|s| &s.c)))
}

/// Rows from `compressions` (at most `BLAKE3_HEIGHT` are used), padded; no shape check.
pub(crate) fn fill_blake3<'a>(
    compressions: impl IntoIterator<Item = &'a Compression>,
) -> RowMajorMatrix<Val> {
    let width = BLAKE3_WIDTH + RING_MAIN;
    let mut trace = RowMajorMatrix::new(Val::zero_vec(BLAKE3_HEIGHT * width), width);
    let padding = Compression::default();
    let mut compressions = compressions.into_iter();
    for row in trace.values.chunks_exact_mut(width) {
        fill_row(row, compressions.next().unwrap_or(&padding));
    }
    trace
}

#[cfg(test)]
mod tests {
    use p3_air::symbolic::AirLayout;
    use p3_lookup::InteractionSymbolicBuilder;

    use super::*;
    use crate::config::Challenge;
    use crate::tables::Table;
    use crate::tables::tmss::testkit::{Case, assert_caught_by, honest_case};

    #[test]
    fn constraint_degree_at_most_3() {
        let t = Table::Blake3(Blake3Table::new(37).unwrap());
        let sym = InteractionSymbolicBuilder::<Val, Challenge>::from_air(
            &t,
            AirLayout::from_air::<Val>(&t),
        );
        let max = (sym.base_constraints().iter())
            .map(|c| c.degree_multiple())
            .max();
        assert_eq!(max, Some(3));
    }

    #[test]
    fn trace_refuses_a_schedule_of_another_length() {
        let c = honest_case(3, 2, 1, false, false);
        let t = Blake3Table::new(c.sched.len() + 1).unwrap();
        assert_eq!(blake3_trace(&t, &c.sched).err(), Some(TmssError::Schedule));
        assert_eq!(
            Blake3Table::new(BLAKE3_HEIGHT + 1).err(),
            Some(TmssError::Shape)
        );
    }

    /// One mask output word flipped in both tables: the bus balances and e is recomputed, so
    /// only the upstream compression constraints see it.
    #[test]
    fn neg_b3_air_forged_mask_output() {
        let mut c: Case = honest_case(3, 2, 2, false, false);
        let r = c.row_of(2, ballot::blake3_ref::HashKind::MaskOut(0));
        c.patch_out(r, 1, |w| w ^ 0x10);
        c.recompute_pv();
        assert_caught_by(B3_AIR, &c);
    }
}
