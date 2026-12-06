//! The two tables of a chunk proof, in ring order: T_tally (relation v1 or v2) then T_keccak (the
//! ballot circuit's wrapper of the upstream `KeccakAir`). Both carry the blind ring columns after
//! their own, as `circuit::tables::Table` does.

use circuit::blind::{self, RING_MAIN, RING_PRE, RingValues};
use circuit::tables::keccak::{KECCAK_PRE_WIDTH, KECCAK_WIDTH, KeccakTable};
use p3_air::{Air, BaseAir};
use p3_field::Field;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use crate::Val;
use crate::air::TallyAir;
use crate::v2::air::TallyAir as TallyV2Air;

#[derive(Clone, Debug)]
pub enum TallyTable {
    Tally(TallyAir),
    TallyV2(TallyV2Air),
    Keccak(KeccakTable),
}

impl TallyTable {
    pub fn inner_width(&self) -> usize {
        match self {
            Self::Tally(a) => a.layout().width,
            Self::TallyV2(a) => a.layout().width,
            Self::Keccak(_) => KECCAK_WIDTH,
        }
    }

    pub fn inner_preprocessed_width(&self) -> usize {
        match self {
            Self::Tally(a) => a.pre_layout().width,
            Self::TallyV2(a) => a.pre_layout().width,
            Self::Keccak(_) => KECCAK_PRE_WIDTH,
        }
    }

    pub fn height(&self) -> usize {
        match self {
            Self::Tally(a) => a.height(),
            Self::TallyV2(a) => a.height(),
            Self::Keccak(t) => t.height(),
        }
    }

    fn inner_preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        match self {
            Self::Tally(a) => a.preprocessed(),
            Self::TallyV2(a) => a.preprocessed(),
            Self::Keccak(t) => t.preprocessed(),
        }
    }
}

impl<F: Field> BaseAir<F> for TallyTable {
    fn width(&self) -> usize {
        self.inner_width() + RING_MAIN
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Tally(_) | Self::TallyV2(_) => (0..self.inner_width()).collect(),
            Self::Keccak(_) => KeccakTable::main_next_row_columns(),
        }
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        match self {
            Self::Tally(_) | Self::TallyV2(_) => None,
            Self::Keccak(_) => KeccakTable::max_constraint_degree(),
        }
    }

    fn num_public_values(&self) -> usize {
        match self {
            Self::Tally(a) => a.num_public_values(),
            Self::TallyV2(a) => a.num_public_values(),
            Self::Keccak(_) => 0,
        }
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(blind::with_ring_preprocessed(
            Some(self.inner_preprocessed()),
            self.height(),
        ))
    }

    fn preprocessed_width(&self) -> usize {
        self.inner_preprocessed_width() + RING_PRE
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB: InteractionBuilder> Air<AB> for TallyTable
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Tally(a) => a.eval(builder),
            Self::TallyV2(a) => a.eval(builder),
            Self::Keccak(t) => t.eval(builder),
        }
        // Gated here too, so the tests can show what the ring hides.
        if crate::groups::on(blind::BLIND_RING) {
            blind::eval_ring(builder, self.inner_width(), self.inner_preprocessed_width());
        }
    }
}

/// Writes the ring pairs into full-width traces, in instance order.
pub fn fill_ring(airs: &[TallyTable], traces: &mut [RowMajorMatrix<Val>], rho: &RingValues) {
    for (i, (air, trace)) in airs.iter().zip(traces.iter_mut()).enumerate() {
        rho.fill(i, trace, air.inner_width());
    }
}
