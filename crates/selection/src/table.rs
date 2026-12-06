//! The five tables of a chunk proof, in ring order: T_hash, T_sort, T_census, T_range and T_keccak
//! (the ballot circuit's wrapper of the upstream `KeccakAir`). Each carries the blind ring columns
//! after its own, as `circuit::tables::Table` does.

use circuit::blind::{self, RING_MAIN, RING_PRE, RingValues};
use circuit::tables::keccak::{KECCAK_PRE_WIDTH, KECCAK_WIDTH, KeccakTable};
use p3_air::{Air, BaseAir};
use p3_field::Field;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use crate::Val;
use crate::census::{CENSUS_PRE_WIDTH, CENSUS_WIDTH, CensusAir, RANGE_HEIGHT, RangeAir};
use crate::hash::HashAir;
use crate::logup::NUM_PVS;
use crate::sort::{SORT_PRE_WIDTH, SORT_WIDTH, SortAir};

#[derive(Clone, Debug)]
pub enum SelTable {
    Hash(HashAir),
    Sort(SortAir),
    Census(CensusAir),
    Range(RangeAir),
    Keccak(KeccakTable),
}

impl SelTable {
    pub fn inner_width(&self) -> usize {
        match self {
            Self::Hash(a) => a.width(),
            Self::Sort(_) => SORT_WIDTH,
            Self::Census(_) => CENSUS_WIDTH,
            Self::Range(_) => 1,
            Self::Keccak(_) => KECCAK_WIDTH,
        }
    }

    pub fn inner_preprocessed_width(&self) -> usize {
        match self {
            Self::Hash(a) => a.pre_width(),
            Self::Sort(_) => SORT_PRE_WIDTH,
            Self::Census(_) => CENSUS_PRE_WIDTH,
            Self::Range(_) => 1,
            Self::Keccak(_) => KECCAK_PRE_WIDTH,
        }
    }

    pub fn height(&self) -> usize {
        match self {
            Self::Hash(a) => a.height(),
            Self::Sort(a) => a.height(),
            Self::Census(a) => a.height(),
            Self::Range(_) => RANGE_HEIGHT,
            Self::Keccak(t) => t.height(),
        }
    }

    fn inner_preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        match self {
            Self::Hash(a) => a.preprocessed(),
            Self::Sort(a) => a.preprocessed(),
            Self::Census(a) => a.preprocessed(),
            Self::Range(_) => RangeAir::preprocessed(),
            Self::Keccak(t) => t.preprocessed(),
        }
    }
}

impl<F: Field> BaseAir<F> for SelTable {
    fn width(&self) -> usize {
        self.inner_width() + RING_MAIN
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Hash(_) | Self::Sort(_) | Self::Census(_) => (0..self.inner_width()).collect(),
            Self::Range(_) => vec![],
            Self::Keccak(_) => KeccakTable::main_next_row_columns(),
        }
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        match self {
            Self::Keccak(_) => KeccakTable::max_constraint_degree(),
            _ => None,
        }
    }

    fn num_public_values(&self) -> usize {
        match self {
            Self::Hash(a) => a.num_public_values(),
            Self::Sort(_) | Self::Census(_) => NUM_PVS,
            Self::Range(_) | Self::Keccak(_) => 0,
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

    /// F1: no table reads a preprocessed next row; transition selectors are stored shifted.
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB: InteractionBuilder> Air<AB> for SelTable
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Hash(a) => a.eval(builder),
            Self::Sort(a) => a.eval(builder),
            Self::Census(a) => a.eval(builder),
            Self::Range(_) => RangeAir::eval(builder),
            Self::Keccak(t) => t.eval(builder),
        }
        // Gated here too, so the tests can show what the ring hides.
        if crate::groups::on(blind::BLIND_RING) {
            blind::eval_ring(builder, self.inner_width(), self.inner_preprocessed_width());
        }
    }
}

/// Writes the ring pairs into full-width traces, in instance order.
pub fn fill_ring(airs: &[SelTable], traces: &mut [RowMajorMatrix<Val>], rho: &RingValues) {
    for (i, (air, trace)) in airs.iter().zip(traces.iter_mut()).enumerate() {
        rho.fill(i, trace, air.inner_width());
    }
}
