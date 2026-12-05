//! The three tables of a complaint proof, in ring order: T_cpoly, T_hash, T_keccak (the ballot
//! circuit's wrapper of the upstream `KeccakAir`). Each carries the blind ring columns after its
//! own, as `circuit::tables::Table` does.

use circuit::blind::{self, RING_MAIN, RING_PRE, RingValues};
use circuit::tables::keccak::{KECCAK_PRE_WIDTH, KECCAK_WIDTH, KeccakTable};
use p3_air::{Air, BaseAir};
use p3_field::Field;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use crate::Val;
use crate::cpoly::{CPOLY_HEIGHT, CPOLY_PRE_WIDTH, CPOLY_PUBLIC_VALUES, CPOLY_WIDTH, CpolyAir};
use crate::hash::{HASH_HEIGHT, HASH_PRE_WIDTH, HASH_WIDTH, HashAir};

#[derive(Clone, Debug)]
pub enum CplTable {
    Cpoly(CpolyAir),
    Hash(HashAir),
    Keccak(KeccakTable),
}

impl CplTable {
    pub fn inner_width(&self) -> usize {
        match self {
            Self::Cpoly(_) => CPOLY_WIDTH,
            Self::Hash(_) => HASH_WIDTH,
            Self::Keccak(_) => KECCAK_WIDTH,
        }
    }

    pub fn inner_preprocessed_width(&self) -> usize {
        match self {
            Self::Cpoly(_) => CPOLY_PRE_WIDTH,
            Self::Hash(_) => HASH_PRE_WIDTH,
            Self::Keccak(_) => KECCAK_PRE_WIDTH,
        }
    }

    pub fn height(&self) -> usize {
        match self {
            Self::Cpoly(_) => CPOLY_HEIGHT,
            Self::Hash(_) => HASH_HEIGHT,
            Self::Keccak(t) => t.height(),
        }
    }

    fn inner_preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        match self {
            Self::Cpoly(a) => a.preprocessed(),
            Self::Hash(a) => a.preprocessed(),
            Self::Keccak(t) => t.preprocessed(),
        }
    }
}

impl<F: Field> BaseAir<F> for CplTable {
    fn width(&self) -> usize {
        self.inner_width() + RING_MAIN
    }

    /// All own columns of the tables with transitions (F1); `KeccakAir`'s list for T_keccak.
    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Cpoly(_) => (0..CPOLY_WIDTH).collect(),
            Self::Hash(_) => vec![],
            Self::Keccak(_) => KeccakTable::main_next_row_columns(),
        }
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        match self {
            Self::Keccak(_) => KeccakTable::max_constraint_degree(),
            _ => None,
        }
    }

    /// Only T_cpoly has public values: the statement digest, bound by the transcript.
    fn num_public_values(&self) -> usize {
        match self {
            Self::Cpoly(_) => CPOLY_PUBLIC_VALUES,
            _ => 0,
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

impl<AB: InteractionBuilder> Air<AB> for CplTable
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Cpoly(a) => a.eval(builder),
            Self::Hash(a) => a.eval(builder),
            Self::Keccak(t) => t.eval(builder),
        }
        // Gated here too, so the tests can show what the ring hides.
        if crate::groups::on(blind::BLIND_RING) {
            blind::eval_ring(builder, self.inner_width(), self.inner_preprocessed_width());
        }
    }
}

/// Writes the ring pairs into full-width traces, in instance order.
pub fn fill_ring(airs: &[CplTable], traces: &mut [RowMajorMatrix<Val>], rho: &RingValues) {
    for (i, (air, trace)) in airs.iter().zip(traces.iter_mut()).enumerate() {
        rho.fill(i, trace, air.inner_width());
    }
}
