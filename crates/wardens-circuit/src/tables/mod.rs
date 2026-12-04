//! The `Table` enum every batch proves (`prove_batch` takes one AIR type) and its blind-ring
//! wrapper: each variant's own columns come first, then the ring's `RING_MAIN` main and
//! `RING_PRE` preprocessed columns (`crate::blind`). No table is outside the ring.

pub mod ballot;
pub mod blake3;
pub mod keccak;
pub mod poly;
pub mod pubdata;
pub mod sib;
pub mod sponge;
pub mod tmss;

use p3_air::{Air, BaseAir};
use p3_field::Field;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use crate::blind::{self, RING_MAIN, RING_PRE, RingValues};
use crate::config::Val;

#[derive(Clone, Debug)]
pub enum Table {
    Ballot(ballot::BallotAir),
    /// Test stand-in for the `ballot_out` receiver, playing the verifier (F11).
    #[cfg(test)]
    BallotSink(ballot::BallotSink),
}

impl Table {
    /// Main width without the ring columns.
    pub fn inner_width(&self) -> usize {
        match self {
            Self::Ballot(a) => a.layout().width,
            #[cfg(test)]
            Self::BallotSink(_) => 0,
        }
    }

    /// Preprocessed width without the ring columns.
    pub fn inner_preprocessed_width(&self) -> usize {
        match self {
            Self::Ballot(_) => ballot::BALLOT_PRE_WIDTH,
            #[cfg(test)]
            Self::BallotSink(s) => s.preprocessed_width(),
        }
    }

    /// Trace height, fixed by the policy alone.
    pub fn height(&self) -> usize {
        match self {
            Self::Ballot(_) => ballot::BALLOT_HEIGHT,
            #[cfg(test)]
            Self::BallotSink(_) => ballot::BALLOT_HEIGHT,
        }
    }

    fn inner_preprocessed<F: Field>(&self) -> Option<RowMajorMatrix<F>> {
        match self {
            Self::Ballot(_) => Some(ballot::ballot_preprocessed()),
            #[cfg(test)]
            Self::BallotSink(s) => Some(s.preprocessed()),
        }
    }
}

impl<F: Field> BaseAir<F> for Table {
    fn width(&self) -> usize {
        self.inner_width() + RING_MAIN
    }

    /// F1: `[]` for tables without transition constraints (Ballot).
    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(blind::with_ring_preprocessed(
            self.inner_preprocessed(),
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

impl<AB: InteractionBuilder> Air<AB> for Table
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Ballot(a) => a.eval(builder),
            #[cfg(test)]
            Self::BallotSink(s) => s.eval(builder),
        }
        blind::eval_ring(builder, self.inner_width(), self.inner_preprocessed_width());
    }
}

/// Writes the ring values into full-width traces; `rho` holds one pair per table, in instance
/// order (= ring order).
pub fn fill_ring(airs: &[Table], traces: &mut [RowMajorMatrix<Val>], rho: &RingValues) {
    for (i, (air, trace)) in airs.iter().zip(traces.iter_mut()).enumerate() {
        rho.fill(i, trace, air.inner_width());
    }
}
