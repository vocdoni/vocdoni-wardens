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
    Tmss(tmss::TmssAir),
    Blake3(blake3::Blake3Table),
    /// Test stand-in for the `ballot_out` receiver, playing the verifier (F11).
    #[cfg(test)]
    BallotSink(ballot::BallotSink),
    /// Test stand-in for the `digest` receiver (T_sponge), playing the verifier.
    #[cfg(test)]
    DigestSink(tmss::DigestSink),
}

impl Table {
    /// Main width without the ring columns.
    pub fn inner_width(&self) -> usize {
        match self {
            Self::Ballot(a) => a.layout().width,
            Self::Tmss(a) => a.layout().width,
            Self::Blake3(_) => blake3::BLAKE3_WIDTH,
            #[cfg(test)]
            Self::BallotSink(_) | Self::DigestSink(_) => 0,
        }
    }

    /// Preprocessed width without the ring columns.
    pub fn inner_preprocessed_width(&self) -> usize {
        match self {
            Self::Ballot(_) => ballot::BALLOT_PRE_WIDTH,
            Self::Tmss(a) => a.pre_layout().width,
            Self::Blake3(_) => blake3::BLAKE3_PRE_WIDTH,
            #[cfg(test)]
            Self::BallotSink(s) => s.preprocessed_width(),
            #[cfg(test)]
            Self::DigestSink(_) => tmss::DigestSink::PRE_WIDTH,
        }
    }

    /// Trace height, fixed by the policy alone.
    pub fn height(&self) -> usize {
        match self {
            Self::Ballot(_) => ballot::BALLOT_HEIGHT,
            Self::Tmss(_) => tmss::TMSS_HEIGHT,
            Self::Blake3(_) => blake3::BLAKE3_HEIGHT,
            #[cfg(test)]
            Self::BallotSink(_) => ballot::BALLOT_HEIGHT,
            #[cfg(test)]
            Self::DigestSink(_) => tmss::TMSS_HEIGHT,
        }
    }

    fn inner_preprocessed<F: Field>(&self) -> Option<RowMajorMatrix<F>> {
        match self {
            Self::Ballot(_) => Some(ballot::ballot_preprocessed()),
            Self::Tmss(a) => Some(a.preprocessed()),
            Self::Blake3(t) => Some(t.preprocessed()),
            #[cfg(test)]
            Self::BallotSink(s) => Some(s.preprocessed()),
            #[cfg(test)]
            Self::DigestSink(s) => Some(s.preprocessed()),
        }
    }
}

impl<F: Field> BaseAir<F> for Table {
    fn width(&self) -> usize {
        self.inner_width() + RING_MAIN
    }

    /// F1: the own columns for tables with transition constraints (Tmss), `[]` otherwise.
    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Tmss(_) => (0..self.inner_width()).collect(),
            _ => vec![],
        }
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        match self {
            Self::Blake3(_) => <p3_blake3_air::Blake3Air as BaseAir<F>>::max_constraint_degree(
                &p3_blake3_air::Blake3Air {},
            ),
            _ => None,
        }
    }

    /// Only T_tmss has public values (F6).
    fn num_public_values(&self) -> usize {
        match self {
            Self::Tmss(a) => a.num_public_values(),
            _ => 0,
        }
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
            Self::Tmss(a) => a.eval(builder),
            Self::Blake3(t) => t.eval(builder),
            #[cfg(test)]
            Self::BallotSink(s) => s.eval(builder),
            #[cfg(test)]
            Self::DigestSink(s) => s.eval(builder),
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
