//! The `Table` enum every batch proves (`prove_batch` takes one AIR type) and its blind-ring
//! wrapper: each variant's own columns come first, then the ring's `RING_MAIN` main and
//! `RING_PRE` preprocessed columns (`crate::blind`). No table is outside the ring.

pub mod ballot;
pub mod ntt;
pub mod prod;
pub mod range;

use std::borrow::Cow;

use p3_air::{Air, BaseAir};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use crate::blind::{self, RING_MAIN, RING_PRE, RingValues};
use crate::config::{MIN_TABLE_HEIGHT, Val};

/// Height of a table using `rows` rows: the next power of two, at least `MIN_TABLE_HEIGHT`.
pub(crate) fn height(rows: usize) -> usize {
    rows.next_power_of_two().max(MIN_TABLE_HEIGHT)
}

#[derive(Clone, Debug)]
pub enum Table {
    Ballot(ballot::BallotAir),
    Ntt(ntt::NttAir),
    Prod(prod::ProdAir),
    Range(range::RangeAir),
    /// Test stand-in for the `ballot_out` receiver, playing the verifier.
    #[cfg(test)]
    BallotSink(ballot::BallotSink),
}

impl Table {
    /// Main width without the ring columns.
    pub fn inner_width(&self) -> usize {
        match self {
            Self::Ballot(a) => a.layout().width,
            Self::Ntt(a) => a.width(),
            Self::Prod(a) => a.layout().width,
            Self::Range(_) => range::RANGE_WIDTH,
            #[cfg(test)]
            Self::BallotSink(_) => 0,
        }
    }

    /// Preprocessed width without the ring columns.
    pub fn inner_preprocessed_width(&self) -> usize {
        match self {
            Self::Ballot(_) => ballot::BALLOT_PRE_WIDTH,
            Self::Ntt(_) => ntt::NTT_PRE_WIDTH,
            Self::Prod(a) => a.pre_width(),
            Self::Range(_) => range::RANGE_PRE_WIDTH,
            #[cfg(test)]
            Self::BallotSink(s) => s.preprocessed_width(),
        }
    }

    /// Trace height, fixed by the policy alone.
    pub fn height(&self) -> usize {
        match self {
            Self::Ballot(_) => ballot::BALLOT_HEIGHT,
            Self::Ntt(a) => a.height(),
            Self::Prod(a) => a.height(),
            Self::Range(a) => a.height(),
            #[cfg(test)]
            Self::BallotSink(_) => ballot::BALLOT_HEIGHT,
        }
    }

    fn inner_preprocessed(&self) -> RowMajorMatrix<Val> {
        match self {
            Self::Ballot(_) => ballot::ballot_preprocessed(),
            Self::Ntt(a) => a.preprocessed(),
            Self::Prod(a) => a.preprocessed(),
            Self::Range(a) => a.preprocessed(),
            #[cfg(test)]
            Self::BallotSink(s) => s.preprocessed(),
        }
    }
}

impl BaseAir<Val> for Table {
    fn width(&self) -> usize {
        self.inner_width() + RING_MAIN
    }

    /// T_prod's accumulator, coefficient and weight columns, the only next-row reads.
    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Prod(a) => {
                let l = a.layout();
                (l.acc1..l.width).collect()
            }
            _ => vec![],
        }
    }

    /// Only T_prod has public values.
    fn num_public_values(&self) -> usize {
        match self {
            Self::Prod(a) => a.num_public_values(),
            _ => 0,
        }
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Val>> {
        Some(blind::with_ring_preprocessed(
            Some(self.inner_preprocessed()),
            self.height(),
        ))
    }

    fn preprocessed_width(&self) -> usize {
        self.inner_preprocessed_width() + RING_PRE
    }

    /// No table reads a preprocessed next row.
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    /// Only T_prod has periodic columns: public matrix data of period `C`.
    fn num_periodic_columns(&self) -> usize {
        match self {
            Self::Prod(a) => a.num_periodic(),
            _ => 0,
        }
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        match self {
            Self::Prod(a) => Cow::Borrowed(a.periodic()),
            _ => Cow::Borrowed(&[]),
        }
    }
}

impl<AB: InteractionBuilder<F = Val>> Air<AB> for Table {
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Ballot(a) => a.eval(builder),
            Self::Ntt(a) => a.eval(builder),
            Self::Prod(a) => a.eval(builder),
            Self::Range(a) => a.eval(builder),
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
