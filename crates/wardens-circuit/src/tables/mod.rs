//! The `Table` enum every batch proves (`prove_batch` takes one AIR type) and its blind-ring
//! wrapper: each variant's own columns come first, then the ring's `RING_MAIN` main and
//! `RING_PRE` preprocessed columns (`crate::blind`). No table is outside the ring.

pub mod ballot;
pub mod blake3;
pub mod keccak;
pub mod poly;
#[cfg(test)]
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
    Keccak(keccak::KeccakTable),
    Sponge(sponge::SpongeAir),
    Sib(sib::SibAir),
    Poly(poly::PolyAir),
    /// Test stand-in for the `c_coef` sender, playing the verifier.
    #[cfg(test)]
    PubC(pubdata::PubCAir),
    /// Test stand-in for the `w1` receiver, playing the verifier.
    #[cfg(test)]
    PubW1(pubdata::PubW1Air),
    /// Test stand-in for the `ballot_out` receiver, playing the verifier (F11).
    #[cfg(test)]
    BallotSink(ballot::BallotSink),
    /// Test stand-in for the `digest` receiver (T_sponge), playing the verifier.
    #[cfg(test)]
    DigestSink(tmss::DigestSink),
    /// Test stand-in for the `digest` and `w1` senders of T_sponge, playing the verifier.
    #[cfg(test)]
    SpongeFeed(sponge::Feed),
    /// Test stand-in for T_sib's neighbours (sign lane, bytes, `c` receiver), playing the verifier.
    #[cfg(test)]
    SibFeed(sib::Feed),
}

impl Table {
    /// Main width without the ring columns.
    pub fn inner_width(&self) -> usize {
        match self {
            Self::Ballot(a) => a.layout().width,
            Self::Tmss(a) => a.layout().width,
            Self::Blake3(_) => blake3::BLAKE3_WIDTH,
            Self::Keccak(_) => keccak::KECCAK_WIDTH,
            Self::Sponge(_) => sponge::SPONGE_WIDTH,
            Self::Sib(_) => sib::SIB_WIDTH,
            Self::Poly(_) => poly::POLY_WIDTH,
            #[cfg(test)]
            Self::PubC(_) | Self::PubW1(_) => 0,
            #[cfg(test)]
            Self::BallotSink(_) | Self::DigestSink(_) | Self::SpongeFeed(_) | Self::SibFeed(_) => 0,
        }
    }

    /// Preprocessed width without the ring columns.
    pub fn inner_preprocessed_width(&self) -> usize {
        match self {
            Self::Ballot(_) => ballot::BALLOT_PRE_WIDTH,
            Self::Tmss(a) => a.pre_layout().width,
            Self::Blake3(_) => blake3::BLAKE3_PRE_WIDTH,
            Self::Keccak(_) => keccak::KECCAK_PRE_WIDTH,
            Self::Sponge(_) => sponge::SPONGE_PRE_WIDTH,
            Self::Sib(_) => sib::SIB_PRE_WIDTH,
            Self::Poly(_) => poly::POLY_PRE_WIDTH,
            #[cfg(test)]
            Self::PubC(_) => pubdata::PUBC_PRE_WIDTH,
            #[cfg(test)]
            Self::PubW1(_) => pubdata::PUBW1_PRE_WIDTH,
            #[cfg(test)]
            Self::BallotSink(s) => s.preprocessed_width(),
            #[cfg(test)]
            Self::DigestSink(_) => tmss::DigestSink::PRE_WIDTH,
            #[cfg(test)]
            Self::SpongeFeed(_) => sponge::Feed::PRE_WIDTH,
            #[cfg(test)]
            Self::SibFeed(_) => sib::Feed::PRE_WIDTH,
        }
    }

    /// Trace height, fixed by the policy alone.
    pub fn height(&self) -> usize {
        match self {
            Self::Ballot(_) => ballot::BALLOT_HEIGHT,
            Self::Tmss(_) => tmss::TMSS_HEIGHT,
            Self::Blake3(_) => blake3::BLAKE3_HEIGHT,
            Self::Keccak(_) => keccak::KECCAK_HEIGHT,
            Self::Sponge(_) => sponge::SPONGE_HEIGHT,
            Self::Sib(_) => sib::SIB_HEIGHT,
            Self::Poly(_) => poly::POLY_HEIGHT,
            #[cfg(test)]
            Self::PubC(_) => pubdata::PUBC_HEIGHT,
            #[cfg(test)]
            Self::PubW1(_) => pubdata::PUBW1_HEIGHT,
            #[cfg(test)]
            Self::BallotSink(_) => ballot::BALLOT_HEIGHT,
            #[cfg(test)]
            Self::DigestSink(_) => tmss::TMSS_HEIGHT,
            #[cfg(test)]
            Self::SpongeFeed(_) => sponge::Feed::HEIGHT,
            #[cfg(test)]
            Self::SibFeed(_) => sib::Feed::HEIGHT,
        }
    }

    fn inner_preprocessed<F: Field>(&self) -> Option<RowMajorMatrix<F>> {
        match self {
            Self::Ballot(_) => Some(ballot::ballot_preprocessed()),
            Self::Tmss(a) => Some(a.preprocessed()),
            Self::Blake3(t) => Some(t.preprocessed()),
            Self::Keccak(t) => Some(t.preprocessed()),
            Self::Sponge(t) => Some(t.preprocessed()),
            Self::Sib(t) => Some(t.preprocessed()),
            Self::Poly(_) => Some(poly::poly_preprocessed()),
            #[cfg(test)]
            Self::PubC(t) => Some(t.preprocessed()),
            #[cfg(test)]
            Self::PubW1(t) => Some(t.preprocessed()),
            #[cfg(test)]
            Self::BallotSink(s) => Some(s.preprocessed()),
            #[cfg(test)]
            Self::DigestSink(s) => Some(s.preprocessed()),
            #[cfg(test)]
            Self::SpongeFeed(s) => Some(s.preprocessed()),
            #[cfg(test)]
            Self::SibFeed(s) => Some(s.preprocessed()),
        }
    }
}

impl<F: Field> BaseAir<F> for Table {
    fn width(&self) -> usize {
        self.inner_width() + RING_MAIN
    }

    /// F1: the own columns for tables with transition constraints (Tmss, Sponge, Sib, Poly),
    /// `KeccakAir`'s list for Keccak, `[]` otherwise.
    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Tmss(_) | Self::Sponge(_) | Self::Sib(_) | Self::Poly(_) => {
                (0..self.inner_width()).collect()
            }
            Self::Keccak(_) => keccak::KeccakTable::main_next_row_columns(),
            _ => vec![],
        }
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        match self {
            Self::Blake3(_) => <p3_blake3_air::Blake3Air as BaseAir<F>>::max_constraint_degree(
                &p3_blake3_air::Blake3Air {},
            ),
            Self::Keccak(_) => keccak::KeccakTable::max_constraint_degree(),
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
            Self::Keccak(t) => t.eval(builder),
            Self::Sponge(t) => t.eval(builder),
            Self::Sib(t) => t.eval(builder),
            Self::Poly(a) => a.eval(builder),
            #[cfg(test)]
            Self::PubC(t) => t.eval(builder),
            #[cfg(test)]
            Self::PubW1(t) => t.eval(builder),
            #[cfg(test)]
            Self::BallotSink(s) => s.eval(builder),
            #[cfg(test)]
            Self::DigestSink(s) => s.eval(builder),
            #[cfg(test)]
            Self::SpongeFeed(s) => s.eval(builder),
            #[cfg(test)]
            Self::SibFeed(s) => s.eval(builder),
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
