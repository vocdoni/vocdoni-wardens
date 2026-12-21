//! The `Table` enum every shard proof proves (`prove_batch` takes one AIR type):
//! `T_fold` replays every sumcheck round of every ballot, `T_io` is the stand-in for the
//! terminal-identity table that will provide each sumcheck's initial claim and consume its
//! final value (STATEMENT.md "Tables", "Status").

pub mod fold;
pub mod io;

use p3_air::{Air, BaseAir};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use crate::config::{MIN_TABLE_HEIGHT, Val};

/// Height of a table using `rows` rows: the next power of two, at least `MIN_TABLE_HEIGHT`.
pub(crate) fn height(rows: usize) -> usize {
    rows.next_power_of_two().max(MIN_TABLE_HEIGHT)
}

/// The bus between the fold table and the claim provider: `(ballot, sumcheck, direction,
/// value_a, value_b)` with direction `0` for a sumcheck's initial claim and `1` for its final
/// value (STATEMENT.md "Tables").
pub const SC_IO_BUS: &str = "sc_io";
pub const SC_IO_WIDTH: usize = 5;

#[derive(Clone, Debug)]
pub enum Table {
    /// Boxed: its Lagrange constants make it far larger than `Io`.
    Fold(Box<fold::FoldAir>),
    Io(io::IoAir),
}

impl Table {
    pub fn height(&self) -> usize {
        match self {
            Self::Fold(a) => a.height(),
            Self::Io(a) => a.height(),
        }
    }
}

impl BaseAir<Val> for Table {
    fn width(&self) -> usize {
        match self {
            Self::Fold(_) => fold::FOLD_WIDTH,
            Self::Io(_) => io::IO_WIDTH,
        }
    }

    /// Only the fold table reads a next row: the next round's claim.
    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Fold(_) => vec![fold::COL_CLAIM, fold::COL_CLAIM + 1],
            Self::Io(_) => vec![],
        }
    }

    /// The fold table carries the shard's public words (`shard::PUBLIC_WORDS`), which p3's
    /// challenger absorbs before any commitment: the domain, the versions and the shape.
    fn num_public_values(&self) -> usize {
        match self {
            Self::Fold(_) => crate::shard::PUBLIC_WORDS,
            Self::Io(_) => 0,
        }
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Val>> {
        Some(match self {
            Self::Fold(a) => a.preprocessed(),
            Self::Io(a) => a.preprocessed(),
        })
    }

    fn preprocessed_width(&self) -> usize {
        match self {
            Self::Fold(_) => fold::FOLD_PRE_WIDTH,
            Self::Io(_) => io::IO_PRE_WIDTH,
        }
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB: InteractionBuilder<F = Val>> Air<AB> for Table {
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Fold(a) => a.eval(builder),
            Self::Io(a) => a.eval(builder),
        }
    }
}
