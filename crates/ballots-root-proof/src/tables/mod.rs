//! The root proof's tables: `T_gate` executes the gate program of every shard
//! (STATEMENT.md "Tables").

pub mod gate;

use ballots_aggr_proof::config::{MIN_TABLE_HEIGHT, Val};
use p3_air::{Air, BaseAir};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

pub(crate) fn height(rows: usize) -> usize {
    rows.next_power_of_two().max(MIN_TABLE_HEIGHT)
}

/// The wire bus: `(shard, wire, value_a, value_b)`. A gate provides its output wire with its
/// fan-out as multiplicity and requires each input wire once.
pub const WIRE_BUS: &str = "wire";
pub const WIRE_WIDTH: usize = 4;

#[derive(Clone, Debug)]
pub enum Table {
    Gate(Box<gate::GateAir>),
}

impl Table {
    pub fn height(&self) -> usize {
        match self {
            Self::Gate(a) => a.height(),
        }
    }
}

impl BaseAir<Val> for Table {
    fn width(&self) -> usize {
        match self {
            Self::Gate(_) => gate::GATE_WIDTH,
        }
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    fn num_public_values(&self) -> usize {
        match self {
            Self::Gate(a) => a.public_words,
        }
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Val>> {
        Some(match self {
            Self::Gate(a) => a.preprocessed(),
        })
    }

    fn preprocessed_width(&self) -> usize {
        match self {
            Self::Gate(_) => gate::GATE_PRE_WIDTH,
        }
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB: InteractionBuilder<F = Val>> Air<AB> for Table {
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Gate(a) => a.eval(builder),
        }
    }
}
