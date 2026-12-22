//! The ballot statement's table layout under each proof suite (STATEMENT.md §R-NTT): the NTT
//! stages T_ntt holds, T_prod's chunk width and T_ntt's LogUp packing. The circuit builds its
//! tables from it and `cost` estimates their memory; no proof chooses it.

use wardens_crypto::lattice::D;

use crate::params::StarkElectionParams;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// NTT stages in the AIR: T_ntt holds the input and the output of every stage but the last,
    /// and sends the last as linear expressions of its input.
    pub stages: usize,
    /// `log2` of the chunk width: T_prod has one row per warden and chunk of NTT positions.
    pub chunk_log: usize,
    /// LogUp packing budget of T_ntt: its 256 range lookups share aux columns.
    pub pack: usize,
}

impl Layout {
    /// NTT positions per T_prod row.
    pub const fn chunk(&self) -> usize {
        1 << self.chunk_log
    }

    /// T_prod rows per warden.
    pub const fn chunks(&self) -> usize {
        D >> self.chunk_log
    }
}

/// The layout of the `0xB5` and `0xB6` ballot statements.
pub const LAYOUT_B6: Layout = Layout {
    stages: 2,
    chunk_log: 4,
    pack: 4,
};

/// The layout of the `0xB7` ballot statement with chunks of `2^chunk_log` positions.
pub const fn layout_b7(chunk_log: usize) -> Layout {
    Layout {
        stages: 2,
        chunk_log,
        pack: 8,
    }
}

/// The layout of `p`'s statement, fixed by its suite (`validate` admits no other than these).
/// At `0xB7` T_prod takes chunks of 8 when the prover-memory estimate with them is within the
/// browser budget, else chunks of 16 (`cost::b7_chunk_log`).
pub fn layout(p: &StarkElectionParams) -> Layout {
    match p.suite()[0] {
        0xB7 => layout_b7(crate::cost::b7_chunk_log(p)),
        _ => LAYOUT_B6,
    }
}
