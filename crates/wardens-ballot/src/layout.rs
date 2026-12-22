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

/// The layout of `p`'s statement, fixed by its suite: every suite `validate` admits (`0xB5`,
/// `0xB6`) has [`LAYOUT_B6`].
pub fn layout(_p: &StarkElectionParams) -> Layout {
    LAYOUT_B6
}
