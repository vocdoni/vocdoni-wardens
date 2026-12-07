//! Bus registry (STATEMENT.md §BUS): names, tags and tuple widths. Each bus has one tuple width
//! (`stark::setup` runs `check_bus_widths`) and each tag is unique within its bus.

pub use crate::blind::BLIND_BUS;

pub const BALLOT_OUT_BUS: &str = "ballot_out";
pub const KECCAK_BUS: &str = "keccak";

/// `ballot_out`: `(TAG_BALLOT, weight, lane_0..lane_{L-1})`.
pub const TAG_BALLOT: u32 = 1;
/// `keccak`: `TAG_KECCAK + 64·perm + 2·lane + io` (io 0 in, 1 out).
pub const TAG_KECCAK: u32 = 0x1000;

pub const BLIND_WIDTH: usize = 2;
pub const KECCAK_WIDTH: usize = 5;

/// `ballot_out` tuple width for `lanes` lanes; uniform within one election.
pub const fn ballot_out_width(lanes: usize) -> usize {
    2 + lanes
}
