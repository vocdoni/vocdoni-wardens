//! Bus registry (STATEMENT.md §BUS): names, tags and tuple widths. Each bus has one tuple width
//! (setup runs `check_bus_widths`) and each tag is unique within its bus.

pub use crate::blind::BLIND_BUS;

pub const BALLOT_OUT_BUS: &str = "ballot_out";
/// `range`: `(r)` for every coefficient of every T_ntt row, against T_range.
pub const RANGE_BUS: &str = "range";
/// `xfer`: `(TAG_XFER + c, i·m + j, r̂_{i,j}[c·w..(c+1)·w])`, T_ntt → T_prod.
pub const XFER_BUS: &str = "xfer";

/// `ballot_out`: `(TAG_BALLOT, weight, lane_0..lane_{L-1})`.
pub const TAG_BALLOT: u32 = 1;
/// `xfer`: `TAG_XFER + c` for chunk `c`.
pub const TAG_XFER: u32 = 0x2000;

pub const BLIND_WIDTH: usize = 2;
pub const RANGE_WIDTH: usize = 1;

/// `xfer` tuple width for chunks of `chunk` positions; uniform within one election.
pub const fn xfer_width(chunk: usize) -> usize {
    2 + chunk
}

/// `ballot_out` tuple width for `lanes` lanes; uniform within one election.
pub const fn ballot_out_width(lanes: usize) -> usize {
    2 + lanes
}
