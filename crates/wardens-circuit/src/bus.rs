//! Bus registry (STATEMENT.md §BUS): names, tags and tuple widths. Each bus has one tuple width
//! (`stark::setup` runs `check_bus_widths`) and each tag is unique within its bus.

pub use crate::blind::BLIND_BUS;

pub const BALLOT_OUT_BUS: &str = "ballot_out";
pub const BLAKE3_BUS: &str = "blake3";
pub const DIGEST_BUS: &str = "digest";
pub const KECCAK_BUS: &str = "keccak";
pub const W1_BUS: &str = "w1";
pub const SIB_SIGN_BUS: &str = "sib_sign";
pub const SIB_BYTE_BUS: &str = "sib_byte";
pub const C_COEF_BUS: &str = "c_coef";
pub const CTILDE_BUS: &str = "ctilde";

/// `ballot_out`: `(TAG_BALLOT, weight, lane_0..lane_{L-1})`.
pub const TAG_BALLOT: u32 = 1;
/// `digest`: `TAG_DIGEST + w`, `w < 8`.
pub const TAG_DIGEST: u32 = 0x100;
/// `w1`: `TAG_W1 + 64·i + g`, `g < 64`.
pub const TAG_W1: u32 = 0x200;
/// `sib_sign`: one tag.
pub const TAG_SIGN: u32 = 0x400;
/// `sib_byte`: `TAG_SIBB + idx`, `idx < 136`.
pub const TAG_SIBB: u32 = 0x500;
/// `c_coef`: `TAG_C + m`, `m < 256`.
pub const TAG_C: u32 = 0x600;
/// `ctilde`: `TAG_CT + lane`, `lane < 6`.
pub const TAG_CT: u32 = 0x700;
/// `keccak`: `TAG_KECCAK + 64·perm + 2·lane + io` (io 0 in, 1 out).
pub const TAG_KECCAK: u32 = 0x1000;

pub const BLIND_WIDTH: usize = 2;
pub const BLAKE3_WIDTH: usize = 44;
pub const DIGEST_WIDTH: usize = 2;
pub const KECCAK_WIDTH: usize = 5;
pub const W1_WIDTH: usize = 2;
pub const SIB_SIGN_WIDTH: usize = 5;
pub const SIB_BYTE_WIDTH: usize = 2;
pub const C_COEF_WIDTH: usize = 2;
pub const CTILDE_WIDTH: usize = 5;

/// `ballot_out` tuple width for `lanes` lanes; uniform within one election.
pub const fn ballot_out_width(lanes: usize) -> usize {
    2 + lanes
}
