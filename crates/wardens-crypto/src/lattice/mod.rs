//! The lattice commitment's ring `F_p[X]/(X^256 + 1)` and its public matrix (spec rulings R1, R6,
//! R7). One implementation serves the wardens, the hub, the SDK and the STARK proofs.
//!
//! Operations on secret data (field arithmetic, the NTT, pointwise products, the sampler, commitments
//! and opening sums) are branch-free and index tables only by public positions; the matrix and
//! published aggregates are public and may be handled in variable time.
use shake::{ExtendableOutput, Shake256, Shake256Reader, Update, XofReader};
use thiserror::Error;

use crate::field::Fp;

mod cdt;
mod commit;
pub mod kat;
mod kat_vectors;
mod matrix;
mod ntt;
mod sampler;

pub use cdt::CDT;
pub use commit::{
    AggregateError, Commitment, CommitmentSum, MAX_COUNT, Opening, OpeningSum, PROFILE_LEN, check,
    check_aggregate, commit, decode_r, opens, profile_bytes,
};
pub use matrix::{Matrix, matrix_seed};
pub use ntt::{PSI, ZETAS, ZETAS_INV, intt, ntt, pointwise_acc};
pub use sampler::expand_r;

/// Ring degree.
pub const D: usize = 256;
/// MSIS rows of `A`.
pub const ROWS: usize = 5;
/// Randomness rank: polynomials in one opening `r`.
pub const RANK: usize = 18;
/// Bound on every coefficient of one opening's `r`.
pub const BOUND: i32 = 127;
/// Standard deviation of the coefficient sampler.
pub const SIGMA: u32 = 8;
/// The one lattice parameter profile.
pub const PROFILE_ID: u8 = 0x01;
/// Field elements of `t0` (NTT form).
pub const T0_LEN: usize = ROWS * D;
/// Encoded bytes of `t0`.
pub const T0_BYTES: usize = 8 * T0_LEN;
/// Coefficients of one opening `r`.
pub const R_LEN: usize = RANK * D;
/// Encoded bytes of an aggregate `R` (signed i32 coefficients).
pub const R_BYTES: usize = 4 * R_LEN;
/// Most message lanes `t1` carries (`MAX_FIELDS`). Each lane takes one of the ring's 256
/// coefficients; hiding and binding do not depend on the count.
pub const MAX_LANES: usize = 64;

/// Domain of [`matrix_seed`].
pub const DST_MATRIX_SEED: &[u8] = b"vocdoni-wardens v1 lattice-matrix-seed";
/// Domain of the matrix element streams.
pub const DST_MATRIX: &[u8] = b"vocdoni-wardens v1 lattice-matrix";
/// Domain of the opening sampler.
pub const DST_R: &[u8] = b"vocdoni-wardens v1 lattice-r";
/// Domain of [`kat_digest`], used by known-answer vectors only.
pub const DST_KAT: &[u8] = b"vocdoni-wardens v1 lattice-kat";

/// One ring element, in coefficient or NTT form.
pub type Poly = [Fp; D];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LatticeError {
    #[error("no invertible matrix in 256 counters")]
    MatrixRetries,
    #[error("wrong length")]
    Length,
    #[error("field element is not canonical (>= p)")]
    NonCanonical,
    #[error("lane count out of range")]
    Lanes,
    #[error("coefficient out of bound")]
    Bound,
    #[error("more openings than MAX_COUNT")]
    Count,
    #[error("opening sum overflow")]
    Overflow,
}

/// A SHAKE256 reader over `[len(dst)] ‖ dst ‖ parts`.
pub(crate) fn shake_dst(dst: &[u8], parts: &[&[u8]]) -> Shake256Reader {
    let mut xof = Shake256::default();
    // Every DST is shorter than 256 bytes; the length byte separates the domains.
    xof.update(&[dst.len() as u8]);
    xof.update(dst);
    for p in parts {
        xof.update(p);
    }
    xof.finalize_xof()
}

/// `SHAKE256([len(DST_KAT)] ‖ DST_KAT ‖ bytes)[0..32]`: digest of a known-answer vector.
pub fn kat_digest(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake_dst(DST_KAT, &[bytes]).read(&mut out);
    out
}

const _: () = assert!(
    DST_MATRIX_SEED.len() == 38
        && DST_MATRIX.len() == 33
        && DST_R.len() == 28
        && DST_KAT.len() < 256
);
const _: () = assert!(T0_LEN == 1280 && T0_BYTES == 10_240 && R_LEN == 4608 && R_BYTES == 18_432);
