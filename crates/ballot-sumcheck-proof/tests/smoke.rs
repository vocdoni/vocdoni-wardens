//! Crate loads and the two profiles carry the version bytes the spec fixes.

use ballot_sumcheck_proof::DOMAIN;
use ballot_sumcheck_proof::config::{B4, B16};

#[test]
fn profile_version_bytes_are_pinned() {
    assert_eq!((B16.version, B4.version), (0x41, 0x42));
    assert_ne!(B16.version, B4.version);
    assert!(DOMAIN.starts_with("vocdoni-wardens sumcheck v0"));
}

#[test]
fn b16_matches_the_stark_fri_profile() {
    // The STARK's own P16x4 (crates/wardens-circuit/src/config.rs): log_blowup 4,
    // 46 queries, 16-bit PoW, final poly len 16, arity 4. B16 must match for the
    // benchmark comparison to be at identical FRI.
    assert_eq!(
        (
            B16.log_blowup,
            B16.num_queries,
            B16.query_pow_bits,
            B16.log_final_poly_len,
            B16.max_log_arity
        ),
        (4, 46, 16, 4, 2)
    );
}
