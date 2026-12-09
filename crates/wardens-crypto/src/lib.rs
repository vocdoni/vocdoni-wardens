//! IO-free cryptographic primitives for the wardens PoC (spec D2, D3, D4).
//!
//! Every choice of an external crate is isolated here: Goldilocks arithmetic, Shamir
//! sharing, ML-KEM-768, Blake3 hashing, SHAKE256 masks and commitments, the lattice ring and
//! matrix, SLH-DSA and ML-DSA signatures.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod error;
pub mod field;
pub mod hash;
pub mod kem;
pub mod lattice;
pub mod rng;
pub mod shamir;
pub mod sig;

pub use error::CryptoError;
pub use field::{FP_BYTES, Fp, P};
pub use hash::{
    BALLOT_CTX_TAG, DOMAIN_PREFIX, Digest, SHAKE_KIND_SEED, SHAKE_KIND_STREAM, ballot_ctx, h,
    h_secret, lattice_seed, seed_header, shake_header, shake_keyed, warden_stream,
};
pub use kem::{CT_LEN, Ciphertext, EK_LEN, EncapsKey, KemDecapsKey, KemSeed, SEED_LEN, SharedKey};
pub use rng::{os_rng, random_bytes};
pub use shamir::{
    eval_poly, interpolate_at, lagrange_coefficients, reconstruct, share, share_with_coeffs,
};
pub use sig::{
    USER_PK_LEN, USER_SIG_LEN, UserPublicKey, UserSigningKey, WARDEN_PK_LEN, WARDEN_SIG_LEN,
    WARDEN_SK_LEN, WardenPublicKey, WardenSigningKey, signing_message,
};
