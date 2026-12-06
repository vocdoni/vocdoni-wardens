//! IO-free cryptographic primitives for the masked Shamir wardens PoC (spec D2, D3, D4).
//!
//! Every choice of an external crate is isolated here: Goldilocks arithmetic, Shamir
//! sharing, ML-KEM-768, Blake3 hashing, SHAKE256 masks and commitments, SLH-DSA and ML-DSA
//! signatures.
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
pub mod rng;
pub mod seal;
pub mod shamir;
pub mod sig;

pub use error::CryptoError;
pub use field::{FP_BYTES, Fp, P};
pub use hash::{
    BALLOT_CTX_TAG, DOMAIN_PREFIX, Digest, SHAKE_KIND_FLAG_KEY, SHAKE_KIND_FLAG_PAD,
    SHAKE_KIND_FLAG_TAG, SHAKE_KIND_HANDLE, SHAKE_KIND_STREAM, SHAKE_KIND_VOTER_ID,
    SHAKE_KIND_ZERO_HANDLE, ballot_ctx, flag_key, flag_pad, flag_tag, h, h_secret, handle,
    shake_header, shake_keyed, voter_id_from_secret, warden_stream, zero_handle,
};
pub use kem::{CT_LEN, Ciphertext, EK_LEN, EncapsKey, KemDecapsKey, KemSeed, SEED_LEN, SharedKey};
pub use rng::{os_rng, random_bytes};
pub use seal::{seal, unseal};
pub use shamir::{
    eval_poly, interpolate_at, lagrange_coefficients, reconstruct, share, share_with_coeffs,
};
pub use sig::{
    USER_PK_LEN, USER_SIG_LEN, UserPublicKey, UserSigningKey, WARDEN_PK_LEN, WARDEN_SIG_LEN,
    WARDEN_SK_LEN, WardenPublicKey, WardenSigningKey, signing_message,
};
