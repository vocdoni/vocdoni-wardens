//! IO-free protocol core (spec D2-D7, D9 wire types). No tokio, sqlite or HTTP here.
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

pub mod batch;
pub mod ceremony;
pub mod complaint;
#[cfg(feature = "test-complaints")]
pub mod complaint_testing;
pub mod encoding;
pub mod error;
pub mod freeze;
pub mod package;
pub mod parallel;
pub mod params;
pub mod selection;
pub mod session;
pub mod state;
pub mod tags;
pub mod tally;
pub mod tally_proof;
#[cfg(feature = "test-complaints")]
pub mod testing;
pub mod transfer;
pub mod validator;
pub mod wire;
pub mod zero;

pub use wardens_crypto as crypto;
pub use wardens_crypto::Digest;

/// `election_id` (D3).
pub type ElectionId = [u8; 32];
/// `H("warden-id", slh_pk)` (D2).
pub type WardenId = [u8; 32];
/// `H("voter-id", mldsa_pk)` (D2).
pub type VoterId = [u8; 32];
