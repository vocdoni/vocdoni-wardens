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

pub mod admission;
pub mod batch;
pub mod body;
pub mod ceremony;
pub mod complaint;
#[cfg(feature = "test-complaints")]
pub mod complaint_testing;
pub mod counted;
pub mod credential;
pub mod encoding;
pub mod error;
pub mod freeze;
pub mod group;
pub mod metadata;
pub mod package;
pub mod parallel;
pub mod params;
pub mod proofs;
pub mod session;
pub mod state;
pub mod tags;
pub mod tally;
pub mod transfer;
pub mod vacuum;
pub mod validator;
pub mod wire;

pub use wardens_crypto as crypto;
pub use wardens_crypto::Digest;

/// `election_id` (D3).
pub type ElectionId = [u8; 32];
/// `H("warden-id", slh_pk)` (D2).
pub type WardenId = [u8; 32];
/// `H("voter-id", mldsa_pk)` (D2).
pub type VoterId = [u8; 32];
