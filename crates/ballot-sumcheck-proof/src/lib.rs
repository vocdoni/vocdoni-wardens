//! Sumcheck-based proof of the ballot STATEMENT: one Möbius-polynomial PCS commitment, five
//! Libra-masked zero-checks and a univariate sumcheck U-LIN. STATEMENT.md and the crate's own
//! `STATEMENT.md` state the relation and the FRI profiles.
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

pub mod ballot;
pub mod bounded;
pub mod claims;
pub mod config;
pub mod field;
pub mod groups;
pub mod layout;
pub mod linear;
pub mod linmap;
pub mod lookup;
pub mod mle;
pub mod pcs;
pub mod prover;
#[cfg(test)]
mod security;
#[cfg(test)]
mod statement_tests;
pub mod sumcheck;
pub mod transcript;
pub mod verifier;
pub mod wire;
pub mod witness;
pub mod zerocheck;

/// Crate identifier, absorbed into the Fiat-Shamir transcript.
pub const DOMAIN: &str = "vocdoni-wardens sumcheck v0";
