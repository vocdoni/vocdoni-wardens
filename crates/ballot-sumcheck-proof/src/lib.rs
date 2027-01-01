//! Sumcheck-based proof of the ballot STATEMENT: one flat committed witness, five
//! Libra-masked zero-checks and the linear claims bound through U-LIN (p3's FRI) or a
//! collapse sumcheck (Basefold, Ligero, WHIR) behind the `pcs::Pcs` trait. The crate's
//! `STATEMENT.md` states the relation, the backends and the profiles.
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

pub mod bounded;
pub mod config;
pub mod field;
pub mod groups;
pub mod linear;
pub mod mle;
pub mod pcs;
pub mod prover;
pub mod record;
#[cfg(test)]
mod security;
pub mod statement;
pub mod sumcheck;
pub mod transcript;
pub mod verifier;
pub mod wire;
pub mod witness;
pub mod zerocheck;

/// Crate identifier, absorbed into the Fiat-Shamir transcript.
pub const DOMAIN: &str = "vocdoni-wardens sumcheck v1";
