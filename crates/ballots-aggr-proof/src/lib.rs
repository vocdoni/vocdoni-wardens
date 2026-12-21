//! One batch STARK over the verification of many `ballot-sumcheck-proof` proofs: a shard of
//! `k` ballots becomes one proof whose tables replay the source verifier (STATEMENT.md). This
//! is the first milestone: the sumcheck folds of every ballot are in-circuit (`SC-FOLD-*`),
//! the transcript, the terminal identities and the PCS openings are not yet, so a shard proof
//! does not stand on its own (STATEMENT.md "Status").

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

pub mod config;
pub mod groups;
pub mod kexpr;
pub mod public_column;
pub mod schedule;
pub mod shard;
pub mod stark;
#[cfg(test)]
mod statement_tests;
pub mod tables;
pub mod wire;

/// Domain string of the shard proof's own transcript, absorbed before anything else by
/// p3's challenger through the proof's public values (STATEMENT.md "Transcript").
pub const DOMAIN: &str = "vocdoni-wardens ballots-aggr v0";
