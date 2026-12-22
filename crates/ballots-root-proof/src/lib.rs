//! The second recursion level: one batch STARK over `n` shard proofs of
//! `ballots-aggr-proof`. A gate table executes, for every shard proof, the field arithmetic
//! of the batch-STARK verifier: the Lagrange selectors at `ζ`, the `α`-folded constraints of
//! the shard's tables (LogUp included), the quotient recomposition and the final identity
//! (STATEMENT.md). First milestone: the openings and challenges the gates consume come from a
//! native replay of the shard's transcript and are not yet bound in-circuit; the Merkle paths,
//! FRI folds and the transcript itself are the next tables (STATEMENT.md "Status").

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

pub mod groups;
pub mod program;
pub mod replay;
pub mod root;
#[cfg(test)]
mod statement_tests;
pub mod tables;
pub mod wire;

/// Domain string of the root proof's own transcript, in its public words.
pub const DOMAIN: &str = "vocdoni-wardens ballots-root v0";
