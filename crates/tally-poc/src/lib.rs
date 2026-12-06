//! Proof of concept of the warden tally proof over package format v3 (README.md): one chunk
//! proves that warden `i`'s shares of `n` counted ballots move a committed subtotal forward.
//! Relation v1 (the counted set) is the top-level modules: deprecated and test-only (no chunk cap,
//! the ballot's profile), used by the wardens adapter until it moves to v2. Relation v2 (flagged
//! log entries and zero packages, hidden revotes) is `v2`.
#![forbid(unsafe_code)]

pub mod air;
pub mod chunk;
pub mod groups;
pub mod native;
pub mod security;
pub mod table;
pub mod v2;
pub mod wardens;

pub use circuit::config::Val;

#[cfg(test)]
mod tests;
