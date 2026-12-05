//! Proof of concept of the warden tally proof over package format v3 (README.md): one chunk
//! proves that warden `i`'s shares of `n` counted ballots move a committed subtotal forward.
#![forbid(unsafe_code)]

pub mod air;
pub mod chunk;
pub mod groups;
pub mod native;
pub mod security;
pub mod table;
pub mod wardens;

pub use circuit::config::Val;

#[cfg(test)]
mod tests;
