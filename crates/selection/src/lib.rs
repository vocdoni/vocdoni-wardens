//! The hub's public zero-knowledge selection proof (README.md): which logged entries count. Every
//! handle opens to an enrolled voter id, the log is sorted by `(voter_id, seq)`, the last entry
//! of each real voter is selected, the published flags share each selection bit, and
//! `n_selected` counts the selected entries not excluded.
#![forbid(unsafe_code)]

pub mod census;
pub mod groups;
pub mod hash;
pub mod logup;
pub mod native;
pub mod plan;
pub mod proof;
pub mod security;
pub mod sort;
pub mod table;
pub mod wardens;

pub use circuit::config::Val;
pub use proof::{SelectionError, prove_selection, verify_selection};

#[cfg(test)]
mod tests;
