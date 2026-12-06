//! Zero-sharing proof (README.md): dealer `d` proves that its zero package shares 0 in every lane
//! on a polynomial of degree at most `2(θ − 1)`, masked and tagged per warden exactly like a
//! ballot package, revealing nothing else.
#![forbid(unsafe_code)]

pub mod air;
pub mod groups;
pub mod native;
pub mod proof;
pub mod security;
pub mod table;
pub mod wardens;

pub use circuit::config::Val;
pub use native::{ZeroParams, ZeroWitness, deal_zero, dealer_handle};
pub use proof::{ZERO_PROOF_VERSION, ZeroError, prove_zero, verify_zero};

#[cfg(test)]
mod tests;
