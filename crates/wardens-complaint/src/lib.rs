//! Proven complaints (README.md): a zero-knowledge proof that warden `i`'s ML-KEM-768
//! decapsulation of a package's ciphertext does not reproduce the package's `h_i`, revealing
//! nothing else.
#![forbid(unsafe_code)]

pub mod cpoly;
pub mod groups;
pub mod hash;
pub mod native;
pub mod proof;
pub mod security;
pub mod table;
pub mod wardens;

pub use circuit::config::Val;
pub use proof::{ComplaintError, prove_complaint, verify_complaint};

#[cfg(test)]
mod tests;
