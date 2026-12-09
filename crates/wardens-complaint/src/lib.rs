//! Proven complaints (README.md): a zero-knowledge proof of what warden `i`'s ML-KEM-768
//! decapsulation of a package's ciphertext gives, either the seed of its lattice opening or an
//! implicit rejection, revealing nothing else.
#![forbid(unsafe_code)]

pub mod cpoly;
pub mod groups;
pub mod hash;
pub mod keccak;
pub mod native;
pub mod proof;
pub mod security;
pub mod table;
pub mod wardens;

pub use proof::{Claim, ComplaintError, prove_complaint, verify_complaint};
pub use wardens_circuit::config::Val;

#[cfg(test)]
mod tests;
