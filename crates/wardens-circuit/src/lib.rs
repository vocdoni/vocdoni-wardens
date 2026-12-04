//! Plonky3 0.8.0 batch-STARK over Goldilocks for the per-ballot proof.
#![forbid(unsafe_code)]

#[cfg(test)]
mod bench;
pub mod blake3_trace;
pub mod blind;
pub mod bus;
pub mod circuit;
pub mod config;
pub mod groups;
pub mod stark;
pub mod statement;
pub mod tables;
#[cfg(test)]
pub(crate) mod toy;
pub mod validator;
pub mod voter;
pub mod wire;
pub mod witness;
