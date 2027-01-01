//! Plonky3 batch-STARK aggregator of the algebraic checks of `ballot-sumcheck-proof`
//! (STATEMENT.md, spec `docs/specs/2027-01-01-ballot-proof-aggr-design.md`). The verifier
//! runs the native half through `Prover<WhirPcs>::verify_record` and the aggregate STARK
//! binds those records as a preprocessed trace under the vendored digest mode. The
//! algebraic-check tables sit on top of that binding.

#![forbid(unsafe_code)]

pub mod aggregator;
pub mod config;
pub mod groups;
pub mod record_table;
pub mod security;
pub mod wire;

#[cfg(test)]
mod aggregator_tests;

pub use aggregator::Aggregator;
pub use config::{AGGREGATE_VERSION, AggrError, AggrProfile, DEFAULT_PROFILE};
pub use record_table::RecordTable;
pub use wire::{
    AggregateProof, MAX_AGGREGATE_BYTES, WireError, decode_aggregate, encode_aggregate,
};
