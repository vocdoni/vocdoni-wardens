//! wasm-bindgen exports of the SDK for a browser Web Worker or Node: the whole-election
//! verifier and the light receipt check (`verify`), with their JSON `report`. Each export wraps
//! a Rust function the native tests call; more export modules sit beside `verify`.
#![forbid(unsafe_code)]

#[cfg(target_arch = "wasm32")]
mod js;
pub mod report;
pub mod verify;

pub use report::{CheckKind, Consistency, ReceiptReport, Report, TrustSource, Verdict};
pub use verify::{check_receipt, check_receipt_bytes, verify_election, verify_election_bytes};
