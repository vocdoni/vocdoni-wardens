//! wasm-bindgen exports of the SDK for a browser Web Worker or Node (SDK spec §9). Each export
//! wraps a Rust function the native tests call. Errors are the plain objects of [`errors`];
//! structured results are JSON strings of explicit DTOs.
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

// Shared: the error value of every export.
pub mod errors;
pub use errors::{Error, Kind};

// Core: versions and self test.
pub mod meta;
pub use meta::{self_test, versions};

// Core: the trusted list.
pub mod trust;
pub use trust::{TrustedSet, trusted_parse};

// Core: keys and the signer contract.
pub mod keys;
pub use keys::{
    Purpose, SecretKey, SignRequestInfo, key_from_seed, key_generate, sign_request_check,
    signing_message, verify_signature, voter_id,
};

// Core: decoders of single hub responses and the receipt parse.
pub mod decode;
pub use decode::{
    decode_api_error, decode_election_state, decode_package_status, decode_result, decode_wardens,
    receipt_check,
};

// Verifier: the whole-election check and the light receipt check, with their JSON report.
#[cfg(target_arch = "wasm32")]
mod js;
pub mod report;
pub mod verify;
pub use report::{CheckKind, Consistency, ReceiptReport, Report, TrustSource, Verdict};
pub use verify::{check_receipt, check_receipt_bytes, verify_election, verify_election_bytes};
