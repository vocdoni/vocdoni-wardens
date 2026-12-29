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
    decode_api_error, decode_election_state, decode_package_status, decode_result,
    decode_submit_response, decode_wardens, receipt_check,
};

// Organizer: prepare and check drafts, the create, close and extend requests and answers.
pub mod organizer;
pub use organizer::{
    Draft, ParamsJson, PreparedOut, close_request, close_response, close_signing,
    election_create_request, election_create_response, election_create_signing, election_draft,
    election_open_params, election_prepare, extend_request, extend_response, extend_signing,
    prepared_check,
};

// Voter and CSP: open and bind the election, build, sign, submit and certify one ballot; the
// credential a CSP key signs.
pub mod csp;
pub mod voter;
pub use csp::{credential_assemble, credential_signing, credential_verify};
#[cfg(feature = "test-hooks")]
pub use voter::envelope_ciphertexts;
pub use voter::{
    KeySet, PendingBallot, Policy, ballot_prepare, ballot_prepare_with, batch_certified, cast_at,
    cast_at_behind, census_weight, credential_open, envelope_describe, keyset_open, policy_open,
    policy_view, submit_request, verify_rejection,
};

// Election descriptions, ballots by question, verification codes and gate invitations.
pub mod metadata;
pub use metadata::{
    ballot_encode, gate_invitations_signing, metadata_build, metadata_build_with, metadata_layout,
    metadata_nonce_hex, metadata_open, params_digest, receipt_code_decode, receipt_code_encode,
    receipt_code_resolve, tally_decode,
};

// Election groups: a group as served, the shard rule, the vectors' checks and `verify_group`.
pub mod group;
pub use group::{
    GroupReport, group_amend_decode, group_manifest_check, group_open, group_shard_of,
    group_transcript_hex,
};

// Verifier: the whole-election check and the light receipt check, with their JSON report.
#[cfg(target_arch = "wasm32")]
mod js;
pub mod report;
pub mod verify;
pub use report::{
    BALLOT_PROOFS_NOT_CHECKED, BODIES_NOT_BOUND, CheckKind, Consistency, PROOFS_COUNTED_ONLY,
    RECEIPT_NOT_OF_ELECTION, ReceiptReport, Report, ReportCode, TrustSource, Verdict,
};
pub use verify::{
    Checkers, check_receipt, check_receipt_bytes, check_receipt_code, verify_election,
    verify_election_bytes, verify_election_bytes_with,
};
