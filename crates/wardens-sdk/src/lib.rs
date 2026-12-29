//! Consumer SDK of the wardens PoC: organizer, voter, sequencer and verifier clients (SPEC.md
//! "One election, step by step").
//!
//! Key sets, params, certificates, logs, tallies and complaints are checked against a locally
//! configured [`wardens_protocol::params::TrustedWardens`] and the organizer's signature. What
//! the hub says about a submitted package is taken as stated, since the hub may censor: its
//! `Queued`, `Quarantined`, `Rejected` and `Refused` statuses (a rejection's complaint can be
//! checked with [`verify_rejection`]); a `Logged` one is certified.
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

// The differential test reuses the integration tests' fixtures, which name the crate.
#[cfg(test)]
extern crate self as wardens_sdk;

pub mod client;
pub mod error;
pub mod flow;
pub mod gate;
pub mod group;
pub mod metadata;
#[cfg(not(target_arch = "wasm32"))]
pub mod organizer;
pub mod receipt_code;
mod rt;
#[cfg(not(target_arch = "wasm32"))]
pub mod sequencer;
pub mod transcript;
pub mod trusted;
pub mod verifier;
#[cfg(not(target_arch = "wasm32"))]
pub mod voter;

pub use client::HubClient;
pub use error::{NotCounted, ReceiptError, SdkError, VerifyError};
#[cfg(not(target_arch = "wasm32"))]
pub use organizer::{ElectionSpec, Organizer, census_eligibility};
pub use receipt_code::{ReceiptCode, ReceiptCodeError, resolve_receipt_code};
#[cfg(not(target_arch = "wasm32"))]
pub use sequencer::{DEFAULT_REQUEST_BYTES, Fate, RetryPolicy, Sequencer, split_for_submission};
pub use transcript::Transcript;
pub use trusted::{load_trusted_wardens, parse_trusted_wardens};
pub use verifier::{
    CheckOptions, CheckedElection, CountedReceipt, ElectionData, LightEvidence, LightReceipt,
    OnProgress, Phase, Progress, ReceiptStatus, TallyEvidence, VerifiedElectionData,
    VerifiedOutcome, fetch_election_data, fetch_key_set, fetch_light_evidence,
    fetch_verified_election_data, verify_ballot_counted, verify_ballot_counted_light,
    verify_ballot_counted_light_data, verify_ballot_counted_online, verify_certificate_offline,
    verify_election_with, verify_rejection, verify_verified_election,
    verify_verified_election_data,
};
#[cfg(not(target_arch = "wasm32"))]
pub use voter::{
    Cast, Voter, VoterPolicy, cast_ballot, cast_ballot_at, fetch_verified_key_set,
    fetch_verified_key_set_with_policy, receipt, wait_logged,
};
