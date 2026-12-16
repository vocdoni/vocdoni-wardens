//! Consumer SDK of the wardens PoC: organizer, voter, sequencer and verifier clients (SPEC.md
//! "One election, step by step").
//!
//! Key sets, params, certificates, logs, tallies and complaints are checked against a locally
//! configured [`wardens_protocol::params::TrustedWardens`] and the organizer's signature. What
//! the hub says about a submitted package is taken as stated, since the hub may censor: the
//! sequencer's `quarantined` and `refused` lists and the `Quarantined` and `Rejected` statuses
//! (a rejection's complaint can be checked with [`verify_rejection`]).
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

pub mod client;
pub mod error;
pub mod organizer;
pub mod sequencer;
pub mod trusted;
pub mod verifier;
pub mod voter;

pub use client::HubClient;
pub use error::{NotCounted, ReceiptError, SdkError, VerifyError};
pub use organizer::{ElectionSpec, Organizer};
pub use sequencer::{RetryPolicy, Sequencer, split_for_submission};
pub use trusted::load_trusted_wardens;
pub use verifier::{
    CountedReceipt, ElectionData, LightEvidence, LightReceipt, TallyEvidence, VerifiedElectionData,
    VerifiedOutcome, fetch_election_data, fetch_light_evidence, fetch_verified_election_data,
    verify_ballot_counted, verify_ballot_counted_light, verify_ballot_counted_light_data,
    verify_ballot_counted_online, verify_certificate_offline, verify_election,
    verify_election_data, verify_rejection, verify_verified_election,
    verify_verified_election_data,
};
pub use voter::{
    Voter, VoterPolicy, cast_ballot, cast_ballot_at, fetch_verified_key_set,
    fetch_verified_key_set_with_policy, receipt,
};
