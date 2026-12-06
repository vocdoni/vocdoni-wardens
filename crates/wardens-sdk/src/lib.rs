//! Consumer SDK of the masked Shamir wardens PoC: organizer, voter, sequencer and verifier
//! clients (spec D5.1, D5.5, D6.1, D6.9, D7.7).
//!
//! Every check is made against a locally configured [`wardens_protocol::params::TrustedWardens`];
//! nothing the hub returns is trusted without verification.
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
pub use organizer::{ElectionSpec, Organizer, RevoteSpec};
pub use sequencer::{RetryPolicy, Sequencer, split_for_submission};
pub use trusted::load_trusted_wardens;
pub use verifier::{
    BallotInclusion, CheckedComplaints, ElectionData, TallyEvidence, VerifiedElectionData,
    VerifiedOutcome, Verifiers, fetch_election_data, fetch_verified_election_data,
    verify_ballot_included, verify_certificate_offline, verify_election, verify_election_data,
    verify_rejection, verify_verified_election, verify_verified_election_data,
};
pub use voter::{
    EnrolledVoter, Voter, VoterPolicy, fetch_verified_key_set, fetch_verified_key_set_with_policy,
};
