//! CSP mode in the SDK: the voter's credential ballot, and an audit that needs no census and
//! re-checks every logged credential, from the packages route alone.
mod common;

use common::*;
use wardens_protocol::admission::check_eligibility;
use wardens_protocol::credential::{Credential, credential_tuple};
use wardens_protocol::error::{ParamsError, TallyError};
use wardens_protocol::package::PackageForm;
use wardens_protocol::params::{CensusEntry, FLAG_VERIFIED, voter_id};
use wardens_protocol::tags::sig as st;
use wardens_protocol::wire::AdmissionError;
use wardens_sdk::{SdkError, VerifyError, Voter, verify_election_data};

/// The CSP's credential of voter `v` at `weight`.
fn credential(e: &Election, v: usize, weight: u64) -> Credential {
    let vid = voter_id(voter_sk(v).public_key().as_bytes());
    let tuple = credential_tuple(&e.params.election_id, &vid, weight);
    let signature = e
        .csp
        .as_ref()
        .unwrap()
        .sign(st::CSP_CREDENTIAL, &tuple, &mut rng(weight))
        .unwrap();
    Credential {
        eid: e.params.election_id,
        voter_id: vid,
        weight,
        signature,
    }
}

/// A CSP election with its four voters under the cap verifies with no census.
#[test]
fn a_csp_election_verifies_without_a_census() {
    let e = build_election_with(Last::Honest, Some(4));
    assert!(e.data.census.is_empty());
    let out = verify_election_data(&e.data, &e.params.election_id, &e.trusted).unwrap();
    assert_eq!(out.tally, e.expected_tally);
}

/// Four distinct voters at `max_voters = 3`: the counted set fails and the election is invalid.
#[test]
fn a_log_over_the_voter_cap_is_invalid() {
    let e = build_election_with(Last::Honest, Some(3));
    assert_eq!(
        verify_election_data(&e.data, &e.params.election_id, &e.trusted).unwrap_err(),
        VerifyError::Tally(TallyError::VoterCap { voters: 4, cap: 3 })
    );
}

/// Every logged credential is checked: none, one of another weight (a valid signature of the
/// same CSP for the same voter) and a census served with a CSP election are each refused.
#[test]
fn each_logged_credential_is_checked() {
    let e = build_election_with(Last::Honest, Some(4));
    let mut bare = e.data.clone();
    bare.batches[1][1].csp_sig = None;
    assert_eq!(
        verify_election_data(&bare, &e.params.election_id, &e.trusted).unwrap_err(),
        VerifyError::Ineligible {
            batch_no: 1,
            position: 1,
            error: AdmissionError::NoCredential
        }
    );
    let mut swapped = e.data.clone();
    swapped.batches[1][1].csp_sig = Some(credential(&e, 3, 2).signature);
    assert_eq!(
        verify_election_data(&swapped, &e.params.election_id, &e.trusted).unwrap_err(),
        VerifyError::Ineligible {
            batch_no: 1,
            position: 1,
            error: AdmissionError::BadCredential
        }
    );
    let mut with_census = e.data.clone();
    with_census.census = vec![CensusEntry::unit([1; 32])];
    assert_eq!(
        verify_election_data(&with_census, &e.params.election_id, &e.trusted).unwrap_err(),
        VerifyError::Params(ParamsError::CensusMismatch)
    );
}

/// The voter checks its credential before building: it must be this voter's, for this
/// election, and of weight 1 in an unverified election; the envelope then passes eligibility.
#[test]
fn the_voter_builds_with_a_checked_credential() {
    let e = build_election_with(Last::Honest, Some(4));
    let voter = Voter::new(voter_sk(0));
    let env = voter
        .build_csp_ballot(&e.verified, &[1, 2], &credential(&e, 0, 1))
        .unwrap();
    let ok = check_eligibility(&e.params, None, &env, PackageForm::Full).unwrap();
    assert_eq!(ok.package.weight, 1);
    assert!(matches!(
        voter.build_csp_ballot(&e.verified, &[1, 2], &credential(&e, 1, 1)),
        Err(SdkError::Credential(_))
    ));
    assert!(matches!(
        voter.build_csp_ballot(&e.verified, &[1, 2], &credential(&e, 0, 2)),
        Err(SdkError::InvalidInput(_))
    ));
    let census = election();
    assert!(matches!(
        voter.build_csp_ballot(&census.verified, &[1, 2], &credential(&e, 0, 1)),
        Err(SdkError::InvalidInput(_))
    ));
    // A verified election needs a proof this call cannot build, whatever the weight.
    let mut verified = e.verified.clone();
    verified.params.flags |= FLAG_VERIFIED;
    for w in [1, 2] {
        assert!(matches!(
            voter.build_csp_ballot(&verified, &[1, 2], &credential(&e, 0, w)),
            Err(SdkError::InvalidInput(m)) if m.contains("build_ballot")
        ));
    }
}
