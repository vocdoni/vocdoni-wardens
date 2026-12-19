//! CSP mode in the SDK: the voter's credential check, and an audit that needs no census and
//! re-checks every logged credential, from the packages route alone.
mod common;

use common::*;
use wardens_ballot::testing::fake_ballot;
use wardens_protocol::admission::check_eligibility;
use wardens_protocol::credential::{Credential, credential_tuple};
use wardens_protocol::error::{ParamsError, TallyError};
use wardens_protocol::package::PackageForm;
use wardens_protocol::params::{CensusEntry, voter_id};
use wardens_protocol::tags::sig as st;
use wardens_protocol::wire::AdmissionError;
use wardens_sdk::flow::credential_weight;
use wardens_sdk::{SdkError, VerifyError};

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
    let out = e.check(&e.data).unwrap();
    assert_eq!(out.tally, e.expected_tally);
}

/// Four distinct voters at `max_voters = 3`: the counted set fails and the election is invalid.
#[test]
fn a_log_over_the_voter_cap_is_invalid() {
    let e = build_election_with(Last::Honest, Some(3));
    assert_eq!(
        e.check(&e.data).unwrap_err(),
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
        e.check(&bare).unwrap_err(),
        VerifyError::Ineligible {
            batch_no: 1,
            position: 1,
            error: AdmissionError::NoCredential
        }
    );
    let mut swapped = e.data.clone();
    swapped.batches[1][1].csp_sig = Some(credential(&e, 3, 2).signature);
    assert_eq!(
        e.check(&swapped).unwrap_err(),
        VerifyError::Ineligible {
            batch_no: 1,
            position: 1,
            error: AdmissionError::BadCredential
        }
    );
    let mut with_census = e.data.clone();
    with_census.census = vec![CensusEntry::unit([1; 32])];
    assert_eq!(
        e.check(&with_census).unwrap_err(),
        VerifyError::Params(ParamsError::CensusMismatch)
    );
}

/// The voter checks its credential before building: it must be signed by the params' CSP key,
/// for this election and this voter; its weight is the ballot's, and the envelope with its
/// signature then passes eligibility.
#[test]
fn the_voter_builds_with_a_checked_credential() {
    let e = build_election_with(Last::Honest, Some(4));
    let vid = voter_id(voter_sk(0).public_key().as_bytes());
    assert_eq!(
        credential_weight(&e.params, &credential(&e, 0, 2), &vid).unwrap(),
        2
    );
    assert!(matches!(
        credential_weight(&e.params, &credential(&e, 1, 1), &vid),
        Err(SdkError::Credential(_))
    ));
    let census = election();
    assert!(matches!(
        credential_weight(&census.params, &credential(&e, 0, 1), &vid),
        Err(SdkError::InvalidInput(_))
    ));
    let start = e.params.start;
    let mut env = fake_ballot(
        &e.verified,
        &e.matrix,
        &voter_sk(0),
        &[1, 2],
        2,
        start,
        &mut rng(3),
    )
    .unwrap();
    env.csp_sig = Some(credential(&e, 0, 2).signature);
    let ok = check_eligibility(&e.params, None, &env, PackageForm::Full).unwrap();
    assert_eq!(ok.package.weight, 2);
    env.csp_sig = Some(credential(&e, 0, 1).signature);
    assert_eq!(
        check_eligibility(&e.params, None, &env, PackageForm::Full).unwrap_err(),
        AdmissionError::BadCredential
    );
}
