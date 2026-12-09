//! The organizer refuses a census the wardens would refuse, before anything is sent.
mod common;

use std::time::Duration;

use common::{trusted_all, warden_sk};
use wardens_crypto::UserSigningKey;
use wardens_protocol::error::ParamsError;
use wardens_protocol::params::{CensusEntry, warden_id};
use wardens_sdk::{ElectionSpec, HubClient, Organizer, SdkError};

fn spec(verified: bool) -> ElectionSpec {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    ElectionSpec {
        nu: 3,
        theta: 2,
        quorum_q: 2,
        num_fields: 1,
        max_value: 10,
        start: now,
        end: now + 600,
        allow_theta_one: false,
        verified,
        ballot_rules: [0x52; 32],
        committee: Some(
            (0..3)
                .map(|i| warden_id(&warden_sk(i).public_key()))
                .collect(),
        ),
    }
}

#[tokio::test]
async fn a_census_the_wardens_would_refuse_is_refused_before_sending() {
    // Nothing listens there: each refusal below happens before any request.
    let client = HubClient::new("http://127.0.0.1:9", Duration::from_secs(1)).unwrap();
    let org = Organizer::new(UserSigningKey::from_seed(&[9; 32]), client);
    let trusted = trusted_all();
    let a = CensusEntry::unit([1; 32]);
    let twice = vec![a, CensusEntry { weight: 2, ..a }];
    assert!(matches!(
        org.create_election(spec(true), twice, &trusted).await,
        Err(SdkError::InvalidInput(_))
    ));
    let heavy = vec![
        a,
        CensusEntry {
            voter_id: [2; 32],
            weight: 3,
        },
    ];
    assert!(matches!(
        org.create_election(spec(false), heavy.clone(), &trusted)
            .await,
        Err(SdkError::Params(ParamsError::CensusWeight))
    ));
    // The same weights in a verified election pass every local check and reach the hub.
    assert!(matches!(
        org.create_election(spec(true), heavy, &trusted).await,
        Err(SdkError::Transport(_))
    ));
}

/// A CSP election is checked locally too: a cap of 0 is refused before anything is sent, a
/// valid one reaches the hub with no census.
#[tokio::test]
async fn a_csp_election_is_validated_before_sending() {
    use wardens_protocol::credential::CspPublicKey;
    let client = HubClient::new("http://127.0.0.1:9", Duration::from_secs(1)).unwrap();
    let org = Organizer::new(UserSigningKey::from_seed(&[9; 32]), client);
    let trusted = trusted_all();
    let csp = CspPublicKey::from_user_key(&UserSigningKey::from_seed(&[8; 32]).public_key());
    assert!(matches!(
        org.create_csp_election(spec(false), csp.clone(), 0, &trusted)
            .await,
        Err(SdkError::Params(ParamsError::VoterCap))
    ));
    assert!(matches!(
        org.create_csp_election(spec(false), csp, 10, &trusted)
            .await,
        Err(SdkError::Transport(_))
    ));
}
