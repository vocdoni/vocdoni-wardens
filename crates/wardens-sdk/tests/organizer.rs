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
        organizer_nonce: None,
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

/// `prepare` fills and validates the params and sends nothing; `submit` signs and posts them
/// with the census sorted, and refuses another organizer's params or a census that does not
/// match before sending.
#[tokio::test]
async fn prepare_then_submit_creates_the_prepared_election() {
    use std::sync::{Arc, Mutex};

    use common::{Handler, serve};
    use wardens_protocol::params::{Eligibility, compute_election_id};
    use wardens_protocol::state::ElectionState;
    use wardens_protocol::wire::{CreateElection, CreateElectionResponse, decode, encode, routes};
    use wardens_sdk::census_eligibility;

    let trusted = trusted_all();
    let sk = UserSigningKey::from_seed(&[9; 32]);
    let offline = HubClient::new("http://127.0.0.1:9", Duration::from_secs(1)).unwrap();
    let census = vec![CensusEntry::unit([2; 32]), CensusEntry::unit([1; 32])];
    let eligibility = census_eligibility(&census).unwrap();
    let org = Organizer::new(UserSigningKey::from_seed(&[9; 32]), offline);
    let a = org
        .prepare(spec(false), eligibility.clone(), &trusted)
        .await
        .unwrap();
    let b = org
        .prepare(spec(false), eligibility.clone(), &trusted)
        .await
        .unwrap();
    assert_ne!(a.election_id, b.election_id, "a fresh nonce each time");
    assert_eq!(
        a.election_id,
        compute_election_id(sk.public_key().as_bytes(), &a.organizer_nonce)
    );
    assert_eq!(a.eligibility, eligibility);

    let posted: Arc<Mutex<Vec<CreateElection>>> = Arc::default();
    let seen = posted.clone();
    let handler: Handler = Arc::new(move |method, path, body| {
        assert_eq!((method, path), ("POST", routes::ELECTIONS));
        let req: CreateElection = decode(body).unwrap();
        let resp = CreateElectionResponse {
            election_id: req.params.election_id,
            state: ElectionState::KeyCeremony,
        };
        seen.lock().unwrap().push(req);
        (200, encode(&resp).unwrap())
    });
    let hub = HubClient::new(&serve(handler).await, Duration::from_secs(5)).unwrap();
    let org = Organizer::new(UserSigningKey::from_seed(&[9; 32]), hub);
    org.submit(&a, census.clone()).await.unwrap();
    let req = posted.lock().unwrap().pop().unwrap();
    assert_eq!(req.params, a);
    let mut sorted = census.clone();
    sorted.sort_unstable();
    assert_eq!(req.census, sorted);
    req.params.verify_create_sig(&req.organizer_sig).unwrap();

    // Refused before sending: another census, another organizer, a census in CSP mode.
    assert!(matches!(
        org.submit(&a, vec![CensusEntry::unit([3; 32])]).await,
        Err(SdkError::Params(_))
    ));
    let other = Organizer::new(UserSigningKey::from_seed(&[7; 32]), org_client());
    assert!(matches!(
        other.submit(&a, census.clone()).await,
        Err(SdkError::InvalidInput(_))
    ));
    use wardens_protocol::credential::CspPublicKey;
    let csp = CspPublicKey::from_user_key(&UserSigningKey::from_seed(&[8; 32]).public_key());
    let csp_params = org
        .prepare(
            spec(false),
            Eligibility::Csp {
                csp_pk: csp,
                max_voters: 10,
            },
            &trusted,
        )
        .await
        .unwrap();
    assert!(matches!(
        org.submit(&csp_params, census).await,
        Err(SdkError::InvalidInput(_))
    ));
    assert!(posted.lock().unwrap().is_empty());
}

fn org_client() -> HubClient {
    HubClient::new("http://127.0.0.1:9", Duration::from_secs(1)).unwrap()
}
