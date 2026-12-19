//! The organizer creates verified elections only, sends the ballot policy with the params, and
//! refuses a census the wardens would refuse before anything is sent.
mod common;

use std::time::Duration;

use common::{trusted_all, warden_sk};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::params::PolicyError;
use wardens_crypto::UserSigningKey;
use wardens_protocol::params::{CensusEntry, FLAG_VERIFIED, warden_id};
use wardens_sdk::{ElectionSpec, HubClient, Organizer, SdkError};

/// A yes/no ballot of `n` statements, unweighted.
fn yesno(n: u8) -> BallotMode {
    BallotMode {
        num_fields: n,
        min_value: 0,
        max_value: 1,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: u64::from(n),
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    }
}

fn spec(max_weight: u64) -> ElectionSpec {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    ElectionSpec {
        nu: 3,
        theta: 2,
        quorum_q: 2,
        mode: yesno(3),
        max_weight,
        start: now,
        end: now + 600,
        allow_theta_one: false,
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
        org.create_election(spec(5), twice, &trusted).await,
        Err(SdkError::InvalidInput(_))
    ));
    let heavy = vec![
        a,
        CensusEntry {
            voter_id: [2; 32],
            weight: 3,
        },
    ];
    // A weight above the policy's bound: no ballot of that voter could be proven.
    assert!(matches!(
        org.create_election(spec(1), heavy.clone(), &trusted).await,
        Err(SdkError::Policy(PolicyError::CensusWeight))
    ));
    // Within the bound, the weights pass every local check and reach the hub.
    assert!(matches!(
        org.create_election(spec(5), heavy, &trusted).await,
        Err(SdkError::Transport(_))
    ));
    // A mode the policy refuses, or one over 24 lanes, is refused before anything is signed.
    let mut wide = spec(1 << 31);
    wide.mode = BallotMode {
        weighted: true,
        ..yesno(25)
    };
    assert!(matches!(
        org.create_election(wide, vec![a], &trusted).await,
        Err(SdkError::Policy(PolicyError::Lanes))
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
    // The ballot rules derive from the voter cap, so the policy refuses it first.
    assert!(matches!(
        org.create_csp_election(spec(1), csp.clone(), 0, &trusted)
            .await,
        Err(SdkError::Policy(PolicyError::VoterCap))
    ));
    assert!(matches!(
        org.create_csp_election(spec(1), csp, 10, &trusted).await,
        Err(SdkError::Transport(_))
    ));
}

/// `prepare` fills and validates the params and sends nothing; `submit` signs and posts them
/// with the census sorted, and refuses another organizer's params or a census that does not
/// match before sending.
#[tokio::test]
async fn prepare_then_submit_creates_the_prepared_election() {
    use std::sync::{Arc, Mutex};

    use common::{HeadHandler, serve_heads};
    use wardens_protocol::params::{Eligibility, compute_election_id};
    use wardens_protocol::state::ElectionState;
    use wardens_protocol::wire::{
        CreateElection, CreateElectionResponse, PROTOCOL_HEADER, PROTOCOL_VERSION, decode, encode,
        routes,
    };
    use wardens_sdk::census_eligibility;

    let trusted = trusted_all();
    let sk = UserSigningKey::from_seed(&[9; 32]);
    let offline = HubClient::new("http://127.0.0.1:9", Duration::from_secs(1)).unwrap();
    let census = vec![CensusEntry::unit([2; 32]), CensusEntry::unit([1; 32])];
    let eligibility = census_eligibility(&census).unwrap();
    let org = Organizer::new(UserSigningKey::from_seed(&[9; 32]), offline);
    let policy = org
        .prepare(spec(1), eligibility.clone(), &trusted)
        .await
        .unwrap();
    let b = org
        .prepare(spec(1), eligibility.clone(), &trusted)
        .await
        .unwrap();
    let a = policy.wardens.clone();
    assert_ne!(
        a.election_id, b.wardens.election_id,
        "a fresh nonce each time"
    );
    assert_eq!(a.flags & FLAG_VERIFIED, FLAG_VERIFIED);
    assert_eq!((policy.mode, policy.max_weight), (yesno(3), 1));
    assert_eq!(
        a.election_id,
        compute_election_id(sk.public_key().as_bytes(), &a.organizer_nonce)
    );
    assert_eq!(a.eligibility, eligibility);

    let posted: Arc<Mutex<Vec<CreateElection>>> = Arc::default();
    let seen = posted.clone();
    // The hub refuses a create of another protocol before reading its body.
    let protocol = format!("{PROTOCOL_HEADER}: {PROTOCOL_VERSION}\r\n");
    let handler: HeadHandler = Arc::new(move |method, path, head, body| {
        assert_eq!((method, path), ("POST", routes::ELECTIONS));
        assert!(head.contains(&protocol), "{head}");
        let req: CreateElection = decode(body).unwrap();
        let resp = CreateElectionResponse {
            election_id: req.params.election_id,
            state: ElectionState::KeyCeremony,
        };
        seen.lock().unwrap().push(req);
        (200, encode(&resp).unwrap())
    });
    let hub = HubClient::new(&serve_heads(handler, None).await, Duration::from_secs(5)).unwrap();
    let org = Organizer::new(UserSigningKey::from_seed(&[9; 32]), hub);
    org.submit(&policy, census.clone()).await.unwrap();
    let req = posted.lock().unwrap().pop().unwrap();
    assert_eq!(req.params, a);
    // The policy rides last and binds the signed params, as the hub and every warden check.
    assert_eq!(req.policy, policy.encode());
    assert_eq!(
        wardens_ballot::validator::policy_of(&req.params, &req.policy),
        Ok(policy.clone())
    );
    let mut sorted = census.clone();
    sorted.sort_unstable();
    assert_eq!(req.census, sorted);
    req.params.verify_create_sig(&req.organizer_sig).unwrap();

    // Refused before sending: another census, another organizer, a census in CSP mode.
    assert!(matches!(
        org.submit(&policy, vec![CensusEntry::unit([3; 32])]).await,
        Err(SdkError::Params(_))
    ));
    let other = Organizer::new(UserSigningKey::from_seed(&[7; 32]), org_client());
    assert!(matches!(
        other.submit(&policy, census.clone()).await,
        Err(SdkError::InvalidInput(_))
    ));
    use wardens_protocol::credential::CspPublicKey;
    let csp = CspPublicKey::from_user_key(&UserSigningKey::from_seed(&[8; 32]).public_key());
    let csp_params = org
        .prepare(
            spec(1),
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
