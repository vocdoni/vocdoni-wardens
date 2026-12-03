//! AC-E18 unit level: a voter refuses any key set that fails local verification.
mod common;
use std::collections::HashMap;
use std::time::Duration;

use common::*;
use wardens_protocol::ceremony::ElectionKeySet;
use wardens_protocol::error::{CeremonyError, ParamsError};
use wardens_protocol::params::TrustedWardens;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{ElectionInfo, encode, routes};
use wardens_sdk::{HubClient, SdkError, VerifyError, Voter, fetch_verified_key_set};

async fn client_serving(key_set: Option<ElectionKeySet>, route_id: [u8; 32]) -> HubClient {
    let e = election();
    let info = ElectionInfo {
        params: e.params.clone(),
        organizer_sig: Vec::new(),
        state: ElectionState::Ready,
        key_set,
        batch_count: 0,
        log_head: None,
    };
    let mut routes_map = HashMap::new();
    routes_map.insert(
        format!("GET {}", routes::election(&route_id)),
        (200, encode(&info).unwrap()),
    );
    let url = serve(static_routes(routes_map)).await;
    HubClient::new(&url, Duration::from_secs(5)).unwrap()
}

async fn fetch(key_set: ElectionKeySet, trusted: &TrustedWardens) -> Result<(), SdkError> {
    let id = key_set.params.election_id;
    let c = client_serving(Some(key_set), id).await;
    fetch_verified_key_set(&c, &id, trusted).await.map(|_| ())
}

#[tokio::test]
async fn fetch_accepts_valid_key_set() {
    let e = election();
    fetch(e.key_set.clone(), &e.trusted).await.unwrap();
}

#[tokio::test]
async fn voter_refuses_invalid_ek_signature() {
    let e = election();
    let mut ks = e.key_set.clone();
    ks.keys[1].sig[10] ^= 1;
    let err = fetch(ks, &e.trusted).await.unwrap_err();
    assert!(matches!(
        err,
        SdkError::Verify(VerifyError::KeySet(CeremonyError::Signature(_)))
    ));
}

#[tokio::test]
async fn voter_refuses_untrusted_committee_member() {
    let e = election();
    // Local trust set that lacks committee member 2.
    let trusted =
        TrustedWardens::from_public_keys([0usize, 2, 3, 4].map(|i| warden_sk(i).public_key()))
            .unwrap();
    let err = fetch(e.key_set.clone(), &trusted).await.unwrap_err();
    assert!(matches!(
        err,
        SdkError::Verify(VerifyError::KeySet(CeremonyError::Params(
            ParamsError::UntrustedWarden
        )))
    ));
}

#[tokio::test]
async fn voter_refuses_duplicate_committee() {
    let e = election();
    let mut ks = e.key_set.clone();
    ks.params.committee[2] = ks.params.committee[0];
    let err = fetch(ks, &e.trusted).await.unwrap_err();
    assert!(matches!(
        err,
        SdkError::Verify(VerifyError::KeySet(CeremonyError::Params(_)))
    ));
}

#[tokio::test]
async fn voter_refuses_params_digest_mismatch() {
    let e = election();
    // Same committee, different params: every key signature bound the original digest.
    let mut ks = e.key_set.clone();
    ks.params.max_value += 1;
    let err = fetch(ks, &e.trusted).await.unwrap_err();
    assert!(matches!(
        err,
        SdkError::Verify(VerifyError::KeySet(CeremonyError::Signature(_)))
    ));
}

#[tokio::test]
async fn voter_refuses_key_set_of_another_election() {
    let e = election();
    let other = [9u8; 32];
    let c = client_serving(Some(e.key_set.clone()), other).await;
    let err = fetch_verified_key_set(&c, &other, &e.trusted)
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::Verify(VerifyError::WrongElection)));
}

#[tokio::test]
async fn voter_reports_missing_key_set() {
    let e = election();
    let id = e.params.election_id;
    let c = client_serving(None, id).await;
    let err = fetch_verified_key_set(&c, &id, &e.trusted)
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::KeySetNotReady));
}

#[test]
fn voter_range_checks_votes() {
    let e = election();
    let v = Voter::new(voter_sk(0));
    assert!(v.build_ballot(&e.verified, &[1, 2]).is_ok());
    // Above max_value.
    assert!(matches!(
        v.build_ballot(&e.verified, &[1, common::MAX_VALUE + 1]),
        Err(SdkError::Package(_))
    ));
    // Wrong number of fields.
    assert!(matches!(
        v.build_ballot(&e.verified, &[1]),
        Err(SdkError::Package(_))
    ));
    assert!(matches!(
        v.build_ballot(&e.verified, &[1, 2, 3]),
        Err(SdkError::Package(_))
    ));
    // Boundary value passes.
    assert!(v.build_ballot(&e.verified, &[0, common::MAX_VALUE]).is_ok());
}

#[test]
fn ballot_is_signed_and_uses_fresh_randomness() {
    let e = election();
    let v = Voter::new(voter_sk(0));
    let a = v.build_ballot(&e.verified, &[1, 2]).unwrap();
    let b = v.build_ballot(&e.verified, &[1, 2]).unwrap();
    assert_ne!(a.package, b.package);
    let pk = wardens_crypto::UserPublicKey::from_bytes(&a.voter_pk).unwrap();
    pk.verify(
        "ballot",
        &wardens_protocol::package::pkg_digest(&a.package),
        &a.voter_sig,
    )
    .unwrap();
    assert_eq!(
        v.voter_id(),
        wardens_protocol::params::voter_id(&a.voter_pk)
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn corrupt_ct_hook_breaks_only_that_warden() {
    use wardens_crypto::KemDecapsKey;
    use wardens_protocol::error::OpenError;
    use wardens_protocol::package::{open_share, parse_package};
    let e = election();
    let v = Voter::new(voter_sk(0));
    let env = v
        .build_ballot_corrupt_ct(&e.verified, &[1, 2], &[2, 3])
        .unwrap();
    let pkg = parse_package(&e.params, &env.package).unwrap();
    for i in 1..=common::NU {
        let dk = KemDecapsKey::from_seed(&e.seeds[usize::from(i) - 1]);
        let r = open_share(&e.params, i, &dk, &pkg);
        if i == 1 {
            assert!(r.is_ok());
        } else {
            assert!(matches!(r, Err(OpenError::BadTransport)));
        }
    }
    assert!(matches!(
        v.build_ballot_corrupt_ct(&e.verified, &[1, 2], &[9]),
        Err(SdkError::InvalidInput(_))
    ));
}
