//! AC-E18 unit level: a voter refuses any key set that fails local verification.
mod common;
use std::collections::HashMap;
use std::time::Duration;

use common::*;
use wardens_protocol::ceremony::{ElectionKeySet, WardenElectionKey};
use wardens_protocol::error::{CeremonyError, ParamsError};
use wardens_protocol::params::{TrustedWardens, sign_create};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{ElectionInfo, encode, routes};
use wardens_sdk::{
    HubClient, SdkError, VerifyError, Voter, VoterPolicy, fetch_verified_key_set,
    fetch_verified_key_set_with_policy,
};

async fn client_serving(key_set: Option<ElectionKeySet>, route_id: [u8; 32]) -> HubClient {
    client_serving_signed(key_set, route_id, election().organizer_sig.clone()).await
}

async fn client_serving_signed(
    key_set: Option<ElectionKeySet>,
    route_id: [u8; 32],
    organizer_sig: Vec<u8>,
) -> HubClient {
    let e = election();
    let info = ElectionInfo {
        params: e.params.clone(),
        organizer_sig,
        state: ElectionState::Ready,
        key_set,
        batch_count: 0,
        log_head: None,
        close_sig: None,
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

/// The fixture's committee and seeds, re-keyed for θ = 1 with `allow_theta_one` set, and the
/// organizer's signature over those params.
fn theta_one_key_set() -> (ElectionKeySet, Vec<u8>) {
    let e = election();
    let mut params = e.params.clone();
    params.theta = 1;
    params.flags = wardens_protocol::params::FLAG_ALLOW_THETA_ONE;
    params.validate(&e.trusted, None).unwrap();
    let mut r = rng(77);
    let keys = (1..=NU)
        .map(|i| {
            let n = usize::from(i) - 1;
            WardenElectionKey::create(&params, i, &e.seeds[n], &e.wardens[n], &mut r).unwrap()
        })
        .collect();
    let sig = sign_create(&params, &e.organizer, &mut rng(78)).unwrap();
    (ElectionKeySet { params, keys }, sig)
}

#[tokio::test]
async fn voter_refuses_theta_one_unless_opted_in() {
    let e = election();
    let (ks, sig) = theta_one_key_set();
    let id = ks.params.election_id;
    let c = client_serving_signed(Some(ks), id, sig).await;
    let err = fetch_verified_key_set(&c, &id, &e.trusted)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        SdkError::Verify(VerifyError::ThetaBelowTwo { theta: 1 })
    ));
    let err = fetch_verified_key_set_with_policy(&c, &id, &e.trusted, VoterPolicy::default())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        SdkError::Verify(VerifyError::ThetaBelowTwo { theta: 1 })
    ));
    let policy = VoterPolicy {
        allow_theta_one: true,
    };
    let vks = fetch_verified_key_set_with_policy(&c, &id, &e.trusted, policy)
        .await
        .unwrap();
    assert_eq!(vks.params.theta, 1);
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

/// The shares warden `i` opens from `package`, under `params`' own matrix.
fn opened(
    params: &wardens_protocol::params::ElectionParams,
    seeds: &[wardens_crypto::KemSeed],
    package: &[u8],
    i: u8,
) -> Result<Vec<wardens_crypto::Fp>, wardens_protocol::error::OpenError> {
    use wardens_crypto::KemDecapsKey;
    use wardens_crypto::lattice::Matrix;
    use wardens_protocol::package::{check_share, parse_package};
    let matrix = Matrix::for_election(&params.election_id).unwrap();
    let pkg = parse_package(params, package).unwrap();
    let dk = KemDecapsKey::from_seed(&seeds[usize::from(i) - 1]);
    check_share(params, &matrix, i, &dk, &pkg).map(|o| o.s.to_vec())
}

/// One voter alternating between two elections gets each election's matrix: every package
/// opens for every warden of its own election.
#[test]
fn voter_uses_the_matrix_of_each_ballots_election() {
    use wardens_protocol::params::compute_election_id;
    let e = election();
    let mut params = e.params.clone();
    params.organizer_nonce = [0x43; 32];
    params.election_id = compute_election_id(&params.organizer_pk, &params.organizer_nonce);
    let mut r = rng(78);
    let keys = (1..=NU)
        .map(|i| {
            let n = usize::from(i) - 1;
            WardenElectionKey::create(&params, i, &e.seeds[n], &e.wardens[n], &mut r).unwrap()
        })
        .collect();
    let other = ElectionKeySet { params, keys }
        .verify(&e.trusted, None)
        .unwrap();
    let v = Voter::new(voter_sk(0));
    for keys in [&e.verified, &other, &e.verified] {
        let env = v.build_ballot(keys, &[1, 2]).unwrap();
        for i in 1..=NU {
            let s = opened(&keys.params, &e.seeds, &env.package, i).unwrap();
            assert_eq!(s.len(), 2);
        }
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn off_polynomial_hook_opens_but_leaves_the_polynomial() {
    use wardens_crypto::{Fp, interpolate_at};
    let e = election();
    let v = Voter::new(voter_sk(0));
    let env = v
        .build_ballot_off_polynomial(&e.verified, &[1, 2], &[3])
        .unwrap();
    let shares: Vec<Vec<Fp>> = (1..=NU)
        .map(|i| opened(&e.params, &e.seeds, &env.package, i).unwrap())
        .collect();
    // θ = 2: wardens 1 and 2 give the votes; warden 3 is off their line by one.
    for (f, vote) in [1u64, 2].into_iter().enumerate() {
        let line = [(1, shares[0][f]), (2, shares[1][f])];
        assert_eq!(interpolate_at(&line, Fp::ZERO).unwrap().value(), vote);
        let on_line = interpolate_at(&line, Fp::from_canonical(3).unwrap()).unwrap();
        assert_eq!(shares[2][f], on_line + Fp::ONE);
    }
    assert!(matches!(
        v.build_ballot_off_polynomial(&e.verified, &[1, 2], &[9]),
        Err(SdkError::InvalidInput(_))
    ));
    assert!(matches!(
        v.build_ballot_off_polynomial(&e.verified, &[1, common::MAX_VALUE + 1], &[3]),
        Err(SdkError::Package(_))
    ));
}

#[cfg(feature = "test-hooks")]
#[test]
fn corrupt_ct_hook_breaks_only_that_warden() {
    use wardens_protocol::error::OpenError;
    let e = election();
    let v = Voter::new(voter_sk(0));
    let env = v
        .build_ballot_corrupt_ct(&e.verified, &[1, 2], &[2, 3])
        .unwrap();
    for i in 1..=common::NU {
        let r = opened(&e.params, &e.seeds, &env.package, i);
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
