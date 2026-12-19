//! The organizer's create signature anchors the committee and θ: a complete election under the
//! organizer's own id, run by trusted wardens outside the signed committee, is refused by the
//! voter's key-set fetch and by the verifiers (SPEC.md "Who is trusted for what").
mod common;
use std::time::Duration;

use common::*;
use wardens_protocol::params::sign_create;
use wardens_sdk::{
    ElectionData, HubClient, Organizer, SdkError, VerifiedOutcome, VerifyError,
    fetch_verified_key_set, verify_verified_election,
};

async fn verify(c: &HubClient, e: &Election) -> Result<VerifiedOutcome, SdkError> {
    verify_verified_election(c, &e.params.election_id, &e.trusted, &e.complaints, None).await
}

/// `forged`'s data with a valid organizer signature over its own params: what the forgery would
/// need, and cannot get, to pass.
fn signed_by_the_organizer(forged: &Election) -> ElectionData {
    let mut d = forged.data.clone();
    d.organizer_sig = sign_create(&forged.params, &forged.organizer, &mut rng(9)).unwrap();
    d
}

#[tokio::test]
async fn a_forged_committee_under_the_real_id_is_refused() {
    let real = election();
    let forged = build_forged_election(2);
    let id = real.params.election_id;
    assert_eq!(forged.params.election_id, id);
    assert_ne!(forged.params.committee, real.params.committee);
    assert_eq!(forged.organizer_sig, real.organizer_sig);
    // Every check but the organizer's signature passes: wardens 2..5 are in the trusted list.
    forged.key_set.verify(&forged.trusted, None).unwrap();

    assert!(matches!(
        forged.check(&forged.data),
        Err(VerifyError::OrganizerSignature(_))
    ));
    let (url, _) = serve_election(&forged.data, Some(&forged.evidence)).await;
    let c = HubClient::new(&url, Duration::from_secs(30)).unwrap();
    assert!(matches!(
        fetch_verified_key_set(&c, &id, &forged.trusted).await,
        Err(SdkError::Verify(VerifyError::OrganizerSignature(_)))
    ));
    assert!(matches!(
        verify(&c, &forged).await,
        Err(SdkError::Verify(VerifyError::OrganizerSignature(_)))
    ));

    // The signature is the only thing missing: signed over the forged params, all of it passes.
    let signed = signed_by_the_organizer(&forged);
    let out = forged.check(&signed).unwrap();
    assert_eq!(out.tally, forged.expected_tally);
    let (url, _) = serve_election(&signed, Some(&forged.evidence)).await;
    let c = HubClient::new(&url, Duration::from_secs(30)).unwrap();
    let vks = fetch_verified_key_set(&c, &id, &forged.trusted)
        .await
        .unwrap();
    assert_eq!(vks.params.committee, forged.params.committee);
    assert_eq!(
        verify(&c, &forged).await.unwrap().tally,
        forged.expected_tally
    );
}

#[tokio::test]
async fn the_real_election_is_served_with_its_signature() {
    let e = election();
    let id = e.params.election_id;
    let (url, _) = serve_election(&e.data, Some(&e.evidence)).await;
    let c = HubClient::new(&url, Duration::from_secs(30)).unwrap();
    fetch_verified_key_set(&c, &id, &e.trusted).await.unwrap();
    assert_eq!(verify(&c, e).await.unwrap().tally, e.expected_tally);
    // A missing or foreign signature is refused like a forged committee.
    let mut other = e.params.clone();
    other.max_value += 1;
    let foreign = sign_create(&other, &e.organizer, &mut rng(10)).unwrap();
    for sig in [Vec::new(), foreign] {
        let mut d = e.data.clone();
        d.organizer_sig = sig;
        let (url, _) = serve_election(&d, None).await;
        let c = HubClient::new(&url, Duration::from_secs(30)).unwrap();
        assert!(matches!(
            fetch_verified_key_set(&c, &id, &e.trusted).await,
            Err(SdkError::Verify(VerifyError::OrganizerSignature(_)))
        ));
    }
}

/// An organizer that did not create the election in this process (a restart, another device) has
/// only the signature to tell its params from a forgery.
#[tokio::test]
async fn wait_ready_refuses_params_the_organizer_did_not_sign() {
    let real = election();
    let forged = build_forged_election(2);
    let id = real.params.election_id;
    let wait = |url: String| async move {
        let c = HubClient::new(&url, Duration::from_secs(30)).unwrap();
        // The fixture's organizer key is the first draw of `rng(7)`.
        let sk = wardens_crypto::UserSigningKey::generate(&mut rng(7));
        assert_eq!(sk.public_key(), real.organizer.public_key());
        let org = Organizer::new(sk, c);
        org.wait_ready(&id, &real.trusted, Duration::from_secs(5))
            .await
    };
    let (url, _) = serve_election(&forged.data, None).await;
    assert!(matches!(
        wait(url).await,
        Err(SdkError::Verify(VerifyError::OrganizerSignature(_)))
    ));
    let (url, _) = serve_election(&real.data, None).await;
    assert_eq!(wait(url).await.unwrap().params, real.params);
}
