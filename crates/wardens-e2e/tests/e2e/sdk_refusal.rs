//! AC-E18: the SDK refuses to build a ballot over a key set that fails D5.5. The key set comes
//! from a live election and is tampered client-side, then served to the SDK by a stub hub.
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_protocol::ElectionId;
use wardens_protocol::error::{CeremonyError, ParamsError};
use wardens_protocol::params::TrustedWardens;
use wardens_protocol::wire::{ElectionInfo, encode};
use wardens_sdk::{HubClient, SdkError, VerifyError, fetch_verified_key_set};

use crate::harness::*;

/// Serves `info` from a stub hub and runs the SDK's key-set fetch (the only way to obtain the
/// `VerifiedKeySet` a ballot needs).
async fn fetch(
    info: &ElectionInfo,
    id: &ElectionId,
    trusted: &TrustedWardens,
) -> Result<(), SdkError> {
    let (url, server) = serve_fixed(encode(info).unwrap()).await;
    let client = HubClient::new(&url, Duration::from_secs(10)).unwrap();
    let r = fetch_verified_key_set(&client, id, trusted)
        .await
        .map(|_| ());
    server.abort();
    r
}

fn key_set_error(r: Result<(), SdkError>) -> CeremonyError {
    match r {
        Err(SdkError::Verify(VerifyError::KeySet(e))) => e,
        other => panic!("expected a key set refusal, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e18_sdk_refuses_bad_key_sets() {
    let c = Cluster::start(
        "e18",
        ClusterConfig::new(
            4,
            HubTimeouts {
                ack_timeout: Duration::from_secs(20),
                ceremony_timeout: Duration::from_secs(30),
                report_timeout: Duration::from_secs(10),
                tally_deadline: Duration::from_secs(120),
                partial_grace: Duration::from_millis(300),
                tick: Duration::from_millis(200),
                auth_timeout: Duration::from_secs(60),
                ready_deadline: Duration::from_secs(60),
                transfer_idle: Duration::from_secs(60),
                transfer_deadline: Duration::from_secs(900),
                quarantine_timeout: Duration::from_secs(120),
                nack_grace: Duration::from_millis(300),
                reconnect_grace: Duration::from_secs(2),
                progress_stall: Duration::from_secs(60),
                max_tally_deadline: Duration::from_secs(24 * 3600),
                selection_deadline: Duration::from_secs(600),
            },
        ),
    )
    .await;
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &[0]).await;
    let info = c.client().election(&e.id).await.unwrap();
    let trusted = c.trusted();

    // Control: the untampered key set passes through the stub, and a ballot can be built.
    fetch(&info, &e.id, &trusted).await.unwrap();

    // One ek_i signature is invalid.
    let mut bad_sig = info.clone();
    bad_sig.key_set.as_mut().unwrap().keys[1].sig[50] ^= 1;
    assert!(matches!(
        key_set_error(fetch(&bad_sig, &e.id, &trusted).await),
        CeremonyError::Signature(_)
    ));

    // A committee member is not in the client's TrustedWardens (the hub registers warden 3,
    // this client does not trust it).
    let partial_trust = TrustedWardens::from_public_keys([1, 2, 4].map(warden_pk)).unwrap();
    assert_eq!(
        key_set_error(fetch(&info, &e.id, &partial_trust).await),
        CeremonyError::Params(ParamsError::UntrustedWarden)
    );

    // The committee has a duplicate: [A, A, C].
    let mut dup = info.clone();
    let ks = dup.key_set.as_mut().unwrap();
    ks.params.committee[1] = ks.params.committee[0];
    assert_eq!(
        key_set_error(fetch(&dup, &e.id, &trusted).await),
        CeremonyError::Params(ParamsError::DuplicateMember)
    );

    // params_digest mismatch: the params differ (still D2-valid) from those the keys signed.
    let mut other_params = info.clone();
    let ks = other_params.key_set.as_mut().unwrap();
    ks.params.max_value += 1;
    ks.params.validate(&trusted, None).unwrap();
    assert_ne!(ks.params.digest(), e.keys.params_digest);
    assert!(matches!(
        key_set_error(fetch(&other_params, &e.id, &trusted).await),
        CeremonyError::Signature(_)
    ));
    c.shutdown().await;
}
