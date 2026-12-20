//! The verifier checks before it fetches: the key set, the log and every signature that needs
//! no batch come first, each batch is checked against its log entry as it arrives, and the
//! commitment sums are built by adding every package outside the exclusion set and subtracting
//! the superseded ones read again.
mod common;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use wardens_protocol::error::CustodyError;
use wardens_protocol::wire::{BatchPackagesResponse, encode, routes};
use wardens_sdk::{
    HubClient, SdkError, VerifiedOutcome, VerifyError, fetch_election_data,
    verify_verified_election,
};

fn client(url: &str) -> HubClient {
    HubClient::new(url, Duration::from_secs(30)).unwrap()
}

async fn verify(c: &HubClient, e: &Election) -> Result<VerifiedOutcome, SdkError> {
    verify_verified_election(c, &e.params.election_id, &e.trusted, &e.complaints, None).await
}

/// A served log of 400 copies of entry 0, broken at position 1 (it repeats batch number 0),
/// makes no batch request: the log is verified first.
#[tokio::test]
async fn a_broken_log_is_refused_before_any_batch_is_fetched() {
    let e = election();
    let id = e.params.election_id;
    let mut d = e.data.clone();
    d.log = vec![e.data.log[0].clone(); 400];
    d.manifest.batch_count = 400;
    let (url, fetches) = serve_election(&d, Some(&e.evidence)).await;
    let c = client(&url);
    let r = verify(&c, e).await;
    assert!(
        matches!(
            r,
            Err(SdkError::Verify(VerifyError::Custody(
                CustodyError::LogPosition(0)
            )))
        ),
        "{r:?}"
    );
    let r = fetch_election_data(&c, &id).await;
    assert!(
        matches!(
            r,
            Err(SdkError::Verify(VerifyError::Custody(
                CustodyError::LogPosition(0)
            )))
        ),
        "{r:?}"
    );
    assert_eq!(fetches.load(Ordering::Relaxed), 0, "batch fetches");
}

/// The honest election fetches each batch once, and batch 0 again for voter 1's superseded
/// package and voter 2's excluded one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_batch_is_fetched_once_plus_the_superseded_ones() {
    let e = election();
    let (url, fetches) = serve_election(&e.data, Some(&e.evidence)).await;
    let out = verify(&client(&url), e).await.unwrap();
    assert_eq!(out.tally, e.expected_tally);
    assert_eq!(fetches.load(Ordering::Relaxed), e.data.log.len() + 1);
}

/// A hub that serves batch 0 honestly, then other bytes when it is read again for the
/// subtraction, is caught by the second `D_b` check.
#[tokio::test]
async fn a_batch_served_differently_the_second_time_is_refused() {
    let e = election();
    let id = e.params.election_id;
    let honest = static_routes(election_routes(&e.data, Some(&e.evidence)));
    let mut swapped = e.data.batches[0].clone();
    swapped.swap(0, 2);
    let body_hashes = swapped.iter().map(|e| body_of(e).0).collect();
    let second = encode(&BatchPackagesResponse {
        entry: e.data.log[0].clone(),
        envelopes: swapped,
        body_hashes,
    })
    .unwrap();
    let path = routes::batch_packages(&id, 0);
    let seen = Arc::new(AtomicUsize::new(0));
    let handler: Handler = Arc::new(move |m, p, b| {
        if p == path && seen.fetch_add(1, Ordering::Relaxed) > 0 {
            return (200, second.clone());
        }
        honest(m, p, b)
    });
    let url = serve(handler).await;
    assert_eq!(
        verify(&client(&url), e).await.unwrap_err().to_string(),
        SdkError::Verify(VerifyError::BatchDataMismatch(0)).to_string()
    );
}
