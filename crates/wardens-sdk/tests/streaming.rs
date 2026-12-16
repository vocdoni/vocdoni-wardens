//! The verifier checks before it fetches: the key set, the log and every signature that needs
//! no batch come first, each batch is checked against its log entry as it arrives, and the
//! commitment sums are built by adding every package outside the exclusion set and subtracting
//! the superseded ones read again.
mod common;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use wardens_crypto::Fp;
use wardens_protocol::error::CustodyError;
use wardens_protocol::package::full_pkg_digest;
use wardens_protocol::tally::{ExclusionReport, ExclusionSet};
use wardens_protocol::wire::{BatchPackagesResponse, encode, routes};
use wardens_sdk::{
    ElectionData, HubClient, SdkError, VerifyError, fetch_election_data, verify_election,
    verify_election_data,
};

fn client(url: &str) -> HubClient {
    HubClient::new(url, Duration::from_secs(30)).unwrap()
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
    let (url, fetches) = serve_election(&d, None).await;
    let c = client(&url);
    let r = verify_election(&c, &id, &e.trusted).await;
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
/// package.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_batch_is_fetched_once_plus_the_superseded_ones() {
    let e = election();
    let (url, fetches) = serve_election(&e.data, None).await;
    let out = verify_election(&client(&url), &e.params.election_id, &e.trusted)
        .await
        .unwrap();
    assert_eq!(out.tally, e.expected_tally);
    assert_eq!(fetches.load(Ordering::Relaxed), e.data.log.len() + 1);
}

/// A hub that serves batch 0 honestly, then other bytes when it is read again for the
/// subtraction, is caught by the second `D_b` check.
#[tokio::test]
async fn a_batch_served_differently_the_second_time_is_refused() {
    let e = election();
    let id = e.params.election_id;
    let honest = static_routes(election_routes(&e.data, None));
    let mut swapped = e.data.batches[0].clone();
    swapped.swap(0, 2);
    let second = encode(&BatchPackagesResponse {
        entry: e.data.log[0].clone(),
        envelopes: swapped,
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
        verify_election(&client(&url), &id, &e.trusted)
            .await
            .unwrap_err()
            .to_string(),
        SdkError::Verify(VerifyError::BatchDataMismatch(0)).to_string()
    );
}

/// Warden 1 also reports voter 1's superseded package: excluded and superseded, it is neither
/// added nor subtracted, and the counted set's sums still open every partial.
#[test]
fn a_superseded_package_in_the_exclusion_set_is_not_subtracted() {
    let e = election();
    let mut d: ElectionData = e.data.clone();
    let superseded = full_pkg_digest(&e.params, &e.batch_packages[0][1]).unwrap();
    assert!(!e.counted.iter().any(|c| c.digest == superseded));
    let head = d.manifest.manifest_head;
    let old = &d.exclusions.frozen_reports[0];
    let mut bad = old.bad.clone();
    bad.push(superseded);
    d.exclusions.frozen_reports[0] = ExclusionReport::create(
        e.params.election_id,
        old.index,
        head,
        bad,
        &e.wardens[0],
        &mut rng(5),
    )
    .unwrap();
    let set = ExclusionSet::from_reports(e.params.election_id, head, &d.exclusions.frozen_reports);
    assert_eq!(set.excluded.len(), 2);
    for p in d.result.partials.iter_mut() {
        let mut q = p.clone();
        q.exclusion_digest = set.exclusion_digest;
        let k = usize::from(p.index) - 1;
        *p = forge_partial(
            &q,
            &shifted_sums(p, 0, Fp::ZERO),
            &p.randomness,
            &e.wardens[k],
        );
    }
    d.exclusions.set = Some(set);
    let out = verify_election_data(&d, &e.params.election_id, &e.trusted).unwrap();
    assert_eq!(out.tally, e.expected_tally);
    assert_eq!(out.excluded, 2);
}
