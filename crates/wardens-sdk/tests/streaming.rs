//! The verifier checks before it fetches: the key set, the log and every signature that needs
//! no batch come first, each batch is checked against its log entry as it arrives, newest first,
//! and the commitment sums are built by adding each voter's highest-ranked package met so far.
mod common;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use wardens_protocol::batch::LogEntryInfo;
use wardens_protocol::error::CustodyError;
use wardens_protocol::wire::{
    ApiError, BatchPackagesResponse, ErrorCode, LogResponse, MAX_LOG_PAGE, encode, routes,
};
use wardens_sdk::{
    HubClient, SdkError, Transcript, VerifiedOutcome, VerifyError, fetch_election_data,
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

/// The honest election fetches each batch once, and batch 0 again for voter 2's excluded
/// package; voter 1's superseded package there is met after its final one, so never added.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_batch_is_fetched_once_plus_the_excluded_ones() {
    let e = election();
    let (url, fetches) = serve_election(&e.data, Some(&e.evidence)).await;
    let out = verify(&client(&url), e).await.unwrap();
    assert_eq!(out.tally, e.expected_tally);
    assert_eq!(fetches.load(Ordering::Relaxed), e.data.log.len() + 1);
}

/// A hub that serves batch 0 honestly, then other bytes when it is read again for the
/// complaint, is caught by the second `D_b` check.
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

/// Log pages by the `from` each answers.
type Pages = Vec<(u32, Vec<LogEntryInfo>)>;

/// `e` as a hub serves it with the log in pages only: `pages` answer `GET /log?from=&limit=` at
/// the `limit` the verifier asks for there; the whole-log route is gone.
fn paged(e: &Election, pages: &[(u32, Vec<LogEntryInfo>)]) -> Transcript {
    let id = e.params.election_id;
    let mut t = Transcript::new();
    for (k, v) in election_routes(&e.data, Some(&e.evidence)) {
        t.responses
            .insert(k.strip_prefix("GET ").unwrap().to_string(), v);
    }
    t.responses.remove(&routes::log(&id)).unwrap();
    let end = e.data.log.len() as u32;
    for (from, entries) in pages {
        let path = routes::log_page(&id, *from, (end - from).min(MAX_LOG_PAGE));
        let body = encode(&LogResponse {
            entries: entries.clone(),
        })
        .unwrap();
        t.responses.insert(path, (200, body));
    }
    t
}

/// ARCH-2: a log read in pages of one entry, or in one page, verifies to the outcome of the
/// whole log, and an offline fetch keeps the same log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_read_in_pages_verifies_as_the_whole_log() {
    let e = election();
    let id = e.params.election_id;
    let log = &e.data.log;
    assert_eq!(log.len(), 2);
    let (url, _) = serve_election(&e.data, Some(&e.evidence)).await;
    let whole = verify(&client(&url), e).await.unwrap();
    assert_eq!(whole.tally, e.expected_tally);
    let ones = [(0, vec![log[0].clone()]), (1, vec![log[1].clone()])];
    for pages in [&ones[..], &[(0, log.clone())][..]] {
        let c = HubClient::replay(paged(e, pages));
        assert_eq!(verify(&c, e).await.unwrap(), whole);
        assert_eq!(&fetch_election_data(&c, &id).await.unwrap().log, log);
    }
}

/// ARCH-2: pages that do not continue each other are refused as the same log served whole is:
/// a gap, an overlap, a reordered page, an entry changed or forked between pages, entries past
/// the manifest's count and a log that ends early.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inconsistent_log_pages_are_refused() {
    use VerifyError::*;
    let e = election();
    let id = e.params.election_id;
    let (e0, e1) = (e.data.log[0].clone(), e.data.log[1].clone());
    let renumbered = |n| LogEntryInfo {
        batch_no: n,
        ..e1.clone()
    };
    let mut changed = e1.clone();
    changed.d_b[0] ^= 1;
    // Batch 1 of another election from the same committee: certified, and it chains from e0.
    let fork = build_election(Last::OffPolynomial).data.log[1].clone();
    assert_eq!((fork.prev_head, fork.batch_no), (e1.prev_head, 1));
    assert_ne!(fork.log_head, e1.log_head);
    let at = |n| Custody(CustodyError::LogPosition(n));
    let cases: Vec<(&str, Pages, VerifyError)> = vec![
        (
            "gap",
            vec![(0, vec![e0.clone()]), (1, vec![renumbered(2)])],
            at(2),
        ),
        (
            "overlap",
            vec![(0, vec![e0.clone()]), (1, vec![e0.clone()])],
            at(0),
        ),
        ("reordered", vec![(0, vec![e1.clone(), e0.clone()])], at(1)),
        (
            "changed",
            vec![(0, vec![e0.clone()]), (1, vec![changed])],
            Custody(CustodyError::HeadChain(1)),
        ),
        (
            "forked",
            vec![(0, vec![e0.clone()]), (1, vec![fork.clone()])],
            HeadMismatch {
                computed: fork.log_head,
            },
        ),
        (
            "past the count",
            vec![(0, vec![e0.clone(), e1.clone(), renumbered(2)])],
            BatchCountMismatch {
                got: 3,
                expected: 2,
            },
        ),
        (
            "short",
            vec![(0, vec![e0.clone()]), (1, vec![])],
            HeadMismatch {
                computed: e0.log_head,
            },
        ),
    ];
    for (name, pages, want) in cases {
        let c = HubClient::replay(paged(e, &pages));
        match verify(&c, e).await {
            Err(SdkError::Verify(got)) => assert_eq!(got, want, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
        // The offline fetch refuses what its unsigned check sees, before any batch.
        let r = fetch_election_data(&c, &id).await;
        assert!(matches!(r, Err(SdkError::Verify(_))), "{name}: {r:?}");
    }
}

fn bad_request() -> (u16, Vec<u8>) {
    let e = ApiError {
        code: ErrorCode::BadRequest,
        detail: "the only parameter is from=<batch number>".into(),
        batch_errors: Vec::new(),
    };
    (400, encode(&e).unwrap())
}

/// ARCH-2: a hub that answers the page query 400, as one without pages does, is read whole;
/// a 400 after a first page is a failed fetch, never a switch to another log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hub_without_pages_is_read_whole() {
    let e = election();
    let id = e.params.election_id;
    let whole = routes::log(&id);
    let page = format!("{whole}?");
    let served = Arc::new(AtomicUsize::new(0));
    let inner = static_routes(election_routes(&e.data, Some(&e.evidence)));
    let count = served.clone();
    let old: Handler = Arc::new(move |m, p, b| {
        if p.starts_with(&page) {
            return bad_request();
        }
        if p == whole {
            count.fetch_add(1, Ordering::Relaxed);
        }
        inner(m, p, b)
    });
    let c = client(&serve(old).await);
    assert_eq!(verify(&c, e).await.unwrap().tally, e.expected_tally);
    assert_eq!(served.load(Ordering::Relaxed), 1);
    assert_eq!(c.log(&id).await.unwrap().entries, e.data.log);

    let mut t = paged(e, &[(0, vec![e.data.log[0].clone()])]);
    t.responses
        .insert(routes::log_page(&id, 1, 1), bad_request());
    let r = verify(&HubClient::replay(t), e).await;
    assert!(
        matches!(&r, Err(SdkError::Api(a)) if a.code == ErrorCode::BadRequest),
        "{r:?}"
    );
}
