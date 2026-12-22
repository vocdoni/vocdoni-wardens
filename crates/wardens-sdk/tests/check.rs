//! `verify_election_with` (progress, receipt fates, authenticated params, ballot proofs), the recorded
//! transcript and its replay, `GET` retries of `Busy` and `Unavailable`, and the policy route.
mod common;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use wardens_ballot::testing::DigestBoundProof;
use wardens_ballot::validator::PolicyValidator;
use wardens_crypto::Fp;
use wardens_protocol::package::{full_pkg_digest, parse_full_package};
use wardens_protocol::wire::{ApiError, ErrorCode, encode, routes};
use wardens_sdk::client::{GET_TRIES, MAX_POLICY_BYTES};
use wardens_sdk::{
    CheckOptions, HubClient, Phase, Progress, ReceiptStatus, SdkError, Transcript, VerifyError,
    verify_election_with, verify_verified_election,
};

fn client(url: &str) -> HubClient {
    HubClient::new(url, Duration::from_secs(30)).unwrap()
}

fn api_err(code: ErrorCode) -> (u16, Vec<u8>) {
    let e = ApiError {
        code,
        detail: String::new(),
        batch_errors: Vec::new(),
    };
    (code.http_status(), encode(&e).unwrap())
}

/// The receipt of the package at `(batch, position)` of the fixture.
fn receipt_at(e: &Election, batch: usize, position: usize) -> [u8; 32] {
    full_pkg_digest(&e.params, &e.batch_packages[batch][position]).unwrap()
}

fn voter_at(e: &Election, batch: usize, position: usize) -> [u8; 32] {
    let full = &e.batch_packages[batch][position];
    parse_full_package(&e.params, full)
        .unwrap()
        .package
        .voter_id
}

/// Progress after each batch of both passes; the fate of a counted, a superseded and an
/// excluded receipt, and of one the log does not hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_reports_progress_params_and_receipt_fates() {
    let e = election();
    let id = e.params.election_id;
    let (url, _) = serve_election(&e.data, Some(&e.evidence)).await;
    let c = client(&url);
    let seen = Mutex::new(Vec::new());
    let progress = |p: Progress| seen.lock().unwrap().push(p);
    let fate = |batch: u32, position: u32, final_for_voter, excluded, counted| ReceiptStatus {
        logged: Some((batch, position)),
        voter_id: Some(voter_at(e, batch as usize, position as usize)),
        final_for_voter,
        excluded,
        counted,
    };
    let cases = [
        (receipt_at(e, 0, 0), Some(fate(0, 0, true, false, true))),
        (receipt_at(e, 0, 1), Some(fate(0, 1, false, false, false))),
        (receipt_at(e, 0, 2), Some(fate(0, 2, true, true, false))),
        (receipt_at(e, 1, 0), Some(fate(1, 0, true, false, true))),
        ([0x5A; 32], None),
    ];
    for (receipt, want) in cases {
        seen.lock().unwrap().clear();
        let opts = CheckOptions {
            receipt: Some(receipt),
            progress: Some(&progress),
            ..CheckOptions::new(&e.complaints)
        };
        let checked = verify_election_with(&c, &id, &e.trusted, opts)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(checked.outcome.tally, e.expected_tally);
        assert_eq!(checked.params, e.params);
        assert_eq!(checked.manifest_head, e.data.manifest.manifest_head);
        let got = checked.receipt.unwrap();
        match want {
            Some(want) => assert_eq!(got, want),
            None => assert_eq!(got.logged, None),
        }
        let seen = seen.lock().unwrap();
        let phases: Vec<_> = seen
            .iter()
            .map(|p| (p.phase, p.batches_done, p.batches_total, p.proofs_checked))
            .collect();
        // Two batches, newest first, then batch 0 again for voter 2's excluded package.
        assert_eq!(
            phases,
            vec![
                (Phase::Batches, 1, 2, 0),
                (Phase::Batches, 2, 2, 0),
                (Phase::Revisit, 1, 1, 0)
            ]
        );
    }
}

/// With a validator every counted package's proof is checked from its body after the batches,
/// and counted in the progress; a proof that does not bind its package is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_with_a_validator_checks_every_ballot_proof() {
    let e = election();
    let id = e.params.election_id;
    let v = DigestBoundProof::new();
    v.register(&e.policy).unwrap();
    let (url, _) = serve_election(&e.data, Some(&e.evidence)).await;
    let seen = Mutex::new(Vec::new());
    let progress = |p: Progress| seen.lock().unwrap().push((p.phase, p.proofs_checked));
    let opts = CheckOptions {
        validator: Some(&v),
        progress: Some(&progress),
        ..CheckOptions::new(&e.complaints)
    };
    let checked = verify_election_with(&client(&url), &id, &e.trusted, opts).await;
    assert_eq!(checked.unwrap().unwrap().outcome.tally, e.expected_tally);
    // Two batches, then the proofs, counted as each group of bodies read is checked.
    let seen = seen.lock().unwrap().clone();
    let batches = seen.iter().filter(|(p, _)| *p == Phase::Batches).count();
    let proofs: Vec<u64> = (seen.iter().filter(|(p, _)| *p == Phase::Proofs))
        .map(|(_, n)| *n)
        .collect();
    assert_eq!(batches, 2, "{seen:?}");
    assert!(
        seen.iter().all(|(p, n)| *p == Phase::Proofs || *n == 0),
        "{seen:?}"
    );
    assert!(proofs.windows(2).all(|w| w[0] < w[1]), "{seen:?}");
    assert_eq!(proofs.last(), Some(&3), "{seen:?}");
    let mut bad = e.data.clone();
    bad.batches[1][0].validity_proof = Some(vec![0; 32]);
    let (url, _) = serve_election(&bad, Some(&e.evidence)).await;
    let opts = CheckOptions {
        validator: Some(&v),
        ..CheckOptions::new(&e.complaints)
    };
    let r = verify_election_with(&client(&url), &id, &e.trusted, opts).await;
    assert!(
        matches!(r, Ok(Err(VerifyError::BallotProof { batch_no: 1, .. }))),
        "{r:?}"
    );
}

/// The inner result is the verdict on served data, the outer one a failed fetch; an election
/// without a manifest is `NotClosed`.
#[tokio::test]
async fn verdicts_and_failed_fetches_stay_apart() {
    let e = election();
    let id = e.params.election_id;
    // Validly signed by warden 2, but the aggregate does not open its commitment sum.
    let mut tampered = e.data.clone();
    let p = &e.data.result.partials[1];
    let sums = shifted_sums(p, 0, Fp::ONE);
    tampered.result.partials[1] = forge_partial(p, &sums, &p.randomness, &e.wardens[1]);
    let (url, _) = serve_election(&tampered, Some(&e.evidence)).await;
    let r = verify_election_with(
        &client(&url),
        &id,
        &e.trusted,
        CheckOptions::new(&e.complaints),
    )
    .await
    .unwrap();
    assert!(
        matches!(r, Err(VerifyError::BadAggregate { index: 2, .. })),
        "{r:?}"
    );

    let mut m = election_routes(&e.data, Some(&e.evidence));
    m.remove(&format!("GET {}", routes::manifest(&id)));
    m.insert(
        format!("GET {}", routes::manifest(&id)),
        api_err(ErrorCode::NotFound),
    );
    let url = serve(static_routes(m)).await;
    let r = verify_election_with(
        &client(&url),
        &id,
        &e.trusted,
        CheckOptions::new(&e.complaints),
    )
    .await;
    assert!(matches!(r, Err(SdkError::NotClosed)), "{r:?}");
}

/// `pinned` compares the served params before anything but the election is read: equal params
/// verify, other params are `ParamsMismatch`.
#[tokio::test]
async fn pinned_params_are_compared_first() {
    let e = election();
    let id = e.params.election_id;
    let routes_all = election_routes(&e.data, Some(&e.evidence));
    let mut t = Transcript::new();
    for (k, v) in &routes_all {
        t.responses
            .insert(k.strip_prefix("GET ").unwrap().to_string(), v.clone());
    }
    let opts = |p| CheckOptions {
        pinned: Some(p),
        ..CheckOptions::new(&e.complaints)
    };
    let replay = HubClient::replay(t.clone());
    let r = verify_election_with(&replay, &id, &e.trusted, opts(&e.params)).await;
    assert_eq!(r.unwrap().unwrap().outcome.tally, e.expected_tally);
    let mut later = e.params.clone();
    later.end += 1;
    // Only the election is served: a later fetch would fail instead.
    let path = routes::election(&id);
    let only = Transcript {
        responses: [(path.clone(), t.responses[&path].clone())].into(),
        ..Transcript::new()
    };
    for t in [t, only] {
        let r = verify_election_with(&HubClient::replay(t), &id, &e.trusted, opts(&later)).await;
        assert!(matches!(r, Ok(Err(VerifyError::ParamsMismatch))), "{r:?}");
    }
}

/// A recording client keeps every GET response by path; replayed, the transcript gives the same
/// outcome without a hub, and its encoding is canonical.
#[tokio::test]
async fn a_recorded_transcript_replays_the_same_check() {
    let e = election();
    let id = e.params.election_id;
    let (url, _) = serve_election(&e.data, Some(&e.evidence)).await;
    let c = client(&url).recording();
    let live = verify_verified_election(&c, &id, &e.trusted, &e.complaints, None)
        .await
        .unwrap();
    let t = c.transcript().unwrap();
    assert!(t.responses.contains_key(&routes::log(&id)));
    assert_eq!(
        t.responses.get(&routes::election(&id)).map(|r| r.0),
        Some(200)
    );
    let bytes = t.encode().unwrap();
    let back = Transcript::decode(&bytes).unwrap();
    assert_eq!(back, t);
    let replay = HubClient::replay(back);
    assert_eq!(
        verify_verified_election(&replay, &id, &e.trusted, &e.complaints, None)
            .await
            .unwrap(),
        live
    );
    assert!(replay.bytes_received() > 0);

    // Strict decoding: a trailing byte, another version.
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(Transcript::decode(&longer).is_err());
    let mut other = t.clone();
    other.version = 2;
    assert!(matches!(
        Transcript::decode(&other.encode().unwrap()),
        Err(SdkError::InvalidInput(_))
    ));
    // A path missing from the transcript reads as a bare 404.
    let r = HubClient::replay(Transcript::new()).election(&id).await;
    assert!(
        matches!(r, Err(SdkError::Http { status: 404, .. })),
        "{r:?}"
    );
}

/// The checks' futures stay `Send`, so a multi-thread runtime can spawn them.
#[test]
fn check_futures_are_send() {
    fn send<T: Send>(_: T) {}
    let e = election();
    let c = client("http://127.0.0.1:9");
    let id = e.params.election_id;
    let progress = |_: Progress| {};
    let opts = CheckOptions {
        progress: Some(&progress),
        ..CheckOptions::new(&e.complaints)
    };
    send(verify_verified_election(
        &c,
        &id,
        &e.trusted,
        &e.complaints,
        None,
    ));
    send(verify_election_with(&c, &id, &e.trusted, opts));
}

/// A hub that answers `Busy` `n` times, then `ok`; counts the requests.
fn busy_then(n: usize, code: ErrorCode, ok: Vec<u8>) -> (Handler, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let h: Handler = Arc::new(move |_, _, _| {
        if c.fetch_add(1, Ordering::SeqCst) < n {
            api_err(code)
        } else {
            (200, ok.clone())
        }
    });
    (h, calls)
}

#[tokio::test]
async fn gets_retry_busy_and_unavailable_after_retry_after() {
    let e = election();
    let id = e.params.election_id;
    let census = encode(&wardens_protocol::wire::CensusResponse {
        census: e.data.census.clone(),
    })
    .unwrap();
    for code in [ErrorCode::Busy, ErrorCode::Unavailable] {
        let (h, calls) = busy_then(2, code, census.clone());
        let c = client(&serve_with(h, Some(1)).await);
        let start = Instant::now();
        assert_eq!(c.census(&id).await.unwrap(), e.data.census, "{code:?}");
        let took = start.elapsed();
        assert_eq!(calls.load(Ordering::SeqCst), 3, "{code:?}");
        assert!(took >= Duration::from_secs(2), "{took:?}");
        assert!(took < Duration::from_secs(4), "{took:?}");
    }
}

#[tokio::test]
async fn gets_give_up_after_eight_tries_or_sixty_seconds_of_waiting() {
    let e = election();
    let id = e.params.election_id;
    let (h, calls) = busy_then(usize::MAX, ErrorCode::Busy, Vec::new());
    let r = client(&serve_with(h, Some(0)).await).census(&id).await;
    assert!(matches!(r, Err(SdkError::Api(a)) if a.code == ErrorCode::Busy));
    assert_eq!(calls.load(Ordering::SeqCst), GET_TRIES as usize);

    // A Retry-After past the budget is not waited for.
    let (h, calls) = busy_then(usize::MAX, ErrorCode::Busy, Vec::new());
    let start = Instant::now();
    let r = client(&serve_with(h, Some(61)).await).census(&id).await;
    assert!(matches!(r, Err(SdkError::Api(a)) if a.code == ErrorCode::Busy));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(start.elapsed() < Duration::from_secs(5));

    // Other errors are not retried.
    let (h, calls) = busy_then(usize::MAX, ErrorCode::NotFound, Vec::new());
    let r = client(&serve_with(h, Some(0)).await).census(&id).await;
    assert!(matches!(r, Err(SdkError::Api(a)) if a.code == ErrorCode::NotFound));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// R48: a `Retry-After` of `u64::MAX` seconds after a wait already spent is past the budget: the
/// GET gives up with the hub's error, and the sum of the waits never overflows.
#[tokio::test]
async fn a_huge_retry_after_after_a_wait_gives_up() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let id = election().params.election_id;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let (status, body) = api_err(ErrorCode::Busy);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let secs = match counted.fetch_add(1, Ordering::SeqCst) {
                0 => 1,
                _ => u64::MAX,
            };
            let mut head = [0u8; 8192];
            let _ = sock.read(&mut head).await;
            let reply = format!(
                "HTTP/1.1 {status} Busy\r\ncontent-length: {}\r\nretry-after: {secs}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });
    let r = client(&format!("http://{addr}")).census(&id).await;
    assert!(matches!(r, Err(SdkError::Api(a)) if a.code == ErrorCode::Busy));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// `GET /policy`: the bytes, `None` on a 404 with or without an `ApiError`, and the cap.
#[tokio::test]
async fn the_policy_route_is_optional_and_capped() {
    let id = election().params.election_id;
    let path = format!("GET {}", routes::policy(&id));
    let served = |answer: (u16, Vec<u8>)| {
        let mut m = HashMap::new();
        m.insert(path.clone(), answer);
        serve(static_routes(m))
    };
    let c = client(&served((200, vec![7; MAX_POLICY_BYTES])).await);
    assert_eq!(
        c.policy(&id).await.unwrap(),
        Some(vec![7; MAX_POLICY_BYTES])
    );
    let c = client(&served(api_err(ErrorCode::NotFound)).await);
    assert_eq!(c.policy(&id).await.unwrap(), None);
    // A hub without the route: the framework's plain 404.
    let c = client(&serve(static_routes(HashMap::new())).await);
    assert_eq!(c.policy(&id).await.unwrap(), None);
    let c = client(&served((200, vec![7; MAX_POLICY_BYTES + 1])).await);
    assert!(matches!(
        c.policy(&id).await,
        Err(SdkError::ResponseTooLarge {
            limit: MAX_POLICY_BYTES
        })
    ));
    let c = client(&served((500, b"boom".to_vec())).await);
    assert!(matches!(
        c.policy(&id).await,
        Err(SdkError::Http { status: 500, .. })
    ));
}
