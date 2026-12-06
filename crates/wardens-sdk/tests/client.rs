//! HubClient error mapping, Sequencer verification/retry, and trusted-warden loading,
//! against a minimal fake hub.
mod common;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use wardens_protocol::VoterId;
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::wire::{
    AdmissionError, ApiError, BatchCommittedResponse, BatchResponse, ErrorCode, LogResponse,
    ManifestResponse, PackageStatus, encode, routes,
};
use wardens_sdk::{HubClient, RetryPolicy, SdkError, Sequencer, VerifyError, load_trusted_wardens};

fn api_err(code: ErrorCode, errs: Vec<(u32, AdmissionError)>) -> (u16, Vec<u8>) {
    (
        code.http_status(),
        encode(&ApiError {
            code,
            detail: String::new(),
            batch_errors: errs,
        })
        .unwrap(),
    )
}

fn committed(batch: usize) -> BatchCommittedResponse {
    let e = election();
    let entry = &e.data.log[batch];
    BatchCommittedResponse {
        batches: vec![wardens_protocol::wire::CommittedBatch {
            certificate: entry.cert.clone(),
            log_head: entry.log_head,
            digests: wardens_protocol::batch::package_digests(&e.batch_packages[batch]),
        }],
        quarantined: Vec::new(),
        refused: Vec::new(),
        already_logged: Vec::new(),
    }
}

fn policy(attempts: u32) -> RetryPolicy {
    RetryPolicy {
        attempts,
        backoff: Duration::from_millis(10),
    }
}

#[tokio::test]
async fn non_api_error_bodies_become_http_errors_and_api_errors_decode() {
    let id = election().params.election_id;
    let mut m = HashMap::new();
    m.insert(
        format!("GET {}", routes::census(&id)),
        api_err(ErrorCode::NotFound, vec![]),
    );
    let url = serve(static_routes(m)).await;
    let c = HubClient::new(&url, Duration::from_secs(5)).unwrap();
    // Unknown route: plain-text 404 from the "framework".
    match c.log(&id).await {
        Err(SdkError::Http { status: 404, body }) => assert_eq!(body, "not found"),
        other => panic!("{other:?}"),
    }
    match c.census(&id).await {
        Err(SdkError::Api(e)) => assert_eq!(e.code, ErrorCode::NotFound),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn manifest_is_none_before_close_and_decodes_after() {
    let e = election();
    let id = e.params.election_id;
    let mut m = HashMap::new();
    m.insert(
        format!("GET {}", routes::manifest(&id)),
        api_err(ErrorCode::NotFound, vec![]),
    );
    let c = HubClient::new(&serve(static_routes(m)).await, Duration::from_secs(5)).unwrap();
    assert_eq!(c.manifest(&id).await.unwrap(), None);

    let manifest: FinalManifest = e.data.manifest.clone();
    let mut m = HashMap::new();
    m.insert(
        format!("GET {}", routes::manifest(&id)),
        (
            200,
            encode(&ManifestResponse {
                manifest: manifest.clone(),
            })
            .unwrap(),
        ),
    );
    let c = HubClient::new(&serve(static_routes(m)).await, Duration::from_secs(5)).unwrap();
    assert_eq!(c.manifest(&id).await.unwrap(), Some(manifest));

    // Garbage in a 200 is a decode error, never a panic.
    let mut m = HashMap::new();
    m.insert(format!("GET {}", routes::census(&id)), (200, vec![0xFF; 7]));
    let c = HubClient::new(&serve(static_routes(m)).await, Duration::from_secs(5)).unwrap();
    assert!(matches!(c.census(&id).await, Err(SdkError::Decode(_))));
    let _: Vec<VoterId> = Vec::new();
}

#[tokio::test]
async fn sequencer_returns_verified_certificate() {
    let e = election();
    let id = e.params.election_id;
    let mut m = HashMap::new();
    m.insert(
        format!("POST {}", routes::batches(&id)),
        (200, encode(&committed(0)).unwrap()),
    );
    let c = HubClient::new(&serve(static_routes(m)).await, Duration::from_secs(5)).unwrap();
    let seq = Sequencer::new(c, e.trusted.clone());
    let resp = seq
        .submit_batch(&e.verified, envelopes(e, 0), policy(1))
        .await
        .unwrap();
    assert_eq!(resp, committed(0));
}

#[tokio::test]
async fn sequencer_rejects_forged_and_foreign_certificates() {
    let e = election();
    let id = e.params.election_id;
    // Certificate of batch 1 returned for the packages of batch 0.
    let mut m = HashMap::new();
    m.insert(
        format!("POST {}", routes::batches(&id)),
        (200, encode(&committed(1)).unwrap()),
    );
    let c = HubClient::new(&serve(static_routes(m)).await, Duration::from_secs(5)).unwrap();
    let seq = Sequencer::new(c, e.trusted.clone());
    let err = seq
        .submit_batch(&e.verified, envelopes(e, 0), policy(1))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::Verify(VerifyError::Custody(_))));

    // Right certificate but a log head the hub made up.
    let mut resp = committed(0);
    resp.batches[0].log_head[0] ^= 1;
    let mut m = HashMap::new();
    m.insert(
        format!("POST {}", routes::batches(&id)),
        (200, encode(&resp).unwrap()),
    );
    let c = HubClient::new(&serve(static_routes(m)).await, Duration::from_secs(5)).unwrap();
    let seq = Sequencer::new(c, e.trusted.clone());
    let err = seq
        .submit_batch(&e.verified, envelopes(e, 0), policy(1))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::Verify(VerifyError::CertHead)));

    // The sequencer's own trust set decides, not the hub's: no trusted signers -> reject.
    let mut m = HashMap::new();
    m.insert(
        format!("POST {}", routes::batches(&id)),
        (200, encode(&committed(0)).unwrap()),
    );
    let c = HubClient::new(&serve(static_routes(m)).await, Duration::from_secs(5)).unwrap();
    let none = wardens_protocol::params::TrustedWardens::default();
    let err = Sequencer::new(c, none)
        .submit_batch(&e.verified, envelopes(e, 0), policy(1))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::Verify(VerifyError::Custody(_))));
}

#[tokio::test]
async fn sequencer_retries_busy_then_succeeds_and_gives_up() {
    let e = election();
    let id = e.params.election_id;
    let calls = Arc::new(AtomicUsize::new(0));
    let body = encode(&committed(0)).unwrap();
    let c2 = calls.clone();
    let handler: Handler = Arc::new(move |_, _, _| {
        if c2.fetch_add(1, Ordering::SeqCst) < 2 {
            api_err(ErrorCode::Busy, vec![])
        } else {
            (200, body.clone())
        }
    });
    let c = HubClient::new(&serve(handler).await, Duration::from_secs(5)).unwrap();
    let seq = Sequencer::new(c, e.trusted.clone());
    seq.submit_batch(&e.verified, envelopes(e, 0), policy(3))
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // Too few attempts: the last Busy is returned.
    calls.store(0, Ordering::SeqCst);
    let err = seq
        .submit_batch(&e.verified, envelopes(e, 0), policy(2))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::Api(a) if a.code == ErrorCode::Busy));

    // Non-retryable errors are returned at once.
    let calls = Arc::new(AtomicUsize::new(0));
    let c3 = calls.clone();
    let handler: Handler = Arc::new(move |_, _, _| {
        c3.fetch_add(1, Ordering::SeqCst);
        api_err(ErrorCode::NotOpen, vec![])
    });
    let c = HubClient::new(&serve(handler).await, Duration::from_secs(5)).unwrap();
    let err = Sequencer::new(c, e.trusted.clone())
        .submit_batch(&e.verified, envelopes(e, 0), policy(5))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::Api(a) if a.code == ErrorCode::NotOpen));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let _ = id;
}

#[tokio::test]
async fn sequencer_retries_unavailable_after_retry_after() {
    let e = election();
    let calls = Arc::new(AtomicUsize::new(0));
    let body = encode(&committed(0)).unwrap();
    let c2 = calls.clone();
    let handler: Handler = Arc::new(move |_, _, _| {
        if c2.fetch_add(1, Ordering::SeqCst) < 2 {
            api_err(ErrorCode::Unavailable, vec![])
        } else {
            (200, body.clone())
        }
    });
    let c = HubClient::new(&serve_with(handler, Some(1)).await, Duration::from_secs(5)).unwrap();
    let start = std::time::Instant::now();
    // backoff is 10 ms: only the hub's Retry-After explains a 1 s wait per retry.
    Sequencer::new(c, e.trusted.clone())
        .submit_batch(&e.verified, envelopes(e, 0), policy(3))
        .await
        .unwrap();
    let took = start.elapsed();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(took >= Duration::from_secs(2), "{took:?}");
    assert!(took < Duration::from_secs(4), "{took:?}");
}

#[test]
fn unavailable_is_retryable_and_not_open_is_not() {
    let api = |code| {
        SdkError::Api(ApiError {
            code,
            detail: String::new(),
            batch_errors: vec![],
        })
    };
    for code in [
        ErrorCode::Busy,
        ErrorCode::InsufficientCustody,
        ErrorCode::Unavailable,
    ] {
        assert!(api(code).is_retryable(), "{code:?}");
    }
    for code in [ErrorCode::NotOpen, ErrorCode::Internal, ErrorCode::NotFound] {
        assert!(!api(code).is_retryable(), "{code:?}");
    }
    let http = |status| SdkError::Http {
        status,
        body: String::new(),
    };
    for status in [502, 503, 504] {
        assert!(http(status).is_retryable(), "{status}");
    }
    for status in [400, 404, 500, 501, 505] {
        assert!(!http(status).is_retryable(), "{status}");
    }
}

#[tokio::test]
async fn duplicate_resubmission_returns_the_committed_certificate() {
    let e = election();
    let id = e.params.election_id;
    let dups: Vec<_> = (0..3)
        .map(|i| (i, AdmissionError::DuplicatePackage))
        .collect();
    let mut m = HashMap::new();
    m.insert(
        format!("POST {}", routes::batches(&id)),
        api_err(ErrorCode::BatchRejected, dups),
    );
    m.insert(
        format!("GET {}", routes::log(&id)),
        (
            200,
            encode(&LogResponse {
                entries: e.data.log.clone(),
            })
            .unwrap(),
        ),
    );
    let c = HubClient::new(&serve(static_routes(m)).await, Duration::from_secs(5)).unwrap();
    let seq = Sequencer::new(c, e.trusted.clone());
    let resp = seq
        .submit_batch(&e.verified, envelopes(e, 0), policy(1))
        .await
        .unwrap();
    assert_eq!(resp, committed(0));

    // Mixed rejection reasons are surfaced, not papered over.
    let mixed = vec![
        (0, AdmissionError::DuplicatePackage),
        (1, AdmissionError::NotInCensus),
    ];
    let mut m = HashMap::new();
    m.insert(
        format!("POST {}", routes::batches(&id)),
        api_err(ErrorCode::BatchRejected, mixed),
    );
    let c = HubClient::new(&serve(static_routes(m)).await, Duration::from_secs(5)).unwrap();
    let err = Sequencer::new(c, e.trusted.clone())
        .submit_batch(&e.verified, envelopes(e, 0), policy(1))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::Api(a) if a.code == ErrorCode::BatchRejected));
}

#[test]
fn load_trusted_wardens_reads_file_and_rejects_bad_input() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("sdk-trusted");
    std::fs::create_dir_all(&dir).unwrap();
    let hex = |i: usize| -> String {
        warden_sk(i)
            .public_key()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let ok = dir.join("ok.txt");
    std::fs::write(&ok, format!("# wardens\n{} a\n\n{} b\n", hex(0), hex(1))).unwrap();
    let t = load_trusted_wardens(&ok).unwrap();
    assert_eq!(t.len(), 2);
    let dup = dir.join("dup.txt");
    std::fs::write(&dup, format!("{} a\n{} b\n", hex(0), hex(0))).unwrap();
    assert!(matches!(
        load_trusted_wardens(&dup),
        Err(SdkError::Params(_))
    ));
    let bad = dir.join("bad.txt");
    std::fs::write(&bad, "zz nope\n").unwrap();
    assert!(matches!(
        load_trusted_wardens(&bad),
        Err(SdkError::Decode(_))
    ));
    assert!(matches!(
        load_trusted_wardens(&dir.join("missing.txt")),
        Err(SdkError::TrustedFile(_))
    ));
}

/// A raw HTTP/1.1 server answering every request with `head` and then, if `stream` is set,
/// streaming 1 MiB chunks until the client hangs up (no Content-Length: read-until-close).
async fn raw_server(head: &'static str, stream: bool) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                if sock.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let chunk = vec![0u8; 1 << 20];
                while stream && sock.write_all(&chunk).await.is_ok() {}
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn response_bodies_are_capped() {
    use wardens_protocol::wire::MAX_BODY_BYTES;
    use wardens_sdk::client::MAX_LOG_BYTES;
    let id = election().params.election_id;

    // A declared length over the cap is refused before reading.
    let url = raw_server(
        "HTTP/1.1 200 OK\r\ncontent-length: 1099511627776\r\nconnection: close\r\n\r\n",
        false,
    )
    .await;
    let c = HubClient::new(&url, Duration::from_secs(10)).unwrap();
    assert!(matches!(
        c.census(&id).await,
        Err(SdkError::ResponseTooLarge { limit }) if limit == MAX_BODY_BYTES
    ));
    // GET /log has its own, larger cap.
    assert!(matches!(
        c.log(&id).await,
        Err(SdkError::ResponseTooLarge { limit }) if limit == MAX_LOG_BYTES
    ));

    // An undeclared, endless body stops at the cap.
    let url = raw_server("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n", true).await;
    let c = HubClient::new(&url, Duration::from_secs(30)).unwrap();
    assert!(matches!(
        c.census(&id).await,
        Err(SdkError::ResponseTooLarge { limit }) if limit == MAX_BODY_BYTES
    ));
}

/// A verified copy of the fixture's key set (certificates do not cover the flags).
fn verified_keys() -> wardens_protocol::ceremony::VerifiedKeySet {
    let mut k = election().verified.clone();
    k.params.flags |= wardens_protocol::params::FLAG_VERIFIED;
    k
}

/// A hub that answers the first batch with a duplicate at position 0, `status` for that
/// package, the fixture's log and batch 0, and `then` (in order) for the next batches.
fn retry_hub(status: PackageStatus, then: Vec<(u16, Vec<u8>)>) -> Handler {
    let e = election();
    let id = e.params.election_id;
    let x = wardens_protocol::package::pkg_digest(&e.batch_packages[0][0]);
    let posts = Arc::new(AtomicUsize::new(0));
    let log = encode(&LogResponse {
        entries: e.data.log.clone(),
    })
    .unwrap();
    let batch0 = encode(&BatchResponse {
        entry: e.data.log[0].clone(),
        packages: e.batch_packages[0].clone(),
        proofs: vec![],
    })
    .unwrap();
    let status = encode(&status).unwrap();
    Arc::new(move |m, p, _| {
        if m == "POST" && p == routes::batches(&id) {
            let n = posts.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return api_err(
                    ErrorCode::BatchRejected,
                    vec![(0, AdmissionError::DuplicatePackage)],
                );
            }
            return then.get(n - 1).cloned().unwrap_or((500, vec![]));
        }
        if p == routes::package(&id, &x) {
            return (200, status.clone());
        }
        if p == routes::log(&id) {
            return (200, log.clone());
        }
        if p == routes::batch(&id, 0) {
            return (200, batch0.clone());
        }
        (404, b"not found".to_vec())
    })
}

/// Batch 0's first package, then batch 1's packages: position 0 is the duplicate.
fn retry_envelopes() -> Vec<wardens_protocol::package::BallotEnvelope> {
    let e = election();
    let mut v = vec![envelopes(e, 0).remove(0)];
    v.extend(envelopes(e, 1));
    v
}

async fn retry(
    status: PackageStatus,
    then: Vec<(u16, Vec<u8>)>,
    attempts: u32,
) -> Result<BatchCommittedResponse, SdkError> {
    let e = election();
    let c = HubClient::new(
        &serve(retry_hub(status, then)).await,
        Duration::from_secs(5),
    )
    .unwrap();
    Sequencer::new(c, e.trusted.clone())
        .submit_batch(&verified_keys(), retry_envelopes(), policy(attempts))
        .await
}

#[tokio::test]
async fn a_partial_duplicate_retry_checks_each_duplicate_and_sends_the_rest() {
    let e = election();
    let x = wardens_protocol::package::pkg_digest(&e.batch_packages[0][0]);
    let ok = (200, encode(&committed(1)).unwrap());
    let logged = PackageStatus::Logged {
        batch_no: 0,
        position: 0,
    };
    // Logged where the verified log says: dropped, reported, the rest committed.
    let r = retry(logged.clone(), vec![ok.clone()], 1).await.unwrap();
    assert_eq!(
        r.batches[0].certificate,
        committed(1).batches[0].certificate
    );
    assert_eq!(r.already_logged, vec![x]);
    // A Logged claim the log does not back is not believed.
    let wrong = PackageStatus::Logged {
        batch_no: 0,
        position: 1,
    };
    let err = retry(wrong, vec![ok.clone()], 1).await.unwrap_err();
    assert!(
        matches!(&err, SdkError::Api(a) if a.batch_errors == vec![(0, AdmissionError::DuplicatePackage)]),
        "{err:?}"
    );
    // Unknown: the duplicate error stands.
    assert!(
        retry(PackageStatus::Unknown, vec![ok.clone()], 1)
            .await
            .is_err()
    );
    // Rejected: left out and listed.
    let rejected = PackageStatus::Rejected {
        index: 1,
        proof: vec![],
    };
    let r = retry(rejected, vec![ok.clone()], 1).await.unwrap();
    assert_eq!(r.quarantined, vec![x]);
    // The resubmission runs under the caller's policy (Busy, then committed) ...
    let busy = api_err(ErrorCode::Busy, vec![]);
    let r = retry(logged.clone(), vec![busy, ok], 2).await.unwrap();
    assert_eq!(r.already_logged, vec![x]);
    // ... and its errors name the caller's positions: its 1 is the caller's 2.
    let refused = api_err(
        ErrorCode::BatchRejected,
        vec![(1, AdmissionError::NotInCensus)],
    );
    let err = retry(logged, vec![refused], 1).await.unwrap_err();
    assert!(
        matches!(&err, SdkError::Api(a) if a.batch_errors == vec![(2, AdmissionError::NotInCensus)]),
        "{err:?}"
    );
}

/// A verified hub that refuses every package of batch 0 as a repeat at once and answers
/// `Unknown` for them until `logged_at`, then `Logged` where the fixture's log has them.
fn waiting_hub(logged_at: Option<std::time::Instant>) -> Handler {
    let e = election();
    let id = e.params.election_id;
    let pkgs = e.batch_packages[0].clone();
    let dups: Vec<_> = (0..pkgs.len() as u32)
        .map(|i| (i, AdmissionError::DuplicatePackage))
        .collect();
    let log = encode(&LogResponse {
        entries: e.data.log.clone(),
    })
    .unwrap();
    let batch0 = encode(&wardens_protocol::wire::BatchPackagesResponse {
        entry: e.data.log[0].clone(),
        packages: pkgs.clone(),
    })
    .unwrap();
    Arc::new(move |m, p, _| {
        if m == "POST" && p == routes::batches(&id) {
            return api_err(ErrorCode::BatchRejected, dups.clone());
        }
        for (i, pkg) in pkgs.iter().enumerate() {
            if p == routes::package(&id, &wardens_protocol::package::pkg_digest(pkg)) {
                let s = match logged_at {
                    Some(t) if std::time::Instant::now() >= t => PackageStatus::Logged {
                        batch_no: 0,
                        position: i as u32,
                    },
                    _ => PackageStatus::Unknown,
                };
                return (200, encode(&s).unwrap());
            }
        }
        if p == routes::log(&id) {
            return (200, log.clone());
        }
        if p == routes::batch_packages(&id, 0) {
            return (200, batch0.clone());
        }
        (404, b"not found".to_vec())
    })
}

#[tokio::test]
async fn a_retry_of_packages_still_waiting_settles_when_their_epoch_logs_them() {
    // N2: an all-duplicate answer for packages still `Unknown` means they wait for their
    // epoch; the sequencer polls past the next boundary instead of failing at once.
    let e = election();
    let mut keys = verified_keys();
    keys.params.revotes.epoch_secs = 2;
    let at = std::time::Instant::now() + Duration::from_millis(1500);
    let c = HubClient::new(&serve(waiting_hub(Some(at))).await, Duration::from_secs(5)).unwrap();
    let resp = Sequencer::new(c, e.trusted.clone())
        .submit_batch(&keys, envelopes(e, 0), policy(1))
        .await
        .unwrap();
    assert_eq!(resp, committed(0));
    // Never logged: the duplicate error stands once the grace past the boundary is spent.
    let start = std::time::Instant::now();
    let c = HubClient::new(&serve(waiting_hub(None)).await, Duration::from_secs(5)).unwrap();
    let err = Sequencer::new(c, e.trusted.clone())
        .submit_batch(&keys, envelopes(e, 0), policy(1))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, SdkError::Api(a) if a.code == ErrorCode::BatchRejected),
        "{err:?}"
    );
    assert!(
        start.elapsed() >= Duration::from_secs(30),
        "polled past the boundary"
    );
}
