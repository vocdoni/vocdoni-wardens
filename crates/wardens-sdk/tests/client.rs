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
    AdmissionError, ApiError, BatchDigestsResponse, ErrorCode, ManifestResponse, PackageStatus,
    SubmitOutcome, SubmitResponse, encode, routes,
};
use wardens_sdk::{
    Fate, HubClient, RetryPolicy, SdkError, Sequencer, VerifyError, load_trusted_wardens,
};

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

/// `pkgDigest` of each package of `batch`, in position order.
fn digests(batch: usize) -> Vec<wardens_protocol::Digest> {
    let e = election();
    (e.batch_packages[batch].iter())
        .map(|p| wardens_protocol::package::full_pkg_digest(&e.params, p).unwrap())
        .collect()
}

/// `GET /batches/{batch}/digests` as the hub serves it.
fn batch_digests(batch: usize) -> BatchDigestsResponse {
    BatchDigestsResponse {
        entry: election().data.log[batch].clone(),
        digests: digests(batch),
        body_hashes: (election().data.batches[batch].iter())
            .map(|e| body_of(e).0)
            .collect(),
    }
}

/// A 202 answer queuing each of `n` envelopes.
fn queued(n: usize) -> (u16, Vec<u8>) {
    let outcomes = (0..n as u64)
        .map(|seq| SubmitOutcome::Queued { seq })
        .collect();
    (202, encode(&SubmitResponse { outcomes }).unwrap())
}

/// A hub that queues batch `batch`'s envelopes, reports each logged in batch `batch` at its
/// position, and serves `served` as that batch's digests.
fn logged_hub(batch: usize, served: BatchDigestsResponse) -> Handler {
    let id = election().params.election_id;
    let n = digests(batch).len();
    let statuses: HashMap<String, Vec<u8>> = (digests(batch).iter().enumerate())
        .map(|(i, d)| {
            let s = PackageStatus::Logged {
                batch_no: batch as u32,
                position: i as u32,
            };
            (routes::package(&id, d), encode(&s).unwrap())
        })
        .collect();
    let served = encode(&served).unwrap();
    Arc::new(move |m, p, _| {
        if m == "POST" && p == routes::batches(&id) {
            return queued(n);
        }
        if let Some(s) = statuses.get(p) {
            return (200, s.clone());
        }
        if p == routes::batch_digests(&id, batch as u32) {
            return (200, served.clone());
        }
        (404, b"not found".to_vec())
    })
}

const WAIT: Duration = Duration::from_secs(20);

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

/// F1: every ballot of the batch is certified from the batch's digests, against the
/// sequencer's own trusted list.
#[tokio::test]
async fn sequencer_returns_verified_certificate() {
    let e = election();
    let c = HubClient::new(&serve(logged_hub(0, batch_digests(0))).await, WAIT).unwrap();
    let seq = Sequencer::new(c, e.trusted.clone());
    let fates = seq
        .submit_and_wait(&e.verified, submitted(e, 0), policy(1), WAIT)
        .await
        .unwrap();
    assert_eq!(fates.len(), digests(0).len());
    for (i, f) in fates.into_iter().enumerate() {
        assert_eq!(
            f,
            Fate::Logged {
                batch_no: 0,
                position: i as u32,
                certificate: e.data.log[0].cert.clone(),
                log_head: e.data.log[0].log_head,
            }
        );
    }
}

/// The certificate of another batch, a made-up head, a batch without the ballot, and a
/// sequencer with no trusted warden are all refused.
#[tokio::test]
async fn sequencer_rejects_forged_and_foreign_certificates() {
    let e = election();
    let wait = |served: BatchDigestsResponse, trusted: wardens_protocol::params::TrustedWardens| async move {
        let c = HubClient::new(&serve(logged_hub(0, served)).await, WAIT).unwrap();
        Sequencer::new(c, trusted)
            .submit_and_wait(&e.verified, submitted(e, 0), policy(1), WAIT)
            .await
            .unwrap_err()
    };
    // Batch 1's entry over batch 0's digests.
    let mut foreign = batch_digests(0);
    foreign.entry = e.data.log[1].clone();
    let err = wait(foreign, e.trusted.clone()).await;
    assert!(
        matches!(err, SdkError::Verify(VerifyError::Custody(_))),
        "{err:?}"
    );
    // The right certificate, a log head the hub made up.
    let mut head = batch_digests(0);
    head.entry.log_head[0] ^= 1;
    let err = wait(head, e.trusted.clone()).await;
    assert!(
        matches!(err, SdkError::Verify(VerifyError::CertHead)),
        "{err:?}"
    );
    // The right batch, the ballot's digest missing from the list served.
    let mut missing = batch_digests(0);
    missing.digests[0][0] ^= 1;
    let err = wait(missing, e.trusted.clone()).await;
    assert!(
        matches!(err, SdkError::Verify(VerifyError::Custody(_))),
        "{err:?}"
    );
    // The sequencer's own trust set decides, not the hub's: no trusted signers -> reject.
    let none = wardens_protocol::params::TrustedWardens::default();
    let err = wait(batch_digests(0), none).await;
    assert!(
        matches!(err, SdkError::Verify(VerifyError::Custody(_))),
        "{err:?}"
    );
}

#[tokio::test]
async fn sequencer_retries_busy_then_succeeds_and_gives_up() {
    let e = election();
    let n = submitted(e, 0).len();
    let calls = Arc::new(AtomicUsize::new(0));
    let c2 = calls.clone();
    let handler: Handler = Arc::new(move |_, _, _| {
        if c2.fetch_add(1, Ordering::SeqCst) < 2 {
            api_err(ErrorCode::Busy, vec![])
        } else {
            queued(n)
        }
    });
    let c = HubClient::new(&serve(handler).await, Duration::from_secs(5)).unwrap();
    let seq = Sequencer::new(c, e.trusted.clone());
    let out = seq
        .enqueue(&e.verified, submitted(e, 0), policy(3))
        .await
        .unwrap();
    assert_eq!(out.len(), n);
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // Too few attempts: the last Busy is returned.
    calls.store(0, Ordering::SeqCst);
    let err = seq
        .enqueue(&e.verified, submitted(e, 0), policy(2))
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
        .enqueue(&e.verified, submitted(e, 0), policy(5))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::Api(a) if a.code == ErrorCode::NotOpen));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn sequencer_retries_unavailable_after_retry_after() {
    let e = election();
    let n = submitted(e, 0).len();
    let calls = Arc::new(AtomicUsize::new(0));
    let c2 = calls.clone();
    let handler: Handler = Arc::new(move |_, _, _| {
        if c2.fetch_add(1, Ordering::SeqCst) < 2 {
            api_err(ErrorCode::Unavailable, vec![])
        } else {
            queued(n)
        }
    });
    let c = HubClient::new(&serve_with(handler, Some(1)).await, Duration::from_secs(5)).unwrap();
    let start = std::time::Instant::now();
    // backoff is 10 ms: only the hub's Retry-After explains a 1 s wait per retry.
    Sequencer::new(c, e.trusted.clone())
        .enqueue(&e.verified, submitted(e, 0), policy(3))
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
    // A proxy's timeouts too: a submission sent again is idempotent (SPEC.md "Ingest queue").
    for status in [408, 502, 503, 504, 520, 521, 522, 523, 524] {
        assert!(http(status).is_retryable(), "{status}");
    }
    for status in [400, 404, 500, 501, 505, 519, 525] {
        assert!(!http(status).is_retryable(), "{status}");
    }
}

/// F3: a resend of logged packages is answered `AlreadyLogged`, each certified as logged; an
/// envelope refused at the request keeps its own reason.
#[tokio::test]
async fn duplicate_resubmission_returns_the_committed_certificate() {
    let e = election();
    let id = e.params.election_id;
    let ds = digests(0);
    let logged = |position| SubmitOutcome::AlreadyLogged {
        batch_no: 0,
        position,
    };
    let mut outcomes: Vec<_> = (0..ds.len() as u32).map(logged).collect();
    outcomes[1] = SubmitOutcome::Refused {
        error: AdmissionError::NotInCensus,
    };
    let mut m = HashMap::new();
    m.insert(
        format!("POST {}", routes::batches(&id)),
        (202, encode(&SubmitResponse { outcomes }).unwrap()),
    );
    for (i, d) in ds.iter().enumerate() {
        let s = PackageStatus::Logged {
            batch_no: 0,
            position: i as u32,
        };
        m.insert(
            format!("GET {}", routes::package(&id, d)),
            (200, encode(&s).unwrap()),
        );
    }
    m.insert(
        format!("GET {}", routes::batch_digests(&id, 0)),
        (200, encode(&batch_digests(0)).unwrap()),
    );
    let c = HubClient::new(&serve(static_routes(m)).await, WAIT).unwrap();
    let fates = Sequencer::new(c, e.trusted.clone())
        .submit_and_wait(&e.verified, submitted(e, 0), policy(1), WAIT)
        .await
        .unwrap();
    assert_eq!(fates[1], Fate::Refused(AdmissionError::NotInCensus));
    for (i, f) in fates.iter().enumerate().filter(|(i, _)| *i != 1) {
        assert!(
            matches!(f, Fate::Logged { batch_no: 0, position, .. } if *position == i as u32),
            "{f:?}"
        );
    }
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
    // A log page has the usual cap; the whole log, read from a hub without pages, a larger one.
    assert!(matches!(
        c.log(&id).await,
        Err(SdkError::ResponseTooLarge { limit }) if limit == MAX_BODY_BYTES
    ));
    assert!(matches!(
        c.log_whole(&id).await,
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

/// A hub that answers `status` for batch 0's first package after `queued_polls` answers
/// `Queued`, and serves batch 0's digests.
fn status_hub(status: PackageStatus, queued_polls: usize) -> Handler {
    let e = election();
    let id = e.params.election_id;
    let x = digests(0)[0];
    let polls = Arc::new(AtomicUsize::new(0));
    let queued = encode(&PackageStatus::Queued {
        seq: 0,
        ahead: 0,
        since_ms: 0,
        retry_after_ms: 0,
        blocked: None,
    })
    .unwrap();
    let status = encode(&status).unwrap();
    let served = encode(&batch_digests(0)).unwrap();
    Arc::new(move |_, p, _| {
        if p == routes::package(&id, &x) {
            let n = polls.fetch_add(1, Ordering::SeqCst);
            return (
                200,
                if n < queued_polls {
                    queued.clone()
                } else {
                    status.clone()
                },
            );
        }
        if p == routes::batch_digests(&id, 0) {
            return (200, served.clone());
        }
        (404, b"not found".to_vec())
    })
}

async fn wait_one(
    status: PackageStatus,
    queued_polls: usize,
    timeout: Duration,
) -> Result<Fate, SdkError> {
    let e = election();
    let c = HubClient::new(&serve(status_hub(status, queued_polls)).await, WAIT).unwrap();
    let fates = Sequencer::new(c, e.trusted.clone())
        .wait_logged(&e.params, &[digests(0)[0]], timeout)
        .await?;
    Ok(fates.into_iter().next().unwrap())
}

/// `wait_logged` polls a queued ballot until it leaves the queue, believes a `Logged` claim only
/// where the certified digests put it, and returns the other fates as the hub states them.
#[tokio::test]
async fn wait_logged_follows_each_status_until_it_leaves_the_queue() {
    let logged = PackageStatus::Logged {
        batch_no: 0,
        position: 0,
    };
    let start = std::time::Instant::now();
    let f = wait_one(logged, 1, WAIT).await.unwrap();
    assert!(
        matches!(
            f,
            Fate::Logged {
                batch_no: 0,
                position: 0,
                ..
            }
        ),
        "{f:?}"
    );
    assert!(
        start.elapsed() >= wardens_sdk::sequencer::POLL_MIN,
        "polled again after POLL_MIN"
    );
    // A Logged claim at another position than the certified digests: not believed.
    let wrong = PackageStatus::Logged {
        batch_no: 0,
        position: 1,
    };
    assert!(wait_one(wrong, 0, WAIT).await.is_err());
    for (status, fate) in [
        (PackageStatus::Unknown, Fate::Unknown),
        (
            PackageStatus::Rejected {
                index: 1,
                proof: vec![],
            },
            Fate::Rejected { index: 1 },
        ),
        (
            PackageStatus::Quarantined { nacked_by: vec![2] },
            Fate::Quarantined { nacked_by: vec![2] },
        ),
        (
            PackageStatus::Refused {
                error: AdmissionError::ElectionClosed,
                at_ms: 1,
            },
            Fate::Refused(AdmissionError::ElectionClosed),
        ),
    ] {
        assert_eq!(wait_one(status, 0, WAIT).await.unwrap(), fate);
    }
    // Still queued at the timeout.
    let never = PackageStatus::Unknown;
    let err = wait_one(never, usize::MAX, Duration::from_millis(1500))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::Timeout(_)), "{err:?}");
}

/// I3: while the last of a request's ballots is queued `wait_logged` asks about it alone, and it
/// asks again after the hub's short hint, not after a second.
#[tokio::test]
async fn wait_logged_polls_the_last_queued_ballot_at_the_hubs_pace() {
    let e = election();
    let id = e.params.election_id;
    let ds = digests(0);
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let served = encode(&batch_digests(0)).unwrap();
    let hub: Handler = {
        let (asked, ds) = (asked.clone(), ds.clone());
        Arc::new(move |_, p, _| {
            if let Some(i) = ds.iter().position(|d| p == routes::package(&id, d)) {
                let mut a = asked.lock().unwrap();
                a.push(i);
                let polls = a.iter().filter(|&&j| j == i).count();
                let status = if i == 2 && polls <= 2 {
                    PackageStatus::Queued {
                        seq: 2,
                        ahead: 2,
                        since_ms: 0,
                        retry_after_ms: 300,
                        blocked: None,
                    }
                } else {
                    PackageStatus::Logged {
                        batch_no: 0,
                        position: i as u32,
                    }
                };
                return (200, encode(&status).unwrap());
            }
            if p == routes::batch_digests(&id, 0) {
                return (200, served.clone());
            }
            (404, b"not found".to_vec())
        })
    };
    let c = HubClient::new(&serve(hub).await, WAIT).unwrap();
    let start = std::time::Instant::now();
    let fates = Sequencer::new(c, e.trusted.clone())
        .wait_logged(&e.params, &ds, WAIT)
        .await
        .unwrap();
    let took = start.elapsed();
    assert!(
        fates.iter().all(|f| matches!(f, Fate::Logged { .. })),
        "{fates:?}"
    );
    assert_eq!(*asked.lock().unwrap(), [2, 2, 2, 1, 0]);
    assert!(
        took >= Duration::from_millis(550) && took < Duration::from_millis(1_500),
        "{took:?}"
    );
}

/// A hub that answers batch 0's first package `Queued` with `retry_after_ms` for `queued_polls`
/// polls, `ahead` falling by one in the first `moving` of them, then `Logged` at position 0, and
/// serves batch 0's digests.
fn moving_hub(queued_polls: usize, moving: usize, retry_after_ms: u64) -> Handler {
    let e = election();
    let id = e.params.election_id;
    let x = digests(0)[0];
    let polls = Arc::new(AtomicUsize::new(0));
    let served = encode(&batch_digests(0)).unwrap();
    let logged = encode(&PackageStatus::Logged {
        batch_no: 0,
        position: 0,
    })
    .unwrap();
    Arc::new(move |_, p, _| {
        if p == routes::package(&id, &x) {
            let n = polls.fetch_add(1, Ordering::SeqCst);
            if n >= queued_polls {
                return (200, logged.clone());
            }
            let queued = PackageStatus::Queued {
                seq: 500,
                ahead: 500 - n.min(moving) as u64,
                since_ms: 0,
                retry_after_ms,
                blocked: None,
            };
            return (200, encode(&queued).unwrap());
        }
        if p == routes::batch_digests(&id, 0) {
            return (200, served.clone());
        }
        (404, b"not found".to_vec())
    })
}

/// F6: while the queue moves (`ahead` falls between polls) `wait_logged` waits past its
/// timeout; a queue that does not move times out on time.
#[tokio::test]
async fn wait_logged_waits_for_a_moving_queue_past_its_timeout() {
    let e = election();
    let x = digests(0)[0];
    let wait = |hub: Handler, timeout: Duration| async move {
        let c = HubClient::new(&serve(hub).await, WAIT).unwrap();
        Sequencer::new(c, e.trusted.clone())
            .wait_logged(&e.params, &[x], timeout)
            .await
    };
    // Polls at 0 and 0.5 s find the queue moving, so the one at 2.5 s finds the ballot logged.
    let fates = wait(moving_hub(2, usize::MAX, 1000), Duration::from_millis(500))
        .await
        .unwrap();
    assert!(
        matches!(fates[0], Fate::Logged { batch_no: 0, .. }),
        "{fates:?}"
    );
    let start = std::time::Instant::now();
    let err = wait(moving_hub(usize::MAX, 0, 1000), Duration::from_millis(1500))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::Timeout(_)), "{err:?}");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
}

/// G5: the hub's `retry_after_ms` extends a moving queue's wait by at most 4 × `POLL_MAX`, so a
/// queue that stops moving times out about 40 s after its last move, however large the hint.
#[tokio::test]
async fn wait_logged_bounds_the_hubs_retry_hint() {
    let e = election();
    let c = HubClient::new(&serve(moving_hub(usize::MAX, 1, u64::MAX)).await, WAIT).unwrap();
    let seq = Sequencer::new(c, e.trusted.clone());
    let receipt = [digests(0)[0]];
    let start = std::time::Instant::now();
    let wait = seq.wait_logged(&e.params, &receipt, Duration::from_millis(500));
    let err = tokio::time::timeout(Duration::from_secs(60), wait)
        .await
        .expect("the wait ends")
        .unwrap_err();
    assert!(matches!(err, SdkError::Timeout(_)), "{err:?}");
    assert!(
        start.elapsed() < Duration::from_secs(45),
        "{:?}",
        start.elapsed()
    );
}
