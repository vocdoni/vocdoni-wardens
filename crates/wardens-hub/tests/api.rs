//! HTTP API (D5.2, D6.1-2, D7.0 close, D9): validation, admission errors (AC-E11), limits
//! before parsing (AC-E20), the ingest queue's caps, close semantics.
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use wardens_crypto::UserSigningKey;
use wardens_protocol::ceremony::{VerifiedKeySet, key_set_digest};
use wardens_protocol::package::{BallotEnvelope, PackageLayout, build_package};
use wardens_protocol::params::voter_id;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    AdmissionError, ApiError, BUSY_RETRY_AFTER_SECS, CensusResponse, CloseResponse,
    CreateElectionResponse, ErrorCode, HubToWarden, MAX_BODY_BYTES, PROTOCOL_VERSION,
    PackageStatus, SubmitOutcome, WardensResponse, decode, encode, routes,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_election_validates_and_pushes_ceremony() {
    let mut c = Cluster::start("api_create", 3, |_| {}).await;
    let mut org = Org::new(10, &ElectionSpec::new(3, 2, 2, 2, 3));

    // D2 validation with the hub registry as the trusted set.
    let mut bad = Org::new(11, &ElectionSpec::new(3, 2, 2, 2, 3));
    bad.params.theta = 4;
    let (s, e) = c.http.post_err(routes::ELECTIONS, &bad.create()).await;
    assert_eq!((s, e.code), (400, ErrorCode::InvalidParams));
    let mut expired = Org::new(12, &ElectionSpec::new(3, 2, 2, 2, 3));
    expired.params.start = now_s() - 20;
    expired.params.end = now_s() - 10;
    let (_, e) = c.http.post_err(routes::ELECTIONS, &expired.create()).await;
    assert_eq!(e.code, ErrorCode::InvalidParams);

    let body = org.create();
    let r: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &body).await;
    assert_eq!(r.election_id, org.eid());
    assert_eq!(r.state, ElectionState::KeyCeremony);
    for w in &mut c.wardens {
        let push = w
            .wait_push(Duration::from_secs(5), |m| {
                matches!(m, HubToWarden::KeyCeremonyRequest { .. })
            })
            .await
            .unwrap();
        // The hub never edits params.
        assert_eq!(
            push,
            HubToWarden::KeyCeremonyRequest {
                params: body.params.clone(),
                organizer_sig: body.organizer_sig.clone(),
            }
        );
    }
    let info = c
        .http
        .wait_state(&org.eid(), Duration::from_secs(30), |s| {
            s == ElectionState::Ready
        })
        .await;
    let ks = info.key_set.clone().unwrap();
    assert_eq!(
        ks.keys.iter().map(|k| k.index).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    for (w, k) in c.wardens.iter().zip(&ks.keys) {
        assert_eq!(w.key(&org.eid()).unwrap(), *k);
    }
    let vks = ks.verify(&trusted(3), None).unwrap();
    assert_eq!(
        vks.key_set_digest,
        key_set_digest(&org.params.digest(), &ks.keys)
    );
    assert_eq!(info.log_head, Some(vks.genesis));
    assert_eq!(info.batch_count, 0);

    // The id is fresh only once.
    let (s, e) = c.http.post_err(routes::ELECTIONS, &org.create()).await;
    assert_eq!((s, e.code), (409, ErrorCode::ElectionExists));
    let census: CensusResponse = c.http.get_ok(&routes::census(&org.eid())).await;
    assert_eq!(census.census, unit_census(&org.census));
    // Unknown election and a missing manifest are 404 NotFound.
    let (s, b) = c.http.get(&routes::election(&[0xEE; 32])).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (404, ErrorCode::NotFound)
    );
    let (s, _) = c.http.get(&routes::manifest(&org.eid())).await;
    assert_eq!(s, 404);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_rejects_bad_signature_census_mismatch_and_unconnected_committee() {
    let mut c = Cluster::start("api_create_reject", 4, |_| {}).await;
    c.wardens[3].disconnect();
    let http = c.http.clone();
    wait_for(Duration::from_secs(5), || {
        let http = http.clone();
        async move {
            let w: WardensResponse = http.get_ok(routes::WARDENS).await;
            (!w.wardens
                .iter()
                .find(|w| w.warden_id == wid(3))
                .unwrap()
                .connected)
                .then_some(())
        }
    })
    .await
    .unwrap();

    let mut org = Org::new(20, &ElectionSpec::new(3, 2, 2, 1, 3));
    let mut body = org.create();
    body.organizer_sig[5] ^= 1;
    let (s, e) = c.http.post_err(routes::ELECTIONS, &body).await;
    assert_eq!((s, e.code), (400, ErrorCode::BadSignature));

    let mut body = org.create();
    body.census.pop();
    let (s, e) = c.http.post_err(routes::ELECTIONS, &body).await;
    assert_eq!((s, e.code), (400, ErrorCode::CensusMismatch));
    let mut body = org.create();
    body.census[0].voter_id = [0u8; 32];
    let (_, e) = c.http.post_err(routes::ELECTIONS, &body).await;
    assert_eq!(e.code, ErrorCode::CensusMismatch);
    // Same ids, one weight changed; and a weight other than 1 in an unverified election.
    let mut body = org.create();
    body.census[1].weight = 2;
    let (_, e) = c.http.post_err(routes::ELECTIONS, &body).await;
    assert_eq!(e.code, ErrorCode::CensusMismatch);

    let mut spec = ElectionSpec::new(3, 2, 2, 1, 3);
    spec.committee = vec![0, 1, 3];
    let mut offline = Org::new(21, &spec);
    let (s, e) = c.http.post_err(routes::ELECTIONS, &offline.create()).await;
    assert_eq!((s, e.code), (409, ErrorCode::CommitteeNotConnected));

    // A committee member outside the registry fails D2 validation.
    spec.committee = vec![0, 1, 6];
    let mut untrusted = Org::new(22, &spec);
    let (_, e) = c
        .http
        .post_err(routes::ELECTIONS, &untrusted.create())
        .await;
    assert_eq!(e.code, ErrorCode::InvalidParams);

    for eid in [org.eid(), offline.eid(), untrusted.eid()] {
        let (s, _) = c.http.get(&routes::election(&eid)).await;
        assert_eq!(s, 404, "a rejected election must not be stored");
    }
    // The valid request still goes through afterwards.
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &org.create()).await;
    c.kill().await;
}

/// `pkg` signed by `sk`. A package with no digest (malformed, or of another election) is signed
/// over its raw bytes: the hub refuses its header before it checks the signature.
fn resign(
    params: &wardens_protocol::params::ElectionParams,
    pkg: Vec<u8>,
    sk: &UserSigningKey,
) -> BallotEnvelope {
    if let Ok(env) = BallotEnvelope::sign(params, pkg.clone(), sk, &mut rng(99)) {
        return wardens_ballot::testing::with_fake_proof(params, env);
    }
    let digest = wardens_protocol::package::pkg_digest(&pkg);
    BallotEnvelope {
        version: wardens_protocol::package::ENVELOPE_VERSION,
        voter_sig: sk.sign("ballot", &digest, &mut rng(99)).unwrap(),
        voter_pk: sk.public_key().as_bytes().to_vec(),
        package: pkg,
        validity_proof: None,
        csp_sig: None,
    }
}

/// AC2: a request mixing valid and invalid envelopes queues the valid one and refuses each
/// other with its own error; a resend of a logged package is `AlreadyLogged`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_errors_are_specific() {
    let c = Cluster::start("api_admission", 3, |_| {}).await;
    let mut org = Org::new(30, &ElectionSpec::new(3, 2, 2, 2, 3));
    let vks = c.ready(&mut org).await;
    let layout = PackageLayout::new(&org.params);
    let outsider = UserSigningKey::generate(&mut rng(31));
    let outsider_id = voter_id(outsider.public_key().as_bytes());

    let e0 = org.ballot(&vks, 0, &[1, 2]);
    let e1 = {
        let pkg = build_package(
            &vks,
            &org.matrix(),
            &outsider_id,
            1,
            vks.params.start,
            &[1, 1],
            &mut rng(32),
        )
        .unwrap();
        resign(&org.params, pkg, &outsider)
    };
    let mut e2 = org.ballot(&vks, 1, &[0, 1]);
    e2.voter_sig[10] ^= 1;
    let mut e3 = org.ballot(&vks, 2, &[0, 1]);
    e3.voter_pk = org.voters[1].public_key().as_bytes().to_vec();
    let e4 = e0.clone();
    let reused = {
        let mut pkg = e0.package.clone();
        let ct = layout.ct_range(1).unwrap();
        pkg[ct.start] ^= 1;
        resign(&org.params, pkg, &org.voters[0])
    };
    let e6 = {
        let mut pkg = e0.package.clone();
        pkg.pop();
        resign(&org.params, pkg, &org.voters[0])
    };
    let e7 = {
        let mut pkg = e0.package.clone();
        pkg[1] ^= 1;
        resign(&org.params, pkg, &org.voters[0])
    };
    let mut e8 = org.ballot(&vks, 1, &[0, 0]);
    e8.voter_pk.truncate(100);
    let mut e9 = org.ballot(&vks, 2, &[0, 0]);
    e9.validity_proof = Some(vec![1, 2, 3]);

    let batch = org.batch(vec![
        e0.clone(),
        e1,
        e2,
        e3,
        e4,
        reused.clone(),
        e6,
        e7,
        e8,
        e9,
    ]);
    let refused = |error| SubmitOutcome::Refused { error };
    assert_eq!(
        c.http.submit(&batch).await,
        vec![
            SubmitOutcome::Queued { seq: 0 },
            refused(AdmissionError::NotInCensus),
            refused(AdmissionError::BadVoterSignature),
            refused(AdmissionError::VoterIdMismatch),
            refused(AdmissionError::DuplicatePackage),
            refused(AdmissionError::ReusedNonce),
            refused(AdmissionError::Malformed),
            refused(AdmissionError::WrongElection),
            refused(AdmissionError::BadVoterSignature),
            refused(AdmissionError::InvalidProof),
        ]
    );
    // Only the valid one is offered and logged.
    let d0 = org.digest(&e0);
    assert_eq!(
        c.http
            .settle(&org.eid(), &[d0], Duration::from_secs(30))
            .await,
        [PackageStatus::Logged {
            batch_no: 0,
            position: 0
        }]
    );
    assert_eq!(c.http.info(&org.eid()).await.batch_count, 1);

    // Against the committed log: the same package is logged, its nonce under another is not.
    assert_eq!(
        c.http.submit(&org.batch(vec![e0])).await,
        [SubmitOutcome::AlreadyLogged {
            batch_no: 0,
            position: 0
        }]
    );
    assert_eq!(
        c.http.submit(&org.batch(vec![reused])).await,
        [refused(AdmissionError::ReusedNonce)]
    );
    // The path id must equal the body id; an unknown path id is refused before the body.
    let b = org.ballot(&vks, 1, &[1, 1]);
    let batch = org.batch(vec![b]);
    let mut other = Org::new(33, &ElectionSpec::new(3, 2, 2, 2, 3));
    c.ready(&mut other).await;
    let (s, e) = c
        .http
        .post_err(&routes::batches(&other.eid()), &batch)
        .await;
    assert_eq!((s, e.code), (400, ErrorCode::BadRequest));
    let (s, e) = c.http.post_err(&routes::batches(&[1u8; 32]), &batch).await;
    assert_eq!((s, e.code), (404, ErrorCode::NotFound));
    c.kill().await;
}

/// A raw HTTP/1.1 POST of `len` zero bytes (declared `Content-Length`, or chunked), reading the
/// response while still writing: the hub answers before the body ends and drops the rest.
async fn raw_post(
    addr: std::net::SocketAddr,
    path: &str,
    first: &[u8],
    len: usize,
    chunked: bool,
) -> (u16, Vec<u8>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut rd, mut wr) = stream.into_split();
    let framing = if chunked {
        "Transfer-Encoding: chunked".to_string()
    } else {
        format!("Content-Length: {len}")
    };
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nwardens-protocol: {PROTOCOL_VERSION}\r\n{framing}\r\nConnection: close\r\n\r\n"
    );
    let mut first_chunk = vec![0u8; 1 << 20];
    first_chunk[..first.len()].copy_from_slice(first);
    let writer = tokio::spawn(async move {
        wr.write_all(head.as_bytes()).await?;
        let zeros = vec![0u8; 1 << 20];
        let mut left = len;
        let mut chunk = &first_chunk;
        while left > 0 {
            let n = left.min(chunk.len());
            if chunked {
                wr.write_all(format!("{n:x}\r\n").as_bytes()).await?;
            }
            wr.write_all(&chunk[..n]).await?;
            if chunked {
                wr.write_all(b"\r\n").await?;
            }
            left -= n;
            chunk = &zeros;
        }
        if chunked {
            wr.write_all(b"0\r\n\r\n").await?;
        }
        Ok::<_, std::io::Error>(())
    });
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(30), rd.read_to_end(&mut resp)).await;
    writer.abort();
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("no HTTP response received")
        + 4;
    let head = String::from_utf8_lossy(&resp[..split]).to_ascii_lowercase();
    let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    let mut body = resp[split..].to_vec();
    if let Some(cl) = head.lines().find_map(|l| l.strip_prefix("content-length:")) {
        body.truncate(cl.trim().parse().unwrap());
    } else if head.contains("transfer-encoding: chunked") {
        let nl = body.windows(2).position(|w| w == b"\r\n").unwrap();
        let n = usize::from_str_radix(std::str::from_utf8(&body[..nl]).unwrap(), 16).unwrap();
        body = body[nl + 2..nl + 2 + n].to_vec();
    }
    (status, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn body_over_64_mib_and_batch_over_max_are_rejected_before_parsing() {
    let c = Cluster::start("api_limits", 3, |cfg| cfg.max_batch = 2).await;
    let mut org = Org::new(13, &ElectionSpec::new(3, 2, 2, 1, 3));
    c.ready(&mut org).await;
    let (hub, http, eid) = (&c, c.http.clone(), org.eid());

    // A declared length over 64 MiB, and a chunked body that grows past it: both 413
    // BodyTooLarge before any decoding.
    for chunked in [false, true] {
        // Count 1 passes the prefix check: the size alone refuses it.
        let (s, b) = raw_post(
            hub.addr(),
            &routes::batches(&eid),
            &[eid.as_slice(), &[1]].concat(),
            MAX_BODY_BYTES + 1,
            chunked,
        )
        .await;
        assert_eq!(
            (s, decode::<ApiError>(&b).unwrap().code),
            (413, ErrorCode::BodyTooLarge)
        );
        let (s, b) = raw_post(
            hub.addr(),
            routes::ELECTIONS,
            &[],
            MAX_BODY_BYTES + 1,
            chunked,
        )
        .await;
        assert_eq!(
            (s, decode::<ApiError>(&b).unwrap().code),
            (413, ErrorCode::BodyTooLarge)
        );
    }

    // A count of 0 is answered from the prefix, the rest of a chunked body drained unread.
    let (s, b) = raw_post(
        hub.addr(),
        &routes::batches(&eid),
        &eid,
        MAX_BODY_BYTES + 1,
        true,
    )
    .await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (400, ErrorCode::EmptyBatch)
    );

    // K = 3 > max_batch followed by garbage: refused on the count alone, nothing is parsed.
    let mut body = eid.to_vec();
    body.push(3);
    body.extend(std::iter::repeat_n(0xFF, 64));
    let (s, b) = http.post(&routes::batches(&eid), body).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (413, ErrorCode::BatchTooLarge)
    );
    // A huge declared count with a tiny body.
    let mut body = eid.to_vec();
    body.extend([0x80, 0x80, 0x80, 0x01]);
    let (s, b) = http.post(&routes::batches(&eid), body).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (413, ErrorCode::BatchTooLarge)
    );
    // K = 0.
    let mut body = eid.to_vec();
    body.push(0);
    let (s, b) = http.post(&routes::batches(&eid), body).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (400, ErrorCode::EmptyBatch)
    );
    // K = 1 with garbage reaches the decoder: BadRequest, not a size error.
    let mut body = eid.to_vec();
    body.push(1);
    body.extend(std::iter::repeat_n(0xFF, 64));
    let (s, b) = http.post(&routes::batches(&eid), body).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (400, ErrorCode::BadRequest)
    );
    c.kill().await;
}

/// The request head of a POST declaring `len` body bytes, none of them sent.
async fn post_head_only(
    addr: std::net::SocketAddr,
    path: &str,
    len: usize,
) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nwardens-protocol: {PROTOCOL_VERSION}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream
}

/// [`post_head_only`] followed by a batch body's first bytes, the id and a count of 1: the hub
/// then takes the budget for the whole declared length (SPEC.md "Limits").
async fn post_prefix_only(
    addr: std::net::SocketAddr,
    path: &str,
    len: usize,
    eid: &wardens_protocol::ElectionId,
) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;
    let mut stream = post_head_only(addr, path, len).await;
    stream
        .write_all(&[eid.as_slice(), &[1]].concat())
        .await
        .unwrap();
    stream
}

/// A batch for an election that takes no ballots is answered without reading its body.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_for_a_closed_or_unknown_election_is_refused_unread() {
    use tokio::io::AsyncReadExt;
    let c = Cluster::start("api_unread", 3, |_| {}).await;
    let mut spec = ElectionSpec::new(3, 2, 2, 1, 3);
    spec.start = now_s() + 3600;
    spec.end = now_s() + 7200;
    let mut later = Org::new(14, &spec);
    c.ready(&mut later).await;
    for (eid, code) in [([0x5Au8; 32], "404"), (later.eid(), "409")] {
        let mut stream = post_head_only(c.addr(), &routes::batches(&eid), 1 << 20).await;
        let mut head = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut head))
            .await
            .expect("answered before the body")
            .unwrap();
        assert_eq!(&head[9..12], code.as_bytes());
    }
    c.kill().await;
}

/// Answers the head of a batch POST without its body: the status code it got.
async fn unread_status(addr: std::net::SocketAddr, eid: &wardens_protocol::ElectionId) -> String {
    use tokio::io::AsyncReadExt;
    let mut stream = post_head_only(addr, &routes::batches(eid), 1 << 20).await;
    let mut head = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut head))
        .await
        .expect("answered before the body")
        .unwrap();
    String::from_utf8_lossy(&head[9..12]).into_owned()
}

/// The pre-body check reads the stored state: a batch during the key ceremony, `Closing` or
/// `Tallying` inside the signed window is refused without its body being read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_outside_the_ready_state_is_refused_unread() {
    let calls = Arc::new(AtomicUsize::new(0));
    let v = calls.clone();
    let c = Cluster::start("api_unread_state", 3, move |cfg| {
        cfg.validator = with_policies(Counting(v));
    })
    .await;
    // Key ceremony: the wardens never answer it.
    for w in &c.wardens {
        w.set_behavior(|b| b.ceremony = false);
    }
    let mut keying = Org::new(18, &ElectionSpec::new(3, 2, 2, 1, 3));
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &keying.create()).await;
    assert_eq!(
        unread_status(c.addr(), &keying.eid()).await,
        "409",
        "key ceremony"
    );
    // Closing: no warden reports.
    for w in &c.wardens {
        w.set_behavior(|b| {
            b.ceremony = true;
            b.ready = false;
        });
    }
    let mut closing = Org::new(19, &ElectionSpec::new(3, 2, 2, 1, 3));
    c.ready(&mut closing).await;
    let r: CloseResponse = c
        .http
        .post_ok(&routes::close(&closing.eid()), &closing.close())
        .await;
    assert_eq!(r.state, ElectionState::Closing);
    assert_eq!(
        unread_status(c.addr(), &closing.eid()).await,
        "409",
        "closing"
    );
    // Tallying: reports come, partials do not.
    for w in &c.wardens {
        w.set_behavior(|b| {
            b.ready = true;
            b.tally = fake_warden::Tally::Silent;
        });
    }
    let mut tallying = Org::new(20, &ElectionSpec::new(3, 2, 2, 1, 3));
    c.ready(&mut tallying).await;
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&tallying.eid()), &tallying.close())
        .await;
    let eid = tallying.eid();
    let state = wait_for(Duration::from_secs(10), || {
        let http = c.http.clone();
        async move { (http.info(&eid).await.state == ElectionState::Tallying).then_some(()) }
    })
    .await;
    assert!(state.is_some(), "tallying");
    assert_eq!(unread_status(c.addr(), &eid).await, "409", "tallying");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no envelope reached the validator"
    );
    c.kill().await;
}

/// Bodies being read hold a hub-wide byte budget once their prefix passed: a batch finding no
/// room is `Busy`, counted under its cause.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_bodies_share_a_hub_wide_byte_budget() {
    let c = Cluster::start("api_body_budget", 3, |cfg| {
        cfg.body_budget = MAX_BODY_BYTES;
        cfg.admission_wait = Duration::from_millis(500);
    })
    .await;
    let mut org = Org::new(15, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let path = routes::batches(&org.eid());
    // A slow upload declaring the largest body holds the whole budget.
    let slow = post_prefix_only(c.addr(), &path, MAX_BODY_BYTES, &org.eid()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ballot = org.ballot(&vks, 0, &[1]);
    let batch = org.batch(vec![ballot]);
    let (s, e) = c.http.post_err(&path, &batch).await;
    assert_eq!((s, e.code), (503, ErrorCode::Busy));
    // Counted under its cause (SPEC.md "Sizing under load").
    let raw = reqwest::get(format!("http://{}/explorer/v1/metrics", c.addr()))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let busy = serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["busy"].clone();
    assert_eq!(
        (busy["bodyBudget"].as_u64(), busy["admissionSeats"].as_u64()),
        (Some(1), Some(0))
    );
    drop(slow);
    let ok = wait_for(Duration::from_secs(10), || {
        let (http, path, body) = (c.http.clone(), path.clone(), encode(&batch).unwrap());
        async move { (http.post(&path, body).await.0 == 202).then_some(()) }
    })
    .await;
    assert!(ok.is_some(), "room again once the upload is gone");
    c.kill().await;
}

/// SPEC.md "Limits": a body not complete within `body_read_timeout` is refused and frees its
/// share of the budget, whether no byte comes or the body trickles in, while the client stays
/// connected; a close has its own small budget, so an organizer closes meanwhile. The budget is
/// hub-wide: the trickle's share comes back to a batch of another open election.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_and_trickling_bodies_free_the_budget_on_their_own() {
    use tokio::io::AsyncWriteExt;
    let c = Cluster::start("api_body_deadline", 3, |cfg| {
        cfg.body_budget = MAX_BODY_BYTES;
        cfg.admission_wait = Duration::from_millis(500);
        cfg.body_read_timeout = Duration::from_secs(2);
    })
    .await;
    let mut org = Org::new(16, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let mut other = Org::new(18, &ElectionSpec::new(3, 2, 2, 1, 3));
    let other_vks = c.ready(&mut other).await;
    let path = routes::batches(&org.eid());
    let ballot = org.ballot(&vks, 0, &[1]);
    let batch = org.batch(vec![ballot]);
    let accepted = || {
        let (http, path, body) = (c.http.clone(), path.clone(), encode(&batch).unwrap());
        async move { (http.post(&path, body).await.0 == 202).then_some(()) }
    };
    // Header only, kept open: the budget is full until its deadline, not until it disconnects.
    let _stalled = post_prefix_only(c.addr(), &path, MAX_BODY_BYTES, &org.eid()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (s, e) = c.http.post_err(&path, &batch).await;
    assert_eq!((s, e.code), (503, ErrorCode::Busy));
    assert!(
        wait_for(Duration::from_secs(10), accepted).await.is_some(),
        "the stalled upload's budget comes back while it stays connected"
    );
    // A trickle of one byte per 100 ms holds it no longer.
    let mut trickle = post_prefix_only(c.addr(), &path, MAX_BODY_BYTES, &org.eid()).await;
    let feeder = tokio::spawn(async move {
        while trickle.write_all(&[0]).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let other_path = routes::batches(&other.eid());
    let ballot = other.ballot(&other_vks, 0, &[1]);
    let batch2 = other.batch(vec![ballot]);
    let (s, e) = c.http.post_err(&other_path, &batch2).await;
    assert_eq!((s, e.code), (503, ErrorCode::Busy));
    // The organizer closes while the trickle still holds the body budget.
    let close: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    assert_ne!(close.state, ElectionState::KeyCeremony);
    let posted = wait_for(Duration::from_secs(10), || {
        let (http, path, body) = (c.http.clone(), other_path.clone(), encode(&batch2).unwrap());
        async move { (http.post(&path, body).await.0 == 202).then_some(()) }
    })
    .await;
    assert!(
        posted.is_some(),
        "the trickling upload's budget comes back to the open election"
    );
    feeder.abort();
    c.kill().await;
}

/// An organizer whose census holds `n` synthetic voters, so the census served back is larger
/// than what loopback sockets buffer.
fn large_census_org(seed: u64, n: u32) -> Org {
    use wardens_protocol::params::{Eligibility, census_root};
    let mut org = Org::new(seed, &ElectionSpec::new(3, 2, 2, 1, 1));
    org.census = (0..n)
        .map(|i| {
            let mut v = [0u8; 32];
            v[..4].copy_from_slice(&i.to_be_bytes());
            v
        })
        .collect();
    org.params.eligibility = Eligibility::Census {
        root: census_root(&unit_census(&org.census)).unwrap(),
        size: n,
    };
    org
}

/// GETs of `path`, with an `Origin` header if given, that send their request and never read the
/// answer.
async fn stalled_gets(
    addr: std::net::SocketAddr,
    path: &str,
    n: usize,
    origin: Option<&str>,
) -> Vec<tokio::net::TcpStream> {
    use tokio::io::AsyncWriteExt;
    let mut out = Vec::new();
    for _ in 0..n {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let origin = origin
            .map(|o| format!("Origin: {o}\r\n"))
            .unwrap_or_default();
        let head = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{origin}\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        out.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    out
}

/// SPEC.md "Sizing under load": a heavy response keeps its seat until it is written, so clients
/// that stop reading hold at most `heavy_reads` responses and the next one gets `Busy`; a seat
/// comes back when its client goes away, or after the write deadline while it stays connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heavy_responses_hold_their_seat_until_written() {
    for (name, deadline) in [("disconnect", 3600), ("deadline", 2)] {
        let c = Cluster::start(&format!("api_heavy_{name}"), 3, move |cfg| {
            cfg.heavy_reads = 2;
            cfg.admission_wait = Duration::from_millis(500);
            cfg.heavy_write_timeout = Duration::from_secs(deadline);
            cfg.heavy_write_rate = u64::MAX;
        })
        .await;
        let mut org = large_census_org(17, 600_000);
        c.ready(&mut org).await;
        let path = routes::census(&org.eid());
        let (s, b) = c.http.get(&path).await;
        assert_eq!(s, 200, "{name}");
        assert!(b.len() > 16 << 20, "{name}: {} bytes", b.len());
        let mut stalled = stalled_gets(c.addr(), &path, 2, None).await;
        let (s, b) = c.http.get(&path).await;
        assert_eq!(s, 503, "{name}: both seats held");
        assert_eq!(decode::<ApiError>(&b).unwrap().code, ErrorCode::Busy);
        if name == "disconnect" {
            stalled.pop();
        }
        let served = wait_for(Duration::from_secs(10), || {
            let (http, path) = (c.http.clone(), path.clone());
            async move { (http.get(&path).await.0 == 200).then_some(()) }
        })
        .await;
        assert!(served.is_some(), "{name}: a seat comes back");
        drop(stalled);
        c.kill().await;
    }
}

/// SPEC.md "CORS": half the heavy seats serve only requests without an `Origin`,
/// `Sec-Fetch-Site` or `Sec-Fetch-Mode` header, so browsers stalling every seat they can take
/// leave wardens and native clients theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn browsers_cannot_take_the_reserved_heavy_seats() {
    let c = Cluster::start("api_heavy_origin", 3, |cfg| {
        cfg.heavy_reads = 2;
        cfg.admission_wait = Duration::from_millis(500);
        cfg.heavy_write_timeout = Duration::from_secs(3600);
        cfg.heavy_write_rate = u64::MAX;
    })
    .await;
    let mut org = large_census_org(18, 600_000);
    c.ready(&mut org).await;
    let path = routes::census(&org.eid());
    let get = |header: Option<(&'static str, &'static str)>| {
        let url = format!("http://{}{path}", c.addr());
        async move {
            let mut req = reqwest::Client::new().get(url);
            if let Some((k, v)) = header {
                req = req.header(k, v);
            }
            let r = req.send().await.unwrap();
            let s = r.status().as_u16();
            let _ = r.bytes().await;
            s
        }
    };
    let browser = Some("http://explorer.test");
    let _held = stalled_gets(c.addr(), &path, 1, browser).await;
    for h in [
        ("origin", "http://explorer.test"),
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-mode", "no-cors"),
    ] {
        assert_eq!(
            get(Some(h)).await,
            503,
            "{}: the one open seat is held",
            h.0
        );
    }
    assert_eq!(
        get(None).await,
        200,
        "the reserved seat serves a native client"
    );
    let _native = stalled_gets(c.addr(), &path, 1, None).await;
    assert_eq!(get(None).await, 503, "both seats held");
    c.kill().await;
}

struct Counting(Arc<AtomicUsize>);

impl ProofCheck for Counting {
    fn check(
        &self,
        _params: &wardens_protocol::params::ElectionParams,
        _package: &wardens_protocol::package::Package,
        _weight: u64,
        _proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Anyone can replay a logged batch (GET /batches/n serves it with its proofs): the replay is
/// answered on a lookup, before any envelope reaches the validator.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_logged_batch_is_refused_before_its_proofs_are_checked() {
    let calls = Arc::new(AtomicUsize::new(0));
    let v = calls.clone();
    let c = Cluster::start("api_replay", 3, move |cfg| {
        cfg.validator = with_policies(Counting(v));
    })
    .await;
    let mut org = Org::new(41, &ElectionSpec::new(3, 2, 2, 2, 3));
    let vks = c.ready(&mut org).await;
    let (b0, b1) = (org.ballot(&vks, 0, &[1, 2]), org.ballot(&vks, 1, &[2, 1]));
    let batch = org.batch(vec![b0.clone(), b1]);
    let _ = c.http.submit_logged(&org.params, &batch).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let logged = |position| SubmitOutcome::AlreadyLogged {
        batch_no: 0,
        position,
    };
    for _ in 0..3 {
        assert_eq!(c.http.submit(&batch).await, [logged(0), logged(1)]);
    }
    // The logged (voter, nonce) under another package.
    let mut pkg = b0.package.clone();
    pkg[wardens_protocol::package::HEADER_LEN] ^= 1;
    let again = resign(&org.params, pkg, &org.voters[0]);
    assert_eq!(
        c.http.submit(&org.batch(vec![again])).await,
        [SubmitOutcome::Refused {
            error: AdmissionError::ReusedNonce
        }]
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    c.kill().await;
}
#[derive(Default)]
struct CountingValidator(AtomicUsize);

impl ProofCheck for CountingValidator {
    fn check(
        &self,
        _params: &wardens_protocol::params::ElectionParams,
        _package: &wardens_protocol::package::Package,
        _weight: u64,
        _proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// AC6: once the election's queue holds `max_queued_ballots`, a request is refused `Busy` with a
/// random 2-5 s `Retry-After` before its body is decoded or any envelope admitted, and stores
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queue_full_returns_busy_before_admission() {
    let counter = Arc::new(CountingValidator::default());
    let v = counter.clone();
    let c = Cluster::start("api_busy", 3, |cfg| {
        cfg.max_queued_ballots = 2;
        cfg.timeouts.ack_timeout = Duration::from_secs(4);
        cfg.validator = with_policies(v);
    })
    .await;
    let mut org = Org::new(40, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    let path = routes::batches(&org.eid());
    let mut bodies = batches(&mut org, &vks, 0..3);
    for body in bodies.drain(..2) {
        let (s, b) = c.http.post(&path, body).await;
        assert_eq!(s, 202, "{:?}", decode::<ApiError>(&b));
    }
    assert_eq!(counter.0.load(Ordering::SeqCst), 2);
    let third = bodies.remove(0);
    let (s, retry_after, b) = c.http.post_retry_after(&path, third.clone()).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (503, ErrorCode::Busy)
    );
    assert_busy_retry_after(retry_after.as_deref());
    // The third was refused without reaching admission, and nothing of it is stored.
    assert_eq!(counter.0.load(Ordering::SeqCst), 2);
    let req: wardens_protocol::wire::SubmitBatch = decode(&third).unwrap();
    let d = org.digest(&req.envelopes[0]);
    assert_eq!(c.http.status(&org.eid(), &d).await, PackageStatus::Unknown);
    assert_eq!(c.http.info(&org.eid()).await.batch_count, 0);
    c.kill().await;
}

/// F1: a queue that was full takes ballots again once the worker drained it, with no other
/// election on the hub to refresh what the API reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_queue_takes_ballots_again_once_it_drains() {
    let c = Cluster::start("api_busy_drain", 3, |cfg| {
        cfg.max_queued_ballots = 2;
        cfg.timeouts.ack_timeout = Duration::from_secs(1);
    })
    .await;
    let mut org = Org::new(44, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    let eid = org.eid();
    let path = routes::batches(&eid);
    let mut bodies = batches(&mut org, &vks, 0..3);
    for body in bodies.drain(..2) {
        let (s, b) = c.http.post(&path, body).await;
        assert_eq!(s, 202, "{:?}", decode::<ApiError>(&b));
    }
    let third = bodies.remove(0);
    let (s, b) = c.http.post(&path, third.clone()).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (503, ErrorCode::Busy)
    );
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = true);
    }
    let http = c.http.clone();
    let logged = wait_for(sc(Duration::from_secs(60)), || {
        let http = http.clone();
        async move {
            let log: wardens_protocol::wire::LogResponse = http.get_ok(&routes::log(&eid)).await;
            (log.entries.iter().map(|e| e.k).sum::<u32>() == 2).then_some(())
        }
    })
    .await;
    assert!(logged.is_some(), "the two queued ballots are logged");
    let (s, b) = c.http.post(&path, third).await;
    assert_eq!(s, 202, "{:?}", decode::<ApiError>(&b));
    let out: wardens_protocol::wire::SubmitResponse = decode(&b).unwrap();
    assert!(
        matches!(out.outcomes[..], [SubmitOutcome::Queued { .. }]),
        "{:?}",
        out.outcomes
    );
    c.kill().await;
}

/// F10: a request with more envelopes than its election's queue has room for is `Busy` before
/// any of them is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_over_the_room_left_is_busy_before_admission() {
    let counter = Arc::new(CountingValidator::default());
    let v = counter.clone();
    let c = Cluster::start("api_busy_room", 3, |cfg| {
        cfg.max_queued_ballots = 3;
        cfg.timeouts.ack_timeout = Duration::from_secs(4);
        cfg.validator = with_policies(v);
    })
    .await;
    let mut org = Org::new(45, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    let path = routes::batches(&org.eid());
    let first = batches(&mut org, &vks, 0..1).remove(0);
    let (s, b) = c.http.post(&path, first).await;
    assert_eq!(s, 202, "{:?}", decode::<ApiError>(&b));
    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    let three: Vec<_> = (1..4).map(|v| org.ballot(&vks, v, &[1])).collect();
    let (s, b) = c.http.post(&path, encode(&org.batch(three)).unwrap()).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (503, ErrorCode::Busy)
    );
    assert_eq!(counter.0.load(Ordering::SeqCst), 1, "no envelope admitted");
    c.kill().await;
}

/// Blocks every admission while `held` is set, and says when one waits.
#[derive(Default)]
struct GatedValidator {
    held: AtomicBool,
    waiting: AtomicBool,
}

impl ProofCheck for GatedValidator {
    fn check(
        &self,
        _params: &wardens_protocol::params::ElectionParams,
        _package: &wardens_protocol::package::Package,
        _weight: u64,
        _proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        while self.held.load(Ordering::SeqCst) {
            self.waiting.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

/// R10: a request that races the close still learns that its ballot already logged is logged;
/// its new ballot is refused `ElectionClosed` and nothing is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ballot_logged_before_the_close_is_answered_by_a_request_that_races_it() {
    let gate = Arc::new(GatedValidator::default());
    let g = gate.clone();
    let c = Cluster::start("api_close_race", 3, |cfg| cfg.validator = with_policies(g)).await;
    let mut org = Org::new(46, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    let (a, b) = (org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[1]));
    let r = c
        .http
        .submit_settled(&org.params, &org.batch(vec![a.clone()]))
        .await;
    assert_eq!(
        r.statuses,
        [PackageStatus::Logged {
            batch_no: 0,
            position: 0
        }]
    );
    gate.held.store(true, Ordering::SeqCst);
    let (http, path) = (c.http.clone(), routes::batches(&org.eid()));
    let body = encode(&org.batch(vec![a, b.clone()])).unwrap();
    let post = tokio::spawn(async move { http.post(&path, body).await });
    let g = gate.clone();
    let waiting = wait_for(sc(Duration::from_secs(30)), || {
        let g = g.clone();
        async move { g.waiting.load(Ordering::SeqCst).then_some(()) }
    })
    .await;
    assert!(waiting.is_some(), "the new ballot is in admission");
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    gate.held.store(false, Ordering::SeqCst);
    let (s, body) = post.await.unwrap();
    assert_eq!(s, 202, "{:?}", decode::<ApiError>(&body));
    let out: wardens_protocol::wire::SubmitResponse = decode(&body).unwrap();
    assert_eq!(
        out.outcomes,
        [
            SubmitOutcome::AlreadyLogged {
                batch_no: 0,
                position: 0
            },
            SubmitOutcome::Refused {
                error: AdmissionError::ElectionClosed
            }
        ]
    );
    assert_eq!(
        c.http.status(&org.eid(), &org.digest(&b)).await,
        PackageStatus::Unknown
    );
    c.kill().await;
}

fn assert_busy_retry_after(v: Option<&str>) -> u64 {
    let secs: u64 = v.expect("Busy carries Retry-After").parse().unwrap();
    assert!(BUSY_RETRY_AFTER_SECS.contains(&secs), "Retry-After {secs}");
    secs
}

/// One encoded single-ballot batch per voter in `voters`.
fn batches(org: &mut Org, vks: &VerifiedKeySet, voters: std::ops::Range<usize>) -> Vec<Vec<u8>> {
    voters
        .map(|v| {
            let b = org.ballot(vks, v, &[1]);
            encode(&org.batch(vec![b])).unwrap()
        })
        .collect()
}

/// SPEC.md "Ingest queue": ballots are logged in the order they were queued, whatever batches
/// the hub forms of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_ballots_are_logged_in_arrival_order() {
    let c = Cluster::start("api_wait_fifo", 3, |_| {}).await;
    let mut org = Org::new(43, &ElectionSpec::new(3, 2, 2, 1, 8));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack_delay = Duration::from_millis(300));
    }
    let mut digests = Vec::new();
    for v in 0..6 {
        let b = org.ballot(&vks, v, &[1]);
        digests.push(org.digest(&b));
        let out = c.http.submit(&org.batch(vec![b])).await;
        assert!(matches!(out[..], [SubmitOutcome::Queued { .. }]), "{out:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let places: Vec<(u32, u32)> = (c.http.settle(&org.eid(), &digests, Duration::from_secs(30)))
        .await
        .into_iter()
        .map(|s| match s {
            PackageStatus::Logged { batch_no, position } => (batch_no, position),
            s => panic!("{s:?}"),
        })
        .collect();
    assert!(places.windows(2).all(|w| w[0] < w[1]), "{places:?}");
    c.kill().await;
}

/// Every `Busy` of a full queue comes at once, with a `Retry-After` drawn from 2 to 5 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiter_cap_answers_busy_at_once_with_random_retry_after() {
    let counter = Arc::new(CountingValidator::default());
    let v = counter.clone();
    let c = Cluster::start("api_wait_cap", 3, |cfg| {
        cfg.max_queued_ballots = 1;
        cfg.timeouts.ack_timeout = Duration::from_secs(30);
        cfg.validator = with_policies(v);
    })
    .await;
    let mut org = Org::new(44, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    let path = routes::batches(&org.eid());
    let mut bodies = batches(&mut org, &vks, 0..2);
    let (s, _) = c.http.post(&path, bodies.remove(0)).await;
    assert_eq!(s, 202);
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..30 {
        let t = std::time::Instant::now();
        let (s, retry_after, b) = c.http.post_retry_after(&path, bodies[0].clone()).await;
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert_eq!(
            (s, decode::<ApiError>(&b).unwrap().code),
            (503, ErrorCode::Busy)
        );
        seen.insert(assert_busy_retry_after(retry_after.as_deref()));
    }
    assert!(seen.len() > 1, "Retry-After never varied: {seen:?}");
    // Only the queued ballot reached admission.
    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    c.kill().await;
}

/// A request that finds no room in the body budget waits `admission_wait`, then gets `Busy`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queue_wait_times_out_with_busy() {
    let c = Cluster::start("api_wait_timeout", 3, |cfg| {
        cfg.body_budget = MAX_BODY_BYTES;
        cfg.admission_wait = Duration::from_millis(700);
    })
    .await;
    let mut org = Org::new(45, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let path = routes::batches(&org.eid());
    let _stalled = post_prefix_only(c.addr(), &path, MAX_BODY_BYTES, &org.eid()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let body = batches(&mut org, &vks, 0..1).remove(0);
    let t = std::time::Instant::now();
    let (s, retry_after, b) = c.http.post_retry_after(&path, body).await;
    let waited = t.elapsed();
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (503, ErrorCode::Busy)
    );
    assert!(
        Duration::from_millis(650) <= waited && waited < Duration::from_secs(5),
        "{waited:?}"
    );
    assert_busy_retry_after(retry_after.as_deref());
    c.kill().await;
}

/// A shutdown answers the requests waiting for the body budget, and the stalled upload holding
/// it, with a retryable `Unavailable`, at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_wakes_queue_waiters_with_unavailable() {
    let mut c = Cluster::start("api_wait_shutdown", 3, |cfg| {
        cfg.body_budget = MAX_BODY_BYTES;
        cfg.admission_wait = Duration::from_secs(60);
    })
    .await;
    let mut org = Org::new(46, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    let path = routes::batches(&org.eid());
    let _stalled = post_prefix_only(c.addr(), &path, MAX_BODY_BYTES, &org.eid()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut tasks = Vec::new();
    for body in batches(&mut org, &vks, 0..2) {
        let (h, p) = (c.http.clone(), path.clone());
        tasks.push(tokio::spawn(
            async move { h.post_retry_after(&p, body).await },
        ));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let hub = c.hub.take().unwrap();
    let t = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(20), hub.shutdown())
        .await
        .unwrap();
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    for t in tasks {
        let (s, retry_after, b) = t.await.unwrap();
        let e = decode::<ApiError>(&b).unwrap();
        assert_eq!((s, e.code), (503, ErrorCode::Unavailable), "{}", e.detail);
        assert_eq!(retry_after.as_deref(), Some("1"));
    }
    c.kill().await;
}

/// A refused envelope takes no room in the queue: with room for one, refusals stay refusals.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_batch_frees_its_queue_slot() {
    let c = Cluster::start("api_busy_release", 3, |cfg| {
        cfg.max_queued_ballots = 1;
    })
    .await;
    let mut org = Org::new(41, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    for v in 0..2 {
        let mut b = org.ballot(&vks, v, &[1]);
        b.validity_proof = None;
        assert_eq!(
            c.http.submit(&org.batch(vec![b])).await,
            [SubmitOutcome::Refused {
                error: AdmissionError::InvalidProof
            }]
        );
    }
    c.kill().await;
}

/// AC3 at the hub: ballots queued when the hub stops gracefully, one of them in custody, are
/// logged after it starts again, without being sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_shutdown_answers_retryable_unavailable() {
    let mut c = Cluster::start("api_shutdown", 3, |cfg| {
        cfg.timeouts.ack_timeout = Duration::from_secs(30);
    })
    .await;
    let mut org = Org::new(42, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    let mut digests = Vec::new();
    for v in 0..2 {
        let b = org.ballot(&vks, v, &[1]);
        digests.push(org.digest(&b));
        let out = c.http.submit(&org.batch(vec![b])).await;
        assert!(matches!(out[..], [SubmitOutcome::Queued { .. }]), "{out:?}");
        if v == 0 {
            c.wardens[0]
                .wait_push(Duration::from_secs(5), |m| {
                    matches!(m, HubToWarden::CustodyOffer { .. })
                })
                .await
                .unwrap();
        }
    }
    let hub = c.hub.take().unwrap();
    tokio::time::timeout(Duration::from_secs(20), hub.shutdown())
        .await
        .unwrap();
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = true);
    }
    c.restart(|_| {}).await;
    let s = c
        .http
        .settle(&org.eid(), &digests, Duration::from_secs(30))
        .await;
    assert!(
        s.iter().all(|s| matches!(s, PackageStatus::Logged { .. })),
        "{s:?}"
    );
    c.kill().await;
}

/// Accepts every envelope; while `slow` is set each check sleeps `delay`. Counts the checks.
struct SlowValidator {
    slow: AtomicBool,
    delay: Duration,
    checks: AtomicUsize,
}

impl SlowValidator {
    fn new(delay: Duration) -> Arc<Self> {
        Arc::new(SlowValidator {
            slow: AtomicBool::new(false),
            delay,
            checks: AtomicUsize::new(0),
        })
    }

    async fn wait_checks(&self, n: usize) {
        wait_for(Duration::from_secs(5), || async {
            (self.checks.load(Ordering::SeqCst) >= n).then_some(())
        })
        .await
        .unwrap_or_else(|| panic!("admission never reached check {n}"));
    }
}

impl ProofCheck for SlowValidator {
    fn check(
        &self,
        _params: &wardens_protocol::params::ElectionParams,
        _package: &wardens_protocol::package::Package,
        _weight: u64,
        _proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        if self.slow.load(Ordering::SeqCst) {
            std::thread::sleep(self.delay);
        }
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_in_admission_when_the_election_turns_terminal_is_not_open() {
    let v = SlowValidator::new(Duration::from_secs(3));
    let hook = v.clone();
    let c = Cluster::start("api_admit_terminal", 3, |cfg| {
        cfg.timeouts.tally_deadline = Duration::from_secs(1);
        cfg.validator = with_policies(hook);
    })
    .await;
    let mut org = Org::new(47, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let path = routes::batches(&org.eid());
    let b = org.ballot(&vks, 0, &[1]);
    c.http.submit_logged(&org.params, &org.batch(vec![b])).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ready = false);
    }
    v.slow.store(true, Ordering::SeqCst);
    let body = batches(&mut org, &vks, 1..2).remove(0);
    let (h, p) = (c.http.clone(), path.clone());
    let submit = tokio::spawn(async move { h.post(&p, body).await });
    v.wait_checks(2).await;
    // The election fails (no reports by the 1 s tally deadline) while admission still runs.
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    c.http
        .wait_state(&org.eid(), Duration::from_secs(10), |s| {
            matches!(s, ElectionState::Failed(_))
        })
        .await;
    let (s, b) = submit.await.unwrap();
    let e = decode::<ApiError>(&b).unwrap();
    assert_eq!((s, e.code), (409, ErrorCode::NotOpen), "{}", e.detail);
    c.kill().await;
}

/// A client gone while its ballot is in admission leaves nothing behind: no row, no seat; the
/// same ballot sent again is queued once and logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_disconnect_frees_queue_slot_and_waiter_seat() {
    let v = SlowValidator::new(Duration::from_millis(1500));
    let hook = v.clone();
    let c = Cluster::start("api_disconnect", 3, |cfg| {
        cfg.max_queued_ballots = 1;
        cfg.admission_wait = Duration::from_secs(10);
        cfg.validator = with_policies(hook);
    })
    .await;
    let mut org = Org::new(48, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    let path = routes::batches(&org.eid());
    let b = org.ballot(&vks, 0, &[1]);
    let d = org.digest(&b);
    let body = encode(&org.batch(vec![b])).unwrap();
    v.slow.store(true, Ordering::SeqCst);
    let in_admission = {
        let (h, p, body) = (c.http.clone(), path.clone(), body.clone());
        tokio::spawn(async move { h.post(&p, body).await })
    };
    v.wait_checks(1).await;
    in_admission.abort();
    tokio::time::sleep(Duration::from_millis(2000)).await;
    assert_eq!(c.http.status(&org.eid(), &d).await, PackageStatus::Unknown);
    v.slow.store(false, Ordering::SeqCst);
    let (s, b) = c.http.post(&path, body).await;
    assert_eq!(s, 202, "{:?}", decode::<ApiError>(&b));
    let s = c
        .http
        .settle(&org.eid(), &[d], Duration::from_secs(30))
        .await;
    assert!(matches!(s[..], [PackageStatus::Logged { .. }]), "{s:?}");
    assert_eq!(c.http.info(&org.eid()).await.batch_count, 1);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_before_start_is_invalid_state_and_idempotent_after() {
    let mut c = Cluster::start("api_close", 3, |_| {}).await;
    let mut spec = ElectionSpec::new(3, 2, 2, 1, 3);
    spec.start = now_s() + 12;
    let mut org = Org::new(50, &spec);
    let vks = c.ready(&mut org).await;
    let close = routes::close(&org.eid());

    // ADV-08: a close signed before `start` is refused, and stays refused after it.
    let early = org.close();
    assert!(early.close.issued_at < org.params.start);
    let (s, e) = c.http.post_err(&close, &early).await;
    assert_eq!((s, e.code), (409, ErrorCode::InvalidState));
    let mut bad = org.close_at(org.params.start);
    bad.close.sig[0] ^= 1;
    let (s, e) = c.http.post_err(&close, &bad).await;
    assert_eq!((s, e.code), (400, ErrorCode::BadSignature));
    // Dated further ahead of the hub's clock than CLOCK_SKEW.
    let ahead = org.close_at(now_s() + wardens_protocol::package::CLOCK_SKEW + 60);
    let (s, e) = c.http.post_err(&close, &ahead).await;
    assert_eq!((s, e.code), (409, ErrorCode::InvalidState));
    let ballot = org.ballot(&vks, 0, &[1]);
    let (s, e) = c
        .http
        .post_err(
            &routes::batches(&org.eid()),
            &org.batch(vec![ballot.clone()]),
        )
        .await;
    assert_eq!((s, e.code), (409, ErrorCode::NotOpen));

    let start = org.params.start;
    wait_for(Duration::from_secs(20), || async move {
        (now_s() >= start).then_some(())
    })
    .await
    .unwrap();
    c.http
        .submit_logged(&org.params, &org.batch(vec![ballot]))
        .await;
    let (s, e) = c.http.post_err(&close, &early).await;
    assert_eq!(
        (s, e.code),
        (409, ErrorCode::InvalidState),
        "the early close replayed after start"
    );
    let r: CloseResponse = c.http.post_ok(&close, &org.close()).await;
    assert_eq!(r.state, ElectionState::Closing);
    for w in &mut c.wardens {
        let m = w
            .wait_push(Duration::from_secs(5), |m| {
                matches!(m, HubToWarden::TallyStart { .. })
            })
            .await
            .unwrap();
        let HubToWarden::TallyStart {
            manifest,
            close_sig,
        } = m
        else {
            unreachable!()
        };
        assert_eq!(manifest.batch_count, 1);
        // The organizer's close request goes to the wardens, which check it themselves.
        org.params
            .verify_close(close_sig.as_ref().unwrap(), None)
            .unwrap();
    }
    // Idempotent in Closing or later: returns the current state.
    let r: CloseResponse = c.http.post_ok(&close, &org.close()).await;
    assert!(matches!(
        r.state,
        ElectionState::Closing | ElectionState::Tallying | ElectionState::Finished
    ));
    c.http
        .wait_state(&org.eid(), Duration::from_secs(30), |s| {
            s == ElectionState::Finished
        })
        .await;
    let r: CloseResponse = c.http.post_ok(&close, &org.close()).await;
    assert_eq!(r.state, ElectionState::Finished);
    let (s, e) = c
        .http
        .post_err(&routes::batches(&org.eid()), &{
            let b = org.ballot(&vks, 1, &[1]);
            org.batch(vec![b])
        })
        .await;
    assert_eq!((s, e.code), (409, ErrorCode::NotOpen));

    // Close during the key ceremony is InvalidState too.
    c.wardens[2].set_behavior(|b| b.ceremony = false);
    let mut org2 = Org::new(51, &ElectionSpec::new(3, 2, 2, 1, 3));
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &org2.create()).await;
    let (s, e) = c
        .http
        .post_err(&routes::close(&org2.eid()), &org2.close())
        .await;
    assert_eq!((s, e.code), (409, ErrorCode::InvalidState));
    c.kill().await;
}

#[tokio::test]
async fn max_batch_outside_what_wardens_accept_is_refused_at_startup() {
    for bad in [0, wardens_protocol::wire::MAX_BATCH_PACKAGES + 1] {
        let mut cfg = hub_config(&tmpdir("api_max_batch"), 3);
        cfg.max_batch = bad;
        match wardens_hub::run(cfg).await {
            Err(wardens_hub::HubError::Config(_)) => {}
            Err(e) => panic!("max_batch {bad}: unexpected error {e}"),
            Ok(_) => panic!("max_batch {bad}: hub started"),
        }
    }
}

/// SPEC.md "Secret lifecycle": a tally deadline past `MAX_TALLY_DEADLINE`, which the pre-close
/// quarantine wait would also use, is refused at startup; the maximum itself is taken.
#[tokio::test]
async fn a_tally_deadline_past_the_seed_retention_is_refused_at_startup() {
    let max = Duration::from_secs(wardens_protocol::params::MAX_TALLY_DEADLINE);
    let mut cfg = hub_config(&tmpdir("api_tally_deadline"), 3);
    cfg.timeouts.tally_deadline = max + Duration::from_secs(1);
    match wardens_hub::run(cfg).await {
        Err(wardens_hub::HubError::Config(m)) => assert!(m.contains("tally_deadline"), "{m}"),
        Err(e) => panic!("unexpected error {e}"),
        Ok(_) => panic!("hub started"),
    }
    let mut cfg = hub_config(&tmpdir("api_tally_deadline_max"), 3);
    cfg.timeouts.tally_deadline = max;
    wardens_hub::run(cfg)
        .await
        .expect("the maximum is taken")
        .kill()
        .await;
}

/// The validator decides admission: a ballot without its proof, or with another, is refused
/// `InvalidProof`; with its proof it is logged.
#[tokio::test]
async fn the_validator_decides_admission() {
    let c = Cluster::start("api_validator", 3, |_| {}).await;
    let mut org = Org::new(40, &ElectionSpec::new(3, 2, 2, 2, 3));
    let vks = c.ready(&mut org).await;
    let b = org.ballot(&vks, 0, &[1, 2]);
    for proof in [None, Some(vec![1u8])] {
        let mut unproven = b.clone();
        unproven.validity_proof = proof;
        assert_eq!(
            c.http.submit(&org.batch(vec![unproven])).await,
            [SubmitOutcome::Refused {
                error: AdmissionError::InvalidProof
            }]
        );
    }
    let r = c.http.submit_logged(&org.params, &org.batch(vec![b])).await;
    assert_eq!(r.cert().batch_no, 0);
    c.kill().await;
}

/// Every batch is capped by bytes: its response carries each voter key and signature and must
/// stay under the clients' body limit.
#[tokio::test]
async fn a_batch_over_the_byte_cap_is_refused_before_admission() {
    use wardens_protocol::package::BallotEnvelope;
    use wardens_protocol::wire::MAX_BATCH_BYTES;
    let c = Cluster::start("api_unverified_cap", 3, |_| {}).await;
    let mut org = Org::new(49, &ElectionSpec::new(3, 2, 2, 2, 3));
    let vks = c.ready(&mut org).await;
    let big = BallotEnvelope {
        version: wardens_protocol::package::ENVELOPE_VERSION,
        package: vec![7; 7 * 1024 * 1024],
        voter_pk: vec![],
        voter_sig: vec![],
        validity_proof: None,
        csp_sig: None,
    };
    let n = MAX_BATCH_BYTES / big.package.len() + 1;
    let (s, e) = c
        .http
        .post_err(&routes::batches(&org.eid()), &org.batch(vec![big; n]))
        .await;
    assert_eq!((s, e.code), (413, ErrorCode::BatchTooLarge), "{}", e.detail);
    // A batch under the cap is admitted as before.
    let b = org.ballot(&vks, 0, &[1, 2]);
    let r = c.http.submit_logged(&org.params, &org.batch(vec![b])).await;
    assert_eq!(r.cert().batch_no, 0);
    c.kill().await;
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Only listed organizers create elections, and an unlisted one is refused before its census
/// is decoded or its signature checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_listed_organizers_create_elections() {
    let spec = ElectionSpec::new(3, 2, 2, 1, 3);
    let (mut listed, mut other) = (Org::new(30, &spec), Org::new(31, &spec));
    let file = tmpdir("api_organizer_list").join("organizers");
    let list = format!(
        "# allowed\n{}  # org 30\n",
        hex(&listed.params.organizer_pk)
    );
    std::fs::write(&file, list).unwrap();
    let c = Cluster::start("api_organizers", 3, |cfg| {
        cfg.allow_any_organizer = false;
        cfg.organizers = Some(file);
    })
    .await;
    let unauthorized = (401, ErrorCode::Unauthorized);
    let (s, e) = c.http.post_err(routes::ELECTIONS, &other.create()).await;
    assert_eq!((s, e.code), unauthorized);
    let mut forged = other.create();
    forged.organizer_sig[3] ^= 1;
    let (s, e) = c.http.post_err(routes::ELECTIONS, &forged).await;
    assert_eq!((s, e.code), unauthorized, "before the signature check");
    // Params followed by bytes that are no census: refused before they are decoded.
    let mut raw = encode(&other.params).unwrap();
    raw.extend_from_slice(&[0xFF; 64]);
    let (s, b) = c.http.post(routes::ELECTIONS, raw).await;
    assert_eq!((s, decode::<ApiError>(&b).unwrap().code), unauthorized);
    // A listed organizer still gets every other check.
    let mut forged = listed.create();
    forged.organizer_sig[3] ^= 1;
    let (_, e) = c.http.post_err(routes::ELECTIONS, &forged).await;
    assert_eq!(e.code, ErrorCode::BadSignature);
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &listed.create()).await;
    let (s, _) = c.http.get(&routes::election(&other.eid())).await;
    assert_eq!(s, 404);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_an_organizer_list_no_election_is_created() {
    let c = Cluster::start("api_no_organizers", 3, |cfg| {
        cfg.allow_any_organizer = false
    })
    .await;
    let mut org = Org::new(32, &ElectionSpec::new(3, 2, 2, 1, 3));
    let (s, e) = c.http.post_err(routes::ELECTIONS, &org.create()).await;
    assert_eq!((s, e.code), (401, ErrorCode::Unauthorized));
    c.kill().await;
    // A list and allow_any_organizer together, or a list that does not parse, stop the start.
    let dir = tmpdir("api_organizer_config");
    let file = dir.join("organizers");
    std::fs::write(&file, "not a key\n").unwrap();
    for any in [true, false] {
        let mut cfg = hub_config(&dir, 3);
        cfg.allow_any_organizer = any;
        cfg.organizers = Some(file.clone());
        assert!(matches!(
            wardens_hub::run(cfg).await,
            Err(wardens_hub::HubError::Config(_))
        ));
    }
}

/// R46: the leading params are read with the organizer key's fixed length and at most `MAX_NU`
/// committee members, so oversized ones below the body cap are refused before they are decoded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_params_fields_are_refused_from_their_lengths() {
    let c = Cluster::start("api_params_prefix", 3, |_| {}).await;
    let mut org = Org::new(48, &ElectionSpec::new(3, 2, 2, 1, 3));
    let honest = org.create();
    let mut long_key = honest.clone();
    long_key.params.organizer_pk = vec![7; 32 << 20];
    let mut big_committee = honest.clone();
    big_committee.params.committee = vec![[7; 32]; 1 << 20];
    for (body, field) in [(long_key, "organizer key"), (big_committee, "committee")] {
        let bytes = encode(&body).unwrap();
        assert!(bytes.len() > 32 << 20 && bytes.len() < MAX_BODY_BYTES);
        let (s, b) = c.http.post(routes::ELECTIONS, bytes).await;
        let e = decode::<ApiError>(&b).unwrap();
        assert_eq!(
            (s, e.code),
            (400, ErrorCode::BadRequest),
            "{field}: {}",
            e.detail
        );
        assert!(e.detail.contains(field), "{}", e.detail);
    }
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &honest).await;
    c.kill().await;
}

/// The fake validator, counting the policies registered with it.
struct CountsRegister(wardens_ballot::testing::DigestBoundProof, Arc<AtomicUsize>);

impl wardens_protocol::validator::BallotValidator for CountsRegister {
    fn check(
        &self,
        params: &wardens_protocol::params::ElectionParams,
        package: &wardens_protocol::package::Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        self.0.check(params, package, weight, proof)
    }

    fn serves(
        &self,
        params: &wardens_protocol::params::ElectionParams,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        self.0.serves(params)
    }

    fn max_weight(&self, params: &wardens_protocol::params::ElectionParams) -> Option<u64> {
        self.0.max_weight(params)
    }

    fn check_census(
        &self,
        params: &wardens_protocol::params::ElectionParams,
        census: &[wardens_protocol::params::CensusEntry],
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        self.0.check_census(params, census)
    }
}

impl wardens_ballot::validator::PolicyValidator for CountsRegister {
    fn register(
        &self,
        policy: &wardens_ballot::params::StarkElectionParams,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.register(policy)
    }

    fn unregister(&self, election_id: &wardens_protocol::ElectionId) {
        self.0.unregister(election_id)
    }
}

/// R44: the caps are checked before the election's circuit is set up, so a create over them
/// never registers a policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_elections_are_capped_per_organizer_and_per_hub() {
    let registered = Arc::new(AtomicUsize::new(0));
    let counter = registered.clone();
    let c = Cluster::start("api_live_caps", 3, move |cfg| {
        cfg.max_live_elections_per_organizer = 1;
        cfg.max_live_elections = 2;
        cfg.validator = Arc::new(CountsRegister(
            wardens_ballot::testing::DigestBoundProof::new(),
            counter.clone(),
        ));
    })
    .await;
    let spec = ElectionSpec::new(3, 2, 2, 1, 3);
    let mut a1 = Org::new(40, &spec);
    // The same organizer key, another election.
    let mut a2 = Org::new(40, &spec);
    a2.params.organizer_nonce = [0xA2; 32];
    a2.params.election_id = wardens_protocol::params::compute_election_id(
        &a2.params.organizer_pk,
        &a2.params.organizer_nonce,
    );
    let (mut b1, mut c1) = (Org::new(41, &spec), Org::new(42, &spec));
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &a1.create()).await;
    let (s, e) = c.http.post_err(routes::ELECTIONS, &a2.create()).await;
    assert_eq!((s, e.code), (409, ErrorCode::InvalidState), "{}", e.detail);
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &b1.create()).await;
    let (s, e) = c.http.post_err(routes::ELECTIONS, &c1.create()).await;
    assert_eq!((s, e.code), (409, ErrorCode::InvalidState), "{}", e.detail);
    for eid in [a2.eid(), c1.eid()] {
        let (s, _) = c.http.get(&routes::election(&eid)).await;
        assert_eq!(s, 404);
    }
    assert_eq!(registered.load(Ordering::SeqCst), 2);
    c.kill().await;
}

/// SPEC.md "Custody": `GET /log?from=k` serves the entries from batch k on; any other query is
/// refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_log_is_served_from_a_batch_number() {
    let c = Cluster::start("api_log_from", 3, |_| {}).await;
    let mut org = Org::new(46, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let eid = org.eid();
    for v in 0..3 {
        let e = org.ballot(&vks, v, &[1]);
        let d = org.digest(&e);
        let out = c.http.submit(&org.batch(vec![e])).await;
        assert!(matches!(out[..], [SubmitOutcome::Queued { .. }]), "{out:?}");
        c.http.settle(&eid, &[d], sc(Duration::from_secs(60))).await;
    }
    let path = routes::log(&eid);
    let full: wardens_protocol::wire::LogResponse = c.http.get_ok(&path).await;
    assert_eq!(full.entries.len(), 3);
    for from in 0..=4usize {
        let got: wardens_protocol::wire::LogResponse =
            c.http.get_ok(&format!("{path}?from={from}")).await;
        assert_eq!(
            got.entries,
            full.entries.get(from..).unwrap_or_default(),
            "{from}"
        );
    }
    for q in ["from=x", "from=1&from=2", "start=1", "from=-1", "from="] {
        let (s, b) = c.http.get(&format!("{path}?{q}")).await;
        let code = decode::<ApiError>(&b).unwrap().code;
        assert_eq!((s, code), (400, ErrorCode::BadRequest), "{q}");
    }
    c.kill().await;
}

/// SPEC.md "Limits": `GET /log?from=&limit=` serves at most `limit` entries from `from`, cut by
/// bytes too but never empty while entry `from` exists; a malformed page query is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_log_is_served_in_pages() {
    use wardens_protocol::wire::{LogResponse, MAX_LOG_PAGE};
    let mut c = Cluster::start("api_log_pages", 3, |_| {}).await;
    let mut org = Org::new(146, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let eid = org.eid();
    for v in 0..3 {
        let e = org.ballot(&vks, v, &[1]);
        let d = org.digest(&e);
        let out = c.http.submit(&org.batch(vec![e])).await;
        assert!(matches!(out[..], [SubmitOutcome::Queued { .. }]), "{out:?}");
        c.http.settle(&eid, &[d], sc(Duration::from_secs(60))).await;
    }
    let full: LogResponse = c.http.get_ok(&routes::log(&eid)).await;
    assert_eq!(full.entries.len(), 3);
    for from in 0..=4u32 {
        for limit in [1, 2, 3, 4, MAX_LOG_PAGE + 1, u32::MAX] {
            let got: LogResponse = c.http.get_ok(&routes::log_page(&eid, from, limit)).await;
            let rest = full.entries.get(from as usize..).unwrap_or_default();
            let want = &rest[..rest.len().min(limit as usize)];
            assert_eq!(got.entries, want, "{from} {limit}");
        }
    }
    let path = routes::log(&eid);
    for q in [
        "limit=0",
        "from=1&limit=0",
        "limit=1&limit=2",
        "from=1&limit=x",
        "from=+1&limit=1",
        "from=1&limit=",
        "from=1&limit=1&x=2",
        "from=1&&limit=1",
    ] {
        let (s, b) = c.http.get(&format!("{path}?{q}")).await;
        let code = decode::<ApiError>(&b).unwrap().code;
        assert_eq!((s, code), (400, ErrorCode::BadRequest), "{q}");
    }
    // A byte budget below one entry still serves one entry a page, so a reader advances.
    c.restart(|cfg| cfg.log_page_bytes = 1).await;
    for from in 0..3u32 {
        let got: LogResponse = c.http.get_ok(&routes::log_page(&eid, from, 3)).await;
        assert_eq!(got.entries, full.entries[from as usize..][..1], "{from}");
    }
    let end: LogResponse = c.http.get_ok(&routes::log_page(&eid, 3, 3)).await;
    assert!(end.entries.is_empty());
    // Two entries fit the budget, three do not.
    let two = encode(&LogResponse {
        entries: full.entries[..2].to_vec(),
    })
    .unwrap()
    .len();
    c.restart(|cfg| cfg.log_page_bytes = two).await;
    let got: LogResponse = c.http.get_ok(&routes::log_page(&eid, 0, 3)).await;
    assert_eq!(got.entries, full.entries[..2]);
    let (s, _) = c.http.get(&routes::log_page(&[9; 32], 0, 3)).await;
    assert_eq!(s, 404);
    c.kill().await;
}

/// F2 (SPEC.md "Limits"): a `GET /log` without `limit` whose answer would pass `max_log_bytes`
/// is refused `BodyTooLarge` before it is built; one that fits, to the byte, and pages are served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_over_the_cap_is_refused_unless_paged() {
    use wardens_protocol::wire::LogResponse;
    let mut c = Cluster::start("api_log_cap", 3, |_| {}).await;
    let mut org = Org::new(147, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let eid = org.eid();
    for v in 0..2 {
        let e = org.ballot(&vks, v, &[1]);
        let d = org.digest(&e);
        let out = c.http.submit(&org.batch(vec![e])).await;
        assert!(matches!(out[..], [SubmitOutcome::Queued { .. }]), "{out:?}");
        c.http.settle(&eid, &[d], sc(Duration::from_secs(60))).await;
    }
    let path = routes::log(&eid);
    let full: LogResponse = c.http.get_ok(&path).await;
    assert_eq!(full.entries.len(), 2);
    let size = encode(&full).unwrap().len();
    c.restart(|cfg| cfg.max_log_bytes = size).await;
    let at_cap: LogResponse = c.http.get_ok(&path).await;
    assert_eq!(at_cap, full);
    c.restart(|cfg| cfg.max_log_bytes = size - 1).await;
    let (s, b) = c.http.get(&path).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (413, ErrorCode::BodyTooLarge)
    );
    // The suffix from batch 1 is smaller and fits; pages are never refused.
    let tail: LogResponse = c.http.get_ok(&format!("{path}?from=1")).await;
    assert_eq!(tail.entries, full.entries[1..]);
    let page: LogResponse = c.http.get_ok(&routes::log_page(&eid, 0, 2)).await;
    assert_eq!(page, full);
    c.kill().await;
}

/// AC4 (SPEC.md "Limits"): a body declaring more than `max_batch` envelopes is answered from its
/// first bytes: a client that stalls after them gets `BatchTooLarge` at once, and one that
/// uploads the whole body reads `BatchTooLarge`, not a reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_over_max_batch_is_refused_from_its_first_bytes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let c = Cluster::start("api_count_prefix", 3, |cfg| cfg.max_batch = 2).await;
    let mut org = Org::new(47, &ElectionSpec::new(3, 2, 2, 1, 3));
    c.ready(&mut org).await;
    let path = routes::batches(&org.eid());
    let mut prefix = org.eid().to_vec();
    prefix.push(3);
    prefix.resize(64 * 1024, 0);
    let mut tcp = tokio::net::TcpStream::connect(c.addr()).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: hub\r\ncontent-type: application/octet-stream\r\n\
         {}: {}\r\ncontent-length: {}\r\n\r\n",
        wardens_protocol::wire::PROTOCOL_HEADER,
        wardens_protocol::wire::PROTOCOL_VERSION,
        32 << 20
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    tcp.write_all(&prefix).await.unwrap();
    let started = std::time::Instant::now();
    let mut resp = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), tcp.read(&mut resp))
        .await
        .expect("answered while the client stalls")
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    let text = String::from_utf8_lossy(&resp[..n]);
    assert!(text.starts_with("HTTP/1.1 413"), "{text}");
    let mut body = prefix;
    body.resize(32 << 20, 0);
    let (s, b) = c.http.post(&path, body).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (413, ErrorCode::BatchTooLarge)
    );
    c.kill().await;
}

/// SPEC.md "Limits": a batch body gives back its 64 KiB prefix share before it waits for its
/// whole declared length, so two large uploads that both passed their prefix check do not hold
/// each other's room until `admission_wait`: both are read, one after the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_large_uploads_do_not_hold_each_others_budget() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let c = Cluster::start("api_budget_hold", 3, |cfg| {
        cfg.body_budget = MAX_BODY_BYTES;
        cfg.admission_wait = Duration::from_secs(30);
    })
    .await;
    let mut org = Org::new(48, &ElectionSpec::new(3, 2, 2, 1, 3));
    c.ready(&mut org).await;
    let (path, eid) = (routes::batches(&org.eid()), org.eid());
    let len = MAX_BODY_BYTES;
    let a = post_prefix_only(c.addr(), &path, len, &eid).await;
    let b = post_prefix_only(c.addr(), &path, len, &eid).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let upload = |mut s: tokio::net::TcpStream| async move {
        let zeros = vec![0u8; 1 << 20];
        let mut left = len - 33;
        while left > 0 {
            let n = left.min(zeros.len());
            if s.write_all(&zeros[..n]).await.is_err() {
                break;
            }
            left -= n;
        }
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(60), s.read_to_end(&mut resp)).await;
        String::from_utf8_lossy(&resp)
            .split(' ')
            .nth(1)
            .map(str::to_owned)
    };
    let (ra, rb) = tokio::join!(upload(a), upload(b));
    // The zeros decode as no envelope: each body was read whole, none waited out its budget.
    assert_eq!((ra.as_deref(), rb.as_deref()), (Some("400"), Some("400")));
    c.kill().await;
}

/// SPEC.md "Body address": `GET /batches/{n}` and `/packages` answer the same bytes, the public
/// envelopes without proofs and their body hashes (`/digests` lists the hashes too); each body
/// is served at its address, the envelope then its proof, and a body no package names is 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_routes_answer_envelopes_without_proofs_and_their_body_hashes() {
    use wardens_protocol::body::{body_bytes, body_hash, open_body};
    use wardens_protocol::wire::{BatchDigestsResponse, BatchPackagesResponse, BatchResponse};
    let c = Cluster::start("api_body_hashes", 3, |_| {}).await;
    let mut org = Org::new(40, &ElectionSpec::new(3, 2, 2, 2, 3));
    let vks = c.ready(&mut org).await;
    let envs: Vec<BallotEnvelope> = (0..3).map(|v| org.ballot(&vks, v, &[1, 0])).collect();
    assert!(envs.iter().all(|e| e.validity_proof.is_some()));
    c.http
        .submit_logged(&org.params, &batch_of(org.eid(), envs.clone()))
        .await;
    let eid = org.eid();
    let (s, whole) = c.http.get(&routes::batch(&eid, 0)).await;
    assert_eq!(s, 200);
    let (s, packages) = c.http.get(&routes::batch_packages(&eid, 0)).await;
    assert_eq!(
        (s, &packages),
        (200, &whole),
        "one encoding for both routes"
    );
    let b: BatchResponse = decode(&whole).unwrap();
    let p: BatchPackagesResponse = decode(&packages).unwrap();
    assert_eq!(
        (&p.entry, &p.envelopes, &p.body_hashes),
        (&b.entry, &b.envelopes, &b.body_hashes)
    );
    let d: BatchDigestsResponse = c.http.get_ok(&routes::batch_digests(&eid, 0)).await;
    assert_eq!(d.body_hashes, b.body_hashes);
    assert_eq!(b.envelopes.len(), 3);
    for ((served, hash), digest) in b.envelopes.iter().zip(&b.body_hashes).zip(&d.digests) {
        assert_eq!(served.validity_proof, None, "no proof in a batch response");
        let original = envs
            .iter()
            .find(|e| org.digest(e) == *digest)
            .expect("a submitted envelope");
        let public = BallotEnvelope {
            validity_proof: None,
            ..org.public(original)
        };
        assert_eq!(*served, public);
        let with_proof = BallotEnvelope {
            validity_proof: original.validity_proof.clone(),
            ..served.clone()
        };
        assert_eq!(*hash, body_hash(&body_bytes(&with_proof).unwrap()));
        let (s, body) = c.http.get(&routes::body(&eid, hash)).await;
        assert_eq!(s, 200);
        assert_eq!(
            open_body(&body, hash, None, usize::MAX).unwrap(),
            with_proof
        );
    }
    let (s, _) = c.http.get(&routes::body(&eid, &[0x5e; 32])).await;
    assert_eq!(s, 404);
    let (s, _) = c
        .http
        .get(&routes::body(&[0x5e; 32], &b.body_hashes[0]))
        .await;
    assert_eq!(s, 404, "another election's address");
    let (s, _) = c
        .http
        .get(&format!("{}/bodies/zz", routes::election(&eid)))
        .await;
    assert_eq!(s, 400);
    c.kill().await;
}

/// SPEC.md "proofs_root": a counted package's counted-route answer carries its body's address
/// and the path of its leaf in the frozen proofs tree, which verifies against the frozen root;
/// an absent package has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn counted_route_carries_body_hash_and_a_verifying_proofs_path() {
    use wardens_protocol::proofs::verify_path;
    use wardens_protocol::wire::{BatchResponse, CountedProofResponse, FreezeResponse};
    let c = Cluster::start("api_counted_body", 4, |_| {}).await;
    let mut org = Org::new(41, &ElectionSpec::new(4, 2, 3, 2, 3));
    let vks = c.ready(&mut org).await;
    let envs: Vec<BallotEnvelope> = (0..3).map(|v| org.ballot(&vks, v, &[1, 1])).collect();
    c.http
        .submit_logged(&org.params, &batch_of(org.eid(), envs.clone()))
        .await;
    let eid = org.eid();
    let _: CloseResponse = c.http.post_ok(&routes::close(&eid), &org.close()).await;
    let info = c
        .http
        .wait_state(&eid, Duration::from_secs(60), |s| s.is_terminal())
        .await;
    assert_eq!(info.state, ElectionState::Finished);
    let f: FreezeResponse = c.http.get_ok(&routes::freeze(&eid)).await;
    let summary = f.summary.unwrap();
    let root = summary.proofs_root.expect("a protocol 14 freeze");
    let b: BatchResponse = c.http.get_ok(&routes::batch(&eid, 0)).await;
    for e in &envs {
        let d = org.digest(e);
        let at = b
            .envelopes
            .iter()
            .position(|x| wardens_protocol::package::pkg_digest(&x.package) == d)
            .unwrap();
        let r: CountedProofResponse = c.http.get_ok(&routes::counted(&eid, &d)).await;
        assert_eq!(
            r.proof.verify(&eid, 3, &summary.counted_set_digest, &d),
            Ok(true)
        );
        let body = r.body.expect("a counted package's body");
        assert_eq!(body.body_hash, b.body_hashes[at]);
        assert!(verify_path(
            &root,
            3,
            &d,
            &body.body_hash,
            &body.proofs_path
        ));
        assert!(!verify_path(&root, 3, &d, &[0; 32], &body.proofs_path));
    }
    let r: CountedProofResponse = c.http.get_ok(&routes::counted(&eid, &[0x7f; 32])).await;
    assert_eq!(
        r.proof
            .verify(&eid, 3, &summary.counted_set_digest, &[0x7f; 32]),
        Ok(false)
    );
    assert_eq!(r.body, None);
    c.kill().await;
}

/// ARCH-1: census, log (whole and paged), batches, packages and policy are `no-store` while the
/// election runs and immutable once it is terminal; a 404 of these routes is never cached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_answers_are_cacheable_only_once_the_election_is_terminal() {
    let c = Cluster::start("api_cache_final", 3, |_| {}).await;
    let mut org = Org::new(48, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let b = org.ballot(&vks, 0, &[1]);
    c.http.submit_logged(&org.params, &org.batch(vec![b])).await;
    let eid = org.eid();
    let audit = [
        routes::census(&eid),
        routes::log(&eid),
        format!("{}?from=0&limit=1", routes::log(&eid)),
        routes::batch(&eid, 0),
        routes::batch_packages(&eid, 0),
        routes::policy(&eid),
    ];
    async fn expect(http: &Http, audit: &[String], eid: &wardens_protocol::ElectionId, want: &str) {
        for path in audit {
            let got = http.get_cache(path).await;
            assert_eq!(got, (200, Some(want.to_string())), "{path}");
        }
        for path in [routes::batch(eid, 7), routes::log(&[0x5e; 32])] {
            let got = http.get_cache(&path).await;
            assert_eq!(got, (404, Some("no-store".into())), "{path}");
        }
    }
    expect(&c.http, &audit, &eid, "no-store").await;
    let _: CloseResponse = c.http.post_ok(&routes::close(&eid), &org.close()).await;
    c.http
        .wait_state(&eid, Duration::from_secs(60), |s| s.is_terminal())
        .await;
    expect(&c.http, &audit, &eid, "public, max-age=31536000, immutable").await;
    c.kill().await;
}
