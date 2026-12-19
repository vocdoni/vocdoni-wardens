//! AC-E20: a body of 64 MiB + 1 and a batch of `max_batch + 1` envelopes are refused with their
//! specific errors before any package is parsed.
use std::time::Duration;

use wardens_hub::HubTimeouts;
use wardens_protocol::wire::{ApiError, ErrorCode, MAX_BODY_BYTES, decode, routes};
use wardens_sdk::SdkError;

use crate::harness::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e20_oversized_body_and_batch_rejected_before_parsing() {
    let max_batch = 8u32;
    let c = Cluster::start(
        "e20",
        ClusterConfig {
            max_batch,
            ..ClusterConfig::new(
                3,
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
                    offer_backoff: Duration::from_millis(500),
                    offer_backoff_max: Duration::from_secs(5),
                },
            )
        },
    )
    .await;
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 1, 600), &voters).await;
    let path = routes::batches(&e.id);

    // 64 MiB + 1 of zeros after the election id and a count of 1 (the count is checked from
    // the first bytes): declared length and chunked. If the hub parsed anything it would answer
    // BadRequest, not BodyTooLarge.
    let first = [e.id.as_slice(), &[1]].concat();
    for chunked in [false, true] {
        let (status, body) =
            raw_post(c.hub_addr(), &path, &first, MAX_BODY_BYTES + 1, chunked).await;
        let err: ApiError = decode(&body).expect("ApiError body");
        assert_eq!(
            (status, err.code),
            (413, ErrorCode::BodyTooLarge),
            "chunked={chunked}"
        );
    }

    // max_batch + 1 envelopes declared, followed by bytes that are no envelope at all.
    let mut body = e.id.to_vec();
    body.push(u8::try_from(max_batch + 1).unwrap());
    body.extend(std::iter::repeat_n(0xFF, 4096));
    match c.client().submit_raw(&e.id, body).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::BatchTooLarge, "{a:?}"),
        other => panic!("expected BatchTooLarge, got {other:?}"),
    }
    // Control: a count within the limit with the same garbage reaches the decoder.
    let mut body = e.id.to_vec();
    body.push(1);
    body.extend(std::iter::repeat_n(0xFF, 4096));
    match c.client().submit_raw(&e.id, body).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::BadRequest, "{a:?}"),
        other => panic!("expected BadRequest, got {other:?}"),
    }

    // A real batch of max_batch + 1 valid envelopes is refused the same way; max_batch passes.
    let votes: Vec<Vote> = voters.iter().map(|n| (*n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes[..9]).await;
    match c.try_submit(&e, ballots.clone()).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::BatchTooLarge, "{a:?}"),
        other => panic!("expected BatchTooLarge, got {other:?}"),
    }
    assert!(c.client().log(&e.id).await.unwrap().entries.is_empty());
    c.submit(&e, ballots[..8].to_vec()).await;
    c.shutdown().await;
}
