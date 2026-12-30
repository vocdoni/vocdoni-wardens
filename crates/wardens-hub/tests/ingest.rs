//! The ingest queue at the hub (SPEC.md "Ingest queue"), with scripted wardens: a submission is
//! answered at once and kept, the hub forms batches from the queue, an envelope the committee
//! refuses is isolated, a restart offers the same batch again, and the close drains the queue.
mod common;

use std::time::Duration;

use common::*;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    AdmissionError, ApiError, CloseResponse, ErrorCode, HubToWarden, LogResponse, PackageStatus,
    QueueBlock, SubmitOutcome, decode, encode, routes,
};

const T: Duration = Duration::from_secs(60);

fn queued(o: &[SubmitOutcome]) -> bool {
    o.iter().all(|x| matches!(x, SubmitOutcome::Queued { .. }))
}

/// The packages logged so far, per batch.
async fn batch_sizes(c: &Cluster, eid: &wardens_protocol::ElectionId) -> Vec<u32> {
    let log: LogResponse = c.http.get_ok(&routes::log(eid)).await;
    log.entries.iter().map(|e| e.k).collect()
}

/// AC1: with no warden connected a valid envelope is queued and answered 202 at once; its status
/// says the committee is missing, and it is logged once q members connect. F2: a POST without
/// the protocol header stores nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ballot_is_queued_without_any_warden_and_logged_when_they_return() {
    let mut c = Cluster::start("ingest_no_warden", 3, |_| {}).await;
    let mut org = Org::new(200, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    for w in &mut c.wardens {
        w.disconnect();
    }
    let e = org.ballot(&vks, 0, &[1]);
    let (eid, d) = (org.eid(), org.digest(&e));
    let body = encode(&org.batch(vec![e.clone()])).unwrap();
    let (s, b) = c.http.post_bare(&routes::batches(&eid), body).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (400, ErrorCode::ProtocolVersion)
    );
    assert_eq!(c.http.status(&eid, &d).await, PackageStatus::Unknown);
    let t = std::time::Instant::now();
    let out = c.http.submit(&org.batch(vec![e])).await;
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    assert_eq!(out, [SubmitOutcome::Queued { seq: 0 }]);
    let http = c.http.clone();
    let blocked = wait_for(T, || {
        let http = http.clone();
        async move {
            match http.status(&eid, &d).await {
                PackageStatus::Queued {
                    seq: 0,
                    ahead: 0,
                    blocked: Some(QueueBlock::Committee),
                    retry_after_ms,
                    ..
                } => Some(retry_after_ms),
                _ => None,
            }
        }
    })
    .await;
    assert_eq!(blocked, Some(1000));
    let addr = c.addr();
    for w in c.wardens.iter_mut().take(2) {
        w.reconnect(addr).await;
    }
    let s = c.http.settle(&eid, &[d], T).await;
    assert_eq!(
        s,
        [PackageStatus::Logged {
            batch_no: 0,
            position: 0
        }]
    );
    c.kill().await;
}

/// AC4: 2,000 single-envelope posts while no warden is connected, then q wardens connect:
/// exactly two batches of the default `max_batch`, 1024 and 976.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lone_ballots_form_full_batches() {
    let mut c = Cluster::start("ingest_fill", 3, |cfg| {
        cfg.batch_linger = Duration::from_millis(250);
    })
    .await;
    let mut org = Org::new(201, &ElectionSpec::new(3, 2, 2, 1, 2000));
    let vks = c.ready(&mut org).await;
    for w in &mut c.wardens {
        w.disconnect();
    }
    let envs: Vec<_> = (0..2000).map(|v| org.ballot(&vks, v, &[1])).collect();
    for chunk in envs.chunks(16) {
        let batches: Vec<_> = chunk.iter().map(|e| org.batch(vec![e.clone()])).collect();
        let posts = batches.iter().map(|b| c.http.submit(b));
        for out in futures_util::future::join_all(posts).await {
            assert!(queued(&out), "{out:?}");
        }
    }
    let addr = c.addr();
    for w in c.wardens.iter_mut().take(2) {
        w.reconnect(addr).await;
    }
    let eid = org.eid();
    let done = {
        let c = &c;
        wait_for(T * 3, || async move {
            let sizes = batch_sizes(c, &eid).await;
            (sizes.iter().sum::<u32>() == 2000).then_some(sizes)
        })
        .await
    };
    assert_eq!(
        done,
        Some(vec![1024, 976]),
        "{:?}",
        batch_sizes(&c, &eid).await
    );
    c.kill().await;
}

/// AC14: one envelope posted twice, in sequence and at once, is stored once: `Queued` then
/// `AlreadyQueued` with the same seq; once logged a resend is `AlreadyLogged` at its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_envelope_posted_twice_is_stored_once() {
    let mut c = Cluster::start("ingest_twice", 3, |_| {}).await;
    let mut org = Org::new(202, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    for w in &mut c.wardens {
        w.disconnect();
    }
    let (a, b) = (org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[1]));
    let one = |e: &wardens_protocol::package::BallotEnvelope| org.batch(vec![e.clone()]);
    assert_eq!(
        c.http.submit(&one(&a)).await,
        [SubmitOutcome::Queued { seq: 0 }]
    );
    assert_eq!(
        c.http.submit(&one(&a)).await,
        [SubmitOutcome::AlreadyQueued { seq: 0 }]
    );
    let twice = one(&b);
    let (x, y) = tokio::join!(c.http.submit(&twice), c.http.submit(&twice));
    let mut both = vec![x[0].clone(), y[0].clone()];
    both.sort_by_key(|o| matches!(o, SubmitOutcome::AlreadyQueued { .. }));
    assert_eq!(
        both,
        [
            SubmitOutcome::Queued { seq: 1 },
            SubmitOutcome::AlreadyQueued { seq: 1 }
        ]
    );
    let addr = c.addr();
    for w in &mut c.wardens {
        w.reconnect(addr).await;
    }
    let s = c
        .http
        .settle(&org.eid(), &[org.digest(&a), org.digest(&b)], T)
        .await;
    for (e, s) in [&a, &b].into_iter().zip(s) {
        let PackageStatus::Logged { batch_no, position } = s else {
            panic!("{s:?}")
        };
        assert_eq!(
            c.http.submit(&one(e)).await,
            [SubmitOutcome::AlreadyLogged { batch_no, position }]
        );
    }
    let log: LogResponse = c.http.get_ok(&routes::log(&org.eid())).await;
    assert_eq!(log.entries.iter().map(|e| e.k).sum::<u32>(), 2);
    c.kill().await;
}

/// AC15: a voter's two queued ballots are logged in `cast_at` order; a third while two are
/// queued is `VoterQueueFull`, one cast before the latest queued is `CastAtBehind`, and once the
/// two are logged the third is queued and logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voters_ballots_are_logged_in_order_and_a_third_waits_its_turn() {
    let mut c = Cluster::start("ingest_revotes", 3, |_| {}).await;
    let mut org = Org::new(203, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    let start = vks.params.start;
    for w in &mut c.wardens {
        w.disconnect();
    }
    let at = |org: &mut Org, after: u64| org.ballot_at(&vks, 0, &[1], start + after);
    let (first, second, third, early) = (
        at(&mut org, 10),
        at(&mut org, 20),
        at(&mut org, 30),
        at(&mut org, 15),
    );
    let out = c
        .http
        .submit(&org.batch(vec![first.clone(), second.clone()]))
        .await;
    assert!(queued(&out), "{out:?}");
    let refused = |error| [SubmitOutcome::Refused { error }];
    assert_eq!(
        c.http.submit(&org.batch(vec![third.clone()])).await,
        refused(AdmissionError::VoterQueueFull)
    );
    assert_eq!(
        c.http.submit(&org.batch(vec![early])).await,
        refused(AdmissionError::CastAtBehind { min: start + 20 })
    );
    let addr = c.addr();
    for w in &mut c.wardens {
        w.reconnect(addr).await;
    }
    let place = |s: &PackageStatus| match s {
        PackageStatus::Logged { batch_no, position } => (*batch_no, *position),
        s => panic!("{s:?}"),
    };
    let s = (c.http)
        .settle(&org.eid(), &[org.digest(&first), org.digest(&second)], T)
        .await;
    assert!(place(&s[0]) < place(&s[1]), "{s:?}");
    let r = c
        .http
        .submit_logged(&org.params, &org.batch(vec![third]))
        .await;
    assert!(queued(&r.outcomes), "{:?}", r.outcomes);
    c.kill().await;
}

/// F7: an envelope a quorum refuses never keeps the others out. Its batch is split until it is
/// offered alone; refused alone three times it is refused `CustodyRefused`, and the others are
/// logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_envelope_the_committee_refuses_is_isolated_and_refused() {
    let c = Cluster::start("ingest_isolate", 3, |_| {}).await;
    let mut org = Org::new(204, &ElectionSpec::new(3, 2, 2, 1, 6));
    let vks = c.ready(&mut org).await;
    let envs: Vec<_> = (0..4).map(|v| org.ballot(&vks, v, &[1])).collect();
    let bad = org.digest(&envs[0]);
    for w in &c.wardens[..2] {
        w.set_behavior(|b| b.refuse_for = vec![bad]);
    }
    let r = c.http.submit_settled(&org.params, &org.batch(envs)).await;
    assert!(
        matches!(
            r.statuses[0],
            PackageStatus::Refused {
                error: AdmissionError::CustodyRefused,
                ..
            }
        ),
        "{:?}",
        r.statuses
    );
    for s in &r.statuses[1..] {
        assert!(matches!(s, PackageStatus::Logged { .. }), "{s:?}");
    }
    c.kill().await;
}

/// G1: a close during an offer's backoff leaves the worker waiting for commands, not woken on
/// every turn by the passed backoff, for as long as the election stays `Closing`.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_during_the_backoff_leaves_the_worker_idle() {
    use wardens_protocol::wire::QueueStatus;
    let c = Cluster::start("ingest_close_backoff", 3, |cfg| {
        cfg.timeouts.ack_timeout = Duration::from_millis(200);
        cfg.timeouts.offer_backoff = Duration::from_secs(2);
        cfg.timeouts.tick = Duration::from_secs(1);
        cfg.close_drain = Duration::ZERO;
    })
    .await;
    let mut org = Org::new(214, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| {
            b.ack = false;
            b.ready = false;
        });
    }
    let eid = org.eid();
    let e = org.ballot(&vks, 0, &[1]);
    assert!(queued(&c.http.submit(&org.batch(vec![e])).await));
    let http = c.http.clone();
    let failed = wait_for(T, || {
        let http = http.clone();
        async move {
            let q: QueueStatus = http.get_ok(&routes::queue(&eid)).await;
            (q.failed_offers > 0).then_some(())
        }
    })
    .await;
    assert!(failed.is_some(), "a failed offer");
    let _: CloseResponse = c.http.post_ok(&routes::close(&eid), &org.close()).await;
    c.http
        .wait_state(&eid, T, |s| s == ElectionState::Closing)
        .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let hub = c.hub.as_ref().unwrap();
    let before = hub.worker_steps(&eid).expect("the worker runs");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = hub.worker_steps(&eid).expect("the worker runs");
    assert!(after - before < 50, "{} turns in 3 s", after - before);
    c.kill().await;
}

/// F2: offers that end because the wardens stay silent only back off; they never count towards
/// isolating an envelope, so no ballot is refused for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_wardens_never_cost_a_ballot() {
    let mut c = Cluster::start("ingest_silent", 3, |cfg| {
        cfg.timeouts.ack_timeout = Duration::from_millis(200);
        cfg.timeouts.offer_backoff_max = Duration::from_millis(300);
    })
    .await;
    let mut org = Org::new(209, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    let envs = vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[1])];
    let digests: Vec<_> = envs.iter().map(|e| org.digest(e)).collect();
    assert!(queued(&c.http.submit(&org.batch(envs)).await));
    for i in 0..12 {
        c.wardens[0]
            .wait_push(Duration::from_secs(10), |m| {
                matches!(m, HubToWarden::CustodyOffer { .. })
            })
            .await
            .unwrap_or_else(|| panic!("offer {i}"));
    }
    for d in &digests {
        let s = c.http.status(&org.eid(), d).await;
        assert!(matches!(s, PackageStatus::Queued { .. }), "{s:?}");
    }
    // The acks come under the default ack_timeout: signing one can take longer than 200 ms.
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = true);
    }
    c.restart(|_| {}).await;
    let s = c.http.settle(&org.eid(), &digests, T).await;
    assert!(
        s.iter().all(|s| matches!(s, PackageStatus::Logged { .. })),
        "{s:?}"
    );
    c.kill().await;
}

/// G2: wardens that answer an offer with an error about themselves (`Internal` here), not about
/// its envelopes, only make the election back off; no ballot is refused for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wardens_that_fail_never_cost_a_ballot() {
    let mut c = Cluster::start("ingest_failing", 3, |cfg| {
        cfg.timeouts.offer_backoff_max = Duration::from_millis(300);
    })
    .await;
    let mut org = Org::new(215, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.offer_error = Some(ErrorCode::Internal));
    }
    let envs = vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[1])];
    let digests: Vec<_> = envs.iter().map(|e| org.digest(e)).collect();
    assert!(queued(&c.http.submit(&org.batch(envs)).await));
    for i in 0..12 {
        c.wardens[0]
            .wait_push(Duration::from_secs(10), |m| {
                matches!(m, HubToWarden::CustodyOffer { .. })
            })
            .await
            .unwrap_or_else(|| panic!("offer {i}"));
    }
    for w in &c.wardens {
        w.set_behavior(|b| b.offer_error = None);
    }
    let s = c.http.settle(&org.eid(), &digests, T).await;
    assert!(
        s.iter().all(|s| matches!(s, PackageStatus::Logged { .. })),
        "{s:?}"
    );
    c.kill().await;
}

/// F3: after a commit the worker forms the next batch at once, so a backlog is logged batch after
/// batch without waiting for the scheduler's ticks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backlog_is_logged_without_waiting_for_ticks() {
    let c = Cluster::start("ingest_backlog", 3, |cfg| {
        cfg.timeouts.tick = Duration::from_secs(120);
        cfg.max_batch = 2;
    })
    .await;
    let mut org = Org::new(213, &ElectionSpec::new(3, 2, 2, 1, 6));
    let vks = c.ready(&mut org).await;
    let envs: Vec<_> = (0..6).map(|v| org.ballot(&vks, v, &[1])).collect();
    let digests: Vec<_> = envs.iter().map(|e| org.digest(e)).collect();
    let batches: Vec<_> = envs.chunks(2).map(|ch| org.batch(ch.to_vec())).collect();
    for out in futures_util::future::join_all(batches.iter().map(|b| c.http.submit(b))).await {
        assert!(queued(&out), "{out:?}");
    }
    let bound = sc(Duration::from_secs(20)).min(Duration::from_secs(100));
    let s = c.http.settle(&org.eid(), &digests, bound).await;
    assert!(
        s.iter().all(|s| matches!(s, PackageStatus::Logged { .. })),
        "{s:?}"
    );
    assert_eq!(batch_sizes(&c, &org.eid()).await, [2, 2, 2]);
    c.kill().await;
}

/// F4: each composition of a split batch backs off from `offer_backoff` again, so isolating an
/// envelope the committee refuses takes `3 × (ceil(log2 k) + 1)` offers at short waits, not the
/// growing backoff of all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_composition_backs_off_from_the_start() {
    let c = Cluster::start("ingest_isolate_backoff", 3, |cfg| {
        cfg.timeouts.offer_backoff_max = Duration::from_secs(30);
    })
    .await;
    let mut org = Org::new(211, &ElectionSpec::new(3, 2, 2, 1, 10));
    let vks = c.ready(&mut org).await;
    let envs: Vec<_> = (0..8).map(|v| org.ballot(&vks, v, &[1])).collect();
    let bad = org.digest(&envs[0]);
    for w in &c.wardens {
        w.set_behavior(|b| b.refuse_for = vec![bad]);
    }
    let t = std::time::Instant::now();
    assert!(queued(&c.http.submit(&org.batch(envs)).await));
    let s = c.http.settle(&org.eid(), &[bad], T).await;
    assert!(
        matches!(
            s[0],
            PackageStatus::Refused {
                error: AdmissionError::CustodyRefused,
                ..
            }
        ),
        "{s:?}"
    );
    // About 5 s of backoff over 12 offers; without the reset about 45 s.
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    c.kill().await;
}

/// G3: with a backlog, the second half of a split batch is offered next, so a fresh window
/// cannot take the refused envelope into a full batch again: it is refused after
/// `3 × (log2 max_batch + 1)` refused offers and the others are logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_envelope_is_isolated_in_the_bound_with_a_backlog() {
    let mut c = Cluster::start("ingest_isolate_backlog", 3, |cfg| {
        cfg.max_batch = 8;
    })
    .await;
    let mut org = Org::new(216, &ElectionSpec::new(3, 2, 2, 1, 24));
    let vks = c.ready(&mut org).await;
    for w in &mut c.wardens {
        w.disconnect();
    }
    let envs: Vec<_> = (0..24).map(|v| org.ballot(&vks, v, &[1])).collect();
    let digests: Vec<_> = envs.iter().map(|e| org.digest(e)).collect();
    let bad = digests[7];
    for chunk in envs.chunks(8) {
        assert!(queued(&c.http.submit(&org.batch(chunk.to_vec())).await));
    }
    for w in &c.wardens {
        w.set_behavior(|b| b.refuse_for = vec![bad]);
    }
    let addr = c.addr();
    for w in &mut c.wardens {
        w.reconnect(addr).await;
    }
    let s = c.http.settle(&org.eid(), &digests, T).await;
    for (i, s) in s.iter().enumerate() {
        if i == 7 {
            assert!(
                matches!(
                    s,
                    PackageStatus::Refused {
                        error: AdmissionError::CustodyRefused,
                        ..
                    }
                ),
                "{s:?}"
            );
        } else {
            assert!(matches!(s, PackageStatus::Logged { .. }), "{i}: {s:?}");
        }
    }
    let holds_bad = |m: &HubToWarden| match m {
        HubToWarden::CustodyOffer { digests, .. } => digests.contains(&bad),
        _ => false,
    };
    let refused = c.wardens[0]
        .drain_pushes()
        .iter()
        .filter(|m| holds_bad(m))
        .count();
    assert!(refused <= 12, "{refused} offers held the refused envelope");
    c.kill().await;
}

/// G7: the first offer of a split batch waits `offer_backoff`, not the backoff of the third
/// refused offer before the split.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_split_batch_is_offered_after_the_first_backoff() {
    let mut c = Cluster::start("ingest_split_wait", 3, |cfg| {
        cfg.timeouts.offer_backoff = Duration::from_millis(500);
        cfg.timeouts.offer_backoff_max = Duration::from_secs(30);
    })
    .await;
    let mut org = Org::new(217, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    let envs = vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[1])];
    let bad = org.digest(&envs[0]);
    for w in &c.wardens {
        w.set_behavior(|b| b.refuse_for = vec![bad]);
    }
    assert!(queued(&c.http.submit(&org.batch(envs)).await));
    let mut at = Vec::new();
    for i in 0..4 {
        c.wardens[0]
            .wait_push(Duration::from_secs(20), |m| {
                matches!(m, HubToWarden::CustodyOffer { .. })
            })
            .await
            .unwrap_or_else(|| panic!("offer {i}"));
        at.push(std::time::Instant::now());
    }
    // 500 ms after the split; the third refusal's own backoff would be 2 s.
    let gap = at[3] - at[2];
    assert!(gap < Duration::from_millis(1500), "{gap:?}");
    c.kill().await;
}

/// F8: a queued ballot whose ciphertexts are damaged is refused `CustodyRefused` instead of
/// staying at the head of the queue; the others are logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_ballot_with_damaged_ciphertexts_is_refused() {
    let mut c = Cluster::start("ingest_damaged", 3, |_| {}).await;
    let mut org = Org::new(212, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    for w in &mut c.wardens {
        w.disconnect();
    }
    let envs = vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[1])];
    let digests: Vec<_> = envs.iter().map(|e| org.digest(e)).collect();
    assert!(queued(&c.http.submit(&org.batch(envs)).await));
    let db = rusqlite::Connection::open(c.dir.join("hub.db")).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    let n = db
        .execute(
            "DELETE FROM cts WHERE pkg_digest = ?1 AND idx = 2",
            [digests[0].as_slice()],
        )
        .unwrap();
    assert_eq!(n, 1);
    drop(db);
    let addr = c.addr();
    for w in c.wardens.iter_mut().take(2) {
        w.reconnect(addr).await;
    }
    let s = c.http.settle(&org.eid(), &digests, T).await;
    assert!(
        matches!(
            s[0],
            PackageStatus::Refused {
                error: AdmissionError::CustodyRefused,
                ..
            }
        ),
        "{s:?}"
    );
    assert!(matches!(s[1], PackageStatus::Logged { .. }), "{s:?}");
    c.kill().await;
}

/// F7, AC13: after a restart the batch in custody is offered again with the same `D_b`, so the
/// wardens that acked it need not sign again, and it is logged once they ack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_offers_the_batch_in_custody_again_with_the_same_digest() {
    let tweak =
        |cfg: &mut wardens_hub::HubConfig| cfg.timeouts.ack_timeout = Duration::from_secs(3);
    let mut c = Cluster::start("ingest_restart", 3, tweak).await;
    let mut org = Org::new(205, &ElectionSpec::new(3, 2, 2, 1, 4));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    let envs = vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[1])];
    let digests: Vec<_> = envs.iter().map(|e| org.digest(e)).collect();
    assert!(queued(&c.http.submit(&org.batch(envs)).await));
    let offered = |m: &HubToWarden| match m {
        HubToWarden::CustodyOffer { d_b, .. } => Some(*d_b),
        _ => None,
    };
    let first = c.wardens[0]
        .wait_push(Duration::from_secs(10), |m| offered(m).is_some())
        .await
        .and_then(|m| offered(&m))
        .expect("an offer");
    c.restart(tweak).await;
    c.wardens[0].drain_pushes();
    let again = c.wardens[0]
        .wait_push(Duration::from_secs(10), |m| offered(m).is_some())
        .await
        .and_then(|m| offered(&m))
        .expect("the offer again");
    assert_eq!(again, first);
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = true);
    }
    c.http.settle(&org.eid(), &digests, T).await;
    let log: LogResponse = c.http.get_ok(&routes::log(&org.eid())).await;
    assert_eq!(log.entries[0].d_b, first);
    c.kill().await;
}

/// AC7, F5: ballots queued before the organizer's close are logged within the drain, and the
/// close runs once the queue is empty; then the election takes no ballot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_close_drains_the_queue_into_the_log() {
    let c = Cluster::start("ingest_drain", 3, |_| {}).await;
    let mut org = Org::new(206, &ElectionSpec::new(3, 2, 2, 1, 6));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack_delay = Duration::from_millis(300));
    }
    let mut digests = Vec::new();
    for v in 0..4 {
        let e = org.ballot(&vks, v, &[1]);
        digests.push(org.digest(&e));
        assert!(queued(&c.http.submit(&org.batch(vec![e])).await));
    }
    let r: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    assert_eq!(
        r.state,
        ElectionState::Ready,
        "the close waits for the queue"
    );
    let s = c.http.settle(&org.eid(), &digests, T).await;
    assert!(
        s.iter().all(|s| matches!(s, PackageStatus::Logged { .. })),
        "{s:?}"
    );
    c.http
        .wait_state(&org.eid(), T, |s| s != ElectionState::Ready)
        .await;
    let late = org.ballot(&vks, 5, &[1]);
    let (s, e) = c.http.submit_err(&org.batch(vec![late])).await;
    assert_eq!((s, e.code), (409, ErrorCode::NotOpen));
    c.kill().await;
}

/// AC7, F5: what the drain could not log is refused `ElectionClosed`, its ciphertexts gone, and
/// the close runs on an empty queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_close_refuses_what_the_drain_left() {
    let mut c = Cluster::start("ingest_drain_over", 3, |cfg| {
        cfg.close_drain = Duration::from_secs(1);
    })
    .await;
    let mut org = Org::new(207, &ElectionSpec::new(3, 2, 2, 1, 6));
    let vks = c.ready(&mut org).await;
    for w in &mut c.wardens {
        w.disconnect();
    }
    let envs = vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[1])];
    let digests: Vec<_> = envs.iter().map(|e| org.digest(e)).collect();
    assert!(queued(&c.http.submit(&org.batch(envs)).await));
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    let s = c.http.settle(&org.eid(), &digests, T).await;
    for s in s {
        assert!(
            matches!(
                s,
                PackageStatus::Refused {
                    error: AdmissionError::ElectionClosed,
                    ..
                }
            ),
            "{s:?}"
        );
    }
    c.http
        .wait_state(&org.eid(), T, |s| s != ElectionState::Ready)
        .await;
    c.kill().await;
}

/// AC7, F5: a crash between the end of the drain and the close leaves no envelope queued: after
/// the restart the close runs on the empty queue.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_after_the_drain_closes_with_an_empty_queue() {
    use wardens_hub::hooks::HubCrashPoint;
    let mut c = Cluster::start("ingest_drain_crash", 3, |cfg| {
        cfg.close_drain = Duration::from_secs(1);
        cfg.hooks.crash_at = Some(HubCrashPoint::AfterQueueSweep);
    })
    .await;
    let mut org = Org::new(208, &ElectionSpec::new(3, 2, 2, 1, 6));
    let vks = c.ready(&mut org).await;
    for w in &mut c.wardens {
        w.disconnect();
    }
    let e = org.ballot(&vks, 0, &[1]);
    let d = org.digest(&e);
    assert!(queued(&c.http.submit(&org.batch(vec![e])).await));
    let close = encode(&org.close()).unwrap();
    let _ = c.http.post(&routes::close(&org.eid()), close).await;
    tokio::time::timeout(T, c.hub.as_ref().unwrap().crashed())
        .await
        .expect("the crash point fired");
    c.restart(|cfg| cfg.close_drain = Duration::from_secs(1))
        .await;
    c.http
        .wait_state(&org.eid(), T, |s| s != ElectionState::Ready)
        .await;
    assert!(matches!(
        c.http.status(&org.eid(), &d).await,
        PackageStatus::Refused {
            error: AdmissionError::ElectionClosed,
            ..
        }
    ));
    c.kill().await;
}

/// AC16, F7: `GET /queue` matches the store through an enqueue, an offer that cannot finish, the
/// commit and a refusal, and shows the failed offers and the wardens' refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_queue_route_follows_the_queue() {
    use wardens_protocol::wire::QueueStatus;
    let mut c = Cluster::start("ingest_queue_route", 3, |cfg| {
        cfg.timeouts.ack_timeout = Duration::from_secs(2);
    })
    .await;
    let mut org = Org::new(209, &ElectionSpec::new(3, 2, 2, 1, 6));
    let vks = c.ready(&mut org).await;
    let eid = org.eid();
    let queue = |c: &Cluster| {
        let http = c.http.clone();
        async move { http.get_ok::<QueueStatus>(&routes::queue(&eid)).await }
    };
    let empty = queue(&c).await;
    assert_eq!(
        (
            empty.queued,
            empty.offered,
            empty.queued_bytes,
            empty.oldest_age_ms
        ),
        (0, 0, 0, None)
    );
    for w in &mut c.wardens {
        w.disconnect();
    }
    let envs: Vec<_> = (0..3).map(|v| org.ballot(&vks, v, &[1])).collect();
    assert!(queued(&c.http.submit(&org.batch(envs.clone())).await));
    let q = queue(&c).await;
    assert_eq!((q.queued, q.offered, q.in_custody), (3, 0, None));
    assert!(q.queued_bytes > 0 && q.oldest_age_ms.is_some());
    // The committee connects but refuses: the batch is offered, then fails.
    let bad = org.digest(&envs[0]);
    let addr = c.addr();
    for w in &mut c.wardens {
        w.reconnect(addr).await;
        w.set_behavior(|b| b.refuse_for = vec![bad]);
    }
    let http = c.http.clone();
    let failed = wait_for(T, || {
        let http = http.clone();
        async move {
            let q: QueueStatus = http.get_ok(&routes::queue(&eid)).await;
            (q.failed_offers > 0).then_some(q)
        }
    })
    .await
    .expect("a failed offer");
    assert_eq!(failed.queued + failed.offered, 3);
    assert!(
        failed
            .last_refusal
            .as_deref()
            .is_some_and(|r| r.contains("fails its checks")),
        "{failed:?}"
    );
    // The refused one ends `CustodyRefused`; the other two are logged.
    let digests: Vec<_> = envs.iter().map(|e| org.digest(e)).collect();
    let s = c.http.settle(&eid, &digests, T).await;
    assert!(matches!(
        s[0],
        PackageStatus::Refused {
            error: AdmissionError::CustodyRefused,
            ..
        }
    ));
    let q = queue(&c).await;
    assert_eq!(
        (
            q.queued,
            q.offered,
            q.queued_bytes,
            q.oldest_age_ms,
            q.in_custody
        ),
        (0, 0, 0, None, None)
    );
    assert_eq!(q.logged_last_minute, 2);
    c.kill().await;
}

/// AC5b, F1: a ballot logged in a 512-package batch is certified from the batch's digests and
/// the five acks of a ν = 5 committee, under 64 KiB, cacheable and immutable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ballot_is_certified_from_its_batch_digests() {
    use wardens_protocol::wire::BatchDigestsResponse;
    // Every member's ack is kept: the commit waits for the fifth.
    let mut c = Cluster::start("ingest_digests", 5, |cfg| {
        cfg.timeouts.nack_grace = Duration::from_secs(30);
    })
    .await;
    let mut org = Org::new(210, &ElectionSpec::new(5, 4, 4, 1, 512));
    let vks = c.ready(&mut org).await;
    for w in &mut c.wardens {
        w.disconnect();
    }
    let envs: Vec<_> = (0..512).map(|v| org.ballot(&vks, v, &[1])).collect();
    let digests: Vec<_> = envs.iter().map(|e| org.digest(e)).collect();
    for chunk in envs.chunks(128) {
        assert!(queued(&c.http.submit(&org.batch(chunk.to_vec())).await));
    }
    let addr = c.addr();
    for w in &mut c.wardens {
        w.reconnect(addr).await;
    }
    let s = c.http.settle(&org.eid(), &digests[511..], T).await;
    let PackageStatus::Logged { batch_no, position } = s[0] else {
        panic!("{s:?}")
    };
    assert_eq!((batch_no, position), (0, 511));
    let path = routes::batch_digests(&org.eid(), batch_no);
    let r = reqwest::get(format!("http://{addr}{path}")).await.unwrap();
    assert_eq!(
        r.headers()["cache-control"],
        "public, max-age=31536000, immutable"
    );
    let bytes = r.bytes().await.unwrap();
    // 64 bytes a package (its digest and body hash) and the certificate: no package bytes.
    assert!(bytes.len() < 96 * 1024, "{} bytes", bytes.len());
    let got: BatchDigestsResponse = decode(&bytes).unwrap();
    assert_eq!(got.digests, digests);
    assert_eq!(got.body_hashes.len(), digests.len());
    assert_eq!(got.entry.cert.acks.len(), 5);
    got.entry
        .cert
        .verify_with_digests(&org.params, &trusted(5), &got.digests)
        .unwrap();
    c.kill().await;
}

/// AC6 (SPEC.md "Ingest queue"): near `end` a batch is refused `Busy` once the election's queue
/// could not drain by `end + close_drain` at its measured rate, with a `Retry-After` not past
/// `end`; every ballot accepted before is logged, none refused `ElectionClosed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn near_the_end_a_queue_that_cannot_drain_takes_no_more() {
    let c = Cluster::start("ingest_close_guard", 3, |cfg| {
        cfg.max_batch = 1;
        cfg.close_drain = Duration::from_secs(2);
        cfg.close_guard_floor = 0;
    })
    .await;
    let mut spec = ElectionSpec::new(3, 2, 2, 1, 40);
    spec.end = now_s() + 10;
    let mut org = Org::new(207, &spec);
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack_delay = Duration::from_millis(500));
    }
    // One logged batch gives the rate: about two rows a second.
    let first = org.ballot(&vks, 0, &[1]);
    let mut accepted = vec![org.digest(&first)];
    c.http
        .submit_logged(&org.params, &org.batch(vec![first]))
        .await;
    let mut busy = None;
    for v in 1..40 {
        let e = org.ballot(&vks, v, &[1]);
        let d = org.digest(&e);
        let body = encode(&org.batch(vec![e])).unwrap();
        let (s, ra, b) = c
            .http
            .post_retry_after(&routes::batches(&org.eid()), body)
            .await;
        if s == 503 {
            busy = Some((decode::<ApiError>(&b).unwrap().code, ra));
            break;
        }
        assert_eq!(s, 202, "{:?}", decode::<ApiError>(&b));
        accepted.push(d);
    }
    let (code, ra) = busy.expect("refused before the end");
    assert_eq!(code, ErrorCode::Busy);
    let ra: u64 = ra.unwrap().parse().unwrap();
    assert!(
        now_s() + ra <= org.params.end,
        "Retry-After {ra} s passes the end"
    );
    let statuses = c.http.settle(&org.eid(), &accepted, T).await;
    assert!(
        statuses
            .iter()
            .all(|s| matches!(s, PackageStatus::Logged { .. })),
        "{statuses:?}"
    );
    c.kill().await;
}

/// AC6: before a batch was logged since start-up the close guard has no rate and refuses
/// nothing; an idle election with a rate takes a ballot two seconds before its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_close_guard_needs_a_rate_and_spares_an_idle_election() {
    let c = Cluster::start("ingest_close_guard_cold", 3, |cfg| {
        cfg.max_batch = 1;
        cfg.close_guard_floor = 0;
    })
    .await;
    let mut spec = ElectionSpec::new(3, 2, 2, 1, 20);
    spec.end = now_s() + 8;
    let mut org = Org::new(208, &spec);
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    for v in 0..20 {
        let e = org.ballot(&vks, v, &[1]);
        let out = c.http.submit(&org.batch(vec![e])).await;
        assert!(queued(&out), "{v}: {out:?}");
    }
    c.kill().await;

    let c = Cluster::start("ingest_close_guard_idle", 3, |_| {}).await;
    let mut spec = ElectionSpec::new(3, 2, 2, 1, 3);
    spec.end = now_s() + 8;
    let mut org = Org::new(209, &spec);
    let vks = c.ready(&mut org).await;
    let first = org.ballot(&vks, 0, &[1]);
    c.http
        .submit_logged(&org.params, &org.batch(vec![first]))
        .await;
    let wait = (org.params.end - 2).saturating_sub(now_s());
    tokio::time::sleep(Duration::from_secs(wait)).await;
    let e = org.ballot(&vks, 1, &[1]);
    let d = org.digest(&e);
    assert!(queued(&c.http.submit(&org.batch(vec![e])).await));
    let s = c.http.settle(&org.eid(), &[d], T).await;
    assert!(matches!(s[..], [PackageStatus::Logged { .. }]), "{s:?}");
    c.kill().await;
}

/// Ballots that arrive one at a time at `rate` a second for `secs` seconds, each posted as it is
/// due: how many batches log them and how long that takes.
async fn paced(
    c: &Cluster,
    org: &mut Org,
    vks: &wardens_protocol::ceremony::VerifiedKeySet,
    rate: u32,
    secs: u32,
) -> (usize, Duration) {
    let n = rate * secs;
    let envs: Vec<_> = (0..n as usize)
        .map(|v| {
            let e = org.ballot(vks, v, &[1]);
            org.batch(vec![e])
        })
        .collect();
    let eid = org.eid();
    let start = tokio::time::Instant::now();
    let mut posts = Vec::new();
    for (i, b) in envs.into_iter().enumerate() {
        tokio::time::sleep_until(start + Duration::from_secs_f64(i as f64 / f64::from(rate))).await;
        let http = c.http.clone();
        posts.push(tokio::spawn(async move { http.submit(&b).await }));
    }
    for p in posts {
        assert!(queued(&p.await.unwrap()));
    }
    let sizes = wait_for(T * 2, || async move {
        let sizes = batch_sizes(c, &eid).await;
        (sizes.iter().sum::<u32>() == n).then_some(sizes)
    })
    .await
    .expect("every ballot logged");
    (sizes.len(), start.elapsed())
}

/// ARCH-3 (SPEC.md "Batches"): ballots arriving at 5 a second form a batch at most every
/// `batch_interval`; a full batch and the close drain do not wait for it, and `retry_after_ms`
/// counts what is left of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batches_that_do_not_fill_form_at_most_every_interval() {
    let interval = Duration::from_secs(1);
    let c = Cluster::start("ingest_interval", 3, |cfg| cfg.batch_interval = interval).await;
    let mut org = Org::new(210, &ElectionSpec::new(3, 2, 2, 1, 40));
    let vks = c.ready(&mut org).await;
    let (batches, took) = paced(&c, &mut org, &vks, 5, 4).await;
    let most = (took.as_secs_f64() / interval.as_secs_f64()).ceil() as usize + 1;
    assert!(
        (2..=most).contains(&batches),
        "{batches} batches in {took:?}"
    );
    c.kill().await;

    // `batch_fill` rows form a batch at once, the interval notwithstanding.
    let mut c = Cluster::start("ingest_interval_full", 3, |cfg| {
        cfg.batch_interval = Duration::from_secs(600);
        cfg.batch_fill = Some(2);
    })
    .await;
    let mut org = Org::new(211, &ElectionSpec::new(3, 2, 2, 1, 8));
    let vks = c.ready(&mut org).await;
    let eid = org.eid();
    let e = org.ballot(&vks, 0, &[1]);
    let d = org.digest(&e);
    assert!(queued(&c.http.submit(&org.batch(vec![e])).await));
    c.http.settle(&eid, &[d], T).await;
    for w in &mut c.wardens {
        w.disconnect();
    }
    for v in 1..3 {
        let e = org.ballot(&vks, v, &[1]);
        let out = c.http.submit(&org.batch(vec![e])).await;
        assert!(queued(&out), "{out:?}");
    }
    let addr = c.addr();
    for w in c.wardens.iter_mut().take(2) {
        w.reconnect(addr).await;
    }
    let sizes = {
        let c = &c;
        wait_for(T, || async move {
            let sizes = batch_sizes(c, &eid).await;
            (sizes.iter().sum::<u32>() == 3).then_some(sizes)
        })
        .await
    };
    assert_eq!(sizes, Some(vec![1, 2]));
    c.kill().await;

    // The close drain does not wait: a lone ballot queued when the organizer closes is logged.
    // Queued, it is told to come back once the interval is over, at most 10 s.
    let mut c = Cluster::start("ingest_interval_close", 3, |cfg| {
        cfg.batch_interval = Duration::from_secs(600);
    })
    .await;
    let mut org = Org::new(212, &ElectionSpec::new(3, 2, 2, 1, 8));
    let vks = c.ready(&mut org).await;
    let eid = org.eid();
    let (a, b) = (org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[1]));
    let da = org.digest(&a);
    assert!(queued(&c.http.submit(&org.batch(vec![a])).await));
    c.http.settle(&eid, &[da], T).await;
    for w in &mut c.wardens {
        w.disconnect();
    }
    let db = org.digest(&b);
    assert!(queued(&c.http.submit(&org.batch(vec![b])).await));
    match c.http.status(&eid, &db).await {
        PackageStatus::Queued { retry_after_ms, .. } => assert_eq!(retry_after_ms, 10_000),
        s => panic!("{s:?}"),
    }
    let addr = c.addr();
    for w in c.wardens.iter_mut().take(2) {
        w.reconnect(addr).await;
    }
    let close = org.close();
    let t = std::time::Instant::now();
    let _: CloseResponse = c.http.post_ok(&routes::close(&eid), &close).await;
    let s = c.http.settle(&eid, &[db], T).await;
    assert!(
        matches!(s[..], [PackageStatus::Logged { batch_no: 1, .. }]),
        "{s:?}"
    );
    assert!(t.elapsed() < Duration::from_secs(60), "{:?}", t.elapsed());
    c.kill().await;
}

/// I3 (SPEC.md "Ingest queue"): a ballot whose batch is on offer is told to ask again after
/// about one custody round, not after `batch_interval`; one further back after more, at most 10 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_poll_hint_follows_the_batch_on_offer() {
    use wardens_protocol::wire::QueueStatus;
    let c = Cluster::start("ingest_poll_hint", 3, |cfg| {
        cfg.batch_interval = Duration::from_secs(600);
        cfg.batch_fill = Some(2);
        cfg.timeouts.ack_timeout = Duration::from_secs(60);
    })
    .await;
    let mut org = Org::new(213, &ElectionSpec::new(3, 2, 2, 1, 8));
    let vks = c.ready(&mut org).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    let eid = org.eid();
    let ballots: Vec<_> = (0..5).map(|v| org.ballot(&vks, v, &[1])).collect();
    let digests: Vec<_> = ballots.iter().map(|e| org.digest(e)).collect();
    assert!(queued(&c.http.submit(&org.batch(ballots)).await));
    let http = c.http.clone();
    let offered = wait_for(T, || {
        let http = http.clone();
        async move {
            let q: QueueStatus = http.get_ok(&routes::queue(&eid)).await;
            q.in_custody.map(|_| ())
        }
    })
    .await;
    assert!(offered.is_some(), "the first batch is on offer");
    let mut hints = Vec::new();
    for d in &digests {
        match c.http.status(&eid, d).await {
            PackageStatus::Queued { retry_after_ms, .. } => hints.push(retry_after_ms),
            s => panic!("{s:?}"),
        }
    }
    assert!(hints[0] < 1_000, "{hints:?}");
    assert!(hints[4] > hints[0] && hints[4] <= 10_000, "{hints:?}");
    c.kill().await;
}

/// ARCH-3 measurement, run by hand (`--ignored --nocapture`): batches a second while lone
/// ballots arrive at 5, 20 and 50 a second for 20 s, without the interval and at its default.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn measure_batches_per_second() {
    for interval in [Duration::ZERO, wardens_hub::config::DEFAULT_BATCH_INTERVAL] {
        for rate in [5u32, 20, 50] {
            let name = format!("ingest_rate_{}_{rate}", interval.as_millis());
            let c = Cluster::start(&name, 3, |cfg| {
                cfg.batch_linger = Duration::from_millis(250);
                cfg.batch_interval = interval;
            })
            .await;
            let mut org = Org::new(
                300 + u64::from(rate),
                &ElectionSpec::new(3, 2, 2, 1, (rate * 20) as usize),
            );
            let vks = c.ready(&mut org).await;
            let (batches, took) = paced(&c, &mut org, &vks, rate, 20).await;
            println!(
                "interval {} ms, {rate} ballots/s: {batches} batches in {:.1} s, {:.2} batches/s, {:.1} ballots a batch",
                interval.as_millis(),
                took.as_secs_f64(),
                batches as f64 / took.as_secs_f64(),
                f64::from(rate * 20) / batches as f64,
            );
            c.kill().await;
        }
    }
}
