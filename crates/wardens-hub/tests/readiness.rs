//! Announcements and batch readiness (SPEC.md "Batches"), with four scripted wardens (q = 3):
//! rows are announced in queue order at a bounded pace, a batch is the gapless run of rows q
//! members verified, rows the committee rejects are refused without an offer, and a body named
//! missing is a delivery fault unless the hub's own copy is damaged.
mod common;

use std::time::Duration;

use common::readiness::*;
use common::*;
use tokio::sync::Mutex;
use tokio::time::Instant;
use wardens_protocol::Digest;
use wardens_protocol::wire::{
    ANNOUNCE_WINDOW, AdmissionError, ErrorCode, HubToWarden, MAX_ANNOUNCE_ITEMS,
    MAX_PUSHES_PER_SEC, PackageStatus, SubmitOutcome,
};

/// Held by the tests that compare the process-global `BODY_CORRUPT` counter, so that no other
/// test of this binary bumps it meanwhile.
static CORRUPT_COUNTER: Mutex<()> = Mutex::const_new(());

fn logged(s: &PackageStatus) -> bool {
    matches!(s, PackageStatus::Logged { .. })
}

fn custody_refused(s: &PackageStatus) -> bool {
    matches!(
        s,
        PackageStatus::Refused {
            error: AdmissionError::CustodyRefused,
            ..
        }
    )
}

/// Warden `w` reports `ds` verified, answered `Ok`.
async fn report(s: &Setup, w: usize, ds: Vec<Digest>) {
    let ok = s.c.wardens[w].send_checked(s.eid(), ds, Vec::new()).await;
    assert_eq!(ok, Some(HubToWarden::Ok));
}

/// Rows are announced after their enqueue commits, oldest first, each once per member, and
/// none at or past `first_seq + ANNOUNCE_WINDOW`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn announcements_follow_the_commit_in_queue_order_inside_the_window() {
    let mut s = Setup::new("ready_order", 8, |_| {}).await;
    assert!(s.c.wardens[0].announced().is_empty(), "nothing queued yet");
    let first = s.ballots(0..3);
    let outcomes = s.c.http.submit(&s.org.batch(first.clone())).await;
    let second = s.ballots(3..5);
    let more = s.c.http.submit(&s.org.batch(second.clone())).await;
    let seqs: Vec<u64> = (outcomes.iter().chain(&more))
        .map(|o| match o {
            SubmitOutcome::Queued { seq } => *seq,
            other => panic!("not queued: {other:?}"),
        })
        .collect();
    let want: Vec<Digest> = first.iter().chain(&second).map(|e| s.d(e)).collect();
    for w in 0..4 {
        assert!(s.announced_to(w, &want).await, "warden {w}");
        let anns: Vec<_> = (s.c.wardens[w].announced().into_iter())
            .filter(|a| a.0 == s.eid())
            .collect();
        let items: Vec<Digest> = anns.iter().flat_map(|a| a.2.iter().map(|i| i.0)).collect();
        assert_eq!(items, want, "warden {w}: queue order, each once");
        for a in &anns {
            for i in &a.2 {
                let seq = seqs[want.iter().position(|d| *d == i.0).unwrap()];
                assert_eq!(i.3, seq, "each item carries its own seq");
                assert!(
                    a.1 <= seq && seq < a.1 + ANNOUNCE_WINDOW,
                    "{seq} outside the window"
                );
            }
        }
    }
    assert!(s.settle(&want).await.iter().all(logged));
    s.c.kill().await;
}

/// One push holds at most `MAX_ANNOUNCE_ITEMS` rows, and a member gets at most
/// `MAX_PUSHES_PER_SEC` pushes in any second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_most_1024_items_and_4_pushes_per_second() {
    let n = MAX_ANNOUNCE_ITEMS + 6;
    let mut s = Setup::new("ready_pace", n + 40, |_| {}).await;
    let addr = s.c.addr();
    // No member connected: the rows wait, then one connect gets them all at once.
    for w in &mut s.c.wardens {
        w.disconnect();
    }
    let envs = s.ballots(0..n);
    let mut ds = s.submit(&envs[..n / 2]).await;
    ds.extend(s.submit(&envs[n / 2..]).await);
    let w0 = &mut s.c.wardens[0];
    w0.set_behavior(|b| b.check_announced = false);
    w0.reconnect(addr).await;
    let got = collect(w0, sc(Duration::from_secs(20)), is_announcement, |v| {
        v.iter().map(|m| digests_of(&m.1).len()).sum::<usize>() >= n
    })
    .await;
    let sizes: Vec<usize> = got.iter().map(|m| digests_of(&m.1).len()).collect();
    assert_eq!(sizes, vec![MAX_ANNOUNCE_ITEMS, 6]);
    let items: Vec<Digest> = got.iter().flat_map(|m| digests_of(&m.1)).collect();
    assert_eq!(items, ds);
    // Single ballots over 1.5 s, once the pace above has passed: one announcement each would
    // be 24, at most 4 a second are sent.
    let singles = s.ballots(n..n + 24);
    let batches: Vec<_> = singles
        .iter()
        .map(|e| s.org.batch(vec![e.clone()]))
        .collect();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let http = &s.c.http;
    let send = async {
        for b in &batches {
            http.submit(b).await;
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    };
    // Timed as they arrive, while the ballots go in.
    let seen = collect(
        &mut s.c.wardens[0],
        sc(Duration::from_secs(20)),
        is_announcement,
        |v| v.iter().map(|m| digests_of(&m.1).len()).sum::<usize>() >= singles.len(),
    );
    let ((), got) = tokio::join!(send, seen);
    let items: Vec<Digest> = got.iter().flat_map(|m| digests_of(&m.1)).collect();
    assert_eq!(items, singles.iter().map(|e| s.d(e)).collect::<Vec<_>>());
    let k = MAX_PUSHES_PER_SEC as usize;
    assert!(got.len() > k, "{} pushes", got.len());
    for w in got.windows(k + 1) {
        let span = w[k].0 - w[0].0;
        // Arrival jitter of a few milliseconds is allowed for.
        assert!(
            span >= Duration::from_millis(950),
            "{} pushes in {span:?}",
            k + 1
        );
    }
    s.c.kill().await;
}

/// A member that connects again gets every unlogged row inside the window announced again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reconnecting_member_gets_the_window_again() {
    let mut s = Setup::new("ready_reconnect", 8, |_| {}).await;
    // No ack: the rows stay unlogged.
    for w in &s.c.wardens {
        w.set_behavior(|b| b.ack = false);
    }
    let envs = s.ballots(0..3);
    let ds = s.submit(&envs).await;
    assert!(s.announced_to(1, &ds).await);
    let addr = s.c.addr();
    let w1 = &mut s.c.wardens[1];
    let first = w1.drain_pushes();
    assert!(first.iter().any(is_announcement));
    w1.reconnect(addr).await;
    let again = collect(w1, sc(Duration::from_secs(10)), is_announcement, |v| {
        v.iter().map(|m| digests_of(&m.1).len()).sum::<usize>() >= ds.len()
    })
    .await;
    let items: Vec<Digest> = again.iter().flat_map(|m| digests_of(&m.1)).collect();
    assert_eq!(items, ds);
    s.c.kill().await;
}

/// SPEC.md "Batches": the longest run of the oldest rows with no gap, each verified by q
/// connected members, not necessarily the same ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_is_the_longest_gapless_run_ready_at_any_q_members() {
    let mut s = Setup::new("ready_run", 8, |c| c.ready_wait = Duration::from_secs(120)).await;
    s.quiet();
    let envs = s.ballots(0..4);
    let r = s.submit(&envs).await;
    for w in 0..4 {
        assert!(s.announced_to(w, &r).await, "warden {w}");
    }
    // r0 is the last to reach q (members 1, 2 and 3), r1 is verified by members 2, 3 and 4,
    // r2 by two members only, r3 by all.
    report(&s, 1, vec![r[0], r[1], r[2], r[3]]).await;
    report(&s, 0, vec![r[2], r[3], r[0]]).await;
    report(&s, 3, vec![r[1], r[3]]).await;
    report(&s, 2, vec![r[1], r[3]]).await;
    let before = s.c.wardens[0].drain_pushes();
    assert!(!before.iter().any(is_offer), "nothing is ready yet");
    report(&s, 2, vec![r[0]]).await;
    let offer = s.c.wardens[0]
        .wait_push(sc(Duration::from_secs(10)), is_offer)
        .await
        .expect("an offer");
    assert_eq!(digests_of(&offer), r[..2].to_vec());
    let st = s.settle(&r[..2]).await;
    assert!(st.iter().all(logged), "{st:?}");
    assert!(matches!(
        s.status(&r[2]).await,
        PackageStatus::Queued { .. }
    ));
    s.c.kill().await;
}

/// A row no q members verified is offered anyway once it waited `ready_wait` after its
/// announcement; the wardens fetch it on the offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_oldest_row_is_offered_anyway_after_ready_wait() {
    let wait = sc(Duration::from_millis(1500));
    let mut s = Setup::new("ready_wait", 8, |c| c.ready_wait = wait).await;
    s.quiet();
    let envs = s.ballots(0..2);
    let at = Instant::now();
    let ds = s.submit(&envs).await;
    let offer = s.c.wardens[0]
        .wait_push(sc(Duration::from_secs(20)), is_offer)
        .await
        .expect("an offer");
    let waited = at.elapsed();
    assert!(waited >= wait, "offered after {waited:?}");
    assert_eq!(digests_of(&offer), ds);
    assert!(s.settle(&ds).await.iter().all(logged));
    s.c.kill().await;
}

/// More than nu - q members finding a body failing its checks refuse its row `CustodyRefused`
/// before any offer; one member alone does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_rejected_by_more_than_nu_minus_q_is_custody_refused_without_an_offer() {
    let mut s = Setup::new("ready_rejected", 8, |c| {
        c.ready_wait = Duration::from_secs(120)
    })
    .await;
    let envs = s.ballots(0..4);
    let r: Vec<Digest> = envs.iter().map(|e| s.d(e)).collect();
    let (bad, once) = (r[1], r[3]);
    s.c.wardens[0].set_behavior(|b| {
        b.check_failed = vec![
            (bad, ErrorCode::BatchRejected),
            (once, ErrorCode::BatchRejected),
        ]
    });
    s.c.wardens[1].set_behavior(|b| b.check_failed = vec![(bad, ErrorCode::BadSignature)]);
    s.submit(&envs).await;
    let st = s.settle(&r).await;
    assert!(custody_refused(&st[1]), "{:?}", st[1]);
    for i in [0, 2, 3] {
        assert!(logged(&st[i]), "row {i}: {:?}", st[i]);
    }
    for w in &mut s.c.wardens {
        let offered: Vec<Digest> = (w.drain_pushes().iter())
            .filter(|m| is_offer(m))
            .flat_map(digests_of)
            .collect();
        assert!(!offered.contains(&bad), "warden {} was offered it", w.i);
    }
    s.c.kill().await;
}

/// `InvalidState` and `Unavailable` reports leave the row to the ready wait and the offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_state_and_unavailable_never_refuse() {
    let mut s = Setup::new("ready_never_refuse", 8, |c| {
        c.ready_wait = Duration::from_millis(300)
    })
    .await;
    let envs = s.ballots(0..1);
    let d = s.d(&envs[0]);
    for (i, w) in s.c.wardens.iter().enumerate() {
        let code = if i < 2 {
            ErrorCode::InvalidState
        } else {
            ErrorCode::Unavailable
        };
        w.set_behavior(|b| b.check_failed = vec![(d, code)]);
    }
    s.submit(&envs).await;
    let st = s.settle(&[d]).await;
    assert!(logged(&st[0]), "{:?}", st[0]);
    s.c.kill().await;
}

/// A report naming a row not announced to its member counts for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn digests_not_announced_to_a_member_are_ignored() {
    let mut s = Setup::new("ready_unannounced", 8, |c| {
        c.ready_wait = Duration::from_secs(120)
    })
    .await;
    s.quiet();
    let envs = s.ballots(0..1);
    let d = s.d(&envs[0]);
    let eid = s.eid();
    // Before its announcement, member 3 reports it: ignored.
    let ok = s.c.wardens[2].send_checked(eid, vec![d], Vec::new()).await;
    assert_eq!(ok, Some(HubToWarden::Ok));
    s.submit(&envs).await;
    for w in 0..4 {
        assert!(s.announced_to(w, &[d]).await);
    }
    for w in 0..2 {
        report(&s, w, vec![d]).await;
    }
    let early = s.c.wardens[0]
        .wait_push(sc(Duration::from_millis(1500)), is_offer)
        .await;
    assert!(early.is_none(), "offered with two reports");
    report(&s, 2, vec![d]).await;
    assert!(logged(&s.settle(&[d]).await[0]));
    s.c.kill().await;
}

/// AC10: nu - q + 1 members missing a body for five offers refuse nothing, never halve the
/// batch, and the batch is logged once the bodies are back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_missing_from_nu_minus_q_plus_1_members_for_five_offers_refuses_nothing_and_logs_once_back()
 {
    let mut s = Setup::new("ready_ac10", 8, |c| {
        c.ready_wait = Duration::from_millis(200);
        c.timeouts.offer_backoff = Duration::from_millis(100);
        c.timeouts.offer_backoff_max = Duration::from_millis(400);
    })
    .await;
    let envs = s.ballots(0..3);
    let r: Vec<Digest> = envs.iter().map(|e| s.d(e)).collect();
    for w in &s.c.wardens[2..] {
        w.set_behavior(|b| {
            b.bodies_missing = vec![r[0]];
            b.check_failed = vec![(r[0], ErrorCode::Unavailable)];
        });
    }
    s.submit(&envs).await;
    let offers = collect(
        &mut s.c.wardens[0],
        sc(Duration::from_secs(30)),
        is_offer,
        |v| v.len() >= 5,
    )
    .await;
    assert_eq!(offers.len(), 5);
    for (_, o) in &offers {
        assert_eq!(digests_of(o), r, "the same rows, never halved");
    }
    for d in &r {
        assert!(matches!(s.status(d).await, PackageStatus::Queued { .. }));
    }
    for w in &s.c.wardens[2..] {
        w.set_behavior(|b| {
            b.bodies_missing.clear();
            b.check_failed.clear();
        });
    }
    let st = s.settle(&r).await;
    let batches: std::collections::BTreeSet<u32> = (st.iter())
        .map(|s| match s {
            PackageStatus::Logged { batch_no, .. } => *batch_no,
            other => panic!("not logged: {other:?}"),
        })
        .collect();
    assert_eq!(batches.len(), 1, "logged once, in one batch");
    s.c.kill().await;
}

/// A `BodiesMissing` answer counts as an answer: after the quorum the hub does not wait
/// `nack_grace` for its member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bodies_missing_answer_is_not_silence() {
    let grace = sc(Duration::from_secs(15));
    let mut s = Setup::new("ready_not_silence", 8, |c| c.timeouts.nack_grace = grace).await;
    let envs = s.ballots(0..2);
    let r: Vec<Digest> = envs.iter().map(|e| s.d(e)).collect();
    s.c.wardens[3].set_behavior(|b| {
        b.bodies_missing = vec![r[0]];
        b.check_failed = vec![(r[0], ErrorCode::Unavailable)];
    });
    let at = Instant::now();
    s.submit(&envs).await;
    let st = s.settle(&r).await;
    assert!(st.iter().all(logged), "{st:?}");
    let took = at.elapsed();
    assert!(took < grace / 2, "logged after {took:?}");
    s.c.kill().await;
}

/// After `BodiesMissing` without a quorum the same rows are offered again, in the same order,
/// after the backoff and without waiting `nack_grace` or the ack timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_missing_offers_the_same_rows_again_after_backoff() {
    let backoff = Duration::from_millis(400);
    let mut s = Setup::new("ready_again", 8, |c| {
        c.ready_wait = Duration::from_millis(200);
        c.timeouts.offer_backoff = backoff;
        c.timeouts.offer_backoff_max = backoff;
        c.timeouts.nack_grace = Duration::from_secs(20);
        c.timeouts.ack_timeout = Duration::from_secs(30);
    })
    .await;
    let envs = s.ballots(0..3);
    let r: Vec<Digest> = envs.iter().map(|e| s.d(e)).collect();
    for w in &s.c.wardens[2..] {
        w.set_behavior(|b| b.bodies_missing = vec![r[1]]);
    }
    s.submit(&envs).await;
    let offers = collect(
        &mut s.c.wardens[0],
        sc(Duration::from_secs(20)),
        is_offer,
        |v| v.len() >= 2,
    )
    .await;
    assert_eq!(offers.len(), 2);
    let key = |m: &HubToWarden| match m {
        HubToWarden::CustodyOffer {
            batch_no,
            d_b,
            digests,
            ..
        } => (*batch_no, *d_b, digests.clone()),
        _ => unreachable!(),
    };
    assert_eq!(key(&offers[0].1), key(&offers[1].1));
    let gap = offers[1].0 - offers[0].0;
    assert!(gap >= backoff, "{gap:?}");
    assert!(gap < sc(Duration::from_secs(8)), "{gap:?}");
    s.c.kill().await;
}

/// AC16: a queued body damaged on the hub's disk is refused `CustodyRefused` within three
/// offers, and the other rows of its batch are logged.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_body_is_refused_within_three_offers_and_the_rest_logged() {
    let _serial = CORRUPT_COUNTER.lock().await;
    let corrupt = wardens_hub::store::BODY_CORRUPT.load(std::sync::atomic::Ordering::SeqCst);
    let store = std::sync::OnceLock::new();
    let mut s = Setup::new("ready_ac16", 8, |c| {
        c.ready_wait = Duration::from_millis(200);
        c.timeouts.offer_backoff = Duration::from_millis(100);
        c.timeouts.offer_backoff_max = Duration::from_millis(400);
        let d = Damaging::new(c);
        c.bodies_override = Some(d.clone());
        let _ = store.set(d);
    })
    .await;
    let store = store.get().unwrap().clone();
    let envs = s.ballots(0..3);
    let r: Vec<Digest> = envs.iter().map(|e| s.d(e)).collect();
    store.damaged.lock().unwrap().insert(s.body_hash(&envs[1]));
    s.submit(&envs).await;
    let st = s.settle(&r).await;
    assert!(custody_refused(&st[1]), "{:?}", st[1]);
    assert!(logged(&st[0]) && logged(&st[2]), "{st:?}");
    let offered = (s.c.wardens[0].drain_pushes().iter())
        .filter(|m| is_offer(m) && digests_of(m).contains(&r[1]))
        .count();
    assert_eq!(offered, 3, "refused at its third offer");
    assert_eq!(
        wardens_hub::store::BODY_CORRUPT.load(std::sync::atomic::Ordering::SeqCst),
        corrupt + 1
    );
    s.c.kill().await;
}

/// A body named missing three offers in a row whose copy at the hub is intact is a delivery
/// fault: nothing is refused, and it is logged once its members fetch it.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_intact_body_is_a_delivery_fault() {
    let _serial = CORRUPT_COUNTER.lock().await;
    let corrupt = wardens_hub::store::BODY_CORRUPT.load(std::sync::atomic::Ordering::SeqCst);
    let store = std::sync::OnceLock::new();
    let mut s = Setup::new("ready_intact", 8, |c| {
        c.ready_wait = Duration::from_millis(200);
        c.timeouts.offer_backoff = Duration::from_millis(100);
        c.timeouts.offer_backoff_max = Duration::from_millis(400);
        let d = Damaging::new(c);
        c.bodies_override = Some(d.clone());
        let _ = store.set(d);
    })
    .await;
    let store = store.get().unwrap().clone();
    let envs = s.ballots(0..2);
    let r: Vec<Digest> = envs.iter().map(|e| s.d(e)).collect();
    for w in &s.c.wardens {
        w.set_behavior(|b| {
            b.bodies_missing = vec![r[0]];
            b.check_failed = vec![(r[0], ErrorCode::Unavailable)];
        });
    }
    s.submit(&envs).await;
    let checked = wait_for(sc(Duration::from_secs(30)), || async {
        (store.intact_calls() > 0).then_some(())
    })
    .await;
    assert!(checked.is_some(), "the hub checked its copy");
    for d in &r {
        assert!(matches!(s.status(d).await, PackageStatus::Queued { .. }));
    }
    for w in &s.c.wardens {
        w.set_behavior(|b| {
            b.bodies_missing.clear();
            b.check_failed.clear();
        });
    }
    let st = s.settle(&r).await;
    assert!(st.iter().all(logged), "{st:?}");
    assert_eq!(
        wardens_hub::store::BODY_CORRUPT.load(std::sync::atomic::Ordering::SeqCst),
        corrupt
    );
    s.c.kill().await;
}

/// A body whose read fails once and then reads intact is not refused: it stays queued and is
/// logged.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_read_failing_once_is_not_refused() {
    let store = std::sync::OnceLock::new();
    let mut s = Setup::new("ready_flaky", 8, |c| {
        let d = Damaging::new(c);
        c.bodies_override = Some(d.clone());
        let _ = store.set(d);
    })
    .await;
    let store = store.get().unwrap().clone();
    let envs = s.ballots(0..2);
    let r: Vec<Digest> = envs.iter().map(|e| s.d(e)).collect();
    store.flaky.lock().unwrap().insert(s.body_hash(&envs[0]));
    s.submit(&envs).await;
    let fates = s.settle(&r).await;
    assert!(fates.iter().all(logged), "{fates:?}");
    assert!(
        store.flaky.lock().unwrap().is_empty(),
        "the failed read happened"
    );
    assert!(store.intact_calls() > 0, "checked again");
    s.c.kill().await;
}

/// A body the hub cannot read for a moment (an I/O error on its own check too) stays queued while
/// the rest of its batch is logged, and is logged once it reads again.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_body_stays_queued() {
    let store = std::sync::OnceLock::new();
    let mut s = Setup::new("ready_unreadable", 8, |c| {
        let d = Damaging::new(c);
        c.bodies_override = Some(d.clone());
        let _ = store.set(d);
    })
    .await;
    let store = store.get().unwrap().clone();
    let envs = s.ballots(0..2);
    let r: Vec<Digest> = envs.iter().map(|e| s.d(e)).collect();
    store
        .unreadable
        .lock()
        .unwrap()
        .insert(s.body_hash(&envs[0]));
    s.submit(&envs).await;
    assert!(logged(&s.settle(&r[1..]).await[0]));
    assert!(store.intact_calls() > 0);
    assert!(matches!(
        s.status(&r[0]).await,
        PackageStatus::Queued { .. }
    ));
    store.unreadable.lock().unwrap().clear();
    assert!(logged(&s.settle(&r[..1]).await[0]));
    s.c.kill().await;
}
