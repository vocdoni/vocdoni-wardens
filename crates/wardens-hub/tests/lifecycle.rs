//! The D7.0 state machine end to end against fake wardens: custody quorum (AC-E6), ceremony
//! timeout (AC-E15), scheduled close (AC-E3), exclusion freeze and restarts (AC-E13(c),
//! AC-E19), tally outcomes and the aggregate check in both modes, tally deadline (AC-E16),
//! sit-outs (AC-E14), close during a batch.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use wardens_crypto::{Ciphertext, Digest};
use wardens_protocol::batch::{verify_cert_in_log, verify_log};
use wardens_protocol::complaint::{ComplaintClaim, ComplaintError, ComplaintVerifier};
use wardens_protocol::package::Package;
use wardens_protocol::params::{ElectionParams, FLAG_VERIFIED};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{Consistency, ExclusionSet};
use wardens_protocol::validator::{BallotValidator, ValidityError};
#[cfg(feature = "test-hooks")]
use wardens_protocol::wire::encode;
use wardens_protocol::wire::{
    BatchResponse, CloseResponse, CreateElectionResponse, ErrorCode, ExclusionsResponse,
    HubToWarden, LogResponse, ManifestResponse, PackageStatus, ResultResponse, SubmitOutcome,
    WardenToHub, routes,
};

const T: Duration = Duration::from_secs(30);

fn is_failed(r: FailReason) -> impl Fn(ElectionState) -> bool {
    move |s| s == ElectionState::Failed(r)
}

async fn result(c: &Cluster, org: &Org) -> ResultResponse {
    c.http.get_ok(&routes::result(&org.eid())).await
}

/// Waits until `GET /result` holds `partials` partials and `abstains` abstains.
async fn wait_tally_inputs(c: &Cluster, org: &Org, partials: usize, abstains: usize) {
    let (http, eid) = (c.http.clone(), org.eid());
    wait_for(T, || {
        let http = http.clone();
        async move {
            let r: ResultResponse = http.get_ok(&routes::result(&eid)).await;
            (r.partials.len() == partials && r.abstains.len() == abstains).then_some(())
        }
    })
    .await
    .expect("tally inputs did not arrive");
}

#[cfg(feature = "test-hooks")]
/// After a crash point: waits until the hub closed every warden socket, so every push it had
/// queued before dying has been received.
async fn await_crash(c: &Cluster) {
    tokio::time::timeout(T, c.hub.as_ref().unwrap().crashed())
        .await
        .expect("crash point did not fire");
    for w in &c.wardens {
        assert!(w.wait_closed(T).await, "socket still open after the crash");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_commits_with_quorum_and_certificate_verifies() {
    let mut c = Cluster::start("life_quorum", 3, |_| {}).await;
    let mut org = Org::new(100, &ElectionSpec::new(3, 2, 2, 2, 4));
    let vks = c.ready(&mut org).await;
    c.wardens[2].set_behavior(|b| b.ack = false);
    let envs = vec![
        org.ballot(&vks, 0, &[1, 0]),
        org.ballot(&vks, 1, &[0, 1]),
        org.ballot(&vks, 2, &[1, 1]),
    ];
    let packages: Vec<Vec<u8>> = envs.iter().map(|e| e.package.clone()).collect();
    let r = c
        .http
        .submit_logged(&org.params, &batch_of(org.eid(), envs))
        .await;
    let trusted = trusted(3);
    let cert = r.cert();
    assert_eq!((cert.batch_no, cert.k, cert.prev_head), (0, 3, vks.genesis));
    assert_eq!(
        cert.acks.iter().map(|a| a.index).collect::<Vec<_>>(),
        vec![1, 2]
    );
    let public: Vec<Vec<u8>> = (packages.iter())
        .map(|p| wardens_protocol::package::public_form(&org.params, p).unwrap())
        .collect();
    cert.verify_with_packages(&org.params, &trusted, &public)
        .unwrap();
    let b: BatchResponse = c.http.get_ok(&routes::batch(&org.eid(), 0)).await;
    let served: Vec<_> = b.envelopes.iter().map(|e| e.package.clone()).collect();
    assert_eq!(served, public, "served in the public form only");
    assert_eq!(b.entry.cert, *cert);
    let log: LogResponse = c.http.get_ok(&routes::log(&org.eid())).await;
    assert_eq!(
        verify_log(&org.params, &trusted, &vks.genesis, &log.entries).unwrap(),
        r.head()
    );
    verify_cert_in_log(cert, &log.entries).unwrap();
    for w in &mut c.wardens {
        let m = w
            .wait_push(Duration::from_secs(5), |m| {
                matches!(m, HubToWarden::BatchCommitted { .. })
            })
            .await
            .unwrap();
        assert_eq!(
            m,
            HubToWarden::BatchCommitted {
                election_id: org.eid(),
                batch_no: 0,
                d_b: cert.d_b,
                log_head: r.head(),
            }
        );
    }
    // The next batch chains on the head.
    let e = org.ballot(&vks, 3, &[1, 1]);
    let r2 = c
        .http
        .submit_logged(&org.params, &batch_of(org.eid(), vec![e]))
        .await;
    assert_eq!((r2.cert().batch_no, r2.cert().prev_head), (1, r.head()));
    let info = c.http.info(&org.eid()).await;
    assert_eq!((info.batch_count, info.log_head), (2, r2.log_head));
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn insufficient_custody_leaves_log_unchanged_and_the_batch_is_logged_later() {
    // AC13: a batch that times out stays queued, the log unchanged, and is logged once the
    // wardens ack, with no client call.
    let c = Cluster::start("life_custody", 3, |cfg| {
        cfg.timeouts.ack_timeout = Duration::from_secs(8);
    })
    .await;
    let mut org = Org::new(110, &ElectionSpec::new(3, 2, 3, 1, 2));
    let vks = c.ready(&mut org).await;
    c.wardens[2].set_behavior(|b| b.ack = false);
    let e = org_ballot(&mut org, &vks, 0);
    let d = org.digest(&e);
    let out = c.http.submit(&batch_of(org.eid(), vec![e])).await;
    assert!(matches!(out[..], [SubmitOutcome::Queued { .. }]), "{out:?}");
    // One whole offer round times out (8 s), then the backoff; the ballot stays queued.
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(matches!(
        c.http.status(&org.eid(), &d).await,
        PackageStatus::Queued { .. }
    ));
    let log: LogResponse = c.http.get_ok(&routes::log(&org.eid())).await;
    assert!(log.entries.is_empty());
    let info = c.http.info(&org.eid()).await;
    assert_eq!((info.batch_count, info.log_head), (0, Some(vks.genesis)));
    // The failed offers consumed no index and left no package in the log.
    c.wardens[2].set_behavior(|b| b.ack = true);
    let s = c.http.settle(&org.eid(), &[d], T).await;
    assert_eq!(
        s,
        [PackageStatus::Logged {
            batch_no: 0,
            position: 0
        }]
    );
    let log: LogResponse = c.http.get_ok(&routes::log(&org.eid())).await;
    assert_eq!(log.entries[0].cert.acks.len(), 3);
    c.kill().await;
}

fn org_ballot(
    org: &mut Org,
    vks: &wardens_protocol::ceremony::VerifiedKeySet,
    v: usize,
) -> wardens_protocol::package::BallotEnvelope {
    let nf = usize::from(org.params.num_fields);
    org.ballot(vks, v, &vec![1; nf])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ceremony_timeout_fails_election() {
    let mut c = Cluster::start("life_ceremony", 3, |cfg| {
        cfg.timeouts.ceremony_timeout = Duration::from_secs(1);
    })
    .await;
    c.wardens[2].set_behavior(|b| b.ceremony = false);
    let mut org = Org::new(120, &ElectionSpec::new(3, 2, 2, 1, 2));
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &org.create()).await;
    let info = c
        .http
        .wait_state(&org.eid(), T, is_failed(FailReason::CeremonyTimeout))
        .await;
    assert!(info.key_set.is_none() && info.log_head.is_none());
    for w in &mut c.wardens {
        let m = w
            .wait_push(Duration::from_secs(5), |m| {
                matches!(m, HubToWarden::ElectionFailed { .. })
            })
            .await
            .unwrap();
        assert_eq!(
            m,
            HubToWarden::ElectionFailed {
                election_id: org.eid(),
                reason: FailReason::CeremonyTimeout
            }
        );
    }
    let r: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    assert_eq!(r.state, ElectionState::Failed(FailReason::CeremonyTimeout));
    // A key arriving after the timeout is refused: the election is terminal.
    let k = c.wardens[0].key(&org.eid()).unwrap();
    let reply = c.wardens[0]
        .send_initiated(WardenToHub::ElectionKey(k))
        .await;
    assert!(matches!(reply, Some(HubToWarden::Error { .. })));
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scheduler_closes_at_end_and_rejects_later_batches() {
    let mut c = Cluster::start("life_sched", 3, |_| {}).await;
    let mut spec = ElectionSpec::new(3, 2, 2, 1, 3);
    spec.end = now_s() + 15;
    let mut org = Org::new(130, &spec);
    let vks = c.ready(&mut org).await;
    let batch = batch_of(
        org.eid(),
        vec![org.ballot(&vks, 0, &[3]), org.ballot(&vks, 1, &[4])],
    );
    let _ = c.http.submit_logged(&org.params, &batch).await;
    let late = batch_of(org.eid(), vec![org.ballot(&vks, 2, &[5])]);
    for w in &mut c.wardens {
        let m = w
            .wait_push(Duration::from_secs(40), |m| {
                matches!(m, HubToWarden::TallyStart { .. })
            })
            .await
            .expect("no TallyStart at end");
        let HubToWarden::TallyStart {
            manifest,
            close_sig,
        } = m
        else {
            unreachable!()
        };
        assert_eq!(manifest.batch_count, 1);
        assert_eq!(
            close_sig, None,
            "a close at end carries no organizer signature"
        );
    }
    assert!(now_s() >= org.params.end);
    let (s, e) = c.http.post_err(&routes::batches(&org.eid()), &late).await;
    assert_eq!((s, e.code), (409, ErrorCode::NotOpen));
    c.http
        .wait_state(&org.eid(), T, |s| s == ElectionState::Finished)
        .await;
    let r = result(&c, &org).await;
    assert_eq!(r.result.unwrap().tally, vec![7]);
    c.kill().await;
}

#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exclusion_freeze_ignores_late_reports_after_restart() {
    use wardens_hub::hooks::{HubCrashPoint, HubHooks};
    use wardens_protocol::tally::ExclusionReport;
    let mut c = Cluster::start("life_late_report", 3, |cfg| {
        cfg.timeouts.report_timeout = Duration::from_secs(1);
        cfg.hooks = HubHooks {
            crash_at: Some(HubCrashPoint::AfterFirstExclusionPush),
        };
    })
    .await;
    let mut org = Org::new(140, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let e0 = org.ballot(&vks, 0, &[2]);
    let d0 = org.digest(&e0);
    let batch = batch_of(org.eid(), vec![e0, org.ballot(&vks, 1, &[5])]);
    let _ = c.http.submit_logged(&org.params, &batch).await;
    c.wardens[2].set_behavior(|b| b.report = false);
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    // Two reports, then the report_timeout freeze; the hub dies right after the first push.
    await_crash(&c).await;
    let mut first_set = None;
    for w in &mut c.wardens {
        for m in w.drain_pushes() {
            if let HubToWarden::ExclusionSet { set } = m {
                assert!(
                    first_set.is_none(),
                    "only one ExclusionSet push before the crash"
                );
                first_set = Some(set);
            }
        }
    }
    let first_set = first_set.expect("one ExclusionSet push");
    assert!(first_set.excluded.is_empty());

    // Warden 3's late report flags a counted package: stored, never changes X.
    let late = ExclusionReport::create(
        org.eid(),
        3,
        first_set.manifest_head,
        vec![d0],
        c.wardens[2].sk(),
        &mut rng(141),
    )
    .unwrap();
    c.restart(|cfg| cfg.timeouts.partial_grace = Duration::from_secs(10))
        .await;
    let reply = c.wardens[2]
        .send_initiated(WardenToHub::ExclusionReport(late.clone()))
        .await;
    assert_eq!(reply, Some(HubToWarden::Ok));
    let ex: ExclusionsResponse = c.http.get_ok(&routes::exclusions(&org.eid())).await;
    assert_eq!(ex.set.as_ref(), Some(&first_set));
    assert_eq!(
        ex.frozen_reports
            .iter()
            .map(|r| r.index)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(ex.late_reports, vec![late]);
    // Every warden got the stored set again, unchanged.
    for w in &mut c.wardens {
        let m = w
            .wait_push(Duration::from_secs(10), |m| {
                matches!(m, HubToWarden::ExclusionSet { .. })
            })
            .await
            .unwrap();
        assert_eq!(
            m,
            HubToWarden::ExclusionSet {
                set: first_set.clone()
            }
        );
    }
    c.http
        .wait_state(&org.eid(), T, |s| s == ElectionState::Finished)
        .await;
    assert_eq!(result(&c, &org).await.result.unwrap().tally, vec![7]);
    c.kill().await;
}

#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_in_closing_and_tallying_resends_stored_bytes() {
    use wardens_hub::hooks::{HubCrashPoint, HubHooks};
    let mut c = Cluster::start("life_restart", 3, |cfg| {
        cfg.hooks = HubHooks {
            crash_at: Some(HubCrashPoint::AfterTallyStart),
        };
    })
    .await;
    let mut org = Org::new(150, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let batch = batch_of(
        org.eid(),
        vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[2])],
    );
    let _ = c.http.submit_logged(&org.params, &batch).await;
    let close = encode(&org.close()).unwrap();
    let _ = c.http.post(&routes::close(&org.eid()), close).await;
    await_crash(&c).await;
    let tally_start = |w: &mut FakeWarden| {
        w.drain_pushes()
            .into_iter()
            .filter(|m| matches!(m, HubToWarden::TallyStart { .. }))
            .collect::<Vec<_>>()
    };
    let mut firsts = Vec::new();
    for w in &mut c.wardens {
        let ts = tally_start(w);
        assert_eq!(ts.len(), 1);
        firsts.push(encode(&ts[0]).unwrap());
    }
    assert!(firsts.windows(2).all(|p| p[0] == p[1]));
    let first = firsts.swap_remove(0);

    // Restart in Closing: TallyStart is re-sent from the stored bytes; the freeze then crashes.
    c.restart(|cfg| {
        cfg.hooks = HubHooks {
            crash_at: Some(HubCrashPoint::AfterExclusionSetPush),
        };
    })
    .await;
    await_crash(&c).await;
    let mut sets = Vec::new();
    for w in &mut c.wardens {
        let pushes = w.drain_pushes();
        let ts: Vec<_> = pushes
            .iter()
            .filter(|m| matches!(m, HubToWarden::TallyStart { .. }))
            .collect();
        assert_eq!(ts.len(), 1);
        assert_eq!(encode(ts[0]).unwrap(), first);
        let es: Vec<_> = pushes
            .into_iter()
            .filter(|m| matches!(m, HubToWarden::ExclusionSet { .. }))
            .collect();
        assert_eq!(es.len(), 1);
        sets.push(encode(&es[0]).unwrap());
    }
    assert!(sets.windows(2).all(|p| p[0] == p[1]));

    // Restart in Tallying: both are re-sent unchanged, then the tally completes.
    c.restart(|_| {}).await;
    c.http
        .wait_state(&org.eid(), T, |s| s == ElectionState::Finished)
        .await;
    for w in &mut c.wardens {
        let pushes = w.drain_pushes();
        let ts = pushes
            .iter()
            .find(|m| matches!(m, HubToWarden::TallyStart { .. }))
            .unwrap();
        assert_eq!(encode(ts).unwrap(), first);
        let es = pushes
            .iter()
            .find(|m| matches!(m, HubToWarden::ExclusionSet { .. }))
            .unwrap();
        assert_eq!(encode(es).unwrap(), sets[0]);
    }
    let m: ManifestResponse = c.http.get_ok(&routes::manifest(&org.eid())).await;
    let close_sig = c.http.info(&org.eid()).await.close_sig;
    org.params
        .verify_close(close_sig.as_ref().unwrap(), None)
        .unwrap();
    assert_eq!(
        encode(&HubToWarden::TallyStart {
            manifest: m.manifest,
            close_sig,
        })
        .unwrap(),
        first
    );
    let ex: ExclusionsResponse = c.http.get_ok(&routes::exclusions(&org.eid())).await;
    assert_eq!(
        encode(&HubToWarden::ExclusionSet {
            set: ex.set.unwrap()
        })
        .unwrap(),
        sets[0]
    );
    assert_eq!(result(&c, &org).await.result.unwrap().tally, vec![3]);
    c.kill().await;
}

/// S2: a warden that tries to connect while a restarted hub is still resuming its elections is
/// refused with `Unavailable` (SPEC.md "Signals, timeouts and versions"), and gets the
/// `KeyCeremonyRequest` again once it connects to the ready hub.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warden_connected_during_startup_gets_the_key_request() {
    let mut c = Cluster::start("life_startup", 3, |_| {}).await;
    c.wardens[2].set_behavior(|b| b.ceremony = false);
    let mut org = Org::new(160, &ElectionSpec::new(3, 2, 2, 1, 2));
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &org.create()).await;
    c.wardens[2]
        .wait_push(T, |m| matches!(m, HubToWarden::KeyCeremonyRequest { .. }))
        .await
        .expect("no key request");
    // Wardens 0 and 1 answered; their keys are stored before the restart.
    let (w0, w1) = (&c.wardens[0], &c.wardens[1]);
    wait_for(T, || async {
        (w0.key(&org.eid()).is_some() && w1.key(&org.eid()).is_some()).then_some(())
    })
    .await
    .expect("keys not sent");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        c.http.info(&org.eid()).await.state,
        ElectionState::KeyCeremony
    );

    let addr = c.addr();
    for w in &mut c.wardens {
        w.disconnect();
    }
    c.hub.take().unwrap().kill().await;
    c.wardens[2].set_behavior(|b| b.ceremony = true);
    let mut cfg = hub_config(&c.dir, 3);
    cfg.listen = addr;
    cfg.recovery_delay = Some(Duration::from_secs(5));
    let starting = tokio::spawn(wardens_hub::run(cfg));
    wait_for(T, || async {
        tokio::net::TcpStream::connect(addr).await.ok().map(|_| ())
    })
    .await
    .expect("hub did not bind");
    // A session in the startup pause is refused, retryably.
    let url = format!("ws://{addr}{}", routes::SESSION);
    match tokio_tungstenite::connect_async(url).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => assert_eq!(r.status(), 503),
        other => panic!("a session during the start-up: {:?}", other.map(|_| ())),
    }
    c.hub = Some(starting.await.unwrap().unwrap());
    // Warden 2 first, as soon as the hub serves sessions.
    c.wardens[2].reconnect(addr).await;
    for i in 0..2 {
        c.wardens[i].reconnect(addr).await;
    }
    c.http = Http::new(addr);
    c.http
        .wait_state(&org.eid(), T, |s| s == ElectionState::Ready)
        .await;
    c.kill().await;
}

/// The rows of `rejected_partials` (index, reason), read beside the running hub.
fn rejected(dir: &std::path::Path) -> Vec<(u8, String)> {
    let c = rusqlite::Connection::open_with_flags(
        dir.join("hub.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mut stmt = c
        .prepare("SELECT idx, reason FROM rejected_partials ORDER BY idx")
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// What one unverified tally scenario left: the result view, the final state, the rejected
/// partials and how many times the hub built the commitment sums.
struct Outcome {
    result: ResultResponse,
    state: ElectionState,
    /// Read with the purge held: a finished election's refused partials are purged.
    #[cfg(feature = "test-hooks")]
    rejected: Vec<(u8, String)>,
    #[cfg(feature = "test-hooks")]
    sums_built: u64,
}

/// One unverified tally scenario (nu 3, theta 2, partial grace 10 s): wardens 0..3 publish per
/// `tallies`; voter 2's shares lie on no common polynomial if `off_polynomial`.
async fn tally_scenario(
    name: &str,
    seed: u64,
    tallies: [Tally; 3],
    off_polynomial: bool,
) -> Outcome {
    let mut c = Cluster::start(name, 3, |cfg| {
        cfg.timeouts.partial_grace = Duration::from_secs(10);
        #[cfg(feature = "test-hooks")]
        {
            cfg.hold_purge = true;
        }
    })
    .await;
    let mut org = Org::new(seed, &ElectionSpec::new(3, 2, 2, 2, 3));
    let vks = c.ready(&mut org).await;
    let third = if off_polynomial {
        // Indices 1 and 2 interpolate to (0, 0), index 3 is off that line.
        org.ballot_of_shares(&vks, 2, &[vec![1, 1], vec![2, 2], vec![5, 5]])
    } else {
        org.ballot(&vks, 2, &[2, 2])
    };
    let batch = batch_of(
        org.eid(),
        vec![
            org.ballot(&vks, 0, &[1, 2]),
            org.ballot(&vks, 1, &[3, 0]),
            third,
        ],
    );
    let _ = c.http.submit_logged(&org.params, &batch).await;
    for (w, t) in c.wardens.iter().zip(tallies) {
        w.set_behavior(|b| b.tally = t);
    }
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    let n = tallies.iter().filter(|t| **t == Tally::Partial).count();
    wait_tally_inputs(&c, &org, n, 0).await;
    // The theta-th valid partial is in: the result waits for the grace while a connected
    // member has not answered (SPEC.md "Election states").
    if tallies.contains(&Tally::Silent) {
        assert_eq!(c.http.info(&org.eid()).await.state, ElectionState::Tallying);
    }
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    if let ElectionState::Failed(reason) = info.state {
        for w in &mut c.wardens {
            let m = w
                .wait_push(Duration::from_secs(5), |m| {
                    matches!(m, HubToWarden::ElectionFailed { .. })
                })
                .await;
            assert_eq!(
                m,
                Some(HubToWarden::ElectionFailed {
                    election_id: org.eid(),
                    reason
                })
            );
        }
    }
    let result = result(&c, &org).await;
    #[cfg(feature = "test-hooks")]
    let sums_built = c.hub.as_ref().unwrap().sums_built();
    #[cfg(feature = "test-hooks")]
    let rejected = rejected(&c.dir);
    c.kill().await;
    Outcome {
        result,
        state: info.state,
        #[cfg(feature = "test-hooks")]
        rejected,
        #[cfg(feature = "test-hooks")]
        sums_built,
    }
}

fn indices(r: &ResultResponse) -> Vec<u8> {
    r.partials.iter().map(|p| p.index).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn tally_consistent_and_unchecked() {
    let (consistent, unchecked) = tokio::join!(
        tally_scenario("life_tally_ok", 160, [Tally::Partial; 3], false),
        tally_scenario(
            "life_tally_unchecked",
            161,
            [Tally::Partial, Tally::Partial, Tally::Silent],
            false
        ),
    );
    assert_eq!(consistent.state, ElectionState::Finished);
    let res = consistent.result.result.unwrap();
    assert_eq!(
        (res.tally, res.consistency),
        (vec![6, 4], Consistency::Consistent)
    );
    assert_eq!(consistent.result.partials.len(), 3);

    assert_eq!(unchecked.state, ElectionState::Finished);
    let res = unchecked.result.result.unwrap();
    assert_eq!(
        (res.tally, res.consistency),
        (vec![6, 4], Consistency::NoCrossCheck)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn unverified_invalid_aggregate_is_rejected() {
    let o = tally_scenario(
        "life_tally_tampered",
        162,
        [Tally::Partial, Tally::Partial, Tally::Tampered],
        false,
    )
    .await;
    // The tampered sum opens nothing: refused, recorded, and the other two give the result.
    assert_eq!(o.state, ElectionState::Finished);
    let res = o.result.result.as_ref().unwrap();
    assert_eq!(
        (res.tally.clone(), res.consistency),
        (vec![6, 4], Consistency::NoCrossCheck)
    );
    assert_eq!(indices(&o.result), vec![1, 2]);
    #[cfg(feature = "test-hooks")]
    assert_eq!(o.rejected.len(), 1);
    #[cfg(feature = "test-hooks")]
    assert_eq!(o.rejected[0].0, 3);
    #[cfg(feature = "test-hooks")]
    assert!(
        o.rejected[0].1.contains("aggregate of index 3"),
        "{:?}",
        o.rejected
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn unverified_keeps_partial_grace_and_the_cross_check() {
    // Every aggregate opens, but one voter's shares lie on no polynomial: the third partial,
    // waited for during the grace, shows it.
    let o = tally_scenario("life_tally_crosscheck", 163, [Tally::Partial; 3], true).await;
    assert_eq!(o.state, ElectionState::Failed(FailReason::Inconsistent));
    assert!(o.result.result.is_none());
    assert_eq!(indices(&o.result), vec![1, 2, 3]);
    #[cfg(feature = "test-hooks")]
    assert!(o.rejected.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn partial_over_another_counted_set_is_refused() {
    let o = tally_scenario(
        "life_tally_other_set",
        164,
        [Tally::Partial, Tally::Partial, Tally::OtherSet],
        false,
    )
    .await;
    assert_eq!(o.state, ElectionState::Finished);
    assert_eq!(indices(&o.result), vec![1, 2]);
    #[cfg(feature = "test-hooks")]
    assert_eq!(o.rejected.len(), 1);
    #[cfg(feature = "test-hooks")]
    assert_eq!(o.rejected[0].0, 3);
    #[cfg(feature = "test-hooks")]
    assert!(o.rejected[0].1.contains("counted set"), "{:?}", o.rejected);
}

#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn commitment_sums_are_computed_once_per_election() {
    let o = tally_scenario("life_tally_sums_once", 165, [Tally::Partial; 3], false).await;
    assert_eq!(o.state, ElectionState::Finished);
    assert_eq!(indices(&o.result), vec![1, 2, 3]);
    assert_eq!(o.sums_built, 1, "three partials checked against one build");
}

/// Any validity proof passes; the fake wardens check none.
struct AnyProof;

impl BallotValidator for AnyProof {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        _: u64,
        _: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        Ok(())
    }
}

/// Needed to host a verified election; no complaint is sent.
struct NoComplaint;

impl ComplaintVerifier for NoComplaint {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &Ciphertext,
        _: &Digest,
        _: &ComplaintClaim,
        _: &[u8],
    ) -> Result<(), ComplaintError> {
        Err(ComplaintError::Invalid("test".into()))
    }
}

/// A verified election (nu 4, theta 2, q 3, two fields) whose fake wardens send empty Ready
/// messages, ack the freeze and publish per `tallies`; partial grace 60 s, which a verified
/// election never waits for. Returns it in `Ready` with the key set.
async fn verified(
    name: &str,
    seed: u64,
    tallies: [Tally; 4],
) -> (Cluster, Org, wardens_protocol::ceremony::VerifiedKeySet) {
    verified_with(name, seed, tallies, |_| {}).await
}

/// The verified config of [`verified`], tweaked before the hub starts.
async fn verified_with(
    name: &str,
    seed: u64,
    tallies: [Tally; 4],
    tweak: impl FnOnce(&mut wardens_hub::HubConfig),
) -> (Cluster, Org, wardens_protocol::ceremony::VerifiedKeySet) {
    let c = Cluster::start(name, 4, |cfg| {
        verified_config(cfg);
        tweak(cfg);
    })
    .await;
    for (w, t) in c.wardens.iter().zip(tallies) {
        w.set_behavior(|b| {
            b.verified_tally = true;
            b.tally = t;
        });
    }
    let mut org = Org::new(seed, &ElectionSpec::new(4, 2, 3, 2, 3));
    org.params.flags |= FLAG_VERIFIED;
    let vks = c.ready(&mut org).await;
    (c, org, vks)
}

/// The validator, complaint verifier and partial grace of [`verified`], also after a restart.
fn verified_config(cfg: &mut wardens_hub::HubConfig) {
    cfg.validator = Some(Arc::new(AnyProof));
    cfg.complaint_verifier = Some(Arc::new(NoComplaint));
    cfg.timeouts.partial_grace = Duration::from_secs(60);
}

/// Logs three ballots (tally `[6, 4]`) with a dummy validity proof and closes.
async fn vote_and_close(
    c: &Cluster,
    org: &mut Org,
    vks: &wardens_protocol::ceremony::VerifiedKeySet,
) {
    let mut envs = vec![
        org.ballot(vks, 0, &[1, 2]),
        org.ballot(vks, 1, &[3, 0]),
        org.ballot(vks, 2, &[2, 2]),
    ];
    for e in &mut envs {
        e.validity_proof = Some(vec![1]);
    }
    c.http
        .submit_logged(&org.params, &batch_of(org.eid(), envs))
        .await;
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_finishes_on_the_theta_th_valid_aggregate() {
    let (c, mut org, vks) = verified("life_verified_theta", 200, [Tally::Partial; 4]).await;
    vote_and_close(&c, &mut org, &vks).await;
    let started = std::time::Instant::now();
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    assert_eq!(info.state, ElectionState::Finished);
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "waited for the grace"
    );
    let r = result(&c, &org).await;
    let res = r.result.as_ref().unwrap();
    assert_eq!(
        (res.tally.clone(), res.consistency),
        (vec![6, 4], Consistency::NoCrossCheck)
    );
    // Finished on the second valid aggregate: the later ones found the election terminal.
    assert_eq!(r.partials.len(), 2);
    #[cfg(feature = "test-hooks")]
    assert_eq!(c.hub.as_ref().unwrap().sums_built(), 1);
    c.kill().await;
}

/// A freeze whose store fails after the Ready messages were frozen (`Tallying`) is stored and
/// pushed again from the tick: connected wardens that never reconnect still get the request,
/// and the election finishes.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_freeze_store_is_retried_from_the_tick() {
    let failures = Arc::new(std::sync::atomic::AtomicU32::new(2));
    let f = failures.clone();
    let (c, mut org, vks) = verified_with("life_freeze_retry", 210, [Tally::Partial; 4], |cfg| {
        cfg.freeze_store_failures = f;
    })
    .await;
    vote_and_close(&c, &mut org, &vks).await;
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    assert_eq!(info.state, ElectionState::Finished);
    assert_eq!(failures.load(std::sync::atomic::Ordering::SeqCst), 0);
    let r = result(&c, &org).await;
    assert_eq!(r.result.unwrap().tally, vec![6, 4]);
    c.kill().await;
}

/// A crash after the Ready messages are frozen and before the freeze is stored: the restarted
/// hub stores it (with sums checked again at every partial) and finishes.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_before_the_freeze_is_stored_finishes_after_restart() {
    use wardens_hub::hooks::{HubCrashPoint, HubHooks};
    let (mut c, mut org, vks) =
        verified_with("life_freeze_crash", 211, [Tally::Partial; 4], |cfg| {
            cfg.hooks = HubHooks {
                crash_at: Some(HubCrashPoint::AfterFreezeReadys),
            };
        })
        .await;
    vote_and_close(&c, &mut org, &vks).await;
    await_crash(&c).await;
    let freeze: wardens_protocol::wire::FreezeResponse = {
        let db = rusqlite::Connection::open(c.dir.join("hub.db")).unwrap();
        let n: i64 = db
            .query_row("SELECT COUNT(*) FROM freezes", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "the crash came before the freeze was stored");
        c.restart(verified_config).await;
        let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
        assert_eq!(info.state, ElectionState::Finished);
        c.http.get_ok(&routes::freeze(&org.eid())).await
    };
    assert!(freeze.certificate.is_some());
    let r = result(&c, &org).await;
    assert_eq!(r.result.unwrap().tally, vec![6, 4]);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_invalid_aggregate_is_rejected_and_recorded() {
    let (mut c, mut org, vks) = verified(
        "life_verified_tampered",
        201,
        [
            Tally::Tampered,
            Tally::Partial,
            Tally::Silent,
            Tally::Silent,
        ],
    )
    .await;
    vote_and_close(&c, &mut org, &vks).await;
    let dir = c.dir.clone();
    let recorded = wait_for(T, || {
        let dir = dir.clone();
        async move { Some(rejected(&dir)).filter(|r| !r.is_empty()) }
    })
    .await
    .expect("tampered partial not recorded");
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, 1);
    assert!(
        recorded[0].1.contains("aggregate of index 1"),
        "{recorded:?}"
    );
    // One valid aggregate is below theta: still tallying until a third warden publishes.
    wait_tally_inputs(&c, &org, 1, 0).await;
    assert_eq!(c.http.info(&org.eid()).await.state, ElectionState::Tallying);
    let addr = c.addr();
    c.wardens[2].set_behavior(|b| b.tally = Tally::Partial);
    c.wardens[2].reconnect(addr).await;
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    assert_eq!(info.state, ElectionState::Finished);
    let r = result(&c, &org).await;
    assert_eq!(indices(&r), vec![2, 3]);
    assert_eq!(r.result.unwrap().tally, vec![6, 4]);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn empty_counted_set_finishes_empty() {
    // Verified: the certified counted set is empty, so no partial is needed.
    let verified_empty = async {
        let (c, mut org, _) = verified("life_verified_empty", 202, [Tally::Silent; 4]).await;
        let _: CloseResponse = c
            .http
            .post_ok(&routes::close(&org.eid()), &org.close())
            .await;
        let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
        let r = result(&c, &org).await;
        c.kill().await;
        (info.state, r)
    };
    // Unverified: every warden opens the empty sum with a zero aggregate.
    let unverified_empty = async {
        let c = Cluster::start("life_unverified_empty", 3, |cfg| {
            cfg.timeouts.partial_grace = Duration::from_secs(2);
        })
        .await;
        let mut org = Org::new(203, &ElectionSpec::new(3, 2, 2, 2, 3));
        c.ready(&mut org).await;
        let _: CloseResponse = c
            .http
            .post_ok(&routes::close(&org.eid()), &org.close())
            .await;
        let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
        let r = result(&c, &org).await;
        let rejected = rejected(&c.dir);
        c.kill().await;
        assert!(rejected.is_empty(), "{rejected:?}");
        (info.state, r)
    };
    let ((vs, vr), (us, ur)) = tokio::join!(verified_empty, unverified_empty);
    assert_eq!(vs, ElectionState::Finished);
    assert!(vr.partials.is_empty());
    let res = vr.result.unwrap();
    assert_eq!(
        (res.tally, res.consistency),
        (vec![0, 0], Consistency::Consistent)
    );
    assert_eq!(us, ElectionState::Finished);
    assert_eq!(ur.partials.len(), 3);
    assert_eq!(ur.result.unwrap().tally, vec![0, 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tally_deadline_fails_election() {
    let mut c = Cluster::start("life_deadline", 3, |cfg| {
        cfg.timeouts.tally_deadline = Duration::from_secs(2);
    })
    .await;
    let mut org = Org::new(170, &ElectionSpec::new(3, 2, 2, 1, 2));
    let vks = c.ready(&mut org).await;
    let batch = batch_of(org.eid(), vec![org.ballot(&vks, 0, &[1])]);
    let _ = c.http.submit_logged(&org.params, &batch).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.report = false);
    }
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    c.http
        .wait_state(&org.eid(), T, is_failed(FailReason::TallyTimeout))
        .await;
    for w in &mut c.wardens {
        assert!(
            w.wait_push(Duration::from_secs(5), |m| matches!(
                m,
                HubToWarden::ElectionFailed {
                    reason: FailReason::TallyTimeout,
                    ..
                }
            ))
            .await
            .is_some()
        );
    }
    let r = result(&c, &org).await;
    assert!(r.result.is_none() && r.partials.is_empty());
    let ex: ExclusionsResponse = c.http.get_ok(&routes::exclusions(&org.eid())).await;
    assert!(ex.set.is_none());
    // Reports after the terminal state are refused and not stored.
    let m: ManifestResponse = c.http.get_ok(&routes::manifest(&org.eid())).await;
    let rep = wardens_protocol::tally::ExclusionReport::create(
        org.eid(),
        1,
        m.manifest.manifest_head,
        vec![],
        c.wardens[0].sk(),
        &mut rng(171),
    )
    .unwrap();
    let reply = c.wardens[0]
        .send_initiated(WardenToHub::ExclusionReport(rep))
        .await;
    assert!(matches!(
        reply,
        Some(HubToWarden::Error {
            code: ErrorCode::InvalidState,
            ..
        })
    ));
    let ex: ExclusionsResponse = c.http.get_ok(&routes::exclusions(&org.eid())).await;
    assert!(ex.late_reports.is_empty() && ex.frozen_reports.is_empty());
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn too_few_partials_after_abstains_fail_without_tally() {
    let c = Cluster::start("life_abstain", 3, |cfg| {
        cfg.timeouts.report_timeout = Duration::from_secs(1);
        cfg.timeouts.tally_deadline = Duration::from_secs(20);
    })
    .await;
    let mut org = Org::new(180, &ElectionSpec::new(3, 2, 2, 1, 2));
    let vks = c.ready(&mut org).await;
    let batch = batch_of(org.eid(), vec![org.ballot(&vks, 0, &[1])]);
    let _ = c.http.submit_logged(&org.params, &batch).await;
    // theta wardens report an empty list, X freezes at report_timeout, then nu - theta + 1
    // wardens abstain: one partial is below theta.
    c.wardens[2].set_behavior(|b| b.report = false);
    c.wardens[1].set_behavior(|b| b.tally = Tally::Abstain);
    c.wardens[2].set_behavior(|b| b.tally = Tally::Abstain);
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    wait_tally_inputs(&c, &org, 1, 2).await;
    c.http
        .wait_state(&org.eid(), T, is_failed(FailReason::TallyTimeout))
        .await;
    let r = result(&c, &org).await;
    assert!(r.result.is_none());
    assert_eq!(
        r.abstains.iter().map(|a| a.index).collect::<Vec<_>>(),
        vec![2, 3]
    );
    let ex: ExclusionsResponse = c.http.get_ok(&routes::exclusions(&org.eid())).await;
    assert!(ex.set.is_some());
    assert_eq!(ex.frozen_reports.len(), 2);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_time_during_in_flight_batch_closes_after_commit() {
    // Acks are held past `end` (up to ~21.5 s); the ack timeout must outlast them.
    let c = Cluster::start("life_end_inflight", 3, |cfg| {
        cfg.timeouts.ack_timeout = Duration::from_secs(40)
    })
    .await;
    let mut spec = ElectionSpec::new(3, 2, 2, 1, 3);
    // The ceremony must finish before `end`; 20 s leaves room for slow CI runners.
    spec.end = now_s() + 20;
    let mut org = Org::new(190, &spec);
    let vks = c.ready(&mut org).await;
    // Acks arrive only after `end`: the tick at `end` must not close under the batch.
    let delay = (org.params.end * 1000).saturating_sub(now_ms()) + 1500;
    for w in &c.wardens {
        w.set_behavior(|b| b.ack_delay = Duration::from_millis(delay));
    }
    let first = org.ballot(&vks, 0, &[2]);
    let d1 = org.digest(&first);
    let out = c.http.submit(&batch_of(org.eid(), vec![first])).await;
    assert!(matches!(out[..], [SubmitOutcome::Queued { .. }]), "{out:?}");
    let end = org.params.end;
    wait_for(Duration::from_secs(30), || async move {
        (now_s() >= end).then_some(())
    })
    .await
    .unwrap();
    // After `end` the election takes no ballot; the one in custody is still logged.
    let late = batch_of(org.eid(), vec![org.ballot(&vks, 1, &[3])]);
    let (s, e) = c.http.submit_err(&late).await;
    assert_eq!((s, e.code), (409, ErrorCode::NotOpen));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(c.http.info(&org.eid()).await.state, ElectionState::Ready);
    let info = c
        .http
        .wait_state(&org.eid(), T, |s| s != ElectionState::Ready)
        .await;
    assert_ne!(info.state, ElectionState::Ready);
    assert_eq!(
        c.http.status(&org.eid(), &d1).await,
        PackageStatus::Logged {
            batch_no: 0,
            position: 0
        }
    );
    let log: LogResponse = c.http.get_ok(&routes::log(&org.eid())).await;
    let m: ManifestResponse = c.http.get_ok(&routes::manifest(&org.eid())).await;
    assert_eq!(
        (m.manifest.batch_count, m.manifest.manifest_head),
        (1, log.entries[0].log_head)
    );
    c.kill().await;
}

/// One warden, one tally message (SPEC.md "One election, step by step"): warden 1 publishes
/// alone so the election stays `Tallying`; returns the frozen set.
async fn lone_tally(name: &str, seed: u64, first: Tally) -> (Cluster, Org, ExclusionSet) {
    let c = Cluster::start(name, 3, |cfg| {
        cfg.timeouts.report_timeout = Duration::from_secs(1);
        cfg.timeouts.tally_deadline = Duration::from_secs(30);
    })
    .await;
    let mut org = Org::new(seed, &ElectionSpec::new(3, 2, 2, 1, 2));
    let vks = c.ready(&mut org).await;
    let batch = batch_of(org.eid(), vec![org.ballot(&vks, 0, &[1])]);
    let _ = c.http.submit_logged(&org.params, &batch).await;
    c.wardens[0].set_behavior(|b| b.tally = first);
    c.wardens[1].set_behavior(|b| b.tally = Tally::Silent);
    c.wardens[2].set_behavior(|b| b.tally = Tally::Silent);
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    let partial = usize::from(first == Tally::Partial);
    wait_tally_inputs(&c, &org, partial, 1 - partial).await;
    let ex: ExclusionsResponse = c.http.get_ok(&routes::exclusions(&org.eid())).await;
    (c, org, ex.set.unwrap())
}

fn is_conflict(r: Option<HubToWarden>) -> bool {
    matches!(
        r,
        Some(HubToWarden::Error {
            code: ErrorCode::Conflict,
            ..
        })
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_abstain_after_the_partial_of_the_same_warden_is_refused() {
    let (c, org, set) = lone_tally("partial_then_abstain", 181, Tally::Partial).await;
    let abstain = c.wardens[0].tally_msg(&set, Tally::Abstain).unwrap();
    assert!(is_conflict(c.wardens[0].send_initiated(abstain).await));
    let r = result(&c, &org).await;
    assert_eq!(r.partials.len(), 1);
    assert!(r.abstains.is_empty(), "{:?}", r.abstains);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_after_the_abstain_of_the_same_warden_is_refused() {
    let (c, org, set) = lone_tally("abstain_then_partial", 182, Tally::Abstain).await;
    let partial = c.wardens[0].tally_msg(&set, Tally::Partial).unwrap();
    assert!(is_conflict(c.wardens[0].send_initiated(partial).await));
    let r = result(&c, &org).await;
    assert!(r.partials.is_empty(), "{:?}", r.partials);
    assert_eq!(r.abstains.len(), 1);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_different_partial_is_a_conflict_and_a_resend_is_ok() {
    let (c, org, set) = lone_tally("second_partial", 183, Tally::Partial).await;
    let stored = result(&c, &org).await.partials.remove(0);
    let again = WardenToHub::PartialResult(stored.clone());
    assert_eq!(
        c.wardens[0].send_initiated(again).await,
        Some(HubToWarden::Ok)
    );
    let Some(WardenToHub::PartialResult(other)) = c.wardens[0].tally_msg(&set, Tally::Partial)
    else {
        panic!("no partial")
    };
    assert_ne!(other, stored, "a fresh signature");
    let other = WardenToHub::PartialResult(other);
    assert!(is_conflict(c.wardens[0].send_initiated(other).await));
    assert_eq!(result(&c, &org).await.partials, vec![stored]);
    c.kill().await;
}

fn code(r: Option<HubToWarden>) -> ErrorCode {
    match r {
        Some(HubToWarden::Error { code, .. }) => code,
        other => panic!("expected an Error, got {other:?}"),
    }
}

/// SPEC.md "Custody": a member fetches its own ciphertexts of a logged batch over its session,
/// its index taken from that session; a registered warden outside the committee, another batch,
/// `D_b` or election, and a terminal election get nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_fetches_only_its_own_ciphertexts_over_its_session() {
    let c = Cluster::start("life_fetch_cts", 4, |cfg| {
        cfg.timeouts.tally_deadline = Duration::from_secs(2);
    })
    .await;
    let mut org = Org::new(150, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let envs = vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[0])];
    let r = c
        .http
        .submit_logged(&org.params, &batch_of(org.eid(), envs.clone()))
        .await;
    let (eid, d_b) = (org.eid(), r.cert().d_b);
    let fetch = |election_id, n, d_b| WardenToHub::FetchCiphertexts {
        election_id,
        batch_no: n,
        d_b,
    };
    for (k, w) in c.wardens.iter().take(3).enumerate() {
        let index = u8::try_from(k + 1).unwrap();
        let cts = (envs.iter())
            .map(|e| (org.digest(e), org.ct(e, index).as_bytes().to_vec()))
            .collect();
        let want = HubToWarden::Ciphertexts {
            election_id: eid,
            batch_no: 0,
            d_b,
            index,
            cts,
        };
        assert_eq!(w.send_initiated(fetch(eid, 0, d_b)).await, Some(want));
    }
    let (w1, outsider) = (&c.wardens[0], &c.wardens[3]);
    assert_eq!(
        code(outsider.send_initiated(fetch(eid, 0, d_b)).await),
        ErrorCode::Unauthorized
    );
    assert_eq!(
        code(w1.send_initiated(fetch(eid, 1, d_b)).await),
        ErrorCode::NotFound
    );
    assert_eq!(
        code(w1.send_initiated(fetch(eid, 0, [9; 32])).await),
        ErrorCode::Conflict
    );
    assert_eq!(
        code(w1.send_initiated(fetch([7; 32], 0, d_b)).await),
        ErrorCode::NotFound
    );
    // Failed at its tally deadline: terminal, nothing served.
    for w in &c.wardens {
        w.set_behavior(|b| b.report = false);
    }
    let _: CloseResponse = c.http.post_ok(&routes::close(&eid), &org.close()).await;
    c.http
        .wait_state(&eid, T, is_failed(FailReason::TallyTimeout))
        .await;
    assert_eq!(
        code(w1.send_initiated(fetch(eid, 0, d_b)).await),
        ErrorCode::InvalidState
    );
    c.kill().await;
}

/// AC2 (SPEC.md "Election states"): an unverified batch commits once q acks are in plus at most
/// `straggler_grace` for the other connected members, never `nack_grace`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unverified_batch_waits_the_straggler_grace_not_nack_grace() {
    let cases = [
        ("straggler_slow", 194, Duration::from_millis(300), 3),
        ("straggler_late", 195, Duration::from_secs(5), 2),
    ];
    for (name, seed, delay, acks) in cases {
        let c = Cluster::start(name, 3, |cfg| {
            cfg.timeouts.nack_grace = Duration::from_secs(20);
            cfg.straggler_grace = Duration::from_secs(1);
        })
        .await;
        let mut org = Org::new(seed, &ElectionSpec::new(3, 2, 2, 1, 3));
        let vks = c.ready(&mut org).await;
        c.wardens[2].set_behavior(|b| b.ack_delay = delay);
        let started = std::time::Instant::now();
        let batch = batch_of(org.eid(), vec![org.ballot(&vks, 0, &[1])]);
        let _ = c.http.submit_logged(&org.params, &batch).await;
        let took = started.elapsed();
        assert!(took < Duration::from_secs(4), "{name}: {took:?}");
        let log: LogResponse = c.http.get_ok(&routes::log(&org.eid())).await;
        assert_eq!(log.entries[0].cert.acks.len(), acks, "{name}");
        c.kill().await;
    }
}

/// AC2: a verified batch still waits `nack_grace` for a slow member.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_verified_batch_still_waits_nack_grace() {
    let (c, mut org, vks) = verified_with("straggler_verified", 196, [Tally::Partial; 4], |cfg| {
        cfg.timeouts.nack_grace = Duration::from_secs(10);
        cfg.straggler_grace = Duration::ZERO;
    })
    .await;
    c.wardens[3].set_behavior(|b| b.ack_delay = Duration::from_secs(2));
    let mut e = org.ballot(&vks, 0, &[1, 2]);
    e.validity_proof = Some(vec![1]);
    let _ = c
        .http
        .submit_logged(&org.params, &batch_of(org.eid(), vec![e]))
        .await;
    let log: LogResponse = c.http.get_ok(&routes::log(&org.eid())).await;
    assert_eq!(log.entries[0].cert.acks.len(), 4);
    c.kill().await;
}

/// AC3 setup (SPEC.md "Election states"): nu 5, theta 3, unverified, two ballots logged; wardens 4 and
/// 5 hold their partials back.
async fn late_partials(
    name: &str,
    seed: u64,
    tweak: impl FnOnce(&mut wardens_hub::HubConfig),
) -> (Cluster, Org) {
    let c = Cluster::start(name, 5, |cfg| {
        cfg.timeouts.report_timeout = Duration::from_secs(1);
        tweak(cfg);
    })
    .await;
    let mut org = Org::new(seed, &ElectionSpec::new(5, 3, 3, 1, 3));
    let vks = c.ready(&mut org).await;
    let ballots = vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[0])];
    let _ = c
        .http
        .submit_logged(&org.params, &batch_of(org.eid(), ballots))
        .await;
    for w in &c.wardens[3..] {
        w.set_behavior(|b| b.tally = Tally::Silent);
    }
    (c, org)
}

async fn close_now(c: &Cluster, org: &mut Org) {
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
}

async fn frozen_set(c: &Cluster, org: &Org) -> ExclusionSet {
    let ex: ExclusionsResponse = c.http.get_ok(&routes::exclusions(&org.eid())).await;
    ex.set.expect("the exclusion set is frozen")
}

/// Sends the held-back partials of wardens 4 and 5.
async fn send_late(c: &Cluster, set: &ExclusionSet) {
    for w in &c.wardens[3..] {
        let m = w.tally_msg(set, Tally::Partial).unwrap();
        assert_eq!(w.send_initiated(m).await, Some(HubToWarden::Ok));
    }
}

async fn finished(c: &Cluster, org: &Org, partials: usize, consistency: Consistency) {
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    assert_eq!(info.state, ElectionState::Finished);
    let r = result(c, org).await;
    assert_eq!(r.partials.len(), partials);
    assert_eq!(r.result.unwrap().consistency, consistency);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn partials_arriving_within_the_grace_are_all_counted() {
    let (c, mut org) = late_partials("grace_late", 190, |cfg| {
        cfg.timeouts.partial_grace = Duration::from_secs(10);
    })
    .await;
    close_now(&c, &mut org).await;
    wait_tally_inputs(&c, &org, 3, 0).await;
    let set = frozen_set(&c, &org).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.http.info(&org.eid()).await.state, ElectionState::Tallying);
    send_late(&c, &set).await;
    finished(&c, &org, 5, Consistency::Consistent).await;
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_member_away_before_the_tally_is_not_waited_for() {
    let (mut c, mut org) = late_partials("grace_away", 191, |cfg| {
        cfg.timeouts.partial_grace = Duration::from_secs(60);
    })
    .await;
    c.wardens[3].set_behavior(|b| b.tally = Tally::Partial);
    c.wardens[4].disconnect();
    // Past reconnect_grace (2 s in the test timeouts).
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let started = std::time::Instant::now();
    close_now(&c, &mut org).await;
    finished(&c, &org, 4, Consistency::Consistent).await;
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn silent_connected_members_are_waited_for_until_the_bound() {
    let (c, mut org) = late_partials("grace_silent", 192, |cfg| {
        cfg.timeouts.partial_grace = Duration::from_secs(3);
    })
    .await;
    close_now(&c, &mut org).await;
    wait_tally_inputs(&c, &org, 3, 0).await;
    let started = std::time::Instant::now();
    finished(&c, &org, 3, Consistency::NoCrossCheck).await;
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_restart_after_the_theta_th_partial_still_waits() {
    let tweak = |cfg: &mut wardens_hub::HubConfig| {
        cfg.timeouts.report_timeout = Duration::from_secs(1);
        cfg.timeouts.partial_grace = Duration::from_secs(10);
    };
    let (mut c, mut org) = late_partials("grace_restart", 193, tweak).await;
    close_now(&c, &mut org).await;
    wait_tally_inputs(&c, &org, 3, 0).await;
    let set = frozen_set(&c, &org).await;
    c.restart(tweak).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.http.info(&org.eid()).await.state, ElectionState::Tallying);
    send_late(&c, &set).await;
    finished(&c, &org, 5, Consistency::Consistent).await;
    c.kill().await;
}
