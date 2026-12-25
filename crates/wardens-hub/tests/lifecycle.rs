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
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{Consistency, ExclusionSet};
use wardens_protocol::validator::ValidityError;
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

/// Makes hub.db refuse updates of `column` until the returned connection drops `no_write`, as a
/// full disk would.
fn refuse_writes(c: &Cluster, column: &str) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(c.dir.join("hub.db")).unwrap();
    conn.busy_timeout(T).unwrap();
    conn.execute_batch(&format!(
        "CREATE TRIGGER no_write BEFORE UPDATE OF {column} ON elections
         BEGIN SELECT RAISE(ABORT, 'test: disk is full'); END;"
    ))
    .unwrap();
    conn
}

/// An accepted close whose store fails is tried again from the tick, with no second request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_accepted_close_survives_a_failed_store() {
    let mut c = Cluster::start("life_close_full", 3, |_| {}).await;
    let mut org = Org::new(131, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let batch = batch_of(org.eid(), vec![org.ballot(&vks, 0, &[3])]);
    let _ = c.http.submit_logged(&org.params, &batch).await;
    let conn = refuse_writes(&c, "closing_at");
    let r: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    assert_eq!(r.state, ElectionState::Ready, "accepted, not closed yet");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(c.http.info(&org.eid()).await.state, ElectionState::Ready);
    conn.execute_batch("DROP TRIGGER no_write").unwrap();
    c.http
        .wait_state(&org.eid(), T, |s| s == ElectionState::Finished)
        .await;
    assert_eq!(result(&c, &org).await.result.unwrap().tally, vec![3]);
    c.kill().await;
}

/// A close request the hub cannot store is an error, not an accepted close a restart would forget:
/// the election stays open, and the request sent again closes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_request_that_cannot_be_stored_is_refused() {
    let mut c = Cluster::start("life_close_unstored", 3, |_| {}).await;
    let mut org = Org::new(132, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let close = org.close();
    let conn = refuse_writes(&c, "close_requested_at");
    let (s, e) = c.http.post_err(&routes::close(&org.eid()), &close).await;
    assert_eq!((s, e.code), (500, ErrorCode::Internal));
    conn.execute_batch("DROP TRIGGER no_write").unwrap();
    let batch = batch_of(org.eid(), vec![org.ballot(&vks, 0, &[3])]);
    let _ = c.http.submit_logged(&org.params, &batch).await;
    let r: CloseResponse = c.http.post_ok(&routes::close(&org.eid()), &close).await;
    assert_eq!(r.state, ElectionState::Closing);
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

    // Restart in Closing: TallyStart is re-sent from the stored bytes; the freeze then crashes
    // before it is stored (`AfterFreezeReadys`).
    c.restart(|cfg| {
        cfg.hooks = HubHooks {
            crash_at: Some(HubCrashPoint::AfterFreezeReadys),
        };
    })
    .await;
    await_crash(&c).await;
    for w in &mut c.wardens {
        let pushes = w.drain_pushes();
        let ts: Vec<_> = pushes
            .iter()
            .filter(|m| matches!(m, HubToWarden::TallyStart { .. }))
            .collect();
        assert_eq!(ts.len(), 1);
        assert_eq!(encode(ts[0]).unwrap(), first);
    }

    // Restart in Tallying: TallyStart is re-sent unchanged, the freeze is stored and pushed,
    // and the tally completes.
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
        assert!(
            pushes
                .iter()
                .any(|m| matches!(m, HubToWarden::FreezeRequest { .. }))
        );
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

fn indices(r: &ResultResponse) -> Vec<u8> {
    r.partials.iter().map(|p| p.index).collect()
}

/// Any validity proof passes; the fake wardens check none.
struct AnyProof;

impl ProofCheck for AnyProof {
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
/// messages, ack the freeze and publish per `tallies`. Returns it in `Ready` with the key set.
async fn verified(
    name: &str,
    seed: u64,
    tallies: [Tally; 4],
) -> (Cluster, Org, wardens_protocol::ceremony::VerifiedKeySet) {
    verified_with(name, seed, tallies, |_| {}).await
}

/// Wardens 1 and 2 publish on the freeze; 3 and 4 stay connected and silent.
const LATE_PAIR: [Tally; 4] = [Tally::Partial, Tally::Partial, Tally::Silent, Tally::Silent];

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
            b.tally = t;
        });
    }
    let mut org = Org::new(seed, &ElectionSpec::new(4, 2, 3, 2, 3));
    let vks = c.ready(&mut org).await;
    (c, org, vks)
}

/// The validator and complaint verifier of [`verified`], also after a restart.
fn verified_config(cfg: &mut wardens_hub::HubConfig) {
    cfg.validator = with_policies(AnyProof);
    cfg.complaint_verifier = Arc::new(NoComplaint);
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

/// Wardens 1 and 2 publish at once, 3 and 4 only once they reconnect: the hub waits after the
/// θ-th valid aggregate for the connected members, whose partials cross-check the result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hub_waits_for_the_connected_members_after_the_theta_th_partial() {
    let (mut c, mut org, vks) = verified_with("life_grace_all", 200, LATE_PAIR, |cfg| {
        cfg.timeouts.partial_grace = Duration::from_secs(60);
    })
    .await;
    vote_and_close(&c, &mut org, &vks).await;
    wait_tally_inputs(&c, &org, 2, 0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(c.http.info(&org.eid()).await.state, ElectionState::Tallying);
    let addr = c.addr();
    for w in &mut c.wardens[2..] {
        w.set_behavior(|b| b.tally = Tally::Partial);
        w.reconnect(addr).await;
    }
    let started = std::time::Instant::now();
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    assert_eq!(info.state, ElectionState::Finished);
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "finished on the last answer, not at the bound"
    );
    let r = result(&c, &org).await;
    assert_eq!(indices(&r), vec![1, 2, 3, 4]);
    let res = r.result.as_ref().unwrap();
    assert_eq!(
        (res.tally.clone(), res.consistency),
        (vec![6, 4], Consistency::Consistent)
    );
    #[cfg(feature = "test-hooks")]
    assert_eq!(c.hub.as_ref().unwrap().sums_built(), 1);
    c.kill().await;
}

/// Two members connected and silent: waited for until `partial_grace` after the θ-th valid
/// aggregate, then the result stands on θ partials.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_connected_members_are_waited_for_until_the_bound() {
    let grace = Duration::from_secs(3);
    let (c, mut org, vks) = verified_with("life_grace_bound", 203, LATE_PAIR, |cfg| {
        cfg.timeouts.partial_grace = grace;
    })
    .await;
    vote_and_close(&c, &mut org, &vks).await;
    wait_tally_inputs(&c, &org, 2, 0).await;
    let seen = std::time::Instant::now();
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    assert_eq!(info.state, ElectionState::Finished);
    // The θ-th was stored at most one poll before it was seen.
    assert!(
        seen.elapsed() + Duration::from_secs(1) >= grace,
        "finished before the bound"
    );
    let r = result(&c, &org).await;
    assert_eq!(indices(&r), vec![1, 2]);
    assert_eq!(r.result.unwrap().consistency, Consistency::NoCrossCheck);
    c.kill().await;
}

/// A member that disconnects is waited for only `reconnect_grace` (2 s here), not the whole
/// `partial_grace`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_down_is_not_waited_for() {
    let (mut c, mut org, vks) = verified_with("life_grace_down", 204, LATE_PAIR, |cfg| {
        cfg.timeouts.partial_grace = Duration::from_secs(60);
    })
    .await;
    vote_and_close(&c, &mut org, &vks).await;
    wait_tally_inputs(&c, &org, 2, 0).await;
    for w in &mut c.wardens[2..] {
        w.disconnect();
    }
    let started = std::time::Instant::now();
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    assert_eq!(info.state, ElectionState::Finished);
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "waited the grace"
    );
    let r = result(&c, &org).await;
    assert_eq!(indices(&r), vec![1, 2]);
    assert_eq!(r.result.unwrap().consistency, Consistency::NoCrossCheck);
    c.kill().await;
}

/// A hub restarted during the grace reads the stored θ-th time and keeps waiting: the members
/// that answer after the restart still cross-check the result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_during_the_grace_resumes_the_wait() {
    let grace = |cfg: &mut wardens_hub::HubConfig| {
        verified_config(cfg);
        cfg.timeouts.partial_grace = Duration::from_secs(60);
    };
    let (mut c, mut org, vks) = verified_with("life_grace_restart", 205, LATE_PAIR, grace).await;
    vote_and_close(&c, &mut org, &vks).await;
    wait_tally_inputs(&c, &org, 2, 0).await;
    c.restart(grace).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.http.info(&org.eid()).await.state, ElectionState::Tallying);
    let addr = c.addr();
    for w in &mut c.wardens[2..] {
        w.set_behavior(|b| b.tally = Tally::Partial);
        w.reconnect(addr).await;
    }
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    assert_eq!(info.state, ElectionState::Finished);
    let r = result(&c, &org).await;
    assert_eq!(indices(&r), vec![1, 2, 3, 4]);
    assert_eq!(r.result.unwrap().consistency, Consistency::Consistent);
    c.kill().await;
}

/// Ruling R6: a voter whose shares lie on no polynomial (what a ballot proof rules out; the
/// fake proof does not) makes the waited-for partials disagree: `Failed(Inconsistent)`, no tally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partials_on_no_polynomial_fail_the_election() {
    let (mut c, mut org, vks) =
        verified_with("life_inconsistent", 206, [Tally::Partial; 4], |cfg| {
            cfg.timeouts.partial_grace = Duration::from_secs(60);
        })
        .await;
    // Indices 1 to 3 lie on f(x) = x, which adds 0 to the tally; index 4 is off it.
    let off = org.ballot_of_shares(&vks, 2, &[vec![1, 1], vec![2, 2], vec![3, 3], vec![9, 9]]);
    let mut envs = vec![org.ballot(&vks, 0, &[1, 2]), org.ballot(&vks, 1, &[3, 0])];
    for e in &mut envs {
        e.validity_proof = Some(vec![1]);
    }
    envs.push(off);
    c.http
        .submit_logged(&org.params, &batch_of(org.eid(), envs))
        .await;
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    assert_eq!(info.state, ElectionState::Failed(FailReason::Inconsistent));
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
                reason: FailReason::Inconsistent
            })
        );
    }
    let r = result(&c, &org).await;
    assert!(r.result.is_none(), "no tally published");
    assert_eq!(indices(&r), vec![1, 2, 3, 4], "all partials attached");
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

/// A validly signed partial over another counted set is refused and recorded; the election
/// finishes on two valid ones.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partial_over_another_counted_set_is_refused() {
    let (mut c, mut org, vks) = verified(
        "life_tally_other_set",
        164,
        [
            Tally::OtherSet,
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
    .expect("partial over another set not recorded");
    assert_eq!(recorded[0].0, 1);
    assert!(recorded[0].1.contains("counted set"), "{recorded:?}");
    let addr = c.addr();
    c.wardens[2].set_behavior(|b| b.tally = Tally::Partial);
    c.wardens[2].reconnect(addr).await;
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    assert_eq!(info.state, ElectionState::Finished);
    assert_eq!(indices(&result(&c, &org).await), vec![2, 3]);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn empty_counted_set_finishes_empty() {
    // The certified counted set is empty, so no partial is needed.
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
    let (vs, vr) = verified_empty.await;
    assert_eq!(vs, ElectionState::Finished);
    assert!(vr.partials.is_empty());
    let res = vr.result.unwrap();
    assert_eq!(
        (res.tally, res.consistency),
        (vec![0, 0], Consistency::Consistent)
    );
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
        w.set_behavior(|b| b.ready = false);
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
    // A Ready after the terminal state is refused and not stored.
    let m: ManifestResponse = c.http.get_ok(&routes::manifest(&org.eid())).await;
    let ready = wardens_protocol::complaint::Ready::create(
        &m.manifest,
        1,
        vec![],
        c.wardens[0].sk(),
        &mut rng(171),
    )
    .unwrap();
    let reply = c.wardens[0].send_initiated(WardenToHub::Ready(ready)).await;
    assert!(matches!(
        reply,
        Some(HubToWarden::Error {
            code: ErrorCode::InvalidState,
            ..
        })
    ));
    let (s, _) = c.http.get(&routes::ready(&org.eid(), 1)).await;
    assert_eq!(s, 404);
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
    // Every warden sends an empty Ready and X freezes, then nu - theta + 1 wardens abstain:
    // one partial is below theta.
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
        w.set_behavior(|b| b.ready = false);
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

/// AC2: a batch waits `nack_grace` for a slow member.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_verified_batch_still_waits_nack_grace() {
    let (c, mut org, vks) = verified_with("straggler_verified", 196, [Tally::Partial; 4], |cfg| {
        cfg.timeouts.nack_grace = Duration::from_secs(10);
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

/// SPEC.md "proofs_root": the freeze request binds the root over `(package digest, body_hash)`
/// of the counted set (a superseded ballot is logged, not counted), the acks sign it under
/// `freeze-ack-proofs`, and `GET /freeze` serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn freeze_request_carries_the_proofs_root_of_the_counted_set() {
    use wardens_protocol::proofs::ProofsTree;
    use wardens_protocol::wire::FreezeResponse;
    let (mut c, mut org, vks) = verified("life_proofs_root", 230, [Tally::Partial; 4]).await;
    let start = vks.params.start;
    let mut first = vec![
        org.ballot_at(&vks, 0, &[1, 2], start),
        org.ballot_at(&vks, 1, &[3, 0], start),
    ];
    let mut revote = vec![org.ballot_at(&vks, 0, &[2, 2], start + 1)];
    for e in first.iter_mut().chain(&mut revote) {
        e.validity_proof = Some(vec![1, 2, 3]);
    }
    c.http
        .submit_logged(&org.params, &batch_of(org.eid(), first))
        .await;
    c.http
        .submit_logged(&org.params, &batch_of(org.eid(), revote))
        .await;
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    let info = c.http.wait_state(&org.eid(), T, |s| s.is_terminal()).await;
    assert_eq!(info.state, ElectionState::Finished);
    // The counted set from the log: the first ballot of voter 0 is superseded.
    let mut logged = Vec::new();
    for n in 0..2 {
        let b: BatchResponse = c.http.get_ok(&routes::batch(&org.eid(), n)).await;
        for (e, h) in b.envelopes.iter().zip(&b.body_hashes) {
            logged.push((wardens_protocol::package::pkg_digest(&e.package), *h));
        }
    }
    let counted: Vec<_> = logged[1..].to_vec();
    let root = ProofsTree::new(counted.iter().copied()).root();
    assert_ne!(root, ProofsTree::new(logged.iter().copied()).root());
    for w in &mut c.wardens {
        let Some(HubToWarden::FreezeRequest { request }) = w
            .wait_push(Duration::from_secs(5), |m| {
                matches!(m, HubToWarden::FreezeRequest { .. })
            })
            .await
        else {
            panic!("no freeze request");
        };
        assert_eq!(request.proofs_root, root);
        request.check_proofs_root(&counted).unwrap();
    }
    let f: FreezeResponse = c.http.get_ok(&routes::freeze(&org.eid())).await;
    assert_eq!(f.summary.unwrap().proofs_root, Some(root));
    let cert = f.certificate.expect("certificate");
    assert_eq!(cert.freeze.proofs_root, Some(root));
    cert.verify(&org.params, &trusted(4)).unwrap();
    c.kill().await;
}
