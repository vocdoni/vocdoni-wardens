//! Digest-only custody at scale (SPEC.md "Custody", "Body route", "Retention"): 1,024-ballot
//! batches, the catch-up of a stopped warden, the proof purge, seat isolation under load, a body
//! file damaged on the hub's disk and an election finished under protocol 12.
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use wardens_ballot::testing::DigestBoundProof;
use wardens_hub::bodies::FileBodies;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{AdmissionError, FETCH_TOKEN_HEADER, hex32, parse_hex32, routes};
use wardens_protocol::{Digest, ElectionId};
use wardens_sdk::{Fate, RetryPolicy};

use crate::harness::*;
use crate::verified::{stored_packages, timeouts};

/// Ballots of one large batch.
const BIG: u32 = 1024;

/// `n` wardens whose hub offers 1,024 ready rows as one batch: a smaller run waits for more
/// until its oldest row is a minute old (an offer at the close does not wait).
fn big_cluster(n: usize) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(n, timeouts(Duration::from_secs(60)));
    cfg.max_batch = BIG;
    cfg.batch_linger = sc(Duration::from_secs(60));
    cfg
}

/// Voters `0..n`, each voting `n % 2`.
fn votes(range: std::ops::Range<u32>) -> Vec<Vote> {
    range.map(|n| (n, vec![u64::from(n % 2)])).collect()
}

/// The batch number every fate of `fates` was logged in.
fn batch_of(fates: &[Fate]) -> BTreeSet<u32> {
    (fates.iter())
        .map(|f| match f {
            Fate::Logged { batch_no, .. } => *batch_no,
            f => panic!("not logged: {f:?}"),
        })
        .collect()
}

/// The address of `env`'s body at the hub: its public form with its proof.
fn body_address(e: &Election, env: &BallotEnvelope) -> Digest {
    let mut public = env.clone();
    public.package = wardens_protocol::package::public_form(&e.params, &env.package).unwrap();
    wardens_protocol::body::body_hash(&wardens_protocol::body::body_bytes(&public).unwrap())
}

/// AC9, first half: a warden stopped while a batch of 1,024 ballots is logged catches it up when
/// back and acks the next batch, which needs its ack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warden_stopped_for_a_1024_batch_catches_up_and_acks_the_next() {
    let mut c = Cluster::start("b-catch-up-1024", big_cluster(4)).await;
    let voters: Vec<u32> = (0..=BIG).collect();
    let e = c.create(c.spec(&[1, 2, 3, 4], 2, 3, 1, 900), &voters).await;
    c.kill_warden(4).await;
    c.wait_until_disconnected(&[4]).await;
    let first = votes(0..BIG);
    let r = c.submit(&e, build_ballots(&e.keys, &first).await).await;
    assert_eq!(batch_of(&r.fates), BTreeSet::from([0]), "one batch");
    assert_eq!(
        c.client().batch(&e.id, 0).await.unwrap().envelopes.len(),
        1024
    );

    c.restart_warden(4).await;
    c.wait_connected(&[4], CONNECT_TIMEOUT).await;
    wait_until(
        "warden 4 caught up",
        sc(Duration::from_secs(180)),
        || async { (stored_packages(&c, 4) == i64::from(BIG)).then_some(()) },
    )
    .await;
    // Without warden 1, the next batch needs warden 4's ack (q = 3).
    c.kill_warden(1).await;
    c.wait_until_disconnected(&[1]).await;
    let next = votes(BIG..BIG + 1);
    let ballots = build_ballots(&e.keys, &next).await;
    let digest = wardens_sdk::receipt(&e.params, &ballots[0]).unwrap();
    let once = RetryPolicy {
        attempts: 1,
        backoff: Duration::ZERO,
    };
    c.sequencer().enqueue(&e.keys, ballots, once).await.unwrap();
    // The close offers the queue at once, without the linger.
    c.close(&e).await;
    let fate = c
        .sequencer()
        .wait_logged(&e.params, &[digest], sc(Duration::from_secs(120)))
        .await
        .unwrap();
    let Fate::Logged {
        batch_no,
        certificate,
        ..
    } = &fate[0]
    else {
        panic!("{fate:?}");
    };
    assert_eq!(*batch_no, 1);
    assert!(
        certificate.acks.iter().any(|a| a.index == 4),
        "warden 4 acked the next batch"
    );
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(120))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let all = [first, next].concat();
    assert_eq!(r.result.unwrap().tally, expected_tally(1, &all, &[]));
    c.shutdown().await;
}

/// AC9, SDK half: the verifier with ballot proofs passes on an election whose batch holds 1,024
/// ballots.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sdk_verifier_with_proofs_passes_on_a_1024_ballot_batch() {
    let c = Cluster::start("b-verify-1024", big_cluster(3)).await;
    let voters: Vec<u32> = (0..BIG).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 3, 1, 900), &voters).await;
    let all = votes(0..BIG);
    let r = c.submit(&e, build_ballots(&e.keys, &all).await).await;
    assert_eq!(batch_of(&r.fates), BTreeSet::from([0]));
    assert_eq!(r.certificate.k, BIG);
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(120))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let out = c.assert_verified(&e, &expected_tally(1, &all, &[])).await;
    assert!(out.bodies_bound_by_freeze);
    c.shutdown().await;
}

/// AC11: after the proof purge of an election with re-votes and one exclusion, the SDK verifier
/// with proofs passes, the excluded package's complaint is still served and checked, and the
/// hub's disk holds the proof of no package outside the counted set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_the_purge_the_verifier_passes_the_excluded_complaint_verifies_and_no_uncounted_proof_remains()
 {
    // Wardens 1-5 ack without opening, so the bad package is logged; wardens 1 and 2 prove
    // their complaint and the freeze excludes it.
    let mut cfg = crate::verified::verified_cluster(5, Duration::from_secs(20));
    cfg.node_hooks = (0..5)
        .map(|_| wardens_node::hooks::NodeHooks {
            skip_custody_open: true,
            ..Default::default()
        })
        .collect();
    let c = Cluster::start("b-purge", cfg).await;
    let e = crate::verified::verified_election(&c, &[1, 2, 3, 4, 5], 3, 4).await;
    let first = votes(0..10);
    c.submit(&e, build_ballots(&e.keys, &first).await).await;
    // Re-votes of voters 0-3, cast later, and voter 10's package that wardens 1 and 2 cannot open.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let again: Vec<Vote> = (0..4).map(|n| (n, vec![1 - u64::from(n % 2)])).collect();
    let mut ballots = build_ballots(&e.keys, &again).await;
    let bad = build_corrupt_ballot(&e.keys, 10, vec![1], vec![1, 2]).await;
    let excluded = digest_of(&bad.package);
    ballots.push(bad);
    c.submit(&e, ballots).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    c.wait_hub_purged(&e.id).await;

    let all = [first, again].concat();
    let out = c.assert_verified(&e, &expected_tally(1, &all, &[])).await;
    assert_eq!(out.excluded, 1);
    let ex = c.client().exclusions(&e.id).await.unwrap();
    assert_eq!(ex.set.unwrap().excluded, vec![excluded]);
    for index in [1, 2] {
        assert!(
            c.client().complaint(&e.id, index, &excluded).await.is_ok(),
            "warden {index}'s complaint is served after the purge"
        );
    }

    // Every proof on disk is a counted package's: 10 bodies, the rest envelopes only.
    let hub_db = rusqlite::Connection::open(c.hub_db_path()).unwrap();
    hub_db.busy_timeout(Duration::from_secs(10)).unwrap();
    let counted: BTreeSet<Digest> = wardens_hub::store::counted_bodies(&hub_db, &e.id)
        .unwrap()
        .into_iter()
        .map(|(_, h)| h)
        .collect();
    assert_eq!(counted.len(), 10);
    let files = FileBodies::open(&c.hub_db_path())
        .files(Some(&e.id))
        .unwrap();
    let whole: BTreeSet<Digest> = (files.iter())
        .filter(|f| !f.env)
        .map(|f| f.hash.expect("a body file named by its address"))
        .collect();
    assert_eq!(whole, counted, "only counted packages keep their proofs");
    let envs = files.iter().filter(|f| f.env).count();
    assert_eq!(
        envs, 5,
        "four first votes and the excluded package keep their envelopes"
    );
    c.shutdown().await;
}

/// Reads bodies of `eid` in a loop until `stop`, with warden `token` if given.
fn read_loop(
    hub: std::net::SocketAddr,
    eid: ElectionId,
    hashes: Arc<Vec<Digest>>,
    token: Option<[u8; 32]>,
    stop: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<(u64, u64)> {
    tokio::spawn(async move {
        let client = reqwest::Client::new();
        let (mut ok, mut busy) = (0u64, 0u64);
        let mut k = 0usize;
        while !stop.load(Ordering::Relaxed) {
            let h = hashes[k % hashes.len()];
            k += 1;
            let mut req = client.get(format!("http://{hub}{}", routes::body(&eid, &h)));
            if let Some(t) = token {
                req = req.header(FETCH_TOKEN_HEADER, hex32(&t));
            }
            match req.send().await {
                Ok(r) if r.status().as_u16() == 200 => {
                    let _ = r.bytes().await;
                    ok += 1;
                }
                Ok(_) => busy += 1,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
        (ok, busy)
    })
}

/// Submits `ballots` and returns how long until every one was logged, in one batch.
async fn round(c: &Cluster, e: &Election, ballots: Vec<BallotEnvelope>) -> (Duration, u32) {
    let t = Instant::now();
    let r = c.submit(e, ballots).await;
    let took = t.elapsed();
    let batches = batch_of(&r.fates);
    assert_eq!(batches.len(), 1, "{batches:?}");
    (took, *batches.first().unwrap())
}

/// AC15, second half: with the public seats saturated and one member's token holding its 16
/// seats, a custody round of 1,024 fresh ballots completes within 1.5 times the round measured
/// in the same test without the load.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_public_seats_saturated_and_a_token_holding_16_a_1024_round_completes_in_time() {
    let mut cfg = big_cluster(3);
    cfg.tweak_hub = Some(|h| h.body_reads = 2);
    let c = Cluster::start("b-seats-1024", cfg).await;
    let voters: Vec<u32> = (0..2 * BIG).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 900), &voters).await;
    let quiet = build_ballots(&e.keys, &votes(0..BIG)).await;
    let loaded = build_ballots(&e.keys, &votes(BIG..2 * BIG)).await;
    let (base, n) = round(&c, &e, quiet).await;
    let hashes = Arc::new(c.client().batch(&e.id, n).await.unwrap().body_hashes);

    let stop = Arc::new(AtomicBool::new(false));
    let leaked = c.warden_fetch_token(1);
    let mut load = Vec::new();
    for _ in 0..8 {
        load.push(read_loop(
            c.hub_addr(),
            e.id,
            hashes.clone(),
            None,
            stop.clone(),
        ));
    }
    for _ in 0..24 {
        let t = Some(leaked);
        load.push(read_loop(
            c.hub_addr(),
            e.id,
            hashes.clone(),
            t,
            stop.clone(),
        ));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (under_load, _) = round(&c, &e, loaded).await;
    stop.store(true, Ordering::Relaxed);
    let (mut ok, mut busy) = (0, 0);
    for l in load {
        let (o, b) = l.await.unwrap();
        ok += o;
        busy += b;
    }
    eprintln!("round {base:?} quiet, {under_load:?} loaded; load reads {ok} served, {busy} busy");
    assert!(busy > 0, "the load was refused seats: it saturated them");
    assert!(
        under_load.as_secs_f64() <= 1.5 * base.as_secs_f64(),
        "{under_load:?} under load, {base:?} without"
    );
    c.shutdown().await;
}

/// AC16 with real files: a queued body overwritten on the hub's disk before any warden read it
/// is refused `CustodyRefused` by the hub's own check, and the other rows are logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_overwritten_queued_body_file_is_custody_refused_within_three_offers() {
    let mut cfg = crate::verified::verified_cluster(3, Duration::from_secs(20));
    cfg.tweak_hub = Some(|h| h.ready_wait = Duration::from_millis(300));
    let mut c = Cluster::start("b-overwritten", cfg).await;
    let e = crate::verified::verified_election(&c, &[1, 2, 3], 2, 2).await;
    for i in 1..=3 {
        c.kill_warden(i).await;
    }
    c.wait_until_disconnected(&[1, 2, 3]).await;
    let ballots = build_ballots(&e.keys, &votes(0..3)).await;
    let digests: Vec<Digest> = (ballots.iter())
        .map(|b| wardens_sdk::receipt(&e.params, b).unwrap())
        .collect();
    let once = RetryPolicy {
        attempts: 1,
        backoff: Duration::ZERO,
    };
    c.sequencer()
        .enqueue(&e.keys, ballots.clone(), once)
        .await
        .unwrap();
    let file = FileBodies::open(&c.hub_db_path()).address(&e.id, &body_address(&e, &ballots[1]));
    let mut bytes = std::fs::read(&file).expect("the queued body's file");
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, &bytes).unwrap();
    let corrupt = wardens_hub::store::BODY_CORRUPT.load(Ordering::SeqCst);
    for i in 1..=3 {
        c.restart_warden(i).await;
    }
    let fates = c
        .sequencer()
        .wait_logged(&e.params, &digests, sc(Duration::from_secs(120)))
        .await
        .unwrap();
    assert_eq!(fates[1], Fate::Refused(AdmissionError::CustodyRefused));
    for k in [0, 2] {
        assert!(matches!(fates[k], Fate::Logged { .. }), "{:?}", fates[k]);
    }
    assert!(wardens_hub::store::BODY_CORRUPT.load(Ordering::SeqCst) > corrupt);
    c.shutdown().await;
}

/// Accepts every complaint: the fixture's wardens drew their KEM seeds at random and kept none,
/// and its hub checked the one complaint when it was recorded.
struct RecordedComplaints;

impl wardens_protocol::complaint::ComplaintVerifier for RecordedComplaints {
    fn verify(
        &self,
        _: &wardens_protocol::params::ElectionParams,
        _: u8,
        _: &[u8],
        _: &wardens_crypto::Ciphertext,
        _: &Digest,
        _: &wardens_protocol::complaint::ComplaintClaim,
        _: &[u8],
    ) -> Result<(), wardens_protocol::complaint::ComplaintError> {
        Ok(())
    }
}

/// AC17: a hub of the previous release (schema 22, H1's fixture: a verified election finished
/// under protocol 12 with a re-vote and one exclusion) migrates at start, and the SDK verifier
/// with ballot proofs passes on that election through the legacy path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_protocol_12_election_passes_the_sdk_verifier_after_the_migration() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wardens-hub/tests/fixtures");
    let side: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fixtures.join("hub-v22.json")).unwrap())
            .unwrap();
    let eid = parse_hex32(side["election_id"].as_str().unwrap()).unwrap();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("e2e")
        .join("b-p12");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(fixtures.join("hub-v22.db"), dir.join("hub.db")).unwrap();

    // The registry the fixture's hub kept; its keys are the sidecar's trusted list.
    let (pks, names): (Vec<wardens_crypto::WardenPublicKey>, Vec<String>) = {
        let db = rusqlite::Connection::open(dir.join("hub.db")).unwrap();
        let mut stmt = db
            .prepare("SELECT slh_pk, display_name FROM wardens ORDER BY rowid")
            .unwrap();
        stmt.query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?))
        })
        .unwrap()
        .map(|r| {
            let (pk, name) = r.unwrap();
            (
                wardens_crypto::WardenPublicKey::from_bytes(&pk).unwrap(),
                name,
            )
        })
        .unzip()
    };
    let listed: BTreeSet<String> = (side["trusted_wardens"].as_array().unwrap().iter())
        .map(|w| w.as_str().unwrap().split(' ').next().unwrap().to_string())
        .collect();
    let held: BTreeSet<String> = pks.iter().map(|pk| hex32(pk.as_bytes())).collect();
    assert_eq!(held, listed);
    let trusted = wardens_protocol::params::TrustedWardens::from_public_keys(pks.clone()).unwrap();
    let registry = (pks.into_iter().zip(names))
        .map(|(slh_pk, display_name)| wardens_hub::RegisteredWarden {
            slh_pk,
            display_name,
        })
        .collect();
    let config = wardens_hub::HubConfig::with_defaults(
        "127.0.0.1:0".parse().unwrap(),
        dir.clone(),
        registry,
        Arc::new(DigestBoundProof::new()),
        Arc::new(RecordedComplaints),
    );
    let hub = wardens_hub::run(config)
        .await
        .expect("the hub migrates and starts");
    let client =
        wardens_sdk::HubClient::new(&format!("http://{}", hub.addr), sc(Duration::from_secs(60)))
            .unwrap();
    let policy = client
        .policy(&eid)
        .await
        .unwrap()
        .expect("the stored policy");
    let policy = wardens_ballot::params::StarkElectionParams::decode(&policy).unwrap();
    let auditor = DigestBoundProof::auditing();
    wardens_ballot::validator::PolicyValidator::register(&auditor, &policy).unwrap();
    let out = wardens_sdk::verify_verified_election(
        &client,
        &eid,
        &trusted,
        &RecordedComplaints,
        Some(&auditor),
    )
    .await
    .expect("the migrated election verifies");
    assert_eq!(out.state, ElectionState::Finished);
    assert!(
        !out.bodies_bound_by_freeze,
        "a protocol 12 freeze: the legacy path"
    );
    assert_eq!(out.excluded, 1);
    let tally: Vec<u64> = (side["tally"].as_array().unwrap().iter())
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert_eq!(out.tally, tally);
    hub.shutdown().await;
}

/// A pipe to `hub` that renames each request's `range` header to `x-ign`, so the hub serves
/// every body whole, as a mirror that drops `Range` does; its address.
async fn range_dropping_proxy(hub: std::net::SocketAddr) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(upstream) = tokio::net::TcpStream::connect(hub).await else {
                    return;
                };
                let (mut cr, mut cw) = client.into_split();
                let (mut ur, mut uw) = upstream.into_split();
                tokio::spawn(async move { tokio::io::copy(&mut ur, &mut cw).await });
                // The audit sends only GETs, so each request is a head up to its blank line.
                let (mut buf, mut chunk) = (Vec::new(), [0u8; 16 * 1024]);
                while let Ok(n) = cr.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head: Vec<u8> = buf.drain(..end + 4).collect();
                        let head = String::from_utf8_lossy(&head);
                        let head: String = (head.split_inclusive("\r\n"))
                            .map(|l| match l.get(..6) {
                                Some(h) if h.eq_ignore_ascii_case("range:") => {
                                    format!("x-ign:{}", &l[6..])
                                }
                                _ => l.to_string(),
                            })
                            .collect();
                        if uw.write_all(head.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    addr
}

/// SDK-9 against the hub: an audit with every proof reads each counted body's proof past the
/// envelope its batch served (`Range`), and gives the same verdict as one through a pipe that
/// drops `Range`, which reads every body whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_audit_with_proofs_reads_only_the_proofs_from_the_hub() {
    let mut cfg = ClusterConfig::new(5, timeouts(Duration::from_secs(60)));
    cfg.max_batch = 8;
    let c = Cluster::start("b-range-audit", cfg).await;
    const N: u32 = 64;
    let voters: Vec<u32> = (0..N).collect();
    let e = c
        .create(c.spec(&[1, 2, 3, 4, 5], 3, 4, 1, 900), &voters)
        .await;
    let all = votes(0..N);
    let ballots = build_ballots(&e.keys, &all).await;
    let mut bare = ballots[0].clone();
    bare.package = wardens_protocol::package::public_form(&e.params, &bare.package).unwrap();
    bare.validity_proof = None;
    let envelope = wardens_protocol::body::body_bytes(&bare).unwrap().len();
    let mut logged = BTreeSet::new();
    for chunk in ballots.chunks(8) {
        logged.extend(batch_of(&c.submit(&e, chunk.to_vec()).await.fates));
    }
    let batches = logged.len();
    assert!(batches >= 8, "{batches}");
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(120))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");

    let auditor = DigestBoundProof::new();
    wardens_ballot::validator::PolicyValidator::register(&auditor, &e.policy).unwrap();
    let audit = |url: String| {
        let (c, e, auditor) = (&c, &e, &auditor);
        async move {
            let client = wardens_sdk::HubClient::new(&url, Duration::from_secs(30)).unwrap();
            let out = wardens_sdk::verify_verified_election(
                &client,
                &e.id,
                &c.trusted(),
                c.complaint_verifier().as_ref(),
                Some(auditor),
            )
            .await
            .expect("the audit passes");
            (out.tally, client.bytes_received())
        }
    };
    let proxy = range_dropping_proxy(c.hub_addr()).await;
    let (whole_tally, whole) = audit(format!("http://{proxy}")).await;
    let (ranged_tally, ranged) = audit(c.hub_url()).await;
    let expected = expected_tally(1, &all, &[]);
    assert_eq!((&whole_tally, &ranged_tally), (&expected, &expected));
    println!(
        "audit with proofs, nu 5, {N} ballots in {batches} batches, envelope {envelope} B: \
         {whole} B with bodies whole, {ranged} B with Range"
    );
    // Only the first batch's other 7 bodies, added while the first ranged read probes the hub,
    // still travel whole.
    let saved = whole - ranged;
    assert!(
        saved >= u64::from(N - 7) * envelope as u64,
        "{whole} -> {ranged}, envelope {envelope}"
    );
    c.shutdown().await;
}
