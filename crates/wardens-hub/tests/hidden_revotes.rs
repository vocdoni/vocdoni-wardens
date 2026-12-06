//! Hidden revotes at the hub (README "Hidden revotes"): creation rules (nu >= 3 theta - 2, the
//! dummy list, a dummy prover), the flag-key ceremony, admission with handle openings, clocked
//! epochs with dummy ballots, answers at the boundary, each voter's order kept, the intake cap
//! with carry-over, the secrets deleted at the end, and the acceptance test: a hidden revote
//! leaves nothing a coercer can see.
#![cfg(feature = "test-hooks")]
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use wardens_crypto::{Ciphertext, Digest, Fp};
use wardens_protocol::complaint::{ComplaintError, ComplaintVerifier};
use wardens_protocol::package::{
    BallotEnvelope, HandleOpening, Package, build_package, hold_marker, pkg_digest,
};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally_proof::{TallyEntry, TallyProofError, TallyVerifier};
use wardens_protocol::validator::{BallotValidator, ValidityError};
use wardens_protocol::wire::{
    AdmissionError, ApiError, BatchCommittedResponse, BatchPackagesResponse, CensusResponse,
    CreateElectionResponse, ErrorCode, HubToWarden, LogResponse, PackageStatus, decode, encode,
    routes,
};

struct AnyProof;

impl BallotValidator for AnyProof {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        _: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        Ok(())
    }
}

struct Verifiers;

impl ComplaintVerifier for Verifiers {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &Ciphertext,
        _: &Digest,
        _: &Digest,
        _: &[u8],
    ) -> Result<(), ComplaintError> {
        Ok(())
    }
}

impl TallyVerifier for Verifiers {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &Digest,
        _: &[TallyEntry],
        _: &[Fp],
        _: &[u8],
    ) -> Result<(), TallyProofError> {
        Err(TallyProofError::Invalid("test".into()))
    }
}

fn base(cfg: &mut wardens_hub::HubConfig) {
    cfg.validator = Some(Arc::new(AnyProof));
    cfg.complaint_verifier = Some(Arc::new(Verifiers));
    cfg.tally_verifier = Some(Arc::new(Verifiers));
    cfg.timeouts.ack_timeout = sc(Duration::from_secs(30));
    cfg.timeouts.nack_grace = sc(Duration::from_secs(10));
    cfg.timeouts.ceremony_timeout = sc(cfg.timeouts.ceremony_timeout);
    cfg.timeouts.reconnect_grace = sc(cfg.timeouts.reconnect_grace);
}

async fn cluster(name: &str, tweak: impl FnOnce(&mut wardens_hub::HubConfig)) -> Cluster {
    Cluster::start(name, 4, |cfg| {
        base(cfg);
        tweak(cfg);
    })
    .await
}

fn org(seed: u64, revotes: impl FnOnce(&mut wardens_protocol::params::RevoteParams)) -> Org {
    let mut o = Org::verified(seed, &ElectionSpec::new(4, 2, 3, 1, 12));
    revotes(&mut o.params.revotes);
    o
}

async fn submit(
    c: &Cluster,
    o: &Org,
    envs: &[BallotEnvelope],
) -> Result<BatchCommittedResponse, ApiError> {
    let body = encode(&o.batch(envs.to_vec())).unwrap();
    let (s, b) = c.http.post(&routes::batches(&o.eid()), body).await;
    if s == 200 {
        Ok(decode(&b).unwrap())
    } else {
        Err(decode(&b).unwrap())
    }
}

async fn status(c: &Cluster, o: &Org, e: &BallotEnvelope) -> PackageStatus {
    c.http
        .get_ok(&routes::package(&o.eid(), &pkg_digest(&e.package)))
        .await
}

/// Every committed batch's slots, in log order.
async fn slots(c: &Cluster, o: &Org) -> Vec<Vec<Vec<u8>>> {
    let log: LogResponse = c.http.get_ok(&routes::log(&o.eid())).await;
    let mut out = Vec::new();
    for e in log.entries {
        let b: BatchPackagesResponse = c
            .http
            .get_ok(&routes::batch_packages(&o.eid(), e.batch_no))
            .await;
        out.push(b.packages);
    }
    out
}

fn hub_db(c: &Cluster) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(c.dir.join("hub.db")).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    db
}

fn secret_rows(c: &Cluster, o: &Org) -> i64 {
    wardens_hub::store::secret_rows(&hub_db(c), &o.eid()).unwrap()
}

/// Unix ms of the first epoch boundary at or after `t` (unix ms).
fn boundary_at(o: &Org, t: u64) -> u64 {
    let (start, e) = (
        o.params.start * 1000,
        u64::from(o.params.revotes.epoch_secs) * 1000,
    );
    start + t.saturating_sub(start).div_ceil(e) * e
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creation_needs_the_margin_disjoint_rolls_and_a_dummy_prover() {
    let c = cluster("hr-create", |_| {}).await;
    let create = |o: &mut Org| {
        let body = o.create();
        let http = c.http.clone();
        async move { http.post_err(routes::ELECTIONS, &body).await.1.code }
    };
    // nu = 4 takes theta = 2 (4 >= 3 * 2 - 2), not theta = 3 (B12).
    let mut o = Org::verified(1, &ElectionSpec::new(4, 3, 3, 1, 4));
    assert_eq!(create(&mut o).await, ErrorCode::InvalidParams);
    // A dummy voter id in the census.
    let mut o = org(2, |_| {});
    let dummy = o.dummies[0].voter_id();
    o.census[0] = dummy;
    o.census.sort_unstable();
    o.params.census_root = wardens_protocol::params::census_root(&o.census).unwrap();
    assert_eq!(create(&mut o).await, ErrorCode::CensusMismatch);
    // Dummy material that does not give dummy_root.
    let mut o = org(3, |_| {});
    o.dummies[1].sk[0] ^= 1;
    assert_eq!(create(&mut o).await, ErrorCode::CensusMismatch);
    // No dummies at all.
    let mut o = org(4, |_| {});
    o.dummies.clear();
    assert_eq!(create(&mut o).await, ErrorCode::CensusMismatch);
    // Dummy material outside a verified election.
    let mut o = Org::new(5, &ElectionSpec::new(4, 2, 3, 1, 4));
    o.dummies = Org::verified(5, &ElectionSpec::new(4, 2, 3, 1, 4)).dummies;
    assert_eq!(create(&mut o).await, ErrorCode::InvalidParams);
    // The well-formed election goes through, and its dummy list is public.
    let mut o = org(6, |_| {});
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &o.create()).await;
    let census: CensusResponse = c.http.get_ok(&routes::census(&o.eid())).await;
    let mut ids: Vec<_> = o.dummies.iter().map(|d| d.voter_id()).collect();
    ids.sort_unstable();
    assert_eq!((census.census, census.dummies), (o.census.clone(), ids));
    c.kill().await;

    // A hub without a dummy prover refuses verified elections.
    let c = cluster("hr-create-no-prover", |cfg| cfg.dummy_prover = None).await;
    let mut o = org(7, |_| {});
    let body = o.create();
    assert_eq!(
        c.http.post_err(routes::ELECTIONS, &body).await.1.code,
        ErrorCode::InvalidParams
    );
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_flag_key_ceremony_publishes_every_wardens_signed_tag() {
    let c = cluster("hr-flag-keys", |_| {}).await;
    let mut o = org(10, |r| r.epoch_secs = 3600);
    c.ready(&mut o).await;
    let info = c.http.info(&o.eid()).await;
    assert_eq!(info.flag_keys.len(), 4);
    for (i, ack) in info.flag_keys.iter().enumerate() {
        assert_eq!(usize::from(ack.index), i + 1);
        ack.verify(&o.params, &trusted(4)).unwrap();
    }
    let tags: std::collections::BTreeSet<_> = info.flag_keys.iter().map(|a| a.tag).collect();
    assert_eq!(tags.len(), 4);
    // The hub keeps each Kf_i (and the dummies' secrets) privately until the end.
    let kf: i64 = hub_db(&c)
        .query_row(
            "SELECT COUNT(*) FROM flag_keys WHERE kf IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kf, 4);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warden_that_never_acks_its_flag_key_keeps_the_election_from_ready() {
    let c = cluster("hr-flag-missing", |cfg| {
        cfg.timeouts.ceremony_timeout = sc(Duration::from_secs(20));
    })
    .await;
    c.wardens[2].set_behavior(|b| b.flag_key = false);
    let mut o = org(11, |r| r.epoch_secs = 3600);
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &o.create()).await;
    let (http, eid) = (c.http.clone(), o.eid());
    let three = wait_for(sc(Duration::from_secs(15)), || {
        let http = http.clone();
        async move {
            let info = http.info(&eid).await;
            (info.flag_keys.len() == 3).then_some(info)
        }
    })
    .await
    .expect("the other three acks");
    assert_eq!(
        three.state,
        ElectionState::KeyCeremony,
        "every key is in, one flag ack is not"
    );
    assert!(secret_rows(&c, &o) > 0);
    c.http
        .wait_state(&o.eid(), sc(Duration::from_secs(30)), |s| {
            s == ElectionState::Failed(FailReason::CeremonyTimeout)
        })
        .await;
    // B16: openings, dummy secrets and flag keys go with the election.
    assert_eq!(secret_rows(&c, &o), 0);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_checks_the_handle_opening_and_the_rolls() {
    let c = cluster("hr-admission", |cfg| cfg.hooks.epoch_per_submission = true).await;
    let mut o = org(20, |r| r.epoch_secs = 3600);
    let vks = c.ready(&mut o).await;
    let rejected = |r: Result<BatchCommittedResponse, ApiError>| r.unwrap_err().batch_errors;
    // The opening's rho does not give the package's handle.
    let mut e = o.ballot(&vks, 0, &[1]);
    e.opening.as_mut().unwrap().rho[0] ^= 1;
    assert_eq!(
        rejected(submit(&c, &o, &[e]).await),
        vec![(0, AdmissionError::VoterIdMismatch)]
    );
    // An opening of an id outside the census and the dummy list.
    let stranger = HandleOpening::random([0x5A; 32], &mut o.rng);
    let pkg = build_package(&vks, &stranger.handle(&o.eid()), &[1], &mut o.rng).unwrap();
    let e = BallotEnvelope::verified(pkg, stranger, vec![1]);
    assert_eq!(
        rejected(submit(&c, &o, &[e]).await),
        vec![(0, AdmissionError::NotInCensus)]
    );
    // No opening, or a voter key next to it: a verified envelope never links its voter.
    let mut e = o.ballot(&vks, 1, &[1]);
    e.opening = None;
    assert_eq!(
        rejected(submit(&c, &o, &[e]).await),
        vec![(0, AdmissionError::Malformed)]
    );
    let mut e = o.ballot(&vks, 1, &[1]);
    e.voter_pk = o.voters[1].public_key().as_bytes().to_vec();
    assert_eq!(
        rejected(submit(&c, &o, &[e]).await),
        vec![(0, AdmissionError::Malformed)]
    );
    // A dummy voter's ballot is admitted (dummies are never selected at the close).
    let dummy = HandleOpening::random(o.dummies[0].voter_id(), &mut o.rng);
    let pkg = build_package(&vks, &dummy.handle(&o.eid()), &[0], &mut o.rng).unwrap();
    let d = BallotEnvelope::verified(pkg, dummy, vec![1]);
    let ok = o.ballot(&vks, 2, &[1]);
    let r = submit(&c, &o, &[ok.clone(), d.clone()]).await.unwrap();
    assert!(r.quarantined.is_empty() && r.refused.is_empty());
    assert!(matches!(
        status(&c, &o, &d).await,
        PackageStatus::Logged { .. }
    ));
    // Each logged package's opening is stored privately with it (RM8), dummies' too.
    let db = hub_db(&c);
    let opened = |e: &BallotEnvelope| -> i64 {
        db.query_row(
            "SELECT COUNT(*) FROM openings WHERE pkg_digest = ?1",
            [pkg_digest(&e.package).as_slice()],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!((opened(&ok), opened(&d)), (1, 1));
    // A resubmitted package is a duplicate, answered at the end of its epoch.
    assert_eq!(
        rejected(submit(&c, &o, std::slice::from_ref(&ok)).await),
        vec![(0, AdmissionError::DuplicatePackage)]
    );
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn epochs_end_on_the_clock_with_a_random_number_of_dummies() {
    // B5: an epoch ends whether or not anyone submitted; dummies_min..=dummies_max each.
    let c = cluster("hr-clock", |_| {}).await;
    let mut o = org(30, |r| {
        r.epoch_secs = 2;
        r.dummies_min = 2;
        r.dummies_max = 3;
    });
    let vks = c.ready(&mut o).await;
    tokio::time::sleep(sc(Duration::from_secs(7))).await;
    let idle = slots(&c, &o).await;
    assert!(idle.len() >= 2, "{} idle epochs", idle.len());
    for b in &idle {
        assert!((2..=3).contains(&b.len()), "{} dummies", b.len());
    }
    // A submission is answered at the next boundary, in a batch with that epoch's dummies.
    let e = o.ballot(&vks, 0, &[1]);
    let sent = now_ms();
    let r = submit(&c, &o, std::slice::from_ref(&e)).await.unwrap();
    let answered = now_ms();
    assert!(
        answered >= boundary_at(&o, sent),
        "answered before the boundary"
    );
    let [b] = r.batches.as_slice() else {
        panic!("{:?}", r.batches)
    };
    assert!((3..=4).contains(&b.digests.len()), "{}", b.digests.len());
    assert!(b.digests.contains(&pkg_digest(&e.package)));
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_package_is_unknown_until_its_epoch_ends_and_answers_come_together() {
    let c = cluster("hr-boundary", |_| {}).await;
    let mut o = org(31, |r| r.epoch_secs = 4);
    let vks = c.ready(&mut o).await;
    // Start right after a boundary, so both submissions fall in one epoch.
    let next = boundary_at(&o, now_ms() + 1);
    tokio::time::sleep(Duration::from_millis(next.saturating_sub(now_ms()) + 200)).await;
    let (a, b) = (o.ballot(&vks, 0, &[1]), o.ballot(&vks, 1, &[1]));
    let (c2, o2) = (
        c.http.clone(),
        (o.batch(vec![a.clone()]), o.batch(vec![b.clone()])),
    );
    let path = routes::batches(&o.eid());
    let first = {
        let (http, path, body) = (c2.clone(), path.clone(), encode(&o2.0).unwrap());
        tokio::spawn(async move {
            let r = http.post(&path, body).await;
            (r, now_ms())
        })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Pending in the epoch: nothing about it is served yet.
    assert_eq!(status(&c, &o, &a).await, PackageStatus::Unknown);
    let second = {
        let (http, path, body) = (c2.clone(), path.clone(), encode(&o2.1).unwrap());
        tokio::spawn(async move {
            let r = http.post(&path, body).await;
            (r, now_ms())
        })
    };
    let (((s1, _), t1), ((s2, _), t2)) = (first.await.unwrap(), second.await.unwrap());
    assert_eq!((s1, s2), (200, 200));
    // One answer time for the whole epoch, whatever the arrival time within it.
    assert!(t1.abs_diff(t2) < 1000, "answers {t1} and {t2}");
    for e in [&a, &b] {
        assert!(matches!(
            status(&c, &o, e).await,
            PackageStatus::Logged { .. }
        ));
    }
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voters_packages_keep_their_order_within_an_epoch() {
    let c = cluster("hr-order", |_| {}).await;
    let mut o = org(32, |r| {
        r.epoch_secs = 3;
        r.dummies_max = 4;
    });
    let vks = c.ready(&mut o).await;
    let path = routes::batches(&o.eid());
    for round in 0..4 {
        let next = boundary_at(&o, now_ms() + 1);
        tokio::time::sleep(Duration::from_millis(next.saturating_sub(now_ms()) + 200)).await;
        // Voter 0 votes twice, in two submissions; voters 1-5 vote in between.
        let first = o.ballot(&vks, 0, &[1]);
        let others: Vec<_> = (1..6).map(|v| o.ballot(&vks, v, &[1])).collect();
        let second = o.ballot(&vks, 0, &[0]);
        let mut tasks = Vec::new();
        for envs in [vec![first.clone()], others, vec![second.clone()]] {
            let (http, path, body) = (
                c.http.clone(),
                path.clone(),
                encode(&o.batch(envs)).unwrap(),
            );
            tasks.push(tokio::spawn(async move { http.post(&path, body).await.0 }));
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        for t in tasks {
            assert_eq!(t.await.unwrap(), 200);
        }
        let at = |s: PackageStatus| match s {
            PackageStatus::Logged { batch_no, position } => (batch_no, position),
            other => panic!("{other:?}"),
        };
        let (p1, p2) = (
            at(status(&c, &o, &first).await),
            at(status(&c, &o, &second).await),
        );
        assert!(p1 < p2, "round {round}: {p1:?} after {p2:?}");
    }
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_epoch_takes_at_most_its_intake_and_carries_the_rest() {
    let c = cluster("hr-intake", |_| {}).await;
    let mut o = org(33, |r| {
        r.epoch_secs = 3;
        r.max_epoch_intake = 2;
    });
    let vks = c.ready(&mut o).await;
    let next = boundary_at(&o, now_ms() + 1);
    tokio::time::sleep(Duration::from_millis(next.saturating_sub(now_ms()) + 200)).await;
    let ballots: Vec<_> = (0..3).map(|v| o.ballot(&vks, v, &[1])).collect();
    // One submission larger than the intake is refused whole.
    let too_big = submit(&c, &o, &ballots).await.unwrap_err();
    assert_eq!(too_big.code, ErrorCode::BatchTooLarge);
    let path = routes::batches(&o.eid());
    let mut tasks = Vec::new();
    for e in &ballots {
        let (http, path, body) = (
            c.http.clone(),
            path.clone(),
            encode(&o.batch(vec![e.clone()])).unwrap(),
        );
        tasks.push(tokio::spawn(async move {
            let r = http.post(&path, body).await.0;
            (r, now_ms())
        }));
    }
    let mut times = Vec::new();
    for t in tasks {
        let (s, at) = t.await.unwrap();
        assert_eq!(s, 200);
        times.push(at);
    }
    times.sort_unstable();
    // Two at one boundary, the carried one an epoch later.
    assert!(times[1] - times[0] < 1000, "{times:?}");
    assert!(times[2] - times[1] >= 2000, "{times:?}");
    let batches: std::collections::BTreeSet<u32> = {
        let mut s = std::collections::BTreeSet::new();
        for e in &ballots {
            if let PackageStatus::Logged { batch_no, .. } = status(&c, &o, e).await {
                s.insert(batch_no);
            }
        }
        s
    };
    assert_eq!(batches.len(), 2);
    c.kill().await;
}

/// What a coercer sees of one run: the answer to the coerced package `p`, its status after each
/// epoch, every batch's size, and the answer to `p` sent again.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    answer: (usize, usize, usize),
    statuses: Vec<&'static str>,
    sizes: Vec<usize>,
    resent: Vec<(u32, AdmissionError)>,
    resolved: bool,
    on_time: bool,
}

fn kind(s: &PackageStatus) -> &'static str {
    match s {
        PackageStatus::Unknown => "unknown",
        PackageStatus::Logged { .. } => "logged",
        PackageStatus::Quarantined { .. } => "held",
        PackageStatus::Rejected { .. } => "rejected",
    }
}

/// Voter 0 casts `p` (NACKed by two wardens, so held) under coercion; in the next epoch it
/// votes again (`revote`) or voter 1 votes instead. `p` is re-admitted after the quarantine.
async fn coerced_run(name: &str, revote: bool) -> Seen {
    let mut c = cluster(name, |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(6));
    })
    .await;
    let mut o = org(40, |r| r.epoch_secs = 2);
    let vks = c.ready(&mut o).await;
    let p = o.ballot(&vks, 0, &[1]);
    for w in [&c.wardens[0], &c.wardens[1]] {
        w.set_behavior(|b| b.nack = vec![pkg_digest(&p.package)]);
    }
    let sent = now_ms();
    let r = submit(&c, &o, std::slice::from_ref(&p)).await.unwrap();
    let on_time = now_ms() >= boundary_at(&o, sent)
        && now_ms() - sent < sc(Duration::from_secs(6)).as_millis() as u64;
    let answer = (r.batches.len(), r.quarantined.len(), r.refused.len());
    for w in [&c.wardens[0], &c.wardens[1]] {
        w.set_behavior(|b| b.nack.clear());
    }
    let mut statuses = vec![kind(&status(&c, &o, &p).await)];
    let other = if revote {
        o.ballot(&vks, 0, &[0])
    } else {
        o.ballot(&vks, 1, &[0])
    };
    submit(&c, &o, std::slice::from_ref(&other)).await.unwrap();
    statuses.push(kind(&status(&c, &o, &p).await));
    let t = Instant::now();
    while !matches!(status(&c, &o, &p).await, PackageStatus::Logged { .. }) {
        assert!(
            t.elapsed() < sc(Duration::from_secs(40)),
            "p never re-admitted"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    statuses.push(kind(&status(&c, &o, &p).await));
    let resent = submit(&c, &o, std::slice::from_ref(&p))
        .await
        .unwrap_err()
        .batch_errors;
    let resolved = c.wardens[2]
        .drain_pushes()
        .iter()
        .any(|m| matches!(m, HubToWarden::QuarantineResolved { .. }));
    // Batch sizes up to p's re-admission (the clock keeps adding epochs after it).
    let PackageStatus::Logged { batch_no, .. } = status(&c, &o, &p).await else {
        unreachable!()
    };
    let sizes = slots(&c, &o)
        .await
        .iter()
        .take(batch_no as usize + 1)
        .map(Vec::len)
        .collect();
    c.kill().await;
    Seen {
        answer,
        statuses,
        sizes,
        resent,
        resolved,
        on_time,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hidden_revote_leaves_nothing_a_coercer_can_see() {
    // Acceptance test (r3 stress item 7, RH7): the same run with and without a revote looks
    // the same in answers, statuses, errors, timing and batch sizes. One dummy per epoch, so
    // the batch sizes do not differ by noise either.
    let with = coerced_run("hr-accept-revote", true).await;
    let without = coerced_run("hr-accept-no-revote", false).await;
    assert_eq!(with.answer, (1, 1, 0), "{with:?}");
    assert_eq!(with.statuses, vec!["held", "held", "logged"], "{with:?}");
    assert_eq!(with.resent, vec![(0, AdmissionError::DuplicatePackage)]);
    assert!(with.on_time && !with.resolved, "{with:?}");
    // Idle epochs before a run's first submission depend on wall-clock start-up only.
    let tail = |s: &Seen| s.sizes.iter().rev().take(2).copied().collect::<Vec<_>>();
    assert_eq!(tail(&with), tail(&without));
    let (mut a, mut b) = (with, without);
    a.sizes.clear();
    b.sizes.clear();
    assert_eq!(a, b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hold_markers_keep_the_first_offer_slot_of_a_readmitted_package() {
    // RH1: a held package's slot in its first-offer batch holds its hold marker, so its order
    // is that of its first offer even when re-admitted after the voter's later package.
    let c = cluster("hr-marker", |cfg| {
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(4));
    })
    .await;
    let mut o = org(41, |r| r.epoch_secs = 2);
    let vks = c.ready(&mut o).await;
    let (p1, p2) = (o.ballot(&vks, 0, &[1]), o.ballot(&vks, 0, &[0]));
    for w in [&c.wardens[0], &c.wardens[1]] {
        w.set_behavior(|b| b.nack = vec![pkg_digest(&p1.package)]);
    }
    let r = submit(&c, &o, std::slice::from_ref(&p1)).await.unwrap();
    assert_eq!(r.quarantined, vec![pkg_digest(&p1.package)]);
    for w in [&c.wardens[0], &c.wardens[1]] {
        w.set_behavior(|b| b.nack.clear());
    }
    submit(&c, &o, std::slice::from_ref(&p2)).await.unwrap();
    let t = Instant::now();
    while !matches!(status(&c, &o, &p1).await, PackageStatus::Logged { .. }) {
        assert!(
            t.elapsed() < sc(Duration::from_secs(30)),
            "never re-admitted"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let all = slots(&c, &o).await;
    let flat = all.iter().enumerate().flat_map(|(n, b)| {
        b.iter()
            .enumerate()
            .map(move |(i, p)| (n as u32, i as u32, p.as_slice()))
    });
    let ord = wardens_protocol::tally::first_offer_positions(flat);
    let (d1, d2) = (pkg_digest(&p1.package), pkg_digest(&p2.package));
    assert!(ord[&d1] < ord[&d2], "{:?} {:?}", ord[&d1], ord[&d2]);
    // The re-admitted package itself comes after the voter's later one in the log.
    let pos = |d: &Digest| {
        all.iter()
            .enumerate()
            .find_map(|(n, b)| b.iter().position(|p| pkg_digest(p) == *d).map(|i| (n, i)))
            .unwrap()
    };
    assert!(pos(&d1) > pos(&d2));
    let m = hold_marker(&d1);
    assert!(all.iter().flatten().any(|p| *p == m));
    c.kill().await;
}
