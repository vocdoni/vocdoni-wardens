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
    BallotEnvelope, HandleOpening, Package, build_package, pkg_digest,
};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally_proof::{TallyProofError, TallyVerifier};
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
        _: &wardens_protocol::tally_proof::TallyStatement<'_>,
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

    // L7: a hub whose close waits a day refuses a budget that covers only the margin.
    let c = cluster("hr-create-long-close", |cfg| {
        cfg.timeouts.tally_deadline = Duration::from_secs(24 * 3600)
    })
    .await;
    let mut o = org(8, |_| {});
    assert!(o.params.entry_capacity_needed() <= 1 << 16);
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
    // The hub keeps each Kf_i (and the dummies' secrets) privately until the end, sealed (R4).
    let kf: i64 = hub_db(&c)
        .query_row("SELECT COUNT(kf_sealed) FROM flag_keys", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kf, 4);
    // RC1: Ready needs every warden's zero package, each checked and served.
    for d in 1..=4u8 {
        let zero: wardens_protocol::wire::ZeroPackageResponse =
            c.http.get_ok(&routes::zero_package(&o.eid(), d)).await;
        assert_eq!(zero.package.dealer, d);
    }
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

/// R1: the intake sequence number sealed in a logged package's opening record.
fn intake_seq(c: &Cluster, o: &Org, e: &BallotEnvelope) -> u64 {
    let eid = o.eid();
    let key = wardens_hub::secrets::KeyStore::open(&c.dir)
        .unwrap()
        .load(&eid)
        .unwrap()
        .expect("election key");
    let d = pkg_digest(&e.package);
    let sealed = wardens_hub::store::opening(&hub_db(c), &eid, &d)
        .unwrap()
        .unwrap();
    wardens_hub::secrets::unseal_opening(&key, &eid, &d, &sealed)
        .unwrap()
        .1
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voters_packages_are_arranged_like_anyones_and_keep_their_intake_order() {
    // R1: an epoch's order is uniformly random, whoever sent what; a voter's order is the hub's
    // private intake sequence, which follows arrival whatever the log order.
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
        assert!(
            intake_seq(&c, &o, &first) < intake_seq(&c, &o, &second),
            "round {round}"
        );
    }
    c.kill().await;
}

/// Proves its first `skip` honestly (the check before Ready), then fails `fail` proofs, then
/// proves `bad` dummy ballots for an id outside both rolls (admission refuses them), then
/// proves honestly.
struct Flaky {
    calls: std::sync::atomic::AtomicUsize,
    skip: usize,
    fail: usize,
    bad: usize,
}

impl wardens_hub::dummy::DummyProver for Flaky {
    fn prove(
        &self,
        keys: &wardens_protocol::ceremony::VerifiedKeySet,
        voter_id: &wardens_protocol::VoterId,
        material: &wardens_protocol::wire::DummyMaterial,
    ) -> Result<BallotEnvelope, String> {
        let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let Some(n) = n.checked_sub(self.skip) else {
            return dummy_prover().prove(keys, voter_id, material);
        };
        if n < self.fail {
            return Err("prover down".into());
        }
        let id = if n < self.fail + self.bad {
            [0x5A; 32]
        } else {
            *voter_id
        };
        wardens_hub::dummy::ZeroVoteDummies::new(|_, _| vec![1]).prove(keys, &id, material)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_epoch_waits_for_every_drawn_dummy() {
    // R3: two or three dummies per epoch. The prover fails three times (a draw half-fails),
    // then two of its ballots fail admission; the epoch holds, the submission waits, and it is
    // offered only with every drawn dummy.
    let mut o = org(34, |r| {
        r.epoch_secs = 2;
        r.dummies_min = 2;
        r.dummies_max = 3;
    });
    let skip = o.dummies.len();
    let flaky = Arc::new(Flaky {
        calls: Default::default(),
        skip,
        fail: 3,
        bad: 2,
    });
    let p = flaky.clone();
    let c = cluster("hr-dummies-held", move |cfg| cfg.dummy_prover = Some(p)).await;
    let vks = c.ready(&mut o).await;
    let e = o.ballot(&vks, 0, &[1]);
    let r = submit(&c, &o, std::slice::from_ref(&e)).await.unwrap();
    let [b] = r.batches.as_slice() else {
        panic!("{:?}", r.batches)
    };
    assert!(
        (3..=4).contains(&b.digests.len()),
        "the package and every dummy"
    );
    assert!(flaky.calls.load(std::sync::atomic::Ordering::SeqCst) >= skip + 7);
    // Nothing was logged while the dummies were short.
    let log = slots(&c, &o).await;
    assert!(log.iter().all(|b| (2..=4).contains(&b.len())), "{log:?}");
    c.kill().await;
}

/// Refuses one dummy identity, as a prover does for a material that gives no valid ballot.
struct RefuseOne(wardens_protocol::VoterId);

impl wardens_hub::dummy::DummyProver for RefuseOne {
    fn prove(
        &self,
        keys: &wardens_protocol::ceremony::VerifiedKeySet,
        voter_id: &wardens_protocol::VoterId,
        material: &wardens_protocol::wire::DummyMaterial,
    ) -> Result<BallotEnvelope, String> {
        if *voter_id == self.0 {
            return Err("no valid ballot for this dummy".into());
        }
        dummy_prover().prove(keys, voter_id, material)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dummy_that_cannot_vote_fails_the_election_before_ready() {
    // Every dummy identity proves one admissible ballot after the key ceremony; one that cannot
    // fails the election there, before any epoch could be held for it.
    let mut o = org(36, |r| r.epoch_secs = 3600);
    let bad = o.dummies[1].voter_id();
    let c = cluster("hr-dummy-unprovable", move |cfg| {
        cfg.dummy_prover = Some(Arc::new(RefuseOne(bad)))
    })
    .await;
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &o.create()).await;
    c.http
        .wait_state(&o.eid(), sc(Duration::from_secs(30)), |s| s.is_terminal())
        .await;
    assert_eq!(
        c.http.info(&o.eid()).await.state,
        ElectionState::Failed(FailReason::DummiesUnprovable)
    );
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_dummy_prover_or_its_secrets_epochs_hold() {
    // R3: a hub restarted without a dummy prover, or whose sealed dummy secrets do not open,
    // offers nothing: a submission waits until both are back.
    let mut c = cluster("hr-dummies-missing", |_| {}).await;
    let mut o = org(35, |r| r.epoch_secs = 2);
    let vks = c.ready(&mut o).await;
    c.restart(|cfg| {
        base(cfg);
        cfg.dummy_prover = None;
    })
    .await;
    let waits = |c: &Cluster, o: &Org, e: &BallotEnvelope| {
        let (http, body) = (c.http.clone(), encode(&o.batch(vec![e.clone()])).unwrap());
        let path = routes::batches(&o.eid());
        tokio::spawn(async move { http.post(&path, body).await.0 })
    };
    let e1 = o.ballot(&vks, 0, &[1]);
    let t = waits(&c, &o, &e1);
    tokio::time::sleep(sc(Duration::from_secs(5))).await;
    assert!(!t.is_finished(), "answered without dummies");
    assert_eq!(status(&c, &o, &e1).await, PackageStatus::Unknown);
    // The prover is back, the secrets are not (spoiled while no prover could read them): still
    // held.
    let db = hub_db(&c);
    let saved: Vec<(Vec<u8>, Vec<u8>)> = db
        .prepare("SELECT voter_id, sealed FROM dummies")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    db.execute("UPDATE dummies SET sealed = x'00'", []).unwrap();
    c.restart(base).await;
    let e2 = o.ballot(&vks, 1, &[1]);
    let t = waits(&c, &o, &e2);
    tokio::time::sleep(sc(Duration::from_secs(5))).await;
    assert!(
        !t.is_finished(),
        "answered with dummy secrets that do not open"
    );
    for (v, sealed) in &saved {
        db.execute(
            "UPDATE dummies SET sealed = ?2 WHERE voter_id = ?1",
            rusqlite::params![v, sealed],
        )
        .unwrap();
    }
    assert_eq!(t.await.unwrap(), 200);
    assert!(matches!(
        status(&c, &o, &e2).await,
        PackageStatus::Logged { .. }
    ));
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_entry_budget_counts_dummies_and_stops_at_the_cap() {
    // R6 at the bound: a cap of 4 entries, one or two dummies per epoch. Once the drawn dummies
    // and a submission no longer fit, submissions are refused and the log never passes the cap.
    let c = cluster("hr-budget", |cfg| {
        cfg.hooks.epoch_per_submission = true;
        cfg.hooks.entry_cap = Some(4);
    })
    .await;
    let mut o = org(36, |r| r.epoch_secs = 3600);
    let vks = c.ready(&mut o).await;
    let first = o.ballot(&vks, 0, &[1]);
    submit(&c, &o, std::slice::from_ref(&first)).await.unwrap();
    let mut refused = None;
    for v in 1..4 {
        let e = o.ballot(&vks, v, &[1]);
        if let Err(r) = submit(&c, &o, std::slice::from_ref(&e)).await {
            refused = Some(r);
            break;
        }
    }
    let r = refused.expect("the cap refuses a submission");
    assert_eq!(r.batch_errors, vec![(0, AdmissionError::DuplicatePackage)]);
    // Every later submission is refused; an epoch whose drawn dummies still fit offers them,
    // and once the cap is full nothing more is logged.
    let logged = |log: &[Vec<Vec<u8>>]| log.iter().map(Vec::len).sum::<usize>();
    let mut before = logged(&slots(&c, &o).await);
    assert!(before <= 4, "{before}");
    for v in 5..9 {
        let e = o.ballot(&vks, v, &[1]);
        assert!(submit(&c, &o, std::slice::from_ref(&e)).await.is_err());
        let now = logged(&slots(&c, &o).await);
        assert!(now <= 4, "{now} over the cap");
        if before == 4 {
            assert_eq!(now, 4, "nothing offered at the full cap");
        }
        before = now;
    }
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_the_cap_an_epoch_offers_nothing_not_even_readmissions() {
    // RA3 at the cap (unreachable under the params rule, so forced by a hook): a held package
    // due again is not offered without the epoch's dummies; it stays held.
    let c = cluster("hr-cap-readmit", |cfg| {
        cfg.hooks.entry_cap = Some(3);
        cfg.hooks.epoch_seed = Some(9);
        cfg.timeouts.quarantine_timeout = sc(Duration::from_secs(4));
    })
    .await;
    let mut o = org(37, |r| r.epoch_secs = 2);
    let vks = c.ready(&mut o).await;
    let p = o.ballot(&vks, 0, &[1]);
    for w in [&c.wardens[0], &c.wardens[1]] {
        w.set_behavior(|b| b.nack = vec![pkg_digest(&p.package)]);
    }
    let r = submit(&c, &o, std::slice::from_ref(&p)).await.unwrap();
    assert_eq!(r.quarantined, vec![pkg_digest(&p.package)]);
    for w in [&c.wardens[0], &c.wardens[1]] {
        w.set_behavior(|b| b.nack.clear());
    }
    // Held p counts; dummies fill the rest within two epochs, then p is due.
    tokio::time::sleep(sc(Duration::from_secs(12))).await;
    assert!(
        matches!(status(&c, &o, &p).await, PackageStatus::Quarantined { .. }),
        "re-admitted without dummies"
    );
    let logged: usize = slots(&c, &o).await.iter().map(Vec::len).sum();
    assert!(
        logged <= 2,
        "{logged} logged next to one held package under a cap of 3"
    );
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sealed_secrets_never_reach_the_disk_in_the_clear_and_go_at_the_end() {
    // R4: openings, dummy secrets and flag keys are sealed in hub.db and its WAL, read with the
    // hub's connection open; at Failed the key file is destroyed and the WAL truncated.
    let mut c = cluster("hr-sealed", |cfg| {
        cfg.timeouts.tally_deadline = sc(Duration::from_secs(4));
    })
    .await;
    let mut o = org(37, |r| r.epoch_secs = 3600);
    let vks = c.ready(&mut o).await;
    for w in &c.wardens {
        w.set_behavior(|b| b.report = false);
    }
    let e = o.ballot(&vks, 0, &[1]);
    let rho = e.opening.as_ref().unwrap().rho;
    let body = encode(&o.batch(vec![e.clone()])).unwrap();
    assert_eq!(c.http.post(&routes::batches(&o.eid()), body).await.0, 200);
    let files = || -> Vec<u8> {
        ["hub.db", "hub.db-wal"]
            .iter()
            .flat_map(|f| std::fs::read(c.dir.join(f)).unwrap_or_default())
            .collect()
    };
    let absent = |bytes: &[u8], needle: &[u8], what: &str| {
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle),
            "{what} in the clear"
        );
    };
    let raw = files();
    absent(&raw, &rho, "rho");
    for d in &o.dummies {
        absent(&raw, &d.sk, "a dummy's sk");
    }
    let key_path = wardens_hub::secrets::KeyStore::open(&c.dir)
        .unwrap()
        .path(&o.eid());
    assert!(key_path.exists());
    let _: wardens_protocol::wire::CloseResponse =
        c.http.post_ok(&routes::close(&o.eid()), &o.close()).await;
    c.http
        .wait_state(&o.eid(), sc(Duration::from_secs(30)), |s| s.is_terminal())
        .await;
    let t = Instant::now();
    while key_path.exists() && t.elapsed() < sc(Duration::from_secs(10)) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!key_path.exists(), "the election key outlives the election");
    let wal = std::fs::metadata(c.dir.join("hub.db-wal")).map_or(0, |m| m.len());
    assert_eq!(wal, 0, "the WAL is truncated after the terminal cleanup");
    assert_eq!(secret_rows(&c, &o), 0);
    let raw = files();
    absent(&raw, &rho, "rho");
    c.restart(base).await;
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_epoch_logs_intake_plus_dummies_max_and_carries_the_rest() {
    let c = cluster("hr-intake", |_| {}).await;
    let mut o = org(33, |r| {
        r.epoch_secs = 3;
        r.max_epoch_intake = 2;
    });
    let vks = c.ready(&mut o).await;
    let next = boundary_at(&o, now_ms() + 1);
    tokio::time::sleep(Duration::from_millis(next.saturating_sub(now_ms()) + 200)).await;
    let ballots: Vec<_> = (0..5).map(|v| o.ballot(&vks, v, &[1])).collect();
    // One submission larger than the intake is refused whole.
    let too_big = submit(&c, &o, &ballots[..3]).await.unwrap_err();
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
    // N1: five waiting against 2 + 2 places: the epoch takes 2 + 2 - drawn (1 or 2) of them
    // and logs exactly 4 entries; the rest is carried.
    let first = times.iter().filter(|t| **t - times[0] < 1000).count();
    assert!((2..=3).contains(&first), "{times:?}");
    assert!(times[first] - times[0] >= 2000, "{times:?}");
    let mut batches = std::collections::BTreeSet::new();
    for e in &ballots {
        if let PackageStatus::Logged { batch_no, .. } = status(&c, &o, e).await {
            batches.insert(batch_no);
        }
    }
    assert!(batches.len() >= 2, "{batches:?}");
    let full = *batches.first().unwrap() as usize;
    assert_eq!(slots(&c, &o).await[full].len(), 4);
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
        // Same traffic, same draws: the batch sizes compare position by position.
        cfg.hooks.epoch_seed = Some(40);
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

/// What one fixed-traffic run shows (R1, R2, R7 extension): per submission its HTTP code, its
/// package's position (batch counted from the first one holding a submission, position) and
/// its answer latency in whole epochs; the coerced package's statuses; every batch's size from
/// that first batch; and which submissions of the saturation burst were refused at once.
/// One submission's answer: HTTP code, `(batch, position)` once logged, latency in epochs.
type Answer = (u16, Option<(u32, u32)>, u64);

#[derive(Debug, PartialEq, Eq)]
struct Traffic {
    answers: Vec<Answer>,
    statuses: Vec<&'static str>,
    sizes: Vec<usize>,
    refused_at_once: Vec<(usize, u16)>,
}

/// Fixed traffic from voter 0 (`same_voter`) or from distinct voters, epochs of 2 s, an intake
/// of 2 and seeded epoch draws: an overflow (four single packages in one epoch, the coerced
/// `p` held by two NACKs among them), fresh packages while `p` is re-admitted, then a burst of
/// 34 submissions in one epoch against the queue's 16 x 2 + 2 places.
async fn traffic_run(name: &str, same_voter: bool) -> Traffic {
    // Epochs of E (4 s, longer on a slow machine) and a quarantine of 2 E: a package held while
    // its offer runs (under E) is due again inside the same epoch, whatever the run's timing.
    let e_secs = 4 * sc(Duration::from_secs(1)).as_millis().div_ceil(1000) as u64;
    let epoch = e_secs * 1000;
    let c = cluster(name, |cfg| {
        cfg.hooks.epoch_seed = Some(77);
        cfg.timeouts.quarantine_timeout = Duration::from_secs(2 * e_secs);
    })
    .await;
    let mut o = Org::verified(42, &ElectionSpec::new(4, 2, 3, 1, 40));
    o.params.revotes.epoch_secs = e_secs as u32;
    o.params.revotes.max_epoch_intake = 2;
    o.params.revotes.dummies_max = 2;
    let vks = c.ready(&mut o).await;
    let voter = |i: usize| if same_voter { 0 } else { i };
    let b0 = boundary_at(&o, now_ms() + 1);
    let post = |o: &Org, e: &BallotEnvelope| {
        let (http, body) = (c.http.clone(), encode(&o.batch(vec![e.clone()])).unwrap());
        let path = routes::batches(&o.eid());
        tokio::spawn(async move {
            let code = http.post(&path, body).await.0;
            (code, now_ms())
        })
    };
    let at = |t: u64| async move {
        tokio::time::sleep(Duration::from_millis(t.saturating_sub(now_ms()))).await;
    };
    // Each epoch logs one batch. A worker busy past a boundary cuts that epoch late, so every
    // group is sent only once the epoch it follows is in the log, never by the clock alone.
    let eid = o.eid();
    let log_len = || async {
        let l: LogResponse = c.http.get_ok(&routes::log(&eid)).await;
        l.entries.len()
    };
    at(b0 - epoch / 2).await;
    let l0 = log_len().await;
    let after_epoch = |j: usize| async move {
        let t = Instant::now();
        while log_len().await < l0 + j + 1 {
            assert!(
                t.elapsed() < sc(Duration::from_secs(60)),
                "epoch {j} never logged"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    // Epoch 0: p, then three more single packages: twice the intake, two wait an epoch.
    after_epoch(0).await;
    let p = o.ballot(&vks, 0, &[1]);
    for w in [&c.wardens[0], &c.wardens[1]] {
        w.set_behavior(|b| b.nack = vec![pkg_digest(&p.package)]);
    }
    let mut sent = vec![p.clone()];
    let mut tasks = vec![post(&o, &p)];
    for i in 1..=3 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let e = o.ballot(&vks, voter(i), &[1]);
        tasks.push(post(&o, &e));
        sent.push(e);
    }
    // p is held once offered (in epoch 1 or 2, as the seeded fill decides); then the NACKs stop.
    let t = Instant::now();
    while !matches!(status(&c, &o, &p).await, PackageStatus::Quarantined { .. }) {
        assert!(t.elapsed() < sc(Duration::from_secs(30)), "p never held");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for w in [&c.wardens[0], &c.wardens[1]] {
        w.set_behavior(|b| b.nack.clear());
    }
    let mut statuses = vec!["held"];
    // Fresh packages in the epochs around p's re-admission (at epoch 4 or 5).
    for j in [3, 4, 5] {
        after_epoch(j).await;
        let e = o.ballot(&vks, voter(sent.len()), &[1]);
        tasks.push(post(&o, &e));
        sent.push(e);
    }
    let mut answers = Vec::new();
    for t in tasks {
        let (code, when) = t.await.unwrap();
        answers.push((code, when.saturating_sub(b0) / epoch));
    }
    let t = Instant::now();
    while !matches!(status(&c, &o, &p).await, PackageStatus::Logged { .. }) {
        assert!(
            t.elapsed() < sc(Duration::from_secs(40)),
            "p never re-admitted"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    statuses.push(kind(&status(&c, &o, &p).await));
    let mut logged = Vec::new();
    for e in &sent {
        logged.push(match status(&c, &o, e).await {
            PackageStatus::Logged { batch_no, position } => Some((batch_no, position)),
            _ => None,
        });
    }
    let first = logged.iter().flatten().map(|(b, _)| *b).min().unwrap();
    let last = logged.iter().flatten().map(|(b, _)| *b).max().unwrap();
    let sizes = slots(&c, &o).await[first as usize..=last as usize]
        .iter()
        .map(Vec::len)
        .collect();
    let answers = answers
        .into_iter()
        .zip(logged)
        .map(|((code, epochs), at)| (code, at.map(|(b, p)| (b - first, p)), epochs))
        .collect();
    // Saturation: 34 submissions in one epoch against 34 places, one or two of them the drawn
    // dummies'.
    let b = boundary_at(&o, now_ms() + 1);
    at(b + epoch / 10).await;
    let mut burst = Vec::new();
    for i in 0..34 {
        // Spaced so arrival order is send order.
        let e = o.ballot(&vks, voter(8 + i % 30), &[1]);
        burst.push(post(&o, &e));
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let mut refused_at_once = Vec::new();
    for (i, t) in burst.into_iter().enumerate() {
        if t.is_finished() {
            refused_at_once.push((i, t.await.unwrap().0));
        }
    }
    c.kill().await;
    Traffic {
        answers,
        statuses,
        sizes,
        refused_at_once,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_voter_and_other_voter_traffic_look_the_same() {
    // Acceptance test extension (R1, R2): at fixed traffic, a voter re-voting looks like other
    // voters voting, in positions, answer latencies, statuses, batch sizes and refusals.
    let same = traffic_run("hr-traffic-same", true).await;
    let other = traffic_run("hr-traffic-other", false).await;
    assert_eq!(same.statuses, vec!["held", "logged"], "{same:?}");
    assert!(
        !same.refused_at_once.is_empty()
            && same
                .refused_at_once
                .iter()
                .all(|(i, c)| *i >= 32 && *c == 503),
        "{same:?}"
    );
    assert_eq!(same, other);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_readmitted_package_keeps_its_private_intake_sequence() {
    // R1: a held package keeps the sequence number it got at intake, so a voter's order is the
    // hub's intake order even when the package is logged after the voter's later one. The
    // sequence is private: it is only in the opening record, sealed under the election key.
    let c = cluster("hr-seq", |cfg| {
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
    let (d1, d2) = (pkg_digest(&p1.package), pkg_digest(&p2.package));
    let pos = |d: &Digest| {
        all.iter()
            .enumerate()
            .find_map(|(n, b)| b.iter().position(|p| pkg_digest(p) == *d).map(|i| (n, i)))
            .unwrap()
    };
    assert!(pos(&d1) > pos(&d2), "logged after the later package");
    let eid = o.eid();
    let key = wardens_hub::secrets::KeyStore::open(&c.dir)
        .unwrap()
        .load(&eid)
        .unwrap()
        .expect("election key");
    let db = hub_db(&c);
    let seq = |d: &Digest| {
        let sealed = wardens_hub::store::opening(&db, &eid, d).unwrap().unwrap();
        assert!(
            !sealed
                .windows(32)
                .any(|w| w == p1.opening.as_ref().unwrap().rho),
            "rho in the clear"
        );
        wardens_hub::secrets::unseal_opening(&key, &eid, d, &sealed)
            .unwrap()
            .1
    };
    assert!(seq(&d1) < seq(&d2), "intake order kept");
    c.kill().await;
}

/// How many of 40 single-package submissions, sent one by one in an epoch that never ends, the
/// queue takes before `Busy` (intake 2: bound 16 x 2 + dummies_max 2), after `hidden` others.
async fn queue_takes(name: &str, seed: u64, hidden: usize) -> usize {
    let c = cluster(name, |cfg| cfg.hooks.epoch_seed = Some(seed)).await;
    let mut o = Org::verified(43, &ElectionSpec::new(4, 2, 3, 1, 60));
    o.params.revotes.epoch_secs = 3600;
    o.params.revotes.max_epoch_intake = 2;
    let vks = c.ready(&mut o).await;
    let post = |o: &Org, e: &BallotEnvelope| {
        let (http, body) = (c.http.clone(), encode(&o.batch(vec![e.clone()])).unwrap());
        let path = routes::batches(&o.eid());
        tokio::spawn(async move { http.post(&path, body).await.0 })
    };
    let mut waiting = Vec::new();
    for v in 0..hidden {
        let e = o.ballot(&vks, 50 + v, &[1]);
        waiting.push(post(&o, &e));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut burst = Vec::new();
    for v in 0..40 {
        let e = o.ballot(&vks, v, &[1]);
        burst.push(post(&o, &e));
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let mut taken = 0;
    for t in burst {
        if t.is_finished() {
            assert_eq!(t.await.unwrap(), 503, "refused as Busy");
        } else {
            taken += 1;
        }
    }
    c.kill().await;
    taken
}

/// The first seed whose first dummy draw is `d` (the worker's first draw, at Ready).
fn seed_drawing(d: u32) -> u64 {
    (1u64..)
        .find(|s| {
            let mut draw = wardens_hub::epoch::SeededDraw::new(*s);
            wardens_hub::epoch::draw_count(1, 2, &mut draw) == d
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queue_occupancy_carries_the_dummy_noise() {
    // Astra H1: occupancy counts the epoch's drawn dummies, so one hidden submission looks like
    // one more drawn dummy: the queue takes as many either way.
    let without = queue_takes("hr-busy-without", seed_drawing(2), 0).await;
    let with = queue_takes("hr-busy-with", seed_drawing(1), 1).await;
    assert_eq!(without, 32, "34 places, two of them the drawn dummies");
    assert_eq!(with, without);
}

/// A flooder's view of one full epoch (N1): how many of its four single packages, sent right
/// after a boundary, the epoch takes and how many entries it logs, with or without one hidden
/// submission sent first (intake 2, dummies 1..2); and whether the hidden one was taken.
async fn flooder_view(name: &str, seed: u64, hidden: bool) -> ((usize, usize), bool) {
    let e_secs = 4 * sc(Duration::from_secs(1)).as_millis().div_ceil(1000) as u64;
    let c = cluster(name, |cfg| cfg.hooks.epoch_seed = Some(seed)).await;
    let mut o = Org::verified(44, &ElectionSpec::new(4, 2, 3, 1, 60));
    o.params.revotes.epoch_secs = e_secs as u32;
    o.params.revotes.max_epoch_intake = 2;
    let vks = c.ready(&mut o).await;
    let eid = o.eid();
    let log_len = || async {
        let l: LogResponse = c.http.get_ok(&routes::log(&eid)).await;
        l.entries.len()
    };
    let grows_past = |l: usize| async move {
        let t = Instant::now();
        while log_len().await <= l {
            assert!(t.elapsed() < sc(Duration::from_secs(60)), "no epoch logged");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let post = |o: &Org, e: &BallotEnvelope| {
        let (http, body) = (c.http.clone(), encode(&o.batch(vec![e.clone()])).unwrap());
        let path = routes::batches(&o.eid());
        tokio::spawn(async move { http.post(&path, body).await.0 })
    };
    let h = o.ballot(&vks, 50, &[1]);
    let mine: Vec<_> = (0..4).map(|v| o.ballot(&vks, v, &[1])).collect();
    grows_past(log_len().await).await;
    let l = log_len().await;
    let hidden = hidden.then(|| post(&o, &h));
    let mut own = Vec::new();
    for e in &mine {
        tokio::time::sleep(Duration::from_millis(50)).await;
        own.push(post(&o, e));
    }
    grows_past(l).await;
    tokio::time::sleep(Duration::from_millis(e_secs * 250)).await;
    let mut taken = 0;
    for t in own {
        if t.is_finished() {
            assert_eq!(t.await.unwrap(), 200);
            taken += 1;
        }
    }
    let total = slots(&c, &o).await[l].len();
    let hidden_taken = hidden.is_some_and(|t| t.is_finished());
    c.kill().await;
    ((taken, total), hidden_taken)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flooder_sees_the_same_full_epoch_with_or_without_a_hidden_ballot() {
    // N1: a full epoch logs 2 + 2 entries whatever was drawn, so a hidden ballot taken looks
    // like one more drawn dummy: the flooder's share and the total are the same.
    let without = flooder_view("hr-flood-without", seed_drawing(2), false).await;
    // Seed: one dummy drawn, and the epoch's fill takes the hidden submission.
    let with = flooder_view("hr-flood-with", seed_drawing(1), true).await;
    assert_eq!(without, ((2, 4), false));
    assert!(
        with.1,
        "the seed's fill takes the hidden submission: {with:?}"
    );
    assert_eq!(with.0, without.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_envelope_twice_in_the_queue_is_refused_at_once() {
    let c = cluster("hr-dedupe", |_| {}).await;
    let mut o = org(44, |r| r.epoch_secs = 3600);
    let vks = c.ready(&mut o).await;
    let e = o.ballot(&vks, 0, &[1]);
    let body = encode(&o.batch(vec![e.clone()])).unwrap();
    let (http, path) = (c.http.clone(), routes::batches(&o.eid()));
    let first = tokio::spawn(async move { http.post(&path, body).await.0 });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        submit(&c, &o, std::slice::from_ref(&e)),
    )
    .await
    .expect("answered at once, not at the epoch's end")
    .unwrap_err();
    assert_eq!(r.batch_errors, vec![(0, AdmissionError::DuplicatePackage)]);
    assert!(
        !first.is_finished(),
        "the first copy still waits for its epoch"
    );
    c.kill().await;
}
