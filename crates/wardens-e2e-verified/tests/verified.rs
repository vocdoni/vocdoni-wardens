//! Verified elections with hidden revotes (README "Verified tally", "Hidden revotes"): every
//! ballot carries its STARK, a package is rejected at admission or excluded at the freeze only
//! with a complaint proof, the hub proves the selection, each warden deals a proven zero package
//! and proves its partial sum, and a voter checks its receipt against hub data. ν = 4, θ = 2
//! unless a test needs two liars (ν = 7, θ = 3); every proof is the real one.

mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use ballot::mode::BallotMode;
use ballot::params::Level;
use common::{
    Cluster, Edit, Election, Revotes, Setup, build_edited_ballots, envelopes, expected_tally,
    now_ms, timeouts, verifiers, wait_until,
};
use complaint::wardens::{WardensComplaintProver, WardensComplaintVerifier};
use rand::SeedableRng;
use rand::rngs::StdRng;
use tally_poc::wardens::WardensTallyProver;
use wardens_crypto::{Ciphertext, Digest, EncapsKey, Fp, KemSeed, SharedKey, ballot_ctx};
use wardens_hub::HubTimeouts;
use wardens_hub::hooks::FreezeAttack;
use wardens_protocol::complaint::{ComplaintError, ComplaintProver, ComplaintVerifier};
use wardens_protocol::package::{HEADER_LEN, PackageLayout, parse_package, pkg_digest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::selection::{SelectionError, SelectionStatement, SelectionVerifier};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally_proof::{TallyProofError, TallyProver, TallyStatement};
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::{AdmissionError, ErrorCode, PackageStatus, SubmitBatch};
use wardens_protocol::zero::{ZeroError, ZeroProver};
use wardens_sdk::{
    BallotInclusion, SdkError, VerifiedElectionData, fetch_verified_election_data,
    verify_ballot_included, verify_rejection, verify_verified_election,
};
use zero::wardens::WardensZeroProver;

const NU: u8 = 4;
const THETA: u8 = 2;
const WEIGHTS: [u64; 8] = [1, 3, 1, 10, 2, 1, 5, 7];
const MAX_WEIGHT: u64 = 10;

/// `min_value_sum = 1`, so a counted dummy ballot would show in the tally.
fn mode() -> BallotMode {
    BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 16,
        min_value_sum: 1,
        cost_from_weight: false,
        weighted: true,
    }
}

/// A long grace, so every partial (or its rejection) lands before the result.
fn patient() -> HubTimeouts {
    HubTimeouts {
        partial_grace: Duration::from_secs(5),
        ..timeouts()
    }
}

fn setup(t: HubTimeouts) -> Setup {
    Setup {
        timeouts: Some(t),
        ..Setup::default()
    }
}

/// One ballot per voter `0..n`, votes `(i + f + 1) mod 4`.
fn first_votes(n: usize) -> Vec<(usize, Vec<u64>)> {
    (0..n)
        .map(|i| (i, (0..8).map(|f| (i as u64 + f + 1) % 4).collect()))
        .collect()
}

async fn election(c: &Cluster, seed: u64, voters: usize, revotes: Revotes) -> Election {
    let mut rng = StdRng::seed_from_u64(seed);
    c.create_election(
        &mut rng,
        THETA,
        mode(),
        MAX_WEIGHT,
        Level::L0,
        &WEIGHTS[..voters],
        revotes,
    )
    .await
}

/// Closes `e`, waits for `Finished` and checks the decoded tally against `ballots`.
async fn close_and_tally(c: &Cluster, e: &Election, ballots: &[(usize, Vec<u64>)]) -> Vec<u64> {
    // `Ready` while held packages are still re-offered; the close then follows on its own.
    let state = c.close(e).await;
    assert!(
        matches!(state, ElectionState::Closing | ElectionState::Ready),
        "{state:?}"
    );
    let r = c.wait_terminal(e, Duration::from_secs(300)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let tally = r.result.expect("result").tally;
    let fields = (e.policy.packing())
        .decode_tally(mode().num_fields, &tally)
        .expect("decode tally");
    assert_eq!(fields, expected_tally(e, ballots));
    tally
}

async fn verify(c: &Cluster, e: &Election, audit: bool) -> wardens_sdk::VerifiedOutcome {
    let a = e.auditor();
    let a: Option<&dyn BallotValidator> = audit.then_some(&a);
    verify_verified_election(&c.client, &e.id(), &c.trusted, &verifiers(a))
        .await
        .expect("verify verified election")
}

fn inclusion(c: &Cluster, e: &Election, d: &VerifiedElectionData, pkg: &[u8]) -> BallotInclusion {
    verify_ballot_included(
        &c.trusted,
        &e.policy.wardens,
        &pkg_digest(pkg),
        d,
        &verifiers(None),
    )
    .expect("inclusion check")
}

/// Replaces `ct_i` of each warden in `at` with a fresh encapsulation to `ek_i`: the warden
/// decapsulates another key, so its stream misses `h_i` (`c' = ct`, `eqH = 0`).
fn fresh_ct(e: &Election, at: &[u8]) -> Edit {
    let layout = PackageLayout::new(&e.policy.wardens);
    let eks = e.keys.eks.clone();
    let at = at.to_vec();
    Box::new(move |pkg, rng| {
        for &i in &at {
            let (ct, _) = eks[usize::from(i) - 1].encaps(rng);
            pkg[layout.ct_range(i).expect("index")].copy_from_slice(ct.as_bytes());
        }
    })
}

/// Flips one bit of `ct_i` of each warden in `at`: ML-KEM's implicit rejection gives
/// `J(z || ct)` (`c' ≠ ct`).
fn flip_ct(e: &Election, at: &[u8]) -> Edit {
    let layout = PackageLayout::new(&e.policy.wardens);
    let at = at.to_vec();
    Box::new(move |pkg, _| {
        for &i in &at {
            pkg[layout.ct_range(i).expect("index").start + 7] ^= 0x10;
        }
    })
}

/// Copies `ct_i` of each warden in `at` from `victim`'s package: the warden opens the victim's
/// key, whose stream under the copier's ctx misses the copier's `h_i`.
fn copy_ct(e: &Election, victim: &[u8], at: &[u8]) -> Edit {
    let layout = PackageLayout::new(&e.policy.wardens);
    let (victim, at) = (victim.to_vec(), at.to_vec());
    Box::new(move |pkg, _| {
        for &i in &at {
            let r = layout.ct_range(i).expect("index");
            pkg[r.clone()].copy_from_slice(&victim[r]);
        }
    })
}

/// Rows of the hub's `sql` count query.
fn hub_count(c: &Cluster, sql: &str) -> i64 {
    let db = rusqlite::Connection::open(&c.hub_db).expect("hub db");
    db.busy_timeout(Duration::from_secs(10))
        .expect("busy timeout");
    db.query_row(sql, [], |r| r.get(0)).expect("count")
}

/// Votes a bad ballot would add if it were counted.
fn bad_votes() -> Vec<u64> {
    vec![3, 3, 3, 3, 3, 0, 0, 0]
}

/// The hub's status of package `d` once `pick` accepts it.
async fn wait_status<T>(
    c: &Cluster,
    e: &Election,
    d: &Digest,
    what: &str,
    pick: impl Fn(PackageStatus) -> Option<T>,
) -> T {
    let (client, eid, pick) = (&c.client, e.id(), &pick);
    wait_until(what, Duration::from_secs(180), || async move {
        pick(client.package_status(&eid, d).await.ok()?)
    })
    .await
}

/// (b) Voter 1 votes, then votes again with a package only warden 4, offline at its admission,
/// cannot open. Back, warden 4 catches up and proves the complaint during voting; the freeze
/// excludes the revote, and voter 1's earlier ballot stays unselected: the voter is not counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn excluded_last_ballot_does_not_resurrect_the_earlier_one() {
    const OFFLINE: u8 = 4;
    let mut c = Cluster::start_with("verified-resurrect", NU, setup(patient())).await;
    let e = election(&c, 0xF0_1E, 4, Revotes::default()).await;
    let first = first_votes(4);
    let honest = envelopes(&e, &first, 1000);
    c.submit(&e, honest.clone()).await;
    let revote = build_edited_ballots(&e, &[(1, bad_votes(), fresh_ct(&e, &[OFFLINE]))], 1010);
    let bad = pkg_digest(&revote[0].package);
    c.stop_warden(OFFLINE).await;
    let r = c.submit(&e, revote.clone()).await;
    assert!(r.quarantined.is_empty(), "wardens 1-3 open the revote");

    let t = Instant::now();
    c.restart_warden(OFFLINE).await;
    let sql = format!("SELECT COUNT(*) FROM complaints WHERE idx = {OFFLINE}");
    wait_until(
        "the complaint uploaded during voting",
        Duration::from_secs(180),
        || async { (hub_count(&c, &sql) == 1).then_some(()) },
    )
    .await;
    eprintln!("catch-up and the complaint in {:?}", t.elapsed());
    let counted: Vec<_> = first.iter().filter(|(i, _)| *i != 1).cloned().collect();
    let tally = close_and_tally(&c, &e, &counted).await;

    let freeze = c.client.freeze(&e.id()).await.expect("freeze");
    let summary = freeze.summary.expect("freeze");
    assert_eq!(summary.set.excluded, vec![bad]);
    assert_eq!(summary.n_selected, 3, "voter 1 is not selected at all");
    let out = verify(&c, &e, false).await;
    assert_eq!((out.state, out.excluded), (ElectionState::Finished, 1));
    assert_eq!(out.tally, tally);

    let data = fetch_verified_election_data(
        &c.client,
        &e.id(),
        &c.trusted,
        false,
        &WardensComplaintVerifier,
    )
    .await
    .expect("fetch");
    assert_eq!(
        inclusion(&c, &e, &data, &revote[0].package),
        BallotInclusion::Excluded
    );
    for env in &honest {
        assert!(matches!(
            inclusion(&c, &e, &data, &env.package),
            BallotInclusion::Included { .. }
        ));
    }
    c.shutdown().await;
}

/// (c) Gate audit H1 at admission: voters 4-6 send fresh, flipped and copied (from voter 0)
/// `ct_i` to wardens {1, 2}, {3, 4} and {2, 4}. The honest ballots of the epoch are logged at
/// once, each bad one is rejected by a real complaint proof during voting, and voter 0 counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_ciphertexts_are_rejected_at_admission_by_proven_complaints() {
    let t0 = Instant::now();
    let c = Cluster::start_with("verified-complaints", NU, setup(patient())).await;
    let e = election(&c, 0xF0_1A, 7, Revotes::default()).await;
    let honest_votes = first_votes(4);
    let honest = envelopes(&e, &honest_votes, 600);
    let bad = build_edited_ballots(
        &e,
        &[
            (4, bad_votes(), fresh_ct(&e, &[1, 2])),
            (5, bad_votes(), flip_ct(&e, &[3, 4])),
            (6, bad_votes(), copy_ct(&e, &honest[0].package, &[2, 4])),
        ],
        610,
    );
    let audit = e.auditor();
    for env in &bad {
        let pkg = parse_package(&e.policy.wardens, &env.package).expect("package");
        (audit.check(&e.policy.wardens, &pkg, env.validity_proof.as_deref())).expect("valid proof");
    }
    eprintln!("7 ballot proofs in {:?}", t0.elapsed());
    let targets: [&[u8]; 3] = [&[1, 2], &[3, 4], &[2, 4]];
    let mut all = honest.clone();
    all.extend(bad.iter().cloned());
    let t = Instant::now();
    let r = c.submit(&e, all).await;
    eprintln!("epoch with three NACKed packages in {:?}", t.elapsed());
    assert!(r.refused.is_empty());
    let mut held = r.quarantined.clone();
    held.sort_unstable();
    let mut want: Vec<Digest> = bad.iter().map(|b| pkg_digest(&b.package)).collect();
    want.sort_unstable();
    assert_eq!(held, want);
    let logged: Vec<Digest> = r.batches.iter().flat_map(|b| b.digests.clone()).collect();
    for env in &honest {
        assert!(logged.contains(&pkg_digest(&env.package)), "logged at once");
    }

    let t = Instant::now();
    let cv = WardensComplaintVerifier;
    for (env, at) in bad.iter().zip(targets) {
        let d = pkg_digest(&env.package);
        let (index, proof) = wait_status(&c, &e, &d, "rejected during voting", |s| match s {
            PackageStatus::Rejected { index, proof } => Some((index, proof)),
            _ => None,
        })
        .await;
        assert!(at.contains(&index), "rejected by {index}, targets {at:?}");
        verify_rejection(&e.keys, &env.package, index, &proof, &cv)
            .expect("the rejection verifies");
        // The proof is bound to its package: it does not reject the copy victim's.
        assert!(verify_rejection(&e.keys, &honest[0].package, index, &proof, &cv).is_err());
    }
    eprintln!(
        "three complaints proved and checked during voting in {:?}",
        t.elapsed()
    );
    // Rejected for good: the package is a duplicate when sent again.
    assert_eq!(
        c.reject(&e, vec![bad[0].clone()]).await,
        vec![(0, AdmissionError::DuplicatePackage)]
    );

    let tally = close_and_tally(&c, &e, &honest_votes).await;
    let data = fetch_verified_election_data(&c.client, &e.id(), &c.trusted, true, &cv)
        .await
        .expect("fetch");
    let req = data.evidence.request.as_ref().expect("freeze request");
    assert!(req.set.excluded.is_empty());
    assert!(
        req.readys.iter().all(|r| r.digests().next().is_none()),
        "no complaint left for the close"
    );
    let out = verify(&c, &e, true).await;
    assert_eq!((out.state, out.excluded), (ElectionState::Finished, 0));
    assert_eq!(out.tally, tally);
    for env in &bad {
        assert_eq!(
            inclusion(&c, &e, &data, &env.package),
            BallotInclusion::NotFound
        );
    }
    for env in &honest {
        assert!(matches!(
            inclusion(&c, &e, &data, &env.package),
            BallotInclusion::Included { .. }
        ));
    }
    eprintln!("total {:?}", t0.elapsed());
    c.shutdown().await;
}

/// (d) `min_selected = 3` with two of three voters voting: the hub publishes no selection and
/// the election fails `BelowMinSelected`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn min_selected_is_enforced() {
    let c = Cluster::start_with("verified-min-selected", NU, setup(patient())).await;
    let revotes = Revotes {
        min_selected: 3,
        ..Revotes::default()
    };
    let e = election(&c, 0xF0_1F, 3, revotes).await;
    let ballots = first_votes(2);
    c.submit(&e, envelopes(&e, &ballots, 1100)).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e, Duration::from_secs(300)).await;
    assert_eq!(r.state, ElectionState::Failed(FailReason::BelowMinSelected));
    assert!(r.result.is_none() && r.partials.is_empty());
    assert!(c.client.selection(&e.id()).await.expect("get").is_none());
    c.shutdown().await;
}

/// (e) A hub that changes one published flag after proving: every warden's selection verifier
/// refuses the freeze, so no certificate forms, no warden publishes, and the election fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_selection_gets_no_freeze_ack() {
    let s = Setup {
        freeze_attack: Some(FreezeAttack::TamperSelection),
        ..setup(HubTimeouts {
            tally_deadline: Duration::from_secs(60),
            ..patient()
        })
    };
    let c = Cluster::start_with("verified-tampered-selection", NU, s).await;
    let e = election(&c, 0xF0_20, 3, Revotes::default()).await;
    c.submit(&e, envelopes(&e, &first_votes(3), 1200)).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e, Duration::from_secs(300)).await;
    assert_eq!(r.state, ElectionState::Failed(FailReason::TallyTimeout));
    assert!(r.partials.is_empty() && r.abstains.is_empty());
    let freeze = c.client.freeze(&e.id()).await.expect("freeze");
    assert!(freeze.certificate.is_none(), "no warden acked");
    c.shutdown().await;
}

/// A selection verifier that accepts anything.
struct AcceptAll;

impl SelectionVerifier for AcceptAll {
    fn verify(
        &self,
        _: &SelectionStatement<'_>,
        _: &[Fp],
        _: u32,
        _: &[u8],
    ) -> Result<(), SelectionError> {
        Ok(())
    }
}

/// The control of (e): the same tampered flag past wardens whose selection verifier accepts
/// anything gets acked and tallied, and the sums no longer agree (`Inconsistent`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_selection_past_a_blind_verifier_breaks_the_tally() {
    let s = Setup {
        freeze_attack: Some(FreezeAttack::TamperSelection),
        warden_selection_verifier: Some(Arc::new(AcceptAll)),
        ..setup(HubTimeouts {
            tally_deadline: Duration::from_secs(60),
            ..patient()
        })
    };
    let c = Cluster::start_with("verified-blind-selection", NU, s).await;
    let e = election(&c, 0xF0_21, 3, Revotes::default()).await;
    c.submit(&e, envelopes(&e, &first_votes(3), 1300)).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e, Duration::from_secs(300)).await;
    assert_eq!(r.state, ElectionState::Failed(FailReason::Inconsistent));
    let freeze = c.client.freeze(&e.id()).await.expect("freeze");
    assert!(freeze.certificate.is_some(), "the blind wardens acked");
    c.shutdown().await;
}

/// Deals a real zero package and proof, then changes one bit of `e`: the proof no longer holds.
struct TamperedZero;

impl ZeroProver for TamperedZero {
    fn deal(
        &self,
        params: &ElectionParams,
        dealer: u8,
        eks: &[EncapsKey],
    ) -> Result<(Vec<u8>, Vec<u8>), ZeroError> {
        let (mut pkg, proof) = WardensZeroProver.deal(params, dealer, eks)?;
        pkg[HEADER_LEN] ^= 1;
        Ok((pkg, proof))
    }
}

/// Warden 2 deals a zero package whose zero proof fails (RC1): the hub's `WardensZeroVerifier`
/// refuses it, the election never gets `Ready` and fails at the ceremony timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_zero_package_keeps_the_election_from_ready() {
    let s = Setup {
        zero_provers: vec![(2, Arc::new(TamperedZero))],
        ..setup(HubTimeouts {
            ceremony_timeout: Duration::from_secs(20),
            ..patient()
        })
    };
    let c = Cluster::start_with("verified-bad-zero", NU, s).await;
    let mut rng = StdRng::seed_from_u64(0xF0_22);
    let e = c
        .post_election(
            &mut rng,
            THETA,
            mode(),
            MAX_WEIGHT,
            Level::L0,
            &WEIGHTS[..2],
            Revotes::default(),
        )
        .await;
    let eid = e.policy.wardens.election_id;
    let r = c.wait_terminal_of(&eid, Duration::from_secs(120)).await;
    assert_eq!(r.state, ElectionState::Failed(FailReason::CeremonyTimeout));
    assert!(
        c.client
            .election(&eid)
            .await
            .expect("info")
            .key_set
            .is_none()
    );
    c.shutdown().await;
}

/// (f) Warden 4 is down at the close. The other three make the freeze (r = 3 of ν = 4) and
/// publish 2θ − 1 = 3 proven sums, enough for the degree-2(θ − 1) tally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_warden_down_at_close_finishes_on_two_theta_minus_one_sums() {
    let s = setup(HubTimeouts {
        report_timeout: Duration::from_secs(3),
        ..patient()
    });
    let mut c = Cluster::start_with("verified-down", NU, s).await;
    let e = election(&c, 0xF0_1C, 4, Revotes::default()).await;
    let ballots = first_votes(4);
    c.submit(&e, envelopes(&e, &ballots, 800)).await;
    c.stop_warden(4).await;
    let tally = close_and_tally(&c, &e, &ballots).await;

    let freeze = c.client.freeze(&e.id()).await.expect("freeze");
    let summary = freeze.summary.expect("freeze");
    assert_eq!(summary.ready_indices, vec![1, 2, 3]);
    assert!(summary.set.excluded.is_empty());
    let mut signers: Vec<u8> = (freeze.certificate.expect("certificate").acks.iter())
        .map(|a| a.index)
        .collect();
    signers.sort_unstable();
    assert_eq!(signers, vec![1, 2, 3]);
    let out = verify(&c, &e, true).await;
    assert_eq!((out.tally, out.partials, out.excluded), (tally, 3, 0));
    c.shutdown().await;
}

/// Proves the true sums while its node signs field 0 plus one (`tamper_partial`).
struct ShiftedSumProver;

impl TallyProver for ShiftedSumProver {
    fn prove(
        &self,
        st: &TallyStatement<'_>,
        keys: &[SharedKey],
        zero_keys: &[SharedKey],
        flag_key: &Digest,
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let mut real = sums.to_vec();
        real[0] -= Fp::from(1u8);
        WardensTallyProver.prove(st, keys, zero_keys, flag_key, &real)
    }
}

type Slot = Arc<(Mutex<Option<Vec<u8>>>, Condvar)>;

/// An honest warden's prover that also hands its proof to [`Replaying`].
struct Recording(Slot);

impl TallyProver for Recording {
    fn prove(
        &self,
        st: &TallyStatement<'_>,
        keys: &[SharedKey],
        zero_keys: &[SharedKey],
        flag_key: &Digest,
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let proof = WardensTallyProver.prove(st, keys, zero_keys, flag_key, sums)?;
        let (slot, ready) = &*self.0;
        *slot.lock().expect("slot") = Some(proof.clone());
        ready.notify_all();
        Ok(proof)
    }
}

/// A warden that publishes its true sums with another warden's valid proof.
struct Replaying(Slot);

impl TallyProver for Replaying {
    fn prove(
        &self,
        _: &TallyStatement<'_>,
        _: &[SharedKey],
        _: &[SharedKey],
        _: &Digest,
        _: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let (slot, ready) = &*self.0;
        let guard = slot.lock().expect("slot");
        let (guard, _) = ready
            .wait_timeout_while(guard, Duration::from_secs(120), |p| p.is_none())
            .expect("slot");
        (guard.clone()).ok_or_else(|| TallyProofError::Prover("no proof to replay".into()))
    }
}

/// ν = 7, θ = 3: warden 1 signs a sum shifted by one with the proof of its true sum, warden 3
/// replays warden 2's proof. The hub rejects both partials, and the tally from the other five
/// (2θ − 1 = 5) verifies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lying_wardens_are_rejected() {
    let slot = Slot::default();
    let s = Setup {
        provers: vec![
            (1, Arc::new(ShiftedSumProver)),
            (2, Arc::new(Recording(slot.clone()))),
            (3, Arc::new(Replaying(slot))),
        ],
        tamper_partial: vec![1],
        ..setup(patient())
    };
    let c = Cluster::start_with("verified-lying", 7, s).await;
    let mut rng = StdRng::seed_from_u64(0xF0_13);
    let e = c
        .create_election(
            &mut rng,
            3,
            mode(),
            MAX_WEIGHT,
            Level::L0,
            &WEIGHTS[..4],
            Revotes::default(),
        )
        .await;
    let ballots = first_votes(4);
    c.submit(&e, envelopes(&e, &ballots, 300)).await;
    let tally = close_and_tally(&c, &e, &ballots).await;

    let r = c.client.result(&e.id()).await.expect("result");
    let accepted: BTreeSet<u8> = r.partials.iter().map(|p| p.index).collect();
    assert_eq!(accepted, BTreeSet::from([2, 4, 5, 6, 7]));
    let db = rusqlite::Connection::open(&c.hub_db).expect("hub db");
    db.busy_timeout(Duration::from_secs(10))
        .expect("busy timeout");
    let rejected: Vec<(u8, String)> = db
        .prepare("SELECT idx, reason FROM rejected_partials ORDER BY idx")
        .expect("query")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("rows")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(
        rejected.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        vec![1, 3],
        "{rejected:?}"
    );
    for (i, why) in &rejected {
        assert!(why.contains("invalid tally proof"), "warden {i}: {why}");
        let proof = c.client.tally_proof(&e.id(), *i).await.expect("get");
        assert!(proof.is_none());
    }
    let out = verify(&c, &e, false).await;
    assert_eq!((out.tally, out.partials), (tally, 5));
    c.shutdown().await;
}

/// A hub that alters one bit of `e` in its custody offer (package bytes changed, original
/// proof) gets no ack: each warden's `StarkValidator` refuses the batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn altered_e_gets_no_custody() {
    let s = Setup {
        alter_offered_e: true,
        ..setup(HubTimeouts {
            ack_timeout: Duration::from_secs(5),
            ..timeouts()
        })
    };
    let c = Cluster::start_with("verified-altered-e", NU, s).await;
    let e = election(&c, 0xF0_14, 2, Revotes::default()).await;
    let req = SubmitBatch {
        election_id: e.id(),
        envelopes: envelopes(&e, &first_votes(2), 400),
    };
    match c.client.submit_batch(&req).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::InsufficientCustody, "{a:?}"),
        other => panic!("expected InsufficientCustody, got {other:?}"),
    }
    assert!(c.client.log(&e.id()).await.expect("log").entries.is_empty());
    c.shutdown().await;
}

/// A hub that appends batch 0's first package, with its valid ballot proof, to the batch that
/// carries voter 0's revote: the wardens refuse the replay, so the revote gets no custody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replayed_package_is_refused() {
    let s = Setup {
        replay_logged: true,
        ..setup(HubTimeouts {
            ack_timeout: Duration::from_secs(5),
            ..timeouts()
        })
    };
    let c = Cluster::start_with("verified-replay", NU, s).await;
    let e = election(&c, 0xF0_15, 3, Revotes::default()).await;
    let mut ballots = first_votes(3);
    ballots.push((0, vec![3, 3, 3, 3, 0, 0, 0, 0]));
    let envs = envelopes(&e, &ballots, 500);
    c.submit(&e, envs[..3].to_vec()).await;
    // Both the replayed package and the revote carry valid proofs: the refusal is the replay rule.
    let audit = e.auditor();
    for env in [&envs[0], &envs[3]] {
        let pkg = parse_package(&e.policy.wardens, &env.package).expect("package");
        (audit.check(&e.policy.wardens, &pkg, env.validity_proof.as_deref())).expect("valid proof");
    }
    let req = SubmitBatch {
        election_id: e.id(),
        envelopes: vec![envs[3].clone()],
    };
    match c.client.submit_batch(&req).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::InsufficientCustody, "{a:?}"),
        other => panic!("expected InsufficientCustody, got {other:?}"),
    }
    assert_eq!(c.client.log(&e.id()).await.expect("log").entries.len(), 1);
    c.shutdown().await;
}

type Forged = Arc<Mutex<Option<(Ciphertext, Digest, Digest, Vec<u8>)>>>;

/// A lying warden's prover: on a package it can open it proves the complaint for `h` with one
/// bit flipped instead, a valid proof of another statement, and records it.
struct ForgingProver(Forged);

impl ComplaintProver for ForgingProver {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        seed: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        h: &Digest,
    ) -> Result<Vec<u8>, ComplaintError> {
        let mut other = *h;
        other[0] ^= 1;
        let proof = WardensComplaintProver.prove(params, index, seed, ek, ct, ctx, &other)?;
        *self.0.lock().expect("slot") = Some((ct.clone(), *ctx, *h, proof.clone()));
        Ok(proof)
    }
}

/// The forgery is a valid proof of the statement with the flipped `h` only.
fn check_forgery(e: &Election, liar: u8, forged: &Forged) -> Digest {
    let (ct, ctx, h, proof) = forged.lock().expect("slot").clone().expect("forged");
    let ek = e.keys.eks[usize::from(liar) - 1].to_bytes();
    let mut other = h;
    other[0] ^= 1;
    let cv = WardensComplaintVerifier;
    let p = &e.policy.wardens;
    cv.verify(p, liar, &ek, &ct, &ctx, &other, &proof)
        .expect("valid for the flipped h");
    assert!(cv.verify(p, liar, &ek, &ct, &ctx, &h, &proof).is_err());
    ctx
}

/// Warden 1 NACKs voter 0's honest package at custody and uploads a forged complaint. The hub
/// refuses it, so nothing rejects the package; after `quarantine_timeout` the next epoch offers
/// it again, the other wardens ack, and voter 0 counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lying_nack_is_readmitted_after_the_quarantine_timeout() {
    const LIAR: u8 = 1;
    let forged = Forged::default();
    let s = Setup {
        nack_openable: vec![LIAR],
        complaint_provers: vec![(LIAR, Arc::new(ForgingProver(forged.clone())))],
        ..setup(HubTimeouts {
            quarantine_timeout: Duration::from_secs(3),
            ..patient()
        })
    };
    let lie_about = s.lie_about.clone();
    let c = Cluster::start_with("verified-lying-nack", NU, s).await;
    let e = election(&c, 0xF0_1D, 4, Revotes::default()).await;
    let ballots = first_votes(4);
    let envs = envelopes(&e, &ballots, 900);
    let d0 = pkg_digest(&envs[0].package);
    *lie_about.lock().expect("hook") = Some(d0);
    let r = c.submit(&e, envs[..3].to_vec()).await;
    assert_eq!(r.quarantined, vec![d0]);
    tokio::time::sleep(Duration::from_secs(4)).await;
    // The next epoch (voter 3's submission ends it) offers the held package again.
    c.submit(&e, envs[3..].to_vec()).await;
    wait_status(
        &c,
        &e,
        &d0,
        "voter 0 logged after the timeout",
        |s| match s {
            PackageStatus::Logged { .. } => Some(()),
            PackageStatus::Rejected { index, .. } => panic!("rejected by {index}"),
            _ => None,
        },
    )
    .await;
    assert_eq!(
        hub_count(&c, "SELECT COUNT(*) FROM complaints"),
        0,
        "the forged complaint is not stored"
    );
    let tally = close_and_tally(&c, &e, &ballots).await;
    check_forgery(&e, LIAR, &forged);
    let data = fetch_verified_election_data(
        &c.client,
        &e.id(),
        &c.trusted,
        false,
        &WardensComplaintVerifier,
    )
    .await
    .expect("fetch");
    match inclusion(&c, &e, &data, &envs[0].package) {
        BallotInclusion::Included { tally: t, .. } => assert_eq!(t, tally),
        other => panic!("{other:?}"),
    }
    c.shutdown().await;
}

/// Warden 2 lists a logged package it can open with a forged complaint. The hub refuses its
/// Ready and complaint, freezes from the other three, and nothing is excluded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_complaint_is_refused() {
    const LIAR: u8 = 2;
    let forged = Forged::default();
    let s = Setup {
        complaint_provers: vec![(LIAR, Arc::new(ForgingProver(forged.clone())))],
        list_openable: vec![LIAR],
        ..setup(HubTimeouts {
            report_timeout: Duration::from_secs(3),
            ..patient()
        })
    };
    let c = Cluster::start_with("verified-forged-complaint", NU, s).await;
    let e = election(&c, 0xF0_1B, 4, Revotes::default()).await;
    let ballots = first_votes(4);
    c.submit(&e, envelopes(&e, &ballots, 700)).await;
    close_and_tally(&c, &e, &ballots).await;

    let ctx = check_forgery(&e, LIAR, &forged);
    let data = fetch_verified_election_data(
        &c.client,
        &e.id(),
        &c.trusted,
        false,
        &WardensComplaintVerifier,
    )
    .await
    .expect("fetch");
    // The listed package is a logged one (a voter's or a dummy's: the epoch shuffles them).
    let p = &e.policy.wardens;
    let listed = (data.evidence.batches.iter().flatten()).any(|b| {
        let pkg = parse_package(p, b).expect("package");
        ballot_ctx(&pkg.election_id, &pkg.handle, &pkg.nonce) == ctx
    });
    assert!(listed, "the listed package is logged");
    let freeze = c.client.freeze(&e.id()).await.expect("freeze");
    let summary = freeze.summary.expect("freeze");
    assert_eq!(summary.ready_indices, vec![1, 3, 4]);
    assert!(summary.set.excluded.is_empty());
    let sql = format!("SELECT COUNT(*) FROM complaints WHERE idx = {LIAR}");
    assert_eq!(hub_count(&c, &sql), 0, "the forged complaint is not stored");
    let out = verify(&c, &e, false).await;
    assert_eq!((out.state, out.excluded), (ElectionState::Finished, 0));
    c.shutdown().await;
}

/// What a coercer sees of one run (acceptance test, ruling RH7): the answer to the coerced
/// package `p` and whether it came at `p`'s epoch boundary, `p`'s status after each epoch, the
/// answer to the next submission, the sizes of the batches holding them, and `p` sent again.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    answer: (usize, usize, usize),
    at_boundary: Vec<bool>,
    statuses: Vec<&'static str>,
    next: (usize, usize, usize),
    sizes: Vec<usize>,
    lengths: Vec<usize>,
    resent: Vec<(u32, AdmissionError)>,
}

fn kind(s: &PackageStatus) -> &'static str {
    match s {
        PackageStatus::Unknown => "unknown",
        PackageStatus::Logged { .. } => "logged",
        PackageStatus::Quarantined { .. } => "held",
        PackageStatus::Rejected { .. } => "rejected",
    }
}

/// Voter 0 casts `p` while watched; in a later epoch it votes again (`revote`) or voter 1 votes
/// instead. Clocked epochs of `EPOCH` seconds, one or two seeded dummies each, real ballot and
/// dummy proofs.
async fn coerced_run(name: &str, revote: bool) -> (Seen, Vec<usize>) {
    const EPOCH: u64 = 8;
    let s = Setup {
        clocked_epochs: true,
        // The same draws in both runs, so the dummy counts do not differ by noise either.
        epoch_seed: Some(0x5EED),
        ..setup(patient())
    };
    let c = Cluster::start_with(name, NU, s).await;
    let revotes = Revotes {
        epoch_secs: EPOCH as u32,
        ..Revotes::default()
    };
    let e = election(&c, 0xF0_40, 2, revotes).await;
    let second = if revote { 0 } else { 1 };
    let envs = envelopes(
        &e,
        &[(0, vec![1; 8]), (second, vec![0, 0, 0, 0, 0, 0, 0, 1])],
        4000,
    );
    let (start, epoch) = (e.policy.wardens.start * 1000, EPOCH * 1000);
    let boundary = |t: u64| start + t.saturating_sub(start).div_ceil(epoch) * epoch;
    let mut at_boundary = Vec::new();
    let mut statuses = Vec::new();
    let mut sizes = Vec::new();
    let mut answers = Vec::new();
    let eid = e.id();
    for env in &envs {
        let sent = now_ms();
        let r = c.submit(&e, vec![env.clone()]).await;
        let answered = now_ms();
        at_boundary.push(answered >= boundary(sent) && answered < boundary(sent) + epoch);
        answers.push((r.batches.len(), r.quarantined.len(), r.refused.len()));
        sizes.extend(r.batches.iter().map(|b| b.digests.len()));
        let st = c
            .client
            .package_status(&eid, &pkg_digest(&envs[0].package))
            .await;
        statuses.push(kind(&st.expect("status")));
    }
    let lengths = envs.iter().map(|env| env.package.len()).collect();
    let proofs = (envs.iter())
        .map(|env| env.validity_proof.as_ref().map_or(0, Vec::len))
        .collect();
    let resent = c.reject(&e, vec![envs[0].clone()]).await;
    c.shutdown().await;
    let seen = Seen {
        answer: answers[0],
        at_boundary,
        statuses,
        next: answers[1],
        sizes,
        lengths,
        resent,
    };
    (seen, proofs)
}

/// (g) Acceptance test (ruling RH7) with real proofs: a revote by the watched voter and a vote by
/// someone else look the same to a coercer. Proof sizes are not compared: they vary by a few
/// kilobytes with the hiding randomness alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hidden_revote_leaves_nothing_a_coercer_can_see() {
    let (with, p1) = coerced_run("verified-accept-revote", true).await;
    let (without, p2) = coerced_run("verified-accept-no-revote", false).await;
    // Proof sizes are not equal across runs, but fall in one narrow band whatever the vote.
    let all: Vec<usize> = p1.iter().chain(&p2).copied().collect();
    let (lo, hi) = (all.iter().min().unwrap(), all.iter().max().unwrap());
    assert!(hi - lo <= 32 * 1024, "proof sizes {all:?}");
    assert_eq!(with.answer, (1, 0, 0), "{with:?}");
    assert_eq!(with.at_boundary, vec![true, true], "{with:?}");
    assert_eq!(with.statuses, vec!["logged", "logged"], "{with:?}");
    assert!(
        with.sizes.iter().all(|n| (2..=3).contains(n)),
        "one ballot and one or two dummies per epoch: {with:?}"
    );
    assert_eq!(with.resent, vec![(0, AdmissionError::DuplicatePackage)]);
    assert_eq!(with, without);
}
