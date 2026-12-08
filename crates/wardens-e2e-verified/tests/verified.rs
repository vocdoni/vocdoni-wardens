//! Verified tally (README "Verified tally (PoC)"): every ballot carries its STARK, the hub and
//! each warden check it, a package is rejected at admission or excluded at the freeze only with
//! a complaint proof, each warden proves its partial sum with the tally-poc proof, and a voter
//! checks its receipt against hub data.

mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use ballot::mode::BallotMode;
use circuit::circuit::ProveError;
use circuit::validator::StarkValidator;
use circuit::voter::build_ballot;
use common::{
    Cluster, Edit, Election, Setup, build_ballots, build_edited_ballots, expected_tally, timeouts,
    wait_until,
};
use complaint::wardens::{WardensComplaintProver, WardensComplaintVerifier};
use rand::SeedableRng;
use rand::rngs::StdRng;
use tally_poc::wardens::{WardensTallyProver, WardensTallyVerifier};
use wardens_crypto::{Ciphertext, Digest, Fp, KemSeed, SharedKey, UserSigningKey, ballot_ctx};
use wardens_protocol::complaint::{ComplaintError, ComplaintProver, ComplaintVerifier};
use wardens_protocol::package::{BallotEnvelope, PackageLayout, parse_package, pkg_digest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::Consistency;
use wardens_protocol::tally_proof::{TallyEntry, TallyProofError, TallyProver};
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::{AdmissionError, ErrorCode, PackageStatus, SubmitBatch};
use wardens_sdk::{
    NotCounted, ReceiptError, SdkError, VerifiedElectionData, VerifyError,
    fetch_verified_election_data, verify_ballot_counted, verify_ballot_counted_online,
    verify_rejection, verify_verified_election,
};

const NU: u8 = 5;
const THETA: u8 = 3;
const WEIGHTS: [u64; 12] = [1, 3, 1, 10, 2, 1, 5, 1, 7, 1, 4, 2];
const MAX_WEIGHT: u64 = 10;

fn mode() -> BallotMode {
    BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 16,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    }
}

fn verified(timeouts: Option<wardens_hub::HubTimeouts>) -> Setup {
    Setup {
        timeouts,
        ..Setup::default()
    }
}

/// One ballot per voter `0..n`, votes `(i + f) mod 4`.
fn first_votes(n: usize) -> Vec<(usize, Vec<u64>)> {
    (0..n)
        .map(|i| (i, (0..8).map(|f| (i as u64 + f) % 4).collect()))
        .collect()
}

/// Closes `e`, waits for `Finished` and checks the decoded tally against `ballots`.
async fn close_and_tally(c: &Cluster, e: &Election, ballots: &[(usize, Vec<u64>)]) -> Vec<u64> {
    close(c, e).await;
    tally_of(c, e, ballots).await
}

async fn close(c: &Cluster, e: &Election) {
    // `Ready` while held packages are still re-offered; the close then follows on its own.
    let state = c.close(e).await;
    assert!(
        matches!(state, ElectionState::Closing | ElectionState::Ready),
        "{state:?}"
    );
}

/// Waits for `Finished` and checks the decoded tally against `ballots`.
async fn tally_of(c: &Cluster, e: &Election, ballots: &[(usize, Vec<u64>)]) -> Vec<u64> {
    let r = c.wait_terminal(e, Duration::from_secs(120)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let tally = r.result.expect("result").tally;
    let fields = (e.policy.packing())
        .decode_tally(mode().num_fields, &tally)
        .expect("decode tally");
    assert_eq!(fields, expected_tally(e, ballots));
    tally
}

/// An auditor's own `StarkValidator` for `e`, so ballot validity does not rest on the wardens.
fn auditor(e: &Election) -> StarkValidator {
    let v = StarkValidator::new();
    v.register(e.policy.clone()).expect("register");
    v
}

/// The forged envelopes of `verified_tally_and_voter_receipts`, each with the error it must get.
fn forgeries(
    e: &Election,
    honest: &[BallotEnvelope],
    rng: &mut StdRng,
) -> Vec<(&'static str, BallotEnvelope, AdmissionError)> {
    let votes = [1, 1, 1, 1, 0, 0, 0, 0];
    let mut other = honest[1].clone();
    other.validity_proof = honest[0].validity_proof.clone();
    let mut bare = honest[2].clone();
    bare.validity_proof = None;
    // Voter 5's census weight is 1.
    let v = &e.voters[5];
    let heavy = build_ballot(&e.circuit, &e.keys, &v.sk, &votes, 3, rng).expect("weight 3");
    let late = UserSigningKey::generate(rng);
    let outsider =
        build_ballot(&e.circuit, &e.keys, &late, &votes, 1, rng).expect("outsider ballot");
    let mut unsigned = honest[3].clone();
    unsigned.voter_sig[17] ^= 1;
    use AdmissionError::{BadVoterSignature, InvalidProof, NotInCensus};
    vec![
        ("another voter's proof", other, InvalidProof),
        ("no proof", bare, InvalidProof),
        ("proof for another weight", heavy, InvalidProof),
        ("not in census", outsider, NotInCensus),
        ("bad voter signature", unsigned, BadVoterSignature),
    ]
}

/// ν = 5, θ = 3, 12 weighted voters in verified mode: five forged envelopes refused at admission,
/// three batches (the third holds two revotes), unanimous freeze, the proven partial sums, the
/// SDK's verified tally, every voter's receipt, each check auditing every ballot proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_tally_and_voter_receipts() {
    let t0 = Instant::now();
    let c = Cluster::start_with("verified", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_12);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS)).await;
    assert!(e.policy.wardens.verified());
    eprintln!(
        "cluster and verified election ready ({} lanes): {:?}",
        e.policy.wardens.num_fields,
        t0.elapsed()
    );

    let mut ballots = first_votes(WEIGHTS.len());
    ballots.push((3, vec![3, 3, 3, 3, 0, 0, 0, 0]));
    ballots.push((8, vec![0, 0, 0, 0, 3, 3, 3, 3]));
    let t = Instant::now();
    let envelopes: Vec<BallotEnvelope> = build_ballots(&e, &ballots, 200)
        .into_iter()
        .map(|(env, _)| env)
        .collect();
    eprintln!("{} ballot proofs in {:?}", envelopes.len(), t.elapsed());

    let forged = tokio::task::block_in_place(|| forgeries(&e, &envelopes, &mut rng));
    // Each alone in its batch, so the hub judges only it.
    for (what, env, want) in forged {
        assert_eq!(c.reject(&e, vec![env]).await, vec![(0, want)], "{what}");
    }

    let t = Instant::now();
    let n = WEIGHTS.len();
    for batch in [&envelopes[..n / 2], &envelopes[n / 2..n], &envelopes[n..]] {
        c.submit(&e, batch.to_vec()).await;
    }
    eprintln!("3 verified batches admitted in {:?}", t.elapsed());

    let t = Instant::now();
    let tally = close_and_tally(&c, &e, &ballots).await;
    eprintln!("close, freeze and proven tally in {:?}", t.elapsed());

    // Every Ready is in the freeze; the certificate stops at the quorum r = 4 of ν = 5, θ = 3.
    let freeze = c.client.freeze(&e.id()).await.expect("freeze");
    assert_eq!(freeze.summary.expect("freeze").ready_indices.len(), 5);
    assert_eq!(freeze.certificate.expect("certificate").acks.len(), 4);
    let audit = auditor(&e);
    let audit: Option<&dyn BallotValidator> = Some(&audit);
    let t = Instant::now();
    let out = verify_verified_election(
        &c.client,
        &e.id(),
        &c.trusted,
        &WardensTallyVerifier,
        &WardensComplaintVerifier,
        audit,
    )
    .await
    .expect("verify verified election");
    eprintln!("verified election with ballot audit in {:?}", t.elapsed());
    assert_eq!(out.state, ElectionState::Finished);
    assert_eq!(out.tally, tally);
    // The hub finishes on the θ-th proven sum; more only when they arrived at once.
    let consistency = match out.partials {
        3 => Consistency::NoCrossCheck,
        4 | 5 => Consistency::Consistent,
        n => panic!("{n} partials"),
    };
    assert_eq!(out.consistency, consistency);

    let t = Instant::now();
    let data = fetch_verified_election_data(&c.client, &e.id(), true)
        .await
        .expect("fetch");
    assert_eq!(data.evidence.proofs.len(), out.partials);
    let logged = data.data.batches.iter().flatten();
    let proved = logged.filter(|env| env.validity_proof.is_some()).count();
    assert_eq!(proved, envelopes.len());
    let check_with = |d: &VerifiedElectionData, v: Option<&dyn BallotValidator>, r: &Digest| {
        verify_ballot_counted(
            &c.trusted,
            &e.policy.wardens,
            r,
            d,
            &WardensTallyVerifier,
            &WardensComplaintVerifier,
            v,
        )
    };
    let check = |receipt: &Digest| check_with(&data, audit, receipt);
    // Each voter's last envelope is counted, the two overwritten ones are not.
    let mut last = vec![None; n];
    for ((i, _), env) in ballots.iter().zip(&envelopes) {
        last[*i] = Some(pkg_digest(&env.package));
    }
    for (i, receipt) in last.iter().enumerate() {
        let counted = check(&receipt.expect("voted")).expect("counted");
        assert_eq!(counted.tally, tally, "voter {i}");
    }
    for overwritten in [3, 8] {
        assert_eq!(
            check(&pkg_digest(&envelopes[overwritten].package)),
            Err(ReceiptError::NotCounted(NotCounted::Superseded))
        );
    }
    assert_eq!(check(&[0x5A; 32]), Err(ReceiptError::NotFound));
    eprintln!("{} audited receipt checks in {:?}", n + 3, t.elapsed());

    // A mirror serving one altered ballot proof: only the ballot audit notices.
    let mut tampered = data.clone();
    let proof = (tampered.data.batches[1][2].validity_proof.as_mut()).expect("proof");
    let mid = proof.len() / 2;
    proof[mid] ^= 1;
    let mine = last[0].expect("voted");
    assert!(check_with(&tampered, None, &mine).is_ok());
    assert!(
        matches!(
            check_with(&tampered, audit, &mine),
            Err(ReceiptError::Verify(VerifyError::BallotProof {
                batch_no: 1,
                ..
            }))
        ),
        "{:?}",
        check_with(&tampered, audit, &mine)
    );
    eprintln!("total {:?}", t0.elapsed());
    c.shutdown().await;
}

/// With `cost_from_weight` the cost limit is the census weight the hub and the
/// wardens supply. Weights 1 and 3 each spend their whole weight and are counted; a weight-1
/// voter's ballot of cost 3, validly proved for weight 3, is refused at admission.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_cost_from_weight_is_the_census_weight() {
    let c = Cluster::start_with("verified-cost-weight", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_1F);
    let cost_mode = BallotMode {
        max_value_sum: 0,
        cost_from_weight: true,
        weighted: false,
        ..mode()
    };
    let e = (c.create_election(&mut rng, THETA, cost_mode, 3, &[1, 3, 3, 1])).await;
    let ballots = vec![
        (0, vec![1, 0, 0, 0, 0, 0, 0, 0]),
        (1, vec![1, 1, 1, 0, 0, 0, 0, 0]),
        (2, vec![0, 0, 3, 0, 0, 0, 0, 0]),
        (3, vec![0, 0, 0, 0, 0, 0, 0, 1]),
    ];
    let envelopes: Vec<BallotEnvelope> = build_ballots(&e, &ballots, 700)
        .into_iter()
        .map(|(env, _)| env)
        .collect();
    let (v, over) = (&e.voters[3], [1, 1, 1, 0, 0, 0, 0, 0]);
    let refused = build_ballot(&e.circuit, &e.keys, &v.sk, &over, v.weight, &mut rng);
    assert!(refused.is_err(), "cost 3 at weight 1: {refused:?}");
    let refused = build_ballot(&e.circuit, &e.keys, &v.sk, &over, 4, &mut rng);
    assert!(matches!(refused, Err(ProveError::Weight)), "{refused:?}");
    let forged =
        build_ballot(&e.circuit, &e.keys, &v.sk, &over, 3, &mut rng).expect("proof at weight 3");
    assert_eq!(
        c.reject(&e, vec![forged]).await,
        vec![(0, AdmissionError::InvalidProof)]
    );
    c.submit(&e, envelopes).await;
    let tally = close_and_tally(&c, &e, &ballots).await;
    let out = verify_verified_election(
        &c.client,
        &e.id(),
        &c.trusted,
        &WardensTallyVerifier,
        &WardensComplaintVerifier,
        Some(&auditor(&e)),
    )
    .await
    .expect("verify verified election");
    assert_eq!(out.tally, tally);
    c.shutdown().await;
}

/// Proves the true sums while its node signs field 0 plus one (`tamper_partial`).
struct ShiftedSumProver;

impl TallyProver for ShiftedSumProver {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        csd: &Digest,
        entries: &[TallyEntry],
        keys: &[SharedKey],
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let mut real = sums.to_vec();
        real[0] -= Fp::from(1u8);
        WardensTallyProver.prove(params, index, csd, entries, keys, &real)
    }
}

type Slot = Arc<(Mutex<Option<Vec<u8>>>, Condvar)>;

/// An honest warden's prover that also hands its proof to [`Replaying`].
struct Recording(Slot);

impl TallyProver for Recording {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        csd: &Digest,
        entries: &[TallyEntry],
        keys: &[SharedKey],
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let proof = WardensTallyProver.prove(params, index, csd, entries, keys, sums)?;
        let (slot, ready) = &*self.0;
        *slot.lock().expect("slot") = Some(proof.clone());
        ready.notify_all();
        Ok(proof)
    }
}

type Gate = Arc<(Mutex<bool>, Condvar)>;

/// An honest prover that returns its proof only once the gate opens (or after 120 s).
struct Gated(Gate);

impl TallyProver for Gated {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        csd: &Digest,
        entries: &[TallyEntry],
        keys: &[SharedKey],
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let proof = WardensTallyProver.prove(params, index, csd, entries, keys, sums)?;
        let (open, cv) = &*self.0;
        let guard = open.lock().expect("gate");
        drop(cv.wait_timeout_while(guard, Duration::from_secs(120), |o| !*o));
        Ok(proof)
    }
}

/// A warden that publishes its true sums with another warden's valid proof.
struct Replaying(Slot);

impl TallyProver for Replaying {
    fn prove(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &Digest,
        _: &[TallyEntry],
        _: &[SharedKey],
        _: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let (slot, ready) = &*self.0;
        let guard = slot.lock().expect("slot");
        let (guard, _) = ready
            .wait_timeout_while(guard, Duration::from_secs(60), |p| p.is_none())
            .expect("slot");
        (guard.clone()).ok_or_else(|| TallyProofError::Prover("no proof to replay".into()))
    }
}

/// Warden 1 signs a sum shifted by one with the proof of its true sum, warden 3 replays warden
/// 2's proof: the hub rejects both partials and the tally from wardens 2, 4 and 5 verifies.
/// Wardens 4 and 5 publish only after both rejections, since the θ-th proven sum ends the tally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_lying_wardens_are_rejected() {
    let slot = Slot::default();
    let gate = Gate::default();
    let setup = Setup {
        provers: vec![
            (1, Arc::new(ShiftedSumProver)),
            (2, Arc::new(Recording(slot.clone()))),
            (3, Arc::new(Replaying(slot))),
            (4, Arc::new(Gated(gate.clone()))),
            (5, Arc::new(Gated(gate.clone()))),
        ],
        tamper_partial: vec![1],
        ..verified(None)
    };
    let c = Cluster::start_with("verified-lying", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_13);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..6])).await;
    let ballots = first_votes(6);
    let envelopes = build_ballots(&e, &ballots, 300);
    c.submit(&e, envelopes.into_iter().map(|(env, _)| env).collect())
        .await;
    close(&c, &e).await;
    let sql = "SELECT COUNT(*) FROM rejected_partials";
    wait_until(
        "two rejected partials",
        Duration::from_secs(120),
        || async { (hub_count(&c, sql) == 2).then_some(()) },
    )
    .await;
    let (open, cv) = &*gate;
    *open.lock().expect("gate") = true;
    cv.notify_all();
    let tally = tally_of(&c, &e, &ballots).await;

    let r = c.client.result(&e.id()).await.expect("result");
    let accepted: BTreeSet<u8> = r.partials.iter().map(|p| p.index).collect();
    assert_eq!(accepted, BTreeSet::from([2, 4, 5]));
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
        assert!(
            c.client
                .tally_proof(&e.id(), *i)
                .await
                .expect("get")
                .is_none()
        );
    }
    let out = verify_verified_election(
        &c.client,
        &e.id(),
        &c.trusted,
        &WardensTallyVerifier,
        &WardensComplaintVerifier,
        None,
    )
    .await
    .expect("verify verified election");
    assert_eq!((out.tally, out.partials), (tally, 3));
    c.shutdown().await;
}

/// A hub that alters one bit of `e` in its custody offer (package bytes changed, original
/// signature and proof) gets no ack: each warden refuses the batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_altered_e_gets_no_custody() {
    let setup = Setup {
        alter_offered_e: true,
        ..verified(Some(wardens_hub::HubTimeouts {
            ack_timeout: Duration::from_secs(5),
            ..timeouts()
        }))
    };
    let c = Cluster::start_with("verified-altered-e", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_14);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..2])).await;
    let envelopes = build_ballots(&e, &first_votes(2), 400);
    let req = SubmitBatch {
        election_id: e.id(),
        envelopes: envelopes.into_iter().map(|(env, _)| env).collect(),
    };
    match c.client.submit_batch(&req).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::InsufficientCustody, "{a:?}"),
        other => panic!("expected InsufficientCustody, got {other:?}"),
    }
    assert!(c.client.log(&e.id()).await.expect("log").entries.is_empty());
    c.shutdown().await;
}

/// A hub that appends voter 0's first package, with its valid ballot proof, to the batch that
/// carries the voter's re-vote: the wardens refuse the replay, so the re-vote gets no custody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_replayed_package_is_refused() {
    let setup = Setup {
        replay_logged: true,
        ..verified(Some(wardens_hub::HubTimeouts {
            ack_timeout: Duration::from_secs(5),
            ..timeouts()
        }))
    };
    let c = Cluster::start_with("verified-replay", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_15);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..3])).await;
    let mut ballots = first_votes(3);
    ballots.push((0, vec![3, 3, 3, 3, 0, 0, 0, 0]));
    let envelopes: Vec<BallotEnvelope> = build_ballots(&e, &ballots, 500)
        .into_iter()
        .map(|(env, _)| env)
        .collect();
    c.submit(&e, envelopes[..3].to_vec()).await;
    // Both the replayed package and the re-vote carry valid proofs: the refusal is the replay rule.
    let audit = auditor(&e);
    for env in [&envelopes[0], &envelopes[3]] {
        let pkg = parse_package(&e.policy.wardens, &env.package).expect("package");
        let w = e.weight_of(&pkg.voter_id);
        (audit.check(&e.policy.wardens, &pkg, w, env.validity_proof.as_deref()))
            .expect("valid proof");
    }
    let req = SubmitBatch {
        election_id: e.id(),
        envelopes: vec![envelopes[3].clone()],
    };
    match c.client.submit_batch(&req).await {
        Err(SdkError::Api(a)) => assert_eq!(a.code, ErrorCode::InsufficientCustody, "{a:?}"),
        other => panic!("expected InsufficientCustody, got {other:?}"),
    }
    assert_eq!(c.client.log(&e.id()).await.expect("log").entries.len(), 1);
    c.shutdown().await;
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
    wait_until(what, Duration::from_secs(120), || async move {
        pick(client.package_status(&eid, d).await.ok()?)
    })
    .await
}

/// At admission, voters 6-8 send fresh, flipped and copied (from voter 0) `ct_i` to
/// wardens {1, 2}, {3, 4} and {4, 5}. The six honest ballots of the batch are logged at once, each
/// bad one is rejected by a real complaint proof during voting, and voter 0 is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_bad_ciphertexts_are_rejected_at_admission_by_proven_complaints() {
    let t0 = Instant::now();
    let c = Cluster::start_with("verified-complaints", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_1A);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..9])).await;
    let honest_votes = first_votes(6);
    let honest: Vec<BallotEnvelope> = build_ballots(&e, &honest_votes, 600)
        .into_iter()
        .map(|(env, _)| env)
        .collect();
    let bad = build_edited_ballots(
        &e,
        &[
            (6, bad_votes(), fresh_ct(&e, &[1, 2])),
            (7, bad_votes(), flip_ct(&e, &[3, 4])),
            (8, bad_votes(), copy_ct(&e, &honest[0].package, &[4, 5])),
        ],
        610,
    );
    let audit = auditor(&e);
    for env in &bad {
        let pkg = parse_package(&e.policy.wardens, &env.package).expect("package");
        let w = e.weight_of(&pkg.voter_id);
        (audit.check(&e.policy.wardens, &pkg, w, env.validity_proof.as_deref()))
            .expect("valid proof");
    }
    eprintln!("9 ballot proofs in {:?}", t0.elapsed());
    let targets: [&[u8]; 3] = [&[1, 2], &[3, 4], &[4, 5]];
    let mut all = honest.clone();
    all.extend(bad.iter().cloned());
    let t = Instant::now();
    let r = c.submit(&e, all).await;
    eprintln!(
        "batch with three NACKed packages committed in {:?}",
        t.elapsed()
    );
    assert_eq!(r.certificate.k, 6, "the honest packages are logged at once");
    assert!(r.refused.is_empty());
    let mut held = r.quarantined.clone();
    held.sort_unstable();
    let mut want: Vec<Digest> = bad.iter().map(|b| pkg_digest(&b.package)).collect();
    want.sort_unstable();
    assert_eq!(held, want);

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
    // Rejected for good: the package cannot be submitted again.
    assert_eq!(
        c.reject(&e, vec![bad[0].clone()]).await,
        vec![(0, AdmissionError::DuplicatePackage)]
    );

    let t = Instant::now();
    let tally = close_and_tally(&c, &e, &honest_votes).await;
    eprintln!("close, freeze and proven tally in {:?}", t.elapsed());
    let data = fetch_verified_election_data(&c.client, &e.id(), true)
        .await
        .expect("fetch");
    let req = data.evidence.request.as_ref().expect("freeze request");
    assert!(req.set.excluded.is_empty());
    assert!(
        req.readys.iter().all(|r| r.digests().next().is_none()),
        "no complaint left for the close"
    );

    let audit: Option<&dyn BallotValidator> = Some(&audit);
    let out = verify_verified_election(
        &c.client,
        &e.id(),
        &c.trusted,
        &WardensTallyVerifier,
        &cv,
        audit,
    )
    .await
    .expect("verify verified election");
    assert_eq!((out.state, out.excluded), (ElectionState::Finished, 0));
    assert_eq!(out.tally, tally);
    let check = |receipt: &[u8]| {
        verify_ballot_counted(
            &c.trusted,
            &e.policy.wardens,
            &pkg_digest(receipt),
            &data,
            &WardensTallyVerifier,
            &cv,
            audit,
        )
    };
    for env in &bad {
        assert_eq!(check(&env.package), Err(ReceiptError::NotFound));
    }
    for (i, env) in honest.iter().enumerate() {
        let counted = check(&env.package).expect("counted");
        assert_eq!(counted.tally, tally, "voter {i}");
    }
    eprintln!("total {:?}", t0.elapsed());
    c.shutdown().await;
}

/// Warden 1 NACKs voter 0's honest package at custody and uploads a forged complaint (a valid
/// proof for another `h`). The hub refuses it, so nothing rejects the package; after
/// `quarantine_timeout` the hub offers it again, the other wardens ack, and voter 0 is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_lying_nack_is_readmitted_after_the_quarantine_timeout() {
    const LIAR: u8 = 1;
    let forged = Forged::default();
    let setup = Setup {
        nack_openable: vec![LIAR],
        complaint_provers: vec![(LIAR, Arc::new(ForgingProver(forged.clone())))],
        ..verified(Some(wardens_hub::HubTimeouts {
            quarantine_timeout: Duration::from_secs(3),
            ..timeouts()
        }))
    };
    let c = Cluster::start_with("verified-lying-nack", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_1D);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..4])).await;
    let ballots = first_votes(4);
    let envelopes: Vec<BallotEnvelope> = build_ballots(&e, &ballots, 900)
        .into_iter()
        .map(|(env, _)| env)
        .collect();
    let d0 = pkg_digest(&envelopes[0].package);
    let r = c.submit(&e, envelopes.clone()).await;
    assert_eq!(r.quarantined, vec![d0]);
    assert_eq!(r.certificate.k, 3);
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
    // The liar did upload a proof: valid for the flipped `h` only.
    let (ct, ctx, h, proof) = forged.lock().expect("slot").clone().expect("forged");
    let ek = e.keys.eks[usize::from(LIAR) - 1].to_bytes();
    let mut other = h;
    other[0] ^= 1;
    let cv = WardensComplaintVerifier;
    let p = &e.policy.wardens;
    cv.verify(p, LIAR, &ek, &ct, &ctx, &other, &proof)
        .expect("valid for the flipped h");
    assert!(cv.verify(p, LIAR, &ek, &ct, &ctx, &h, &proof).is_err());
    let counted = verify_ballot_counted_online(
        &c.client,
        &e.id(),
        &c.trusted,
        &e.policy.wardens,
        &d0,
        &WardensTallyVerifier,
        &cv,
        None,
    )
    .await
    .expect("fetch")
    .expect("voter 0 is counted");
    assert_eq!(counted.tally, tally);
    c.shutdown().await;
}

/// The residual path: warden 5 is down while voters 4 and 5, whose packages only warden 5
/// cannot open, are logged with the other four acks. Back, warden 5 catches up and proves both
/// complaints during voting; the freeze excludes the two packages and the election finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_package_bad_for_an_offline_warden_is_excluded_by_its_catch_up_complaint() {
    const OFFLINE: u8 = 5;
    let mut c = Cluster::start_with("verified-residual", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_1E);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..6])).await;
    let honest_votes = first_votes(4);
    let honest: Vec<BallotEnvelope> = build_ballots(&e, &honest_votes, 1000)
        .into_iter()
        .map(|(env, _)| env)
        .collect();
    let bad = build_edited_ballots(
        &e,
        &[
            (4, bad_votes(), fresh_ct(&e, &[OFFLINE])),
            (5, bad_votes(), flip_ct(&e, &[OFFLINE])),
        ],
        1010,
    );
    let [da, db] = [0, 1].map(|k| pkg_digest(&bad[k].package));
    c.stop_warden(OFFLINE).await;
    let mut all = honest.clone();
    all.extend(bad.iter().cloned());
    let r = c.submit(&e, all).await;
    assert!(r.quarantined.is_empty(), "wardens 1-4 open every package");
    assert_eq!(r.certificate.k, 6);

    let t = Instant::now();
    c.restart_warden(OFFLINE).await;
    let sql = format!("SELECT COUNT(*) FROM complaints WHERE idx = {OFFLINE}");
    wait_until(
        "both complaints uploaded during voting",
        Duration::from_secs(120),
        || async { (hub_count(&c, &sql) == 2).then_some(()) },
    )
    .await;
    eprintln!("catch-up and two complaints in {:?}", t.elapsed());
    let state = c.client.election(&e.id()).await.expect("election").state;
    assert_eq!(state, ElectionState::Ready);
    let tally = close_and_tally(&c, &e, &honest_votes).await;

    let cv = WardensComplaintVerifier;
    let data = fetch_verified_election_data(&c.client, &e.id(), false)
        .await
        .expect("fetch");
    let req = data.evidence.request.as_ref().expect("freeze request");
    let mut x = vec![da, db];
    x.sort_unstable();
    assert_eq!(req.set.excluded, x);
    let r5 = req
        .readys
        .iter()
        .find(|r| r.index == OFFLINE)
        .expect("ready");
    assert_eq!(
        r5.digests().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([da, db])
    );
    assert_eq!(
        data.evidence
            .complaints
            .keys()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([(OFFLINE, da), (OFFLINE, db)])
    );
    let out = verify_verified_election(
        &c.client,
        &e.id(),
        &c.trusted,
        &WardensTallyVerifier,
        &cv,
        None,
    )
    .await
    .expect("verify verified election");
    assert_eq!((out.state, out.excluded), (ElectionState::Finished, 2));
    assert_eq!(out.tally, tally);

    let check = |d: &VerifiedElectionData, receipt: &[u8]| {
        verify_ballot_counted(
            &c.trusted,
            &e.policy.wardens,
            &pkg_digest(receipt),
            d,
            &WardensTallyVerifier,
            &cv,
            None,
        )
    };
    for env in &bad {
        assert_eq!(
            check(&data, &env.package),
            Err(ReceiptError::NotCounted(NotCounted::Excluded))
        );
    }
    for (i, env) in honest.iter().enumerate() {
        let counted = check(&data, &env.package).expect("counted");
        assert_eq!(counted.tally, tally, "voter {i}");
    }
    // The voter's online check, which streams the complaint proofs, agrees.
    for (env, counted) in [(&bad[0], false), (&honest[0], true)] {
        let r = verify_ballot_counted_online(
            &c.client,
            &e.id(),
            &c.trusted,
            &e.policy.wardens,
            &pkg_digest(&env.package),
            &WardensTallyVerifier,
            &cv,
            None,
        )
        .await
        .expect("fetch");
        match (r, counted) {
            (Ok(r), true) => assert_eq!(r.tally, tally),
            (Err(e), false) => assert_eq!(e, ReceiptError::NotCounted(NotCounted::Excluded)),
            (r, _) => panic!("{r:?}"),
        }
    }

    // The fetched data holds the hub's proofs; one moved to the other excluded package fails.
    let mut held = data.clone();
    for d in [da, db] {
        let proof = (c.client.complaint(&e.id(), OFFLINE, &d).await).expect("proof");
        assert_eq!(held.evidence.complaints[&(OFFLINE, d)], proof);
    }
    assert!(check(&held, &honest[0].package).is_ok());
    let moved = held.evidence.complaints[&(OFFLINE, da)].clone();
    held.evidence.complaints.insert((OFFLINE, db), moved);
    assert!(
        matches!(
            check(&held, &honest[0].package),
            Err(ReceiptError::Verify(VerifyError::Tally(_)))
        ),
        "{:?}",
        check(&held, &honest[0].package)
    );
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

/// Warden 2 lists voter 0's package, which it can open, with a forged complaint. The hub
/// refuses its Ready and complaint, freezes from the other four, and voter 0 is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_forged_complaint_is_refused() {
    const LIAR: u8 = 2;
    let forged = Forged::default();
    let setup = Setup {
        complaint_provers: vec![(LIAR, Arc::new(ForgingProver(forged.clone())))],
        list_openable: vec![LIAR],
        ..verified(Some(wardens_hub::HubTimeouts {
            report_timeout: Duration::from_secs(3),
            ..timeouts()
        }))
    };
    let c = Cluster::start_with("verified-forged-complaint", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_1B);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..4])).await;
    let ballots = first_votes(4);
    let envelopes: Vec<BallotEnvelope> = build_ballots(&e, &ballots, 700)
        .into_iter()
        .map(|(env, _)| env)
        .collect();
    c.submit(&e, envelopes.clone()).await;
    let tally = close_and_tally(&c, &e, &ballots).await;

    // The forgery is a valid proof, of the statement with the flipped `h` only.
    let (ct, ctx, h, proof) = forged.lock().expect("slot").clone().expect("forged");
    let ek = e.keys.eks[usize::from(LIAR) - 1].to_bytes();
    let mut other = h;
    other[0] ^= 1;
    let cv = WardensComplaintVerifier;
    let p = &e.policy.wardens;
    cv.verify(p, LIAR, &ek, &ct, &ctx, &other, &proof)
        .expect("valid for the flipped h");
    assert!(cv.verify(p, LIAR, &ek, &ct, &ctx, &h, &proof).is_err());
    let victim = envelopes
        .iter()
        .find(|env| {
            let pkg = parse_package(p, &env.package).expect("package");
            ballot_ctx(&pkg.election_id, &pkg.voter_id, &pkg.nonce) == ctx
        })
        .expect("the listed package is an honest one");

    let freeze = c.client.freeze(&e.id()).await.expect("freeze");
    let summary = freeze.summary.expect("freeze");
    assert_eq!(summary.ready_indices, vec![1, 3, 4, 5]);
    assert!(summary.set.excluded.is_empty());
    let sql = format!("SELECT COUNT(*) FROM complaints WHERE idx = {LIAR}");
    assert_eq!(hub_count(&c, &sql), 0, "the forged complaint is not stored");
    let sql = format!("SELECT COUNT(*) FROM readys WHERE idx = {LIAR} AND frozen = 1");
    assert_eq!(
        hub_count(&c, &sql),
        0,
        "the lying Ready is not in the freeze"
    );

    let receipt = pkg_digest(&victim.package);
    let counted = verify_ballot_counted_online(
        &c.client,
        &e.id(),
        &c.trusted,
        p,
        &receipt,
        &WardensTallyVerifier,
        &cv,
        None,
    )
    .await
    .expect("fetch")
    .expect("voter 0 is counted");
    assert_eq!(counted.tally, tally);
    c.shutdown().await;
}

/// Warden 5 is down at the close. The other four make the freeze (the quorum r = 4), sign the
/// certificate and prove the tally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_one_warden_down_at_close_finishes_on_the_quorum() {
    let setup = verified(Some(wardens_hub::HubTimeouts {
        report_timeout: Duration::from_secs(3),
        ..timeouts()
    }));
    let mut c = Cluster::start_with("verified-down", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_1C);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..4])).await;
    let ballots = first_votes(4);
    let envelopes: Vec<BallotEnvelope> = build_ballots(&e, &ballots, 800)
        .into_iter()
        .map(|(env, _)| env)
        .collect();
    c.submit(&e, envelopes).await;
    c.stop_warden(5).await;
    let tally = close_and_tally(&c, &e, &ballots).await;

    let freeze = c.client.freeze(&e.id()).await.expect("freeze");
    let summary = freeze.summary.expect("freeze");
    assert_eq!(summary.ready_indices, vec![1, 2, 3, 4]);
    assert!(summary.set.excluded.is_empty());
    let mut signers: Vec<u8> = (freeze.certificate.expect("certificate").acks.iter())
        .map(|a| a.index)
        .collect();
    signers.sort_unstable();
    assert_eq!(signers, vec![1, 2, 3, 4]);
    let audit = auditor(&e);
    let out = verify_verified_election(
        &c.client,
        &e.id(),
        &c.trusted,
        &WardensTallyVerifier,
        &WardensComplaintVerifier,
        Some(&audit),
    )
    .await
    .expect("verify verified election");
    assert_eq!((out.tally, out.excluded), (tally, 0));
    assert!(matches!(out.partials, 3 | 4), "{} partials", out.partials);
    c.shutdown().await;
}
