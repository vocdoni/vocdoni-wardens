//! Verified tally (README "Verified tally (PoC)"): every ballot carries its STARK, the hub and
//! each warden check it, each warden proves its partial sum with the tally-poc proof, and a voter
//! checks its receipt against data from the hub alone.

mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use ballot::mode::BallotMode;
use ballot::params::Level;
use circuit::validator::StarkValidator;
use common::{Cluster, Election, NoComplaints, Setup, build_ballots, expected_tally, timeouts};
use rand::SeedableRng;
use rand::rngs::StdRng;
use tally_poc::wardens::{WardensTallyProver, WardensTallyVerifier};
use wardens_crypto::{Digest, Fp, SharedKey};
use wardens_protocol::package::{BallotEnvelope, parse_package, pkg_digest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::Consistency;
use wardens_protocol::tally_proof::{TallyEntry, TallyProofError, TallyProver};
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::{AdmissionError, ErrorCode, SubmitBatch};
use wardens_sdk::{
    NotCounted, ReceiptError, SdkError, VerifiedElectionData, VerifyError,
    fetch_verified_election_data, verify_ballot_counted, verify_verified_election,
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
        verified: true,
        timeouts,
        ..Setup::default()
    }
}

/// A long grace, so every partial (or its rejection) lands before the result.
fn patient() -> Option<wardens_hub::HubTimeouts> {
    Some(wardens_hub::HubTimeouts {
        partial_grace: Duration::from_secs(5),
        ..timeouts()
    })
}

/// One ballot per voter `0..n`, votes `(i + f) mod 4`.
fn first_votes(n: usize) -> Vec<(usize, Vec<u64>)> {
    (0..n)
        .map(|i| (i, (0..8).map(|f| (i as u64 + f) % 4).collect()))
        .collect()
}

/// Closes `e`, waits for `Finished` and checks the decoded tally against `ballots`.
async fn close_and_tally(c: &Cluster, e: &Election, ballots: &[(usize, Vec<u64>)]) -> Vec<u64> {
    assert_eq!(c.close(e).await, ElectionState::Closing);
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

/// ν = 5, θ = 3, 12 weighted voters at L0 in verified mode: three batches (the third holds two
/// revotes), unanimous freeze, five proven partial sums, the SDK's verified tally, every voter's
/// receipt, each check auditing every ballot proof with the SDK.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_tally_and_voter_receipts() {
    let t0 = Instant::now();
    let c = Cluster::start_with("verified", NU, verified(patient())).await;
    let mut rng = StdRng::seed_from_u64(0xF0_12);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, Level::L0, &WEIGHTS)).await;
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

    let mut bare = envelopes[0].clone();
    bare.validity_proof = None;
    assert_eq!(
        c.reject(&e, vec![bare]).await,
        vec![(0, AdmissionError::InvalidProof)]
    );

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
        &NoComplaints,
        audit,
    )
    .await
    .expect("verify verified election");
    eprintln!("verified election with ballot audit in {:?}", t.elapsed());
    assert_eq!(out.state, ElectionState::Finished);
    assert_eq!(out.tally, tally);
    assert_eq!(out.partials, usize::from(NU));
    assert_eq!(out.consistency, Consistency::Consistent);

    let t = Instant::now();
    let data = fetch_verified_election_data(&c.client, &e.id(), true, &NoComplaints)
        .await
        .expect("fetch");
    assert_eq!(data.evidence.proofs.len(), usize::from(NU));
    let proofs = data.evidence.ballot_proofs.as_ref().expect("ballot proofs");
    assert_eq!(proofs.iter().map(Vec::len).sum::<usize>(), envelopes.len());
    let check_with = |d: &VerifiedElectionData, v: Option<&dyn BallotValidator>, r: &Digest| {
        verify_ballot_counted(
            &c.trusted,
            &e.policy.wardens,
            r,
            d,
            &WardensTallyVerifier,
            &NoComplaints,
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
    let proof = &mut tampered.evidence.ballot_proofs.as_mut().expect("proofs")[1][2];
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
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_lying_wardens_are_rejected() {
    let slot = Slot::default();
    let setup = Setup {
        provers: vec![
            (1, Arc::new(ShiftedSumProver)),
            (2, Arc::new(Recording(slot.clone()))),
            (3, Arc::new(Replaying(slot))),
        ],
        tamper_partial: vec![1],
        ..verified(patient())
    };
    let c = Cluster::start_with("verified-lying", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_13);
    let e = (c.create_election(
        &mut rng,
        THETA,
        mode(),
        MAX_WEIGHT,
        Level::L0,
        &WEIGHTS[..6],
    ))
    .await;
    let ballots = first_votes(6);
    let envelopes = build_ballots(&e, &ballots, 300);
    c.submit(&e, envelopes.into_iter().map(|(env, _)| env).collect())
        .await;
    let tally = close_and_tally(&c, &e, &ballots).await;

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
        &NoComplaints,
        None,
    )
    .await
    .expect("verify verified election");
    assert_eq!((out.tally, out.partials), (tally, 3));
    c.shutdown().await;
}

/// A hub that alters one bit of `e` in its custody offer (package bytes changed, original
/// proof) gets no ack: each warden's `StarkValidator` refuses the batch.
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
    let e = (c.create_election(
        &mut rng,
        THETA,
        mode(),
        MAX_WEIGHT,
        Level::L0,
        &WEIGHTS[..2],
    ))
    .await;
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
    let e = (c.create_election(
        &mut rng,
        THETA,
        mode(),
        MAX_WEIGHT,
        Level::L0,
        &WEIGHTS[..3],
    ))
    .await;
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
        (audit.check(&e.policy.wardens, &pkg, env.validity_proof.as_deref())).expect("valid proof");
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
