//! Verified tally (SPEC.md "Verified tally"): every ballot carries its STARK, the
//! hub and each warden check it, a package is rejected at admission or excluded at the freeze
//! only with a complaint proof, each warden publishes the aggregate opening of its commitment
//! sum, and the hub and every auditor check it against the commitments of the counted set.

mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{
    Cluster, Edit, Election, Setup, build_ballots, build_edited_ballots, built, expected_tally,
    receipt, served, timeouts, wait_until,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::fake_ballot_off_polynomial;
use wardens_circuit::circuit::ProveError;
use wardens_circuit::config::ProverConfig;
use wardens_circuit::validator::StarkValidator;
use wardens_circuit::voter::build_ballot;
use wardens_complaint::wardens::{WardensComplaintProver, WardensComplaintVerifier};
use wardens_crypto::lattice::{check, commit, expand_r, opens};
use wardens_crypto::{Ciphertext, Digest, Fp, KemSeed, UserSigningKey, eval_poly, reconstruct};
use wardens_hub::hooks::HubCrashPoint;
use wardens_protocol::complaint::{
    ComplaintClaim, ComplaintError, ComplaintProver, ComplaintVerifier, complaint_inputs,
    decode_complaint, encode_complaint, verify_complaint,
};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::counted_set_digest;
use wardens_protocol::package::{
    BallotEnvelope, CAST_AT_RANGE, Package, PackageLayout, PackageWitness,
    build_package_with_witness, parse_full_package,
};
use wardens_protocol::params::{ElectionParams, voter_id};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tags::sig;
use wardens_protocol::tally::{
    CommitmentSums, Consistency, PartialResult, counted_set, partial_body, tally_partials,
};
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::{AdmissionError, PackageStatus, WardenToHub};
use wardens_sdk::{
    NotCounted, ReceiptError, VerifiedElectionData, VerifyError, fetch_verified_election_data,
    verify_ballot_counted, verify_ballot_counted_online, verify_rejection,
    verify_verified_election, verify_verified_election_data,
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

fn envelopes(e: &Election, ballots: &[(usize, Vec<u64>)], seed: u64) -> Vec<BallotEnvelope> {
    build_ballots(e, ballots, seed)
        .into_iter()
        .map(|(env, _)| env)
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
    let r = c.wait_terminal(e, Duration::from_secs(180)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let tally = r.result.expect("result").tally;
    let fields = (e.policy.packing())
        .decode_tally(e.policy.mode.num_fields, &tally)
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

/// The SDK's full check of `e`, every published aggregate opening included.
async fn audit(
    c: &Cluster,
    e: &Election,
    validator: Option<&dyn BallotValidator>,
) -> wardens_sdk::VerifiedOutcome {
    verify_verified_election(
        &c.client,
        &e.id(),
        &c.trusted,
        &WardensComplaintVerifier,
        validator,
    )
    .await
    .expect("verify verified election")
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
    let mut flipped = honest[4].clone();
    let proof = flipped.validity_proof.as_mut().expect("proof");
    let mid = proof.len() / 2;
    proof[mid] ^= 1;
    // Voter 5's census weight is 1.
    let v = &e.voters[5];
    let heavy = build_ballot(
        &e.circuit,
        &e.keys,
        &v.sk,
        &votes,
        3,
        e.keys.params.start,
        rng,
    )
    .expect("weight 3");
    let late = UserSigningKey::generate(rng);
    let outsider = build_ballot(
        &e.circuit,
        &e.keys,
        &late,
        &votes,
        1,
        e.keys.params.start,
        rng,
    )
    .expect("outsider ballot");
    let mut unsigned = honest[3].clone();
    unsigned.voter_sig[17] ^= 1;
    // Voter 5's shares toward warden 1 moved off the polynomial (each commitment still opens),
    // under the proof of its honest package: no proof of such shares exists, so admission
    // refuses what the tally's cross-check would otherwise have to catch.
    let lanes = vec![0; usize::from(e.keys.params.num_fields)];
    let (start, matrix) = (e.keys.params.start, e.circuit.matrix());
    let mut off = fake_ballot_off_polynomial(&e.keys, matrix, &v.sk, &lanes, &[1], start, rng)
        .expect("off-polynomial ballot");
    off.validity_proof = honest[5].validity_proof.clone();
    use AdmissionError::{BadVoterSignature, InvalidProof, NotInCensus, WeightMismatch};
    vec![
        ("another voter's proof", other, InvalidProof),
        ("no proof", bare, InvalidProof),
        ("one proof bit flipped", flipped, InvalidProof),
        (
            "package and proof for another weight",
            heavy,
            WeightMismatch,
        ),
        ("not in census", outsider, NotInCensus),
        ("bad voter signature", unsigned, BadVoterSignature),
        ("shares off the polynomial", off, InvalidProof),
    ]
}

/// ν = 5, θ = 3, 12 weighted voters in verified mode: seven forged envelopes refused at admission,
/// three batches (the third holds two revotes), unanimous freeze, the aggregate openings, the
/// SDK's verified tally, every voter's receipt, each check auditing every ballot proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_tally_and_voter_receipts() {
    let t0 = Instant::now();
    let c = Cluster::start_with("verified", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_12);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS)).await;
    eprintln!(
        "cluster and verified election ready ({} lanes): {:?}",
        e.policy.wardens.num_fields,
        t0.elapsed()
    );

    let mut ballots = first_votes(WEIGHTS.len());
    ballots.push((3, vec![3, 3, 3, 3, 0, 0, 0, 0]));
    ballots.push((8, vec![0, 0, 0, 0, 3, 3, 3, 3]));
    let t = Instant::now();
    let envelopes = envelopes(&e, &ballots, 200);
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
    assert_ne!(
        expected_tally(&e, &ballots),
        expected_tally(&e, &ballots[..n]),
        "the revotes count"
    );
    eprintln!("close, freeze and tally in {:?}", t.elapsed());

    // Every Ready is in the freeze; the certificate stops at the quorum r = 4 of ν = 5, θ = 3.
    let freeze = c.client.freeze(&e.id()).await.expect("freeze");
    assert_eq!(freeze.summary.expect("freeze").ready_indices.len(), 5);
    assert_eq!(freeze.certificate.expect("certificate").acks.len(), 4);
    let audit_v = auditor(&e);
    let validator: Option<&dyn BallotValidator> = Some(&audit_v);
    let t = Instant::now();
    let out = audit(&c, &e, validator).await;
    eprintln!("verified election with ballot audit in {:?}", t.elapsed());
    assert_eq!(out.state, ElectionState::Finished);
    assert_eq!(out.tally, tally);
    // The hub waits after the θ-th valid aggregate for the others, up to `partial_grace`.
    let consistency = match out.partials {
        3 => Consistency::NoCrossCheck,
        4 | 5 => Consistency::Consistent,
        n => panic!("{n} partials"),
    };
    assert_eq!(out.consistency, consistency);

    // After the proof purge the hub serves the proofs of the counted set only: the two
    // overwritten ballots keep their envelopes (SPEC.md "Retention").
    wait_purged(&c, &e).await;
    let t = Instant::now();
    let data = fetch_verified_election_data(&c.client, &e.id(), true)
        .await
        .expect("fetch");
    assert_eq!(data.data.result.partials.len(), out.partials);
    let logged = data.data.batches.iter().flatten();
    let proved = logged.filter(|env| env.validity_proof.is_some()).count();
    assert_eq!(proved, n);
    assert_eq!(data.data.batches.iter().flatten().count(), envelopes.len());
    let check_with = |d: &VerifiedElectionData, v: Option<&dyn BallotValidator>, r: &Digest| {
        verify_ballot_counted(
            &c.trusted,
            &e.policy.wardens,
            r,
            d,
            &WardensComplaintVerifier,
            v,
        )
    };
    let check = |receipt: &Digest| check_with(&data, validator, receipt);
    // Each voter's last envelope is counted, the two overwritten ones are not.
    let mut last = vec![None; n];
    for ((i, _), env) in ballots.iter().zip(&envelopes) {
        last[*i] = Some(receipt(&e, &env.package));
    }
    for (i, receipt) in last.iter().enumerate() {
        let counted = check(&receipt.expect("voted")).expect("counted");
        assert_eq!(counted.tally, tally, "voter {i}");
    }
    for overwritten in [3, 8] {
        assert_eq!(
            check(&receipt(&e, &envelopes[overwritten].package)),
            Err(ReceiptError::NotCounted(NotCounted::Superseded))
        );
    }
    assert_eq!(check(&[0x5A; 32]), Err(ReceiptError::NotFound));
    eprintln!("{} audited receipt checks in {:?}", n + 3, t.elapsed());

    // A mirror serving one altered ballot proof: only the ballot audit notices. Batch 1's first
    // package is counted, so its proof outlives the purge.
    let mut tampered = data.clone();
    let proof = (tampered.data.batches[1][0].validity_proof.as_mut()).expect("proof");
    let mid = proof.len() / 2;
    proof[mid] ^= 1;
    let mine = last[0].expect("voted");
    assert!(check_with(&tampered, None, &mine).is_ok());
    assert!(
        matches!(
            check_with(&tampered, validator, &mine),
            Err(ReceiptError::Verify(VerifyError::BallotProof {
                batch_no: 1,
                ..
            }))
        ),
        "{:?}",
        check_with(&tampered, validator, &mine)
    );
    eprintln!("total {:?}", t0.elapsed());
    c.shutdown().await;
}

/// AC1 at ν = 16, θ = 9: weighted voters, three revotes, every published aggregate opening
/// checked by the hub and the auditor, and the result equal to the expected tally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_nu16_theta9_weighted_with_revotes() {
    let t0 = Instant::now();
    let c = Cluster::start_with("verified-nu16", 16, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_20);
    let weights: Vec<u64> = (0..10).map(|n| n % 3 + 1).collect();
    let small = BallotMode {
        num_fields: 4,
        max_value_sum: 8,
        ..mode()
    };
    let e = (c.create_election(&mut rng, 9, small, 3, &weights)).await;
    eprintln!("16 wardens and the election ready: {:?}", t0.elapsed());
    let vote = |n: usize, round: usize| -> Vec<u64> {
        (0..4).map(|f| ((n + 2 * f + round) % 3) as u64).collect()
    };
    let mut ballots: Vec<(usize, Vec<u64>)> = (0..10).map(|n| (n, vote(n, 0))).collect();
    ballots.extend([1, 4, 8].map(|n| (n, vote(n, 1))));
    let t = Instant::now();
    let envelopes = envelopes(&e, &ballots, 1600);
    eprintln!(
        "{} ν = 16 ballot proofs in {:?}",
        envelopes.len(),
        t.elapsed()
    );
    for chunk in envelopes.chunks(5) {
        c.submit(&e, chunk.to_vec()).await;
    }
    let tally = close_and_tally(&c, &e, &ballots).await;
    assert_ne!(
        expected_tally(&e, &ballots),
        expected_tally(&e, &ballots[..10]),
        "the revotes count"
    );
    let validator = auditor(&e);
    let out = audit(&c, &e, Some(&validator)).await;
    assert_eq!((out.state, out.tally), (ElectionState::Finished, tally));
    assert!(out.partials >= 9, "{} partials", out.partials);
    eprintln!("total {:?}", t0.elapsed());
    c.shutdown().await;
}

/// ν = 5, θ = 3, weighted voters and revotes. The hub stops at the θ-th valid aggregate, so the ν
/// partials come from the wardens' publish-once rows: each opens its commitment sum (one missing a
/// counted package opens for none) and each of the ten θ-subsets gives the result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_every_theta_subset_gives_the_result() {
    let setup = Setup {
        hub_crash_at: Some(HubCrashPoint::AfterThetaValidPartial),
        ..verified(None)
    };
    let c = Cluster::start_with("verified-subsets", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_17);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..8])).await;
    let mut ballots = first_votes(8);
    ballots.extend([(1, vec![3, 3, 0, 0, 3, 3, 0, 0]), (6, vec![0; 8])]);
    let envelopes = envelopes(&e, &ballots, 1700);
    c.submit(&e, envelopes[..8].to_vec()).await;
    c.submit(&e, envelopes[8..].to_vec()).await;

    // The counted set and its commitment sums, from the hub's log before the close.
    let p = &e.policy.wardens;
    let logged = c.logged(&e).await;
    let log: Vec<_> = logged.iter().map(|(lp, _)| *lp).collect();
    let counted = counted_set(p, &log, &BTreeSet::new()).unwrap();
    assert_eq!(counted.len(), 8);
    let digest = counted_set_digest(&e.id(), &counted);
    let packages: Vec<_> = (counted.iter())
        .map(|lp| {
            let (_, bytes) = (logged.iter().find(|(l, _)| l == lp)).expect("logged");
            served(&e, bytes)
        })
        .collect();
    let sums_of = |pkgs: &[Package]| {
        let mut sums = CommitmentSums::new(p);
        for pkg in pkgs {
            sums.add(pkg).expect("add");
        }
        sums
    };
    let sums = sums_of(&packages);
    let short = sums_of(&packages[1..]);

    close(&c, &e).await;
    let read = |i: u8| -> Option<PartialResult> {
        let row: Vec<u8> = (c.warden_db(i))
            .query_row(
                "SELECT message FROM tally_output WHERE election_id = ?1 AND kind = 'partial'",
                [e.id().as_slice()],
                |r| r.get(0),
            )
            .ok()?;
        match wardens_protocol::wire::decode::<WardenToHub>(&row).expect("stored message") {
            WardenToHub::PartialResult(p) => Some(p),
            other => panic!("warden {i}: {other:?}"),
        }
    };
    let partials = wait_until("every warden's partial", Duration::from_secs(180), || {
        let got: Vec<_> = (1..=NU).filter_map(read).collect();
        async move { (got.len() == usize::from(NU)).then_some(got) }
    })
    .await;
    // A warden stores its partial before sending it, so the hub may still be checking the θ-th.
    let (client, id) = (&c.client, e.id());
    wait_until(
        "the hub to stop after the θ-th valid aggregate",
        Duration::from_secs(60),
        || async move {
            match client.result(&id).await {
                Ok(r) => {
                    assert_eq!(r.state, ElectionState::Tallying, "finished past the stop");
                    None
                }
                Err(_) => Some(()),
            }
        },
    )
    .await;

    let matrix = e.circuit.matrix();
    for pr in &partials {
        pr.verify(p, &c.trusted).expect("signed");
        assert_eq!(pr.counted_set_digest, digest);
        pr.check_aggregate(p, matrix, &digest, &sums)
            .unwrap_or_else(|err| panic!("warden {}: {err}", pr.index));
        assert!(
            matches!(
                pr.check_aggregate(p, matrix, &digest, &short),
                Err(TallyError::BadAggregate { .. })
            ),
            "warden {} opens a sum missing a counted package",
            pr.index
        );
    }
    let want = expected_tally(&e, &ballots);
    let mut subsets = 0;
    for a in 0..5 {
        for b in a + 1..5 {
            for d in b + 1..5 {
                let subset = [&partials[a], &partials[b], &partials[d]].map(Clone::clone);
                let out = tally_partials(p, &subset).expect("tally");
                let fields = (e.policy.packing())
                    .decode_tally(e.policy.mode.num_fields, &out.tally)
                    .expect("decode tally");
                assert_eq!(fields, want, "subset {a} {b} {d}");
                subsets += 1;
            }
        }
    }
    assert_eq!(subsets, 10);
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
    let envelopes = envelopes(&e, &ballots, 700);
    let (v, over) = (&e.voters[3], [1, 1, 1, 0, 0, 0, 0, 0]);
    let refused = build_ballot(
        &e.circuit,
        &e.keys,
        &v.sk,
        &over,
        v.weight,
        e.keys.params.start,
        &mut rng,
    );
    assert!(refused.is_err(), "cost 3 at weight 1: {refused:?}");
    let refused = build_ballot(
        &e.circuit,
        &e.keys,
        &v.sk,
        &over,
        4,
        e.keys.params.start,
        &mut rng,
    );
    assert!(matches!(refused, Err(ProveError::Weight)), "{refused:?}");
    let forged = build_ballot(
        &e.circuit,
        &e.keys,
        &v.sk,
        &over,
        3,
        e.keys.params.start,
        &mut rng,
    )
    .expect("proof at weight 3");
    // Its package binds weight 3; the census says 1.
    assert_eq!(
        c.reject(&e, vec![forged]).await,
        vec![(0, AdmissionError::WeightMismatch)]
    );
    c.submit(&e, envelopes).await;
    let tally = close_and_tally(&c, &e, &ballots).await;
    let out = audit(&c, &e, Some(&auditor(&e))).await;
    assert_eq!(out.tally, tally);
    c.shutdown().await;
}

/// The rejection reasons the hub recorded, by committee index.
fn rejected_partials(c: &Cluster) -> Vec<(u8, String)> {
    let db = rusqlite::Connection::open(&c.hub_db).expect("hub db");
    db.busy_timeout(Duration::from_secs(10))
        .expect("busy timeout");
    db.prepare("SELECT idx, reason FROM rejected_partials ORDER BY idx")
        .expect("query")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("rows")
        .map(|r| r.expect("row"))
        .collect()
}

/// Warden 1 signs `S[0] + 1`, warden 2 `R[0] + 1`; warden 5 is down until the hub has rejected
/// both, so wardens 3 to 5 make the tally. An aggregate re-signed with `R` above the norm bound
/// `count·127` fails the auditor's check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_lying_wardens_are_rejected() {
    // The refused partials are read after Finished (SPEC.md "Retention").
    let setup = Setup {
        tamper_partial: vec![1],
        tamper_partial_r: vec![2],
        hold_purge: true,
        ..verified(None)
    };
    let mut c = Cluster::start_with("verified-lying", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_13);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..6])).await;
    let ballots = first_votes(6);
    c.submit(&e, envelopes(&e, &ballots, 300)).await;
    c.stop_warden(5).await;
    close(&c, &e).await;
    let sql = "SELECT COUNT(*) FROM rejected_partials";
    wait_until(
        "two rejected partials",
        Duration::from_secs(120),
        || async { (hub_count(&c, sql) == 2).then_some(()) },
    )
    .await;
    let state = c.client.election(&e.id()).await.expect("election").state;
    assert_eq!(state, ElectionState::Tallying, "no θ valid aggregates yet");
    c.restart_warden(5).await;
    let tally = tally_of(&c, &e, &ballots).await;

    let r = c.client.result(&e.id()).await.expect("result");
    let accepted: BTreeSet<u8> = r.partials.iter().map(|p| p.index).collect();
    assert_eq!(accepted, BTreeSet::from([3, 4, 5]));
    let rejected = rejected_partials(&c);
    assert_eq!(
        rejected.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        vec![1, 2],
        "{rejected:?}"
    );
    for (i, why) in &rejected {
        assert!(why.contains("does not open"), "warden {i}: {why}");
    }
    let out = audit(&c, &e, None).await;
    assert_eq!((out.tally, out.partials), (tally, 3));

    // Warden 3 re-signs its aggregate with one coefficient of `R` just above the bound.
    let mut data = fetch_verified_election_data(&c.client, &e.id(), false)
        .await
        .expect("fetch");
    let p = &e.policy.wardens;
    let pos = (data.data.result.partials.iter())
        .position(|pr| pr.index == 3)
        .expect("warden 3's partial");
    let mut lie = data.data.result.partials[pos].clone();
    let over = i32::try_from(ballots.len() as u64 * 127 + 1).expect("i32");
    lie.randomness[..4].copy_from_slice(&over.to_le_bytes());
    let sums = lie.field_sums(p).expect("sums");
    let body = partial_body(
        &lie.election_id,
        lie.index,
        &lie.manifest_head,
        &lie.exclusion_digest,
        &lie.counted_set_digest,
        &sums,
        &lie.randomness,
    );
    lie.sig = (c.warden_key(3).sign(sig::PARTIAL, &body, &mut rng)).expect("sign");
    lie.verify(p, &c.trusted).expect("a valid signature");
    data.data.result.partials[pos] = lie;
    let res =
        verify_verified_election_data(&data, &e.id(), &c.trusted, &WardensComplaintVerifier, None);
    assert!(
        matches!(
            &res,
            Err(VerifyError::BadAggregate { index: 3, reason }) if reason.contains("count·127")
        ),
        "{res:?}"
    );
    c.shutdown().await;
}

/// A hub that flips one bit of a package's `cd_1` in its custody offer (bytes changed, original
/// signature and proof) gets no ack: each warden refuses the batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_altered_offer_gets_no_custody() {
    let setup = Setup {
        alter_offered_cd: true,
        ..verified(Some(wardens_hub::HubTimeouts {
            ack_timeout: Duration::from_secs(5),
            ..timeouts()
        }))
    };
    let c = Cluster::start_with("verified-altered-e", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_14);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..2])).await;
    c.refused_by_custody(&e, envelopes(&e, &first_votes(2), 400))
        .await;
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
    let envelopes = envelopes(&e, &ballots, 500);
    c.submit(&e, envelopes[..3].to_vec()).await;
    // Both the replayed package and the re-vote carry valid proofs: the refusal is the replay rule.
    let audit = auditor(&e);
    for env in [&envelopes[0], &envelopes[3]] {
        let pkg = built(&e, &env.package);
        let w = e.weight_of(&pkg.voter_id);
        (audit.check(&e.policy.wardens, &pkg, w, env.validity_proof.as_deref()))
            .expect("valid proof");
    }
    c.refused_by_custody(&e, vec![envelopes[3].clone()]).await;
    assert_eq!(c.client.log(&e.id()).await.expect("log").entries.len(), 1);
    c.shutdown().await;
}

/// A relay swaps warden 2's ciphertext of voter 0's envelope for voter 1's. The voter's signature
/// and the ballot proof both bind every package byte: the relayed envelope fails the signature,
/// the same package signed again fails the proof, and the untouched ballots are counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_swapped_ciphertext_is_refused_at_admission() {
    let c = Cluster::start_with("verified-swap", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_18);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..3])).await;
    let ballots = first_votes(3);
    let honest = envelopes(&e, &ballots, 1800);
    let r = PackageLayout::new(&e.policy.wardens)
        .ct_range(2)
        .expect("index");
    let mut relayed = honest[0].clone();
    relayed.package[r.clone()].copy_from_slice(&honest[1].package[r]);
    assert_ne!(relayed.package, honest[0].package);
    let mut signed = BallotEnvelope::sign(
        &e.policy.wardens,
        relayed.package.clone(),
        &e.voters[0].sk,
        &mut rng,
    )
    .expect("sign");
    signed.validity_proof = relayed.validity_proof.clone();
    let pkg = built(&e, &signed.package);
    let proof = signed.validity_proof.as_deref().expect("proof");
    assert!(e.circuit.verify(&pkg, e.voters[0].weight, proof).is_err());
    assert_eq!(
        c.reject(&e, vec![relayed]).await,
        vec![(0, AdmissionError::BadVoterSignature)]
    );
    assert_eq!(
        c.reject(&e, vec![signed]).await,
        vec![(0, AdmissionError::InvalidProof)]
    );
    c.submit(&e, honest).await;
    close_and_tally(&c, &e, &ballots).await;
    c.shutdown().await;
}

/// Replaces `ct_i` of each warden in `at` with a fresh encapsulation to `ek_i`: the warden
/// decapsulates another key, whose seed does not open `t0_i` (a seed claim).
fn fresh_ct(e: &Election, at: &[u8]) -> Edit {
    let layout = PackageLayout::new(&e.policy.wardens);
    let eks = e.keys.eks.clone();
    let at = at.to_vec();
    Box::new(move |pkg, _, rng| {
        for &i in &at {
            let (ct, _) = eks[usize::from(i) - 1].encaps(rng);
            pkg[layout.ct_range(i).expect("index")].copy_from_slice(ct.as_bytes());
        }
    })
}

/// Flips one bit of `ct_i` of each warden in `at`: ML-KEM's implicit rejection gives a key the
/// ciphertext does not re-encrypt to (a malformed claim).
fn flip_ct(e: &Election, at: &[u8]) -> Edit {
    let layout = PackageLayout::new(&e.policy.wardens);
    let at = at.to_vec();
    Box::new(move |pkg, _, _| {
        for &i in &at {
            pkg[layout.ct_range(i).expect("index").start + 7] ^= 0x10;
        }
    })
}

/// Copies `ct_i` of each warden in `at` from `victim`'s package: the warden decapsulates the
/// victim's key, whose seed under the copier's ctx does not open the copier's `t0_i`.
fn copy_ct(e: &Election, victim: &[u8], at: &[u8]) -> Edit {
    let layout = PackageLayout::new(&e.policy.wardens);
    let (victim, at) = (victim.to_vec(), at.to_vec());
    Box::new(move |pkg, _, _| {
        for &i in &at {
            let r = layout.ct_range(i).expect("index");
            pkg[r.clone()].copy_from_slice(&victim[r]);
        }
    })
}

/// Commits warden `i`'s shares, for each `i` in `at`, with the `r` of a random seed instead of
/// the one `ct_i` derives: the witness opens the commitment, so the ballot proof is valid, and
/// the warden's own seed does not open `t0_i` (a seed claim).
fn foreign_t0(e: &Election, at: &[u8]) -> Edit {
    let layout = PackageLayout::new(&e.policy.wardens);
    let matrix = e.circuit.matrix().clone();
    let at = at.to_vec();
    Box::new(move |pkg, w: &mut PackageWitness, rng| {
        for &i in &at {
            let k = usize::from(i) - 1;
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            let x = Fp::from(i);
            let shares: Vec<Fp> = w.coeffs.iter().map(|c| eval_poly(c, x)).collect();
            let r = expand_r(&seed);
            let com = commit(&matrix, &shares, &r).expect("commit");
            let mut bytes = Vec::new();
            com.write(&mut bytes);
            let start = layout.t0_range(i).expect("index").start;
            let end = layout.t1_range(i).expect("index").end;
            pkg[start..end].copy_from_slice(&bytes);
            *w.seeds[k] = seed;
            w.r[k] = r;
        }
    })
}

/// Rows of the hub's `sql` count query.
/// Waits until the hub's purge of `e`, its proof purge included, ended.
async fn wait_purged(c: &Cluster, e: &Election) {
    let sql = format!(
        "SELECT COUNT(*) FROM elections WHERE election_id = x'{}' AND purged_at IS NOT NULL",
        wardens_protocol::wire::hex32(&e.id())
    );
    wait_until("the hub purged", Duration::from_secs(120), || async {
        (hub_count(c, &sql) == 1).then_some(())
    })
    .await;
}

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

/// The claim of a complaint blob.
fn claim_of(blob: &[u8]) -> ComplaintClaim {
    decode_complaint(blob).expect("complaint blob").0
}

/// Voters 6-8 send fresh, flipped and copied (from voter 0) `ct_i` to wardens {1, 2}, {3, 4} and
/// {4, 5}. The honest ballots are logged at once, each bad one is rejected during voting by a
/// complaint (seed, malformed and seed claims), and voter 0 is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_bad_ciphertexts_are_rejected_at_admission_by_proven_complaints() {
    let t0 = Instant::now();
    let c = Cluster::start_with("verified-complaints", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_1A);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..9])).await;
    let honest_votes = first_votes(6);
    let honest = envelopes(&e, &honest_votes, 600);
    let bad = build_edited_ballots(
        &e,
        &[
            (6, bad_votes(), fresh_ct(&e, &[1, 2])),
            (7, bad_votes(), flip_ct(&e, &[3, 4])),
            (8, bad_votes(), copy_ct(&e, &honest[0].package, &[4, 5])),
        ],
        610,
    );
    let audit_v = auditor(&e);
    for env in &bad {
        let pkg = built(&e, &env.package);
        let w = e.weight_of(&pkg.voter_id);
        (audit_v.check(&e.policy.wardens, &pkg, w, env.validity_proof.as_deref()))
            .expect("valid proof");
    }
    eprintln!("9 ballot proofs in {:?}", t0.elapsed());
    let targets: [&[u8]; 3] = [&[1, 2], &[3, 4], &[4, 5]];
    let malformed = [false, true, false];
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
    let mut want: Vec<Digest> = bad.iter().map(|b| receipt(&e, &b.package)).collect();
    want.sort_unstable();
    assert_eq!(held, want);

    let t = Instant::now();
    let cv = WardensComplaintVerifier;
    for ((env, at), malformed) in bad.iter().zip(targets).zip(malformed) {
        let d = receipt(&e, &env.package);
        let (index, proof) = wait_status(&c, &e, &d, "rejected during voting", |s| match s {
            PackageStatus::Rejected { index, proof } => Some((index, proof)),
            _ => None,
        })
        .await;
        assert!(at.contains(&index), "rejected by {index}, targets {at:?}");
        assert_eq!(
            claim_of(&proof) == ComplaintClaim::Malformed,
            malformed,
            "claim"
        );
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

    let tally = close_and_tally(&c, &e, &honest_votes).await;
    let data = fetch_verified_election_data(&c.client, &e.id(), true)
        .await
        .expect("fetch");
    let req = data.evidence.request.as_ref().expect("freeze request");
    assert!(req.set.excluded.is_empty());
    assert!(
        req.readys.iter().all(|r| r.digests().next().is_none()),
        "no complaint left for the close"
    );
    let validator: Option<&dyn BallotValidator> = Some(&audit_v);
    let out = audit(&c, &e, validator).await;
    assert_eq!((out.state, out.excluded), (ElectionState::Finished, 0));
    assert_eq!(out.tally, tally);
    let check = |receipt: &[u8]| {
        verify_ballot_counted(
            &c.trusted,
            &e.policy.wardens,
            &common::receipt(&e, receipt),
            &data,
            &cv,
            validator,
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

/// Logs `bad`, packages only warden `OFFLINE` cannot open, while it is down; back, it proves one
/// complaint per package and the freeze excludes them. Returns the stored complaint blobs (in
/// `bad`'s order), the tally and the fetched data.
async fn exclude_by_catch_up(
    c: &mut Cluster,
    e: &Election,
    honest: &[BallotEnvelope],
    honest_votes: &[(usize, Vec<u64>)],
    bad: &[BallotEnvelope],
) -> (Vec<Vec<u8>>, Vec<u64>, VerifiedElectionData) {
    c.stop_warden(OFFLINE).await;
    let mut all = honest.to_vec();
    all.extend(bad.iter().cloned());
    let r = c.submit(e, all).await;
    assert!(r.quarantined.is_empty(), "wardens 1-4 open every package");
    assert_eq!(
        r.certificate.k,
        u32::try_from(honest.len() + bad.len()).expect("k")
    );

    let t = Instant::now();
    c.restart_warden(OFFLINE).await;
    let sql = format!("SELECT COUNT(*) FROM complaints WHERE idx = {OFFLINE}");
    let n = i64::try_from(bad.len()).expect("count");
    wait_until(
        "the complaints uploaded during voting",
        Duration::from_secs(180),
        || async { (hub_count(c, &sql) == n).then_some(()) },
    )
    .await;
    eprintln!("catch-up and {n} complaints in {:?}", t.elapsed());
    let state = c.client.election(&e.id()).await.expect("election").state;
    assert_eq!(state, ElectionState::Ready);
    let tally = close_and_tally(c, e, honest_votes).await;

    let data = fetch_verified_election_data(&c.client, &e.id(), false)
        .await
        .expect("fetch");
    let req = data.evidence.request.as_ref().expect("freeze request");
    let digests: Vec<Digest> = bad.iter().map(|b| receipt(e, &b.package)).collect();
    let mut x = digests.clone();
    x.sort_unstable();
    assert_eq!(req.set.excluded, x);
    let r5 = (req.readys.iter().find(|r| r.index == OFFLINE)).expect("ready");
    assert_eq!(
        r5.digests().copied().collect::<BTreeSet<_>>(),
        digests.iter().copied().collect()
    );
    let out = audit(c, e, None).await;
    assert_eq!(
        (out.state, out.excluded, out.tally.clone()),
        (ElectionState::Finished, bad.len(), tally.clone())
    );
    let check = |receipt: &[u8]| {
        verify_ballot_counted(
            &c.trusted,
            &e.policy.wardens,
            &common::receipt(e, receipt),
            &data,
            &WardensComplaintVerifier,
            None,
        )
    };
    for env in bad {
        assert_eq!(
            check(&env.package),
            Err(ReceiptError::NotCounted(NotCounted::Excluded))
        );
    }
    for (i, env) in honest.iter().enumerate() {
        let counted = check(&env.package).expect("counted");
        assert_eq!(counted.tally, tally, "voter {i}");
    }
    let mut blobs = Vec::new();
    for d in &digests {
        let blob = (c.client.complaint(&e.id(), OFFLINE, d).await).expect("complaint");
        assert_eq!(data.evidence.complaints[&(OFFLINE, *d)], blob);
        blobs.push(blob);
    }
    (blobs, tally, data)
}

/// Warden committed to (and offline at admission) in the catch-up tests.
const OFFLINE: u8 = 5;

/// Voter 4 commits warden 5's shares with a seed `ct_5` does not derive, so its proof is valid;
/// warden 5, offline at admission, catches up with a seed claim and the freeze excludes the
/// package. The honest wardens' openings reconstruct the packed lanes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_bad_t0_gets_a_seed_claim_and_is_excluded() {
    let mut c = Cluster::start_with("verified-bad-t0", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_19);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..5])).await;
    let honest_votes = first_votes(4);
    let honest = envelopes(&e, &honest_votes, 1900);

    // The foreign commitment, built here to keep the witness.
    let (p, matrix) = (&e.policy, e.circuit.matrix());
    let v = &e.voters[4];
    let lanes = p
        .packing()
        .pack(&p.mode, &bad_votes(), v.weight)
        .expect("pack");
    let vid = voter_id(v.sk.public_key().as_bytes());
    let (mut bytes, mut w) = tokio::task::block_in_place(|| {
        build_package_with_witness(
            &e.keys,
            matrix,
            &vid,
            v.weight,
            e.keys.params.start,
            &lanes,
            &mut rng,
        )
        .expect("package")
    });
    let honest_seed = *w.seeds[usize::from(OFFLINE) - 1];
    foreign_t0(&e, &[OFFLINE])(&mut bytes, &mut w, &mut rng);
    let pkg = built(&e, &bytes);
    let proof = tokio::task::block_in_place(|| {
        let cfg = ProverConfig::from_os().expect("prover config");
        e.circuit.prove(&cfg, &pkg, &w, v.weight).expect("proof")
    });
    e.circuit.verify(&pkg, v.weight, &proof).expect("valid");
    // Wardens 1 to 3 open with the seeds `ct_i` derives and reconstruct every lane.
    let shares: Vec<Vec<Fp>> = (1..=THETA)
        .map(|i| {
            let k = usize::from(i) - 1;
            check(matrix, &w.seeds[k], &pkg.commitments[k])
                .expect("opens")
                .s
                .to_vec()
        })
        .collect();
    for (l, &lane) in lanes.iter().enumerate() {
        let pts: Vec<(u8, Fp)> = (1..=THETA).zip(shares.iter().map(|s| s[l])).collect();
        assert_eq!(reconstruct(&pts).expect("reconstruct").value(), lane);
    }
    let t0_5 = &pkg.commitments[usize::from(OFFLINE) - 1].t0;
    assert!(opens(matrix, &w.seeds[usize::from(OFFLINE) - 1], t0_5));
    assert!(!opens(matrix, &honest_seed, t0_5));
    let mut env = BallotEnvelope::sign(&p.wardens, bytes, &v.sk, &mut rng).expect("sign");
    env.validity_proof = Some(proof);

    let (blobs, _, _) =
        exclude_by_catch_up(&mut c, &e, &honest, &honest_votes, &[env.clone()]).await;
    assert_eq!(claim_of(&blobs[0]), ComplaintClaim::Seed(honest_seed));
    c.shutdown().await;
}

/// Voter 4 flips one bit of `ct_5`, voter 5 sends a fresh encapsulation as `ct_5`. Warden 5,
/// offline at admission, catches up and publishes a malformed claim and a seed claim; the
/// freeze excludes both packages. A complaint moved to the other package does not verify.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_malformed_ciphertext_is_excluded() {
    let mut c = Cluster::start_with("verified-malformed", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_1E);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..6])).await;
    let honest_votes = first_votes(4);
    let honest = envelopes(&e, &honest_votes, 1000);
    let bad = build_edited_ballots(
        &e,
        &[
            (4, bad_votes(), flip_ct(&e, &[OFFLINE])),
            (5, bad_votes(), fresh_ct(&e, &[OFFLINE])),
        ],
        1010,
    );
    let (blobs, _, data) = exclude_by_catch_up(&mut c, &e, &honest, &honest_votes, &bad).await;
    assert_eq!(claim_of(&blobs[0]), ComplaintClaim::Malformed);
    assert!(matches!(claim_of(&blobs[1]), ComplaintClaim::Seed(_)));

    // The voter's online check, which streams the complaint proofs, agrees.
    let cv = WardensComplaintVerifier;
    for (env, counted) in [(&bad[0], false), (&honest[0], true)] {
        let r = verify_ballot_counted_online(
            &c.client,
            &e.id(),
            &c.trusted,
            &e.policy.wardens,
            &receipt(&e, &env.package),
            &cv,
            None,
        )
        .await
        .expect("fetch");
        match (r, counted) {
            (Ok(_), true) => {}
            (Err(e), false) => assert_eq!(e, ReceiptError::NotCounted(NotCounted::Excluded)),
            (r, _) => panic!("{r:?}"),
        }
    }
    // The malformed claim's proof moved to the other excluded package fails: it is not the blob
    // signed for that listing, so the evidence is missing.
    let [da, db] = [0, 1].map(|k| receipt(&e, &bad[k].package));
    let mut held = data.clone();
    held.evidence
        .complaints
        .insert((OFFLINE, db), blobs[0].clone());
    let check = verify_ballot_counted(
        &c.trusted,
        &e.policy.wardens,
        &receipt(&e, &honest[0].package),
        &held,
        &cv,
        None,
    );
    assert!(
        matches!(
            check,
            Err(ReceiptError::Verify(VerifyError::ComplaintMissing { .. }))
        ),
        "{check:?}"
    );
    assert_ne!(da, db);
    c.shutdown().await;
}

/// Voter 4 copies voter 0's `ct_5`. Warden 5, offline at admission, catches up: its seed for the
/// copier's ctx does not open the copier's `t0_5`, and its seed claim neither opens the victim's
/// `t0_5` nor rejects the victim's package. The copy is excluded and the victim counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_copied_ciphertext_is_excluded_and_the_victim_counted() {
    let mut c = Cluster::start_with("verified-copy", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_1B);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..5])).await;
    let honest_votes = first_votes(4);
    let honest = envelopes(&e, &honest_votes, 1100);
    let victim = &honest[0];
    let bad = build_edited_ballots(
        &e,
        &[(4, bad_votes(), copy_ct(&e, &victim.package, &[OFFLINE]))],
        1110,
    );
    let (blobs, tally, _) = exclude_by_catch_up(&mut c, &e, &honest, &honest_votes, &bad).await;
    let ComplaintClaim::Seed(seed) = claim_of(&blobs[0]) else {
        panic!("a seed claim")
    };
    let p = &e.policy.wardens;
    // The complaint publishes the victim's ct_5 itself (SPEC.md §10.1), which the copier's
    // seed alone does not open.
    let (_, published, _) = decode_complaint(&blobs[0]).expect("complaint blob");
    let victim_full = parse_full_package(p, &victim.package).expect("package");
    assert!(victim_full.ct(OFFLINE) == Some(&published));
    let victim_pkg = built(&e, &victim.package);
    let k = usize::from(OFFLINE) - 1;
    assert!(!opens(
        e.circuit.matrix(),
        &seed,
        &victim_pkg.commitments[k].t0
    ));
    let cv = WardensComplaintVerifier;
    assert!(verify_rejection(&e.keys, &bad[0].package, OFFLINE, &blobs[0], &cv).is_ok());
    assert!(verify_rejection(&e.keys, &victim.package, OFFLINE, &blobs[0], &cv).is_err());
    let counted = verify_ballot_counted_online(
        &c.client,
        &e.id(),
        &c.trusted,
        p,
        &receipt(&e, &victim.package),
        &cv,
        None,
    )
    .await
    .expect("fetch")
    .expect("the victim is counted");
    assert_eq!(counted.tally, tally);
    c.shutdown().await;
}

type Recorded = Arc<Mutex<Option<(Ciphertext, Digest, ComplaintClaim, Vec<u8>)>>>;

/// A lying warden's prover: on a package it can open it proves its true seed claim, records it
/// and publishes the proof relabelled as a malformed claim, a statement it does not prove.
struct ForgingProver(Recorded);

impl ComplaintProver for ForgingProver {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        seed: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
    ) -> Result<(ComplaintClaim, Vec<u8>), ComplaintError> {
        let (claim, proof) = WardensComplaintProver.prove(params, index, seed, ek, ct, ctx)?;
        *self.0.lock().expect("slot") = Some((ct.clone(), *ctx, claim, proof.clone()));
        Ok((ComplaintClaim::Malformed, proof))
    }
}

/// The real prover, recording what it proved.
struct RecordingProver(Recorded);

impl ComplaintProver for RecordingProver {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        seed: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
    ) -> Result<(ComplaintClaim, Vec<u8>), ComplaintError> {
        let (claim, proof) = WardensComplaintProver.prove(params, index, seed, ek, ct, ctx)?;
        *self.0.lock().expect("slot") = Some((ct.clone(), *ctx, claim.clone(), proof.clone()));
        Ok((claim, proof))
    }
}

/// The recorded proof is valid for the true seed claim only.
fn assert_relabelled(e: &Election, liar: u8, forged: &Recorded) {
    let (ct, ctx, claim, proof) = forged.lock().expect("slot").clone().expect("forged");
    assert!(matches!(claim, ComplaintClaim::Seed(_)), "{claim:?}");
    let ek = e.keys.eks[usize::from(liar) - 1].to_bytes();
    let cv = WardensComplaintVerifier;
    let p = &e.policy.wardens;
    cv.verify(p, liar, &ek, &ct, &ctx, &claim, &proof)
        .expect("valid for the seed claim");
    let relabelled = cv.verify(p, liar, &ek, &ct, &ctx, &ComplaintClaim::Malformed, &proof);
    assert!(relabelled.is_err());
}

/// Warden 1 NACKs voter 0's honest package and uploads a forged complaint (its seed claim's proof
/// relabelled as malformed). The hub refuses it; after `quarantine_timeout` the package is offered
/// again, the other wardens ack, and voter 0 is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_lying_nack_is_readmitted_after_the_quarantine_timeout() {
    const LIAR: u8 = 1;
    let forged = Recorded::default();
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
    let envelopes = envelopes(&e, &ballots, 900);
    let d0 = receipt(&e, &envelopes[0].package);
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
    assert_relabelled(&e, LIAR, &forged);
    let counted = verify_ballot_counted_online(
        &c.client,
        &e.id(),
        &c.trusted,
        &e.policy.wardens,
        &d0,
        &WardensComplaintVerifier,
        None,
    )
    .await
    .expect("fetch")
    .expect("voter 0 is counted");
    assert_eq!(counted.tally, tally);
    c.shutdown().await;
}

/// The honest package warden `liar` listed, by its recorded ctx.
fn listed<'a>(e: &Election, envelopes: &'a [BallotEnvelope], ctx: &Digest) -> &'a BallotEnvelope {
    (envelopes.iter())
        .find(|env| {
            let pkg = built(e, &env.package);
            complaint_inputs(1, &pkg).expect("inputs").1 == *ctx
        })
        .expect("the listed package is an honest one")
}

/// Asserts warden `liar`'s Ready and complaint are not in the freeze, which the other four made.
async fn assert_liar_left_out(c: &Cluster, e: &Election, liar: u8) {
    let freeze = c.client.freeze(&e.id()).await.expect("freeze");
    let summary = freeze.summary.expect("freeze");
    let others: Vec<u8> = (1..=NU).filter(|i| *i != liar).collect();
    assert_eq!(summary.ready_indices, others);
    assert!(summary.set.excluded.is_empty());
    let sql = format!("SELECT COUNT(*) FROM complaints WHERE idx = {liar}");
    assert_eq!(hub_count(c, &sql), 0, "the complaint is not stored");
    let sql = format!("SELECT COUNT(*) FROM readys WHERE idx = {liar} AND frozen = 1");
    assert_eq!(
        hub_count(c, &sql),
        0,
        "the lying Ready is not in the freeze"
    );
}

/// Warden 2 lists voter 0's package, which it can open, with a forged complaint (a relabelled
/// proof). The hub refuses its Ready and complaint, freezes from the other four, and the listed
/// voter is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_forged_complaint_is_refused() {
    const LIAR: u8 = 2;
    let forged = Recorded::default();
    let setup = Setup {
        complaint_provers: vec![(LIAR, Arc::new(ForgingProver(forged.clone())))],
        list_openable: vec![LIAR],
        ..verified(Some(wardens_hub::HubTimeouts {
            report_timeout: Duration::from_secs(3),
            ..timeouts()
        }))
    };
    let c = Cluster::start_with("verified-forged-complaint", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_1C);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..4])).await;
    let ballots = first_votes(4);
    let envelopes = envelopes(&e, &ballots, 700);
    c.submit(&e, envelopes.clone()).await;
    let tally = close_and_tally(&c, &e, &ballots).await;
    assert_relabelled(&e, LIAR, &forged);
    assert_liar_left_out(&c, &e, LIAR).await;
    let ctx = forged.lock().expect("slot").as_ref().expect("forged").1;
    let receipt = receipt(&e, &listed(&e, &envelopes, &ctx).package);
    let counted = verify_ballot_counted_online(
        &c.client,
        &e.id(),
        &c.trusted,
        &e.policy.wardens,
        &receipt,
        &WardensComplaintVerifier,
        None,
    )
    .await
    .expect("fetch")
    .expect("the listed voter is counted");
    assert_eq!(counted.tally, tally);
    c.shutdown().await;
}

/// Warden 2 lists an honest package it can open with its true seed claim, a valid proof. The
/// seed opens `t0_2`, so the hub refuses the complaint and its Ready, and the ballot is counted.
/// The same proof as a malformed claim, with another seed or as warden 3's does not verify.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_false_complaint_is_refused_and_the_ballot_counted() {
    const LIAR: u8 = 2;
    let recorded = Recorded::default();
    let setup = Setup {
        complaint_provers: vec![(LIAR, Arc::new(RecordingProver(recorded.clone())))],
        list_openable: vec![LIAR],
        ..verified(Some(wardens_hub::HubTimeouts {
            report_timeout: Duration::from_secs(3),
            ..timeouts()
        }))
    };
    let c = Cluster::start_with("verified-false-complaint", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_21);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..4])).await;
    let ballots = first_votes(4);
    let envelopes = envelopes(&e, &ballots, 1200);
    c.submit(&e, envelopes.clone()).await;
    let tally = close_and_tally(&c, &e, &ballots).await;
    assert_liar_left_out(&c, &e, LIAR).await;

    let (ct, ctx, claim, proof) = recorded.lock().expect("slot").clone().expect("recorded");
    let ComplaintClaim::Seed(seed) = claim.clone() else {
        panic!("an honest ciphertext gives a seed claim")
    };
    let env = listed(&e, &envelopes, &ctx);
    let (p, matrix) = (&e.policy.wardens, e.circuit.matrix());
    let pkg = built(&e, &env.package);
    let ek = e.keys.eks[usize::from(LIAR) - 1].to_bytes();
    let cv = WardensComplaintVerifier;
    cv.verify(p, LIAR, &ek, &ct, &ctx, &claim, &proof)
        .expect("the proof itself is valid");
    let verify = |index: u8, blob: &[u8]| {
        let ek = e.keys.eks[usize::from(index) - 1].to_bytes();
        verify_complaint(Some(&cv), p, matrix, index, &ek, &pkg, blob)
    };
    let blob = encode_complaint(&claim, &ct, &proof);
    assert_eq!(verify(LIAR, &blob), Err(ComplaintError::Opens));
    let malformed = encode_complaint(&ComplaintClaim::Malformed, &ct, &proof);
    assert!(matches!(
        verify(LIAR, &malformed),
        Err(ComplaintError::Invalid(_))
    ));
    let mut other = seed;
    other[0] ^= 1;
    let other = encode_complaint(&ComplaintClaim::Seed(other), &ct, &proof);
    assert!(matches!(
        verify(LIAR, &other),
        Err(ComplaintError::Invalid(_))
    ));
    assert!(verify(3, &blob).is_err(), "as warden 3");

    let counted = verify_ballot_counted_online(
        &c.client,
        &e.id(),
        &c.trusted,
        p,
        &receipt(&e, &env.package),
        &cv,
        None,
    )
    .await
    .expect("fetch")
    .expect("the listed ballot is counted");
    assert_eq!(counted.tally, tally);
    c.shutdown().await;
}

/// Two elections of one committee and one mode. Election B refuses, at admission, its voter's
/// package with the proof of an A ballot, and an A package and proof relabelled to B and signed
/// by B's voter; B's prover refuses a package committed with A's matrix. B's own ballots count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_proof_from_another_election_is_refused() {
    let c = Cluster::start_with("verified-other-election", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xF0_22);
    let a = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..3])).await;
    let b = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..3])).await;
    assert_ne!(a.id(), b.id());
    let ballots = first_votes(3);
    let from_a = envelopes(&a, &ballots, 1300);
    let from_b = envelopes(&b, &ballots, 1310);

    let mut a_proof = from_b[0].clone();
    a_proof.validity_proof = from_a[0].validity_proof.clone();
    let mut bytes = from_a[0].package.clone();
    bytes[1..33].copy_from_slice(&b.id());
    let bv = &b.voters[0];
    bytes[33..65].copy_from_slice(&voter_id(bv.sk.public_key().as_bytes()));
    // B may start a second after A: keep the relabelled cast_at in B's window, so only the proof
    // can refuse it.
    bytes[CAST_AT_RANGE].copy_from_slice(&b.policy.wardens.start.to_le_bytes());
    let mut relabelled =
        BallotEnvelope::sign(&b.policy.wardens, bytes, &bv.sk, &mut rng).expect("sign");
    relabelled.validity_proof = from_a[0].validity_proof.clone();
    for (what, env) in [
        ("A's proof", a_proof),
        ("A's package relabelled", relabelled),
    ] {
        assert_eq!(
            c.reject(&b, vec![env]).await,
            vec![(0, AdmissionError::InvalidProof)],
            "{what}"
        );
    }
    // B's prover refuses a package of B's ids committed with A's matrix.
    let p = &b.policy;
    let lanes = p
        .packing()
        .pack(&p.mode, &ballots[0].1, bv.weight)
        .expect("pack");
    let vid = voter_id(bv.sk.public_key().as_bytes());
    let refused = tokio::task::block_in_place(|| {
        let (bytes, w) = build_package_with_witness(
            &b.keys,
            a.circuit.matrix(),
            &vid,
            bv.weight,
            b.keys.params.start,
            &lanes,
            &mut rng,
        )
        .expect("package");
        let pkg = built(&b, &bytes);
        let cfg = ProverConfig::from_os().expect("prover config");
        b.circuit.prove(&cfg, &pkg, &w, bv.weight)
    });
    assert!(refused.is_err(), "{refused:?}");

    c.submit(&b, from_b).await;
    close_and_tally(&c, &b, &ballots).await;
    c.shutdown().await;
}

/// Warden 5 is down at the close. The other four make the freeze (the quorum r = 4), sign the
/// certificate and publish their aggregate openings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_one_warden_down_at_close_finishes_on_the_quorum() {
    let setup = verified(Some(wardens_hub::HubTimeouts {
        report_timeout: Duration::from_secs(3),
        ..timeouts()
    }));
    let mut c = Cluster::start_with("verified-down", NU, setup).await;
    let mut rng = StdRng::seed_from_u64(0xF0_23);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..4])).await;
    let ballots = first_votes(4);
    c.submit(&e, envelopes(&e, &ballots, 800)).await;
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
    let validator = auditor(&e);
    let out = audit(&c, &e, Some(&validator)).await;
    assert_eq!((out.tally, out.excluded), (tally, 0));
    assert!(matches!(out.partials, 3 | 4), "{} partials", out.partials);
    c.shutdown().await;
}

/// CSP mode with real proofs (AC2, AC3): weighted voters with credentials, one revoting; the
/// tally is the plain weighted one and both auditors agree without a census. A credential over
/// `max_weight` is refused, and so is a logged one swapped for another weight, by both auditors.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_csp_weighted_voters() {
    let c = Cluster::start_with("verified-csp", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xC5_01);
    let e = (c.create_csp_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..4], 6)).await;
    let mut ballots = first_votes(4);
    ballots.push((1, vec![3, 3, 3, 3, 0, 0, 0, 0]));
    let envelopes = envelopes(&e, &ballots, 2100);
    assert!(envelopes.iter().all(|env| env.csp_sig.is_some()));
    // The prover refuses weight over max_weight, so the header is edited, signed and credentialed.
    let over = MAX_WEIGHT + 1;
    let mut rng = StdRng::seed_from_u64(0xC5_02);
    let mut bytes = envelopes[0].package.clone();
    bytes[97..105].copy_from_slice(&over.to_le_bytes());
    let mut heavy =
        BallotEnvelope::sign(&e.policy.wardens, bytes, &e.voters[0].sk, &mut rng).expect("sign");
    heavy.validity_proof = envelopes[0].validity_proof.clone();
    heavy.csp_sig = Some(e.credential(0, over));
    assert_eq!(
        c.reject(&e, vec![heavy]).await,
        vec![(0, AdmissionError::InvalidProof)]
    );
    c.submit(&e, envelopes[..2].to_vec()).await;
    c.submit(&e, envelopes[2..].to_vec()).await;
    let tally = close_and_tally(&c, &e, &ballots).await;
    let validator = auditor(&e);
    for v in [Some(&validator as &dyn BallotValidator), None] {
        let out = audit(&c, &e, v).await;
        assert_eq!((out.state, &out.tally), (ElectionState::Finished, &tally));
    }
    let mut data = fetch_verified_election_data(&c.client, &e.id(), true)
        .await
        .expect("fetch");
    assert!(data.data.census.is_empty());
    data.data.batches[0][1].csp_sig = Some(e.credential(1, WEIGHTS[1] + 1));
    for v in [Some(&validator as &dyn BallotValidator), None] {
        let res =
            verify_verified_election_data(&data, &e.id(), &c.trusted, &WardensComplaintVerifier, v);
        assert_eq!(
            res.unwrap_err(),
            VerifyError::Ineligible {
                batch_no: 0,
                position: 1,
                error: AdmissionError::BadCredential
            }
        );
    }
    c.shutdown().await;
}

/// AC9 (CLI half) and AC11: after the proof purge of an election of 24 ballots with re-votes and
/// one exclusion, the CLI's verifier, real ballot proofs checked, passes, and the hub's disk
/// keeps the proof of the counted packages only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_verifier_with_proofs_passes_after_the_purge() {
    let mut c = Cluster::start_with("verified-cli-purge", NU, verified(None)).await;
    let mut rng = StdRng::seed_from_u64(0xC119E);
    let e = (c.create_election(&mut rng, THETA, mode(), MAX_WEIGHT, &WEIGHTS[..12])).await;
    // 11 first votes, 11 re-votes, then voter 0 again and voter 11's bad package: 24 ballots.
    let first = first_votes(11);
    c.submit(&e, envelopes(&e, &first, 3000)).await;
    let again: Vec<(usize, Vec<u64>)> = (0..11)
        .map(|i| (i, (0..8).map(|f| (i as u64 + f + 1) % 4).collect()))
        .collect();
    c.submit(&e, envelopes(&e, &again, 3100)).await;
    let third = vec![(0, (0..8).map(|f| (f + 2) % 4).collect())];
    let honest = envelopes(&e, &third, 3200);
    let bad = build_edited_ballots(&e, &[(11, bad_votes(), fresh_ct(&e, &[OFFLINE]))], 3300);
    let votes = [first, again, third].concat();
    let (_, tally, _) = exclude_by_catch_up(&mut c, &e, &honest, &votes, &bad).await;
    let eid = e.id();
    wait_purged(&c, &e).await;

    let report = wardens_sdk_wasm::verify_election(
        &c.hub_url,
        &wardens_protocol::wire::hex32(&eid),
        &c.trusted_list,
        "user",
        true,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(
        report.verdict,
        wardens_sdk_wasm::report::Verdict::Verified,
        "{report:?}"
    );
    assert!(report.ballot_proofs_checked, "{report:?}");
    assert_eq!(report.bodies_bound_by_freeze, Some(true));
    assert_eq!(
        (report.excluded_count, report.counted_count),
        (Some(1), Some(11))
    );
    let want: Vec<String> = tally.iter().map(u64::to_string).collect();
    assert_eq!(report.tally, Some(want));

    // Only the 11 counted packages keep their proofs; the other 13 keep their envelopes.
    let hub_db = rusqlite::Connection::open(&c.hub_db).expect("hub db");
    let counted: BTreeSet<Digest> = wardens_hub::store::counted_bodies(&hub_db, &eid)
        .expect("counted bodies")
        .into_iter()
        .map(|(_, h)| h)
        .collect();
    let files = wardens_hub::bodies::FileBodies::open(&c.hub_db)
        .files(Some(&eid))
        .expect("body files");
    let whole: BTreeSet<Digest> = (files.iter())
        .filter(|f| !f.env)
        .map(|f| f.hash.expect("named by its address"))
        .collect();
    assert_eq!(whole, counted);
    assert_eq!(counted.len(), 11);
    assert_eq!(files.iter().filter(|f| f.env).count(), 13);
    c.shutdown().await;
}
