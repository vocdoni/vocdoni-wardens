//! Full verified election at level L0 with hidden revotes (README "Hidden revotes"): CSP
//! issuance, ballot STARKs checked by a real hub and four warden nodes, dummy ballots every epoch,
//! revotes, forged envelopes refused at admission, the selection, zero and tally proofs, the
//! SDK's verification and every voter's inclusion check.

mod common;

use std::time::{Duration, Instant};

use ballot::mode::BallotMode;
use ballot::params::{Level, StarkElectionParams};
use circuit::circuit::{ElectionCircuit, ProveError};
use circuit::voter::build_ballot;
use common::{Cluster, Election, Revotes, build_ballots, email, expected_tally, verifiers};
use csp::{Allowlist, Credential, CspSigningKey, Issuer, MemoryStore};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use wardens_crypto::Digest;
use wardens_protocol::package::{BallotEnvelope, pkg_digest};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::Consistency;
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::AdmissionError;
use wardens_sdk::{
    BallotInclusion, EnrolledVoter, ReceiptError, VerifiedElectionData, VerifyError,
    fetch_verified_election_data, verify_ballot_included, verify_verified_election,
};

const NU: u8 = 4;
const THETA: u8 = 2;
const WEIGHTS: [u64; 8] = [1, 3, 1, 10, 2, 1, 5, 7];
const MAX_WEIGHT: u64 = 10;
/// Voter whose second credential comes from a CSP the policy does not trust.
const FOREIGN: usize = 5;

/// `min_value_sum = 1`: a dummy's ballot (the least valid one, a 1 in the last field) would
/// show in the tally if it counted.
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

/// Issues `(eid, voter_id, weight)` from `issuer` through a one-line allowlist.
fn issue(
    issuer: &Issuer<MemoryStore>,
    e: &Election,
    who: &str,
    w: u64,
    vid: &[u8; 32],
) -> Credential {
    let allow = Allowlist::from_csv(e.id(), &format!("{who},{w}")).expect("allowlist");
    (issuer.issue(&allow, &e.id(), &who.to_owned(), vid)).expect("credential")
}

/// The forged envelopes (a) to (d), each with the error it must get at once.
fn forgeries(
    e: &Election,
    honest: &[BallotEnvelope],
    rng: &mut StdRng,
) -> Vec<(&'static str, BallotEnvelope, AdmissionError)> {
    let votes = [1, 1, 1, 1, 0, 0, 0, 0];
    // (a) voter 1's package with voter 0's valid proof.
    let mut other = honest[1].clone();
    other.validity_proof = honest[0].validity_proof.clone();
    // (b) no proof.
    let mut bare = honest[2].clone();
    bare.validity_proof = None;
    // (c) a census voter with a credential from a CSP the policy does not trust: the prover
    // refuses, so the proof comes from a circuit built for the foreign key.
    let v = &e.voters[FOREIGN];
    let rogue = Issuer::new(CspSigningKey::generate(rng), MemoryStore::new());
    let cred = issue(
        &rogue,
        e,
        &email(FOREIGN),
        WEIGHTS[FOREIGN],
        &v.cred.voter_id,
    );
    let sk_v = v.enrolled.secret();
    let refused = build_ballot(&e.circuit, &e.keys, sk_v, &votes, &cred, rng);
    assert!(
        matches!(refused, Err(ProveError::Credential(_))),
        "{refused:?}"
    );
    let policy = StarkElectionParams::new(
        e.policy.wardens.clone(),
        rogue.public_key(),
        mode(),
        MAX_WEIGHT,
        Level::L0,
    )
    .expect("foreign policy");
    let rogue_circuit = ElectionCircuit::new(policy).expect("foreign circuit");
    let foreign = build_ballot(&rogue_circuit, &e.keys, sk_v, &votes, &cred, rng)
        .expect("ballot under the foreign key");
    // (d) a valid credential of the election's CSP, issued after the census was fixed: its
    // opening names an id outside the census.
    let mut sk = [0u8; 32];
    rng.fill_bytes(&mut sk);
    let late = EnrolledVoter::new(sk);
    let cred = issue(&e.csp, e, "late@example.org", 2, &late.voter_id());
    let outsider = build_ballot(&e.circuit, &e.keys, late.secret(), &votes, &cred, rng)
        .expect("outsider ballot");
    vec![
        ("another voter's proof", other, AdmissionError::InvalidProof),
        ("no proof", bare, AdmissionError::InvalidProof),
        ("foreign csp key", foreign, AdmissionError::InvalidProof),
        ("not in census", outsider, AdmissionError::NotInCensus),
    ]
}

/// ν = 4, θ = 2, 8 weighted voters at L0 (half by email code): every ballot proved in parallel,
/// three revotes of two voters in later epochs, one dummy ballot per epoch, four forged
/// envelopes refused at admission. Only each voter's last ballot counts and no dummy does; the
/// SDK verifies the election with every real verifier and a ballot audit, and every receipt,
/// earlier ballots included, is `Included`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honest_election_with_hidden_revotes() {
    let t0 = Instant::now();
    let c = Cluster::start("full", NU).await;
    let mut rng = StdRng::seed_from_u64(0xF0_11);
    let e = (c.create_election(
        &mut rng,
        THETA,
        mode(),
        MAX_WEIGHT,
        Level::L0,
        &WEIGHTS,
        Revotes::default(),
    ))
    .await;
    assert!(e.policy.wardens.verified());
    eprintln!(
        "cluster and verified election ready ({} lanes, zero packages in): {:?}",
        e.policy.wardens.num_fields,
        t0.elapsed()
    );

    let n = WEIGHTS.len();
    let mut ballots: Vec<(usize, Vec<u64>)> = (0..n)
        .map(|i| (i, (0..8).map(|f| (i as u64 + f + 1) % 4).collect()))
        .collect();
    ballots.push((3, vec![3, 3, 3, 3, 0, 0, 0, 0]));
    ballots.push((3, vec![0, 0, 0, 0, 3, 3, 3, 3]));
    ballots.push((6, vec![1, 0, 0, 0, 0, 0, 0, 0]));
    let t = Instant::now();
    let built = build_ballots(&e, &ballots, 200);
    let slowest = built.iter().map(|(_, d)| *d).max().expect("ballots");
    let envs: Vec<BallotEnvelope> = built.into_iter().map(|(env, _)| env).collect();
    eprintln!(
        "{} ballot proofs in {:?} (slowest {slowest:?})",
        envs.len(),
        t.elapsed()
    );

    for (what, env, want) in forgeries(&e, &envs, &mut rng) {
        assert_eq!(c.reject(&e, vec![env]).await, vec![(0, want)], "{what}");
    }

    // One epoch per submission: the second batch holds voter 3's revote, the third its second
    // revote and voter 6's, so each later ballot has a later intake number.
    let t = Instant::now();
    for (k, batch) in [&envs[..4], &envs[4..n + 1], &envs[n + 1..]]
        .into_iter()
        .enumerate()
    {
        let r = c.submit(&e, batch.to_vec()).await;
        assert!(r.quarantined.is_empty() && r.refused.is_empty(), "{r:?}");
        let digests: Vec<Digest> = r.batches.iter().flat_map(|b| b.digests.clone()).collect();
        for env in batch {
            assert!(digests.contains(&pkg_digest(&env.package)), "epoch {k}");
        }
        // The epoch's dummy rides along.
        assert_eq!(digests.len(), batch.len() + 1, "epoch {k}");
    }
    eprintln!("3 epochs admitted in {:?}", t.elapsed());

    let t = Instant::now();
    let state = c.close(&e).await;
    assert!(
        matches!(state, ElectionState::Closing | ElectionState::Ready),
        "{state:?}"
    );
    let r = c.wait_terminal(&e, Duration::from_secs(300)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let tally = r.result.expect("result").tally;
    let fields = (e.policy.packing())
        .decode_tally(mode().num_fields, &tally)
        .expect("decode tally");
    assert_eq!(
        fields,
        expected_tally(&e, &ballots),
        "last ballots, no dummy"
    );
    eprintln!(
        "close, selection, freeze and proven tally in {:?}",
        t.elapsed()
    );

    let freeze = c.client.freeze(&e.id()).await.expect("freeze");
    let summary = freeze.summary.expect("freeze");
    assert_eq!(summary.n_selected, n as u32);
    assert_eq!(summary.zero_set.len(), usize::from(NU));
    assert!(summary.set.excluded.is_empty());
    // Every real envelope and at least one dummy per epoch (three submissions, the close).
    let logged = c.logged(&e).await;
    assert!(logged >= envs.len() + 3, "{logged} logged entries");

    let audit = e.auditor();
    let audit: Option<&dyn BallotValidator> = Some(&audit);
    let t = Instant::now();
    let out = verify_verified_election(&c.client, &e.id(), &c.trusted, &verifiers(audit))
        .await
        .expect("verify verified election");
    eprintln!("verified election with ballot audit in {:?}", t.elapsed());
    assert_eq!(out.state, ElectionState::Finished);
    assert_eq!(out.tally, tally);
    assert_eq!(out.consistency, Consistency::Consistent);
    assert!(out.partials >= 2 * usize::from(THETA) - 1, "{out:?}");

    let t = Instant::now();
    let data = fetch_verified_election_data(&c.client, &e.id(), true, verifiers(None).complaints)
        .await
        .expect("fetch");
    let check_with = |d: &VerifiedElectionData, v: Option<&dyn BallotValidator>, r: &Digest| {
        verify_ballot_included(&c.trusted, &e.policy.wardens, r, d, &verifiers(v))
    };
    let check = |receipt: &Digest| check_with(&data, audit, receipt);
    // Earlier and last ballots alike are `Included`: whether one counts is not public.
    for (k, env) in envs.iter().enumerate() {
        match check(&pkg_digest(&env.package)) {
            Ok(BallotInclusion::Included { tally: t, .. }) => assert_eq!(t, tally, "ballot {k}"),
            other => panic!("ballot {k}: {other:?}"),
        }
    }
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    assert_eq!(check(&random), Ok(BallotInclusion::NotFound));
    eprintln!(
        "{} audited inclusion checks in {:?}",
        envs.len() + 1,
        t.elapsed()
    );

    // A mirror serving one altered ballot proof: only the ballot audit notices.
    let mut tampered = data.clone();
    let proof = &mut tampered.evidence.ballot_proofs.as_mut().expect("proofs")[1][1];
    let mid = proof.len() / 2;
    proof[mid] ^= 1;
    let mine = pkg_digest(&envs[0].package);
    assert!(check_with(&tampered, None, &mine).is_ok());
    let r = check_with(&tampered, audit, &mine);
    assert!(
        matches!(
            r,
            Err(ReceiptError::Verify(VerifyError::BallotProof {
                batch_no: 1,
                ..
            }))
        ),
        "{r:?}"
    );
    eprintln!("total {:?}", t0.elapsed());
    c.shutdown().await;
}
