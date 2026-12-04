//! Full run at level L0 (spec G6, AC6): CSP issuance, STARK-checked admission by a real hub,
//! five warden nodes and a weighted tally with last-vote-wins.

mod common;

use std::time::{Duration, Instant};

use ballot::mode::BallotMode;
use ballot::params::{Level, StarkElectionParams};
use circuit::circuit::{ElectionCircuit, ProveError};
use circuit::voter::build_ballot;
use common::{Cluster, Election, build_ballots, email, expected_tally};
use csp::{Allowlist, Credential, CspSigningKey, Issuer, MemoryStore};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_crypto::UserSigningKey;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::voter_id;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::Consistency;
use wardens_protocol::wire::AdmissionError;

const WEIGHTS: [u64; 24] = [
    1, 3, 1, 10, 2, 1, 5, 1, 7, 1, 4, 1, 1, 9, 2, 6, 1, 8, 1, 3, 1, 1, 2, 10,
];
const MAX_WEIGHT: u64 = 10;
/// Voter whose second credential comes from a CSP the policy does not trust.
const FOREIGN: usize = 5;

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

/// Issues `(eid, voter_id(sk), weight)` from `issuer` through a one-line allowlist.
fn issue(
    issuer: &Issuer<MemoryStore>,
    e: &Election,
    who: &str,
    w: u64,
    sk: &UserSigningKey,
) -> Credential {
    let allow = Allowlist::from_csv(e.id(), &format!("{who},{w}")).expect("allowlist");
    let vid = voter_id(sk.public_key().as_bytes());
    (issuer.issue(&allow, &e.id(), &who.to_owned(), &vid)).expect("credential")
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let t = Instant::now();
    let v = f();
    (v, t.elapsed())
}

/// The forged envelopes (a) to (d) of `full_csp_stark_tally`, each with the error it must get.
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
    let cred = issue(&rogue, e, &email(FOREIGN), WEIGHTS[FOREIGN], &v.sk);
    let refused = build_ballot(&e.circuit, &e.keys, &v.sk, &votes, &cred, rng);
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
    let foreign = build_ballot(&rogue_circuit, &e.keys, &v.sk, &votes, &cred, rng)
        .expect("ballot under the foreign key");
    // (d) a valid credential of the election's CSP, issued after the census was fixed.
    let late = UserSigningKey::generate(rng);
    let cred = issue(&e.csp, e, "late@example.org", 2, &late);
    let outsider =
        build_ballot(&e.circuit, &e.keys, &late, &votes, &cred, rng).expect("outsider ballot");
    vec![
        ("another voter's proof", other, AdmissionError::InvalidProof),
        ("no proof", bare, AdmissionError::InvalidProof),
        ("foreign csp key", foreign, AdmissionError::InvalidProof),
        ("not in census", outsider, AdmissionError::NotInCensus),
    ]
}

/// ν = 5, θ = 3, n = 8 weighted at L0: 24 credentials (half by email code), every ballot proved
/// in parallel, two revotes in a later batch, four forged envelopes rejected at admission, then
/// close, tally and the SDK's independent verification.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_csp_stark_tally() {
    let t0 = Instant::now();
    let c = Cluster::start("full", 5).await;
    let mut rng = StdRng::seed_from_u64(0xF0_11);
    let e = (c.create_election(&mut rng, 3, mode(), MAX_WEIGHT, Level::L0, &WEIGHTS)).await;
    eprintln!("cluster and election ready: {:?}", t0.elapsed());

    let mut ballots: Vec<(usize, Vec<u64>)> = (0..WEIGHTS.len())
        .map(|i| (i, (0..8).map(|f| (i as u64 + f) % 4).collect()))
        .collect();
    // Two heavy voters change their minds in a later batch.
    ballots.push((3, vec![3, 3, 3, 3, 0, 0, 0, 0]));
    ballots.push((13, vec![0, 0, 0, 0, 3, 3, 3, 3]));
    let (proved, wall) = timed(|| build_ballots(&e, &ballots, 100));
    let times: Vec<Duration> = proved.iter().map(|(_, t)| *t).collect();
    let envelopes: Vec<BallotEnvelope> = proved.into_iter().map(|(env, _)| env).collect();
    let size = envelopes[0].validity_proof.as_ref().map_or(0, Vec::len);
    eprintln!(
        "{} proofs in {wall:?} ({:?} per proof wall, {:?} mean / {:?} max per prover thread), \
         {size} B each",
        times.len(),
        wall / u32::try_from(times.len()).expect("count"),
        times.iter().sum::<Duration>() / u32::try_from(times.len()).expect("count"),
        times.iter().max().expect("one proof"),
    );

    let (forged, t) = timed(|| tokio::task::block_in_place(|| forgeries(&e, &envelopes, &mut rng)));
    eprintln!("forged envelopes built in {t:?}");
    // Each alone in its batch, so the hub judges only it.
    for (what, env, want) in forged {
        assert_eq!(c.reject(&e, vec![env]).await, vec![(0, want)], "{what}");
    }

    let t = Instant::now();
    for chunk in envelopes[..WEIGHTS.len()].chunks(6) {
        c.submit(&e, chunk.to_vec()).await;
    }
    c.submit(&e, envelopes[WEIGHTS.len()..].to_vec()).await;
    eprintln!(
        "{} envelopes admitted in {:?}",
        envelopes.len(),
        t.elapsed()
    );

    let t = Instant::now();
    assert_eq!(c.close(&e).await, ElectionState::Closing);
    let r = c.wait_terminal(&e, Duration::from_secs(120)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let result = r.result.expect("result");
    eprintln!("tally in {:?}", t.elapsed());

    let fields = (e.policy.packing())
        .decode_tally(mode().num_fields, &result.tally)
        .expect("decode tally");
    let expected = expected_tally(&e, &ballots);
    assert_ne!(
        expected,
        expected_tally(&e, &ballots[..WEIGHTS.len()]),
        "the revotes count"
    );
    assert_eq!(fields, expected);
    let out = c.verify(&e).await;
    assert_eq!(out.state, ElectionState::Finished);
    assert_eq!(out.tally, result.tally);
    if out.partials > 3 {
        assert_eq!(out.consistency, Consistency::Consistent);
    }
    eprintln!("tally {fields:?}, total {:?}", t0.elapsed());
    c.shutdown().await;
}
