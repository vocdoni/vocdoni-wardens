//! Full run (spec G6, AC6) of a plain election, every census weight 1: STARK-checked admission
//! by a real hub, five warden nodes and a tally with last-vote-wins.

mod common;

use std::time::{Duration, Instant};

use ballot::mode::BallotMode;
use circuit::voter::build_ballot;
use common::{Cluster, Election, build_ballots, expected_tally};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_crypto::UserSigningKey;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::Consistency;
use wardens_protocol::wire::AdmissionError;

/// An unverified election's census has weight 1 for every voter.
const WEIGHTS: [u64; 24] = [1; 24];
const MAX_WEIGHT: u64 = 10;
/// Voter whose forged ballot is proved for a weight other than its census weight.
const HEAVY: usize = 5;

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

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let t = Instant::now();
    let v = f();
    (v, t.elapsed())
}

/// The forged envelopes (a) to (e) of `full_stark_tally`, each with the error it must get.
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
    // (c) a census voter's valid proof for weight 3, its census weight being 1.
    let v = &e.voters[HEAVY];
    let heavy = build_ballot(&e.circuit, &e.keys, &v.sk, &votes, 3, rng).expect("weight 3");
    // (d) a valid ballot of a voter outside the census.
    let late = UserSigningKey::generate(rng);
    let outsider =
        build_ballot(&e.circuit, &e.keys, &late, &votes, 1, rng).expect("outsider ballot");
    // (e) a valid proof under a signature that does not verify.
    let mut unsigned = honest[3].clone();
    unsigned.voter_sig[17] ^= 1;
    vec![
        ("another voter's proof", other, AdmissionError::InvalidProof),
        ("no proof", bare, AdmissionError::InvalidProof),
        (
            "proof for another weight",
            heavy,
            AdmissionError::InvalidProof,
        ),
        ("not in census", outsider, AdmissionError::NotInCensus),
        (
            "bad voter signature",
            unsigned,
            AdmissionError::BadVoterSignature,
        ),
    ]
}

/// ν = 5, θ = 3, n = 8: 24 voters, every ballot proved in parallel, two revotes in a later
/// batch, five forged envelopes rejected at admission, then close, tally and the SDK's
/// independent verification.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_stark_tally() {
    let t0 = Instant::now();
    let c = Cluster::start("full", 5).await;
    let mut rng = StdRng::seed_from_u64(0xF0_11);
    let e = (c.create_election(&mut rng, 3, mode(), MAX_WEIGHT, &WEIGHTS)).await;
    eprintln!("cluster and election ready: {:?}", t0.elapsed());

    let mut ballots: Vec<(usize, Vec<u64>)> = (0..WEIGHTS.len())
        .map(|i| (i, (0..8).map(|f| (i as u64 + f) % 4).collect()))
        .collect();
    // Two voters change their minds in a later batch.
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
