//! Intermediate e2e slice at the Dev level: the STARK checks the ballot mode, the packing and
//! the package, but the credential weight is not yet verified in-STARK (the prover checks it
//! natively). T14 replaces this test with the full CSP-in-STARK run.
#![cfg(feature = "dev-no-credential")]

mod common;

use std::time::{Duration, Instant};

use ballot::mode::BallotMode;
use ballot::params::Level;
use common::{Cluster, build_ballots, expected_tally};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::Consistency;
use wardens_protocol::wire::AdmissionError;

const WEIGHTS: [u64; 10] = [1, 3, 1, 10, 2, 1, 5, 1, 7, 1];

/// ν = 5, θ = 3, n = 4 weighted, 10 voters, one revote in a later batch and one envelope that
/// carries another voter's proof, rejected at admission.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slice_dev_level_tally() {
    let t0 = Instant::now();
    let c = Cluster::start("slice", 5).await;
    let mode = BallotMode {
        num_fields: 4,
        min_value: 0,
        max_value: 15,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 30,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    };
    let mut rng = StdRng::seed_from_u64(0x511CE);
    let e = (c.create_election(&mut rng, 3, mode, 10, Level::DevNoCredential, &WEIGHTS)).await;
    eprintln!("cluster and election ready: {:?}", t0.elapsed());

    let mut ballots: Vec<(usize, Vec<u64>)> = (0..WEIGHTS.len())
        .map(|i| {
            let j = u64::try_from(i).unwrap();
            (i, (0..4).map(|f| (3 * j + 5 * f + 1) % 8).collect())
        })
        .collect();
    // The weight-10 voter changes its mind in a later batch.
    ballots.push((3, vec![15, 0, 0, 15]));
    let t = Instant::now();
    let envelopes = build_ballots(&e, &ballots, 100);
    eprintln!("{} ballots proved: {:?}", envelopes.len(), t.elapsed());

    // Voter 1's package with voter 0's valid proof: alone in its batch, so only it is judged.
    let mut forged = envelopes[1].clone();
    forged.validity_proof = envelopes[0].validity_proof.clone();
    assert_eq!(
        c.reject(&e, vec![forged]).await,
        vec![(0, AdmissionError::InvalidProof)]
    );

    for chunk in envelopes[..10].chunks(6) {
        c.submit(&e, chunk.to_vec()).await;
    }
    c.submit(&e, envelopes[10..].to_vec()).await;
    assert_eq!(c.close(&e).await, ElectionState::Closing);
    let r = c.wait_terminal(&e, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let result = r.result.expect("result");

    let fields = (e.policy.packing())
        .decode_tally(mode.num_fields, &result.tally)
        .expect("decode tally");
    let expected = expected_tally(&e, &ballots);
    assert_ne!(
        expected,
        expected_tally(&e, &ballots[..10]),
        "the revote counts"
    );
    assert_eq!(fields, expected);
    let out = c.verify(&e).await;
    assert_eq!(out.tally, result.tally);
    if out.partials > 3 {
        assert_eq!(out.consistency, Consistency::Consistent);
    }
    eprintln!("tally {fields:?}, total {:?}", t0.elapsed());
    c.shutdown().await;
}
