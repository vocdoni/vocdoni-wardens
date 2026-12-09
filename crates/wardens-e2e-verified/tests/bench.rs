//! Close-to-result time of a verified election with 1000 ballots (README, "Measured numbers").
//! Run with `cargo test --release -p wardens-e2e-verified --test bench -- --ignored --nocapture`.

#[allow(dead_code)]
mod common;

use std::time::{Duration, Instant};

use common::{Cluster, Setup, build_ballots, expected_tally};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_protocol::state::ElectionState;

const VOTERS: usize = 1000;
const BATCH: usize = 50;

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
        weighted: false,
    }
}

/// Admits 1000 proved ballots, then times the close to the `Finished` result.
async fn close_to_result(name: &str, nu: u8, theta: u8) {
    let c = Cluster::start_with(name, nu, Setup::default()).await;
    let mut rng = StdRng::seed_from_u64(0xB0_01);
    let e = c
        .create_election(&mut rng, theta, mode(), 1, &[1; VOTERS])
        .await;
    let ballots: Vec<(usize, Vec<u64>)> = (0..VOTERS)
        .map(|i| (i, (0..8).map(|f| (i as u64 + f) % 4).collect()))
        .collect();
    let t = Instant::now();
    let envelopes: Vec<_> = build_ballots(&e, &ballots, 1)
        .into_iter()
        .map(|(env, _)| env)
        .collect();
    eprintln!("nu {nu}: {VOTERS} ballot proofs in {:?}", t.elapsed());
    let t = Instant::now();
    for chunk in envelopes.chunks(BATCH) {
        c.submit(&e, chunk.to_vec()).await;
    }
    eprintln!("nu {nu}: admission in {:?}", t.elapsed());

    let t = Instant::now();
    c.close(&e).await;
    let r = c.wait_terminal(&e, Duration::from_secs(600)).await;
    let ms = t.elapsed().as_secs_f64() * 1e3;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let tally = r.result.expect("result").tally;
    let fields = (e.policy.packing())
        .decode_tally(e.policy.mode.num_fields, &tally)
        .expect("decode tally");
    assert_eq!(fields, expected_tally(&e, &ballots));
    eprintln!("BENCH close_to_result nu={nu} theta={theta} ballots={VOTERS}: {ms:.0} ms");
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --ignored --nocapture"]
async fn close_to_result_time() {
    close_to_result("bench-nu5", 5, 3).await;
    close_to_result("bench-nu16", 16, 9).await;
}
