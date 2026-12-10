//! Close-to-result time of a verified election with 1000 ballots (SPEC.md "Measured numbers"),
//! and the download and time of a light and a full receipt check on it.
//! Run with `cargo test --release -p wardens-e2e-verified --test bench -- --ignored --nocapture`.

#[allow(dead_code)]
mod common;

use std::time::{Duration, Instant};

use common::{Cluster, Setup, build_ballots, expected_tally};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_complaint::wardens::WardensComplaintVerifier;
use wardens_protocol::package::pkg_digest;
use wardens_protocol::state::ElectionState;
use wardens_sdk::{verify_ballot_counted_light, verify_ballot_counted_online};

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

    let receipt = pkg_digest(&envelopes[0].package);
    let (id, p) = (e.id(), &e.policy.wardens);
    let (before, t) = (c.client.bytes_received(), Instant::now());
    let light = verify_ballot_counted_light(&c.client, &id, &c.trusted, p, &receipt)
        .await
        .expect("fetch")
        .expect("counted, light");
    let (light_ms, light_bytes) = (ms_since(t), c.client.bytes_received() - before);
    let (before, t) = (c.client.bytes_received(), Instant::now());
    let full = verify_ballot_counted_online(
        &c.client,
        &id,
        &c.trusted,
        p,
        &receipt,
        &WardensComplaintVerifier,
        None,
    )
    .await
    .expect("fetch")
    .expect("counted, full");
    let (full_ms, full_bytes) = (ms_since(t), c.client.bytes_received() - before);
    assert_eq!(light.tally, full.tally);
    eprintln!(
        "BENCH receipt_check nu={nu} ballots={VOTERS}: light {light_bytes} B {light_ms:.0} ms, \
         full {full_bytes} B {full_ms:.0} ms"
    );
    c.shutdown().await;
}

fn ms_since(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --ignored --nocapture"]
async fn close_to_result_time() {
    close_to_result("bench-nu5", 5, 3).await;
    close_to_result("bench-nu16", 16, 9).await;
}
