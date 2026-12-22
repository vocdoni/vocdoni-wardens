//! Shard benchmark (BENCHMARK.md): `bench <k> [repeats]` makes `k` distinct Ligero B4 ballot
//! proofs on the `bench` fixture (in parallel), records them through the shard prover's
//! native re-verification (in parallel), drops the proof bytes and packages, then times the
//! STARK alone (`prove_records`), the verify, and reports the proof size, the table heights,
//! the thread count and the process's peak RSS. One shard per process, so the RSS is that
//! run's; it covers the source proofs held in memory as well as the shard.

use std::time::{Duration, Instant};

use ballot_sumcheck_proof::config::LIGERO_B4;
use ballot_sumcheck_proof::pcs::ligero::LigeroPcs;
use ballot_sumcheck_proof::prover::Prover;
use ballots_aggr_proof::shard::{ShardBallot, ShardProver};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use rayon::prelude::*;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::fixture_with_census;

fn bench_mode() -> BallotMode {
    BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 2,
        max_value_sum: 72,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    }
}

/// `VmHWM` of this process in MiB, from `/proc/self/status`.
fn peak_rss_mib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|kb| kb.parse::<u64>().ok())
        })
        .map(|kb| kb / 1024)
        .unwrap_or(0)
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let k: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(10);
    let repeats: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(3);
    let threads = rayon::current_num_threads();
    let voters = k.min(32);
    let f = fixture_with_census(5, 3, bench_mode(), 10, voters, voters as u32, 1);
    let source = Prover::<LigeroPcs>::with_profile(f.policy.clone(), LIGERO_B4).unwrap();

    // k distinct ballots (votes, weight and ballot randomness from a per-ballot seed), proved
    // in parallel.
    let t = Instant::now();
    let inputs: Vec<(Vec<u64>, u64, usize)> = (0..k)
        .map(|i| {
            let mut rng = StdRng::seed_from_u64(7 + i as u64);
            let votes: Vec<u64> = (0..8).map(|_| rng.random::<u64>() % 4).collect();
            (votes, 1 + rng.random::<u64>() % 10, i % voters)
        })
        .collect();
    let made: Vec<_> = inputs
        .par_iter()
        .enumerate()
        .map(|(i, (votes, weight, voter))| {
            let mut rng = StdRng::seed_from_u64(1_000_003 + i as u64);
            let (_, pkg, wit) = f.ballot(*voter, votes, *weight, &mut rng);
            let proof = source.prove(&pkg, &wit, *weight).unwrap();
            (pkg, *weight, proof)
        })
        .collect();
    let source_time = t.elapsed();
    let source_bytes: usize = made.iter().map(|(_, _, p)| p.len()).sum();
    let rss_sources = peak_rss_mib();

    let t = Instant::now();
    let shard = ShardProver::new(source, k).unwrap();
    let setup = t.elapsed();

    // Native re-verification, in parallel, then the proofs and packages are dropped.
    let t = Instant::now();
    let records = {
        let ballots: Vec<ShardBallot<'_>> = made
            .iter()
            .map(|(pkg, weight, proof)| ShardBallot {
                package: pkg,
                weight: *weight,
                proof,
            })
            .collect();
        shard.records(&ballots).unwrap()
    };
    let reverify = t.elapsed();
    drop(made);

    let mut proves = Vec::with_capacity(repeats);
    let mut verifies = Vec::with_capacity(repeats);
    let mut bytes = Vec::new();
    for _ in 0..repeats {
        let t = Instant::now();
        bytes = shard.prove_records(&records).unwrap();
        proves.push(t.elapsed());
        let t = Instant::now();
        shard.verify(&bytes).unwrap();
        verifies.push(t.elapsed());
    }
    let rss_peak = peak_rss_mib();
    println!(
        "k={k} threads={threads} rows_per_ballot={} heights={:?} source_proofs={:.3}s \
         source_bytes={} rss_after_sources_mib={rss_sources} setup={:.3}s reverify={:.3}s \
         stark={:.3}s verify={:.3}ms proof_bytes={} rss_peak_mib={rss_peak}",
        shard.schedule().rows_per_ballot(),
        shard.heights(),
        source_time.as_secs_f64(),
        source_bytes,
        setup.as_secs_f64(),
        reverify.as_secs_f64(),
        median(proves).as_secs_f64(),
        median(verifies).as_secs_f64() * 1e3,
        bytes.len(),
    );
}
