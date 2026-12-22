//! Root benchmark (BENCHMARK.md): `root_bench <n> [k] [repeats]` makes `n` shard proofs of `k`
//! distinct ballots each on the `bench` fixture (ballot proofs and shard proofs in parallel),
//! then times the root's native pass over the `n` shard proofs (shard verification, replay,
//! program execution), the STARK alone, the verify, and reports sizes and peak RSS.

use std::time::{Duration, Instant};

use ballot_sumcheck_proof::config::LIGERO_B4;
use ballot_sumcheck_proof::pcs::ligero::LigeroPcs;
use ballot_sumcheck_proof::prover::Prover;
use ballots_aggr_proof::shard::{ShardBallot, ShardProver};
use ballots_root_proof::root::RootProver;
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
    let n: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(10);
    let k: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(8);
    let repeats: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
    let threads = rayon::current_num_threads();
    let voters = k.min(32);
    let f = fixture_with_census(5, 3, bench_mode(), 10, voters, voters as u32, 1);
    let source = Prover::<LigeroPcs>::with_profile(f.policy.clone(), LIGERO_B4).unwrap();

    // n·k distinct ballot proofs, in parallel.
    let t = Instant::now();
    let made: Vec<_> = (0..n * k)
        .into_par_iter()
        .map(|i| {
            let mut rng = StdRng::seed_from_u64(7 + i as u64);
            let votes: Vec<u64> = (0..8).map(|_| rng.random::<u64>() % 4).collect();
            let weight = 1 + rng.random::<u64>() % 10;
            let (_, pkg, wit) = f.ballot(i % voters, &votes, weight, &mut rng);
            let proof = source.prove(&pkg, &wit, weight).unwrap();
            (pkg, weight, proof)
        })
        .collect();
    let ballot_time = t.elapsed();

    // n shard proofs of k ballots, in parallel.
    let shard = ShardProver::new(source, k).unwrap();
    let t = Instant::now();
    let shard_proofs: Vec<Vec<u8>> = made
        .par_chunks(k)
        .map(|chunk| {
            let ballots: Vec<ShardBallot<'_>> = chunk
                .iter()
                .map(|(pkg, weight, proof)| ShardBallot {
                    package: pkg,
                    weight: *weight,
                    proof,
                })
                .collect();
            shard.prove(&ballots).unwrap()
        })
        .collect();
    let shard_time = t.elapsed();
    let shard_bytes: usize = shard_proofs.iter().map(Vec::len).sum();
    drop(made);
    let rss_shards = peak_rss_mib();

    let t = Instant::now();
    let root = RootProver::new(&shard, n).unwrap();
    let setup = t.elapsed();
    let refs: Vec<&[u8]> = shard_proofs.iter().map(Vec::as_slice).collect();
    let t = Instant::now();
    let wires = root.wires(&refs).unwrap();
    let native = t.elapsed();
    drop(shard_proofs);

    let mut proves = Vec::with_capacity(repeats);
    let mut verifies = Vec::with_capacity(repeats);
    let mut bytes = Vec::new();
    for _ in 0..repeats {
        let t = Instant::now();
        bytes = root.prove_wires(&wires).unwrap();
        proves.push(t.elapsed());
        let t = Instant::now();
        root.verify(&bytes).unwrap();
        verifies.push(t.elapsed());
    }
    println!(
        "n={n} k={k} threads={threads} gates_per_shard={} heights={:?} ballot_proofs={:.3}s \
         shard_proofs={:.3}s shard_bytes={shard_bytes} rss_after_shards_mib={rss_shards} \
         setup={:.3}s native={:.3}s stark={:.3}s verify={:.3}ms proof_bytes={} rss_peak_mib={}",
        root.program().len(),
        root.heights(),
        ballot_time.as_secs_f64(),
        shard_time.as_secs_f64(),
        setup.as_secs_f64(),
        native.as_secs_f64(),
        median(proves).as_secs_f64(),
        median(verifies).as_secs_f64() * 1e3,
        bytes.len(),
        peak_rss_mib(),
    );
}
