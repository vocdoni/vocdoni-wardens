//! Shard benchmark (BENCHMARK.md): `bench <k> [repeats]` makes up to `MAX_DISTINCT` Ligero B4
//! ballot proofs on the `bench` fixture and cycles them to fill a shard of `k` ballots, then
//! times the native re-verification of the `k` proofs, the shard prove (which includes that
//! re-verification), the shard verify, and reports the proof size, the table heights and the
//! process's peak RSS before and after the shard. One shard per process, so the RSS is that
//! run's. The aggregate's work does not depend on the proofs being distinct; holding 50,000
//! distinct proofs would cost 8 GB of memory that is not the shard's.

use std::time::{Duration, Instant};

use ballot_sumcheck_proof::config::LIGERO_B4;
use ballot_sumcheck_proof::pcs::ligero::LigeroPcs;
use ballot_sumcheck_proof::prover::Prover;
use ballots_aggr_proof::shard::{ShardBallot, ShardProver};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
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
    /// Distinct source proofs made; a larger shard cycles them.
    const MAX_DISTINCT: usize = 1000;
    let distinct = k.min(MAX_DISTINCT);
    let voters = distinct.min(32);
    let f = fixture_with_census(5, 3, bench_mode(), 10, voters, voters as u32, 1);
    let source = Prover::<LigeroPcs>::with_profile(f.policy.clone(), LIGERO_B4).unwrap();

    // k distinct ballot proofs (fresh randomness each), voters cycling.
    let mut rng = StdRng::seed_from_u64(7);
    let t = Instant::now();
    let mut packages = Vec::with_capacity(distinct);
    let mut weights = Vec::with_capacity(distinct);
    let mut proofs = Vec::with_capacity(distinct);
    for i in 0..distinct {
        let votes: Vec<u64> = (0..8).map(|_| rng.random::<u64>() % 4).collect();
        let weight = 1 + rng.random::<u64>() % 10;
        let (_, pkg, wit) = f.ballot(i % voters, &votes, weight, &mut rng);
        proofs.push(source.prove(&pkg, &wit, weight).unwrap());
        packages.push(pkg);
        weights.push(weight);
    }
    let source_time = t.elapsed();
    let source_bytes: usize = proofs.iter().map(Vec::len).sum();
    let rss_before = peak_rss_mib();

    let t = Instant::now();
    let shard = ShardProver::new(source, k).unwrap();
    let setup = t.elapsed();
    let ballots: Vec<ShardBallot<'_>> = (0..k)
        .map(|i| ShardBallot {
            package: &packages[i % distinct],
            weight: weights[i % distinct],
            proof: &proofs[i % distinct],
        })
        .collect();

    // Native re-verification of the k proofs, what the shard prover repeats inside prove.
    let t = Instant::now();
    for b in &ballots {
        shard
            .source()
            .verify_recorded(b.package, b.weight, b.proof)
            .unwrap();
    }
    let reverify = t.elapsed();

    let mut proves = Vec::with_capacity(repeats);
    let mut verifies = Vec::with_capacity(repeats);
    let mut bytes = Vec::new();
    for _ in 0..repeats {
        let t = Instant::now();
        bytes = shard.prove(&ballots).unwrap();
        proves.push(t.elapsed());
        let t = Instant::now();
        shard.verify(&bytes).unwrap();
        verifies.push(t.elapsed());
    }
    let rss_after = peak_rss_mib();
    let prove = median(proves);
    let verify = median(verifies);
    println!(
        "k={k} distinct={distinct} rows_per_ballot={} heights={:?} source_proofs={:.3}s source_bytes={} setup={:.3}s \
         reverify={:.3}s prove={:.3}s stark_only={:.3}s verify={:.3}ms proof_bytes={} \
         rss_before_mib={rss_before} rss_after_mib={rss_after}",
        shard.schedule().rows_per_ballot(),
        shard.heights(),
        source_time.as_secs_f64(),
        source_bytes,
        setup.as_secs_f64(),
        reverify.as_secs_f64(),
        prove.as_secs_f64(),
        prove.saturating_sub(reverify).as_secs_f64(),
        verify.as_secs_f64() * 1e3,
        bytes.len(),
    );
}
