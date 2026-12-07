//! Native single-thread timing of the same prover the WASM entry runs: `native [dir] [runs]`.
//! Run 1 is cold (fresh process), the rest warm; one JSON line per run.

use std::path::PathBuf;
use std::time::Instant;

use ballot_stark_wasm::prove_timed;

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(args.next().unwrap_or("target/wasm-fixture".into()));
    let runs: usize = args.next().map_or(3, |r| r.parse().expect("runs"));
    let read = |name: &str| std::fs::read(dir.join(name)).expect(name);
    let inputs = ["policy.bin", "package.bin", "witness.bin"].map(read);
    let weight: u64 = (String::from_utf8(read("weight.txt")).expect("weight.txt"))
        .trim()
        .parse()
        .expect("weight");
    let start = Instant::now();
    let now = || start.elapsed().as_secs_f64() * 1e3;
    for run in 1..=runs {
        let t0 = now();
        let (proof, t) = prove_timed(&inputs[0], &inputs[1], &inputs[2], weight, &now)
            .unwrap_or_else(|e| panic!("prove: {e}"));
        let wall = now() - t0;
        let kind = if run == 1 { "cold" } else { "warm" };
        println!(
            "{{\"target\":\"native\",\"run\":{run},\"kind\":\"{kind}\",\"wall_ms\":{wall:.1},\"timings\":{}}}",
            t.json(proof.len())
        );
    }
}
