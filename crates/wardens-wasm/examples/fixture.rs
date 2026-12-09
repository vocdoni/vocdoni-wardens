//! Writes the inputs of one ballot proof: `fixture [dir] [nu] [theta] [n]`, defaults
//! `target/wasm-fixture 5 3 8`. Files: policy.bin, package.bin, witness.bin and weight.txt (the
//! census weight in decimal).

use std::path::PathBuf;

use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::fixture;
use wardens_ballot::witness::encode_witness;

const VOTES: [u64; 8] = [3, 1, 0, 2, 3, 3, 0, 1];
const WEIGHT: u64 = 7;
const VOTER: usize = 4;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, default: &str| args.get(i).cloned().unwrap_or_else(|| default.into());
    let dir = PathBuf::from(arg(0, "target/wasm-fixture"));
    let nu: u8 = arg(1, "5").parse().expect("nu");
    let theta: u8 = arg(2, "3").parse().expect("theta");
    let n: u8 = arg(3, "8").parse().expect("n");
    assert!((1..=8).contains(&n), "n must be 1..=8");

    // Quadratic, weighted; at 6 voters and max_weight 10: B = 8, k = 7, L = 2 for n = 8.
    let mode = BallotMode {
        num_fields: n,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 2,
        max_value_sum: 9 * u64::from(n),
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    };
    let f = fixture(nu, theta, mode, 10, 6, 3);
    let votes = &VOTES[..usize::from(n)];
    let (package, _, witness) = f.ballot(VOTER, votes, WEIGHT, &mut StdRng::seed_from_u64(4));
    std::fs::create_dir_all(&dir).expect("fixture dir");
    let write = |name: &str, bytes: &[u8]| std::fs::write(dir.join(name), bytes).expect(name);
    write("policy.bin", &f.policy.encode());
    write("package.bin", &package);
    write("witness.bin", &encode_witness(&witness));
    write("weight.txt", WEIGHT.to_string().as_bytes());
    let _ = std::fs::remove_file(dir.join("proof.bin"));
    let p = &f.policy;
    println!(
        "fixture {}: nu={nu} theta={theta} n={n} L={} weight={WEIGHT}",
        dir.display(),
        p.packing().lanes
    );
}
