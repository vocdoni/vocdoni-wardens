//! Writes the inputs of one ballot proof: `fixture [dir] [nu] [theta] [n] [config]`, defaults
//! `target/wasm-fixture 5 3 8 bench`. Files: policy.bin, package.bin, witness.bin and weight.txt
//! (the census weight in decimal). `config` is `bench` (quadratic, weighted, 6 voters), `heavy`
//! (`c=1000000,m=15,w=4294967295,e=3`: one lane per field), `light` (`c=1000000,m=1,w=1,e=1`,
//! approval) or a list of `c` census, `m` max value, `w` max weight (weighted if above 1), `e`
//! cost exponent and `u` unique values (0 or 1). The voter votes at weight `w`.

use std::path::PathBuf;

use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::{BallotMode, MAX_NUM_FIELDS};
use wardens_ballot::testing::{fixture, fixture_with_census};
use wardens_ballot::witness::encode_witness;

const VOTES: [u64; 8] = [3, 1, 0, 2, 3, 3, 0, 1];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, default: &str| args.get(i).cloned().unwrap_or_else(|| default.into());
    let dir = PathBuf::from(arg(0, "target/wasm-fixture"));
    let nu: u8 = arg(1, "5").parse().expect("nu");
    let theta: u8 = arg(2, "3").parse().expect("theta");
    let n: u8 = arg(3, "8").parse().expect("n");
    let config = arg(4, "bench");
    assert!(
        (1..=MAX_NUM_FIELDS).contains(&n),
        "n must be 1..={MAX_NUM_FIELDS}"
    );

    let (f, votes, weight): (_, Vec<u64>, u64) = if config == "bench" {
        // At 6 voters and max_weight 10: B = 8, k = 7, L = 2 for n = 8.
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
        let votes = (0..usize::from(n)).map(|j| VOTES[j % 8]).collect();
        (fixture(nu, theta, mode, 10, 6, 3), votes, 7)
    } else {
        let spec = match config.as_str() {
            "heavy" => "c=1000000,m=15,w=4294967295,e=3,u=0",
            "light" => "c=1000000,m=1,w=1,e=1,u=0",
            other => other,
        };
        let (mut census, mut max, mut w, mut e, mut unique) =
            (1_000_000u32, 15u64, 1u64, 1u8, false);
        for kv in spec.split(',') {
            let (k, v) = kv.split_once('=').expect("key=value");
            match k {
                "c" => census = v.parse().expect("c"),
                "m" => max = v.parse().expect("m"),
                "w" => w = v.parse().expect("w"),
                "e" => e = v.parse().expect("e"),
                "u" => unique = v == "1",
                _ => panic!("unknown key {k}"),
            }
        }
        let mode = BallotMode {
            num_fields: n,
            min_value: 0,
            max_value: max,
            unique_values: unique,
            cost_exponent: e,
            max_value_sum: max.pow(u32::from(e)) * u64::from(n),
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: w > 1,
        };
        let votes = (0..u64::from(n))
            .map(|j| {
                if unique {
                    max - j
                } else {
                    (j * 7 + 3) % (max + 1)
                }
            })
            .collect();
        let voters = usize::try_from(census.min(6)).expect("voters");
        let f = fixture_with_census(nu, theta, mode, w, voters, census, 3);
        (f, votes, w)
    };
    let voter = f.voters.len().min(5) - 1;
    let (package, _, witness) = f.ballot(voter, &votes, weight, &mut StdRng::seed_from_u64(4));
    std::fs::create_dir_all(&dir).expect("fixture dir");
    let write = |name: &str, bytes: &[u8]| std::fs::write(dir.join(name), bytes).expect(name);
    write("policy.bin", &f.policy.encode());
    write("package.bin", &package);
    write("witness.bin", &encode_witness(&witness));
    write("weight.txt", weight.to_string().as_bytes());
    let _ = std::fs::remove_file(dir.join("proof.bin"));
    let k = f.policy.packing();
    println!(
        "{{\"fixture\":\"{}\",\"config\":\"{config}\",\"nu\":{nu},\"theta\":{theta},\"n\":{n},\"B\":{},\"k\":{},\"L\":{},\"weight\":{weight},\"package_bytes\":{}}}",
        dir.display(),
        k.bits,
        k.slots,
        k.lanes,
        package.len()
    );
}
