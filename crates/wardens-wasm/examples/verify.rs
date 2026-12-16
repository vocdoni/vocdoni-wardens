//! Verifies `<dir>/proof.bin` natively as the hub does: `verify [dir] [runs]` (defaults
//! `target/wasm-fixture 1`). Prints verify time and size per run; exits non-zero on failure.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use wardens_ballot::params::StarkElectionParams;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_protocol::package::parse_full_package;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(args.next().unwrap_or("target/wasm-fixture".into()));
    let runs: usize = args.next().map_or(1, |r| r.parse().expect("runs"));
    let read = |name: &str| std::fs::read(dir.join(name)).expect(name);
    let policy = StarkElectionParams::decode(&read("policy.bin")).expect("policy");
    let pkg = parse_full_package(&policy.wardens, &read("package.bin"))
        .expect("package")
        .package;
    let proof = read("proof.bin");
    let weight: u64 = (String::from_utf8(read("weight.txt")).expect("weight.txt"))
        .trim()
        .parse()
        .expect("weight");
    let t0 = Instant::now();
    let circuit = ElectionCircuit::new(policy).expect("circuit");
    let t1 = Instant::now();
    let ms = |a: Instant, b: Instant| (b - a).as_secs_f64() * 1e3;
    let mut res = Ok(());
    for _ in 0..runs {
        let t2 = Instant::now();
        res = circuit.verify(&pkg, weight, &proof);
        let t3 = Instant::now();
        println!(
            "{{\"target\":\"native-verify\",\"election_ms\":{:.1},\"verify_ms\":{:.2},\"proof_bytes\":{}}}",
            ms(t0, t1),
            ms(t2, t3),
            proof.len()
        );
    }
    match res {
        Ok(()) => {
            println!("verify ok");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("verify failed: {e}");
            ExitCode::FAILURE
        }
    }
}
