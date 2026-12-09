//! Verifies `<dir>/proof.bin` natively as the hub does: `verify [dir]` (default
//! `target/wasm-fixture`). Prints verify time and size; exits non-zero on failure.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use wardens_ballot::params::StarkElectionParams;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_protocol::package::parse_package;

fn main() -> ExitCode {
    let dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or("target/wasm-fixture".into()),
    );
    let read = |name: &str| std::fs::read(dir.join(name)).expect(name);
    let policy = StarkElectionParams::decode(&read("policy.bin")).expect("policy");
    let pkg = parse_package(&policy.wardens, &read("package.bin")).expect("package");
    let proof = read("proof.bin");
    let weight: u64 = (String::from_utf8(read("weight.txt")).expect("weight.txt"))
        .trim()
        .parse()
        .expect("weight");
    let t0 = Instant::now();
    let circuit = ElectionCircuit::new(policy).expect("circuit");
    let t1 = Instant::now();
    let res = circuit.verify(&pkg, weight, &proof);
    let t2 = Instant::now();
    let ms = |a: Instant, b: Instant| (b - a).as_secs_f64() * 1e3;
    println!(
        "{{\"target\":\"native-verify\",\"election_ms\":{:.1},\"verify_ms\":{:.1},\"proof_bytes\":{}}}",
        ms(t0, t1),
        ms(t1, t2),
        proof.len()
    );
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
