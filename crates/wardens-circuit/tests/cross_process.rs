//! On the real statement, a ballot proof verifies in another process that rebuilt the
//! circuit and its setup from the policy bytes alone, so nothing is shared in memory with the
//! prover. The parent re-runs this test binary to verify.

use std::path::PathBuf;
use std::process::Command;

use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::testing::fixture;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_circuit::config::ProverConfig;
use wardens_circuit::validator::StarkValidator;
use wardens_protocol::package::parse_full_package;
use wardens_protocol::validator::BallotValidator;

const DIR_ENV: &str = "STARK_CHILD_DIR";
const WEIGHT: u64 = 7;

#[test]
fn cross_process_verify() {
    let mode = BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 2,
        max_value_sum: 72,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    };
    let f = fixture(5, 3, mode, 10, 6, 3);
    let (bytes, pkg, witness) = f.ballot(
        4,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        WEIGHT,
        &mut StdRng::seed_from_u64(4),
    );
    let circuit = ElectionCircuit::new(f.policy.clone()).unwrap();
    let cfg = ProverConfig::from_os().unwrap();
    let proof = circuit.prove(&cfg, &pkg, &witness, WEIGHT).unwrap();

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cross_process_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("policy.bin"), f.policy.encode()).unwrap();
    std::fs::write(dir.join("package.bin"), &bytes).unwrap();
    std::fs::write(dir.join("proof.bin"), &proof).unwrap();
    let marker = dir.join("verified");
    let _ = std::fs::remove_file(&marker);

    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_verify", "--ignored", "--nocapture"])
        .env(DIR_ENV, &dir)
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed:\n{log}");
    // The marker proves the child ran the verification rather than filtering it out.
    assert!(marker.exists(), "child did not verify:\n{log}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Run only by `cross_process_verify`, which sets `STARK_CHILD_DIR`.
#[test]
#[ignore = "child process of cross_process_verify"]
fn child_verify() {
    let Some(dir) = std::env::var_os(DIR_ENV).map(PathBuf::from) else {
        return;
    };
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let policy = StarkElectionParams::decode(&read("policy.bin")).unwrap();
    let pkg = parse_full_package(&policy.wardens, &read("package.bin"))
        .unwrap()
        .package;
    let proof = read("proof.bin");
    let validator = StarkValidator::new();
    validator.register(policy.clone()).unwrap();
    validator
        .check(&policy.wardens, &pkg, WEIGHT, Some(&proof))
        .unwrap();
    // The proof is bound to its package and its weight.
    let mut other = pkg.clone();
    other.nonce[0] ^= 1;
    assert!(
        validator
            .check(&policy.wardens, &other, WEIGHT, Some(&proof))
            .is_err()
    );
    assert!(
        validator
            .check(&policy.wardens, &pkg, WEIGHT + 1, Some(&proof))
            .is_err()
    );
    std::fs::write(dir.join("verified"), b"ok").unwrap();
}
