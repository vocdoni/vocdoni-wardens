//! AC10(a): a proof verifies in another process that rebuilt the setup itself, so nothing is
//! shared in memory with the prover. The parent re-runs this test binary to verify.

use std::path::PathBuf;
use std::process::Command;

use circuit::config::{ProverConfig, PublicConfig};
use circuit::stark;
use circuit::toy::{Batch, push_cube_pair};
use circuit::wire::{decode_proof, encode_proof};

const DIR_ENV: &str = "STARK_CHILD_DIR";

fn toy_batch() -> Batch {
    let mut batch = Batch {
        airs: vec![],
        traces: vec![],
    };
    push_cube_pair(&mut batch, 256);
    batch
}

#[test]
fn cross_process_verify() {
    let batch = toy_batch();
    let pvs = vec![vec![]; batch.airs.len()];
    let pd = stark::setup(&PublicConfig::new(), &batch.airs, &batch.heights()).unwrap();
    let cfg = ProverConfig::from_os().unwrap();
    let proof = stark::prove(&cfg, &pd, &batch.airs, &batch.traces, &pvs).unwrap();
    let bytes = encode_proof(&proof, None).unwrap();

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cross_process_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("proof.bin"), &bytes).unwrap();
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
    let bytes = std::fs::read(dir.join("proof.bin")).unwrap();
    let (proof, _) = decode_proof(&bytes, None).unwrap();
    let batch = toy_batch();
    let heights = batch.heights();
    let pvs = vec![vec![]; batch.airs.len()];
    let cfg = PublicConfig::new();
    let vd = stark::setup(&cfg, &batch.airs, &heights).unwrap();
    stark::verify(&cfg, &vd.common, &batch.airs, &heights, &proof, &pvs).unwrap();
    std::fs::write(dir.join("verified"), b"ok").unwrap();
}
