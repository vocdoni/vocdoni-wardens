//! Peak memory of decoding crafted ballot proofs under the size cap (SPEC.md "Untrusted input").
//! Each decode runs in a child process of this test binary, which resets its peak RSS
//! (`/proc/self/clear_refs`) right before the decode, so the parent reads the decode's own peak.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::Command;

use p3_batch_stark::BatchProof;
use p3_batch_stark::config::Commitment;
use p3_field::PrimeCharacteristicRing;
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::fixture;
use wardens_circuit::bounded;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_circuit::config::{Config, ProverConfig, Val};
use wardens_circuit::wire::{
    DECODE_MEMORY_PER_BYTE, MAX_PROOF_BYTES, PROOF_VERSION, decode_proof, encode_proof,
};

const FILE_ENV: &str = "DECODE_MEMORY_FILE";

fn honest_proof() -> Vec<u8> {
    let mode = BallotMode {
        num_fields: 2,
        min_value: 0,
        max_value: 15,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 30,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    };
    let f = fixture(3, 2, mode, 100, 4, 7);
    let (_, pkg, w) = f.ballot(0, &[1, 2], 1, &mut StdRng::seed_from_u64(1));
    let circuit = ElectionCircuit::new(f.policy.clone()).unwrap();
    circuit
        .prove(&ProverConfig::from_os().unwrap(), &pkg, &w, 1)
        .unwrap()
}

/// The honest proof with its first FRI input opening's values replaced by `[[]]` repeated to
/// the cap: 2 wire bytes for a vector slot and a one-slot allocation (about 56 bytes).
fn nested(honest: &[u8]) -> Vec<u8> {
    let mut p = decode_proof(honest).unwrap();
    p.opening_proof.1.input_openings[0].opened_values.clear();
    let base = encode_proof(&p).unwrap().len();
    let n = (MAX_PROOF_BYTES - base + 1 - 4) / 2;
    p.opening_proof.1.input_openings[0].opened_values = vec![vec![vec![]]; n];
    let bytes = encode_proof(&p).unwrap();
    assert!(bytes.len() <= MAX_PROOF_BYTES && bytes.len() > MAX_PROOF_BYTES - 8);
    bytes
}

/// The worst case under the memory bound: about 90% of the budget left by the cap's own bytes
/// charged to nested vectors, the rest of the cap filled with one long salt vector.
fn at_budget(honest: &[u8]) -> Vec<u8> {
    let mut p = decode_proof(honest).unwrap();
    let opening = &mut p.opening_proof.1.input_openings[0];
    // Charged per element: a 24-byte slot, and its one-slot allocation of 24 + 32 bytes.
    let n = (90 * (DECODE_MEMORY_PER_BYTE - 1) * MAX_PROOF_BYTES / 100 - 2 * honest.len()) / 80;
    opening.opened_values = vec![vec![vec![]]; n];
    let base = encode_proof(&p).unwrap().len();
    let k = (MAX_PROOF_BYTES - base - 4) / 8;
    let salts = &mut p.opening_proof.1.input_openings[0].opening_proof.0[0][0];
    salts.extend(std::iter::repeat_n(Val::ZERO, k));
    let bytes = encode_proof(&p).unwrap();
    assert!(bytes.len() > MAX_PROOF_BYTES - 16, "{}", bytes.len());
    bytes
}

/// STARK-01: an honest proof's commitments, then as many empty instances (8 bytes each) as fit.
fn instances(honest: &[u8]) -> Vec<u8> {
    let mut bytes = vec![PROOF_VERSION];
    bytes.extend(postcard::to_allocvec(&decode_proof(honest).unwrap().commitments).unwrap());
    let n = (MAX_PROOF_BYTES - bytes.len() - 4) / 8;
    bytes.extend(postcard::to_allocvec(&n).unwrap());
    bytes.extend(std::iter::repeat_n([0u8; 8], n).flatten());
    assert!(bytes.len() <= MAX_PROOF_BYTES);
    bytes
}

/// The honest proof with its main commitment widened to the largest cap (a power of two of
/// 32-byte digests) that fits under the size cap.
fn wide_cap(honest: &[u8]) -> Vec<u8> {
    let mut p = decode_proof(honest).unwrap();
    let room = MAX_PROOF_BYTES - honest.len() - 8;
    let n = 1usize << (room / 32).ilog2();
    p.commitments.main = Commitment::<Config>::new(vec![[3u8; 32]; n]);
    let bytes = encode_proof(&p).unwrap();
    assert!(bytes.len() > MAX_PROOF_BYTES / 2, "{}", bytes.len());
    bytes
}

/// The decode's peak RSS growth in bytes and whether it decoded, from a child process.
fn peak_of(dir: &Path, name: &str, bytes: &[u8]) -> (usize, bool) {
    let file = dir.join(name);
    std::fs::write(&file, bytes).unwrap();
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_decode", "--ignored", "--nocapture"])
        .env(FILE_ENV, &file)
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&out.stdout);
    let line = log
        .lines()
        .find_map(|l| l.strip_prefix("DECODE "))
        .unwrap_or_else(|| panic!("child output: {log}"));
    if let Some(why) = log.lines().find_map(|l| l.strip_prefix("refused: ")) {
        eprintln!("{name}: {why}");
    }
    let (peak, ok) = line.split_once(' ').unwrap();
    (peak.parse().unwrap(), ok == "ok")
}

#[test]
fn crafted_proofs_decode_in_bounded_memory() {
    let honest = honest_proof();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("decode_memory_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (honest_peak, ok) = peak_of(&dir, "honest", &honest);
    assert!(ok, "the honest proof decodes");
    eprintln!("honest: {} bytes, peak +{honest_peak}", honest.len());
    for (name, bytes) in [
        ("nested", nested(&honest)),
        ("instances", instances(&honest)),
    ] {
        let (peak, ok) = peak_of(&dir, name, &bytes);
        eprintln!("{name}: {} bytes, peak +{peak}, decoded {ok}", bytes.len());
        assert!(!ok, "{name}: decoded");
        assert!(peak <= 4 * MAX_PROOF_BYTES, "{name}: peak +{peak}");
    }
    let bytes = at_budget(&honest);
    let (peak, ok) = peak_of(&dir, "at_budget", &bytes);
    eprintln!(
        "at_budget: {} bytes, peak +{peak}, decoded {ok}",
        bytes.len()
    );
    assert!(peak <= 4 * MAX_PROOF_BYTES, "at_budget: peak +{peak}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// An honest proof's commitments are caps of 16 digests; the decoder charges it at most 1.6 bytes
/// per byte (its 36 quotient matrices), under the bound of 3. A proof whose cap fills the size cap
/// decodes within the bound and is refused.
#[test]
fn decode_memory_stays_under_the_bound_with_caps() {
    let honest = honest_proof();
    let p = decode_proof(&honest).unwrap();
    assert_eq!(p.commitments.main.num_roots(), 16);
    let body = &honest[1..];
    let (_, rest, charged) =
        bounded::take_from_bytes::<BatchProof<Config>>(body, usize::MAX).unwrap();
    assert!(rest.is_empty());
    let per_byte = charged as f64 / body.len() as f64;
    eprintln!(
        "honest: {} bytes, charged {charged} ({per_byte:.2} per byte)",
        body.len()
    );
    assert!(
        per_byte <= 1.6 && per_byte < DECODE_MEMORY_PER_BYTE as f64,
        "{per_byte:.2}"
    );

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("decode_memory_caps_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bytes = wide_cap(&honest);
    let (peak, ok) = peak_of(&dir, "wide_cap", &bytes);
    eprintln!(
        "wide_cap: {} bytes, peak +{peak}, decoded {ok}",
        bytes.len()
    );
    assert!(!ok, "a 2^k-digest cap decoded");
    assert!(peak <= 4 * MAX_PROOF_BYTES, "wide_cap: peak +{peak}");
    std::fs::remove_dir_all(&dir).unwrap();
}

fn vm_hwm() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kb = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .unwrap()
        .trim()
        .trim_end_matches("kB")
        .trim();
    kb.parse::<usize>().unwrap() * 1024
}

#[test]
#[ignore = "run by crafted_proofs_decode_in_bounded_memory in a child process"]
fn child_decode() {
    let Ok(file) = std::env::var(FILE_ENV) else {
        return;
    };
    let bytes = std::fs::read(file).unwrap();
    // "5" resets the peak RSS to the current RSS.
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let before = vm_hwm();
    let res = decode_proof(&bytes);
    let peak = vm_hwm() - before;
    println!("DECODE {peak} {}", if res.is_ok() { "ok" } else { "err" });
    if let Err(e) = res {
        println!("refused: {e}");
    }
}
