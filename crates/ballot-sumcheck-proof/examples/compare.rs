//! Side-by-side timing of the STARK (`wardens-circuit`) and the sumcheck prover
//! (`ballot-sumcheck-proof`) on one `wardens-wasm` fixture. Usage:
//! `compare <fixture-dir> <prover> [runs]`, prover in `stark` or one of the sumcheck
//! backend profiles `fri-b16`, `fri-b4`, `basefold-b16`, `basefold-b4`, `ligero-b16`,
//! `ligero-b4`, `whir-b16`, `whir-b4`, `whir-w6`, `whir-w5` (`sumcheck-b16`/`sumcheck-b4`
//! alias the FRI ones);
//! runs defaults 6 (one cold, the rest warm). Prints one JSON line per prove run and one
//! line with verify min/median/max over 7 calls on the last proof, and the process's
//! peak RSS (`VmHWM` from `/proc/self/status`). `scripts/sumcheck-bench.sh` runs this once
//! per (fixture, prover) so each measurement is in its own clean process.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use ballot_sumcheck_proof::config::{ALL_PROFILES, Backend, Profile};
use ballot_sumcheck_proof::pcs::Pcs;
use ballot_sumcheck_proof::pcs::basefold::BasefoldPcs;
use ballot_sumcheck_proof::pcs::fri::FriPcs;
use ballot_sumcheck_proof::pcs::ligero::LigeroPcs;
use ballot_sumcheck_proof::pcs::whir::WhirPcs;
use ballot_sumcheck_proof::prover::Prover;
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::witness::decode_witness;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_circuit::config::ProverConfig;
use wardens_protocol::package::{Package, PackageWitness, parse_full_package};

/// One prover under test; the sumcheck ones are boxed per backend type.
enum Harness {
    Stark(Box<ElectionCircuit>),
    Sumcheck(Box<dyn Sumcheck>),
}

/// Object-safe view of `Prover<P>` for the harness.
trait Sumcheck {
    fn label(&self) -> String;
    fn prove(&self, pkg: &Package, w: &PackageWitness, weight: u64) -> Result<Vec<u8>, String>;
    fn verify(&self, pkg: &Package, weight: u64, proof: &[u8]) -> Result<(), String>;
}

impl<P: Pcs> Sumcheck for Prover<P> {
    fn label(&self) -> String {
        self.profile.label()
    }

    fn prove(&self, pkg: &Package, w: &PackageWitness, weight: u64) -> Result<Vec<u8>, String> {
        Prover::prove(self, pkg, w, weight).map_err(|e| e.to_string())
    }

    fn verify(&self, pkg: &Package, weight: u64, proof: &[u8]) -> Result<(), String> {
        Prover::verify(self, pkg, weight, proof).map_err(|e| e.to_string())
    }
}

fn sumcheck_for(policy: StarkElectionParams, profile: Profile) -> Box<dyn Sumcheck> {
    match profile.backend {
        Backend::Fri => Box::new(Prover::<FriPcs>::with_profile(policy, profile).expect("fri")),
        Backend::Basefold => {
            Box::new(Prover::<BasefoldPcs>::with_profile(policy, profile).expect("basefold"))
        }
        Backend::Ligero => {
            Box::new(Prover::<LigeroPcs>::with_profile(policy, profile).expect("ligero"))
        }
        Backend::Whir => Box::new(Prover::<WhirPcs>::with_profile(policy, profile).expect("whir")),
    }
}

impl Harness {
    fn name(&self) -> String {
        match self {
            Harness::Stark(_) => "stark".into(),
            Harness::Sumcheck(p) => p.label(),
        }
    }

    fn prove(&self, pkg: &Package, w: &PackageWitness, weight: u64) -> Result<Vec<u8>, String> {
        match self {
            Harness::Stark(c) => {
                let cfg = ProverConfig::from_os().map_err(|e| e.to_string())?;
                c.prove(&cfg, pkg, w, weight).map_err(|e| e.to_string())
            }
            Harness::Sumcheck(p) => p.prove(pkg, w, weight),
        }
    }

    fn verify(&self, pkg: &Package, weight: u64, proof: &[u8]) -> Result<(), String> {
        match self {
            Harness::Stark(c) => c.verify(pkg, weight, proof).map_err(|e| e.to_string()),
            Harness::Sumcheck(p) => p.verify(pkg, weight, proof),
        }
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(args.next().unwrap_or_else(|| {
        eprintln!("usage: compare <fixture-dir> <prover> [runs]");
        std::process::exit(2);
    }));
    let kind = args.next().unwrap_or_else(|| "fri-b16".into());
    let runs: usize = args.next().map_or(6, |r| r.parse().expect("runs"));

    let read = |name: &str| std::fs::read(dir.join(name)).expect(name);
    let policy_bytes = read("policy.bin");
    let package_bytes = read("package.bin");
    let witness_bytes = read("witness.bin");
    let weight: u64 = (String::from_utf8(read("weight.txt")).expect("weight.txt"))
        .trim()
        .parse()
        .expect("weight");

    let policy = StarkElectionParams::decode(&policy_bytes).expect("policy");
    // The fixture holds the full form the voter submits; the provers read the public form.
    let pkg = parse_full_package(&policy.wardens, &package_bytes)
        .expect("package")
        .package;
    let witness = decode_witness(&witness_bytes).expect("witness");

    let label = match kind.as_str() {
        "sumcheck-b16" => "fri-b16".to_string(),
        "sumcheck-b4" => "fri-b4".to_string(),
        other => other.to_string(),
    };
    let prover = if label == "stark" {
        Harness::Stark(Box::new(ElectionCircuit::new(policy).expect("circuit")))
    } else if let Some(profile) = ALL_PROFILES.into_iter().find(|p| p.label() == label) {
        Harness::Sumcheck(sumcheck_for(policy, profile))
    } else {
        eprintln!("unknown prover {kind}");
        return ExitCode::FAILURE;
    };
    let name = prover.name();

    let mut last: Option<Vec<u8>> = None;
    for run in 1..=runs {
        let t0 = Instant::now();
        let bytes = match prover.prove(&pkg, &witness, weight) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{name} prove run {run}: {e}");
                return ExitCode::FAILURE;
            }
        };
        let ms = t0.elapsed().as_secs_f64() * 1e3;
        let kind_s = if run == 1 { "cold" } else { "warm" };
        println!(
            "{{\"prover\":\"{name}\",\"run\":{run},\"kind\":\"{kind_s}\",\
             \"prove_ms\":{ms:.1},\"proof_bytes\":{}}}",
            bytes.len()
        );
        last = Some(bytes);
    }

    let proof = last.expect("at least one run");
    let mut verify_times = Vec::with_capacity(7);
    for _ in 0..7 {
        let t0 = Instant::now();
        prover
            .verify(&pkg, weight, &proof)
            .expect("verify honest proof");
        verify_times.push(t0.elapsed().as_secs_f64() * 1e3);
    }
    verify_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = verify_times[verify_times.len() / 2];
    let min = verify_times[0];
    let max = verify_times[verify_times.len() - 1];
    let peak_rss_kb = peak_rss_kb().unwrap_or(0);
    println!(
        "{{\"prover\":\"{name}\",\"verify_ms_median\":{median:.2},\
         \"verify_ms_min\":{min:.2},\"verify_ms_max\":{max:.2},\
         \"proof_bytes\":{},\"peak_rss_kb\":{peak_rss_kb}}}",
        proof.len()
    );
    ExitCode::SUCCESS
}

/// Peak resident set size (`VmHWM`) from `/proc/self/status`, so `scripts/sumcheck-bench.sh`
/// stays portable even where GNU `/usr/bin/time -f '%M'` is not installed.
fn peak_rss_kb() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}
