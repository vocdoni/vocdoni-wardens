//! Ballots proved at once from several threads on a small rayon pool never stall on a worker
//! spinning on a lock its own stack holds (vendor/p3-batch-stark/UPSTREAM.md, "Local fix").
//! CI runs it: `cargo test --release -p wardens-circuit --features parallel --test
//! concurrent_provers -- --ignored`.
#![cfg(feature = "parallel")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::fixture;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_circuit::config::ProverConfig;

/// A size from the environment, so a soak run can raise the pool, provers or proofs.
fn knob(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[test]
#[ignore = "heavy: hundreds of proofs; run with --features parallel -- --ignored"]
fn concurrent_provers_do_not_stall() {
    let pool = knob("WARDENS_STALL_POOL", 4);
    let provers = knob("WARDENS_STALL_PROVERS", 8);
    let proofs = knob("WARDENS_STALL_PROOFS", 400);
    // A proof takes about a second here; no proof at all in this long is a stuck prover.
    let stall = Duration::from_secs(knob("WARDENS_STALL_SECS", 30) as u64);
    rayon::ThreadPoolBuilder::new()
        .num_threads(pool)
        .build_global()
        .unwrap();

    let mode = BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 1,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 8,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    };
    let f = fixture(5, 3, mode, 1, provers, 11);
    let c = ElectionCircuit::new(f.policy.clone()).unwrap();
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<()>();
    let t0 = Instant::now();
    std::thread::scope(|s| {
        for p in 0..provers {
            let (f, c, next, tx) = (&f, &c, &next, tx.clone());
            s.spawn(move || {
                let votes: Vec<u64> = (0..8).map(|j| u64::from((p + j) % 2 == 0)).collect();
                let (_, pkg, w) = f.ballot(p, &votes, 1, &mut StdRng::seed_from_u64(p as u64));
                while next.fetch_add(1, Ordering::Relaxed) < proofs {
                    let proof = c.prove(&ProverConfig::from_os().unwrap(), &pkg, &w, 1);
                    c.verify(&pkg, 1, &proof.unwrap()).unwrap();
                    if tx.send(()).is_err() {
                        return;
                    }
                }
            });
        }
        drop(tx);
        for done in 0..proofs {
            if rx.recv_timeout(stall).is_err() {
                eprintln!(
                    "stalled after {done} of {proofs} proofs in {:?}",
                    t0.elapsed()
                );
                // The stuck workers never return, so the scope would never end.
                std::process::exit(101);
            }
        }
    });
    let secs = t0.elapsed().as_secs_f64();
    eprintln!(
        "{proofs} proofs, {provers} provers on {pool} rayon threads: {:.2} proofs/s",
        proofs as f64 / secs
    );
}
