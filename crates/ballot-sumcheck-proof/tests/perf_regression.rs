//! Keeps the ν=5 bench prover under budget. STATEMENT.md "API" sets the target in the tens
//! of milliseconds for the linear-map piece; this test only guards against a regression
//! back to the O(N²) Horner commit that once pushed prove past 80 s.

use std::time::Instant;

use ballot_sumcheck_proof::prover::SumcheckProver;
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::fixture_with_census;

fn bench_mode() -> BallotMode {
    BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 2,
        max_value_sum: 72,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    }
}

#[test]
fn prove_and_verify_at_nu5_stay_under_budget() {
    let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(1),
    );
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let t = Instant::now();
    let bytes = p.prove(&pkg, &w, 7).expect("prove");
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    p.verify(&pkg, 7, &bytes).expect("verify");
    let verify_ms = t.elapsed().as_secs_f64() * 1e3;
    eprintln!(
        "perf nu=5 prove_ms={prove_ms:.1} verify_ms={verify_ms:.1} bytes={}",
        bytes.len()
    );
    // Budget leaves ~8x headroom for loaded CI runners.
    assert!(
        prove_ms < 5000.0,
        "prove_ms={prove_ms:.1} exceeds 5 s budget"
    );
    assert!(
        verify_ms < 2000.0,
        "verify_ms={verify_ms:.1} exceeds 2 s budget"
    );
}
