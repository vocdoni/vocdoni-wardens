//! Public-API smoke tests: an honest chunk proves and verifies. The W5 case is `#[ignore]`d;
//! the report measures its time to decide whether the gate stays.

use ballot_proof_aggr::{Aggregator, DEFAULT_PROFILE};
use ballot_sumcheck_proof::config::{Profile, WHIR_B4, WHIR_W5};
use ballot_sumcheck_proof::pcs::whir::WhirPcs;
use ballot_sumcheck_proof::prover::Prover;
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::{Fixture, fixture_with_census};
use wardens_protocol::package::Package;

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

fn honest_run(f: std::sync::Arc<Fixture>, profile: Profile, weights: &[u64; 3]) {
    let agg = Aggregator::new(f.policy.clone(), profile, DEFAULT_PROFILE).expect("aggregator");
    let inner = Prover::<WhirPcs>::with_profile(f.policy.clone(), profile).expect("inner prover");
    let votes: [[u64; 8]; 3] = [
        [3, 1, 0, 2, 3, 3, 0, 1],
        [2, 2, 1, 3, 0, 0, 1, 3],
        [0, 3, 3, 0, 2, 1, 0, 2],
    ];
    let mut rng = StdRng::seed_from_u64(0xCAFE);
    let ballots: Vec<(Package, u64, Vec<u8>)> = votes
        .iter()
        .zip(weights.iter())
        .enumerate()
        .map(|(i, (v, w))| {
            let (_, pkg, wit) = f.ballot(i.min(3), v, *w, &mut rng);
            let bytes = inner.prove(&pkg, &wit, *w).expect("prove ballot");
            (pkg, *w, bytes)
        })
        .collect();
    let borrowed: Vec<(Package, u64, &[u8])> = ballots
        .iter()
        .map(|(p, w, b)| (p.clone(), *w, b.as_slice()))
        .collect();
    let proof = agg.prove(0, &borrowed).expect("prove chunk");
    agg.verify(0, &borrowed, &proof).expect("verify chunk");
}

#[test]
fn honest_chunk_proves_and_verifies_b4() {
    let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
    honest_run(f, WHIR_B4, &[7, 5, 3]);
}

#[test]
fn honest_chunk_proves_and_verifies_w5() {
    let f = fixture_with_census(16, 9, bench_mode(), 1, 4, 4, 0xD1E);
    honest_run(f, WHIR_W5, &[1, 1, 1]);
}
