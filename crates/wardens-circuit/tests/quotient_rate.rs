//! The quotient of every table fits the FRI rate: a table whose constraints (packed LogUp
//! fractions included) outgrow `2^LOG_BLOWUP` quotient chunks would be proved and verified
//! without any error, with no low-degree guarantee left (p3-batch-stark `common.rs`).

use ballot::mode::BallotMode;
use ballot::params::Level;
use ballot::testing::fixture;
use circuit::circuit::ElectionCircuit;
use circuit::config::{LOG_BLOWUP, ProverConfig};
use circuit::statement::extras_len;
use circuit::wire::decode_proof;
use rand::SeedableRng;
use rand::rngs::StdRng;

#[test]
fn quotient_chunks_fit_the_fri_rate() {
    let mode = BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 15,
        unique_values: true,
        cost_exponent: 3,
        max_value_sum: 1 << 30,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    };
    for level in [Level::L0, Level::L1, Level::L2] {
        let f = fixture(5, 3, mode, 1 << 30, 4, level, 79);
        let votes: Vec<u64> = (0..8).map(|j| 15 - j).collect();
        let (_, pkg, w) = f.ballot(1, &votes, 7, &mut StdRng::seed_from_u64(5));
        let c = ElectionCircuit::new(f.policy.clone()).unwrap();
        let cfg = ProverConfig::from_os().unwrap();
        let bytes = c.prove(&cfg, &pkg, &w, &f.credential(1, 7)).unwrap();
        let (proof, _) = decode_proof(&bytes, extras_len(level)).unwrap();
        for (i, inst) in proof.opened_values.instances.iter().enumerate() {
            let chunks = inst.base_opened_values.quotient_chunks.len();
            assert!(chunks <= 1 << LOG_BLOWUP, "{level:?} table {i}: {chunks}");
        }
    }
}
