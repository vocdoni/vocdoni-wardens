//! The quotient of every table fits the FRI rate: a table whose constraints (packed LogUp
//! fractions included) outgrow `2^log_blowup` quotient chunks would be proved and verified
//! without any error, with no low-degree guarantee left (p3-batch-stark `common.rs`).

use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::fixture;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_circuit::config::{BALLOT_PROFILE, ProverConfig};
use wardens_circuit::wire::decode_proof;

/// The widest T_prod and the tallest T_ntt (ν = θ = 16, n = 6, one slot per lane: L = 6) and the
/// widest T_ballot (n = 8, two slots per lane: L = 4).
#[test]
fn quotient_chunks_fit_the_fri_rate() {
    for (nu, theta, n, max_weight, lanes) in [(16u8, 16u8, 6u8, 1 << 30, 6), (5, 3, 8, 1 << 20, 4)]
    {
        let mode = BallotMode {
            num_fields: n,
            min_value: 0,
            max_value: 15,
            unique_values: true,
            cost_exponent: 3,
            max_value_sum: 1 << 30,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        };
        let f = fixture(nu, theta, mode, max_weight, 4, 79);
        assert_eq!(f.policy.packing().lanes, lanes);
        let votes: Vec<u64> = (0..u64::from(n)).map(|j| 15 - j).collect();
        let (_, pkg, w) = f.ballot(1, &votes, 7, &mut StdRng::seed_from_u64(5));
        let c = ElectionCircuit::new(f.policy.clone()).unwrap();
        let cfg = ProverConfig::from_os().unwrap();
        let bytes = c.prove(&cfg, &pkg, &w, 7).unwrap();
        let proof = decode_proof(&bytes).unwrap();
        for (i, inst) in proof.opened_values.instances.iter().enumerate() {
            let chunks = inst.base_opened_values.quotient_chunks.len();
            assert!(
                chunks <= 1 << BALLOT_PROFILE.log_blowup,
                "n {n}, table {i}: {chunks}"
            );
        }
    }
}
