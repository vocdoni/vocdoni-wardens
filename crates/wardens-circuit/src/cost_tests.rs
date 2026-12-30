//! `wardens_ballot::cost` against this crate: its table shapes are the statement's and its
//! memory estimate covers the measured WASM runs (SPEC.md "Measured numbers").

use std::sync::Arc;

use p3_air::BaseAir;
use wardens_ballot::cost::{
    TableShape, WASM_PROVER_BUDGET_BYTES, check_prover_budget, log_blowup, prover_memory_estimate,
    table_shapes,
};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::Packing;
use wardens_ballot::packing::wardens_shape;
use wardens_ballot::params::{
    LEGACY_PROOF_SUITES, PROOF_SUITE, StarkElectionParams, rules_digest_for,
};
use wardens_crypto::lattice::Matrix;
use wardens_protocol::params::{
    ElectionParams, Eligibility, FLAG_ALLOW_THETA_ONE, FLAG_VERIFIED, PARAMS_VERSION,
};

use crate::circuit::ElectionCircuit;
use crate::config::{Val, ballot_profile};
use crate::statement::Statement;
use wardens_ballot::layout::{b7_rule_bytes, layout};

/// A policy of this shape; only the shape is real (no census, no committee keys).
fn policy(nu: u8, theta: u8, mode: BallotMode, max_weight: u64, cap: u32) -> StarkElectionParams {
    policy_under(PROOF_SUITE, nu, theta, mode, max_weight, cap)
}

/// [`policy`] under `suite`.
fn policy_under(
    suite: [u8; 2],
    nu: u8,
    theta: u8,
    mode: BallotMode,
    max_weight: u64,
    cap: u32,
) -> StarkElectionParams {
    let (num_fields, max_value) = wardens_shape(&mode, max_weight, cap).unwrap();
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: [nu ^ 0x5A; 32],
        organizer_nonce: [0; 32],
        nu,
        theta,
        quorum_q: theta,
        num_fields,
        max_value,
        start: 1_000,
        end: 2_000,
        flags: FLAG_VERIFIED | if theta == 1 { FLAG_ALLOW_THETA_ONE } else { 0 },
        organizer_pk: vec![0; 32],
        eligibility: Eligibility::Census {
            root: [0; 32],
            size: cap,
        },
        ballot_rules: rules_digest_for(suite, &mode, max_weight, packing(&mode, max_weight, cap)),
        committee: (0..nu).map(|i| [i; 32]).collect(),
    };
    StarkElectionParams::new(params, mode, max_weight).unwrap()
}

/// The `fixture.rs` modes of `crates/wardens-wasm/examples`: max `m`, max weight `w`, cost
/// exponent `e`, unique `u`, and a sum bound of `n · m^e`.
fn fixture_mode(n: u8, m: u64, w: u64, e: u8, u: bool) -> BallotMode {
    BallotMode {
        num_fields: n,
        min_value: 0,
        max_value: m,
        unique_values: u,
        cost_exponent: e,
        max_value_sum: m.pow(u32::from(e)) * u64::from(n),
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: w > 1,
    }
}

fn real_shapes(p: &StarkElectionParams) -> Vec<TableShape> {
    let matrix = Arc::new(Matrix::for_election(&p.wardens.election_id).unwrap());
    let s = ElectionCircuit::setup(p, matrix).unwrap();
    let st = &s.statement;
    (st.tables.iter().enumerate())
        .map(|(i, t)| TableShape {
            main: BaseAir::<Val>::width(t),
            preprocessed: BaseAir::<Val>::preprocessed_width(t),
            lookups: s.pd.common.lookups[i].len(),
            log_quotient: s.pd.common.log_quotient_chunks[i].unwrap().1,
            height: st.heights[i],
        })
        .collect()
}

fn packing(mode: &BallotMode, max_weight: u64, cap: u32) -> Packing {
    Packing::derive(mode, max_weight, cap).unwrap()
}

/// The mirror is the statement under the current and the `0xB6` suite, on every height step of
/// ν, θ from 1 to ν, and modes that set each T_ballot group: bit decompositions, uniqueness,
/// `e = 3`, the weight limit, 24 lanes; the current suite's at both chunk widths.
#[test]
fn cost_model_mirrors_the_statement() {
    let v20 = (1 << 20) - 2;
    let weight_limit = BallotMode {
        cost_from_weight: true,
        max_value_sum: 0,
        ..fixture_mode(6, 9, 1, 2, false)
    };
    let modes = [
        (fixture_mode(8, 1, 1, 1, false), 1, 1_000_000),
        (fixture_mode(24, 15, 1, 1, false), 1, 1_000),
        (fixture_mode(12, (1 << 20) - 1, 1, 1, false), 1, 4),
        (fixture_mode(32, 63, 1, 1, true), 1, 1_000_000),
        (
            fixture_mode(24, 15, u64::from(u32::MAX), 3, false),
            u64::from(u32::MAX),
            4,
        ),
        (fixture_mode(64, v20, 1, 2, false), 1, 1),
        (fixture_mode(48, v20, 1, 1, false), 1, 4),
        (weight_limit, 1 << 20, 100),
    ];
    let committees = [
        (1, 1),
        (5, 3),
        (7, 7),
        (8, 2),
        (9, 5),
        (14, 14),
        (15, 8),
        (16, 16),
    ];
    let mut chunk_logs = std::collections::BTreeSet::new();
    for (k, (mode, w, cap)) in modes.into_iter().enumerate() {
        for &(nu, theta) in &committees {
            for suite in [PROOF_SUITE, LEGACY_PROOF_SUITES[2]] {
                let p = policy_under(suite, nu, theta, mode, w, cap);
                let fri = ballot_profile(p.suite()[0]).unwrap().fri;
                assert_eq!(log_blowup(&p), Some(fri.log_blowup));
                assert_eq!(
                    table_shapes(&p).unwrap().to_vec(),
                    real_shapes(&p),
                    "mode {k}, nu {nu}, theta {theta}, suite {suite:02x?}"
                );
                if suite == PROOF_SUITE {
                    chunk_logs.insert(layout(&p).unwrap().chunk_log);
                }
            }
        }
    }
    assert_eq!(chunk_logs.into_iter().collect::<Vec<_>>(), [3, 4]);
}

/// The WASM linear memory of `scripts/wasm-bench.sh` on the fixtures of SPEC.md "Measured
/// numbers" and on the widest shape under the budget (CI's): the estimate is at least each and
/// at most 12 % above it, and only the near-widest policy is over the budget. The two widest
/// take T_prod chunks of 16, the rest chunks of 8.
#[test]
fn estimate_covers_the_measured_wasm_shapes() {
    let ranked = fixture_mode(32, 63, 1, 1, true);
    let wide = fixture_mode(64, (1 << 20) - 2, 1, 2, false);
    let widest_accepted = fixture_mode(48, (1 << 20) - 2, 1, 2, false);
    for (name, p, measured, over, chunk) in [
        (
            "n5",
            policy(5, 3, fixture_mode(8, 1, 1, 1, false), 1, 1_000_000),
            198.2,
            false,
            8,
        ),
        (
            "n16",
            policy(16, 9, fixture_mode(16, 1, 1, 1, false), 1, 1_000_000),
            585.4,
            false,
            8,
        ),
        (
            "ranked",
            policy(5, 3, ranked, 1, 1_000_000),
            311.1,
            false,
            8,
        ),
        ("wide", policy(16, 16, wide, 1, 1), 986.7, true, 16),
        (
            "accepted",
            policy(16, 16, widest_accepted, 1, 4),
            909.0,
            false,
            16,
        ),
    ] {
        assert_eq!(layout(&p).map(|l| l.chunk()), Some(chunk), "{name}");
        let estimate = prover_memory_estimate(&p) as f64 / 1e6;
        assert!(
            (measured..=measured * 1.12).contains(&estimate),
            "{name}: estimate {estimate:.1} MB, measured {measured} MB"
        );
        let res = check_prover_budget(&p);
        assert_eq!(res.is_err(), over, "{name}: {res:?}");
        if let Err(e) = res {
            assert_eq!(e.budget, WASM_PROVER_BUDGET_BYTES);
            assert!(e.estimate > WASM_PROVER_BUDGET_BYTES);
        }
    }
}

/// The `0xB7` chunk rule at the policies on either side of its switch (20-bit values, `e = 2`,
/// voter cap 4): its figure in bytes and the width it picks are pinned, and the statement takes
/// that width. A change here changes which statement an existing `0xB7` election proves.
#[test]
fn b7_chunk_rule_golden_vectors() {
    let v20 = (1 << 20) - 2;
    let fields = |n| fixture_mode(n, v20, 1, 2, false);
    for (nu, mode, bytes, chunk) in [
        (16, fields(40), 1_067_083_366, 8),
        (16, fields(41), 1_084_384_870, 16),
        (14, fields(48), 929_300_480, 8),
        (15, fields(48), 1_146_355_712, 16),
        (16, fixture_mode(32, v20, 1, 1, true), 1_043_490_406, 8),
    ] {
        let p = policy(nu, nu, mode, 1, 4);
        let label = format!("nu {nu}, {} fields", mode.num_fields);
        assert_eq!(
            (b7_rule_bytes(&p), layout(&p).map(|l| l.chunk())),
            (bytes, Some(chunk)),
            "{label}"
        );
        let matrix = Arc::new(Matrix::for_election(&p.wardens.election_id).unwrap());
        let st = Statement::new(&p, matrix).unwrap();
        assert_eq!(st.prod().map(|a| a.chunk), Some(chunk), "{label}");
    }
}
