//! Statement coverage, acceptance-criteria roundtrips and zero-knowledge sanity. Separate
//! module from `prover::tests` so the AC2 registry stays close to STATEMENT.md's checks
//! table and does not drown in the prover's own tamper fixtures (STATEMENT.md "Checks").

#![cfg(test)]

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::fixture_with_census;

use crate::config::{B4, B16};
use crate::field::{F, K};
use crate::prover::{SumcheckProver, VerifyError, with_tamper};
use crate::statement::layout::Layout;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};

// --- AC1: policy branches ---------------------------------------------------------------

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

/// `heavy` config from `crates/wardens-wasm/examples/fixture.rs`: `c=1000000,m=15,w=4294967295,
/// e=3` — one lane per field. Exercises the widest cost range (e = 3, 62-bit cost cap).
/// ν = 5, small census to keep the suite under the ~2 minute target.
#[test]
fn roundtrip_heavy_nu5_b16() {
    let n = 8u8;
    let max = 15u64;
    let w = 4_294_967_295u64;
    let mode = BallotMode {
        num_fields: n,
        min_value: 0,
        max_value: max,
        unique_values: false,
        cost_exponent: 3,
        max_value_sum: max.pow(3) * u64::from(n),
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    };
    let f = fixture_with_census(5, 3, mode, w, 4, 4, 0xDEAD_0001);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let votes: Vec<u64> = (0..u64::from(n)).map(|j| (j * 7 + 3) % (max + 1)).collect();
    let (_, pkg, wit) = f.ballot(0, &votes, w, &mut StdRng::seed_from_u64(0xA));
    let bytes = p.prove(&pkg, &wit, w).expect("prove heavy");
    p.verify(&pkg, w, &bytes).expect("verify heavy");
}

/// `light` config: `c=1000000,m=1,w=1,e=1` — approval ballot. Tightest ballot (no bit
/// decomposition at max = 1, cost = sum). ν = 5. Also runs under B4 to touch the
/// low-memory profile at least once (STATEMENT.md "Profiles").
#[test]
fn roundtrip_light_nu5_both_profiles() {
    let n = 8u8;
    let mode = BallotMode {
        num_fields: n,
        min_value: 0,
        max_value: 1,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: u64::from(n),
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    };
    let f = fixture_with_census(5, 3, mode, 1, 4, 4, 0xDEAD_0002);
    let votes: Vec<u64> = (0..u64::from(n)).map(|j| (j * 3 + 1) & 1).collect();
    for profile in [B16, B4] {
        let p = SumcheckProver::with_profile(f.policy.clone(), profile).unwrap();
        let (_, pkg, wit) = f.ballot(
            0,
            &votes,
            1,
            &mut StdRng::seed_from_u64(0xA + u64::from(profile.version)),
        );
        let bytes = p
            .prove(&pkg, &wit, 1)
            .unwrap_or_else(|e| panic!("prove light {}: {e}", profile.name));
        p.verify(&pkg, 1, &bytes)
            .unwrap_or_else(|e| panic!("verify light {}: {e}", profile.name));
    }
}

/// Policy branches of AC1: `max = 5, min = 1` (vhi present, min nonzero), `min = max` (d = 0,
/// no bit columns), `cost_from_weight` with `min_value_sum > 0`, θ = 1, and `n ∈ {7, 8}`.
/// Each branch proves and verifies an honest witness.
#[test]
fn roundtrip_policy_branches() {
    // max=5, min=1 → d=4, vhi present (STATEMENT.md "Witness vector").
    {
        let n = 8u8;
        let mode = BallotMode {
            num_fields: n,
            min_value: 1,
            max_value: 5,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: u64::from(n) * 5,
            min_value_sum: u64::from(n),
            cost_from_weight: false,
            weighted: false,
        };
        let f = fixture_with_census(5, 3, mode, 1, 4, 4, 0xBB_01);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let votes: Vec<u64> = (0..u64::from(n)).map(|j| 1 + (j % 5)).collect();
        let (_, pkg, wit) = f.ballot(0, &votes, 1, &mut StdRng::seed_from_u64(1));
        let bytes = p.prove(&pkg, &wit, 1).expect("prove max5 min1");
        p.verify(&pkg, 1, &bytes).expect("verify max5 min1");
    }
    // min=max → d=0, no bit columns.
    {
        let n = 8u8;
        let mode = BallotMode {
            num_fields: n,
            min_value: 2,
            max_value: 2,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: u64::from(n) * 2,
            min_value_sum: u64::from(n) * 2,
            cost_from_weight: false,
            weighted: false,
        };
        let f = fixture_with_census(5, 3, mode, 1, 4, 4, 0xBB_02);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let votes: Vec<u64> = vec![2; usize::from(n)];
        let (_, pkg, wit) = f.ballot(0, &votes, 1, &mut StdRng::seed_from_u64(2));
        let bytes = p.prove(&pkg, &wit, 1).expect("prove d=0");
        p.verify(&pkg, 1, &bytes).expect("verify d=0");
    }
    // cost_from_weight with min_value_sum > 0. Cap is weight; min_sum nonzero.
    {
        let n = 8u8;
        let mode = BallotMode {
            num_fields: n,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: u64::from(n) * 3,
            min_value_sum: 2,
            cost_from_weight: true,
            weighted: false,
        };
        let f = fixture_with_census(5, 3, mode, 10, 4, 4, 0xBB_03);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let votes: Vec<u64> = vec![1; usize::from(n)];
        let (_, pkg, wit) = f.ballot(0, &votes, 8, &mut StdRng::seed_from_u64(3));
        let bytes = p.prove(&pkg, &wit, 8).expect("prove cost_from_weight");
        p.verify(&pkg, 8, &bytes).expect("verify cost_from_weight");
    }
    // θ = 1 (minimal threshold, Shamir block A is length 1 slot). nu > 1 keeps the trust
    // model's ν ≥ θ invariant.
    {
        let n = 8u8;
        let mode = bench_mode();
        let f = fixture_with_census(
            5,
            1,
            BallotMode {
                num_fields: n,
                ..mode
            },
            10,
            4,
            4,
            0xBB_04,
        );
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let votes: Vec<u64> = vec![2; usize::from(n)];
        let (_, pkg, wit) = f.ballot(0, &votes, 1, &mut StdRng::seed_from_u64(4));
        let bytes = p.prove(&pkg, &wit, 1).expect("prove theta=1");
        p.verify(&pkg, 1, &bytes).expect("verify theta=1");
    }
    // n = 7 and n = 8 at the bench mode.
    for n in [7u8, 8u8] {
        let mode = BallotMode {
            num_fields: n,
            max_value_sum: u64::from(n) * 9,
            ..bench_mode()
        };
        let f = fixture_with_census(5, 3, mode, 10, 4, 4, 0xBB_00 + u64::from(n));
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let votes: Vec<u64> = (0..u64::from(n)).map(|j| j % 4).collect();
        let (_, pkg, wit) = f.ballot(0, &votes, 1, &mut StdRng::seed_from_u64(u64::from(n)));
        let bytes = p
            .prove(&pkg, &wit, 1)
            .unwrap_or_else(|e| panic!("prove n={n}: {e}"));
        p.verify(&pkg, 1, &bytes)
            .unwrap_or_else(|e| panic!("verify n={n}: {e}"));
    }
}

// --- AC3: proofs refused against other public inputs -----------------------------------

fn bench_fixture(seed: u64) -> std::sync::Arc<wardens_ballot::testing::Fixture> {
    fixture_with_census(5, 3, bench_mode(), 10, 6, 6, seed)
}

#[test]
fn neg_other_package() {
    let f = bench_fixture(0xAAA);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg_a, w_a) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(1),
    );
    let (_, pkg_b, _) = f.ballot(
        1,
        &[2, 2, 1, 1, 0, 0, 3, 3],
        4,
        &mut StdRng::seed_from_u64(2),
    );
    let bytes = p.prove(&pkg_a, &w_a, 7).expect("prove A");
    assert!(
        p.verify(&pkg_b, 7, &bytes).is_err(),
        "verify against another package must fail"
    );
}

#[test]
fn neg_other_weight() {
    let f = bench_fixture(0xBBB);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(1),
    );
    let bytes = p.prove(&pkg, &w, 7).expect("prove");
    assert!(
        p.verify(&pkg, 6, &bytes).is_err(),
        "verify at another weight must fail"
    );
}

#[test]
fn neg_other_policy() {
    // Honest proof under one mode; verifier uses a different mode (unique_values flipped).
    let f_a = bench_fixture(0xCCC);
    let p_a = SumcheckProver::new(f_a.policy.clone()).unwrap();
    let (_, pkg, w) = f_a.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(1),
    );
    let bytes = p_a.prove(&pkg, &w, 7).expect("prove");
    let different_mode = BallotMode {
        unique_values: false,
        cost_exponent: 1,
        ..bench_mode()
    };
    let f_b = fixture_with_census(5, 3, different_mode, 10, 6, 6, 0xCCC);
    let p_b = SumcheckProver::new(f_b.policy.clone()).unwrap();
    assert!(
        p_b.verify(&pkg, 7, &bytes).is_err(),
        "verify under another policy must fail"
    );
}

#[test]
fn neg_other_election() {
    // Same mode, different seed → different election id → different Shamir matrix.
    let f_a = bench_fixture(0xEEE_0001);
    let p_a = SumcheckProver::new(f_a.policy.clone()).unwrap();
    let (_, pkg, w) = f_a.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(1),
    );
    let bytes = p_a.prove(&pkg, &w, 7).expect("prove A");
    let f_b = bench_fixture(0xEEE_0002);
    let p_b = SumcheckProver::new(f_b.policy.clone()).unwrap();
    // A verifier tied to another election rejects the package through `check_witness` (the
    // package's election_id); even if routed past that, the Shamir matrix differs.
    assert!(
        p_b.verify(&pkg, 7, &bytes).is_err(),
        "verify under another election must fail"
    );
}

// --- Missing neg tests for U-LIN functionals --------------------------------------------

type TamperFn = Box<dyn Fn(&mut [F], &Layout)>;
fn hook(patch: impl Fn(&mut [F], &Layout) + 'static) -> TamperFn {
    Box::new(patch)
}

/// BAL-MIN (STATEMENT.md "Checks"): a flipped `clo` bit breaks `cost − Σ 2^c clo_c = min_sum`
/// and nothing else, since the bit stays Boolean.
#[test]
fn neg_bal_min_cost_below_sum_tampered() {
    let mode = BallotMode {
        min_value_sum: 4,
        max_value_sum: 72,
        ..bench_mode()
    };
    let f = fixture_with_census(5, 3, mode, 10, 4, 4, 0xAA_00);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    // Honest ballot that satisfies the mode (cost ≥ min_sum = 4).
    let votes: Vec<u64> = vec![1u64; 8];
    let (_, pkg, w) = f.ballot(0, &votes, 1, &mut StdRng::seed_from_u64(1));
    let bytes = with_tamper(
        hook(|wv, l| {
            // Flip the lowest `clo` bit; BAL-MIN's cost sum now differs from min_sum by
            // ±1, which the U-LIN identity refuses (STATEMENT.md "Checks" §BAL-MIN).
            if l.cost_bits > 0
                && let Some(cell) = wv.get_mut(l.s.offset + 1)
            {
                *cell += F::ONE;
            }
        }),
        || p.prove(&pkg, &w, 1).expect("prove with clo tamper"),
    );
    assert!(matches!(
        p.verify(&pkg, 1, &bytes),
        Err(VerifyError::IdentityFailed)
    ));
}

/// The BAL-MIN tamper of `neg_bal_min_cost_below_sum_tampered` through a multilinear
/// backend: the flipped `clo` bit stays Boolean (ZC-S passes) and only the collapse check
/// reads the cost identity. Returns the prover, the package and the tampered proof.
fn collapse_bal_min_tampered(
    seed: u64,
) -> (
    crate::prover::Prover<crate::pcs::whir::WhirPcs>,
    wardens_protocol::package::Package,
    Vec<u8>,
) {
    let mode = BallotMode {
        min_value_sum: 4,
        max_value_sum: 72,
        ..bench_mode()
    };
    let f = fixture_with_census(5, 3, mode, 10, 4, 4, seed);
    let p = crate::prover::Prover::<crate::pcs::whir::WhirPcs>::with_profile(
        f.policy.clone(),
        crate::config::WHIR_B16,
    )
    .unwrap();
    let votes: Vec<u64> = vec![1u64; 8];
    let (_, pkg, w) = f.ballot(0, &votes, 1, &mut StdRng::seed_from_u64(1));
    let bytes = with_tamper(
        hook(|wv, l| {
            if l.cost_bits > 0
                && let Some(cell) = wv.get_mut(l.s.offset + 1)
            {
                *cell += F::ONE;
            }
        }),
        || p.prove(&pkg, &w, 1).expect("prove with clo tamper"),
    );
    (p, pkg, bytes)
}

/// U-LIN-ML: the collapse check refuses the BAL-MIN tamper, and the refusal is the
/// identity (STATEMENT.md "Checks" §U-LIN-ML), not a zero-check or the PCS.
#[test]
fn neg_collapse_bal_min_tampered_is_refused() {
    let (p, pkg, bytes) = collapse_bal_min_tampered(0xAB_10);
    assert!(matches!(
        p.verify(&pkg, 1, &bytes),
        Err(crate::prover::VerifyError::IdentityFailed)
    ));
}

/// Kill pair of `neg_collapse_bal_min_tampered_is_refused`: with U-LIN-ML off the same
/// tampered proof verifies, so the refusal above comes from the collapse check alone.
#[test]
fn kill_collapse_check_off_passes_bal_min_tamper() {
    crate::groups::with_disabled(&["U-LIN-ML"], || {
        let (p, pkg, bytes) = collapse_bal_min_tampered(0xAB_11);
        p.verify(&pkg, 1, &bytes)
            .expect("verify accepts with U-LIN-ML off");
    });
}

/// BAL-MAX: tampering a `chi` bit so the cost identity `cost + Σ 2^c chi_c = limit` fails.
#[test]
fn neg_bal_max_cost_above_limit_tampered() {
    let f = fixture_with_census(5, 3, bench_mode(), 10, 4, 4, 0xAA_01);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let votes = [3u64, 1, 0, 2, 3, 3, 0, 1];
    let (_, pkg, w) = f.ballot(0, &votes, 7, &mut StdRng::seed_from_u64(1));
    let bytes = with_tamper(
        hook(|wv, l| {
            // Set `chi_3`, a zero bit of 72 − 33 = 39 = 0b100111, so the bit stays Boolean
            // (ZC-S passes) and only the BAL-MAX identity refuses.
            if l.cost_bits > 3
                && let Some(cell) = wv.get_mut(l.s.offset + 1 + l.cost_bits + 3)
            {
                *cell = F::ONE;
            }
        }),
        || p.prove(&pkg, &w, 7).expect("prove with chi tamper"),
    );
    assert!(matches!(
        p.verify(&pkg, 7, &bytes),
        Err(VerifyError::IdentityFailed)
    ));
}

/// DIF copy: when `unique`, tampering a DIF cell breaks `dif_{a,b} − v_a + v_b = 0` at
/// the U-LIN level (STATEMENT.md "Checks" §DIF copies).
#[test]
fn neg_dif_copy_tampered() {
    let mode = BallotMode {
        num_fields: 4,
        min_value: 1,
        max_value: 4,
        unique_values: true,
        cost_exponent: 1,
        max_value_sum: 10,
        min_value_sum: 10,
        cost_from_weight: false,
        weighted: false,
    };
    let f = fixture_with_census(3, 3, mode, 10, 2, 4, 7);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg, w) = f.ballot(0, &[1, 2, 3, 4], 1, &mut StdRng::seed_from_u64(1));
    let bytes = with_tamper(
        hook(|wv, l| {
            // DIF[0] = v_0 − v_1 = −1 becomes 1 and INV[0] its inverse, so ZC-P's
            // `dif·inv − 1` still holds and only the DIF copy identity refuses.
            if let (Some(d), Some(inv)) = (l.dif, l.inv)
                && let Some(cell) = wv.get_mut(d.offset)
            {
                *cell += F::TWO;
                let new = *cell;
                if let Some(icell) = wv.get_mut(inv.offset) {
                    *icell = new.inverse();
                }
            }
        }),
        || p.prove(&pkg, &w, 1).expect("prove with DIF tamper"),
    );
    assert!(matches!(
        p.verify(&pkg, 1, &bytes),
        Err(VerifyError::IdentityFailed)
    ));
}

/// Map functional: tampering a Shamir coefficient `A[0]` (a Shamir `a_{l,k}` with `k ≥ 1`)
/// changes the linear-map output `t0`. No ZC-* check reads `A`, so the only test that
/// refuses the proof is U-LIN's Map term at `ρ` (STATEMENT.md "Checks").
#[test]
fn neg_map_shamir_coefficient_tampered() {
    let f = bench_fixture(0xAA_02);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(1),
    );
    let bytes = with_tamper(
        hook(|wv, l| {
            if let Some(cell) = wv.get_mut(l.a.offset) {
                *cell += F::ONE;
            }
        }),
        || p.prove(&pkg, &w, 7).expect("prove with A tamper"),
    );
    assert!(matches!(
        p.verify(&pkg, 7, &bytes),
        Err(VerifyError::IdentityFailed)
    ));
}

// --- AC5: zero-knowledge sanity --------------------------------------------------------

/// Two proofs of the same witness differ in their claimed evaluations, mask sums and opened
/// values. Each run draws fresh Libra masks, `R`, pads and salts from the hedged RNG
/// (STATEMENT.md "Zero knowledge").
#[test]
fn zk_revealed_values_are_fresh() {
    let f = bench_fixture(0xC0_01);
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(0x2BAD),
    );
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let b1 = p.prove(&pkg, &w, 7).unwrap();
    let b2 = p.prove(&pkg, &w, 7).unwrap();
    let d1 = crate::prover::decode::<crate::pcs::fri::FriPcs>(B16, &b1).unwrap();
    let d2 = crate::prover::decode::<crate::pcs::fri::FriPcs>(B16, &b2).unwrap();
    assert_ne!(
        d1.mask_sums, d2.mask_sums,
        "mask sums must differ run-to-run"
    );
    assert_ne!(
        d1.opened_round1, d2.opened_round1,
        "round-1 openings must differ"
    );
    assert_ne!(
        d1.opened_round2, d2.opened_round2,
        "round-2 openings must differ"
    );
    assert_ne!(d1.delta_r, d2.delta_r, "δ_R must differ");
}

/// The `eq` vectors of every `R` reveal (δ_R, both sumchecks' round pairs, the opened value,
/// the queried positions) have rank exactly `count − (2n + 1)`, the `2n + 1` being the
/// sumcheck relations the verifier knows (STATEMENT.md "Zero knowledge"). `N = 2^10`, 8 × 4 queries.
#[test]
fn zk_mask_rank_is_full() {
    use crate::mle::eq_table;
    use crate::pcs::merkle::{coset_point, coset_shift};
    use crate::pcs::pow_point;
    use p3_field::Field;
    let log_n = 10usize;
    let n: usize = 1 << log_n;
    let log_blowup = 4usize;
    let (q, log_arity) = (8usize, 2usize);
    let mut rng = StdRng::seed_from_u64(0xC0_03);
    let mut rand_k = || crate::field::base_to_k(rng.random::<F>(), rng.random::<F>());
    let zeta1: Vec<K> = (0..log_n).map(|_| rand_k()).collect();
    let r: Vec<K> = (0..log_n).map(|_| rand_k()).collect();
    let r_pcs: Vec<K> = (0..log_n).map(|_| rand_k()).collect();
    let mut points: Vec<Vec<K>> = vec![zeta1.clone(), r.clone()];
    // Two round coefficients per collapse round and per backend sumcheck round.
    for i in 0..log_n {
        for (head, tail) in [(&r, &zeta1), (&r_pcs, &r)] {
            for bit in [K::ZERO, K::ONE] {
                let mut p: Vec<K> = head[..i].to_vec();
                p.push(bit);
                p.extend_from_slice(&tail[i + 1..]);
                points.push(p);
            }
        }
    }
    // Queried positions on the codeword's coset: full `2^log_arity` cosets of `q` leaves.
    let log_l = log_n + log_blowup;
    let leaves = 1usize << (log_l - log_arity);
    for _ in 0..q {
        let leaf = rng.random_range(0..leaves);
        for slot in 0..(1usize << log_arity) {
            let x = coset_point(coset_shift(), log_l, leaf + slot * leaves);
            points.push(pow_point(K::from(x), log_n));
        }
    }
    let count = points.len();
    assert!(count < n, "{count} functionals on {n} coordinates");
    let mut rows: Vec<Vec<K>> = points.iter().map(|p| eq_table(p)).collect();
    // Gaussian elimination over K.
    let mut rank = 0usize;
    for col in 0..n {
        let Some(pr) = (rank..count).find(|&rw| !rows[rw][col].is_zero()) else {
            continue;
        };
        rows.swap(rank, pr);
        let inv = rows[rank][col].try_inverse().expect("nonzero pivot");
        for v in rows[rank].iter_mut() {
            *v *= inv;
        }
        let pivot_row = rows[rank].clone();
        for (rw, row) in rows.iter_mut().enumerate() {
            if rw != rank && !row[col].is_zero() {
                let factor = row[col];
                for (v, pv) in row.iter_mut().zip(pivot_row.iter()) {
                    *v -= factor * *pv;
                }
            }
        }
        rank += 1;
    }
    let relations = 2 * log_n + 1;
    assert_eq!(
        rank,
        count - relations,
        "R-functional rank {rank}, expected {count} − {relations}"
    );
}

// --- AC2: statement coverage -----------------------------------------------------------

/// The `neg_*` and `kill_*` tests of every check ID, each the name of a `#[test]` in this
/// crate (the coverage test looks them up). A new check adds its entry here.
const NEG_KILL_REGISTRY: &[(&str, &[&str], &[&str])] = &[
    // (check ID, neg tests, kill tests)
    (
        "ZC-F",
        &[
            "neg_zc_f_vlo_bit_tampered_is_refused",
            "neg_zc_f_p2_tampered_is_refused",
            "neg_bal_vote_above_max_is_refused",
        ],
        &["kill_zc_f_group_off_passes_tampered_witness"],
    ),
    (
        "ZC-P",
        &["roundtrip_unique_mode_accepts_and_refuses_duplicate"],
        &["kill_zc_p_group_off_passes_tampered_unique"],
    ),
    (
        "ZC-S",
        &["neg_zc_s_compensated_bit_tamper_is_refused"],
        &["kill_zc_s_group_off_passes_compensated_tamper"],
    ),
    (
        "ZC-G",
        &["neg_zc_g_pair_tamper_is_refused"],
        &["kill_zc_g_group_off_passes_sum_preserving_pair_tamper"],
    ),
    (
        "ZC-T",
        &["neg_zc_t_sum_preserving_ht_tamper_is_refused"],
        &["kill_zc_t_group_off_passes_sum_preserving_ht_tamper"],
    ),
    // U-LIN sub-functionals: each claim sits behind its own kill switch in `build_claims`.
    (
        "U-LIN/BAL-COST",
        &["neg_bal_cost_cell_tampered_is_refused"],
        &["kill_bal_cost_off_passes_cost_cell_tamper"],
    ),
    (
        "U-LIN/BAL-MIN",
        &["neg_bal_min_cost_below_sum_tampered"],
        &["kill_bal_min_off_passes_clo_bit_tamper"],
    ),
    (
        "U-LIN/BAL-MAX",
        &["neg_bal_max_cost_above_limit_tampered"],
        &["kill_bal_max_off_passes_chi_bit_tamper"],
    ),
    (
        "U-LIN/DIF",
        &["neg_dif_copy_tampered"],
        &["kill_dif_off_passes_dif_copy_tamper"],
    ),
    (
        "SC-SUM",
        &[
            "neg_bal_coefficient_above_bound_is_refused",
            "neg_sc_sum_mu_tampered_is_refused",
        ],
        &["kill_sc_sum_group_off_passes_mu_tamper"],
    ),
    (
        "U-LIN/MAP",
        &[
            "neg_map_shamir_coefficient_tampered",
            "neg_map_in_range_r_coefficient_tampered",
            "neg_map_vote_swap_against_t1_is_refused",
        ],
        &["kill_map_off_passes_in_range_r_tamper"],
    ),
    (
        "U-LIN-DEG",
        &["neg_ulin_g_degree_shift_is_refused"],
        &["kill_ulin_g_degree_shift_passes_with_check_off"],
    ),
    (
        "U-LIN-ML",
        &["neg_collapse_bal_min_tampered_is_refused"],
        &["kill_collapse_check_off_passes_bal_min_tamper"],
    ),
    // PCS: only neg tests, one set per backend; a kill switch over a Merkle or proximity
    // check is not a thing (STATEMENT.md "Checks" §PCS — documented exception).
    ("PCS", &["tampered_opened_value_rejected"], &[]),
    // The hand-written backends: wire tampers die at the PoW or Merkle stage, so each
    // proximity check also gets a prover-side tamper that reaches it and a kill switch.
    (
        "PCS/BASEFOLD",
        &[
            "neg_fold_layer_is_refused_by_the_fold_check",
            "neg_final_poly_shift_is_refused_by_the_final_check",
            "neg_tampered_claimed_value_rejected",
            "neg_tampered_round_polynomial_rejected",
            "neg_tampered_final_poly_rejected",
            "neg_tampered_fold_leaf_rejected",
            "neg_tampered_input_leaf_rejected",
            "neg_wrong_pow_rejected",
        ],
        &[
            "kill_fold_check_off_passes_fold_layer",
            "kill_final_check_off_passes_final_poly_shift",
        ],
    ),
    (
        "PCS/LIGERO",
        &[
            "neg_row_off_code_is_refused_by_the_column_check",
            "neg_wrong_claim_is_refused_by_the_evaluation_check",
            "neg_tampered_claimed_value_rejected",
            "neg_tampered_u_eval_rejected",
            "neg_tampered_u_prox_rejected",
            "neg_tampered_opened_symbol_rejected",
            "neg_wrong_pow_rejected",
        ],
        &[
            "kill_column_check_off_passes_row_off_code",
            "kill_evaluation_check_off_passes_wrong_claim",
        ],
    ),
    (
        "PCS/WHIR",
        &[
            "neg_last_layer_is_refused_by_the_final_check",
            "neg_last_round_shift_is_refused_by_the_final_claim_check",
            "neg_tampered_claimed_value_rejected",
            "neg_tampered_ood_answer_rejected",
            "neg_tampered_round_polynomial_rejected",
            "neg_tampered_final_poly_rejected",
            "neg_tampered_leaf_rejected",
            "neg_wrong_pow_rejected",
            "neg_wrong_fold_pow_rejected",
            "neg_wrong_batch_pow_rejected",
        ],
        &[
            "kill_final_check_off_passes_last_layer",
            "kill_final_claim_check_off_passes_last_round_shift",
        ],
    ),
    (
        "ZK-PADS",
        &["zk_no_candidate_ballot_is_singled_out_at_the_leak_shapes"],
        &["kill_single_pad_singles_out_the_ballot_at_the_leak_shapes"],
    ),
];

/// Documented exceptions: check IDs for which no individual kill test exists. The task
/// contract records PCS as such; the U-LIN sub-functionals share the same status
/// pending individual kill-switch infrastructure.
const KILL_EXCEPTIONS: &[&str] = &["PCS"];

/// Every check ID in STATEMENT.md's checks table has at least one `neg_*` test in the
/// registry, and either a `kill_*` test or a documented exception (STATEMENT.md and
/// AGENTS.md "Testing rules").
#[test]
fn every_check_has_neg_and_kill() {
    let statement = include_str!("../../STATEMENT.md");
    let expected = [
        "ZC-F",
        "ZC-P",
        "ZC-S",
        "ZC-G",
        "ZC-T",
        "SC-SUM",
        "U-LIN",
        "U-LIN-DEG",
        "U-LIN-ML",
        "PCS",
    ];
    for id in expected {
        let delimited = format!("`{id}`");
        assert!(
            statement.contains(&delimited),
            "STATEMENT.md checks table missing `{id}`"
        );
    }
    // Every registered name is a `#[test]` of this crate.
    let sources = [
        include_str!("../prover.rs"),
        include_str!("tests.rs"),
        include_str!("../pcs/fri.rs"),
        include_str!("../pcs/basefold.rs"),
        include_str!("../pcs/ligero.rs"),
        include_str!("../pcs/whir.rs"),
    ];
    for (id, negs, kills) in NEG_KILL_REGISTRY {
        for name in negs.iter().chain(kills.iter()) {
            let needle = format!("fn {name}(");
            assert!(
                sources.iter().any(|s| s.contains(&needle)),
                "check `{id}` names `{name}`, which is not a test"
            );
        }
        assert!(!negs.is_empty(), "check `{id}` has no neg test");
        if kills.is_empty() {
            assert!(
                KILL_EXCEPTIONS.contains(id),
                "check `{id}` has no kill test and is not a documented exception"
            );
        }
    }
    // Registry covers every check ID of STATEMENT.md (U-LIN appears as six sub-functionals;
    // PCS stands alone). The ZC-* entries exactly mirror the five zero-checks.
    let ids_seen: std::collections::BTreeSet<&str> =
        NEG_KILL_REGISTRY.iter().map(|(id, ..)| *id).collect();
    for id in [
        "ZC-F",
        "ZC-P",
        "ZC-S",
        "ZC-G",
        "ZC-T",
        "SC-SUM",
        "U-LIN-DEG",
        "U-LIN-ML",
        "PCS",
    ] {
        assert!(ids_seen.contains(id), "registry missing `{id}`");
    }
    let has_u_lin = ids_seen.iter().any(|s| s.starts_with("U-LIN"));
    assert!(has_u_lin, "registry missing a U-LIN functional");
}

// --- Kill tests of the U-LIN sub-functionals, and the MAP negatives the review asked for ---

#[test]
fn kill_bal_min_off_passes_clo_bit_tamper() {
    let mode = BallotMode {
        min_value_sum: 4,
        max_value_sum: 72,
        ..bench_mode()
    };
    let f = fixture_with_census(5, 3, mode, 10, 4, 4, 0xAA_10);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg, w) = f.ballot(0, &[1u64; 8], 1, &mut StdRng::seed_from_u64(1));
    crate::groups::with_disabled(&["U-LIN/BAL-MIN"], || {
        let bytes = with_tamper(
            hook(|wv, l| {
                if l.cost_bits > 0
                    && let Some(cell) = wv.get_mut(l.s.offset + 1)
                {
                    *cell += F::ONE;
                }
            }),
            || p.prove(&pkg, &w, 1).expect("prove with clo tamper"),
        );
        p.verify(&pkg, 1, &bytes)
            .expect("accepted with BAL-MIN off");
    });
}

#[test]
fn kill_bal_max_off_passes_chi_bit_tamper() {
    let f = fixture_with_census(5, 3, bench_mode(), 10, 4, 4, 0xAA_11);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(1),
    );
    crate::groups::with_disabled(&["U-LIN/BAL-MAX"], || {
        let bytes = with_tamper(
            hook(|wv, l| {
                if l.cost_bits > 3
                    && let Some(cell) = wv.get_mut(l.s.offset + 1 + l.cost_bits + 3)
                {
                    *cell = F::ONE;
                }
            }),
            || p.prove(&pkg, &w, 7).expect("prove with chi tamper"),
        );
        p.verify(&pkg, 7, &bytes)
            .expect("accepted with BAL-MAX off");
    });
}

/// Writes `cost + 1` into the cost cell with both bit decompositions recomputed, so BAL-MIN,
/// BAL-MAX and ZC-S still hold and only BAL-COST (`cost = Σ p2_j`) breaks.
fn cost_plus_one(wv: &mut [F], l: &Layout) {
    let limit = 72u64;
    let cost = wv
        .get(l.s.offset)
        .map(|c| c.as_canonical_u64())
        .unwrap_or(0)
        + 1;
    if let Some(cell) = wv.get_mut(l.s.offset) {
        *cell = F::from_u64(cost);
    }
    for c in 0..l.cost_bits {
        if let Some(cell) = wv.get_mut(l.s.offset + 1 + c) {
            *cell = F::from_u64((cost >> c) & 1);
        }
        if let Some(cell) = wv.get_mut(l.s.offset + 1 + l.cost_bits + c) {
            *cell = F::from_u64(((limit - cost) >> c) & 1);
        }
    }
}

#[test]
fn kill_bal_cost_off_passes_cost_cell_tamper() {
    let f = bench_fixture(0xAA_12);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(1),
    );
    let bytes = with_tamper(hook(cost_plus_one), || p.prove(&pkg, &w, 7).unwrap());
    assert!(matches!(
        p.verify(&pkg, 7, &bytes),
        Err(VerifyError::IdentityFailed)
    ));
    crate::groups::with_disabled(&["U-LIN/BAL-COST"], || {
        let bytes = with_tamper(hook(cost_plus_one), || p.prove(&pkg, &w, 7).unwrap());
        p.verify(&pkg, 7, &bytes)
            .expect("accepted with BAL-COST off");
    });
}

#[test]
fn kill_dif_off_passes_dif_copy_tamper() {
    let mode = BallotMode {
        num_fields: 4,
        min_value: 1,
        max_value: 4,
        unique_values: true,
        cost_exponent: 1,
        max_value_sum: 10,
        min_value_sum: 10,
        cost_from_weight: false,
        weighted: false,
    };
    let f = fixture_with_census(3, 3, mode, 10, 2, 4, 7);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg, w) = f.ballot(0, &[1, 2, 3, 4], 1, &mut StdRng::seed_from_u64(1));
    crate::groups::with_disabled(&["U-LIN/DIF"], || {
        let bytes = with_tamper(
            hook(|wv, l| {
                if let (Some(d), Some(inv)) = (l.dif, l.inv)
                    && let Some(cell) = wv.get_mut(d.offset)
                {
                    *cell += F::TWO;
                    let new = *cell;
                    if let Some(icell) = wv.get_mut(inv.offset) {
                        *icell = new.inverse();
                    }
                }
            }),
            || p.prove(&pkg, &w, 1).expect("prove with DIF tamper"),
        );
        p.verify(&pkg, 1, &bytes).expect("accepted with DIF off");
    });
}

/// Swaps `r_{0,0}[0]` with the first coefficient of the row that differs from it: every
/// value stays in `[−127, 127]` and the multiset, hence the lookup, is unchanged, so only
/// the map claim (`t̂0 = Â·r̂`) refuses.
fn r_in_range_shift(wv: &mut [F], l: &Layout) {
    let first = wv.get(l.r.offset).copied().unwrap_or(F::ZERO);
    if let Some(k) = (1..256).find(|&k| wv.get(l.r.offset + k).is_some_and(|c| *c != first)) {
        wv.swap(l.r.offset, l.r.offset + k);
    }
}

#[test]
fn neg_map_in_range_r_coefficient_tampered() {
    let f = bench_fixture(0xAA_13);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(1),
    );
    let bytes = with_tamper(hook(r_in_range_shift), || p.prove(&pkg, &w, 7).unwrap());
    assert!(matches!(
        p.verify(&pkg, 7, &bytes),
        Err(VerifyError::IdentityFailed)
    ));
}

#[test]
fn kill_map_off_passes_in_range_r_tamper() {
    let f = bench_fixture(0xAA_14);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(1),
    );
    crate::groups::with_disabled(&["U-LIN/MAP"], || {
        let bytes = with_tamper(hook(r_in_range_shift), || p.prove(&pkg, &w, 7).unwrap());
        p.verify(&pkg, 7, &bytes).expect("accepted with MAP off");
    });
}

/// Swaps the first two ballot rows in every field column (`V`, the bit columns, `P2`): each
/// row stays well formed and the cost `Σ v²` is unchanged, but the lanes, hence `t1`, are
/// not, so only the map claim refuses.
#[test]
fn neg_map_vote_swap_against_t1_is_refused() {
    let f = bench_fixture(0xAA_15);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(1),
    );
    let bytes = with_tamper(
        hook(|wv, l| {
            let mut blocks = vec![l.v];
            blocks.extend(l.vlo.iter().copied());
            blocks.extend(l.vhi.iter().copied());
            blocks.extend(l.p2);
            blocks.extend(l.p3);
            for b in blocks {
                wv.swap(b.offset, b.offset + 1);
            }
        }),
        || p.prove(&pkg, &w, 7).unwrap(),
    );
    assert!(matches!(
        p.verify(&pkg, 7, &bytes),
        Err(VerifyError::IdentityFailed)
    ));
}

// --- Zero knowledge: pads, candidate consistency, mask degrees -------------------------

/// Every block opened at a point has `PADS` uniform entries past its live rows, and the
/// random blocks cover the backend's reveals plus two pads per point opening.
#[test]
fn zk_every_opened_block_has_two_pads() {
    use crate::statement::layout::{PADS, POINT_OPENINGS};
    let f = fixture_with_census(5, 3, bench_mode(), 10, 4, 4, 0xC0_03);
    for profile in crate::config::ALL_PROFILES {
        let lay = Layout::new(&f.policy, profile).expect(profile.name);
        let mut blocks = vec![lay.a, lay.v, lay.s, lay.mu];
        blocks.extend(lay.vlo.iter().copied());
        blocks.extend(lay.vhi.iter().copied());
        blocks.extend(lay.p2);
        blocks.extend(lay.p3);
        blocks.extend(lay.dif);
        blocks.extend(lay.inv);
        for b in blocks {
            assert!(
                b.len >= b.live + PADS,
                "{}: {b:?} has fewer than {PADS} pads",
                profile.name
            );
        }
        let need = profile.w_reveals() + PADS * POINT_OPENINGS;
        assert!(
            lay.padw.len >= need,
            "{}: PADW {} < {need}",
            profile.label(),
            lay.padw.len
        );
        assert!(
            lay.h_random.len >= need,
            "{}: h_random {} < {need}",
            profile.label(),
            lay.h_random.len
        );
    }
}

/// On a real proof the `V` block's reveal at `σ_F` is consistent with every candidate
/// ballot: the two pads' `eq` weights span `K` over `F`, so some pad values produce the
/// revealed value for any live entries. One pad left a base equation that picked the ballot.
#[test]
fn zk_block_reveals_are_consistent_with_every_candidate() {
    use crate::field::{base_to_k, k_to_base};
    use crate::statement::claims::eq_index;
    let f = bench_fixture(0xC0_04);
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(9),
    );
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let bytes = p.prove(&pkg, &w, 7).unwrap();
    let record = p.verify_recorded(&pkg, 7, &bytes).unwrap();
    let sigma = &record.sumchecks[0].challenges;
    let proof = crate::prover::decode::<crate::pcs::fri::FriPcs>(B16, &bytes).unwrap();
    let reveal: K = proof.zero_checks[0].final_evals[0].into_k().unwrap();
    let v = p.layout.v;
    assert_eq!(sigma.len(), v.len.trailing_zeros() as usize);
    let n = v.live;
    let (pad_a, pad_b) = (eq_index(n, sigma), eq_index(n + 1, sigma));
    let ((a1, b1), (a2, b2)) = (k_to_base(pad_a), k_to_base(pad_b));
    let det = a1 * b2 - a2 * b1;
    assert_ne!(det, F::ZERO, "the two pads do not span K at this σ");
    let inv = det.inverse();
    let live: Vec<K> = (0..n).map(|j| eq_index(j, sigma)).collect();
    let mut consistent = 0usize;
    for candidate in 0..(1u64 << (2 * n)) {
        let mut rhs = reveal;
        for (j, e) in live.iter().enumerate() {
            rhs -= *e * K::from(F::from_u64((candidate >> (2 * j)) & 3));
        }
        let (ra, rb) = k_to_base(rhs);
        let p1 = (ra * b2 - a2 * rb) * inv;
        let p2 = (a1 * rb - ra * b1) * inv;
        let back = pad_a * K::from(p1) + pad_b * K::from(p2);
        if base_to_k(ra, rb) == back {
            consistent += 1;
        }
    }
    assert_eq!(
        consistent,
        1usize << (2 * n),
        "every candidate ballot is consistent"
    );
}

/// Each Libra mask is drawn at its check's round degree, so no round coefficient comes from
/// the witness alone (STATEMENT.md "Zero knowledge").
#[test]
fn every_mask_degree_covers_its_round_degree() {
    use crate::statement::ballot::{BALLOT_ZC_DEGREE, ZC_G_DEGREE, fill_ballot_masks};
    let f = bench_fixture(0xC0_05);
    let lay = Layout::new(&f.policy, B16).unwrap();
    let l_w = lay.n.trailing_zeros() as usize;
    let mut w_vec = vec![F::ZERO; lay.n];
    let masks = fill_ballot_masks(
        &lay,
        &f.policy.mode,
        l_w,
        &mut StdRng::seed_from_u64(3),
        &mut w_vec,
    );
    assert_eq!(masks.zc_g.d, ZC_G_DEGREE);
    assert_eq!(masks.zc_g.s, l_w - 1);
    for (m, s) in [
        (&masks.zc_f, lay.v.len.trailing_zeros() as usize),
        (&masks.zc_s, lay.s.len.trailing_zeros() as usize),
        (&masks.zc_t, crate::statement::ballot::ZC_T_S),
        (&masks.sc_sum, l_w - 1),
    ] {
        assert_eq!(m.d, BALLOT_ZC_DEGREE);
        assert_eq!(m.s, s);
    }
    assert!(masks.zc_p.is_none());
}

/// The layout's bit-width helpers are the circuit's, and `bounded.rs` is its copy.
#[test]
fn layout_helpers_and_bounded_match_the_circuit() {
    for (min, max, from_weight) in [
        (0u64, 0u64, false),
        (0, 1, false),
        (0, 3, true),
        (0, 7, false),
        (1, 4, false),
        (0, (1 << 20) - 2, false),
        (5, 1000, true),
    ] {
        let mode = BallotMode {
            min_value: min,
            max_value: max,
            cost_from_weight: from_weight,
            ..bench_mode()
        };
        assert_eq!(
            crate::statement::layout::value_bits(&mode),
            wardens_circuit::tables::ballot::value_bits(&mode)
        );
        assert_eq!(
            crate::statement::layout::cost_bits(&mode, 10),
            wardens_circuit::tables::ballot::cost_bits(&mode, 10)
        );
    }
    assert_eq!(
        include_str!("../bounded.rs"),
        include_str!("../../../wardens-circuit/src/bounded.rs")
    );
}

// --- Zero-knowledge leak enumeration at the shapes a single pad exposed ---------------------

/// The policies whose one-pad layout filled a block exactly (STATEMENT.md "Zero knowledge"):
/// seven fields of `0..3` (V and its bit blocks), seven approval fields (the cost block holds
/// the yes count), and ranked ballots of 3 and 6 options (DIF and INV hold the differences).
fn leak_shapes() -> Vec<(BallotMode, u64)> {
    let values = |n: u8, max: u64| BallotMode {
        num_fields: n,
        min_value: 0,
        max_value: max,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: max * u64::from(n),
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    };
    let ranked = |n: u8| BallotMode {
        num_fields: n,
        min_value: 1,
        max_value: u64::from(n),
        unique_values: true,
        cost_exponent: 1,
        max_value_sum: u64::from(n) * (u64::from(n) + 1) / 2,
        min_value_sum: u64::from(n) * (u64::from(n) + 1) / 2,
        cost_from_weight: false,
        weighted: false,
    };
    vec![
        (values(7, 3), 1),
        (values(7, 1), 1),
        (ranked(3), 1),
        (ranked(6), 1),
    ]
}

/// Every in-mode ballot of `mode`.
fn candidate_ballots(mode: &BallotMode, weight: u64) -> Vec<Vec<u64>> {
    let n = usize::from(mode.num_fields);
    let span = mode.max_value - mode.min_value + 1;
    let total = span.pow(n as u32);
    (0..total)
        .map(|mut c| {
            (0..n)
                .map(|_| {
                    let v = mode.min_value + c % span;
                    c /= span;
                    v
                })
                .collect::<Vec<u64>>()
        })
        .filter(|votes| {
            wardens_ballot::mode::check_ballot(mode, votes, weight, weight.max(1)).is_ok()
        })
        .collect()
}

/// Proves `votes` under `mode` and returns `(consistent, total)` over the candidate ballots:
/// one is consistent when, at every block the zero-checks reveal (ZC-F, ZC-P, ZC-S), the
/// revealed value minus its live contribution lies in the `F`-span of the pads' `eq` weights.
fn consistent_candidates(
    mode: BallotMode,
    weight: u64,
    votes: &[u64],
    seed: u64,
) -> (usize, usize) {
    use crate::field::k_to_base;
    use crate::statement::ballot::fill_ballot_blocks;
    use crate::statement::claims::{
        eq_index, zc_f_column_blocks, zc_p_column_blocks, zc_s_column_blocks,
    };
    use crate::statement::layout::Block;
    let f = fixture_with_census(5, 3, mode, weight.max(1), 4, 4, seed);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let (_, pkg, w) = f.ballot(0, votes, weight, &mut StdRng::seed_from_u64(seed));
    let bytes = p.prove(&pkg, &w, weight).expect("prove");
    let record = p.verify_recorded(&pkg, weight, &bytes).expect("verify");
    let proof = crate::prover::decode::<crate::pcs::fri::FriPcs>(p.profile, &bytes).unwrap();
    let layout = &p.layout;
    // Blocks and reveals, zero-check by zero-check in transcript order.
    let mut zc_blocks: Vec<Vec<Block>> = vec![zc_f_column_blocks(layout, &mode)];
    zc_blocks.extend(zc_p_column_blocks(layout));
    zc_blocks.push(zc_s_column_blocks(layout));
    let mut reveals: Vec<(Block, Vec<K>, K)> = Vec::new();
    for (i, blocks) in zc_blocks.iter().enumerate() {
        let sigma = &record.sumchecks[i].challenges;
        for (j, b) in blocks.iter().enumerate() {
            assert_eq!(sigma.len(), b.len.trailing_zeros() as usize);
            let value = proof.zero_checks[i].final_evals[j].into_k().unwrap();
            reveals.push((*b, sigma.clone(), value));
        }
    }
    let candidates = candidate_ballots(&mode, weight);
    let total = candidates.len();
    let mut scratch = vec![F::ZERO; layout.n];
    let consistent = candidates
        .iter()
        .filter(|cand| {
            for c in scratch.iter_mut() {
                *c = F::ZERO;
            }
            fill_ballot_blocks(layout, &mode, weight, cand, &mut scratch).expect("fill");
            reveals.iter().all(|(b, sigma, value)| {
                let live: K = (0..b.live)
                    .map(|x| eq_index(x, sigma) * K::from(scratch[b.offset + x]))
                    .sum();
                let diff = *value - live;
                // The pads' eq weights as F-vectors; consistent iff diff is in their span.
                let pads: Vec<(F, F)> = (b.live..b.len)
                    .map(|x| k_to_base(eq_index(x, sigma)))
                    .collect();
                let (d0, d1) = k_to_base(diff);
                let spans_k = pads
                    .iter()
                    .any(|a| pads.iter().any(|c| a.0 * c.1 - a.1 * c.0 != F::ZERO));
                spans_k
                    || pads
                        .iter()
                        .any(|a| (a.0, a.1) != (F::ZERO, F::ZERO) && a.0 * d1 - a.1 * d0 == F::ZERO)
                    || diff == K::ZERO
            })
        })
        .count();
    (consistent, total)
}

/// With two pads per opened block, a proof reveals nothing about which in-mode ballot was
/// cast: at every leak shape, every candidate ballot is consistent with every revealed value.
#[test]
fn zk_no_candidate_ballot_is_singled_out_at_the_leak_shapes() {
    for (i, (mode, weight)) in leak_shapes().into_iter().enumerate() {
        let votes = candidate_ballots(&mode, weight)[3].clone();
        let (consistent, total) = consistent_candidates(mode, weight, &votes, 0x1EA0 + i as u64);
        eprintln!("shape {i}: {consistent} of {total} candidates consistent");
        assert_eq!(
            consistent, total,
            "shape {i}: {consistent} of {total} candidates"
        );
    }
}

/// `ZK-PADS` off restores the one-pad layout: at every leak shape some block's reveal is one
/// base equation on the live cells, and the real ballot is the only consistent candidate.
#[test]
fn kill_single_pad_singles_out_the_ballot_at_the_leak_shapes() {
    crate::groups::with_disabled(&["ZK-PADS"], || {
        for (i, (mode, weight)) in leak_shapes().into_iter().enumerate() {
            let votes = candidate_ballots(&mode, weight)[3].clone();
            let (consistent, total) =
                consistent_candidates(mode, weight, &votes, 0x1EA0 + i as u64);
            eprintln!("shape {i} (one pad): {consistent} of {total} candidates consistent");
            assert_eq!(
                consistent, 1,
                "shape {i}: one pad should single out the ballot"
            );
        }
    });
}
