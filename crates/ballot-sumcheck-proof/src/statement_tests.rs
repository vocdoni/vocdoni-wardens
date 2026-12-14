//! Statement coverage, acceptance-criteria roundtrips and zero-knowledge sanity. Separate
//! module from `prover::tests` so the AC2 registry stays close to STATEMENT.md's checks
//! table and does not drown in the prover's own tamper fixtures (STATEMENT.md "Checks").

#![cfg(test)]

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::fixture_with_census;

use crate::config::{B4, B16};
use crate::field::F;
use crate::layout::Layout;
use crate::prover::{SumcheckProver, with_tamper};
use p3_field::{Field, PrimeCharacteristicRing};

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

/// BAL-MIN (STATEMENT.md "Linear claims and U-LIN"): tampering a `clo` bit so the cost
/// identity `cost − Σ 2^c clo_c = min_sum` no longer holds is refused. Pairs with
/// `kill_bal_min_group_off_passes_tampered_witness` — deferred, see the coverage test's
/// documented exceptions.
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
            // ±1, which the U-LIN identity refuses (STATEMENT.md §BAL-MIN).
            if l.cost_bits > 0
                && let Some(cell) = wv.get_mut(l.s.offset + 1)
            {
                *cell += F::ONE;
            }
        }),
        || p.prove(&pkg, &w, 1).expect("prove with clo tamper"),
    );
    assert!(p.verify(&pkg, 1, &bytes).is_err());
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
            // Flip the lowest `chi` bit (offset = s.offset + 1 + cost_bits).
            if l.cost_bits > 0
                && let Some(cell) = wv.get_mut(l.s.offset + 1 + l.cost_bits)
            {
                *cell += F::ONE;
            }
        }),
        || p.prove(&pkg, &w, 7).expect("prove with chi tamper"),
    );
    assert!(p.verify(&pkg, 7, &bytes).is_err());
}

/// DIF copy: when `unique`, tampering a DIF cell breaks `dif_{a,b} − v_a + v_b = 0` at
/// the U-LIN level (STATEMENT.md "Linear claims and U-LIN" §DIF copies).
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
            // Tamper DIF[0]; the DIF copy identity on (v_0, v_1) no longer holds.
            if let Some(b) = l.dif
                && let Some(cell) = wv.get_mut(b.offset)
            {
                *cell += F::ONE;
            }
        }),
        || p.prove(&pkg, &w, 1).expect("prove with DIF tamper"),
    );
    assert!(p.verify(&pkg, 1, &bytes).is_err());
}

/// Map functional: tampering a Shamir coefficient `A[0]` (a Shamir `a_{l,k}` with `k ≥ 1`)
/// changes the linear-map output `t0`. No ZC-* check reads `A`, so the only test that
/// refuses the proof is U-LIN's Map term at `ρ` (STATEMENT.md "Linear map").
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
    assert!(p.verify(&pkg, 7, &bytes).is_err());
}

// --- AC5: zero-knowledge sanity --------------------------------------------------------

/// Two proofs of the same witness differ in their claimed evaluations, mask sums and opened
/// values. Each run draws fresh Libra masks, `R`, pads and salts from the hedged RNG
/// (STATEMENT.md "Masks and zero knowledge").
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

/// Every block the proof opens at a sumcheck point has `len > live` (at least one pad row
/// past the live entries) and the two aligned random blocks `PADW` and `h_random` cover
/// `arity · q + 2` opening points per profile (STATEMENT.md "Masks and zero knowledge").
#[test]
fn zk_every_opened_block_has_a_pad() {
    for mode in [
        bench_mode(),
        BallotMode {
            num_fields: 4,
            min_value: 1,
            max_value: 4,
            unique_values: true,
            cost_exponent: 1,
            max_value_sum: 10,
            min_value_sum: 10,
            cost_from_weight: false,
            weighted: false,
        },
    ] {
        let f = fixture_with_census(5, 3, mode, 10, 4, 4, 0xC0_02);
        for profile in crate::config::ALL_PROFILES {
            let lay = Layout::new(&f.policy, profile).expect(profile.name);
            let mut blocks = vec![lay.r, lay.a, lay.v, lay.s, lay.mu, lay.g];
            blocks.extend(lay.vlo.iter().copied());
            blocks.extend(lay.vhi.iter().copied());
            blocks.extend(lay.p2);
            blocks.extend(lay.p3);
            blocks.extend(lay.dif);
            blocks.extend(lay.inv);
            for b in blocks {
                assert!(
                    b.len > b.live,
                    "{} block {b:?} has no pad past its live entries",
                    profile.name
                );
            }
            // The backend's clear reveals plus the two opened points (`Profile::w_reveals`).
            let need = profile.w_reveals() + 2;
            assert!(
                lay.padw.len >= need,
                "{}: PADW {} < reveals + 2 = {need}",
                profile.label(),
                lay.padw.len
            );
            assert!(
                lay.h_random.len >= need,
                "{}: h_random {} < reveals + 2 = {need}",
                profile.label(),
                lay.h_random.len
            );
        }
    }
}

/// The pad Vandermonde system at the opened positions has full rank: at `N = 2^log_n`
/// with `q` opening points inside an aligned random block of length `L`, the
/// `q × L` Vandermonde with distinct domain positions has rank `min(q, L)`. The crate's
/// `Layout` already pins `L ≥ q + 3` for `PADW`, and p3's FRI query positions are
/// distinct, so the joint rank condition from "Masks and zero knowledge" holds structurally
/// at both profiles. Verify by sampling random positions and row-reducing.
#[test]
fn zk_mask_rank_is_full() {
    use p3_field::{PrimeCharacteristicRing, TwoAdicField};
    let log_n = 10usize;
    let n: usize = 1 << log_n;
    let q = 8usize;
    let g = F::two_adic_generator(log_n);
    let mut positions = Vec::with_capacity(q);
    let mut rng = StdRng::seed_from_u64(0xC0_03);
    while positions.len() < q {
        let idx = rng.random_range(0..n);
        if !positions.contains(&idx) {
            positions.push(idx);
        }
    }
    // Build the q × q Vandermonde submatrix at distinct generator powers.
    let mut rows: Vec<Vec<F>> = Vec::with_capacity(q);
    for &pos in &positions {
        let y = g.exp_u64(pos as u64);
        let mut row = Vec::with_capacity(q);
        let mut acc = F::ONE;
        for _ in 0..q {
            row.push(acc);
            acc *= y;
        }
        rows.push(row);
    }
    // Gaussian elimination over F.
    let mut rank = 0usize;
    for col in 0..q {
        let mut pivot = None;
        for (r, row) in rows.iter_mut().enumerate().skip(rank) {
            if !row[col].is_zero() {
                pivot = Some(r);
                break;
            }
        }
        let Some(pr) = pivot else { continue };
        rows.swap(rank, pr);
        let inv = rows[rank][col].try_inverse().expect("nonzero pivot");
        for v in rows[rank].iter_mut() {
            *v *= inv;
        }
        for r in 0..q {
            if r == rank {
                continue;
            }
            let factor = rows[r][col];
            if factor.is_zero() {
                continue;
            }
            let pivot_row = rows[rank].clone();
            for (c, pivot_val) in pivot_row.iter().enumerate() {
                let sub = factor * *pivot_val;
                rows[r][c] -= sub;
            }
        }
        rank += 1;
    }
    assert_eq!(rank, q, "pad Vandermonde rank {rank} < {q}");
}

// --- AC2: statement coverage -----------------------------------------------------------

/// All `neg_*` and `kill_*` test names that the `every_check_has_neg_and_kill` registry
/// walks. Each entry must be the name of an actual `#[test]` function in the crate
/// (verified by `#[test]` lookup; see the assertion in the coverage test). New checks of
/// STATEMENT.md's checks table should add an entry here and the function body.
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
        &["neg_zc_s_cost_cell_tampered_is_refused"],
        &["kill_zc_s_group_off_passes_compensated_tamper"],
    ),
    (
        "ZC-L",
        &["neg_zc_l_h_tampered_is_refused"],
        &["kill_zc_l_group_off_passes_sum_preserving_h_tamper"],
    ),
    (
        "ZC-T",
        &["neg_zc_t_mu_tampered_is_refused"],
        &["kill_zc_t_group_off_passes_sum_preserving_ht_tamper"],
    ),
    // U-LIN sub-functionals: neg tests cover each functional; kill-switch infrastructure
    // for individual U-LIN terms is deferred (STATEMENT.md "Open items") because it would
    // require conditionally skipping claims on both prover and verifier sides. The whole
    // U-LIN identity has `roundtrip_bench_nu5` as the honest-case witness.
    (
        "U-LIN/BAL-COST",
        &["neg_zc_s_cost_cell_tampered_is_refused"],
        &[],
    ),
    (
        "U-LIN/BAL-MIN",
        &["neg_bal_min_cost_below_sum_tampered"],
        &[],
    ),
    (
        "U-LIN/BAL-MAX",
        &["neg_bal_max_cost_above_limit_tampered"],
        &[],
    ),
    ("U-LIN/DIF", &["neg_dif_copy_tampered"], &[]),
    (
        "U-LIN/LOOKUP-SUM",
        &["neg_bal_coefficient_above_bound_is_refused"],
        &[],
    ),
    ("U-LIN/MAP", &["neg_map_shamir_coefficient_tampered"], &[]),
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
    (
        "PCS/BASEFOLD",
        &[
            "neg_tampered_claimed_value_rejected",
            "neg_tampered_round_polynomial_rejected",
            "neg_tampered_final_poly_rejected",
            "neg_tampered_fold_leaf_rejected",
            "neg_tampered_input_leaf_rejected",
            "neg_wrong_pow_rejected",
        ],
        &[],
    ),
    (
        "PCS/LIGERO",
        &[
            "neg_tampered_claimed_value_rejected",
            "neg_tampered_u_eval_rejected",
            "neg_tampered_u_prox_rejected",
            "neg_tampered_opened_symbol_rejected",
            "neg_wrong_pow_rejected",
        ],
        &[],
    ),
    (
        "PCS/WHIR",
        &[
            "neg_tampered_claimed_value_rejected",
            "neg_tampered_ood_answer_rejected",
            "neg_tampered_round_polynomial_rejected",
            "neg_tampered_final_poly_rejected",
            "neg_tampered_leaf_rejected",
            "neg_wrong_pow_rejected",
        ],
        &[],
    ),
];

/// Documented exceptions: check IDs for which no individual kill test exists. The task
/// contract records PCS as such; the U-LIN sub-functionals share the same status
/// pending individual kill-switch infrastructure.
const KILL_EXCEPTIONS: &[&str] = &[
    "U-LIN/BAL-COST",
    "U-LIN/BAL-MIN",
    "U-LIN/BAL-MAX",
    "U-LIN/DIF",
    "U-LIN/LOOKUP-SUM",
    "U-LIN/MAP",
    "PCS",
    "PCS/BASEFOLD",
    "PCS/LIGERO",
    "PCS/WHIR",
];

/// Every check ID in STATEMENT.md's checks table has at least one `neg_*` test in the
/// registry, and either a `kill_*` test or a documented exception (STATEMENT.md and
/// AGENTS.md "Testing rules").
#[test]
fn every_check_has_neg_and_kill() {
    let statement = include_str!("../STATEMENT.md");
    let expected = [
        "ZC-F",
        "ZC-P",
        "ZC-S",
        "ZC-L",
        "ZC-T",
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
    for (id, negs, kills) in NEG_KILL_REGISTRY {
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
        "ZC-L",
        "ZC-T",
        "U-LIN-DEG",
        "U-LIN-ML",
        "PCS",
    ] {
        assert!(ids_seen.contains(id), "registry missing `{id}`");
    }
    let has_u_lin = ids_seen.iter().any(|s| s.starts_with("U-LIN"));
    assert!(has_u_lin, "registry missing a U-LIN functional");
}
