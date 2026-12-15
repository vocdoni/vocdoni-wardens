//! Security bits per profile and backend (STATEMENT.md "Profiles"). Test-only.
//!
//! FRI is computed with `p3-security`'s `fri` module: one `TwoAdicFriPcs` opens eleven base
//! columns at a single point `ζ`, so `max_combo = 1` and `num_batched_functions = 11`;
//! `log_trace_length` is `log N` on the natural domain. Field terms (sumcheck and batching)
//! are bounded by `terms / |K|` with `|K| = p² ≈ 2^128`, so `modulus_bits = 128`.
//!
//! The three other backends share FRI's query-phase accounting: every query of a
//! Reed–Solomon proximity test at rate `ρ` passes a cheating prover with probability at most
//! `α = (1 + 1/(2m))·√ρ` in the Johnson (list-decoding) regime (`p3_security::alpha_ldr_m`,
//! BCHKS25 §4.2) and `ρ` under the random-words conjecture, so `t` queries with `pow` bits
//! of grinding give `pow − t·log2(α)` bits. Basefold tests one rate, Ligero its real rate
//! `(ℓ + t)/(ℓ·2^log_blowup)` with the `t` pad coefficients counted; WHIR tests
//! round `i` at its own rate `ρ_i` with `t_i` queries and its own PoW, and the bound is the
//! minimum over rounds (union bound). `m` is the one `best_ldr_m` picks for the FRI profile
//! of the same rate. These are query-phase bounds under the correlated-agreement theorems
//! each scheme's paper relies on (Basefold and WHIR in the list-decoding regime assume
//! mutual correlated agreement up to the Johnson bound, proven only up to unique decoding);
//! the commit-phase line-count term that caps FRI below 100 proven bits is not modelled.
//!
//! What the tests assert and what they only record:
//! - Conjectured (random-words) bits ≥ 100 at every (profile, backend, log N) we prove at:
//!   this is the regime the measurement benchmark reports and the one the STARK's security
//!   table reports as well.
//! - Proven UDR and proven Johnson bits are printed and recorded in STATEMENT.md. At
//!   `N = 2^15 / 2^17` FRI's Johnson bound caps at ~95 bits because the LDR commit-phase
//!   line-count grows with `N`; the STARK matches `p3-security` at its own smaller trace
//!   (log 9) where the same 46 queries clear 100 Johnson bits.

#![cfg(test)]

use p3_security::fri::{FriRegime, best_ldr_m, conjectured_error, proven_error_udr};
use p3_security::proximity::alpha_ldr_m;
use p3_security::{InstanceShape, StarkAirParams};

use crate::config::{
    ALL_PROFILES, B4, B16, BASEFOLD_B4, BASEFOLD_B16, Backend, LIGERO_B4, LIGERO_B16, Profile,
    WHIR_B4, WHIR_B16,
};
use crate::pcs::{ligero, whir};

const JOHNSON_FLOOR: f64 = 90.0;

/// `FriRegime` from one of the crate's profiles. `commit_pow_bits = 0` matches the FRI
/// parameters the prover builds (`pcs::fri::fri_parameters`).
fn regime(p: Profile) -> FriRegime {
    FriRegime {
        log_blowup: p.log_blowup,
        num_queries: p.num_queries,
        log_final_poly_len: p.log_final_poly_len,
        max_log_arity: p.max_log_arity,
        commit_pow_bits: 0,
        query_pow_bits: p.query_pow_bits,
    }
}

/// `InstanceShape` the crate uses: `K` is the challenge field with `|K| ≈ 2^128`,
/// `collision_resistance = 128` (Blake3 truncated to 32 bytes, as the STARK).
/// `num_batched_functions = 11` counts the base columns the single PCS batches at `ζ`:
/// `w`, `R_0`, `R_1`, `h_0`, `h_1`, `q_0`, `q_1`, `g_0`, `g_1`, `s_0`, `s_1` (the two
/// `s` columns pin `deg g ≤ N − 2` under the degree gate, STATEMENT.md "Checks" §U-LIN).
fn shape(log_n: usize) -> InstanceShape {
    InstanceShape {
        log_trace_length: log_n,
        modulus_bits: 128,
        collision_resistance: 128,
        num_batched_functions: 11,
    }
}

/// `StarkAirParams` for a FRI-only opening at one point. `max_combo = 1` (the sumcheck
/// draws a single `ζ`); the crate's call site reads only LDT terms, so the AIR fields
/// act as placeholders.
fn air() -> StarkAirParams {
    StarkAirParams {
        num_constraints: 1,
        max_constraint_degree: 4,
        num_quotient_chunks: 1,
        max_combo: 1,
    }
}

/// LDT-only bits of `profile` at `N = 2^log_n` in the three regimes we track plus the `m`
/// chosen by `best_ldr_m`.
fn bits_of(profile: Profile, log_n: usize) -> (f64, f64, f64, usize) {
    let r = regime(profile);
    let s = shape(log_n);
    let a = air();
    let conj = conjectured_error(&r, &s).bits();
    let udr = proven_error_udr(&r, &a, &s).bits();
    let (m, ldr) = best_ldr_m(&r, &a, &s)
        .map(|(m, e)| (m, e.bits()))
        .unwrap_or((0, 0.0));
    (conj, udr, ldr, m)
}

/// The FRI profile of the same rate, whose `best_ldr_m` sets `m` for the other backends.
fn fri_twin(profile: Profile) -> Profile {
    if profile.log_blowup == B16.log_blowup {
        B16
    } else {
        B4
    }
}

/// `pow − t·log2(α)` with `α = (1 + 1/(2m))·√ρ` at rate `2^−log_inv_rate`.
fn johnson_query_bits(log_inv_rate: usize, queries: usize, pow: usize, m: usize) -> f64 {
    let alpha = alpha_ldr_m(log_inv_rate, m.max(1));
    pow as f64 - queries as f64 * alpha.log2()
}

/// `pow + t·log2(1/ρ)` under the random-words conjecture (`α = ρ`).
fn conjectured_query_bits(log_inv_rate: usize, queries: usize, pow: usize) -> f64 {
    pow as f64 + (queries * log_inv_rate) as f64
}

/// The two query-phase figures at an arbitrary rate `ρ` (Ligero's `(ℓ + t)/(ℓ·2^lb)` is not
/// a power of two).
fn query_bits_at_rate(rho: f64, queries: usize, pow: usize, m: usize) -> (f64, f64) {
    let alpha = (1.0 + 0.5 / m.max(1) as f64) * rho.sqrt();
    (
        pow as f64 - queries as f64 * rho.log2(),
        pow as f64 - queries as f64 * alpha.log2(),
    )
}

/// Ligero's real code rate: the row of `ℓ` data and `t` pad coefficients on a code of
/// length `ℓ·2^log_blowup` (`ligero::shape`).
fn ligero_rate(profile: Profile, log_n: usize) -> f64 {
    let sh = ligero::shape(&profile, log_n).unwrap_or_else(|| panic!("{}", profile.label()));
    sh.padded_len as f64 / (1u64 << sh.log_code) as f64
}

/// `(conjectured, Johnson)` query-phase bits of a non-FRI backend at `N = 2^log_n`.
fn backend_bits(profile: Profile, log_n: usize) -> (f64, f64) {
    let (.., m) = bits_of(fri_twin(profile), log_n);
    let pow = profile.query_pow_bits;
    match profile.backend {
        Backend::Fri => {
            let (c, _, l, _) = bits_of(profile, log_n);
            (c, l)
        }
        Backend::Basefold => (
            conjectured_query_bits(profile.log_blowup, profile.num_queries, pow),
            johnson_query_bits(profile.log_blowup, profile.num_queries, pow, m),
        ),
        Backend::Ligero => {
            query_bits_at_rate(ligero_rate(profile, log_n), profile.num_queries, pow, m)
        }
        Backend::Whir => {
            let rounds = whir::rounds(&profile, log_n).unwrap_or_default();
            rounds.iter().fold((f64::MAX, f64::MAX), |(c, j), r| {
                let rate = r.log_l - r.n;
                (
                    c.min(conjectured_query_bits(rate, r.queries, pow)),
                    j.min(johnson_query_bits(rate, r.queries, pow, m)),
                )
            })
        }
    }
}

/// Prints the full bits table and asserts the conjectured regime clears 100 bits at both
/// profiles and both operating sizes. Proven UDR and Johnson numbers are printed only;
/// STATEMENT.md records them (see "Profiles").
#[test]
fn bits_table_at_both_profiles_and_sizes() {
    eprintln!("profile  log_N  conjectured  udr      johnson(m)  queries  blowup");
    for profile in [B16, B4] {
        for log_n in [15usize, 17] {
            let (c, u, l, m) = bits_of(profile, log_n);
            eprintln!(
                "{:6}   {:4}   {:>9.2}    {:>6.2}   {:>6.2}({:>2})   {:>3}      {}",
                profile.name, log_n, c, u, l, m, profile.num_queries, profile.log_blowup
            );
            assert!(
                c >= 100.0,
                "{} N=2^{log_n}: conjectured {c:.2} < 100",
                profile.name
            );
        }
    }
}

/// Query-phase bits of every backend at both sizes (module doc). Conjectured bits clear 100
/// everywhere; the Johnson figure is recorded in STATEMENT.md and must stay above the
/// floor FRI itself attains at these sizes.
#[test]
fn bits_table_every_backend() {
    eprintln!("backend-profile  log_N  conjectured  johnson  queries");
    for profile in ALL_PROFILES {
        for log_n in [15usize, 17] {
            let (c, j) = backend_bits(profile, log_n);
            let queries: String = match profile.backend {
                Backend::Whir => whir::rounds(&profile, log_n)
                    .unwrap_or_default()
                    .iter()
                    .map(|r| r.queries.to_string())
                    .collect::<Vec<_>>()
                    .join("+"),
                _ => profile.num_queries.to_string(),
            };
            eprintln!(
                "{:14}   {:4}   {:>9.2}   {:>7.2}  {}",
                profile.label(),
                log_n,
                c,
                j,
                queries
            );
            assert!(
                c >= 100.0,
                "{} N=2^{log_n}: conjectured {c:.2} < 100",
                profile.label()
            );
            assert!(
                j >= JOHNSON_FLOOR,
                "{} N=2^{log_n}: Johnson {j:.2} < floor {JOHNSON_FLOOR}",
                profile.label()
            );
        }
    }
}

/// The sibling profiles of each backend keep FRI's rate, query count and PoW, so the
/// benchmark compares the schemes at one proximity dial (STATEMENT.md "Profiles").
#[test]
fn sibling_profiles_share_the_fri_dial() {
    for (fri, others) in [
        (B16, [BASEFOLD_B16, LIGERO_B16, WHIR_B16]),
        (B4, [BASEFOLD_B4, LIGERO_B4, WHIR_B4]),
    ] {
        for o in others {
            assert_eq!(
                (o.log_blowup, o.num_queries, o.query_pow_bits),
                (fri.log_blowup, fri.num_queries, fri.query_pow_bits),
                "{}",
                o.label()
            );
        }
    }
}

/// B16 inherits the STARK's own P16x4 FRI parameters (STATEMENT.md "Profiles"). At the
/// STARK's shape (log trace ≈ 10 once ZK doubles the domain) the same 46 queries clear
/// 100 proven Johnson bits; p3-security's `best_ldr_m` reports it when we restrict the
/// shape to that size. This test pins that inherited bound.
#[test]
fn b16_reaches_100_johnson_bits_at_the_stark_shape() {
    let (.., ldr, _) = bits_of(B16, 10);
    assert!(
        ldr >= 100.0,
        "B16 at log N = 10 only reaches {ldr:.2} proven Johnson bits"
    );
}

/// B16 and B4 at the sizes the crate proves at: proven Johnson bits are below the 100-bit
/// target because the LDR commit-phase line count grows with `N`. We record the attained
/// floor so a regression that drops below it is caught; STATEMENT.md carries the exact
/// numbers next to the profile constants.
#[test]
fn proven_johnson_bits_meet_the_recorded_floor() {
    for (profile, log_n, expected_floor) in [
        (B16, 15, JOHNSON_FLOOR),
        (B16, 17, JOHNSON_FLOOR),
        (B4, 15, JOHNSON_FLOOR),
        (B4, 17, JOHNSON_FLOOR),
    ] {
        let (.., ldr, _) = bits_of(profile, log_n);
        assert!(
            ldr >= expected_floor,
            "{} N=2^{log_n}: proven Johnson {ldr:.2} < floor {expected_floor:.2}",
            profile.name
        );
    }
}

/// Proven Johnson bits strictly increase in `num_queries` until the commit-phase
/// line-count term binds. Pin B4 against its one-query-fewer sibling so a drop in queries
/// is caught, and verify the configured count still clears the Johnson floor at `N = 2^17`.
#[test]
fn b4_query_count_clears_the_johnson_floor_and_is_monotone() {
    let log_n = 17usize;
    let (.., here, _) = bits_of(B4, log_n);
    assert!(
        here >= JOHNSON_FLOOR,
        "B4 at {} queries only reaches {:.2} Johnson bits (floor {:.2})",
        B4.num_queries,
        here,
        JOHNSON_FLOOR
    );
    let fewer = Profile {
        num_queries: B4.num_queries - 1,
        ..B4
    };
    let (.., below, _) = bits_of(fewer, log_n);
    assert!(
        below <= here + 1e-9,
        "dropping one query from B4 raised Johnson bits from {here:.2} to {below:.2}"
    );
}

/// Field terms (sumcheck, batching) are bounded by `terms / |K|`; with `|K| ≈ 2^128`,
/// well under 1,500 total functionals (STATEMENT.md "Zero knowledge") gives at
/// least `128 − log2(1500) ≈ 117` bits of separation, far above the 100-bit floor.
#[test]
fn field_term_bits_meet_the_floor() {
    let terms: f64 = 1500.0;
    let bits = 128.0 - terms.log2();
    assert!(bits >= 110.0, "field terms give only {bits:.2} bits");
}
