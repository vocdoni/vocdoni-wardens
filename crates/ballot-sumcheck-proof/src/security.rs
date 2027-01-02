//! Security bits per profile and backend (STATEMENT.md "Profiles"). Test-only.
//!
//! FRI is computed with `p3-security`'s `fri` module: one `TwoAdicFriPcs` opens ten base
//! columns at a single point `ζ`, so `max_combo = 1` and `num_batched_functions = 10`;
//! `log_trace_length` is `log N` on the natural domain. Field terms (sumcheck and batching)
//! are bounded by `terms / |K|` with `|K| = p² ≈ 2^128`, so `modulus_bits = 128`.
//!
//! WHIR is charged round by round with `p3-security`'s WHIR terms (`whir_terms`): the
//! `β` batching of the opened columns (proximity gap and claim combination), the out-of-domain
//! samples, every folding challenge (the weaker of the arity-2 proximity gap and the
//! fold-sumcheck term), the queries of every layer and the `γ` combinations, each boosted by
//! the grind that precedes its challenge (`Profile::{batch_pow_bits, fold_pow_bits,
//! query_pow_bits}`). The proven figure is the minimum over the terms, in two readings of
//! the Reed–Solomon proximity theorems (`Reading`); a profile is proven at 100 bits when both
//! readings clear 100 at every operating size.
//!
//! Outer-protocol field terms are counted from the real layouts at ν ∈ {5, 16}: the
//! sumcheck challenges (ZC-F, ZC-S, ZC-G, ZC-T, SC-SUM), the LogUp `α`, the linear-map
//! point `ρ`, and the U-LIN batching challenges. For WHIR the multilinear collapse sumcheck
//! (`2·log N` terms) is added. For FRI the evaluation point `ζ` tests the U-LIN identity
//! `p = q·Z_H + Y·g + C/N` (degree ≤ 2N, `linear.rs`) and the degree gate `s = Y²·g − c·Z_H`
//! (degree ≤ N+1), together `3N + 1` terms; p3-security's LDT analysis does not model these
//! identities. The proven outer figure subtracts the log2 list size of the first-layer
//! commitment at `log_degree = log N` and the profile's blowup, since the extractor holds up
//! to L⁺ candidates (STATEMENT.md "Profiles").

#![cfg(test)]

use p3_field::PrimeCharacteristicRing;
use p3_security::SecurityAssumption;
use p3_security::fri::{FriRegime, best_ldr_m, conjectured_error, proven_error_udr};
use p3_security::proximity::{alpha_ldr_m, list_size_ldr_m};
use p3_security::{InstanceShape, StarkAirParams};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::wardens_shape;
use wardens_ballot::params::{StarkElectionParams, ballot_rules as make_ballot_rules};
use wardens_protocol::params::{ElectionParams, Eligibility, FLAG_VERIFIED, PARAMS_VERSION};

use crate::config::{
    ALL_PROFILES, B4, B16, Backend, OOD_SAMPLES, Profile, WHIR_B4, WHIR_B16, WHIR_W5, WHIR_W6,
};
use crate::field::K;
use crate::pcs::whir;
use crate::statement::ballot::{BALLOT_ZC_DEGREE, ZC_G_DEGREE, ZC_T_S, ZcFShape};
use crate::statement::claims::{
    ZcRecord, build_claims, build_h_claims, zc_f_column_blocks, zc_p_column_blocks,
    zc_s_column_blocks,
};
use crate::statement::layout::Layout;
use crate::statement::linmap::log_y as linmap_log_y;
use crate::statement::lookup::TABLE_LEN;

/// Proven Johnson bits every equal-dial profile must keep at the crate's sizes.
const JOHNSON_FLOOR: f64 = 90.0;
/// The project's bar for a proven figure (SPEC.md "Security").
const PROVEN_TARGET: f64 = 100.0;
/// `⌊log2 |K|⌋` for `K = F_p²`, `p = 2^64 − 2^32 + 1`: the WHIR terms round the field down.
const K_BITS: usize = 127;
/// Columns one WHIR opening batches with `β`: `w`, `R_0`, `R_1` of round 1 and `h` of round 2
/// (`verifier.rs`, the multilinear binding).
const WHIR_BATCHED_COLUMNS: usize = 4;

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

/// The crate's `InstanceShape`: `|K| ≈ 2^128`, Blake3 at 128 bits, and the ten base columns
/// FRI batches at `ζ` (`w`, `R_0`, `R_1`, `h`, `q_0`, `q_1`, `g_0`, `g_1`, `s_0`, `s_1`).
fn shape(log_n: usize) -> InstanceShape {
    InstanceShape {
        log_trace_length: log_n,
        modulus_bits: 128,
        collision_resistance: 128,
        num_batched_functions: 10,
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

/// `pow + t·log2(1/ρ)` under the random-words conjecture (`α = ρ`).
fn conjectured_query_bits(log_inv_rate: usize, queries: usize, pow: usize) -> f64 {
    pow as f64 + (queries * log_inv_rate) as f64
}

/// A reading of the Reed–Solomon proximity theorems for the WHIR terms.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reading {
    /// `p3-security`'s `JohnsonBound`: `δ = 1 − √ρ − η` with `η = √ρ/20` (so `m = 10`), the
    /// classical Johnson list size `1/(2η√ρ)` and the DKT26 line count at `m = 10`.
    JohnsonFixed,
    /// BCHKS25 at an explicit `m`: `α = (1 + 1/(2m))·√ρ`, list size `(m + ½)/√ρ` (Theorem
    /// 4.2) and the DKT26 line count at that `m`.
    JohnsonAtM(usize),
}

impl Reading {
    /// `log2 L⁺` at degree `2^log_degree` and rate `2^−log_inv_rate`.
    fn list_bits(self, log_degree: usize, log_inv_rate: usize) -> f64 {
        match self {
            Reading::JohnsonFixed => {
                SecurityAssumption::JohnsonBound.list_size_bits(log_degree, log_inv_rate)
            }
            Reading::JohnsonAtM(m) => list_size_ldr_m(log_inv_rate, m).log2(),
        }
    }

    /// Bits of the proximity-gap term for a random combination of `functions` words.
    fn prox_gap_bits(self, log_degree: usize, log_inv_rate: usize, functions: usize) -> f64 {
        match self {
            Reading::JohnsonFixed => SecurityAssumption::JohnsonBound.prox_gaps_error(
                log_degree,
                log_inv_rate,
                K_BITS,
                functions,
            ),
            Reading::JohnsonAtM(m) => SecurityAssumption::prox_gaps_error_jb_at_m(
                log_degree,
                log_inv_rate,
                K_BITS,
                functions,
                m,
            ),
        }
    }

    /// Bits one query buys at rate `2^−log_inv_rate`: `−log2(1 − δ)`.
    fn per_query_bits(self, log_inv_rate: usize) -> f64 {
        match self {
            Reading::JohnsonFixed => -SecurityAssumption::JohnsonBound.log_1_delta(log_inv_rate),
            Reading::JohnsonAtM(m) => -alpha_ldr_m(log_inv_rate, m).log2(),
        }
    }

    /// The `OOD_SAMPLES` out-of-domain samples of one layer: `L⁺²·(2^log_degree / |K|)^s`
    /// (STIR Lemma 4.5).
    fn ood_bits(self, log_degree: usize, log_inv_rate: usize) -> f64 {
        (OOD_SAMPLES * (K_BITS - log_degree)) as f64
            - 2.0 * self.list_bits(log_degree, log_inv_rate)
    }

    /// One folding challenge of the sumcheck: `L⁺ / |K|` with the union bound over the list.
    fn fold_sumcheck_bits(self, log_degree: usize, log_inv_rate: usize) -> f64 {
        K_BITS as f64 - self.list_bits(log_degree, log_inv_rate) - 1.0
    }

    /// Combining `claims` claims with powers of one challenge: `(claims − 1)·L⁺ / |K|`.
    fn claims_bits(self, log_degree: usize, log_inv_rate: usize, claims: usize) -> f64 {
        if claims <= 1 {
            return f64::INFINITY;
        }
        K_BITS as f64 - ((claims - 1) as f64).log2() - self.list_bits(log_degree, log_inv_rate)
    }

    /// The `γ_i` combination of the out-of-domain and `queries` query claims on the next
    /// layer: `(OOD_SAMPLES + queries)·L⁺ / |K|` with the union bound.
    fn combination_bits(self, log_degree: usize, log_inv_rate: usize, queries: usize) -> f64 {
        K_BITS as f64
            - ((OOD_SAMPLES + queries) as f64).log2()
            - self.list_bits(log_degree, log_inv_rate)
            - 1.0
    }
}

/// One round-by-round term of a WHIR opening, grinding included.
#[derive(Clone, Debug)]
struct Term {
    label: String,
    bits: f64,
}

/// Every term of a WHIR opening of `profile` at `N = 2^log_n` under `reading` (module doc).
fn whir_terms(profile: Profile, log_n: usize, reading: Reading) -> Vec<Term> {
    let rounds = whir::rounds(&profile, log_n).unwrap_or_default();
    let (Some(first), Some(_)) = (rounds.first(), rounds.last()) else {
        return Vec::new();
    };
    let batch = profile.batch_pow_bits as f64;
    let query = profile.query_pow_bits as f64;
    let rate0 = first.log_l - first.n;
    let mut terms = vec![
        Term {
            label: "beta prox-gap".into(),
            bits: reading.prox_gap_bits(first.n, rate0, WHIR_BATCHED_COLUMNS) + batch,
        },
        Term {
            label: "beta claims".into(),
            bits: reading.claims_bits(first.n, rate0, WHIR_BATCHED_COLUMNS) + batch,
        },
        Term {
            label: "ood 0".into(),
            bits: reading.ood_bits(first.n, rate0),
        },
        Term {
            label: "gamma 0".into(),
            bits: reading.claims_bits(first.n, rate0, OOD_SAMPLES + 1) + batch,
        },
    ];
    for (i, rd) in rounds.iter().enumerate() {
        let rate = rd.log_l - rd.n;
        let fold = reading
            .prox_gap_bits(rd.n, rate, 2)
            .min(reading.fold_sumcheck_bits(rd.n, rate));
        terms.push(Term {
            label: format!("fold {i}"),
            bits: fold + rd.fold_pow as f64,
        });
        terms.push(Term {
            label: format!("queries {i}"),
            bits: rd.queries as f64 * reading.per_query_bits(rate) + query,
        });
        if let Some(next) = rounds.get(i + 1) {
            let next_rate = next.log_l - next.n;
            terms.push(Term {
                label: format!("ood {}", i + 1),
                bits: reading.ood_bits(next.n, next_rate),
            });
            terms.push(Term {
                label: format!("gamma {}", i + 1),
                bits: reading.combination_bits(next.n, next_rate, rd.queries) + batch,
            });
        }
    }
    terms
}

/// The weakest term and its bits.
fn weakest(terms: &[Term]) -> (String, f64) {
    terms.iter().map(|t| (t.label.clone(), t.bits)).fold(
        ("none".into(), f64::INFINITY),
        |acc, t| {
            if t.1 < acc.1 { t } else { acc }
        },
    )
}

/// Proven WHIR bits of `profile` at `N = 2^log_n`: the fixed-margin reading, and the
/// explicit-`m` reading at the `m ∈ [3, 1000]` that maximises its weakest term.
fn whir_proven_bits(profile: Profile, log_n: usize) -> ((String, f64), (usize, String, f64)) {
    let fixed = weakest(&whir_terms(profile, log_n, Reading::JohnsonFixed));
    let at_m = (3..=1000)
        .map(|m| {
            let (label, bits) = weakest(&whir_terms(profile, log_n, Reading::JohnsonAtM(m)));
            (m, label, bits)
        })
        .fold((0, "none".to_string(), f64::NEG_INFINITY), |acc, t| {
            if t.2 > acc.2 { t } else { acc }
        });
    (fixed, at_m)
}

/// `(conjectured, Johnson)` bits at `N = 2^log_n`: for FRI the p3-security figures; for WHIR
/// the random-words query phase as the conjectured figure and the weaker of the two proven
/// readings over every round-by-round term.
fn backend_bits(profile: Profile, log_n: usize) -> (f64, f64) {
    let pow = profile.query_pow_bits;
    match profile.backend {
        Backend::Fri => {
            let (c, _, l, _) = bits_of(profile, log_n);
            (c, l)
        }
        Backend::Whir => {
            let (fixed, at_m) = whir_proven_bits(profile, log_n);
            let conj = whir::rounds(&profile, log_n)
                .unwrap_or_default()
                .iter()
                .map(|r| conjectured_query_bits(r.log_l - r.n, r.queries, pow))
                .fold(f64::INFINITY, f64::min);
            (conj, fixed.1.min(at_m.2))
        }
    }
}

/// One field term of the outer protocol: a challenge outside the PCS and the number of
/// roots the polynomial it tests can have, `count / |K|` (STATEMENT.md "Profiles").
struct OuterTerm {
    label: &'static str,
    count: f64,
}

/// Every outer term of one layout, in the order of STATEMENT.md "Transcript": `α` has
/// `|R| + |T|` poles, each sumcheck spends `s` (`τ`), `s·d` (rounds), `m − 1` (`γ`) and `1`
/// (`λ`), `ρ` spends `log_y`, U-LIN one per claim plus `γ_M`, `γ_R`, then `ζ` or the collapse.
fn outer_terms(layout: &Layout, mode: &BallotMode, multilinear: bool) -> Vec<OuterTerm> {
    let log_n = layout.n.trailing_zeros() as usize;
    let shape = ZcFShape::new(mode);

    // Block-local variable counts for each ZC (STATEMENT.md "Checks").
    let fb = layout.v.len.trailing_zeros() as usize;
    let sb = layout.s.len.trailing_zeros() as usize;
    let pb = layout
        .dif
        .map(|b| b.len.trailing_zeros() as usize)
        .unwrap_or(0);

    let m_f = shape.num_constraints();
    let mut terms: Vec<OuterTerm> = Vec::new();

    // ZC-F: fb variables, degree BALLOT_ZC_DEGREE, m_f constraints.
    terms.push(OuterTerm {
        label: "zc-f tau",
        count: fb as f64,
    });
    terms.push(OuterTerm {
        label: "zc-f rounds",
        count: (fb * BALLOT_ZC_DEGREE) as f64,
    });
    if m_f > 1 {
        terms.push(OuterTerm {
            label: "zc-f batch",
            count: (m_f - 1) as f64,
        });
    }
    terms.push(OuterTerm {
        label: "zc-f lambda",
        count: 1.0,
    });

    // ZC-P: only when unique_values; pb variables, degree BALLOT_ZC_DEGREE, 1 constraint.
    if mode.unique_values {
        terms.push(OuterTerm {
            label: "zc-p tau",
            count: pb as f64,
        });
        terms.push(OuterTerm {
            label: "zc-p rounds",
            count: (pb * BALLOT_ZC_DEGREE) as f64,
        });
        terms.push(OuterTerm {
            label: "zc-p lambda",
            count: 1.0,
        });
    }

    // ZC-S: sb variables, degree BALLOT_ZC_DEGREE, 1 constraint.
    terms.push(OuterTerm {
        label: "zc-s tau",
        count: sb as f64,
    });
    terms.push(OuterTerm {
        label: "zc-s rounds",
        count: (sb * BALLOT_ZC_DEGREE) as f64,
    });
    terms.push(OuterTerm {
        label: "zc-s lambda",
        count: 1.0,
    });

    // α: LogUp identity — |R| + |T| poles (STATEMENT.md "Checks" §Lookup).
    terms.push(OuterTerm {
        label: "alpha",
        count: (layout.r.live + TABLE_LEN) as f64,
    });

    // ZC-G: (log N − 1) variables, degree ZC_G_DEGREE, 1 constraint.
    terms.push(OuterTerm {
        label: "zc-g tau",
        count: (log_n - 1) as f64,
    });
    terms.push(OuterTerm {
        label: "zc-g rounds",
        count: ((log_n - 1) * ZC_G_DEGREE) as f64,
    });
    terms.push(OuterTerm {
        label: "zc-g lambda",
        count: 1.0,
    });

    // ZC-T: ZC_T_S variables, degree BALLOT_ZC_DEGREE, 1 constraint.
    terms.push(OuterTerm {
        label: "zc-t tau",
        count: ZC_T_S as f64,
    });
    terms.push(OuterTerm {
        label: "zc-t rounds",
        count: (ZC_T_S * BALLOT_ZC_DEGREE) as f64,
    });
    terms.push(OuterTerm {
        label: "zc-t lambda",
        count: 1.0,
    });

    // SC-SUM: (log N − 1) variables, degree BALLOT_ZC_DEGREE, no τ (zero-sum, not zero-check).
    terms.push(OuterTerm {
        label: "sc-sum rounds",
        count: ((log_n - 1) * BALLOT_ZC_DEGREE) as f64,
    });
    terms.push(OuterTerm {
        label: "sc-sum lambda",
        count: 1.0,
    });

    // ρ: multilinear evaluation point; `log_y` variables, MLE degree 1 in each.
    terms.push(OuterTerm {
        label: "rho",
        count: linmap_log_y(layout) as f64,
    });

    // U-LIN batch: one γ_m per w-claim and h-claim, plus γ_M and γ_R.
    // Count via dummy ZcRecords that carry the real column shapes (STATEMENT.md "Checks").
    let zc_f_rec = ZcRecord {
        sigma: vec![K::ZERO; fb],
        final_evals: vec![K::ZERO; shape.num_cols()],
        mask_sum: K::ZERO,
        g_at_sigma: K::ZERO,
        columns: zc_f_column_blocks(layout, mode),
        mask_base_k: 0,
        mask_s: 0,
        mask_d: 0,
    };
    let zc_p_rec: Option<ZcRecord> = if mode.unique_values {
        Some(ZcRecord {
            sigma: vec![K::ZERO; pb],
            final_evals: vec![K::ZERO; 2],
            mask_sum: K::ZERO,
            g_at_sigma: K::ZERO,
            columns: zc_p_column_blocks(layout).unwrap_or_default(),
            mask_base_k: 0,
            mask_s: 0,
            mask_d: 0,
        })
    } else {
        None
    };
    let zc_s_rec = ZcRecord {
        sigma: vec![K::ZERO; sb],
        final_evals: vec![K::ZERO; 1],
        mask_sum: K::ZERO,
        g_at_sigma: K::ZERO,
        columns: zc_s_column_blocks(layout),
        mask_base_k: 0,
        mask_s: 0,
        mask_d: 0,
    };
    let zc_g_rec = ZcRecord {
        sigma: vec![K::ZERO; log_n - 1],
        final_evals: vec![K::ZERO; 4],
        mask_sum: K::ZERO,
        g_at_sigma: K::ZERO,
        columns: vec![],
        mask_base_k: 0,
        mask_s: 0,
        mask_d: 0,
    };
    let zc_t_rec = ZcRecord {
        sigma: vec![K::ZERO; ZC_T_S],
        final_evals: vec![K::ZERO; 4],
        mask_sum: K::ZERO,
        g_at_sigma: K::ZERO,
        columns: vec![],
        mask_base_k: 0,
        mask_s: 0,
        mask_d: 0,
    };
    let sc_sum_rec = ZcRecord {
        sigma: vec![K::ZERO; log_n - 1],
        final_evals: vec![K::ZERO; 6],
        mask_sum: K::ZERO,
        g_at_sigma: K::ZERO,
        columns: vec![],
        mask_base_k: 0,
        mask_s: 0,
        mask_d: 0,
    };
    let w_claims = build_claims(
        layout,
        mode,
        0,
        &zc_f_rec,
        zc_p_rec.as_ref(),
        &zc_s_rec,
        &zc_g_rec,
        &zc_t_rec,
        &sc_sum_rec,
    )
    .expect("build_claims for outer term count");
    let h_claims = build_h_claims(layout, &zc_g_rec, &zc_t_rec, &sc_sum_rec);
    // +2 for γ_M and γ_R (STATEMENT.md "Checks" §U-LIN).
    let ulin_count = w_claims.len() + h_claims.len() + 2;
    terms.push(OuterTerm {
        label: "u-lin",
        count: ulin_count as f64,
    });

    // WHIR collapse sumcheck: log N rounds of degree 2 reduce the multilinear claim.
    // FRI ζ: the U-LIN identity (deg ≤ 2N) and the degree gate (deg ≤ N+1) are both
    // evaluated at ζ — 3N + 1 roots in total (STATEMENT.md "Checks" §U-LIN).
    if multilinear {
        terms.push(OuterTerm {
            label: "collapse",
            count: (2 * log_n) as f64,
        });
    } else {
        terms.push(OuterTerm {
            label: "zeta (u-lin, u-lin-deg)",
            count: (3 * layout.n + 1) as f64,
        });
    }

    terms
}

/// Bits of the outer terms: `⌊log2 |K|⌋ − log2(Σ count) − list_bits`, where `list_bits`
/// is the log2 list size of the first-layer commitment. For the conjectured figure
/// `list_bits = 0`; the proven figure subtracts the list correction (STATEMENT.md "Profiles").
fn outer_bits(terms: &[OuterTerm], list_bits: f64) -> f64 {
    let total: f64 = terms.iter().map(|t| t.count).sum();
    K_BITS as f64 - total.log2() - list_bits
}

/// Proven outer bits for `profile` at `N = 2^log_n`, given a pre-built term list: the list
/// correction at `log_degree = log_n` and the profile's blowup, taking the worse of both
/// proven readings for WHIR, and the LDR correction for FRI.
fn outer_proven_bits(profile: Profile, log_n: usize, terms: &[OuterTerm]) -> f64 {
    match profile.backend {
        Backend::Fri => {
            let (_, _, _, m) = bits_of(profile, log_n);
            outer_bits(terms, list_size_ldr_m(profile.log_blowup, m).log2())
        }
        Backend::Whir => {
            let lb_fixed = Reading::JohnsonFixed.list_bits(log_n, profile.log_blowup);
            let (_, (m, _, _)) = whir_proven_bits(profile, log_n);
            let lb_at_m = Reading::JohnsonAtM(m).list_bits(log_n, profile.log_blowup);
            // Larger list bits → smaller outer proven bits: take the more conservative reading.
            outer_bits(terms, lb_fixed.max(lb_at_m))
        }
    }
}

/// The benchmark mode matching `whir_profile_search`'s fixtures at both operating sizes.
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

/// A minimal `StarkElectionParams` for the given ν and θ at `census_size = 6`.
/// Only the layout-determining fields are set; key material is zeroed.
/// Parameters match `fixture_with_census(nu, theta, mode, 10, 6, 6, _)` (`n_voters = 6`
/// does not affect the layout; no key generation is needed here).
fn bench_policy(nu: u8, theta: u8) -> StarkElectionParams {
    let mode = bench_mode();
    let census_size: u32 = 6;
    let max_weight: u64 = 10;
    let (num_fields, max_value) =
        wardens_shape(&mode, max_weight, census_size).expect("wardens_shape");
    let ballot_rules = make_ballot_rules(&mode, max_weight, census_size).expect("ballot_rules");
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: [0; 32],
        organizer_nonce: [0; 32],
        nu,
        theta,
        quorum_q: theta,
        num_fields,
        max_value,
        start: 0,
        end: 0,
        flags: FLAG_VERIFIED,
        organizer_pk: vec![],
        eligibility: Eligibility::Census {
            root: [0; 32],
            size: census_size,
        },
        ballot_rules,
        committee: vec![],
    };
    StarkElectionParams::new(params, mode, max_weight).expect("policy")
}

/// Build the layout for `log_n ∈ {15, 17}` using the same ν and mode as the bench fixtures.
fn bench_layout(log_n: usize, profile: Profile) -> Layout {
    let (nu, theta) = match log_n {
        15 => (5u8, 3u8),
        17 => (16u8, 9u8),
        _ => panic!("unexpected log_n {log_n}"),
    };
    let policy = bench_policy(nu, theta);
    let layout = Layout::new(&policy, profile).expect("Layout::new");
    assert_eq!(
        layout.n,
        1 << log_n,
        "{} log_n={log_n}: N={} ≠ 2^{log_n}",
        profile.label(),
        layout.n
    );
    layout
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

/// Bits of every backend at both sizes (module doc): the overall minimum of backend and outer
/// conjectured bits clears 100 everywhere, the equal-dial profiles keep their recorded floors
/// (WHIR's lower: its fold terms carry no grinding there) and the 100-bit WHIR profiles
/// clear the project's bar at both the backend and the outer layer.
#[test]
fn bits_table_every_backend() {
    eprintln!("backend-profile  log_N  conjectured  johnson  outer (conj / proven)  queries");
    for profile in ALL_PROFILES {
        for log_n in [15usize, 17] {
            let (c, j) = backend_bits(profile, log_n);
            let layout = bench_layout(log_n, profile);
            let multilinear = matches!(profile.backend, Backend::Whir);
            let terms = outer_terms(&layout, &bench_mode(), multilinear);
            let oc = outer_bits(&terms, 0.0);
            let oj = outer_proven_bits(profile, log_n, &terms);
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
                "{:14}   {:4}   {:>9.2}   {:>7.2}  {:>7.2} / {:>6.2}  {}",
                profile.label(),
                log_n,
                c,
                j,
                oc,
                oj,
                queries
            );
            assert!(
                c.min(oc) >= 100.0,
                "{} N=2^{log_n}: overall conjectured {:.2} < 100",
                profile.label(),
                c.min(oc)
            );
            let floor = match (profile.backend, profile.name) {
                (Backend::Whir, "W6" | "W5") => PROVEN_TARGET,
                (Backend::Whir, _) => WHIR_DIAL_FLOOR,
                _ => JOHNSON_FLOOR,
            };
            assert!(
                j.min(oj) >= floor,
                "{} N=2^{log_n}: overall proven {:.2} < floor {floor}",
                profile.label(),
                j.min(oj)
            );
        }
    }
}

/// Proven floor of the equal-dial WHIR profiles at the crate's sizes: their folding
/// challenges are not ground, so the later rounds' proximity-gap term binds below FRI's.
const WHIR_DIAL_FLOOR: f64 = 80.0;

/// Every WHIR term of every WHIR profile, printed, and the 100-bit profiles checked: both
/// proven readings clear `PROVEN_TARGET` at `N ∈ {2^15, 2^17}`, including the outer proven
/// figure (STATEMENT.md "Profiles").
#[test]
fn whir_terms_clear_the_target_at_the_hundred_bit_profiles() {
    for profile in [WHIR_B16, WHIR_B4, WHIR_W6, WHIR_W5] {
        for log_n in [15usize, 17] {
            let (fixed, (m, at_m_label, at_m)) = whir_proven_bits(profile, log_n);
            eprintln!(
                "{} N=2^{log_n}: fixed-margin {:.2} ({}), explicit m={m} {:.2} ({at_m_label})",
                profile.label(),
                fixed.1,
                fixed.0,
                at_m
            );
            for t in whir_terms(profile, log_n, Reading::JohnsonAtM(m)) {
                eprintln!("    {:12} {:>8.2}", t.label, t.bits);
            }
            if matches!(profile.name, "W6" | "W5") {
                let layout = bench_layout(log_n, profile);
                let terms = outer_terms(&layout, &bench_mode(), true);
                let oj = outer_proven_bits(profile, log_n, &terms);
                eprintln!("    outer proven {:>7.2}", oj);
                assert!(
                    fixed.1 >= PROVEN_TARGET && at_m >= PROVEN_TARGET && oj >= PROVEN_TARGET,
                    "{} N=2^{log_n}: {:.2} / {:.2} / outer {:.2} < {PROVEN_TARGET}",
                    profile.label(),
                    fixed.1,
                    at_m,
                    oj
                );
            }
        }
    }
}

/// Each grinding site of the 100-bit profiles is load-bearing: removing it drops the profile
/// under the target at `N = 2^17` (fold and batch) or the query bits by its depth (query).
#[test]
fn hundred_bit_profiles_need_every_grind() {
    for profile in [WHIR_W6, WHIR_W5] {
        let no_fold = Profile {
            fold_pow_bits: &[],
            ..profile
        };
        let no_batch = Profile {
            batch_pow_bits: 0,
            ..profile
        };
        let no_query = Profile {
            query_pow_bits: 0,
            ..profile
        };
        for (what, p) in [("fold", no_fold), ("batch", no_batch), ("query", no_query)] {
            let (fixed, (_, _, at_m)) = whir_proven_bits(p, 17);
            assert!(
                fixed.1.min(at_m) < PROVEN_TARGET,
                "{} without {what} grinding still reads {:.2} / {at_m:.2}",
                profile.label(),
                fixed.1
            );
        }
    }
}

/// The sibling profiles of each backend keep FRI's rate, query count and PoW, so the
/// benchmark compares the schemes at one proximity dial (STATEMENT.md "Profiles").
#[test]
fn sibling_profiles_share_the_fri_dial() {
    for (fri, others) in [(B16, [WHIR_B16]), (B4, [WHIR_B4])] {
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

/// At the STARK's trace shape (log trace ≈ 10) B16's 46 queries clear 100 proven Johnson
/// bits; this pins the bound the profile inherits (STATEMENT.md "Profiles").
#[test]
fn b16_reaches_100_johnson_bits_at_the_stark_shape() {
    let (.., ldr, _) = bits_of(B16, 10);
    assert!(
        ldr >= 100.0,
        "B16 at log N = 10 only reaches {ldr:.2} proven Johnson bits"
    );
}

/// At the crate's sizes the proven Johnson bits sit below the 100-bit target (the commit
/// phase grows with `N`); the attained floor is pinned so a regression is caught.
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

/// Outer-protocol field terms are counted from the real layouts at both operating sizes.
/// At ν = 16 the LogUp `α` (73 984 poles) dominates the WHIR outer terms; for FRI the `ζ`
/// term (`3N + 1`) dominates. Clears 100 bits for every profile and size.
#[test]
fn outer_terms_from_the_layout_clear_the_target() {
    let mode = bench_mode();
    eprintln!(
        "{:18} {:6} {:>10} {:>10}  {:>10} {:>10}",
        "profile", "log_N", "outer-conj", "outer-prvn", "alpha-cnt", "max-cnt"
    );
    eprintln!("  {:16} {:6}  N=2^17", "term", "N=2^15");
    for profile in ALL_PROFILES {
        let multilinear = matches!(profile.backend, Backend::Whir);
        for log_n in [15usize, 17] {
            let layout = bench_layout(log_n, profile);
            let terms = outer_terms(&layout, &mode, multilinear);

            // Print every term for the first profile only (all profiles share the same layout).
            if profile.version == ALL_PROFILES[0].version {
                for t in &terms {
                    eprintln!("  {:16} {:6}  {:>10.0}", t.label, log_n, t.count);
                }
            }

            let oc = outer_bits(&terms, 0.0);
            let oj = outer_proven_bits(profile, log_n, &terms);
            let alpha_count = (layout.r.live + TABLE_LEN) as u64;
            let max_count = terms.iter().map(|t| t.count as u64).max().unwrap_or(0);
            eprintln!(
                "{:18} {:6} {:>10.2} {:>10.2}  {:>10} {:>10}",
                profile.label(),
                log_n,
                oc,
                oj,
                alpha_count,
                max_count
            );

            assert!(
                oj >= PROVEN_TARGET,
                "{} N=2^{log_n}: outer proven {oj:.2} < {PROVEN_TARGET}",
                profile.label()
            );

            // At ν = 16, verify the α pole count.
            if layout.nu == 16 {
                assert_eq!(
                    alpha_count,
                    73_984,
                    "{} N=2^{log_n}: α count {alpha_count} ≠ 73984",
                    profile.label()
                );
                if multilinear {
                    // For WHIR, the collapse term (2·log N = 34) is small; α dominates.
                    assert_eq!(
                        max_count,
                        73_984,
                        "{} N=2^{log_n}: WHIR max term {max_count} ≠ 73984 (α should dominate)",
                        profile.label()
                    );
                } else {
                    // For FRI, the ζ term (3N + 1) dominates everything including α.
                    let zeta_count = (3 * layout.n + 1) as u64;
                    assert_eq!(
                        max_count,
                        zeta_count,
                        "{} N=2^{log_n}: FRI max term {max_count} ≠ {zeta_count} (ζ should dominate)",
                        profile.label()
                    );
                }
            }
        }
    }
}

/// Parameter search behind the 100-bit profiles (run by hand with `--ignored --nocapture`):
/// for each shape, the smallest per-round query counts and grinds that clear the target in
/// both proven readings at `N = 2^17`, and the real proof size at ν = 5 and ν = 16.
#[test]
#[ignore = "parameter search; prints the candidates behind WHIR_W6 and WHIR_W5"]
fn whir_profile_search() {
    use crate::pcs::whir::WhirPcs;
    use crate::prover::Prover;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_ballot::testing::fixture_with_census;

    let mode = bench_mode();
    let f5 = fixture_with_census(5, 3, mode, 10, 6, 6, 0x5EA7);
    let f16 = fixture_with_census(16, 9, mode, 10, 6, 6, 0x5EA7);
    let votes = [3u64, 1, 0, 2, 3, 3, 0, 1];
    let (_, pkg5, w5) = f5.ballot(0, &votes, 7, &mut StdRng::seed_from_u64(1));
    let (_, pkg16, w16) = f16.ballot(0, &votes, 7, &mut StdRng::seed_from_u64(2));

    let query_pows: Vec<usize> = std::env::var("WHIR_QUERY_POW")
        .ok()
        .map(|s| s.split(',').filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_else(|| vec![16, 20, 22]);
    for log_blowup in [4usize, 5, 6, 7] {
        for (log_first_fold, max_log_arity) in
            [(2usize, 4usize), (3, 4), (4, 4), (5, 4), (3, 5), (5, 5)]
        {
            for log_final_poly_len in [4usize, 5] {
                for &query_pow_bits in &query_pows {
                    let Some(p) = fit_whir_profile(
                        log_blowup,
                        log_first_fold,
                        max_log_arity,
                        log_final_poly_len,
                        query_pow_bits,
                    ) else {
                        continue;
                    };
                    let size = |f: &wardens_ballot::testing::Fixture, pkg, w| {
                        Prover::<WhirPcs>::with_profile(f.policy.clone(), p)
                            .ok()
                            .and_then(|pr| pr.prove(pkg, w, 7).ok())
                            .map(|b| b.len())
                            .unwrap_or(0)
                    };
                    let s5 = size(&f5, &pkg5, &w5);
                    let s16 = size(&f16, &pkg16, &w16);
                    let grind: f64 = whir::rounds(&p, 17)
                        .unwrap_or_default()
                        .iter()
                        .map(|r| {
                            r.k as f64 * 2f64.powi(r.fold_pow as i32)
                                + 2f64.powi(query_pow_bits as i32)
                                + 2f64.powi(p.batch_pow_bits as i32)
                        })
                        .sum::<f64>()
                        + 2.0 * 2f64.powi(p.batch_pow_bits as i32);
                    eprintln!(
                        "lb={log_blowup} k0={log_first_fold} k={max_log_arity} lfpl={log_final_poly_len} qpow={query_pow_bits} queries={:?} fold_pow={:?} batch_pow={} grind=2^{:.1} size5={s5} size16={s16}",
                        whir::rounds(&p, 17)
                            .unwrap_or_default()
                            .iter()
                            .map(|r| r.queries)
                            .collect::<Vec<_>>(),
                        p.fold_pow_bits,
                        p.batch_pow_bits,
                        grind.log2()
                    );
                }
            }
        }
    }
}

/// The smallest WHIR profile of the given shape clearing `PROVEN_TARGET` in both readings at
/// `N ∈ {2^15, 2^17}`: per-round queries and fold grinds from the weaker reading's terms,
/// batch grinding from the weakest batching term; `None` when a grind would exceed 24 bits.
fn fit_whir_profile(
    log_blowup: usize,
    log_first_fold: usize,
    max_log_arity: usize,
    log_final_poly_len: usize,
    query_pow_bits: usize,
) -> Option<Profile> {
    let base = Profile {
        name: "fit",
        backend: Backend::Whir,
        version: 0x80,
        log_blowup,
        num_queries: 1,
        query_pow_bits,
        log_final_poly_len,
        max_log_arity,
        log_first_fold,
        query_schedule: &[],
        fold_pow_bits: &[],
        batch_pow_bits: 0,
    };
    let readings = [Reading::JohnsonFixed, Reading::JohnsonAtM(3)];
    // Per-query bits are worst at the smallest m, so m = 3 bounds the explicit-m reading.
    let rounds = whir::rounds(&base, 17)?;
    let mut queries = Vec::new();
    let mut fold_pows = Vec::new();
    for rd in &rounds {
        let rate = rd.log_l - rd.n;
        let per_query = readings
            .iter()
            .map(|r| r.per_query_bits(rate))
            .fold(f64::INFINITY, f64::min);
        let need = (PROVEN_TARGET - query_pow_bits as f64) / per_query;
        queries.push(need.ceil().max(1.0) as usize);
        let fold = readings
            .iter()
            .map(|r| {
                r.prox_gap_bits(rd.n, rate, 2)
                    .min(r.fold_sumcheck_bits(rd.n, rate))
            })
            .fold(f64::INFINITY, f64::min);
        fold_pows.push((PROVEN_TARGET - fold).ceil().max(0.0) as usize);
    }
    let leak = |v: Vec<usize>| -> &'static [usize] { Box::leak(v.into_boxed_slice()) };
    let (first, rest) = queries.split_first()?;
    let mut p = Profile {
        num_queries: *first,
        query_schedule: leak(rest.to_vec()),
        fold_pow_bits: leak(fold_pows),
        ..base
    };
    // Batch grinding: the weakest of β, γ_0 and every γ_i under both readings.
    let mut batch = 0usize;
    loop {
        p.batch_pow_bits = batch;
        let worst = [15usize, 17]
            .iter()
            .flat_map(|&log_n| {
                readings.iter().map(move |&r| {
                    whir_terms(p, log_n, r)
                        .into_iter()
                        .filter(|t| t.label.starts_with("beta") || t.label.starts_with("gamma"))
                        .map(|t| t.bits)
                        .fold(f64::INFINITY, f64::min)
                })
            })
            .fold(f64::INFINITY, f64::min);
        if worst >= PROVEN_TARGET {
            break;
        }
        batch += 1;
        if batch > 24 {
            return None;
        }
    }
    if p.fold_pow_bits.iter().any(|&b| b > 24) || p.query_pow_bits > 24 {
        return None;
    }
    // Every term, both sizes, both readings (the explicit-m reading at its best m).
    for log_n in [15usize, 17] {
        let (fixed, (_, _, at_m)) = whir_proven_bits(p, log_n);
        if fixed.1 < PROVEN_TARGET || at_m < PROVEN_TARGET {
            return None;
        }
    }
    Some(p)
}
