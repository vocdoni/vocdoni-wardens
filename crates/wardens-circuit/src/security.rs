//! Soundness bits of a batch with `p3-security`, charged conservatively: one FRI opening batches
//! all tables, their constraints are summed (LogUp adds three per interaction) and every
//! interaction is charged at the largest height. Shared by the ballot proof and the tally PoC.

use p3_air::symbolic::AirLayout;
use p3_air::{Air, BaseAir};
use p3_lookup::InteractionSymbolicBuilder;
use p3_security::fri::FriRegime;
use p3_security::logup::{self, LogUpAir};
use p3_security::stark::{conjectured_security_report, proven_security_report};
use p3_security::{GrindingSites, InstanceShape, StarkAirParams};

use crate::config::{Challenge, LOG_BLOWUP, NUM_RANDOM_CODEWORDS, Profile, Val};

/// The statement's side of the bound.
pub struct Instance {
    pub air: StarkAirParams,
    pub shape: InstanceShape,
    pub logup: LogUpAir,
}

pub fn instance<A>(airs: &[A], heights: &[usize]) -> Instance
where
    A: Air<InteractionSymbolicBuilder<Val, Challenge>>,
{
    let hiding = p3_uni_stark::OpeningShape::hiding(NUM_RANDOM_CODEWORDS);
    let (mut constraints, mut batched, mut interactions, mut width, mut log_height) =
        (0, 0, 0, 0, 0);
    for (air, &height) in airs.iter().zip(heights) {
        let layout = AirLayout::from_air::<Val>(air);
        let b = InteractionSymbolicBuilder::<Val, Challenge>::from_air(air, layout);
        let globals = b.global_interactions();
        constraints += b.base_constraints().len() + 3 * globals.len();
        batched += p3_batch_stark::num_batched_openings(
            BaseAir::<Val>::width(air),
            !BaseAir::<Val>::main_next_row_columns(air).is_empty(),
            BaseAir::<Val>::preprocessed_width(air),
            !BaseAir::<Val>::preprocessed_next_row_columns(air).is_empty(),
            1 << LOG_BLOWUP,
            globals.len(),
            2,
            hiding,
        );
        interactions += globals.len();
        width = globals
            .iter()
            .map(|i| i.fields.len())
            .fold(width, usize::max);
        log_height = log_height.max(height.trailing_zeros() as usize);
    }
    Instance {
        air: StarkAirParams {
            num_constraints: constraints,
            max_constraint_degree: 4,
            num_quotient_chunks: 8,
            max_combo: 2,
        },
        // ZK doubles the trace domain.
        shape: InstanceShape {
            log_trace_length: log_height + 1,
            modulus_bits: 128,
            collision_resistance: 128,
            num_batched_functions: batched,
        },
        logup: LogUpAir {
            num_interactions: interactions,
            max_message_width: width,
        },
    }
}

/// Conjectured bits, proven list-decoding bits, both binding labels and the LogUp term's bits.
pub fn bounds(
    regime: &FriRegime,
    grinding: &GrindingSites,
    i: &Instance,
) -> (f64, f64, &'static str, &'static str, f64) {
    let logup = logup::security_term(&i.logup, &i.shape, grinding);
    let conj = conjectured_security_report(regime, &i.air, &i.shape, logup.as_slice(), grinding);
    let prov = proven_security_report(regime, &i.air, &i.shape, logup.as_slice(), grinding);
    let ldr = prov.ldr.as_ref();
    (
        conj.security_bits(),
        ldr.map_or(0.0, |r| r.security_bits()),
        conj.binding().label,
        ldr.map_or("none", |r| r.binding().label),
        logup.map_or(f64::INFINITY, |t| t.bits.bits()),
    )
}

/// The grinding sites `p3-security` credits for `profile`; the FRI regime carries the rest.
pub fn sites(profile: &Profile) -> GrindingSites {
    GrindingSites {
        batch_combination: profile.batch_pow,
        lookup_challenge: profile.lookup_pow,
        out_of_domain: profile.ood_pow,
    }
}

/// `bounds` under `profile`.
pub fn bounds_with(profile: &Profile, i: &Instance) -> (f64, f64, &'static str, &'static str, f64) {
    bounds(&profile.fri(()).security_regime(), &sites(profile), i)
}

/// Every conjectured term under `profile`, `(label, bits)`, the LogUp term and the collision cap
/// included.
pub fn conjectured_terms(profile: &Profile, i: &Instance) -> Vec<(&'static str, f64)> {
    let grinding = sites(profile);
    let logup = logup::security_term(&i.logup, &i.shape, &grinding);
    let regime = profile.fri(()).security_regime();
    let conj = conjectured_security_report(&regime, &i.air, &i.shape, logup.as_slice(), &grinding);
    conj.terms()
        .iter()
        .map(|t| (t.label, t.bits.bits()))
        .collect()
}

/// The union bound of error terms given in bits: `−log2` of the sum of every `2^−bits_t`.
pub fn union_bits(bits: impl IntoIterator<Item = f64>) -> f64 {
    let bits: Vec<f64> = bits.into_iter().collect();
    let lo = bits.iter().copied().fold(f64::INFINITY, f64::min);
    if lo.is_infinite() {
        return f64::INFINITY;
    }
    // Scaled by the smallest term, so no 2^-b underflows.
    lo - bits.iter().map(|b| (lo - b).exp2()).sum::<f64>().log2()
}

/// `union_bits` of `n` copies of an error of `bits`.
pub fn times(n: usize, bits: f64) -> f64 {
    if n == 0 {
        f64::INFINITY
    } else {
        bits - (n as f64).log2()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BATCH_POW_BITS, fri_parameters};

    #[test]
    fn union_of_terms() {
        assert!((union_bits([100.0, 100.0]) - 99.0).abs() < 1e-9);
        assert!((union_bits([100.0, 200.0]) - 100.0).abs() < 1e-9);
        assert_eq!(union_bits([]), f64::INFINITY);
        assert!((times(512, 110.0) - 101.0).abs() < 1e-9);
        assert_eq!(times(0, 1.0), f64::INFINITY);
        let p = Profile::BALLOT;
        assert_eq!(
            format!("{:?}", p.fri(())),
            format!("{:?}", fri_parameters(()))
        );
        assert_eq!(sites(&p), fri_parameters(()).grinding_sites());
        assert_eq!(p.batch_pow, BATCH_POW_BITS);
    }
}
