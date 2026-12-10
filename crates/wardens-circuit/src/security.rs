//! Soundness bits of a batch with `p3-security`, charged conservatively: one FRI opening batches
//! all tables, their constraints are summed (LogUp adds three per interaction) and every
//! interaction is charged at the largest height. Shared by the ballot and complaint proofs.

use p3_air::symbolic::AirLayout;
use p3_air::{Air, BaseAir};
use p3_batch_stark::symbolic::get_max_constraint_degree;
use p3_lookup::{InteractionSymbolicBuilder, LogUpGadget, Lookups};
use p3_security::fri::FriRegime;
use p3_security::logup::{self, LogUpAir};
use p3_security::stark::{conjectured_security_report, proven_security_report};
use p3_security::{GrindingSites, InstanceShape, StarkAirParams};

use crate::config::{Challenge, LOG_BLOWUP, NUM_RANDOM_CODEWORDS, Val};

/// The statement's side of the bound.
pub struct Instance {
    pub air: StarkAirParams,
    pub shape: InstanceShape,
    pub logup: LogUpAir,
}

/// The statement at P16's blowup (`config::LOG_BLOWUP`).
pub fn instance<A>(airs: &[A], heights: &[usize]) -> Instance
where
    A: Air<InteractionSymbolicBuilder<Val, Challenge>>,
{
    instance_at(airs, heights, LOG_BLOWUP)
}

/// [`instance`] at another FRI blowup, which changes the count of batched openings.
pub fn instance_at<A>(airs: &[A], heights: &[usize], log_blowup: usize) -> Instance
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
            1 << log_blowup,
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

/// Largest constraint degree, lookup constraints included, and largest committed quotient chunk
/// count over the tables, measured with the lookups their setup packed (`CommonData::lookups`).
pub fn quotient_shape<A>(airs: &[A], heights: &[usize], lookups: &[Lookups<Val>]) -> (usize, usize)
where
    A: Air<InteractionSymbolicBuilder<Val, Challenge>>,
{
    // The hiding PCS pads the degree by one and doubles the chunks.
    let zk = 1;
    let gadget = LogUpGadget::new();
    (airs.iter().zip(heights).zip(lookups))
        .map(|((air, &h), lk)| {
            let layout = AirLayout::from_air::<Val>(air);
            let d = get_max_constraint_degree::<Val, Challenge, _, _>(air, layout, h, lk, &gadget)
                .max(BaseAir::<Val>::max_constraint_degree(air).unwrap_or(0));
            (d, ((d + zk).max(2) - 1).next_power_of_two() << zk)
        })
        .fold((0, 0), |(a, b), (d, c)| (a.max(d), b.max(c)))
}

/// [`instance`] with the degree and quotient chunks of [`quotient_shape`] instead of the assumed
/// 4 and 8.
pub fn measured_instance<A>(airs: &[A], heights: &[usize], lookups: &[Lookups<Val>]) -> Instance
where
    A: Air<InteractionSymbolicBuilder<Val, Challenge>>,
{
    measured_instance_at(airs, heights, lookups, LOG_BLOWUP)
}

/// [`measured_instance`] at another FRI blowup.
pub fn measured_instance_at<A>(
    airs: &[A],
    heights: &[usize],
    lookups: &[Lookups<Val>],
    log_blowup: usize,
) -> Instance
where
    A: Air<InteractionSymbolicBuilder<Val, Challenge>>,
{
    let mut i = instance_at(airs, heights, log_blowup);
    let (degree, chunks) = quotient_shape(airs, heights, lookups);
    i.air.max_constraint_degree = degree;
    i.air.num_quotient_chunks = chunks;
    i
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
