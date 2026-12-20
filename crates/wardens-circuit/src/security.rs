//! Soundness bits of a batch with `p3-security`, charged conservatively: one FRI opening batches
//! all tables, their constraints are summed (LogUp adds three per interaction) and every
//! interaction is charged at the largest height. Shared by the ballot and complaint proofs.

use p3_air::symbolic::AirLayout;
use p3_air::{Air, BaseAir};
use p3_batch_stark::symbolic::get_max_constraint_degree;
use p3_lookup::{InteractionSymbolicBuilder, LogUpGadget, Lookups};
use p3_security::fri::{FriRegime, ldr_candidates, query_phase_error};
use p3_security::grinding::boost;
use p3_security::logup::{self, LogUpAir};
use p3_security::stark::{conjectured_security_report, proven_security_report};
use p3_security::{GrindingSites, InstanceShape, SecurityAssumption, StarkAirParams, air, deep};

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

/// The correlated-agreement theorem that counts the exceptional folding and batching challenges
/// in the proven list-decoding accounting (`m` the proximity parameter, `t = m + 1/2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mca {
    /// DKT26 (ePrint 2026/2056) Theorem 5.12 with Appendix B.1-B.2, the count `p3-security`
    /// charges: `C = 8 n t^3 / (3 rho)`.
    Dkt26,
    /// BCHKS25 (ePrint 2025/2055) Theorems 4.2 and 4.6 (curves of degree M, M times this):
    /// `a = (2 t^5 + 3 t gamma rho) n / (3 rho^1.5) + t / sqrt(rho)`, at the `m` of its proof.
    Bchks25,
    /// [`Mca::Bchks25`] at the theorems' printed `m = ceil(sqrt(rho) / eta)`, twice the `m` its
    /// proof (Section 3.2, the D_X bound) and Theorem 1.5 need.
    Bchks25Literal,
}

/// One proven accounting of a statement: the weakest round (the figure SPEC calls proven) and
/// the union bound over every round, each at its best `m` (the one the MCA count is taken at).
#[derive(Clone, Copy, Debug)]
pub struct Proven {
    pub m: usize,
    pub weakest: f64,
    pub binding: &'static str,
    pub summed: f64,
}

/// `log2` of the exceptional challenges per degree of the line or curve at proximity parameter
/// `m` and distance `gamma`, for polynomials of degree below `2^log_degree` on `n` points.
fn exceptional_log2(mca: Mca, log_degree: usize, log_blowup: usize, m: usize, gamma: f64) -> f64 {
    if log_degree == 0 {
        return f64::INFINITY;
    }
    if mca == Mca::Dkt26 {
        return 128.0
            - SecurityAssumption::prox_gaps_error_jb_at_m(log_degree, log_blowup, 128, 2, m);
    }
    let n = ((log_degree + log_blowup) as f64).exp2();
    // The paper's rho is k/n for degree <= k, below the nominal rate the agreement uses.
    let rho = ((log_degree as f64).exp2() - 1.0) / n;
    let t = m as f64 + 0.5;
    let a = (2.0 * t.powi(5) + 3.0 * t * gamma * rho) / (3.0 * rho.powf(1.5)) * n + t / rho.sqrt();
    a.log2()
}

/// The proven list-decoding bound under `mca`, with the terms and grinding of
/// [`proven_security_report`]. The union bound charges every folding round at the largest
/// arity on the full LDE domain, as the weakest-round figure does for its one round.
pub fn proven(regime: &FriRegime, grinding: &GrindingSites, i: &Instance, mca: Mca) -> Proven {
    let (air_p, shape, lb) = (&i.air, &i.shape, regime.log_blowup);
    let q = shape.modulus_bits as f64;
    let sqrt_rho = (-(lb as f64) / 2.0).exp2();
    let logup = logup::security_term(&i.logup, shape, grinding).map(|t| t.bits.bits());
    let arity = (1usize << regime.max_log_arity) as f64;
    let rounds = (shape
        .log_trace_length
        .saturating_sub(regime.log_final_poly_len))
    .div_ceil(regime.max_log_arity.max(1)) as f64;
    // Agreement `alpha = (1 + 1/(2h)) sqrt(rho)` and list size `(h + 1/2) / sqrt(rho)`; the
    // MCA count is taken at `m = h`, or at `2h` for the literal statements (eta = sqrt(rho)/2h).
    let at = |h: f64, m: usize| {
        let alpha = (1.0 + 0.5 / h) * sqrt_rho;
        let list = (h + 0.5) / sqrt_rho;
        let c = exceptional_log2(mca, shape.log_trace_length, lb, m, 1.0 - alpha);
        let commit = q - c - (arity - 1.0).log2() + regime.commit_pow_bits as f64;
        let batch = (shape.num_batched_functions >= 2).then(|| {
            q - c - (shape.num_batched_functions as f64 - 1.0).log2()
                + grinding.batch_combination as f64
        });
        let deep = boost(
            deep::deep_ali_error(air_p, shape, list),
            grinding.out_of_domain,
        );
        let terms = [
            (
                "ALI",
                Some(
                    air::composition_error(air_p.num_constraints, list, shape.modulus_bits).bits(),
                ),
            ),
            ("DEEP", Some(deep.bits())),
            (
                "FRI query",
                Some(query_phase_error(alpha, regime.num_queries, regime.query_pow_bits).bits()),
            ),
            ("FRI commit", Some(commit.max(0.0))),
            ("batch", batch.map(|b| b.max(0.0))),
            ("LogUp", logup),
            ("collision", Some(shape.collision_resistance as f64)),
        ];
        let (binding, weakest) = (terms.iter()).filter_map(|&(l, b)| Some((l, b?))).fold(
            ("none", f64::INFINITY),
            |w, t| if t.1 < w.1 { t } else { w },
        );
        let error: f64 = (terms.iter())
            .filter_map(|&(l, b)| {
                Some((if l == "FRI commit" { rounds } else { 1.0 }) * (-b?).exp2())
            })
            .sum();
        (m, weakest, binding, -error.log2())
    };
    let ms: Vec<usize> = (ldr_candidates(regime, air_p, shape).into_iter())
        .map(|(m, _)| m)
        .collect();
    let all: Vec<_> = match (mca, ms.last()) {
        (Mca::Bchks25Literal, Some(&top)) => (3..=2 * top).map(|m| at(m as f64 / 2.0, m)).collect(),
        _ => ms.iter().map(|&m| at(m as f64, m)).collect(),
    };
    let best = all.iter().copied().max_by(|a, b| a.1.total_cmp(&b.1));
    let summed = all.iter().map(|a| a.3).fold(0.0, f64::max);
    best.map_or(
        Proven {
            m: 0,
            weakest: 0.0,
            binding: "none",
            summed: 0.0,
        },
        |(m, weakest, binding, _)| Proven {
            m,
            weakest,
            binding,
            summed,
        },
    )
}
