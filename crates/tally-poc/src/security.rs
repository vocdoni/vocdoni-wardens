//! Conjectured and proven soundness bits of a chunk's batch, computed with `p3-security` the way
//! the ballot circuit's `config.rs` test does (one FRI opening for all tables, every interaction
//! charged at the largest height).

use circuit::config::{Challenge, LOG_BLOWUP, NUM_QUERIES, NUM_RANDOM_CODEWORDS, fri_parameters};
use p3_air::BaseAir;
use p3_air::symbolic::AirLayout;
use p3_lookup::InteractionSymbolicBuilder;
use p3_security::fri::FriRegime;
use p3_security::logup::{self, LogUpAir};
use p3_security::stark::{conjectured_security_report, proven_security_report};
use p3_security::{GrindingSites, InstanceShape, StarkAirParams};

use crate::Val;
use crate::chunk::Statement;

/// Soundness of one chunk's batch under the build's FRI profile.
#[derive(Clone, Copy, Debug)]
pub struct Bits {
    pub conjectured: f64,
    pub proven: f64,
    pub conjectured_binding: &'static str,
    pub proven_binding: &'static str,
    /// Fewest batch PoW bits, then fewest queries, that reach 100 conjectured bits.
    pub fix_for_100: Option<(usize, usize)>,
}

impl core::fmt::Display for Bits {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "conjectured {:.2} (binding {}), proven {:.2} (binding {})",
            self.conjectured, self.conjectured_binding, self.proven, self.proven_binding,
        )?;
        match self.fix_for_100 {
            Some((b, q)) => write!(f, "; 100 bits at batch PoW {b}, {q} queries"),
            None => write!(f, "; 100 bits out of reach"),
        }
    }
}

pub fn bits(st: &Statement) -> Bits {
    let hiding = p3_uni_stark::OpeningShape::hiding(NUM_RANDOM_CODEWORDS);
    let (mut constraints, mut batched, mut interactions, mut width, mut log_height) =
        (0, 0, 0, 0, 0);
    for (air, &height) in st.tables.iter().zip(&st.heights) {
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
    let air = StarkAirParams {
        num_constraints: constraints,
        max_constraint_degree: 4,
        num_quotient_chunks: 8,
        max_combo: 2,
    };
    // ZK doubles the trace domain.
    let shape = InstanceShape {
        log_trace_length: log_height + 1,
        modulus_bits: 128,
        collision_resistance: 128,
        num_batched_functions: batched,
    };
    let lu = LogUpAir {
        num_interactions: interactions,
        max_message_width: width,
    };
    let fri = fri_parameters(());
    let (regime, grinding) = (fri.security_regime(), fri.grinding_sites());
    let term = logup::security_term(&lu, &shape, &grinding);
    let conj = conjectured_security_report(&regime, &air, &shape, term.as_slice(), &grinding);
    let prov = proven_security_report(&regime, &air, &shape, term.as_slice(), &grinding);
    let ldr = prov.ldr.as_ref();
    let fix_for_100 = (grinding.batch_combination..=24).find_map(|b| {
        let g = GrindingSites {
            batch_combination: b,
            ..grinding
        };
        let t = logup::security_term(&lu, &shape, &g);
        (NUM_QUERIES..=4 * NUM_QUERIES).find_map(|q| {
            let r = FriRegime {
                num_queries: q,
                ..regime
            };
            let c = conjectured_security_report(&r, &air, &shape, t.as_slice(), &g);
            (c.security_bits() >= 100.0).then_some((b, q))
        })
    });
    Bits {
        conjectured: conj.security_bits(),
        proven: ldr.map_or(0.0, |r| r.security_bits()),
        conjectured_binding: conj.binding().label,
        proven_binding: ldr.map_or("none", |r| r.binding().label),
        fix_for_100,
    }
}
