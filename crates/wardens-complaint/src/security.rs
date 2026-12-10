//! Soundness bits of a complaint under the complaint profile (the P16 FRI profile with
//! `COMPLAINT_BATCH_POW_BITS` and `COMPLAINT_NUM_QUERIES`), from the ballot circuit's shared
//! `wardens_circuit::security`, with the constraint degree and quotient chunks measured on the
//! lookups the setup packed.

use p3_lookup::Lookups;
use wardens_circuit::config::fri_parameters_for;

use crate::Val;
use crate::proof::{COMPLAINT_BATCH_POW_BITS, COMPLAINT_NUM_QUERIES, ComplaintError, Statement};

/// Conjectured bits a complaint proof must keep.
pub const MIN_CONJECTURED_BITS: f64 = 100.0;
/// Proven list-decoding bits a complaint proof must keep.
pub const MIN_PROVEN_BITS: f64 = 100.0;

/// Conjectured and proven list-decoding bits, their binding terms, the LogUp term and the
/// measured degree and quotient chunk count.
#[derive(Clone, Copy, Debug)]
pub struct Bits {
    pub conjectured: f64,
    pub proven: f64,
    pub conjectured_binding: &'static str,
    pub proven_binding: &'static str,
    pub logup: f64,
    pub degree: usize,
    pub quotient_chunks: usize,
}

impl Bits {
    /// Both floors, on finite figures.
    pub fn meets_thresholds(&self) -> bool {
        self.conjectured.is_finite()
            && self.proven.is_finite()
            && self.conjectured >= MIN_CONJECTURED_BITS
            && self.proven >= MIN_PROVEN_BITS
    }
}

impl core::fmt::Display for Bits {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "conjectured {:.2} (binding {}), proven {:.2} (binding {}), logup {:.2}, degree {}, \
             {} quotient chunks",
            self.conjectured,
            self.conjectured_binding,
            self.proven,
            self.proven_binding,
            self.logup,
            self.degree,
            self.quotient_chunks
        )
    }
}

/// The deployed profile's bits, from the statement's own setup.
pub fn bits(st: &Statement) -> Result<Bits, ComplaintError> {
    let pd = st.setup()?;
    Ok(bits_with(
        st,
        &pd.common.lookups,
        COMPLAINT_BATCH_POW_BITS,
        COMPLAINT_NUM_QUERIES,
    ))
}

/// `bits` with another batch PoW or query count, on the lookups of `st`'s setup.
pub fn bits_with(
    st: &Statement,
    lookups: &[Lookups<Val>],
    batch_pow_bits: usize,
    num_queries: usize,
) -> Bits {
    let fri = fri_parameters_for((), batch_pow_bits, num_queries);
    let i = wardens_circuit::security::measured_instance(&st.tables, &st.heights, lookups);
    let (conjectured, proven, conjectured_binding, proven_binding, logup) =
        wardens_circuit::security::bounds(&fri.security_regime(), &fri.grinding_sites(), &i);
    Bits {
        conjectured,
        proven,
        conjectured_binding,
        proven_binding,
        logup,
        degree: i.air.max_constraint_degree,
        quotient_chunks: i.air.num_quotient_chunks,
    }
}
