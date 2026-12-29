//! Soundness bits of a complaint under a complaint profile, from the ballot circuit's shared
//! `wardens_circuit::security`, with the constraint degree and quotient chunks measured on the
//! lookups the setup packed, and the proven bound under each of its three accountings.

use p3_lookup::Lookups;
use wardens_circuit::config::fri_parameters_of;
use wardens_circuit::security::{Mca, Proven, bounds, measured_instance_at, proven};

use crate::Val;
use crate::proof::{ComplaintError, ComplaintProfile, Statement};

/// Conjectured bits a complaint proof must keep.
pub const MIN_CONJECTURED_BITS: f64 = 100.0;
/// Proven list-decoding bits (weakest round) a complaint proof must keep under each accounting.
pub const MIN_PROVEN_BITS: f64 = 100.0;
/// The accountings, in `Mca` order: DKT26 and BCHKS25 at its proof's and at its printed `m`.
pub const MCAS: [Mca; 3] = [Mca::Dkt26, Mca::Bchks25, Mca::Bchks25Literal];

/// Conjectured bits, the proven bounds under [`MCAS`] (weakest round and union bound), their
/// binding terms, the LogUp term and the measured degree and quotient chunk count.
#[derive(Clone, Copy, Debug)]
pub struct Bits {
    pub conjectured: f64,
    pub conjectured_binding: &'static str,
    pub proven: [Proven; 3],
    pub logup: f64,
    pub degree: usize,
    pub quotient_chunks: usize,
}

impl Bits {
    /// Both floors, on finite figures, the proven one under every accounting.
    pub fn meets_thresholds(&self) -> bool {
        self.conjectured.is_finite()
            && self.conjectured >= MIN_CONJECTURED_BITS
            && (self.proven.iter()).all(|p| p.weakest.is_finite() && p.weakest >= MIN_PROVEN_BITS)
    }
}

impl core::fmt::Display for Bits {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "conjectured {:.2} (binding {}), proven",
            self.conjectured, self.conjectured_binding
        )?;
        for (mca, p) in MCAS.iter().zip(&self.proven) {
            write!(
                f,
                " {mca:?} {:.2} (m {}, {}; summed {:.2}),",
                p.weakest, p.m, p.binding, p.summed
            )?;
        }
        write!(
            f,
            " logup {:.2}, degree {}, {} quotient chunks",
            self.logup, self.degree, self.quotient_chunks
        )
    }
}

/// The bits of `st`'s own profile, from its setup.
pub fn bits(st: &Statement) -> Result<Bits, ComplaintError> {
    let pd = st.setup()?;
    Ok(bits_with(st, &pd.common.lookups, &st.profile))
}

/// `bits` under another profile, on the lookups of `st`'s setup (they do not depend on FRI).
pub fn bits_with(st: &Statement, lookups: &[Lookups<Val>], profile: &ComplaintProfile) -> Bits {
    let fri = fri_parameters_of(profile.fri, (), profile.batch_pow_bits);
    let (regime, grinding) = (fri.security_regime(), fri.grinding_sites());
    let lb = profile.fri.log_blowup;
    let i = measured_instance_at(&st.tables, &st.heights, lookups, lb);
    let (conjectured, _, conjectured_binding, _, logup) = bounds(&regime, &grinding, &i);
    let proven = MCAS.map(|mca| proven(&regime, &grinding, &i, mca));
    Bits {
        conjectured,
        conjectured_binding,
        proven,
        logup,
        degree: i.air.max_constraint_degree,
        quotient_chunks: i.air.num_quotient_chunks,
    }
}
