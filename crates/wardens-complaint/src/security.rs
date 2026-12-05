//! Soundness bits of a complaint under the complaint profile (the build's FRI profile with
//! `COMPLAINT_BATCH_POW_BITS`), from the ballot circuit's shared `circuit::security`.

use circuit::config::fri_parameters_with;

use crate::proof::{COMPLAINT_BATCH_POW_BITS, Statement};

/// Conjectured and proven list-decoding bits and their binding terms.
#[derive(Clone, Copy, Debug)]
pub struct Bits {
    pub conjectured: f64,
    pub proven: f64,
    pub conjectured_binding: &'static str,
    pub proven_binding: &'static str,
}

impl core::fmt::Display for Bits {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "conjectured {:.2} (binding {}), proven {:.2} (binding {})",
            self.conjectured, self.conjectured_binding, self.proven, self.proven_binding
        )
    }
}

pub fn bits(st: &Statement) -> Bits {
    bits_with(st, COMPLAINT_BATCH_POW_BITS)
}

/// `bits` with another batch PoW.
pub fn bits_with(st: &Statement, batch_pow_bits: usize) -> Bits {
    let fri = fri_parameters_with((), batch_pow_bits);
    let i = circuit::security::instance(&st.tables, &st.heights);
    let (conjectured, proven, conjectured_binding, proven_binding, _) =
        circuit::security::bounds(&fri.security_regime(), &fri.grinding_sites(), &i);
    Bits {
        conjectured,
        proven,
        conjectured_binding,
        proven_binding,
    }
}
