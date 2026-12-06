//! Tally relation v2 (README §Relation v2): warden `i` proves
//! `S_i = Σ_{k counted} (f~_{k,i} − pad_i(k))·s_{k,i} + Σ_d z_{d,i}` lane by lane, with `Kf_i`
//! bound to the public tag `hf_i`, in chunks chained by salted hidden running sums.

pub mod air;
pub mod chunk;
pub mod native;

pub use chunk::{TALLY_PROOF_VERSION, TallyParams, TallyProver, TallyVerifier};
pub use native::{LogEntry, TallyPublic, TallySecrets, ZeroEntry};

#[cfg(test)]
mod tests;
