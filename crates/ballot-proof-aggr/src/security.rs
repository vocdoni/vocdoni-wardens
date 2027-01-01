//! Proven bits for the aggregate STARK at its chunk geometry (spec "Chunking and the aggregate
//! proof"). The instantiation of `wardens_circuit::security` at the aggregate's trace shapes is
//! not yet measured; `bits_of` returns a placeholder until the chunk STARK's shapes exist.

use wardens_circuit::config::FriProfile;

/// Placeholder report for the chunk STARK's proven bits. Not yet measured; the final reader
/// returns a typed report with the DKT26 and BCHKS25 reads at `log_trace_length`.
pub fn bits_of(_profile: &FriProfile, _chunk_log2: usize, _shape: &[usize]) -> f64 {
    0.0
}

#[cfg(test)]
mod tests {
    use wardens_circuit::config::P64X4Q29;

    use super::*;

    #[test]
    fn placeholder_returns_zero() {
        assert_eq!(bits_of(&P64X4Q29, 7, &[]), 0.0);
    }
}
