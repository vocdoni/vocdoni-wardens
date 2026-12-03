//! Result computation (D7.6): interpolate from the theta lowest indices, cross-check the rest.
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::FailReason;
use wardens_protocol::tally::{ElectionResult, PartialResult, tally_partials};

/// `tally_partials` over the stored (verified, same tally inputs) partials. Any failure is
/// `Inconsistent`: no tally is published and no index is named (D7.6).
pub fn compute_result(
    params: &ElectionParams,
    partials: &[PartialResult],
) -> Result<ElectionResult, FailReason> {
    let outcome = tally_partials(params, partials).map_err(|_| FailReason::Inconsistent)?;
    Ok(ElectionResult {
        election_id: params.election_id,
        tally: outcome.tally,
        consistency: outcome.consistency,
    })
}
