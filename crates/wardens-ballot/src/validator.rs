//! Policy registration of a ballot validator (SPEC.md "Ballot policy"). The hub registers an
//! election's policy before it creates the election and every warden before it keys it; the
//! protocol crate cannot name [`StarkElectionParams`], so this half of the trait lives here.
use wardens_protocol::ElectionId;
use wardens_protocol::params::ElectionParams;
use wardens_protocol::validator::{BallotValidator, ValidityError};

use crate::packing::Packing;
use crate::params::{PolicyError, StarkElectionParams};

/// A [`BallotValidator`] that learns each election's policy at run time.
pub trait PolicyValidator: BallotValidator {
    /// Registers `policy` for its election. Registering an equal policy again is a no-op;
    /// another policy for a registered election is refused.
    fn register(&self, policy: &StarkElectionParams) -> Result<(), ValidityError>;

    /// Forgets the election's policy: its ballots are refused from then on.
    fn unregister(&self, election_id: &ElectionId);
}

fn invalid(why: &str) -> ValidityError {
    ValidityError::Invalid(why.into())
}

/// `params` are the registered policy's: a suite in `suites`, its `ballot_rules`, its wardens
/// params and its packing.
pub fn matches_policy(
    policy: &StarkElectionParams,
    params: &ElectionParams,
    suites: &[[u8; 2]],
) -> Result<(), ValidityError> {
    if !suites.contains(&policy.suite()) {
        return Err(invalid("the election's proof suite is not accepted here"));
    }
    if params.ballot_rules != policy.rules_digest() {
        return Err(invalid(
            "election ballot_rules are not the registered policy's rules",
        ));
    }
    if *params != policy.wardens {
        return Err(invalid("election params differ from the registered policy"));
    }
    let packing = policy.packing();
    let lane_max = packing.lane_max(Packing::slot_max(&policy.mode, policy.max_weight));
    if params.num_fields != packing.lanes || params.max_value != lane_max {
        return Err(invalid("election params do not match the policy packing"));
    }
    Ok(())
}

/// Strict decode of an election's policy bytes, bound to its organizer-signed `params`: the hub
/// at creation and a warden at the key ceremony accept only the one policy whose `ballot_rules`
/// and wardens params are the signed ones.
pub fn policy_of(
    params: &ElectionParams,
    bytes: &[u8],
) -> Result<StarkElectionParams, PolicyError> {
    let policy = StarkElectionParams::decode(bytes)?;
    if policy.wardens != *params {
        return Err(PolicyError::SignedParams);
    }
    Ok(policy)
}

/// The legacy suite named by a stored election's canonical `params` and policy; `None` for the
/// current suite or bytes this build cannot read. A live election of a legacy suite must not
/// resume: its complaints would be proved under the current profile (SPEC.md §13.2).
pub fn legacy_suite(params: &[u8], policy: &[u8]) -> Option<[u8; 2]> {
    let params = ElectionParams::decode_canonical(params).ok()?;
    let suite = policy_of(&params, policy).ok()?.suite();
    (suite != crate::params::PROOF_SUITE).then_some(suite)
}
