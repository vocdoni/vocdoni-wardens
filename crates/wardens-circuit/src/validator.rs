//! `StarkValidator`: the hub's `BallotValidator`. One instance serves every election
//! of the hub; the operator registers each election's policy before the election is created
//! and again after a restart. An unregistered election fails closed.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, RwLock};

use wardens_ballot::packing::Packing;
use wardens_ballot::params::StarkElectionParams;
use wardens_protocol::ElectionId;
use wardens_protocol::package::Package;
use wardens_protocol::params::{CensusEntry, ElectionParams};
use wardens_protocol::validator::{BallotValidator, ValidityError};

use crate::circuit::ElectionCircuit;
use crate::statement::CircuitError;

#[derive(Default)]
pub struct StarkValidator {
    elections: RwLock<HashMap<ElectionId, Arc<ElectionCircuit>>>,
}

impl StarkValidator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates `policy` and builds its circuit and setup once. Registering the same policy
    /// again is a no-op; another policy for a registered election is refused.
    pub fn register(&self, policy: StarkElectionParams) -> Result<(), CircuitError> {
        let eid = policy.wardens.election_id;
        if let Some(c) = self.get(&eid) {
            return same(&c, &policy);
        }
        let circuit = Arc::new(ElectionCircuit::new(policy)?);
        let mut map = self.elections.write().unwrap_or_else(|p| p.into_inner());
        match map.get(&eid) {
            Some(c) => same(c, circuit.params()),
            None => {
                map.insert(eid, circuit);
                Ok(())
            }
        }
    }

    /// The registered circuit of `eid`.
    pub fn get(&self, eid: &ElectionId) -> Option<Arc<ElectionCircuit>> {
        let map = self.elections.read().unwrap_or_else(|p| p.into_inner());
        map.get(eid).cloned()
    }
}

fn same(c: &ElectionCircuit, policy: &StarkElectionParams) -> Result<(), CircuitError> {
    (c.params() == policy)
        .then_some(())
        .ok_or(CircuitError::Conflict)
}

fn invalid(why: &str) -> ValidityError {
    ValidityError::Invalid(why.into())
}

/// `params` are the registered policy's: its `ballot_rules`, its wardens params and its packing.
fn matches_policy(
    policy: &StarkElectionParams,
    params: &ElectionParams,
) -> Result<(), ValidityError> {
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

impl BallotValidator for StarkValidator {
    /// Never panics and never logs proof or package bytes. Refuses params whose `ballot_rules`
    /// are not the registered policy's; an eligibility `weight` outside `[1, max_weight]` is
    /// refused before any proof is read.
    fn check(
        &self,
        params: &ElectionParams,
        package: &Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        let c = self
            .get(&params.election_id)
            .ok_or_else(|| invalid("election not registered"))?;
        let policy = c.params();
        matches_policy(policy, params)?;
        if weight == 0 || weight > policy.max_weight {
            return Err(invalid("weight outside [1, max_weight]"));
        }
        let proof = proof.ok_or_else(|| invalid("missing validity proof"))?;
        match catch_unwind(AssertUnwindSafe(|| c.verify(package, weight, proof))) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(ValidityError::Invalid(e.to_string())),
            Err(_) => Err(invalid("verifier panicked")),
        }
    }

    /// Only a verified election whose policy is registered and whose params are that policy's,
    /// so the hub creates and a warden keys no election it would refuse ballots of.
    fn serves(&self, params: &ElectionParams) -> Result<(), ValidityError> {
        let c = self
            .get(&params.election_id)
            .ok_or_else(|| invalid("election not registered"))?;
        if !params.verified() {
            return Err(invalid("election not verified"));
        }
        matches_policy(c.params(), params)
    }

    /// The registered policy's `max_weight`, if its params are the election's.
    fn max_weight(&self, params: &ElectionParams) -> Option<u64> {
        let c = self.get(&params.election_id)?;
        matches_policy(c.params(), params).ok()?;
        Some(c.params().max_weight)
    }

    /// The policy's census check ([`StarkElectionParams::check_census`]): no weight above
    /// `max_weight`, and none below the cost of the cheapest ballot, which could cast none.
    fn check_census(
        &self,
        params: &ElectionParams,
        census: &[CensusEntry],
    ) -> Result<(), ValidityError> {
        if params.csp_key().is_some() {
            return Ok(());
        }
        let c = self
            .get(&params.election_id)
            .ok_or_else(|| invalid("election not registered"))?;
        matches_policy(c.params(), params)?;
        c.params()
            .check_census(census)
            .map_err(|e| ValidityError::Invalid(format!("census: {e}")))
    }
}
