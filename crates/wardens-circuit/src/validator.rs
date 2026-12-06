//! `StarkValidator`: the hub's `BallotValidator` (spec F4). One instance serves every election
//! of the hub; the operator registers each election's policy before the election is created
//! and again after a restart. An unregistered election fails closed.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, RwLock};

use ballot::mode::filler_ballot;
use ballot::packing::Packing;
use ballot::params::StarkElectionParams;
use wardens_protocol::ElectionId;
use wardens_protocol::package::Package;
use wardens_protocol::params::ElectionParams;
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
    /// again is a no-op; another policy for a registered election is refused, and so is a mode
    /// without a valid ballot, whose epochs could never get their dummy ballots.
    pub fn register(&self, policy: StarkElectionParams) -> Result<(), CircuitError> {
        let eid = policy.wardens.election_id;
        if let Some(c) = self.get(&eid) {
            return same(&c, &policy);
        }
        if filler_ballot(&policy.mode, policy.max_weight, policy.max_weight).is_none() {
            return Err(CircuitError::NoValidBallot);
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

impl BallotValidator for StarkValidator {
    /// Never panics and never logs proof or package bytes.
    fn check(
        &self,
        params: &ElectionParams,
        package: &Package,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        let c = self
            .get(&params.election_id)
            .ok_or_else(|| invalid("election not registered"))?;
        let policy = c.params();
        if *params != policy.wardens {
            return Err(invalid("election params differ from the registered policy"));
        }
        let packing = policy.packing();
        let lane_max = packing.lane_max(Packing::slot_max(&policy.mode, policy.max_weight));
        if params.num_fields != packing.lanes || params.max_value != lane_max {
            return Err(invalid("election params do not match the policy packing"));
        }
        let proof = proof.ok_or_else(|| invalid("missing validity proof"))?;
        match catch_unwind(AssertUnwindSafe(|| c.verify(package, proof))) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(ValidityError::Invalid(e.to_string())),
            Err(_) => Err(invalid("verifier panicked")),
        }
    }
}
