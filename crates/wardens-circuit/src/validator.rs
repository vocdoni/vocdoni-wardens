//! `StarkValidator`: the daemons' `PolicyValidator`. One instance serves every election of a hub
//! or warden, which registers each election's policy before creating or keying it and again
//! after a restart. An unregistered election fails closed. `new` takes the current proof suite
//! only; `auditing`, for verifiers of finished elections, also the legacy ones.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, RwLock};

use wardens_ballot::params::{LEGACY_PROOF_SUITES, PROOF_SUITE, StarkElectionParams};
use wardens_ballot::validator::{PolicyValidator, matches_policy};
use wardens_protocol::ElectionId;
use wardens_protocol::package::Package;
use wardens_protocol::params::{CensusEntry, ElectionParams};
use wardens_protocol::validator::{BallotValidator, ValidityError};

use crate::circuit::ElectionCircuit;
use crate::statement::CircuitError;

const CURRENT: &[[u8; 2]] = &[PROOF_SUITE];
const AUDITING: &[[u8; 2]] = &[
    PROOF_SUITE,
    LEGACY_PROOF_SUITES[0],
    LEGACY_PROOF_SUITES[1],
    LEGACY_PROOF_SUITES[2],
    LEGACY_PROOF_SUITES[3],
];
const _: () = assert!(
    LEGACY_PROOF_SUITES.len() == 4,
    "AUDITING lists every legacy suite"
);

pub struct StarkValidator {
    elections: RwLock<HashMap<ElectionId, Arc<ElectionCircuit>>>,
    suites: &'static [[u8; 2]],
}

impl Default for StarkValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl StarkValidator {
    /// The hub's, a warden's and the daemons': elections of the current suite only.
    pub fn new() -> Self {
        Self::with_suites(CURRENT)
    }

    /// The auditor's (SDK verifier, WASM, CLI): also earlier elections of a legacy suite.
    pub fn auditing() -> Self {
        Self::with_suites(AUDITING)
    }

    fn with_suites(suites: &'static [[u8; 2]]) -> Self {
        Self {
            elections: RwLock::default(),
            suites,
        }
    }

    /// Validates `policy` and builds its circuit and setup once; a policy of a suite this
    /// validator does not take is refused. Registering the same policy again is a no-op; another
    /// policy for a registered election is refused. Inherent, so it names the `CircuitError`;
    /// [`PolicyValidator::register`] wraps it.
    pub fn register(&self, policy: StarkElectionParams) -> Result<(), CircuitError> {
        if !self.suites.contains(&policy.suite()) {
            return Err(CircuitError::Suite);
        }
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

    /// Registered elections.
    pub fn len(&self) -> usize {
        self.elections
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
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
        matches_policy(policy, params, self.suites)?;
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

    /// Only an election whose policy is registered and whose params are that policy's, so the
    /// hub creates and a warden keys no election it would refuse ballots of.
    fn serves(&self, params: &ElectionParams) -> Result<(), ValidityError> {
        let c = self
            .get(&params.election_id)
            .ok_or_else(|| invalid("election not registered"))?;
        matches_policy(c.params(), params, self.suites)
    }

    /// The registered policy's `max_weight`, if its params are the election's.
    fn max_weight(&self, params: &ElectionParams) -> Option<u64> {
        let c = self.get(&params.election_id)?;
        matches_policy(c.params(), params, self.suites).ok()?;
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
        matches_policy(c.params(), params, self.suites)?;
        c.params()
            .check_census(census)
            .map_err(|e| ValidityError::Invalid(format!("census: {e}")))
    }
}

impl PolicyValidator for StarkValidator {
    fn register(&self, policy: &StarkElectionParams) -> Result<(), ValidityError> {
        StarkValidator::register(self, policy.clone())
            .map_err(|e| ValidityError::Invalid(format!("policy: {e}")))
    }

    fn unregister(&self, election_id: &ElectionId) {
        let mut map = self.elections.write().unwrap_or_else(|p| p.into_inner());
        map.remove(election_id);
    }
}
