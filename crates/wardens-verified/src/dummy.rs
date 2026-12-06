//! The hub's dummy ballots (README "Hidden revotes"): each is a real ballot STARK under a fresh
//! handle of a dummy voter, from the enrolment secret and CSP credential the organizer handed
//! the hub (`CreateElection.dummies`). Dummies are never selected, so the vote only has to be valid.

use std::sync::Arc;

use ballot::mode::filler_ballot;
use ballot::params::StarkElectionParams;
use circuit::validator::StarkValidator;
use circuit::voter::build_ballot;
use csp::Credential;
use wardens_crypto::os_rng;
use wardens_hub::dummy::DummyProver;
use wardens_protocol::VoterId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::wire::DummyMaterial;

/// Proves dummy ballots with the circuit of each election's registered policy.
pub struct StarkDummyProver {
    validator: Arc<StarkValidator>,
}

impl StarkDummyProver {
    pub fn new(validator: Arc<StarkValidator>) -> Self {
        StarkDummyProver { validator }
    }
}

impl DummyProver for StarkDummyProver {
    fn prove(
        &self,
        keys: &VerifiedKeySet,
        voter_id: &VoterId,
        material: &DummyMaterial,
    ) -> Result<BallotEnvelope, String> {
        let c = (self.validator.get(&keys.params.election_id))
            .ok_or("election not registered with the ballot validator")?;
        if material.voter_id() != *voter_id {
            return Err("dummy secret does not give its voter id".into());
        }
        let (cred, votes) = check_dummy(c.params(), material)?;
        build_ballot(&c, keys, &material.sk, &votes, &cred, &mut os_rng())
            .map_err(|e| e.to_string())
    }
}

/// The organizer's check of a dummy before `CreateElection`, as the hub has no hook to refuse
/// there: the credential parses, is for the dummy's voter id, and its weight admits a valid
/// ballot (`ballot::mode::filler_ballot`). Returns the credential and that ballot.
pub fn check_dummy(
    policy: &StarkElectionParams,
    material: &DummyMaterial,
) -> Result<(Credential, Vec<u64>), String> {
    let cred = Credential::from_bytes(&material.credential).map_err(|e| e.to_string())?;
    if cred.voter_id != material.voter_id() {
        return Err("dummy credential is for another voter id".into());
    }
    let votes = filler_ballot(&policy.mode, cred.weight, policy.max_weight)
        .ok_or("no valid ballot for this mode and weight")?;
    Ok((cred, votes))
}

#[cfg(test)]
mod tests {
    use ballot::testing::fixture;
    use wardens_protocol::package::parse_package;
    use wardens_protocol::validator::BallotValidator;

    use ballot::mode::BallotMode;

    use super::*;

    /// Refusals before any proving, then one honest dummy ballot that the hub's validator takes.
    #[test]
    fn dummy_ballots_are_real_ballots_of_the_dummy() {
        let f = fixture(4, 2, mode(), 10, 3, 0xD0);
        let validator = Arc::new(StarkValidator::new());
        let prover = StarkDummyProver::new(validator.clone());
        let material = |voter: usize, cred: usize| DummyMaterial {
            sk: f.secrets[voter],
            credential: f.credential(cred, 1).to_bytes(),
        };
        let r = prover.prove(&f.keys, &f.voter_id(0), &material(0, 0));
        assert!(matches!(r, Err(e) if e.contains("not registered")));
        validator.register(f.policy.clone()).unwrap();
        let r = prover.prove(&f.keys, &f.voter_id(1), &material(0, 0));
        assert!(matches!(r, Err(e) if e.contains("does not give")));
        let r = prover.prove(&f.keys, &f.voter_id(0), &material(0, 1));
        assert!(matches!(r, Err(e) if e.contains("another voter id")));
        let bad = DummyMaterial {
            sk: f.secrets[0],
            credential: vec![1, 2, 3],
        };
        assert!(prover.prove(&f.keys, &f.voter_id(0), &bad).is_err());

        let env = prover
            .prove(&f.keys, &f.voter_id(2), &material(2, 2))
            .unwrap();
        let opening = env.opening.clone().unwrap();
        assert_eq!(opening.voter_id, f.voter_id(2));
        assert!(env.voter_pk.is_empty() && env.voter_sig.is_empty());
        let pkg = parse_package(&f.policy.wardens, &env.package).unwrap();
        assert_eq!(opening.handle(&f.policy.wardens.election_id), pkg.handle);
        (validator.check(&f.policy.wardens, &pkg, env.validity_proof.as_deref())).unwrap();
    }

    /// Under `cost_from_weight` a dummy whose weight is below `min_value_sum` has no valid
    /// ballot; the organizer's check refuses it before the election exists.
    #[test]
    fn check_dummy_refuses_a_weight_without_a_valid_ballot() {
        let m = BallotMode {
            cost_from_weight: true,
            weighted: false,
            max_value_sum: 0,
            min_value_sum: 2,
            ..mode()
        };
        let f = fixture(4, 2, m, 10, 2, 0xD1);
        let material = |w: u64| DummyMaterial {
            sk: f.secrets[0],
            credential: f.credential(0, w).to_bytes(),
        };
        let r = check_dummy(&f.policy, &material(1));
        assert!(matches!(r, Err(e) if e.contains("no valid ballot")));
        let (cred, votes) = check_dummy(&f.policy, &material(2)).unwrap();
        assert_eq!((cred.weight, votes), (2, vec![0, 0, 0, 2]));
    }

    fn mode() -> BallotMode {
        BallotMode {
            num_fields: 4,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 12,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        }
    }
}
