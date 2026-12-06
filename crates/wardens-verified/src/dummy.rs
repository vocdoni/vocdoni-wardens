//! The hub's dummy ballots (README "Hidden revotes"): each is a real ballot STARK under a fresh
//! handle of a dummy voter, from the enrolment secret and CSP credential the organizer handed
//! the hub (`CreateElection.dummies`). Dummies are never selected, so the vote only has to be valid.

use std::sync::Arc;

use ballot::mode::{BallotError, BallotMode, check_ballot};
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
        let cred = Credential::from_bytes(&material.credential).map_err(|e| e.to_string())?;
        if cred.voter_id != *voter_id {
            return Err("dummy credential is for another voter id".into());
        }
        let p = c.params();
        let votes = filler_votes(&p.mode, cred.weight, p.max_weight)
            .ok_or("no valid ballot for this mode and weight")?;
        build_ballot(&c, keys, &material.sk, &votes, &cred, &mut os_rng())
            .map_err(|e| e.to_string())
    }
}

/// The least valid ballot this search finds: every field at `min_value` (ascending from it under
/// `unique_values`), then the last fields raised just enough for `min_value_sum`.
pub fn filler_votes(mode: &BallotMode, weight: u64, max_weight: u64) -> Option<Vec<u64>> {
    let n = usize::from(mode.num_fields);
    let mut v: Vec<u64> = (0..n as u64)
        .map(|i| mode.min_value + if mode.unique_values { i } else { 0 })
        .collect();
    // Field j's ceiling keeps an ascending ballot distinct when the fields after it are maxed.
    let cap = |j: usize| {
        let after = if mode.unique_values {
            (n - 1 - j) as u64
        } else {
            0
        };
        mode.max_value.checked_sub(after)
    };
    for j in (0..n).rev() {
        match check_ballot(mode, &v, weight, max_weight) {
            Err(BallotError::CostBelowMin) => {}
            Ok(_) => return Some(v),
            Err(_) => return None,
        }
        let hi = cap(j)?;
        if v[j] > hi {
            return None;
        }
        // Smallest value of field j that reaches min_value_sum, else its ceiling.
        let (mut lo, mut top) = (v[j], hi);
        while lo < top {
            let mid = lo + (top - lo) / 2;
            v[j] = mid;
            match check_ballot(mode, &v, weight, max_weight) {
                Err(BallotError::CostBelowMin) => lo = mid + 1,
                _ => top = mid,
            }
        }
        v[j] = lo;
    }
    check_ballot(mode, &v, weight, max_weight).ok().map(|_| v)
}

#[cfg(test)]
mod tests {
    use ballot::testing::fixture;
    use wardens_protocol::package::parse_package;
    use wardens_protocol::validator::BallotValidator;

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

    #[test]
    fn filler_votes_are_valid_and_least() {
        assert_eq!(filler_votes(&mode(), 1, 10), Some(vec![0, 0, 0, 0]));
        let m = BallotMode {
            min_value_sum: 7,
            ..mode()
        };
        assert_eq!(filler_votes(&m, 1, 10), Some(vec![0, 1, 3, 3]));
        let m = BallotMode {
            unique_values: true,
            min_value: 1,
            max_value: 5,
            cost_exponent: 2,
            max_value_sum: 100,
            min_value_sum: 40,
            ..mode()
        };
        let v = filler_votes(&m, 1, 10).expect("a ballot");
        check_ballot(&m, &v, 1, 10).expect("valid");
        assert_eq!(v, vec![1, 2, 4, 5]);
        // Nothing fits: four distinct values in 0..=2, or a minimum above the limit.
        let m = BallotMode {
            unique_values: true,
            max_value: 2,
            ..mode()
        };
        assert_eq!(filler_votes(&m, 1, 10), None);
        let m = BallotMode {
            min_value_sum: 13,
            ..mode()
        };
        assert_eq!(filler_votes(&m, 1, 10), None);
        // The cost limit is the weight.
        let m = BallotMode {
            cost_from_weight: true,
            weighted: false,
            min_value_sum: 2,
            ..mode()
        };
        assert_eq!(filler_votes(&m, 2, 10), Some(vec![0, 0, 0, 2]));
        assert_eq!(filler_votes(&m, 1, 10), None);
    }
}
