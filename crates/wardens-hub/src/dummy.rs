//! Dummy ballots of verified elections (hidden revotes spec, "Admission"): every epoch ends with
//! a uniformly random number of packages of dummy voters, proved by an injected [`DummyProver`].
use std::sync::Arc;

use wardens_crypto::os_rng;
use wardens_protocol::VoterId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::{BallotEnvelope, HandleOpening, build_package};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::wire::DummyMaterial;

/// Builds one dummy ballot: a package v4 under a fresh handle of `voter_id` (whose secret
/// material is `material`), its opening and a valid ballot proof. Runs on a blocking thread;
/// the hub admits the result like any ballot before it offers it. Once per dummy identity
/// after the key ceremony, an `Err` or an inadmissible ballot fails the election.
pub trait DummyProver: Send + Sync {
    fn prove(
        &self,
        keys: &VerifiedKeySet,
        voter_id: &VoterId,
        material: &DummyMaterial,
    ) -> Result<BallotEnvelope, String>;
}

type ProofFn = dyn Fn(&ElectionParams, &[u8]) -> Vec<u8> + Send + Sync;

/// Test prover: an all-zero vote under a fresh handle, with the proof `prove(params, package)`
/// of a stand-in proof system. A real deployment proves with the ballot STARK.
#[derive(Clone)]
pub struct ZeroVoteDummies {
    prove: Arc<ProofFn>,
}

impl ZeroVoteDummies {
    pub fn new(prove: impl Fn(&ElectionParams, &[u8]) -> Vec<u8> + Send + Sync + 'static) -> Self {
        ZeroVoteDummies {
            prove: Arc::new(prove),
        }
    }
}

impl DummyProver for ZeroVoteDummies {
    fn prove(
        &self,
        keys: &VerifiedKeySet,
        voter_id: &VoterId,
        _material: &DummyMaterial,
    ) -> Result<BallotEnvelope, String> {
        let mut rng = os_rng();
        let opening = HandleOpening::random(*voter_id, &mut rng);
        let votes = vec![0u64; usize::from(keys.params.num_fields)];
        let package = build_package(
            keys,
            &opening.handle(&keys.params.election_id),
            &votes,
            &mut rng,
        )
        .map_err(|e| e.to_string())?;
        let proof = (self.prove)(&keys.params, &package);
        Ok(BallotEnvelope::verified(package, opening, proof))
    }
}
