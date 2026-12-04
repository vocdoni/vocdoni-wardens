//! Voter side: package, proof and signed envelope of one ballot.

use csp::Credential;
use rand::CryptoRng;
use wardens_crypto::UserSigningKey;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::{BallotEnvelope, build_package_with_witness, parse_package};
use wardens_protocol::params::voter_id;
use zeroize::Zeroizing;

use crate::circuit::{ElectionCircuit, ProveError};
use crate::config::ProverConfig;

/// Packs `votes` with the credential's weight, builds the package, proves it and signs the
/// envelope. The proof is verified before returning: one invalid envelope rejects its whole
/// batch at the hub (spec F9). The proof is at the circuit's level: build the circuit from an L0
/// policy, since L1 and L2 publish part of the credential.
pub fn build_ballot<R: CryptoRng + ?Sized>(
    c: &ElectionCircuit,
    keys: &VerifiedKeySet,
    voter: &UserSigningKey,
    votes: &[u64],
    cred: &Credential,
    rng: &mut R,
) -> Result<BallotEnvelope, ProveError> {
    let p = c.params();
    if keys.params != p.wardens {
        return Err(ProveError::Package);
    }
    let vid = voter_id(voter.public_key().as_bytes());
    let lanes = Zeroizing::new(
        (p.packing())
            .pack(&p.mode, votes, cred.weight)
            .map_err(|e| ProveError::Build(e.to_string()))?,
    );
    let (bytes, witness) = build_package_with_witness(keys, &vid, &lanes, rng)
        .map_err(|e| ProveError::Build(e.to_string()))?;
    let pkg = parse_package(&p.wardens, &bytes).map_err(|e| ProveError::Build(e.to_string()))?;
    let proof = c.prove(&ProverConfig::from_os()?, &pkg, &witness, cred)?;
    c.verify(&pkg, &proof).map_err(|_| ProveError::SelfCheck)?;
    let mut env =
        BallotEnvelope::sign(bytes, voter, rng).map_err(|e| ProveError::Build(e.to_string()))?;
    env.validity_proof = Some(proof);
    Ok(env)
}
