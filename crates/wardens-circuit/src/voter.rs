//! Voter side: package, proof and signed envelope of one ballot.

use rand::CryptoRng;
use wardens_crypto::UserSigningKey;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::{BallotEnvelope, build_package_with_witness, parse_full_package};
use wardens_protocol::params::voter_id;
use zeroize::Zeroizing;

use crate::circuit::{ElectionCircuit, ProveError};
use crate::config::ProverConfig;

/// Packs `votes` with the voter's `weight` (census, or its credential's in CSP mode) and
/// `cast_at` (unix seconds), proves the package and signs the envelope; a CSP voter then sets
/// `csp_sig`. The proof is verified before returning, as one invalid envelope rejects its whole
/// batch at the hub.
pub fn build_ballot<R: CryptoRng + ?Sized>(
    c: &ElectionCircuit,
    keys: &VerifiedKeySet,
    voter: &UserSigningKey,
    votes: &[u64],
    weight: u64,
    cast_at: u64,
    rng: &mut R,
) -> Result<BallotEnvelope, ProveError> {
    let p = c.params();
    if keys.params != p.wardens {
        return Err(ProveError::Package);
    }
    if weight == 0 || weight > p.max_weight {
        return Err(ProveError::Weight);
    }
    let vid = voter_id(voter.public_key().as_bytes());
    let lanes = Zeroizing::new(
        (p.packing())
            .pack(&p.mode, votes, weight)
            .map_err(|e| ProveError::Build(e.to_string()))?,
    );
    let (bytes, witness) =
        build_package_with_witness(keys, c.matrix(), &vid, weight, cast_at, &lanes, rng)
            .map_err(|e| ProveError::Build(e.to_string()))?;
    // The proof is over the public form, which the voter derives from the full one it built.
    let pkg = parse_full_package(&p.wardens, &bytes)
        .map_err(|e| ProveError::Build(e.to_string()))?
        .package;
    let proof = c.prove(&ProverConfig::from_os()?, &pkg, &witness, weight)?;
    c.verify(&pkg, weight, &proof)
        .map_err(|_| ProveError::SelfCheck)?;
    let mut env = BallotEnvelope::sign(&p.wardens, bytes, voter, rng)
        .map_err(|e| ProveError::Build(e.to_string()))?;
    env.validity_proof = Some(proof);
    Ok(env)
}
