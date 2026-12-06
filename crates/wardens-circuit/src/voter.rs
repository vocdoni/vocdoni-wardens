//! Voter side: package, proof and handle opening of one ballot (package v4, hidden revotes).

use ballot::handle::HandleSecret;
use ballot::witness::VoterWitness;
use csp::Credential;
use rand::CryptoRng;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::{
    BallotEnvelope, HandleOpening, build_package_with_witness, parse_package,
};
use zeroize::Zeroizing;

use crate::circuit::{ElectionCircuit, ProveError};
use crate::config::ProverConfig;

/// Packs `votes`, builds the package under a fresh handle of the enrolment secret `sk_v` (the
/// SDK keystore's `EnrolledVoter::secret`), proves and self-verifies it (one invalid envelope
/// costs its batch an offer round, spec F9). The envelope carries the opening `(voter_id, rho)`
/// for the hub and no voter key or signature; nothing here keeps `rho` (ruling RM7).
pub fn build_ballot<R: CryptoRng + ?Sized>(
    c: &ElectionCircuit,
    keys: &VerifiedKeySet,
    sk_v: &[u8; 32],
    votes: &[u64],
    cred: &Credential,
    rng: &mut R,
) -> Result<BallotEnvelope, ProveError> {
    let p = c.params();
    if keys.params != p.wardens {
        return Err(ProveError::Package);
    }
    let mut handle = HandleSecret {
        sk_v: *sk_v,
        rho: [0; 32],
    };
    rng.fill_bytes(&mut handle.rho);
    let t = handle.handle(&p.wardens.election_id);
    let lanes = Zeroizing::new(
        (p.packing())
            .pack(&p.mode, votes, cred.weight)
            .map_err(|e| ProveError::Build(e.to_string()))?,
    );
    let (bytes, package) = build_package_with_witness(keys, &t, &lanes, rng)
        .map_err(|e| ProveError::Build(e.to_string()))?;
    let pkg = parse_package(&p.wardens, &bytes).map_err(|e| ProveError::Build(e.to_string()))?;
    let opening = HandleOpening {
        voter_id: handle.voter_id(),
        rho: handle.rho,
    };
    let witness = VoterWitness { package, handle };
    let proof = c.prove(&ProverConfig::from_os()?, &pkg, &witness, cred)?;
    drop(witness);
    c.verify(&pkg, &proof).map_err(|_| ProveError::SelfCheck)?;
    Ok(BallotEnvelope::verified(bytes, opening, proof))
}
