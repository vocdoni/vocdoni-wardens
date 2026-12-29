//! Voter side: package, proof and signed envelope of one ballot.

use rand::CryptoRng;
use wardens_crypto::UserSigningKey;
use wardens_protocol::VoterId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::{BallotEnvelope, build_package_with_witness, parse_full_package};
use wardens_protocol::params::voter_id;
use zeroize::Zeroizing;

use crate::circuit::{ElectionCircuit, ProveError};
use crate::config::ProverConfig;

/// A proved ballot not yet signed: the full-form package and its validity proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedBallot {
    pub package: Vec<u8>,
    pub proof: Vec<u8>,
}

/// Packs `votes` with the voter's `weight` (census, or its credential's in CSP mode) and
/// `cast_at` (unix seconds), proves the package and signs the envelope; a CSP voter then sets
/// `csp_sig`.
pub fn build_ballot<R: CryptoRng + ?Sized>(
    c: &ElectionCircuit,
    keys: &VerifiedKeySet,
    voter: &UserSigningKey,
    votes: &[u64],
    weight: u64,
    cast_at: u64,
    rng: &mut R,
) -> Result<BallotEnvelope, ProveError> {
    let vid = voter_id(voter.public_key().as_bytes());
    let b = build_unsigned(c, keys, &vid, votes, weight, cast_at, rng)?;
    let mut env = BallotEnvelope::sign(&c.params().wardens, b.package, voter, rng)
        .map_err(|e| ProveError::Build(e.to_string()))?;
    env.validity_proof = Some(b.proof);
    Ok(env)
}

/// [`build_ballot`] without the signature, for a voter whose key signs elsewhere. The proof is
/// verified before returning, as one invalid envelope rejects its whole batch at the hub; its
/// randomness is the OS's, whatever `rng` is.
pub fn build_unsigned<R: CryptoRng + ?Sized>(
    c: &ElectionCircuit,
    keys: &VerifiedKeySet,
    voter_id: &VoterId,
    votes: &[u64],
    weight: u64,
    cast_at: u64,
    rng: &mut R,
) -> Result<UnsignedBallot, ProveError> {
    let p = c.params();
    if keys.params != p.wardens {
        return Err(ProveError::Package);
    }
    // Before any work: a browser that proves a policy over the budget may lose the tab.
    wardens_ballot::cost::check_prover_budget(p)?;
    if weight == 0 || weight > p.max_weight {
        return Err(ProveError::Weight);
    }
    let lanes = Zeroizing::new(
        (p.packing())
            .pack(&p.mode, votes, weight)
            .map_err(|e| ProveError::Build(e.to_string()))?,
    );
    let (package, witness) =
        build_package_with_witness(keys, c.matrix(), voter_id, weight, cast_at, &lanes, rng)
            .map_err(|e| ProveError::Build(e.to_string()))?;
    // The proof is over the public form, which the voter derives from the full one it built.
    let pkg = parse_full_package(&p.wardens, &package)
        .map_err(|e| ProveError::Build(e.to_string()))?
        .package;
    let proof = c.prove(&ProverConfig::from_os()?, &pkg, &witness, weight)?;
    c.verify(&pkg, weight, &proof)
        .map_err(|_| ProveError::SelfCheck)?;
    Ok(UnsignedBallot { package, proof })
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_ballot::mode::BallotMode;
    use wardens_ballot::testing::fixture;
    use wardens_protocol::package::{BallotEnvelope, build_package_with_witness};

    use super::*;

    /// Under one seed, `build_unsigned` draws the package `pack` and
    /// `build_package_with_witness` give, and `build_ballot` is it signed with the same stream.
    #[test]
    fn unsigned_ballot_is_the_protocol_package() {
        let mode = BallotMode {
            num_fields: 2,
            min_value: 0,
            max_value: 15,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 30,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        };
        let f = fixture(3, 2, mode, 1 << 20, 2, 31);
        let c = ElectionCircuit::new(f.policy.clone()).unwrap();
        let (votes, weight, at) = ([3, 7], 5, f.keys.params.start);
        let vid = f.voter_id(1);

        let b = build_unsigned(
            &c,
            &f.keys,
            &vid,
            &votes,
            weight,
            at,
            &mut StdRng::seed_from_u64(4),
        )
        .unwrap();
        let lanes = (c.params().packing())
            .pack(&c.params().mode, &votes, weight)
            .unwrap();
        let mut r = StdRng::seed_from_u64(4);
        let (package, _) =
            build_package_with_witness(&f.keys, c.matrix(), &vid, weight, at, &lanes, &mut r)
                .unwrap();
        assert_eq!(b.package, package);
        let pkg = parse_full_package(&f.keys.params, &package)
            .unwrap()
            .package;
        c.verify(&pkg, weight, &b.proof).unwrap();

        let env = build_ballot(
            &c,
            &f.keys,
            &f.voters[1],
            &votes,
            weight,
            at,
            &mut StdRng::seed_from_u64(4),
        )
        .unwrap();
        let signed = BallotEnvelope::sign(&f.keys.params, package, &f.voters[1], &mut r).unwrap();
        assert_eq!(env.package, signed.package);
        assert_eq!(env.voter_sig, signed.voter_sig);
        c.verify(&pkg, weight, env.validity_proof.as_deref().unwrap())
            .unwrap();
    }

    /// A policy over the browser's prover budget (64 fields of 20-bit values at ν = 16) is
    /// refused before any package is built.
    #[test]
    fn a_policy_over_the_prover_budget_is_refused() {
        let mode = BallotMode {
            num_fields: 64,
            min_value: 0,
            max_value: (1 << 20) - 2,
            unique_values: false,
            cost_exponent: 2,
            max_value_sum: ((1 << 20) - 2u64).pow(2) * 64,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: false,
        };
        let f = fixture(16, 16, mode, 1, 1, 32);
        let c = ElectionCircuit::new(f.policy.clone()).unwrap();
        let votes = vec![1; 64];
        let res = build_unsigned(
            &c,
            &f.keys,
            &f.voter_id(0),
            &votes,
            1,
            f.keys.params.start,
            &mut StdRng::seed_from_u64(5),
        );
        let Err(ProveError::Budget(e)) = res else {
            panic!("{res:?}");
        };
        assert!(e.estimate > e.budget, "{e:?}");
    }
}
