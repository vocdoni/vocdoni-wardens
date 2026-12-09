//! The shared per-envelope check: each eligibility failure alone, in both modes, and the census
//! weight handed to the validator.
mod common;

use common::*;
use wardens_crypto::UserSigningKey;
use wardens_protocol::admission::{BatchCheckError, check_batch, check_envelope};
use wardens_protocol::package::{BallotEnvelope, Package, build_package};
use wardens_protocol::params::{
    Census, ElectionParams, Eligibility, FLAG_VERIFIED, census_root, voter_id,
};
use wardens_protocol::validator::{BallotValidator, NoProofValidator, ValidityError};
use wardens_protocol::wire::AdmissionError;

/// Accepts a proof iff it is the weight it is checked for, as LE bytes.
struct WeightProof;

impl BallotValidator for WeightProof {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        (proof == Some(&weight.to_le_bytes()[..]))
            .then_some(())
            .ok_or(ValidityError::Invalid("weight".into()))
    }
}

struct Case {
    params: ElectionParams,
    census: Census,
    /// One honest envelope per voter, in `voters` order.
    envs: Vec<BallotEnvelope>,
    outsider: UserSigningKey,
    /// The hub's validator: `WeightProof` when verified, the default `NoProofValidator` else.
    validator: &'static dyn BallotValidator,
    f: Fixture,
}

/// Three voters; in a verified election the second one weighs 3 and each proof is its weight.
fn case(verified: bool) -> Case {
    let mut f = fixture(3, 2, 2, 1, 3, 91);
    let mut entries = unit_census(&f.census);
    let mut params = f.params.clone();
    let heavy = voter_id(f.voters[1].public_key().as_bytes());
    if verified {
        params.flags |= FLAG_VERIFIED;
        for e in entries.iter_mut().filter(|e| e.voter_id == heavy) {
            e.weight = 3;
        }
        params.eligibility = Eligibility::Census {
            root: census_root(&entries).unwrap(),
            size: 3,
        };
    }
    params.check_census(&entries).unwrap();
    let census = Census::new(entries.iter().copied());
    let envs = f
        .voters
        .iter()
        .map(|v| {
            let vid = voter_id(v.public_key().as_bytes());
            let weight = census.weight(&vid).unwrap();
            let pkg =
                build_package(&f.verified, &f.matrix, &vid, weight, &[1], &mut f.rng).unwrap();
            let mut env = BallotEnvelope::sign(pkg, v, &mut f.rng).unwrap();
            if verified {
                env.validity_proof = Some(census.weight(&vid).unwrap().to_le_bytes().to_vec());
            }
            env
        })
        .collect();
    let outsider = UserSigningKey::generate(&mut f.rng);
    Case {
        params,
        census,
        envs,
        outsider,
        validator: if verified {
            &WeightProof
        } else {
            &NoProofValidator
        },
        f,
    }
}

fn refusal(c: &Case, env: &BallotEnvelope) -> AdmissionError {
    let one = check_envelope(&c.params, Some(&c.census), c.validator, env).unwrap_err();
    // A warden's batch check refuses the same envelope for the same reason.
    let mut batch = c.envs.clone();
    batch[1] = env.clone();
    match check_batch(&c.params, Some(&c.census), Some(c.validator), &batch) {
        Err(BatchCheckError::Refused { position: 1, error }) => assert_eq!(error, one),
        Err(BatchCheckError::Proof { position: 1, .. }) => {
            assert_eq!(one, AdmissionError::InvalidProof)
        }
        other => panic!("batch check: {other:?}"),
    }
    one
}

fn each_refusal_alone(verified: bool) {
    let mut c = case(verified);
    for env in &c.envs {
        check_envelope(&c.params, Some(&c.census), c.validator, env).unwrap();
    }
    check_batch(&c.params, Some(&c.census), Some(c.validator), &c.envs).unwrap();
    let honest = c.envs[1].clone();

    // A voter outside the census, with its own valid signature.
    let vid = voter_id(c.outsider.public_key().as_bytes());
    let pkg = build_package(&c.f.verified, &c.f.matrix, &vid, 1, &[1], &mut c.f.rng).unwrap();
    let mut outsider = BallotEnvelope::sign(pkg, &c.outsider, &mut c.f.rng).unwrap();
    outsider.validity_proof = honest.validity_proof.clone();
    assert_eq!(refusal(&c, &outsider), AdmissionError::NotInCensus);

    // voter_id != H(voter_pk): another census voter's key.
    let mut other_key = honest.clone();
    other_key.voter_pk = c.envs[0].voter_pk.clone();
    assert_eq!(refusal(&c, &other_key), AdmissionError::VoterIdMismatch);

    // A valid signature of this voter, over another package's digest.
    let mut other_sig = honest.clone();
    let vid = voter_id(c.f.voters[1].public_key().as_bytes());
    let pkg = build_package(&c.f.verified, &c.f.matrix, &vid, 1, &[1], &mut c.f.rng).unwrap();
    other_sig.voter_sig = BallotEnvelope::sign(pkg, &c.f.voters[1], &mut c.f.rng)
        .unwrap()
        .voter_sig;
    assert_eq!(refusal(&c, &other_sig), AdmissionError::BadVoterSignature);

    // A key of the wrong length.
    let mut short_key = honest.clone();
    short_key.voter_pk.pop();
    assert_eq!(refusal(&c, &short_key), AdmissionError::BadVoterSignature);

    // No signature.
    let mut unsigned = honest.clone();
    unsigned.voter_sig.clear();
    assert_eq!(refusal(&c, &unsigned), AdmissionError::BadVoterSignature);
}

#[test]
fn each_eligibility_failure_is_refused_in_a_verified_election() {
    each_refusal_alone(true);
}

#[test]
fn each_eligibility_failure_is_refused_in_an_unverified_election() {
    each_refusal_alone(false);
}

#[test]
fn the_validator_gets_the_census_weight() {
    let c = case(true);
    // The heavy voter's ballot proven for weight 1 fails against its census weight 3.
    let mut light = c.envs[1].clone();
    light.validity_proof = Some(1u64.to_le_bytes().to_vec());
    assert_eq!(refusal(&c, &light), AdmissionError::InvalidProof);
    let eligible = check_envelope(&c.params, Some(&c.census), &WeightProof, &c.envs[1]).unwrap();
    assert_eq!(eligible.package.weight, 3);
    // A warden without a validator refuses a verified batch, never skips the proofs.
    assert_eq!(
        check_batch(&c.params, Some(&c.census), None, &c.envs),
        Err(BatchCheckError::NoValidator)
    );
}

#[test]
fn a_warden_checks_no_proof_in_an_unverified_batch() {
    let c = case(false);
    // `WeightProof` would refuse a missing proof: an unverified batch is checked without it.
    check_batch(&c.params, Some(&c.census), Some(&WeightProof), &c.envs).unwrap();
    check_batch(&c.params, Some(&c.census), None, &c.envs).unwrap();
    // A hub whose injected validator wants proofs there may forward one; it is not checked.
    let mut batch = c.envs.clone();
    batch[2].validity_proof = Some(vec![0xEE]);
    check_batch(&c.params, Some(&c.census), Some(&NoProofValidator), &batch).unwrap();
    assert_eq!(c.census.weight(&voter_id(&c.envs[0].voter_pk)), Some(1));
}
