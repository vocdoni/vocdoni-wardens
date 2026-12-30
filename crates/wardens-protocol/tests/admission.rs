//! The shared per-envelope check: each eligibility failure alone, and the census weight handed
//! to the validator.
mod common;

use common::*;
use wardens_crypto::UserSigningKey;
use wardens_protocol::admission::{BatchCheckError, check_batch, check_cast_at, check_envelope};
use wardens_protocol::package::{BallotEnvelope, CLOCK_SKEW, Package, PackageForm, build_package};
use wardens_protocol::params::{
    Census, CensusEntry, ElectionParams, Eligibility, census_root, voter_id,
};
use wardens_protocol::validator::{BallotValidator, ValidityError};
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

    fn serves(&self, _: &ElectionParams) -> Result<(), ValidityError> {
        Ok(())
    }

    fn max_weight(&self, _: &ElectionParams) -> Option<u64> {
        None
    }

    fn check_census(&self, _: &ElectionParams, _: &[CensusEntry]) -> Result<(), ValidityError> {
        Ok(())
    }
}

struct Case {
    params: ElectionParams,
    census: Census,
    /// One honest envelope per voter, in `voters` order.
    envs: Vec<BallotEnvelope>,
    outsider: UserSigningKey,
    /// The hub's validator, `WeightProof`.
    validator: &'static dyn BallotValidator,
    f: Fixture,
}

/// Three voters; the second one weighs 3 and each proof is its weight.
fn case() -> Case {
    let mut f = fixture(3, 2, 2, 1, 3, 91);
    let mut entries = unit_census(&f.census);
    let mut params = f.params.clone();
    let heavy = voter_id(f.voters[1].public_key().as_bytes());
    for e in entries.iter_mut().filter(|e| e.voter_id == heavy) {
        e.weight = 3;
    }
    params.eligibility = Eligibility::Census {
        root: census_root(&entries).unwrap(),
        size: 3,
    };
    params.check_census(&entries).unwrap();
    let census = Census::new(entries.iter().copied());
    let envs = f
        .voters
        .iter()
        .map(|v| {
            let vid = voter_id(v.public_key().as_bytes());
            let weight = census.weight(&vid).unwrap();
            let pkg = build_package(
                &f.verified,
                &f.matrix,
                &vid,
                weight,
                f.verified.params.start,
                &[1],
                &mut f.rng,
            )
            .unwrap();
            let mut env = BallotEnvelope::sign(&f.params, pkg, v, &mut f.rng).unwrap();
            env.validity_proof = Some(census.weight(&vid).unwrap().to_le_bytes().to_vec());
            env
        })
        .collect();
    let outsider = UserSigningKey::generate(&mut f.rng);
    Case {
        params,
        census,
        envs,
        outsider,
        validator: &WeightProof,
        f,
    }
}

fn refusal(c: &Case, env: &BallotEnvelope) -> AdmissionError {
    let one = check_envelope(
        &c.params,
        Some(&c.census),
        c.validator,
        env,
        PackageForm::Full,
    )
    .unwrap_err();
    // A warden's batch check refuses the same envelope for the same reason.
    let mut batch = c.envs.clone();
    batch[1] = env.clone();
    match check_batch(
        &c.params,
        Some(&c.census),
        Some(c.validator),
        &batch,
        PackageForm::Full,
    ) {
        Err(BatchCheckError::Refused { position: 1, error }) => assert_eq!(error, one),
        Err(BatchCheckError::Proof { position: 1, .. }) => {
            assert_eq!(one, AdmissionError::InvalidProof)
        }
        other => panic!("batch check: {other:?}"),
    }
    one
}

#[test]
fn each_eligibility_failure_is_refused() {
    let mut c = case();
    for env in &c.envs {
        check_envelope(
            &c.params,
            Some(&c.census),
            c.validator,
            env,
            PackageForm::Full,
        )
        .unwrap();
    }
    check_batch(
        &c.params,
        Some(&c.census),
        Some(c.validator),
        &c.envs,
        PackageForm::Full,
    )
    .unwrap();
    let honest = c.envs[1].clone();

    // A voter outside the census, with its own valid signature.
    let vid = voter_id(c.outsider.public_key().as_bytes());
    let pkg = build_package(
        &c.f.verified,
        &c.f.matrix,
        &vid,
        1,
        c.f.verified.params.start,
        &[1],
        &mut c.f.rng,
    )
    .unwrap();
    let mut outsider = BallotEnvelope::sign(&c.params, pkg, &c.outsider, &mut c.f.rng).unwrap();
    outsider.validity_proof = honest.validity_proof.clone();
    assert_eq!(refusal(&c, &outsider), AdmissionError::NotInCensus);

    // voter_id != H(voter_pk): another census voter's key.
    let mut other_key = honest.clone();
    other_key.voter_pk = c.envs[0].voter_pk.clone();
    assert_eq!(refusal(&c, &other_key), AdmissionError::VoterIdMismatch);

    // A valid signature of this voter, over another package's digest.
    let mut other_sig = honest.clone();
    let vid = voter_id(c.f.voters[1].public_key().as_bytes());
    let pkg = build_package(
        &c.f.verified,
        &c.f.matrix,
        &vid,
        1,
        c.f.verified.params.start,
        &[1],
        &mut c.f.rng,
    )
    .unwrap();
    other_sig.voter_sig = BallotEnvelope::sign(&c.params, pkg, &c.f.voters[1], &mut c.f.rng)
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

    // A signed `cast_at` outside `[start, end + CLOCK_SKEW]`.
    let (start, end) = (c.params.start, c.params.end);
    for at in [start - 1, end + CLOCK_SKEW + 1, u64::MAX] {
        let env = cast_at(&mut c, at, &honest);
        assert_eq!(refusal(&c, &env), AdmissionError::CastAtOutOfWindow, "{at}");
    }
}

/// Voter 1's ballot, cast at `at` (its proof copied from `honest`).
fn cast_at(c: &mut Case, at: u64, honest: &BallotEnvelope) -> BallotEnvelope {
    let v = &c.f.voters[1];
    let vid = voter_id(v.public_key().as_bytes());
    let weight = c.census.weight(&vid).unwrap();
    let (vks, m) = (&c.f.verified, &c.f.matrix);
    let pkg = build_package(vks, m, &vid, weight, at, &[1], &mut c.f.rng).unwrap();
    let mut env = BallotEnvelope::sign(&c.params, pkg, v, &mut c.f.rng).unwrap();
    env.validity_proof = honest.validity_proof.clone();
    env
}

/// `cast_at` at either edge of the window is eligible; the clock bound is a separate check.
#[test]
fn cast_at_window_edges_and_the_clock_bound() {
    let mut c = case();
    let honest = c.envs[1].clone();
    let (start, end) = (c.params.start, c.params.end);
    for at in [start, end, end + CLOCK_SKEW] {
        let env = cast_at(&mut c, at, &honest);
        let e = check_envelope(
            &c.params,
            Some(&c.census),
            c.validator,
            &env,
            PackageForm::Full,
        )
        .unwrap();
        assert_eq!(e.package.cast_at, at);
    }
    assert_eq!(check_cast_at(start + CLOCK_SKEW, start), Ok(()));
    assert_eq!(
        check_cast_at(start + CLOCK_SKEW + 1, start),
        Err(AdmissionError::CastAtOutOfWindow)
    );
    assert_eq!(check_cast_at(u64::MAX, u64::MAX), Ok(()));
}

#[test]
fn the_validator_gets_the_census_weight() {
    let c = case();
    // The heavy voter's ballot proven for weight 1 fails against its census weight 3.
    let mut light = c.envs[1].clone();
    light.validity_proof = Some(1u64.to_le_bytes().to_vec());
    assert_eq!(refusal(&c, &light), AdmissionError::InvalidProof);
    let eligible = check_envelope(
        &c.params,
        Some(&c.census),
        &WeightProof,
        &c.envs[1],
        PackageForm::Full,
    )
    .unwrap();
    assert_eq!(eligible.package.weight, 3);
    // Without a validator (an auditor that skips proofs) the light ballot passes eligibility.
    let mut batch = c.envs.clone();
    batch[1] = light;
    check_batch(&c.params, Some(&c.census), None, &batch, PackageForm::Full).unwrap();
}

/// The header and census checks come before the body parse: an outsider with a malformed body is
/// `NotInCensus`, and a member's malformed body is still `Malformed`.
#[test]
fn header_checks_precede_the_body_parse() {
    let mut c = case();
    // A t1 word of all ones is not a canonical field element, so the body parse refuses it.
    let at = wardens_protocol::package::HEADER_LEN + 1088 + 10_240;
    let mut member = c.envs[1].clone();
    member.package[at..at + 8].fill(0xFF);
    assert_eq!(
        check_envelope(
            &c.params,
            Some(&c.census),
            c.validator,
            &member,
            PackageForm::Full
        ),
        Err(AdmissionError::Malformed)
    );
    let vid = voter_id(c.outsider.public_key().as_bytes());
    let pkg = build_package(
        &c.f.verified,
        &c.f.matrix,
        &vid,
        1,
        c.f.verified.params.start,
        &[1],
        &mut c.f.rng,
    )
    .unwrap();
    // Signed before the body is broken: a non-canonical package has no digest to sign.
    let mut outsider = BallotEnvelope::sign(&c.params, pkg, &c.outsider, &mut c.f.rng).unwrap();
    outsider.package[at..at + 8].fill(0xFF);
    assert_eq!(
        check_envelope(
            &c.params,
            Some(&c.census),
            c.validator,
            &outsider,
            PackageForm::Full
        ),
        Err(AdmissionError::NotInCensus)
    );
}

fn junk_envelope(package_len: usize, proof_len: usize) -> BallotEnvelope {
    BallotEnvelope {
        version: 1,
        package: vec![0; package_len],
        voter_pk: vec![],
        voter_sig: vec![],
        validity_proof: Some(vec![0; proof_len]),
        csp_sig: None,
    }
}

/// A batch whose public envelopes are over `MAX_BATCH_BYTES` is refused whatever its content; at
/// the limit it is checked. Proofs do not count.
#[test]
fn a_batch_over_the_byte_limit_is_refused() {
    use wardens_protocol::wire::{MAX_BATCH_BYTES, batch_public_bytes};
    let c = case();
    let base = batch_public_bytes(&[junk_envelope(0, 0)]);
    // A proof of a quarter of the cap on top changes nothing.
    let at_limit = junk_envelope(MAX_BATCH_BYTES - base, MAX_BATCH_BYTES / 4);
    assert_eq!(
        batch_public_bytes(std::slice::from_ref(&at_limit)),
        MAX_BATCH_BYTES
    );
    assert!(matches!(
        check_batch(
            &c.params,
            Some(&c.census),
            None,
            std::slice::from_ref(&at_limit),
            PackageForm::Full
        ),
        Err(BatchCheckError::Refused { position: 0, .. })
    ));
    let over = junk_envelope(MAX_BATCH_BYTES - base + 1, 0);
    assert_eq!(
        check_batch(&c.params, Some(&c.census), None, &[over], PackageForm::Full),
        Err(BatchCheckError::TooLarge {
            bytes: MAX_BATCH_BYTES + 1
        })
    );
}

#[test]
fn check_batch_digests_returns_the_package_digests_in_order() {
    use wardens_protocol::admission::check_batch_digests;
    use wardens_protocol::package::full_pkg_digest;
    let c = case();
    let d =
        check_batch_digests(&c.params, Some(&c.census), None, &c.envs, PackageForm::Full).unwrap();
    let want: Vec<_> = (c.envs.iter())
        .map(|e| full_pkg_digest(&c.params, &e.package).unwrap())
        .collect();
    assert_eq!(d, want);
}
