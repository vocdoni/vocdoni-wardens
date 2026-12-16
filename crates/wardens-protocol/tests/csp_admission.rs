//! CSP-mode eligibility: a ballot carries the CSP's signature over `eid || voter_id || weight`,
//! the tuple rebuilt from the package, and the package binds that weight. Each failure alone.
mod common;

use common::*;
use wardens_crypto::UserSigningKey;
use wardens_protocol::admission::{BatchCheckError, check_batch, check_envelope};
use wardens_protocol::credential::{CspPublicKey, credential_tuple};
use wardens_protocol::package::{BallotEnvelope, Package, PackageForm, build_package};
use wardens_protocol::params::{Census, ElectionParams, Eligibility, FLAG_VERIFIED, voter_id};
use wardens_protocol::tags::sig as st;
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

struct Csp {
    f: Fixture,
    params: ElectionParams,
    csp: UserSigningKey,
    validator: &'static dyn BallotValidator,
}

fn csp(verified: bool) -> Csp {
    let f = fixture(3, 2, 2, 1, 3, 93);
    let csp = UserSigningKey::from_seed(&[0x0C; 32]);
    let mut params = f.params.clone();
    params.eligibility = Eligibility::Csp {
        csp_pk: CspPublicKey::from_user_key(&csp.public_key()),
        max_voters: 10,
    };
    if verified {
        params.flags |= FLAG_VERIFIED;
    }
    params.validate(&f.trusted, None).unwrap();
    Csp {
        f,
        params,
        csp,
        validator: if verified {
            &WeightProof
        } else {
            &NoProofValidator
        },
    }
}

impl Csp {
    /// The CSP's signature over `(eid, voter_id, weight)`.
    fn credential(&mut self, eid: &[u8; 32], vid: &[u8; 32], weight: u64) -> Vec<u8> {
        let tuple = credential_tuple(eid, vid, weight);
        self.csp
            .sign(st::CSP_CREDENTIAL, &tuple, &mut self.f.rng)
            .unwrap()
    }

    /// Voter `v`'s ballot binding `weight`, with `csp_sig`.
    fn ballot(&mut self, v: usize, weight: u64, csp_sig: Option<Vec<u8>>) -> BallotEnvelope {
        let sk = &self.f.voters[v];
        let vid = voter_id(sk.public_key().as_bytes());
        let pkg = build_package(
            &self.f.verified,
            &self.f.matrix,
            &vid,
            weight,
            self.f.verified.params.start,
            &[1],
            &mut self.f.rng,
        )
        .unwrap();
        let mut env = BallotEnvelope::sign(&self.params, pkg, sk, &mut self.f.rng).unwrap();
        env.csp_sig = csp_sig;
        if self.params.verified() {
            env.validity_proof = Some(weight.to_le_bytes().to_vec());
        }
        env
    }

    /// An honest ballot of voter `v` at `weight`.
    fn honest(&mut self, v: usize, weight: u64) -> BallotEnvelope {
        let eid = self.params.election_id;
        let vid = voter_id(self.f.voters[v].public_key().as_bytes());
        let sig = self.credential(&eid, &vid, weight);
        self.ballot(v, weight, Some(sig))
    }

    /// The single check's refusal, which a warden's batch check reports at the same position.
    fn refusal(&self, env: &BallotEnvelope) -> AdmissionError {
        let one =
            check_envelope(&self.params, None, self.validator, env, PackageForm::Full).unwrap_err();
        match check_batch(
            &self.params,
            None,
            Some(self.validator),
            std::slice::from_ref(env),
            PackageForm::Full,
        ) {
            Err(BatchCheckError::Refused { position: 0, error }) => assert_eq!(error, one),
            other => panic!("batch check: {other:?}"),
        }
        one
    }
}

/// Unverified CSP mode: a credential of weight 1 admits, and each failure is refused alone.
#[test]
fn each_csp_failure_is_refused_in_an_unverified_election() {
    let mut c = csp(false);
    let eid = c.params.election_id;
    let honest = c.honest(0, 1);
    let e = check_envelope(&c.params, None, c.validator, &honest, PackageForm::Full).unwrap();
    assert_eq!(e.package.weight, 1);
    // A census is ignored in CSP mode: the params name the key.
    check_envelope(
        &c.params,
        Some(&Census::default()),
        c.validator,
        &honest,
        PackageForm::Full,
    )
    .unwrap();

    assert_eq!(
        {
            let env = c.ballot(0, 1, None);
            c.refusal(&env)
        },
        AdmissionError::NoCredential
    );
    let mut short = honest.clone();
    short.csp_sig.as_mut().unwrap().pop();
    assert_eq!(c.refusal(&short), AdmissionError::BadCredential);
    // Another CSP key signed it.
    let vid0 = voter_id(c.f.voters[0].public_key().as_bytes());
    let other_csp = UserSigningKey::from_seed(&[0x0D; 32])
        .sign(
            st::CSP_CREDENTIAL,
            &credential_tuple(&eid, &vid0, 1),
            &mut c.f.rng,
        )
        .unwrap();
    assert_eq!(
        {
            let env = c.ballot(0, 1, Some(other_csp));
            c.refusal(&env)
        },
        AdmissionError::BadCredential
    );
    // A credential of another election, and one of another voter.
    let other_eid = c.credential(&[0xEE; 32], &vid0, 1);
    assert_eq!(
        {
            let env = c.ballot(0, 1, Some(other_eid));
            c.refusal(&env)
        },
        AdmissionError::BadCredential
    );
    let vid1 = voter_id(c.f.voters[1].public_key().as_bytes());
    let other_voter = c.credential(&eid, &vid1, 1);
    assert_eq!(
        {
            let env = c.ballot(0, 1, Some(other_voter));
            c.refusal(&env)
        },
        AdmissionError::BadCredential
    );
    // A credential of weight 2 on a package of weight 1: the rebuilt tuple differs.
    let heavier = c.credential(&eid, &vid0, 2);
    assert_eq!(
        {
            let env = c.ballot(0, 1, Some(heavier));
            c.refusal(&env)
        },
        AdmissionError::BadCredential
    );
    // A valid credential of weight 7 in an unverified election, which binds no weight.
    let seven = c.honest(0, 7);
    assert_eq!(c.refusal(&seven), AdmissionError::WeightMismatch);
    // Another envelope version: the retired 1, or a later one.
    for version in [1, 3] {
        let mut other = honest.clone();
        other.version = version;
        assert_eq!(c.refusal(&other), AdmissionError::Malformed);
    }
}

/// Verified CSP mode: the validator gets the credential weight, which the package binds.
#[test]
fn the_validator_gets_the_credential_weight() {
    let mut c = csp(true);
    let heavy = c.honest(1, 5);
    let e = check_envelope(&c.params, None, c.validator, &heavy, PackageForm::Full).unwrap();
    assert_eq!(e.package.weight, 5);
    let mut light_proof = heavy.clone();
    light_proof.validity_proof = Some(1u64.to_le_bytes().to_vec());
    assert_eq!(
        check_envelope(
            &c.params,
            None,
            c.validator,
            &light_proof,
            PackageForm::Full
        ),
        Err(AdmissionError::InvalidProof)
    );
    // A revote of the same voter with another valid credential is judged on its own.
    let again = c.honest(1, 5);
    assert_ne!(again.csp_sig, heavy.csp_sig);
    check_batch(
        &c.params,
        None,
        Some(c.validator),
        &[heavy, again],
        PackageForm::Full,
    )
    .unwrap();
}

/// Census mode refuses an envelope that carries a CSP signature, and a package whose weight is
/// not the census weight.
#[test]
fn census_mode_refuses_a_credential_and_another_weight() {
    let mut f = fixture(3, 2, 2, 1, 3, 94);
    let census = Census::new(
        f.census
            .iter()
            .map(|id| wardens_protocol::params::CensusEntry::unit(*id)),
    );
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let pkg = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1],
        &mut f.rng,
    )
    .unwrap();
    let mut env = BallotEnvelope::sign(&f.params, pkg, &f.voters[0], &mut f.rng).unwrap();
    check_envelope(
        &f.params,
        Some(&census),
        &NoProofValidator,
        &env,
        PackageForm::Full,
    )
    .unwrap();
    assert_eq!(
        check_envelope(&f.params, None, &NoProofValidator, &env, PackageForm::Full),
        Err(AdmissionError::NotInCensus)
    );
    env.csp_sig = Some(vec![0; wardens_crypto::USER_SIG_LEN]);
    assert_eq!(
        check_envelope(
            &f.params,
            Some(&census),
            &NoProofValidator,
            &env,
            PackageForm::Full
        ),
        Err(AdmissionError::Malformed)
    );
    let pkg = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        2,
        f.verified.params.start,
        &[1],
        &mut f.rng,
    )
    .unwrap();
    let two = BallotEnvelope::sign(&f.params, pkg, &f.voters[0], &mut f.rng).unwrap();
    assert_eq!(
        check_envelope(
            &f.params,
            Some(&census),
            &NoProofValidator,
            &two,
            PackageForm::Full
        ),
        Err(AdmissionError::WeightMismatch)
    );
}

/// A forged credential is refused before the voter signature is looked at, so an envelope with
/// both wrong reports `BadCredential`.
#[test]
fn the_credential_is_checked_before_the_voter_signature() {
    let mut c = csp(false);
    let mut env = c.honest(0, 1);
    env.voter_sig[0] ^= 1;
    assert_eq!(c.refusal(&env), AdmissionError::BadVoterSignature);
    env.csp_sig.as_mut().unwrap()[0] ^= 1;
    assert_eq!(c.refusal(&env), AdmissionError::BadCredential);
}
