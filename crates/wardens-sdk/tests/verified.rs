//! Verified-election checks of the SDK, offline: the freeze request (Ready quorum, complaints,
//! union), the quorum certificate, every package against `D_b`, one package per digest and
//! `(voter_id, nonce)`, one record per index, every partial's aggregate opening, the empty
//! counted set, and the optional ballot-proof audit.
mod common;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use common::{
    digests_of, forge_partial, opening_sum, rng, shifted_randomness, shifted_sums, trusted_all,
    voter_sk, warden_sk,
};
use wardens_crypto::lattice::Matrix;
use wardens_crypto::{Digest, Fp, KemDecapsKey, KemSeed, UserSigningKey, WardenSigningKey, h};
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, LogEntryInfo, batch_digest, log_head_next,
};
use wardens_protocol::ceremony::{ElectionKeySet, WardenElectionKey};
use wardens_protocol::complaint::{Ready, ReadyEntry, complaint_digest, prove_complaint};
use wardens_protocol::complaint_testing::{DecapsComplaintVerifier, TagComplaintProver, lookup_in};
use wardens_protocol::counted::{CountedProof, CountedTree};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{
    Freeze, FreezeAck, FreezeCertificate, FreezeRequest, counted_set_digest,
};
use wardens_protocol::package::{
    BallotEnvelope, FullPackage, Package, PackageLayout, build_package, check_full_share,
    parse_full_package,
};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, FLAG_VERIFIED, PARAMS_VERSION, TrustedWardens,
    census_root, compute_election_id, sign_create, voter_id, warden_id,
};
use wardens_protocol::proofs::ProofsTree;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{
    Abstain, CommitmentSums, Consistency, ElectionResult, ExclusionSet, FinalManifest,
    LoggedPackage, PartialResult, counted_set, final_digests, tally_partials,
};
use wardens_protocol::validator::{BallotValidator, ValidityError};
use wardens_protocol::wire::{AdmissionError, ExclusionsResponse, ResultResponse};
use wardens_sdk::{
    ElectionData, HubClient, LightEvidence, NotCounted, ReceiptError, SdkError, TallyEvidence,
    VerifiedElectionData, VerifyError, fetch_verified_key_set, verify_ballot_counted,
    verify_ballot_counted_light_data, verify_verified_election, verify_verified_election_data,
};

const NU: u8 = 3;

/// The ballot "proof" the test validator accepts: a tag over the voter, nonce, every `t1` and
/// the weight.
fn ballot_tag(p: &Package, weight: u64) -> Vec<u8> {
    let t1: Vec<u8> = p
        .commitments
        .iter()
        .flat_map(|c| c.t1.iter().flat_map(|x| x.to_le_bytes()))
        .collect();
    h(
        "sdk-test-ballot",
        &[&p.voter_id, &p.nonce, &t1, &weight.to_le_bytes()],
    )
    .to_vec()
}

struct TagValidator;

impl BallotValidator for TagValidator {
    fn check(
        &self,
        _: &ElectionParams,
        p: &Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        (proof == Some(ballot_tag(p, weight).as_slice()))
            .then_some(())
            .ok_or(ValidityError::Invalid("tag".into()))
    }

    fn serves(&self, _: &ElectionParams) -> Result<(), ValidityError> {
        Ok(())
    }

    fn max_weight(&self, _: &ElectionParams) -> Option<u64> {
        Some(HEAVY)
    }

    fn check_census(&self, _: &ElectionParams, _: &[CensusEntry]) -> Result<(), ValidityError> {
        Ok(())
    }
}

struct Fixture {
    organizer: UserSigningKey,
    params: ElectionParams,
    trusted: TrustedWardens,
    /// The commitment sums of the counted set, which the certificate's acks sign.
    sums: CommitmentSums,
    /// Every logged package in log order, and the counted ones' digests.
    logged: Vec<LoggedPackage>,
    counted: Vec<Digest>,
    wardens: Vec<WardenSigningKey>,
    data: VerifiedElectionData,
    complaints: DecapsComplaintVerifier,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    Honest,
    /// Batch 1 also holds voter 1's batch-0 package again.
    Replay,
    /// Every final package fails at warden 1, which proves it: nothing is counted.
    Empty,
    /// Batch 1 also holds a signed package of a voter outside the census.
    Outsider,
    /// The organizer's id and signature over a complete election run by trusted wardens 2..5,
    /// not the signed committee 0..3.
    Forged,
}

/// Voter 3's census weight (the others weigh 1).
const HEAVY: u64 = 2;

/// nu = 3, theta = 2 (quorum 3), verified. Batch 0: voters 0, 1, 2; voter 2's package fails at
/// wardens 2 and 3, which prove it (excluded). Batch 1: voter 0 re-votes, voter 3 votes. Tally
/// of the honest fixture: 0 + 1 + 1 = 2.
fn build(variant: Variant) -> Fixture {
    let replay = variant == Variant::Replay;
    let empty = variant == Variant::Empty;
    let mut r = rng(11);
    let organizer = UserSigningKey::generate(&mut r);
    // Voter 4 is not in the census.
    let voters: Vec<UserSigningKey> = (0..5).map(voter_sk).collect();
    let mut census: Vec<CensusEntry> = voters[..4]
        .iter()
        .enumerate()
        .map(|(i, v)| CensusEntry {
            voter_id: voter_id(v.public_key().as_bytes()),
            weight: if i == 3 { HEAVY } else { 1 },
        })
        .collect();
    census.sort_unstable();
    let organizer_pk = organizer.public_key().as_bytes().to_vec();
    let nonce = [0x24u8; 32];
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&organizer_pk, &nonce),
        organizer_nonce: nonce,
        nu: NU,
        theta: 2,
        quorum_q: 2,
        num_fields: 1,
        max_value: 10,
        start: 1_000,
        end: 2_000,
        flags: FLAG_VERIFIED,
        organizer_pk,
        eligibility: Eligibility::Census {
            root: census_root(&census).unwrap(),
            size: census.len() as u32,
        },
        ballot_rules: [0x52; 32],
        committee: (0..usize::from(NU))
            .map(|i| warden_id(&warden_sk(i).public_key()))
            .collect(),
    };
    let mut params = params;
    let organizer_sig = sign_create(&params, &organizer, &mut rng(12)).unwrap();
    let first = if variant == Variant::Forged { 2 } else { 0 };
    params.committee = (first..first + usize::from(NU))
        .map(|i| warden_id(&warden_sk(i).public_key()))
        .collect();
    let wardens: Vec<_> = (first..first + usize::from(NU)).map(warden_sk).collect();
    let seeds: Vec<KemSeed> = (0..NU).map(|_| KemSeed::generate(&mut r)).collect();
    let keys = (1..=NU)
        .map(|i| {
            let k = usize::from(i - 1);
            WardenElectionKey::create(&params, i, &seeds[k], &wardens[k], &mut r).unwrap()
        })
        .collect();
    let key_set = ElectionKeySet {
        params: params.clone(),
        keys,
    };
    let trusted = trusted_all();
    let vks = key_set.verify(&trusted, None).unwrap();
    let matrix = Matrix::for_election(&params.election_id).unwrap();

    let ballot = |r: &mut rand::rngs::ChaCha20Rng, v: usize, vote: u64, bad: &[u8]| {
        let vid = voter_id(voters[v].public_key().as_bytes());
        let weight = if v == 3 { HEAVY } else { 1 };
        let mut p =
            build_package(&vks, &matrix, &vid, weight, vks.params.start, &[vote], r).unwrap();
        for &i in bad {
            p[PackageLayout::new(&params).ct_range(i).unwrap().start] ^= 1;
        }
        p
    };
    let fin: &[u8] = if empty { &[1] } else { &[] };
    let b0 = vec![
        ballot(&mut r, 0, 1, &[]),
        ballot(&mut r, 1, 1, fin),
        ballot(&mut r, 2, 1, &[2, 3]),
    ];
    let mut b1 = vec![ballot(&mut r, 0, 0, fin), ballot(&mut r, 3, 1, fin)];
    if replay {
        b1.push(b0[1].clone());
    }
    if variant == Variant::Outsider {
        b1.push(ballot(&mut r, 4, 1, &[]));
    }
    let batches = [b0, b1];

    let mut log = Vec::new();
    let mut head = vks.genesis;
    for (n, pkgs) in batches.iter().enumerate() {
        let n = n as u32;
        let d_b = batch_digest(&params.election_id, &digests_of(&params, pkgs));
        let k = pkgs.len() as u32;
        let acks = (1..=NU)
            .map(|i| {
                let sk = &wardens[usize::from(i - 1)];
                CustodyAck::create(params.election_id, n, head, d_b, k, i, sk, &mut r).unwrap()
            })
            .collect();
        let log_head = log_head_next(&head, n, &d_b);
        log.push(LogEntryInfo {
            batch_no: n,
            prev_head: head,
            d_b,
            k,
            cert: CustodyCertificate {
                election_id: params.election_id,
                batch_no: n,
                prev_head: head,
                d_b,
                k,
                acks,
            },
            log_head,
        });
        head = log_head;
    }
    let manifest = FinalManifest {
        election_id: params.election_id,
        batch_count: 2,
        manifest_head: head,
    };
    let dks: Vec<KemDecapsKey> = seeds.iter().map(KemDecapsKey::from_seed).collect();
    let mut logged = Vec::new();
    let mut parsed = Vec::new();
    for (n, pkgs) in batches.iter().enumerate() {
        for (pos, p) in pkgs.iter().enumerate() {
            let pkg = parse_full_package(&params, p).unwrap();
            logged.push(LoggedPackage {
                batch_no: n as u32,
                position: pos as u32,
                voter_id: pkg.voter_id,
                digest: pkg.digest(),
                cast_at: pkg.cast_at,
            });
            parsed.push(pkg);
        }
    }
    // Each warden's Ready: the final packages it cannot open, each with a test complaint. The
    // outsider variant logs one voter id over the cap; the fixture counts it all the same.
    let mut uncapped = params.clone();
    uncapped.eligibility = Eligibility::Census {
        root: [0; 32],
        size: 100,
    };
    let finals = final_digests(&uncapped, &logged).unwrap();
    let mut complaints = BTreeMap::new();
    let readys: Vec<Ready> = (1..=NU)
        .map(|i| {
            let k = usize::from(i - 1);
            let ek = &key_set.keys[k].ek;
            let entries = logged
                .iter()
                .zip(&parsed)
                .filter(|(l, pkg)| {
                    finals.contains(&l.digest)
                        && check_full_share(&params, &matrix, i, &dks[k], pkg).is_err()
                })
                .map(|(l, pkg)| {
                    let proof = prove_complaint(
                        &TagComplaintProver,
                        &params,
                        &matrix,
                        i,
                        &seeds[k],
                        ek,
                        pkg,
                        pkg.ct(i).unwrap(),
                    )
                    .unwrap();
                    let e = ReadyEntry {
                        digest: l.digest,
                        proof_digest: complaint_digest(&proof),
                    };
                    complaints.insert((i, l.digest), proof);
                    e
                })
                .collect();
            Ready::create(&manifest, i, entries, &wardens[k], &mut r).unwrap()
        })
        .collect();
    let set = ExclusionSet::from_digests(
        params.election_id,
        head,
        readys.iter().flat_map(|r| r.digests().copied()),
    );
    assert_eq!(set.excluded.len(), if empty { 4 } else { 1 });
    let counted = counted_set(&uncapped, &logged, &set.as_set()).unwrap();
    let csd = counted_set_digest(&params.election_id, &counted);
    let counted_pkgs: Vec<FullPackage> = counted
        .iter()
        .map(|c| parsed[logged.iter().position(|l| l == c).unwrap()].clone())
        .collect();
    let mut sums = CommitmentSums::new(&params);
    for p in &counted_pkgs {
        sums.add(p).unwrap();
    }
    // As the hub serves them: signed by their voters, with each proof for the census weight.
    let mut sr = rng(14);
    let weight = |v: &[u8; 32]| {
        census
            .iter()
            .find(|c| c.voter_id == *v)
            .map_or(1, |c| c.weight)
    };
    let envelopes: Vec<Vec<BallotEnvelope>> = batches
        .iter()
        .map(|pkgs| {
            pkgs.iter()
                .map(|p| {
                    let pkg = parse_full_package(&params, p).unwrap();
                    let v = voters
                        .iter()
                        .find(|v| voter_id(v.public_key().as_bytes()) == pkg.voter_id)
                        .unwrap();
                    let mut env = BallotEnvelope::sign(&params, p.clone(), v, &mut sr).unwrap();
                    env.validity_proof = Some(ballot_tag(&pkg, weight(&pkg.voter_id)));
                    env.package = pkg.package.to_bytes();
                    env
                })
                .collect()
        })
        .collect();
    let proofs_root = ProofsTree::new(counted.iter().map(|c| {
        let env = &envelopes[c.batch_no as usize][c.position as usize];
        (c.digest, common::body_of(env).0)
    }))
    .root();
    let freeze = Freeze {
        election_id: params.election_id,
        batch_count: 2,
        manifest_head: head,
        exclusion_digest: set.exclusion_digest,
        counted_set_digest: csd,
        sums_digest: sums.digest(&params.election_id),
        proofs_root: Some(proofs_root),
    };
    let acks = (1..=NU)
        .map(|i| {
            FreezeAck::create(freeze.clone(), i, &wardens[usize::from(i - 1)], &mut r).unwrap()
        })
        .collect();
    let mut partials = Vec::new();
    // An empty counted set needs no partial.
    for i in (1..=NU).filter(|_| !empty) {
        let k = usize::from(i - 1);
        let sum = opening_sum(&params, &matrix, &seeds[k], i, &counted_pkgs);
        partials.push(
            PartialResult::create(
                params.election_id,
                i,
                head,
                set.exclusion_digest,
                csd,
                &sum,
                &wardens[k],
                &mut r,
            )
            .unwrap(),
        );
    }
    let outcome = if empty {
        wardens_protocol::tally::TallyOutcome {
            tally: vec![0],
            consistency: Consistency::Consistent,
        }
    } else {
        tally_partials(&params, &partials).unwrap()
    };
    let request = FreezeRequest {
        manifest: manifest.clone(),
        set: set.clone(),
        readys,
        counted_set_digest: csd,
        sums_digest: freeze.sums_digest,
        proofs_root,
    };
    let data = ElectionData {
        key_set,
        organizer_sig,
        census,
        log,
        batches: envelopes,
        manifest,
        exclusions: ExclusionsResponse { set: Some(set) },
        result: ResultResponse {
            state: ElectionState::Finished,
            result: Some(ElectionResult {
                election_id: params.election_id,
                tally: outcome.tally,
                consistency: outcome.consistency,
            }),
            partials,
            abstains: Vec::<Abstain>::new(),
        },
    };
    Fixture {
        organizer,
        params,
        trusted,
        sums,
        logged,
        counted: counted.iter().map(|c| c.digest).collect(),
        wardens,
        data: VerifiedElectionData {
            data,
            evidence: TallyEvidence {
                request: Some(request),
                complaints,
                certificate: Some(FreezeCertificate { freeze, acks }),
            },
        },
        complaints: DecapsComplaintVerifier::new(lookup_in(
            seeds.iter().map(|s| *s.as_bytes()).collect(),
        )),
    }
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| build(Variant::Honest))
}

fn check(d: &VerifiedElectionData) -> Result<wardens_sdk::VerifiedOutcome, VerifyError> {
    let f = fixture();
    verify_verified_election_data(d, &f.params.election_id, &f.trusted, &f.complaints, None)
}

/// Keeps the first θ = 2 partials, forges the second (`forge` maps it to the lie, signed by its
/// warden) and publishes the tally they give: with no partial to cross-check against, only its
/// aggregate check can refuse it.
fn theta_with_a_lie(
    result: &mut ResultResponse,
    params: &ElectionParams,
    forge: impl Fn(&PartialResult) -> PartialResult,
) -> u8 {
    result.partials.truncate(2);
    let lie = forge(&result.partials[1]);
    result.partials[1] = lie;
    let outcome = tally_partials(params, &result.partials).unwrap();
    let published = result.result.as_mut().unwrap();
    published.tally = outcome.tally;
    published.consistency = Consistency::NoCrossCheck;
    result.partials[1].index
}

/// Warden `p.index`'s partial with field 0 of `S` moved by one, validly signed.
fn lie_in_s(p: &PartialResult) -> PartialResult {
    let sk = warden_sk(usize::from(p.index - 1));
    forge_partial(p, &shifted_sums(p, 0, Fp::ONE), &p.randomness, &sk)
}

/// Warden `p.index`'s partial with the first coefficient of `R` moved by one, validly signed.
fn lie_in_r(p: &PartialResult) -> PartialResult {
    let sk = warden_sk(usize::from(p.index - 1));
    forge_partial(
        p,
        &shifted_sums(p, 0, Fp::ZERO),
        &shifted_randomness(p, 1),
        &sk,
    )
}

#[test]
fn a_verified_election_verifies_and_can_be_audited() {
    let f = fixture();
    let out = check(&f.data).unwrap();
    assert_eq!(out.tally, vec![2]);
    assert_eq!(out.consistency, Consistency::Consistent);
    let audited = verify_verified_election_data(
        &f.data,
        &f.params.election_id,
        &f.trusted,
        &f.complaints,
        Some(&TagValidator),
    );
    assert_eq!(audited.unwrap().tally, vec![2]);
    // Without its freeze evidence, the check refuses it.
    let bare = VerifiedElectionData {
        data: f.data.data.clone(),
        evidence: TallyEvidence {
            request: None,
            complaints: BTreeMap::new(),
            certificate: None,
        },
    };
    assert_eq!(check(&bare), Err(VerifyError::MissingFreezeRequest));
}

/// The audit checks the proof of every counted package and no other: a counted package held
/// without its proof is `BodyMissing`, one with a bad proof `BallotProof`.
#[test]
fn the_ballot_audit_needs_every_valid_counted_proof() {
    let f = fixture();
    let audit = |d: &VerifiedElectionData| {
        verify_verified_election_data(
            d,
            &f.params.election_id,
            &f.trusted,
            &f.complaints,
            Some(&TagValidator),
        )
    };
    let mut missing = f.data.clone();
    for e in missing.data.batches.iter_mut().flatten() {
        e.validity_proof = None;
    }
    // Voter 1's package (batch 0, position 1) is the first counted one in log order.
    let first = f.logged[1].digest;
    assert_eq!(f.counted.iter().filter(|d| **d == first).count(), 1);
    assert_eq!(
        audit(&missing),
        Err(VerifyError::BodyMissing { digest: first })
    );
    // The plain check needs no proof.
    assert_eq!(check(&missing).unwrap().tally, vec![2]);
    let mut short = f.data.clone();
    short.data.batches[1][1].validity_proof = None;
    assert_eq!(
        audit(&short),
        Err(VerifyError::BodyMissing {
            digest: f.logged[4].digest
        })
    );
    let mut bad = f.data.clone();
    bad.data.batches[0][1].validity_proof = Some(vec![0; 32]);
    assert!(matches!(
        audit(&bad),
        Err(VerifyError::BallotProof { batch_no: 0, .. })
    ));
    // Voter 3 (batch 1, position 1) weighs HEAVY: a proof made for weight 1 fails.
    let mut light = f.data.clone();
    let env = &mut light.data.batches[1][1];
    let pkg = wardens_protocol::package::parse_package(&f.params, &env.package).unwrap();
    env.validity_proof = Some(ballot_tag(&pkg, 1));
    assert!(matches!(
        audit(&light),
        Err(VerifyError::BallotProof { batch_no: 1, .. })
    ));
    // Outside the counted set (superseded, excluded) a proof is neither needed nor read.
    let mut purged = f.data.clone();
    purged.data.batches[0][0].validity_proof = None;
    purged.data.batches[0][2].validity_proof = Some(vec![0; 32]);
    assert_eq!(audit(&purged).unwrap().tally, vec![2]);
}

/// Eligibility is checked for every logged package without any validator: a replaced
/// signature, a key that is not the voter's, and a voter outside the census each fail.
#[test]
fn every_logged_ballot_needs_its_voter_signature_and_census_entry() {
    let f = fixture();
    let mut resigned = f.data.clone();
    let other = resigned.data.batches[1][0].voter_sig.clone();
    resigned.data.batches[0][0].voter_sig = other;
    assert_eq!(
        check(&resigned),
        Err(VerifyError::Ineligible {
            batch_no: 0,
            position: 0,
            error: AdmissionError::BadVoterSignature
        })
    );
    let mut unsigned = f.data.clone();
    unsigned.data.batches[1][1].voter_sig.clear();
    assert_eq!(
        check(&unsigned),
        Err(VerifyError::Ineligible {
            batch_no: 1,
            position: 1,
            error: AdmissionError::BadVoterSignature
        })
    );
    let mut rekeyed = f.data.clone();
    let key = rekeyed.data.batches[0][1].voter_pk.clone();
    rekeyed.data.batches[0][0].voter_pk = key;
    assert_eq!(
        check(&rekeyed),
        Err(VerifyError::Ineligible {
            batch_no: 0,
            position: 0,
            error: AdmissionError::VoterIdMismatch
        })
    );
    let outsider = build(Variant::Outsider);
    assert_eq!(
        verify_verified_election_data(
            &outsider.data,
            &outsider.params.election_id,
            &outsider.trusted,
            &outsider.complaints,
            None
        ),
        Err(VerifyError::Ineligible {
            batch_no: 1,
            position: 2,
            error: AdmissionError::NotInCensus
        })
    );
}

#[test]
fn a_replayed_package_in_the_log_is_rejected() {
    let replayed = build(Variant::Replay);
    assert_eq!(
        verify_verified_election_data(
            &replayed.data,
            &replayed.params.election_id,
            &replayed.trusted,
            &replayed.complaints,
            None
        ),
        Err(VerifyError::RepeatedPackage {
            batch_no: 1,
            position: 2
        })
    );
}

#[test]
fn every_published_partial_needs_a_valid_aggregate() {
    let f = fixture();
    let p = &f.data.data.result.partials[2];
    let sk = warden_sk(2);
    let mut other_set = p.clone();
    other_set.counted_set_digest = [0xCD; 32];
    let forged = [
        lie_in_s(p),
        lie_in_r(p),
        // `R` past the norm bound `|C|·127`.
        forge_partial(
            p,
            &shifted_sums(p, 0, Fp::ZERO),
            &shifted_randomness(p, 1000),
            &sk,
        ),
        // The warden's true aggregate, signed over another counted set.
        forge_partial(
            &other_set,
            &shifted_sums(p, 0, Fp::ZERO),
            &p.randomness,
            &sk,
        ),
    ];
    for lie in forged {
        let mut d = f.data.clone();
        d.data.result.partials[2] = lie;
        assert!(matches!(
            check(&d),
            Err(VerifyError::BadAggregate { index: 3, .. })
        ));
    }
    // A broken signature fails before any aggregate.
    let mut unsigned = f.data.clone();
    unsigned.data.result.partials[2].sig[7] ^= 1;
    assert!(matches!(
        check(&unsigned),
        Err(VerifyError::Tally(TallyError::Signature(_)))
    ));
}

#[test]
fn exactly_theta_valid_aggregates_give_the_tally() {
    let f = fixture();
    let mut d = f.data.clone();
    d.data.result.partials.pop();
    d.data.result.result.as_mut().unwrap().consistency = Consistency::NoCrossCheck;
    let out = check(&d).unwrap();
    assert_eq!(
        (out.tally, out.consistency),
        (vec![2], Consistency::NoCrossCheck)
    );
}

/// θ partials, one a validly signed lie whose tally is the published one: no cross-check exists,
/// and the aggregate check refuses it, in this fixture's election and in the shared one.
#[test]
fn forged_aggregate_is_rejected_in_both_fixtures() {
    let f = fixture();
    let plain = common::election();
    for lie in [lie_in_s, lie_in_r] {
        let mut d = f.data.clone();
        let i = theta_with_a_lie(&mut d.data.result, &f.params, lie);
        assert!(matches!(
            check(&d),
            Err(VerifyError::BadAggregate { index, .. }) if index == i
        ));
        let mut d = plain.data.clone();
        let i = theta_with_a_lie(&mut d.result, &plain.params, lie);
        assert!(matches!(
            plain.check(&d),
            Err(VerifyError::BadAggregate { index, .. }) if index == i
        ));
    }
}

#[test]
fn one_record_per_index() {
    let f = fixture();
    let mut twice = f.data.clone();
    let p = twice.data.result.partials[0].clone();
    twice.data.result.partials.push(p);
    assert_eq!(check(&twice), Err(VerifyError::DuplicateRecord(1)));
    let mut both = f.data.clone();
    let p = &both.data.result.partials[0];
    let a = Abstain::create(
        p.election_id,
        1,
        p.manifest_head,
        p.exclusion_digest,
        &warden_sk(0),
        &mut rng(7),
    )
    .unwrap();
    both.data.result.abstains.push(a);
    assert_eq!(check(&both), Err(VerifyError::DuplicateRecord(1)));
}

#[test]
fn certificate_and_packages_must_match_the_log() {
    let f = fixture();
    let mut swapped = f.data.clone();
    swapped.data.batches[0].swap(0, 1);
    assert_eq!(check(&swapped), Err(VerifyError::BatchDataMismatch(0)));
    // A package changed after signing fails `D_b` and its voter's signature: `D_b` comes first.
    let mut altered = f.data.clone();
    let pkg = &mut altered.data.batches[0][0].package;
    *pkg.last_mut().unwrap() ^= 1;
    assert_eq!(check(&altered), Err(VerifyError::BatchDataMismatch(0)));
    let mut none = f.data.clone();
    none.evidence.certificate = None;
    assert_eq!(check(&none), Err(VerifyError::MissingFreezeCertificate));
    // Valid acks of every warden, over another counted set.
    let mut other = f.data.clone();
    let mut freeze = other.evidence.certificate.as_ref().unwrap().freeze.clone();
    freeze.counted_set_digest = [0; 32];
    let acks = (1..=NU)
        .map(|i| {
            FreezeAck::create(
                freeze.clone(),
                i,
                &warden_sk(usize::from(i - 1)),
                &mut rng(8),
            )
            .unwrap()
        })
        .collect();
    other.evidence.certificate = Some(FreezeCertificate { freeze, acks });
    assert_eq!(check(&other), Err(VerifyError::FreezeMismatch));
}

#[test]
fn every_exclusion_needs_a_valid_complaint_in_a_ready_quorum() {
    let f = fixture();
    let mut none = f.data.clone();
    none.evidence.request = None;
    assert_eq!(check(&none), Err(VerifyError::MissingFreezeRequest));
    // Wardens 2 and 3 both prove the excluded package: one valid complaint is enough.
    let keys: Vec<_> = f.data.evidence.complaints.keys().copied().collect();
    assert_eq!(keys.len(), 2);
    let mut one_bad = f.data.clone();
    one_bad.evidence.complaints.insert(keys[0], vec![0; 32]);
    assert_eq!(check(&one_bad).unwrap().tally, vec![2]);
    // F2: both replaced by other bytes, both missing, or one missing and the other failing: no
    // listing proves it and one serves no signed blob, so there is no verdict (`incomplete`).
    let d = f.data.evidence.request.as_ref().unwrap().set.excluded[0];
    let mut swapped = f.data.clone();
    for k in &keys {
        swapped.evidence.complaints.insert(*k, vec![0; 32]);
    }
    let unserved = Err(VerifyError::ComplaintMissing { digest: d });
    assert_eq!(check(&swapped).map(|o| o.tally), unserved);
    let mut missing = f.data.clone();
    missing.evidence.complaints.clear();
    assert_eq!(check(&missing).map(|o| o.tally), unserved);
    let id = f.params.election_id;
    let mut one = f.data.clone();
    one.evidence.complaints.remove(&keys[0]);
    assert_eq!(
        verify_verified_election_data(&one, &id, &f.trusted, &Refusing, None).map(|o| o.tally),
        unserved
    );
    // Every listing's signed blob served and failing its check: refuted.
    assert!(matches!(
        verify_verified_election_data(&f.data, &id, &f.trusted, &Refusing, None),
        Err(VerifyError::Tally(TallyError::BadComplaint { .. }))
    ));
    // One Ready fewer than the quorum.
    let mut few = f.data.clone();
    few.evidence.request.as_mut().unwrap().readys.pop();
    assert!(matches!(
        check(&few),
        Err(VerifyError::Tally(TallyError::TooFewReadys {
            got: 2,
            need: 3
        }))
    ));
    // A request whose set is not the published one.
    let mut other = f.data.clone();
    other
        .evidence
        .request
        .as_mut()
        .unwrap()
        .set
        .excluded
        .clear();
    assert_eq!(check(&other), Err(VerifyError::FreezeMismatch));
}

#[test]
fn an_empty_counted_set_gives_a_zero_tally_without_partials() {
    let f = build(Variant::Empty);
    let run = |d: &VerifiedElectionData| {
        verify_verified_election_data(d, &f.params.election_id, &f.trusted, &f.complaints, None)
    };
    let out = run(&f.data).unwrap();
    assert_eq!((out.tally, out.partials, out.excluded), (vec![0], 0, 4));
    let mut nonzero = f.data.clone();
    nonzero.data.result.result.as_mut().unwrap().tally = vec![1];
    assert_eq!(run(&nonzero), Err(VerifyError::ResultMismatch));
    // Only an empty counted set does without partials.
    let mut honest = fixture().data.clone();
    honest.data.result.partials.clear();
    honest.data.result.result.as_mut().unwrap().tally = vec![0];
    assert_eq!(
        check(&honest),
        Err(VerifyError::Tally(TallyError::NotEnoughPartials))
    );
}

/// The voter's key-set fetch and the verified-election verifier against a hub at `url`.
async fn online(
    f: &Fixture,
    url: &str,
) -> (
    Result<(), SdkError>,
    Result<wardens_sdk::VerifiedOutcome, SdkError>,
) {
    let id = f.params.election_id;
    let c = HubClient::new(url, std::time::Duration::from_secs(30)).unwrap();
    let keys = fetch_verified_key_set(&c, &id, &f.trusted)
        .await
        .map(|_| ());
    let out = verify_verified_election(&c, &id, &f.trusted, &f.complaints, None).await;
    (keys, out)
}

#[tokio::test]
async fn a_forged_committee_under_the_real_id_is_refused() {
    let real = fixture();
    let forged = build(Variant::Forged);
    let id = real.params.election_id;
    assert_eq!(forged.params.election_id, id);
    assert_ne!(forged.params.committee, real.params.committee);
    let refused = |r: Result<wardens_sdk::VerifiedOutcome, VerifyError>| {
        matches!(r, Err(VerifyError::OrganizerSignature(_)))
    };
    let offline = |d: &VerifiedElectionData| {
        verify_verified_election_data(d, &id, &forged.trusted, &forged.complaints, None)
    };
    assert!(refused(offline(&forged.data)));
    let (url, _) = common::serve_election(&forged.data.data, Some(&forged.data.evidence)).await;
    let (keys, out) = online(&forged, &url).await;
    assert!(matches!(
        keys,
        Err(SdkError::Verify(VerifyError::OrganizerSignature(_)))
    ));
    assert!(matches!(
        out,
        Err(SdkError::Verify(VerifyError::OrganizerSignature(_)))
    ));

    // The signature is the only thing missing: signed over the forged params, all of it passes.
    let mut signed = forged.data.clone();
    signed.data.organizer_sig =
        sign_create(&forged.params, &forged.organizer, &mut rng(13)).unwrap();
    assert_eq!(offline(&signed).unwrap().tally, vec![2]);
    let (url, _) = common::serve_election(&signed.data, Some(&signed.evidence)).await;
    let (keys, out) = online(&forged, &url).await;
    keys.unwrap();
    assert_eq!(out.unwrap().tally, vec![2]);
}

#[test]
fn offline_data_of_another_verified_election_is_refused() {
    let f = fixture();
    assert_eq!(
        verify_verified_election_data(&f.data, &[0x77; 32], &f.trusted, &f.complaints, None),
        Err(VerifyError::WrongElection)
    );
}

/// A `ComplaintVerifier` that counts its calls.
/// Refuses every complaint it is asked to check.
struct Refusing;

impl wardens_protocol::complaint::ComplaintVerifier for Refusing {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &wardens_crypto::Ciphertext,
        _: &wardens_protocol::Digest,
        _: &wardens_protocol::complaint::ComplaintClaim,
        _: &[u8],
    ) -> Result<(), wardens_protocol::complaint::ComplaintError> {
        Err(wardens_protocol::complaint::ComplaintError::Invalid(
            "refused".into(),
        ))
    }
}

struct Counting<'a>(&'a DecapsComplaintVerifier, std::sync::atomic::AtomicUsize);

impl wardens_protocol::complaint::ComplaintVerifier for Counting<'_> {
    fn verify(
        &self,
        params: &ElectionParams,
        index: u8,
        ek: &[u8],
        ct: &wardens_crypto::Ciphertext,
        ctx: &wardens_protocol::Digest,
        claim: &wardens_protocol::complaint::ComplaintClaim,
        proof: &[u8],
    ) -> Result<(), wardens_protocol::complaint::ComplaintError> {
        self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.0.verify(params, index, ek, ct, ctx, claim, proof)
    }
}

/// The hub's Ready list is bounded and distinct before any Ready or batch is fetched, and the
/// Ready signatures are checked before any complaint proof.
#[tokio::test]
async fn ready_lists_and_signatures_come_before_batches_and_complaints() {
    use std::sync::atomic::Ordering;
    let f = fixture();
    let id = f.params.election_id;
    let readys = &f.data.evidence.request.as_ref().unwrap().readys;
    let (r0, r1, r2) = (&readys[0], &readys[1], &readys[2]);
    for listed in [
        vec![r0.clone(), r0.clone(), r1.clone()],
        vec![r0.clone(), r1.clone(), r2.clone(), r0.clone()],
    ] {
        let mut ev = f.data.evidence.clone();
        ev.request.as_mut().unwrap().readys = listed;
        let (url, fetches) = common::serve_election(&f.data.data, Some(&ev)).await;
        let (_, out) = online(f, &url).await;
        assert!(matches!(out, Err(SdkError::InvalidInput(_))), "{out:?}");
        assert_eq!(fetches.load(Ordering::Relaxed), 0);
    }

    // Warden 2's Ready, which lists the excluded package, altered after signing.
    let mut ev = f.data.evidence.clone();
    ev.request.as_mut().unwrap().readys[1].sig[0] ^= 1;
    let counting = Counting(&f.complaints, Default::default());
    let (url, _) = common::serve_election(&f.data.data, Some(&ev)).await;
    let c = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
    let out = verify_verified_election(&c, &id, &f.trusted, &counting, None).await;
    assert!(
        matches!(
            out,
            Err(SdkError::Verify(VerifyError::Tally(TallyError::Signature(
                _
            ))))
        ),
        "{out:?}"
    );
    let mut d = f.data.clone();
    d.evidence = ev;
    assert!(matches!(
        verify_verified_election_data(&d, &id, &f.trusted, &counting, None),
        Err(VerifyError::Tally(TallyError::Signature(_)))
    ));
    assert_eq!(counting.1.load(Ordering::Relaxed), 0, "complaint checks");
    // Untouched, the same checker proves the exclusion.
    verify_verified_election_data(&f.data, &id, &f.trusted, &counting, None).unwrap();
    assert!(counting.1.load(Ordering::Relaxed) > 0);
}

/// A complaint fetch that fails is a fetch error, not a verdict; a listing the hub has no proof
/// for (404) moves on to the next listing, and with none served the check is `incomplete`.
#[tokio::test]
async fn a_failed_complaint_fetch_is_not_a_verdict() {
    use wardens_protocol::wire::{ApiError, ErrorCode, encode, routes};
    let f = fixture();
    let id = f.params.election_id;
    let req = f.data.evidence.request.as_ref().unwrap();
    let d = req.set.excluded[0];
    let listed: Vec<u8> = req
        .readys
        .iter()
        .filter(|r| r.entry(&d).is_some())
        .map(|r| r.index)
        .collect();
    assert_eq!(listed, vec![2, 3]);
    let not_found = (
        ErrorCode::NotFound.http_status(),
        encode(&ApiError {
            code: ErrorCode::NotFound,
            detail: String::new(),
            batch_errors: Vec::new(),
        })
        .unwrap(),
    );
    let serve_with = |first: (u16, Vec<u8>)| {
        let mut m = common::election_routes(&f.data.data, Some(&f.data.evidence));
        m.insert(format!("GET {}", routes::complaint(&id, 2, &d)), first);
        common::serve(common::static_routes(m))
    };
    let url = serve_with((503, b"proxy down".to_vec())).await;
    let c = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
    let out = verify_verified_election(&c, &id, &f.trusted, &f.complaints, None).await;
    assert!(
        matches!(out, Err(SdkError::Http { status: 503, .. })),
        "{out:?}"
    );
    let receipt = wardens_sdk::verify_ballot_counted_online(
        &c,
        &id,
        &f.trusted,
        &f.params,
        &d,
        &f.complaints,
        None,
    )
    .await;
    assert!(
        matches!(receipt, Err(SdkError::Http { status: 503, .. })),
        "{receipt:?}"
    );
    let fetched = wardens_sdk::fetch_verified_election_data(&c, &id, false).await;
    assert!(matches!(fetched, Err(SdkError::Http { status: 503, .. })));

    let url = serve_with(not_found.clone()).await;
    let c = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
    let out = verify_verified_election(&c, &id, &f.trusted, &f.complaints, None).await;
    assert_eq!(out.unwrap().tally, vec![2]);
    let receipt = wardens_sdk::verify_ballot_counted_online(
        &c,
        &id,
        &f.trusted,
        &f.params,
        &d,
        &f.complaints,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        receipt,
        Err(wardens_sdk::ReceiptError::NotCounted(
            wardens_sdk::NotCounted::Excluded
        ))
    );
    let fetched = wardens_sdk::fetch_verified_election_data(&c, &id, false)
        .await
        .unwrap();
    assert_eq!(fetched.evidence.complaints.len(), 1);

    // F2: no listing serves its signed blob (404, other bytes): `incomplete`; every signed
    // blob served and failing: refuted.
    for bytes in [false, true] {
        let mut m = common::election_routes(&f.data.data, Some(&f.data.evidence));
        for index in [2, 3] {
            let other = wardens_protocol::wire::ComplaintResponse {
                index,
                digest: d,
                proof: vec![0; 32],
            };
            let answer = match bytes {
                true => (200, encode(&other).unwrap()),
                false => not_found.clone(),
            };
            m.insert(format!("GET {}", routes::complaint(&id, index, &d)), answer);
        }
        let url = common::serve(common::static_routes(m)).await;
        let c = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
        let out = verify_verified_election(&c, &id, &f.trusted, &f.complaints, None).await;
        assert!(
            matches!(out, Err(SdkError::Verify(VerifyError::ComplaintMissing { digest })) if digest == d),
            "{out:?}"
        );
        let out = verify_verified_election(&c, &id, &f.trusted, &Refusing, None).await;
        assert!(
            matches!(
                out,
                Err(SdkError::Verify(VerifyError::ComplaintMissing { .. }))
            ),
            "{out:?}"
        );
    }
    let url = serve_with(not_found).await;
    let c = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
    let out = verify_verified_election(&c, &id, &f.trusted, &Refusing, None).await;
    assert!(
        matches!(
            out,
            Err(SdkError::Verify(VerifyError::ComplaintMissing { .. }))
        ),
        "{out:?}"
    );
    let (url, _) = common::serve_election(&f.data.data, Some(&f.data.evidence)).await;
    let c = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
    let out = verify_verified_election(&c, &id, &f.trusted, &Refusing, None).await;
    assert!(
        matches!(
            out,
            Err(SdkError::Verify(VerifyError::Tally(
                TallyError::BadComplaint { .. }
            )))
        ),
        "{out:?}"
    );
}

/// The light evidence of `receipt` as an honest hub serves it.
fn light(f: &Fixture, receipt: &Digest) -> LightEvidence {
    let d = &f.data;
    LightEvidence {
        key_set: d.data.key_set.clone(),
        organizer_sig: d.data.organizer_sig.clone(),
        certificate: d.evidence.certificate.clone().unwrap(),
        sums: f.sums.encode(),
        proof: CountedTree::new(f.counted.iter().copied()).prove(receipt),
        result: d.data.result.clone(),
    }
}

fn light_check(
    f: &Fixture,
    ev: &LightEvidence,
    receipt: &Digest,
) -> Result<Vec<u64>, ReceiptError> {
    verify_ballot_counted_light_data(&f.trusted, &f.params, receipt, ev).map(|r| r.tally)
}

/// Every logged package, and one never logged: counted for the light check exactly when the
/// full check counts it, with the same tally; otherwise `NotInCountedSet`.
#[test]
fn the_light_check_agrees_with_the_full_check() {
    let f = fixture();
    let mut receipts: Vec<Digest> = f.logged.iter().map(|l| l.digest).collect();
    receipts.push([0xEE; 32]);
    let mut counted = 0;
    for receipt in &receipts {
        let full =
            verify_ballot_counted(&f.trusted, &f.params, receipt, &f.data, &f.complaints, None);
        let light =
            verify_ballot_counted_light_data(&f.trusted, &f.params, receipt, &light(f, receipt));
        match (full, light) {
            (Ok(full), Ok(light)) => {
                assert_eq!(
                    (full.tally, full.consistency),
                    (light.tally, light.consistency)
                );
                assert_eq!(light.counted, f.counted.len() as u64);
                counted += 1;
            }
            (
                Err(ReceiptError::NotFound | ReceiptError::NotCounted(_)),
                Err(ReceiptError::NotCounted(NotCounted::NotInCountedSet)),
            ) => {}
            (full, light) => panic!("full {full:?}, light {light:?}"),
        }
    }
    // Voters 0 (its re-vote) and 1 and 3; voter 0's first package and voter 2's excluded one
    // are not counted.
    assert_eq!(counted, 3);
    assert_eq!(f.counted.len(), 3);
}

/// Sums with warden `index`'s `t1[0]` moved by one: what a partial whose `S[0]` moved by one
/// opens (`lie_in_s`).
fn forged_sums(f: &Fixture, index: u8) -> CommitmentSums {
    let mut bytes = f.sums.encode();
    let lanes = usize::from(f.params.num_fields);
    let slot = wardens_crypto::lattice::Commitment::byte_len(lanes);
    let at = 8 + slot * usize::from(index - 1) + 8 * wardens_crypto::lattice::T0_LEN;
    let v = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let moved = Fp::from_canonical(v).unwrap() + Fp::ONE;
    bytes[at..at + 8].copy_from_slice(&moved.value().to_le_bytes());
    CommitmentSums::decode(&f.params, &bytes).unwrap()
}

/// A dishonest warden publishes a wrong partial and the hub serves sums it opens: the light
/// check refuses unless r wardens signed those sums, and with r signers the full check still
/// refuses (the light check's trust in fewer than r dishonest wardens).
#[test]
fn forged_sums_need_r_signers() {
    let f = fixture();
    let receipt = f.counted[0];
    let honest = light(f, &receipt);
    light_check(f, &honest, &receipt).unwrap();
    let mut lying = honest.clone();
    let index = theta_with_a_lie(&mut lying.result, &f.params, lie_in_s);
    // The lie against the certified sums: refused by its aggregate check.
    assert!(matches!(
        light_check(f, &lying, &receipt),
        Err(ReceiptError::Verify(VerifyError::BadAggregate { index: i, .. })) if i == index
    ));
    let forged = forged_sums(f, index);
    lying.sums = forged.encode();
    // The forged sums against the honest certificate.
    assert_eq!(
        light_check(f, &lying, &receipt),
        Err(ReceiptError::Verify(VerifyError::Tally(
            TallyError::SumsMismatch
        )))
    );
    let mut freeze = honest.certificate.freeze.clone();
    freeze.sums_digest = forged.digest(&f.params.election_id);
    let ack = |i: u8, freeze: &Freeze| {
        FreezeAck::create(
            freeze.clone(),
            i,
            &f.wardens[usize::from(i - 1)],
            &mut rng(90 + i as u64),
        )
        .unwrap()
    };
    // r - 1 signers of the forged sums.
    lying.certificate = FreezeCertificate {
        freeze: freeze.clone(),
        acks: vec![ack(1, &freeze), ack(2, &freeze)],
    };
    assert_eq!(
        light_check(f, &lying, &receipt),
        Err(ReceiptError::Verify(VerifyError::Tally(
            TallyError::IncompleteCertificate { got: 2, need: 3 }
        )))
    );
    // r - 1 signers of the forged sums with an honest ack of the real ones.
    lying
        .certificate
        .acks
        .push(honest.certificate.acks[2].clone());
    assert_eq!(
        light_check(f, &lying, &receipt),
        Err(ReceiptError::Verify(VerifyError::Tally(
            TallyError::FreezeMismatch
        )))
    );
    // r signers: the light check takes the lie, the full check does not.
    lying.certificate.acks[2] = ack(3, &freeze);
    let lied = light_check(f, &lying, &receipt).unwrap();
    assert_ne!(lied, vec![2]);
    let mut full = f.data.clone();
    full.data.result = lying.result.clone();
    full.evidence.certificate = Some(lying.certificate.clone());
    full.evidence.request.as_mut().unwrap().sums_digest = freeze.sums_digest;
    assert_eq!(
        check(&full),
        Err(VerifyError::Tally(TallyError::SumsMismatch))
    );
}

/// A ballot outside the counted set is not counted, and no proof makes it so.
#[test]
fn the_light_check_refuses_a_ballot_not_in_the_counted_set() {
    let f = fixture();
    let superseded = f.logged[0].digest;
    assert!(!f.counted.contains(&superseded));
    let ev = light(f, &superseded);
    assert!(matches!(ev.proof, CountedProof::Absent { .. }));
    assert_eq!(
        light_check(f, &ev, &superseded),
        Err(ReceiptError::NotCounted(NotCounted::NotInCountedSet))
    );
    // A membership path from a tree that also holds it does not open the certified digest.
    let mut wider = f.counted.clone();
    wider.push(superseded);
    let mut forged = ev.clone();
    forged.proof = CountedTree::new(wider).prove(&superseded);
    assert!(matches!(forged.proof, CountedProof::Member(_)));
    assert_eq!(
        light_check(f, &forged, &superseded),
        Err(ReceiptError::Verify(VerifyError::Tally(
            TallyError::BadCountedProof
        )))
    );
    // Nor does another member's path, nor a counted receipt's absence claim.
    let mut other = ev.clone();
    other.proof = CountedTree::new(f.counted.iter().copied()).prove(&f.counted[0]);
    assert_eq!(
        light_check(f, &other, &superseded),
        Err(ReceiptError::Verify(VerifyError::Tally(
            TallyError::BadCountedProof
        )))
    );
    let counted = f.counted[1];
    let mut hidden = light(f, &counted);
    hidden.proof = ev.proof.clone();
    assert_eq!(
        light_check(f, &hidden, &counted),
        Err(ReceiptError::Verify(VerifyError::Tally(
            TallyError::BadCountedProof
        )))
    );
}

/// The light check checks the organizer's signature and the key set, then pins the params to
/// the receipt's, and needs a finished election.
#[test]
fn the_light_check_pins_the_election() {
    let f = fixture();
    let receipt = f.counted[0];
    let ev = light(f, &receipt);
    let mut other = f.params.clone();
    other.max_value += 1;
    // An unsigned receipt with other params says nothing against authenticated data.
    assert_eq!(
        verify_ballot_counted_light_data(&f.trusted, &other, &receipt, &ev),
        Err(ReceiptError::ReceiptParams)
    );
    let mut unsigned = ev.clone();
    unsigned.organizer_sig[0] ^= 1;
    assert!(matches!(
        light_check(f, &unsigned, &receipt),
        Err(ReceiptError::Verify(VerifyError::OrganizerSignature(_)))
    ));
    // Data failing authentication is refused whatever the receipt says.
    assert!(matches!(
        verify_ballot_counted_light_data(&f.trusted, &other, &receipt, &unsigned),
        Err(ReceiptError::Verify(VerifyError::OrganizerSignature(_)))
    ));
    let mut open = ev.clone();
    open.result.state = ElectionState::Tallying;
    open.result.result = None;
    assert_eq!(
        light_check(f, &open, &receipt),
        Err(ReceiptError::NoTally(ElectionState::Tallying))
    );
    let mut wrong = ev.clone();
    wrong.result.result.as_mut().unwrap().tally = vec![3];
    assert_eq!(
        light_check(f, &wrong, &receipt),
        Err(ReceiptError::Verify(VerifyError::ResultMismatch))
    );
}

/// SDK-3: the light check's four reads after the key set go out together; an unfrozen election
/// still reports `MissingFreezeCertificate`, however soon another read fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_light_check_reads_its_evidence_at_once() {
    use common::Handler;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wardens_protocol::wire::{
        CountedProofResponse, FreezeResponse, SumsResponse, decode, encode, routes,
    };
    use wardens_sdk::verify_ballot_counted_light;
    let f = fixture();
    let id = f.params.election_id;
    let receipt = f.counted[0];
    let serve = |unfrozen: bool| {
        let mut m = common::election_routes(&f.data.data, Some(&f.data.evidence));
        let sums = SumsResponse {
            sums: f.sums.encode(),
        };
        m.insert(
            format!("GET {}", routes::sums(&id)),
            (200, encode(&sums).unwrap()),
        );
        let counted = CountedProofResponse {
            proof: CountedTree::new(f.counted.iter().copied()).prove(&receipt),
            body: None,
        };
        let path = format!("GET {}", routes::counted(&id, &receipt));
        m.insert(path, (200, encode(&counted).unwrap()));
        if unfrozen {
            let key = format!("GET {}", routes::freeze(&id));
            let mut fr: FreezeResponse = decode(&m[&key].1).unwrap();
            fr.certificate = None;
            m.insert(key, (200, encode(&fr).unwrap()));
            m.remove(&format!("GET {}", routes::sums(&id)));
        }
        let slow: Vec<String> = [
            routes::freeze(&id),
            routes::sums(&id),
            routes::counted(&id, &receipt),
            routes::result(&id),
        ]
        .into_iter()
        .collect();
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let inner = common::static_routes(m);
        let (n, top) = (now.clone(), most.clone());
        let h: Handler = Arc::new(move |m, p, b| {
            if !slow.iter().any(|s| s == p) {
                return inner(m, p, b);
            }
            top.fetch_max(n.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            // The freeze answers last, so a sooner failure would win if errors were not ordered.
            let ms = if p.ends_with("/freeze") { 400 } else { 200 };
            std::thread::sleep(std::time::Duration::from_millis(ms));
            n.fetch_sub(1, Ordering::SeqCst);
            inner(m, p, b)
        });
        (h, most)
    };
    let (h, most) = serve(false);
    let c = HubClient::new(&common::serve(h).await, std::time::Duration::from_secs(30)).unwrap();
    let out = verify_ballot_counted_light(&c, &id, &f.trusted, &f.params, &receipt).await;
    assert!(matches!(out, Ok(Ok(_))), "{out:?}");
    assert_eq!(most.load(Ordering::SeqCst), 4, "reads in flight at once");
    let (h, _) = serve(true);
    let c = HubClient::new(&common::serve(h).await, std::time::Duration::from_secs(30)).unwrap();
    let out = verify_ballot_counted_light(&c, &id, &f.trusted, &f.params, &receipt).await;
    assert!(
        matches!(
            out,
            Err(SdkError::Verify(VerifyError::MissingFreezeCertificate))
        ),
        "{out:?}"
    );
}

// ------------------------------------------------------------------ proofs from the body route

mod bodies {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use wardens_ballot::testing::DigestBoundProof;
    use wardens_ballot::validator::PolicyValidator;
    use wardens_protocol::package::{BallotEnvelope, public_form};
    use wardens_protocol::tally::LoggedPackage;
    use wardens_protocol::wire::{BatchResponse, decode, encode, routes};
    use wardens_sdk::client::BODY_TRIES;
    use wardens_sdk::{CheckOptions, CheckedElection, HubClient, SdkError, VerifyError};

    use super::common::{
        Election, Handler, body_of, election, election_routes, hub_routes, legacy_evidence, rng,
        serve, serve_with, static_routes, voter_sk,
    };

    type Routes = HashMap<String, (u16, Vec<u8>)>;

    fn client(url: &str) -> HubClient {
        HubClient::new(url, std::time::Duration::from_secs(30)).unwrap()
    }

    fn validator(e: &Election) -> DigestBoundProof {
        let v = DigestBoundProof::new();
        v.register(&e.policy).unwrap();
        v
    }

    /// The full check with ballot proofs against a hub at `url`.
    async fn audit(
        e: &Election,
        url: &str,
    ) -> Result<Result<CheckedElection, VerifyError>, SdkError> {
        let v = validator(e);
        let opts = CheckOptions {
            validator: Some(&v),
            ..CheckOptions::new(&e.complaints)
        };
        wardens_sdk::verify_election_with(&client(url), &e.params.election_id, &e.trusted, opts)
            .await
    }

    async fn audit_routes(
        e: &Election,
        routes: Routes,
    ) -> Result<Result<CheckedElection, VerifyError>, SdkError> {
        audit(e, &serve(static_routes(routes)).await).await
    }

    fn env_of<'a>(e: &'a Election, lp: &LoggedPackage) -> &'a BallotEnvelope {
        &e.data.batches[lp.batch_no as usize][lp.position as usize]
    }

    /// The route key of the body of the package `lp` names.
    fn body_key(e: &Election, lp: &LoggedPackage) -> String {
        let h = body_of(env_of(e, lp)).0;
        format!("GET {}", routes::body(&e.params.election_id, &h))
    }

    /// The fixture's logged packages outside the counted set: voter 1's superseded one and
    /// voter 2's excluded one.
    fn not_counted(e: &Election) -> Vec<(usize, usize)> {
        let counted: Vec<_> = e.counted.iter().map(|c| (c.batch_no, c.position)).collect();
        (0..e.data.batches.len())
            .flat_map(|b| (0..e.data.batches[b].len()).map(move |p| (b, p)))
            .filter(|(b, p)| !counted.contains(&(*b as u32, *p as u32)))
            .collect()
    }

    /// AC5: an archive without one counted body gives no verdict and names the package; the
    /// first missing in log order is named, and a refutation found elsewhere comes first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_missing_counted_body_is_incomplete_naming_the_digest() {
        let e = election();
        let (a, b) = (&e.counted[0], &e.counted[2]);
        let mut routes = hub_routes(e);
        routes.remove(&body_key(e, b));
        let r = audit_routes(e, routes.clone()).await;
        assert_eq!(
            r.unwrap().unwrap_err(),
            VerifyError::BodyMissing { digest: b.digest }
        );
        // A purged body answers 410: missing too.
        routes.insert(body_key(e, a), (410, Vec::new()));
        let r = audit_routes(e, routes.clone()).await;
        assert_eq!(
            r.unwrap().unwrap_err(),
            VerifyError::BodyMissing { digest: a.digest }
        );
        let mut lying = e.data.clone();
        let id = e.params.election_id;
        lying.result.result.as_mut().unwrap().tally[0] += 1;
        routes.insert(
            format!("GET {}", routes::result(&id)),
            (200, encode(&lying.result).unwrap()),
        );
        let r = audit_routes(e, routes).await;
        assert_eq!(r.unwrap().unwrap_err(), VerifyError::ResultMismatch);
    }

    /// `e`'s data with the envelope of counted package `lp` signed again by its voter: the same
    /// package and proof in another body.
    fn resigned(e: &Election, lp: &LoggedPackage) -> wardens_sdk::ElectionData {
        let (b, p) = (lp.batch_no as usize, lp.position as usize);
        let full = &e.batch_packages[b][p];
        let voter = (0..4)
            .map(voter_sk)
            .find(|v| wardens_protocol::params::voter_id(v.public_key().as_bytes()) == lp.voter_id)
            .unwrap();
        let mut env =
            BallotEnvelope::sign(&e.params, full.clone(), &voter, &mut rng(0x5B)).unwrap();
        env.validity_proof = env_of(e, lp).validity_proof.clone();
        env.package = public_form(&e.params, full).unwrap();
        assert_ne!(body_of(&env).0, body_of(env_of(e, lp)).0);
        let mut data = e.data.clone();
        data.batches[b][p] = env;
        data
    }

    /// AC5: the hub lists for a counted package a body other than the frozen one, whose proof
    /// verifies: the root does not recompute, and the counted route's path names the package.
    /// Without a usable path the mismatch stands; offline it is the root's mismatch.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_listed_body_hash_that_is_not_the_leaf_is_substituted() {
        let e = election();
        let lp = &e.counted[2];
        let swapped = resigned(e, lp);
        let honest = hub_routes(e);
        let mut routes = election_routes(&swapped, Some(&e.evidence));
        let counted_prefix = format!("GET {}/counted/", routes::election(&e.params.election_id));
        for (k, v) in honest
            .iter()
            .filter(|(k, _)| k.starts_with(&counted_prefix))
        {
            routes.insert(k.clone(), v.clone());
        }
        let policy = format!("GET {}", routes::policy(&e.params.election_id));
        routes.insert(policy.clone(), honest[&policy].clone());
        let r = audit_routes(e, routes.clone()).await;
        assert_eq!(
            r.unwrap().unwrap_err(),
            VerifyError::Substituted { digest: lp.digest }
        );
        // Fetched for an archive, a body must hold the envelope the batch serves.
        let mut mixed = routes.clone();
        let key = format!("GET {}", routes::batch(&e.params.election_id, lp.batch_no));
        mixed.insert(key.clone(), honest[&key].clone());
        let listed: BatchResponse = decode(&routes[&key].1).unwrap();
        let mut served: BatchResponse = decode(&honest[&key].1).unwrap();
        served.body_hashes = listed.body_hashes;
        mixed.insert(key, (200, encode(&served).unwrap()));
        let url = serve(static_routes(mixed)).await;
        let fetched =
            wardens_sdk::fetch_verified_election_data(&client(&url), &e.params.election_id, true)
                .await;
        match fetched {
            Err(SdkError::Verify(VerifyError::BadBody { digest, reason })) => {
                assert_eq!(digest, lp.digest);
                assert!(reason.contains("another envelope"), "{reason}");
            }
            r => panic!("{r:?}"),
        }
        routes.retain(|k, _| !k.starts_with(&counted_prefix));
        let r = audit_routes(e, routes).await;
        assert_eq!(
            r.unwrap().unwrap_err(),
            VerifyError::Tally(wardens_protocol::error::TallyError::ProofsRootMismatch)
        );
        let v = validator(e);
        let offline = wardens_sdk::VerifiedElectionData {
            data: swapped,
            evidence: e.evidence.clone(),
        };
        assert_eq!(
            wardens_sdk::verify_verified_election_data(
                &offline,
                &e.params.election_id,
                &e.trusted,
                &e.complaints,
                Some(&v),
            ),
            Err(VerifyError::Tally(
                wardens_protocol::error::TallyError::ProofsRootMismatch
            ))
        );
    }

    /// AC5: a 503 from the body route is waited out after its `Retry-After`, never a missing
    /// body; one that never ends is a failed fetch after `BODY_TRIES` reads.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_503_body_read_is_retried_not_reported() {
        let e = election();
        let prefix = format!("{}/bodies/", routes::election(&e.params.election_id));
        let busy_until = |n: usize| {
            let inner = static_routes(hub_routes(e));
            let seen: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
            let reads = Arc::new(AtomicUsize::new(0));
            let (p, r) = (prefix.clone(), reads.clone());
            let h: Handler = Arc::new(move |m, path, b| {
                if path.starts_with(&p) {
                    r.fetch_add(1, Ordering::Relaxed);
                    let mut s = seen.lock().unwrap();
                    let k = s.entry(path.to_string()).or_default();
                    *k += 1;
                    if *k <= n {
                        return (503, b"busy".to_vec());
                    }
                }
                inner(m, path, b)
            });
            (h, reads)
        };
        let (h, reads) = busy_until(2);
        let url = serve_with(h, Some(0)).await;
        let checked = audit(e, &url).await.unwrap().unwrap();
        assert_eq!(checked.outcome.tally, e.expected_tally);
        assert_eq!(reads.load(Ordering::Relaxed), 3 * e.counted.len());
        let (h, reads) = busy_until(usize::MAX);
        let url = serve_with(h, Some(0)).await;
        let r = audit(e, &url).await;
        assert!(
            matches!(r, Err(SdkError::Http { status: 503, .. })),
            "{r:?}"
        );
        assert!(reads.load(Ordering::Relaxed) >= BODY_TRIES as usize);
    }

    /// Once the hub purged the bodies outside the counted set, the audit reads the counted
    /// ones only and passes, online and from fetched data.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_counted_proofs_are_checked_after_the_purge() {
        let e = election();
        let id = e.params.election_id;
        let mut routes = hub_routes(e);
        let outside = not_counted(e);
        assert_eq!(outside.len(), 2);
        for &(b, p) in &outside {
            let lp = LoggedPackage {
                batch_no: b as u32,
                position: p as u32,
                ..e.counted[0]
            };
            routes.insert(body_key(e, &lp), (410, Vec::new()));
        }
        let read: Arc<Mutex<Vec<String>>> = Arc::default();
        let inner = static_routes(routes);
        let prefix = format!("{}/bodies/", routes::election(&id));
        let r = read.clone();
        let h: Handler = Arc::new(move |m, path, b| {
            if path.starts_with(&prefix) {
                r.lock().unwrap().push(format!("{m} {path}"));
            }
            inner(m, path, b)
        });
        let url = serve(h).await;
        let checked = audit(e, &url).await.unwrap().unwrap();
        assert_eq!(checked.outcome.tally, e.expected_tally);
        let mut got = read.lock().unwrap().clone();
        got.sort();
        let mut want: Vec<_> = e.counted.iter().map(|lp| body_key(e, lp)).collect();
        want.sort();
        assert_eq!(got, want);

        let fetched = wardens_sdk::fetch_verified_election_data(&client(&url), &id, true)
            .await
            .unwrap();
        for &(b, p) in &outside {
            assert_eq!(fetched.data.batches[b][p].validity_proof, None);
        }
        let v = validator(e);
        let out = wardens_sdk::verify_verified_election_data(
            &fetched,
            &id,
            &e.trusted,
            &e.complaints,
            Some(&v),
        )
        .unwrap();
        assert_eq!(out.tally, e.expected_tally);
        assert!(out.bodies_bound_by_freeze);
    }

    /// AC17 (SDK half): an election frozen under protocol 12 (no `proofs_root`, acks under
    /// `freeze-ack-sums`) verifies with its proofs read by the listed addresses, and says its
    /// bodies are not bound by the freeze; even a body other than the one first served passes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_legacy_freeze_verifies_and_reports_bodies_not_bound() {
        let e = election();
        let id = e.params.election_id;
        let bound = audit_routes(e, hub_routes(e)).await.unwrap().unwrap();
        assert!(bound.outcome.bodies_bound_by_freeze);
        let ev = legacy_evidence(&e.evidence, &e.wardens);
        let policy = format!("GET {}", routes::policy(&id));
        let served = |data: &wardens_sdk::ElectionData| {
            let mut m = election_routes(data, Some(&ev));
            m.insert(policy.clone(), hub_routes(e)[&policy].clone());
            m
        };
        let checked = audit_routes(e, served(&e.data)).await.unwrap().unwrap();
        assert_eq!(checked.outcome.tally, e.expected_tally);
        assert!(!checked.outcome.bodies_bound_by_freeze);
        let other = resigned(e, &e.counted[1]);
        let checked = audit_routes(e, served(&other)).await.unwrap().unwrap();
        assert!(!checked.outcome.bodies_bound_by_freeze);
        let v = validator(e);
        let offline = wardens_sdk::VerifiedElectionData {
            data: e.data.clone(),
            evidence: ev.clone(),
        };
        let out = wardens_sdk::verify_verified_election_data(
            &offline,
            &id,
            &e.trusted,
            &e.complaints,
            Some(&v),
        )
        .unwrap();
        assert!(!out.bodies_bound_by_freeze);
        // Protocol 13 acks do not pass for a freeze without the root they signed.
        let mut downgraded = e.evidence.clone();
        let cert = downgraded.certificate.as_mut().unwrap();
        cert.freeze.proofs_root = None;
        for a in &mut cert.acks {
            a.freeze.proofs_root = None;
        }
        let offline = wardens_sdk::VerifiedElectionData {
            data: e.data.clone(),
            evidence: downgraded,
        };
        assert!(matches!(
            wardens_sdk::verify_verified_election_data(
                &offline,
                &id,
                &e.trusted,
                &e.complaints,
                None,
            ),
            Err(VerifyError::Tally(_))
        ));
    }

    /// Bytes served for a body are checked against its address before anything is decoded: a
    /// valid body of another package at this address, or garbage, is refused for its hash. A
    /// listed address of another package's body opens, and is refused for its package.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_body_that_does_not_hash_to_its_address_is_refused_before_decoding() {
        let e = election();
        let id = e.params.election_id;
        let (a, b) = (&e.counted[0], &e.counted[2]);
        let honest = hub_routes(e);
        let other = body_of(env_of(e, a)).1;
        for bytes in [other, vec![0xA5; 300]] {
            let mut routes = honest.clone();
            routes.insert(body_key(e, b), (200, bytes));
            match audit_routes(e, routes).await.unwrap() {
                Err(VerifyError::BadBody { digest, reason }) => {
                    assert_eq!(digest, b.digest);
                    assert!(reason.contains("hash"), "{reason}");
                }
                r => panic!("{r:?}"),
            }
        }
        let mut routes = honest.clone();
        let key = format!("GET {}", routes::batch(&id, b.batch_no));
        let mut batch: BatchResponse = decode(&routes[&key].1).unwrap();
        batch.body_hashes[b.position as usize] = body_of(env_of(e, a)).0;
        routes.insert(key.clone(), (200, encode(&batch).unwrap()));
        match audit_routes(e, routes.clone()).await.unwrap() {
            Err(VerifyError::BadBody { digest, reason }) => {
                assert_eq!(digest, b.digest);
                assert!(reason.contains("another package"), "{reason}");
            }
            r => panic!("{r:?}"),
        }
        // A listing one address short of its batch's envelopes, before the last batch.
        let key = format!("GET {}", routes::batch(&id, 0));
        let mut first: BatchResponse = decode(&routes[&key].1).unwrap();
        first.body_hashes.pop();
        routes.insert(key, (200, encode(&first).unwrap()));
        assert_eq!(
            audit_routes(e, routes).await.unwrap().unwrap_err(),
            VerifyError::BatchDataMismatch(0)
        );
    }
}
