//! Verified-election checks of the SDK, offline: the freeze request (Ready quorum, complaints,
//! union), the quorum certificate, every package against `D_b`, one package per digest and
//! `(voter_id, nonce)`, one record per index, proven partials and their tally proofs, the empty
//! counted set, and the optional ballot-proof audit.
mod common;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use common::{rng, trusted_all, voter_sk, warden_sk};
use wardens_crypto::{Digest, Fp, KemDecapsKey, KemSeed, UserSigningKey, h};
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, LogEntryInfo, batch_digest, log_head_next, package_digests,
};
use wardens_protocol::ceremony::{ElectionKeySet, WardenElectionKey};
use wardens_protocol::complaint::{Ready, ReadyEntry, complaint_digest, complaint_inputs};
use wardens_protocol::complaint_testing::{DecapsComplaintVerifier, complaint_tag, lookup_in};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{
    Freeze, FreezeAck, FreezeCertificate, FreezeRequest, counted_set_digest,
};
use wardens_protocol::package::{
    BallotEnvelope, Package, PackageLayout, build_package, open_share, parse_package, pkg_digest,
};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, FLAG_VERIFIED, PARAMS_VERSION, TrustedWardens, census_root,
    compute_election_id, voter_id, warden_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{
    Abstain, Consistency, ElectionResult, ExclusionSet, FinalManifest, LoggedPackage,
    PartialResult, accumulate, final_digests, select_counted, tally_partials,
};
use wardens_protocol::tally_proof::{TallyEntry, TallyProofError, TallyVerifier};
use wardens_protocol::validator::{BallotValidator, ValidityError};
use wardens_protocol::wire::{AdmissionError, ExclusionsResponse, ResultResponse};
use wardens_sdk::{
    ElectionData, TallyEvidence, VerifiedElectionData, VerifyError, verify_election_data,
    verify_verified_election_data,
};

const NU: u8 = 3;

/// The tally "proof" the test verifier accepts: a tag over index, counted set and sums.
fn tally_proof(index: u8, csd: &Digest, sums: &[Fp]) -> Vec<u8> {
    let sums: Vec<u8> = sums.iter().flat_map(|s| s.to_le_bytes()).collect();
    h("sdk-test-tally", &[&[index], csd, &sums]).to_vec()
}

struct TagVerifier;

impl TallyVerifier for TagVerifier {
    fn verify(
        &self,
        _: &ElectionParams,
        index: u8,
        csd: &Digest,
        _: &[TallyEntry],
        sums: &[Fp],
        proof: &[u8],
    ) -> Result<(), TallyProofError> {
        (proof == tally_proof(index, csd, sums).as_slice())
            .then_some(())
            .ok_or(TallyProofError::Invalid("tag".into()))
    }
}

/// The ballot "proof" the test validator accepts: a tag over the voter, nonce, `e` and weight.
fn ballot_tag(voter: &[u8; 32], nonce: &[u8; 32], e: &[Fp], weight: u64) -> Vec<u8> {
    let e: Vec<u8> = e.iter().flat_map(|x| x.to_le_bytes()).collect();
    h(
        "sdk-test-ballot",
        &[voter, nonce, &e, &weight.to_le_bytes()],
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
        (proof == Some(ballot_tag(&p.voter_id, &p.nonce, &p.e, weight).as_slice()))
            .then_some(())
            .ok_or(ValidityError::Invalid("tag".into()))
    }
}

struct Fixture {
    params: ElectionParams,
    trusted: TrustedWardens,
    data: VerifiedElectionData,
    /// `(index, counted-set digest, sums)` of each warden, to re-sign partials.
    sums: Vec<Vec<Fp>>,
    csd: Digest,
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
        census_root: census_root(&census).unwrap(),
        census_size: census.len() as u32,
        committee: (0..usize::from(NU))
            .map(|i| warden_id(&warden_sk(i).public_key()))
            .collect(),
    };
    let wardens: Vec<_> = (0..usize::from(NU)).map(warden_sk).collect();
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

    let ballot = |r: &mut rand::rngs::ChaCha20Rng, v: usize, vote: u64, bad: &[u8]| {
        let vid = voter_id(voters[v].public_key().as_bytes());
        let mut p = build_package(&vks, &vid, &[vote], r).unwrap();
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
    let batches = vec![b0, b1];

    let mut log = Vec::new();
    let mut head = vks.genesis;
    for (n, pkgs) in batches.iter().enumerate() {
        let n = n as u32;
        let d_b = batch_digest(&params.election_id, &package_digests(pkgs));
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
            let pkg = parse_package(&params, p).unwrap();
            logged.push(LoggedPackage {
                batch_no: n as u32,
                position: pos as u32,
                voter_id: pkg.voter_id,
                digest: pkg_digest(p),
            });
            parsed.push(pkg);
        }
    }
    // Each warden's Ready: the final packages it cannot open, each with a test complaint.
    let finals = final_digests(&logged);
    let mut complaints = BTreeMap::new();
    let readys: Vec<Ready> = (1..=NU)
        .map(|i| {
            let k = usize::from(i - 1);
            let ek = &key_set.keys[k].ek;
            let entries = logged
                .iter()
                .zip(&parsed)
                .filter(|(l, pkg)| {
                    finals.contains(&l.digest) && open_share(&params, i, &dks[k], pkg).is_err()
                })
                .map(|(l, pkg)| {
                    let (ct, ctx, hi) = complaint_inputs(i, pkg).unwrap();
                    let proof = complaint_tag(i, ek, ct, &ctx, hi);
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
    let counted = select_counted(&logged, &set.as_set());
    let csd = counted_set_digest(&params.election_id, &counted);
    let freeze = Freeze {
        election_id: params.election_id,
        batch_count: 2,
        manifest_head: head,
        exclusion_digest: set.exclusion_digest,
        counted_set_digest: csd,
    };
    let acks = (1..=NU)
        .map(|i| {
            FreezeAck::create(freeze.clone(), i, &wardens[usize::from(i - 1)], &mut r).unwrap()
        })
        .collect();
    let mut partials = Vec::new();
    let mut proofs = Vec::new();
    let mut all_sums = Vec::new();
    // An empty counted set needs no partial.
    for i in (1..=NU).filter(|_| !empty) {
        let k = usize::from(i - 1);
        let mut sums = vec![Fp::ZERO];
        for c in &counted {
            let pkg = &parsed[logged.iter().position(|l| l == c).unwrap()];
            accumulate(&mut sums, &open_share(&params, i, &dks[k], pkg).unwrap());
        }
        let proof = tally_proof(i, &csd, &sums);
        partials.push(
            PartialResult::create_proven(
                params.election_id,
                i,
                head,
                set.exclusion_digest,
                csd,
                &proof,
                &sums,
                &wardens[k],
                &mut r,
            )
            .unwrap(),
        );
        proofs.push((i, proof));
        all_sums.push(sums);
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
    };
    // As the hub serves them: signed by their voters, with each proof for the census weight.
    let weight = |v: &[u8; 32]| {
        census
            .iter()
            .find(|c| c.voter_id == *v)
            .map_or(1, |c| c.weight)
    };
    let batches: Vec<Vec<BallotEnvelope>> = batches
        .iter()
        .map(|pkgs| {
            pkgs.iter()
                .map(|p| {
                    let pkg = parse_package(&params, p).unwrap();
                    let v = voters
                        .iter()
                        .find(|v| voter_id(v.public_key().as_bytes()) == pkg.voter_id)
                        .unwrap();
                    let mut env = BallotEnvelope::sign(p.clone(), v, &mut r).unwrap();
                    let w = weight(&pkg.voter_id);
                    env.validity_proof = Some(ballot_tag(&pkg.voter_id, &pkg.nonce, &pkg.e, w));
                    env
                })
                .collect()
        })
        .collect();
    let data = ElectionData {
        key_set,
        census,
        log,
        manifest,
        exclusions: ExclusionsResponse {
            frozen_reports: Vec::new(),
            late_reports: Vec::new(),
            set: Some(set),
        },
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
        params,
        trusted,
        data: VerifiedElectionData {
            data,
            evidence: TallyEvidence {
                request: Some(request),
                complaints,
                checked_complaints: Default::default(),
                certificate: Some(FreezeCertificate { freeze, acks }),
                batches,
                proofs,
            },
        },
        sums: all_sums,
        csd,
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
    verify_verified_election_data(d, &f.trusted, &TagVerifier, &f.complaints, None)
}

/// Warden `i`'s proven partial over `proof`, signed for the fixture's counted set.
fn proven(f: &Fixture, i: u8, proof: &[u8]) -> PartialResult {
    let set = f.data.data.exclusions.set.as_ref().unwrap();
    PartialResult::create_proven(
        f.params.election_id,
        i,
        set.manifest_head,
        set.exclusion_digest,
        f.csd,
        proof,
        &f.sums[usize::from(i - 1)],
        &warden_sk(usize::from(i - 1)),
        &mut rng(5),
    )
    .unwrap()
}

#[test]
fn a_verified_election_verifies_and_can_be_audited() {
    let f = fixture();
    let out = check(&f.data).unwrap();
    assert_eq!(out.tally, vec![2]);
    assert_eq!(out.consistency, Consistency::Consistent);
    let audited = verify_verified_election_data(
        &f.data,
        &f.trusted,
        &TagVerifier,
        &f.complaints,
        Some(&TagValidator),
    );
    assert_eq!(audited.unwrap().tally, vec![2]);
    // Without its tally evidence, the plain check refuses it.
    assert_eq!(
        verify_election_data(&f.data.data, &f.trusted),
        Err(VerifyError::TallyVerifierRequired)
    );
}

#[test]
fn the_ballot_audit_needs_every_valid_proof() {
    let f = fixture();
    let audit = |d: &VerifiedElectionData| {
        verify_verified_election_data(
            d,
            &f.trusted,
            &TagVerifier,
            &f.complaints,
            Some(&TagValidator),
        )
    };
    let mut missing = f.data.clone();
    for e in missing.evidence.batches.iter_mut().flatten() {
        e.validity_proof = None;
    }
    assert_eq!(audit(&missing), Err(VerifyError::MissingBallotProofs));
    // The plain check needs no proof.
    assert_eq!(check(&missing).unwrap().tally, vec![2]);
    let mut short = f.data.clone();
    short.evidence.batches[1][1].validity_proof = None;
    assert_eq!(audit(&short), Err(VerifyError::MissingBallotProofs));
    let mut bad = f.data.clone();
    bad.evidence.batches[0][2].validity_proof = Some(vec![0; 32]);
    assert!(matches!(
        audit(&bad),
        Err(VerifyError::BallotProof { batch_no: 0, .. })
    ));
    // Voter 3 (batch 1, position 1) weighs HEAVY: a proof made for weight 1 fails.
    let mut light = f.data.clone();
    let env = &mut light.evidence.batches[1][1];
    let pkg = parse_package(&f.params, &env.package).unwrap();
    env.validity_proof = Some(ballot_tag(&pkg.voter_id, &pkg.nonce, &pkg.e, 1));
    assert!(matches!(
        audit(&light),
        Err(VerifyError::BallotProof { batch_no: 1, .. })
    ));
}

/// Eligibility is checked for every logged package without any validator: a replaced
/// signature, a key that is not the voter's, and a voter outside the census each fail.
#[test]
fn every_logged_ballot_needs_its_voter_signature_and_census_entry() {
    let f = fixture();
    let mut resigned = f.data.clone();
    let other = resigned.evidence.batches[1][0].voter_sig.clone();
    resigned.evidence.batches[0][0].voter_sig = other;
    assert_eq!(
        check(&resigned),
        Err(VerifyError::Ineligible {
            batch_no: 0,
            position: 0,
            error: AdmissionError::BadVoterSignature
        })
    );
    let mut unsigned = f.data.clone();
    unsigned.evidence.batches[1][1].voter_sig.clear();
    assert_eq!(
        check(&unsigned),
        Err(VerifyError::Ineligible {
            batch_no: 1,
            position: 1,
            error: AdmissionError::BadVoterSignature
        })
    );
    let mut rekeyed = f.data.clone();
    let key = rekeyed.evidence.batches[0][1].voter_pk.clone();
    rekeyed.evidence.batches[0][0].voter_pk = key;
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
            &outsider.trusted,
            &TagVerifier,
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
            &replayed.trusted,
            &TagVerifier,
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
fn every_published_partial_needs_its_valid_proof() {
    let f = fixture();
    let mut missing = f.data.clone();
    missing.evidence.proofs.retain(|(i, _)| *i != 3);
    assert_eq!(check(&missing), Err(VerifyError::MissingTallyProof(3)));
    // Signed over the proof bytes, but the proof does not verify: the whole check fails.
    let mut wrong = f.data.clone();
    wrong.data.result.partials[1] = proven(f, 2, b"not a proof");
    wrong.evidence.proofs[1] = (2, b"not a proof".to_vec());
    assert!(matches!(
        check(&wrong),
        Err(VerifyError::TallyProof { index: 2, .. })
    ));
    // A plain partial does not pass for a proven one.
    let mut plain = f.data.clone();
    let p = &plain.data.result.partials[0];
    plain.data.result.partials[0] = PartialResult::create(
        p.election_id,
        1,
        p.manifest_head,
        p.exclusion_digest,
        &f.sums[0],
        &warden_sk(0),
        &mut rng(6),
    )
    .unwrap();
    assert!(matches!(
        check(&plain),
        Err(VerifyError::Tally(TallyError::Signature(_)))
    ));
}

#[test]
fn exactly_theta_proven_partials_give_an_unchecked_tally() {
    let f = fixture();
    let mut d = f.data.clone();
    d.data.result.partials.pop();
    d.evidence.proofs.pop();
    d.data.result.result.as_mut().unwrap().consistency = Consistency::Unchecked;
    let out = check(&d).unwrap();
    assert_eq!(
        (out.tally, out.consistency),
        (vec![2], Consistency::Unchecked)
    );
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
    swapped.evidence.batches[0].swap(0, 1);
    assert_eq!(check(&swapped), Err(VerifyError::BatchDataMismatch(0)));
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
    // Both replaced, or both missing: the exclusion is unproven and the election fails.
    let mut swapped = f.data.clone();
    for k in &keys {
        swapped.evidence.complaints.insert(*k, vec![0; 32]);
    }
    assert!(matches!(
        check(&swapped),
        Err(VerifyError::Tally(TallyError::BadComplaint { .. }))
    ));
    let mut missing = f.data.clone();
    missing.evidence.complaints.clear();
    assert!(matches!(
        check(&missing),
        Err(VerifyError::Tally(TallyError::BadComplaint { .. }))
    ));
    // A complaint checked while fetching stands in for the proof.
    let mut fetched = missing.clone();
    let req = fetched.evidence.request.clone().unwrap();
    let (i, e) = req
        .readys
        .iter()
        .find_map(|r| r.unopenable.first().map(|e| (r.index, *e)))
        .unwrap();
    fetched
        .evidence
        .checked_complaints
        .insert((i, e.digest, e.proof_digest));
    assert_eq!(check(&fetched).unwrap().tally, vec![2]);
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
        verify_verified_election_data(d, &f.trusted, &TagVerifier, &f.complaints, None)
    };
    let out = run(&f.data).unwrap();
    assert_eq!((out.tally, out.partials, out.excluded), (vec![0], 0, 4));
    let mut nonzero = f.data.clone();
    nonzero.data.result.result.as_mut().unwrap().tally = vec![1];
    assert_eq!(run(&nonzero), Err(VerifyError::ResultMismatch));
    // Only an empty counted set does without partials.
    let mut honest = fixture().data.clone();
    honest.data.result.partials.clear();
    honest.evidence.proofs.clear();
    honest.data.result.result.as_mut().unwrap().tally = vec![0];
    assert_eq!(
        check(&honest),
        Err(VerifyError::Tally(TallyError::NotEnoughPartials))
    );
}
