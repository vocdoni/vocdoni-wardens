//! Verified-election checks of the SDK, offline: the zero packages, the freeze request (Ready
//! quorum, complaints, union, zero set, min_selected), the selection proof, the quorum
//! certificate, every package against `D_b`, one package per digest and `(handle, nonce)`, one
//! record per index, proven partials and their tally proofs v2, the interpolation from
//! 2 theta - 1 sums, the inclusion of a receipt, and the optional ballot-proof audit.
mod common;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use common::{rng, trusted_all, voter_sk, warden_sk};
use wardens_crypto::{Digest, Fp, KemDecapsKey, KemSeed, SharedKey, UserSigningKey, flag_pad, h};
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, LogEntryInfo, batch_digest, log_head_next, package_digests,
};
use wardens_protocol::ceremony::{ElectionKeySet, FlagKeyAck, WardenElectionKey};
use wardens_protocol::complaint::{Ready, ReadyEntry, complaint_digest, complaint_inputs};
use wardens_protocol::complaint_testing::{DecapsComplaintVerifier, complaint_tag, lookup_in};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{FreezeAck, FreezeCertificate, FreezeRequest};
use wardens_protocol::package::{
    HandleOpening, Package, PackageLayout, build_package, open_share_keyed, parse_package,
    pkg_digest,
};
use wardens_protocol::params::{
    ElectionParams, FLAG_VERIFIED, PARAMS_VERSION, RevoteParams, TrustedWardens, census_root,
    compute_election_id, dummy_root, voter_id, warden_id,
};
use wardens_protocol::selection::{
    SelectionEntry, SelectionProver, SelectionStatement, SelectionWitness, flag_data_digest,
    selection_digest,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{
    Abstain, Consistency, ElectionResult, ExclusionSet, FinalManifest, PartialResult,
    tally_partials,
};
use wardens_protocol::tally_proof::{
    FlaggedEntry, TallyEntry, TallyProver, TallyStatement, ZeroEntry,
};
use wardens_protocol::testing::{
    WitnessSelectionProver, WitnessSelectionVerifier, WitnessTallyProver, WitnessTallyVerifier,
    WitnessZeroProver, WitnessZeroVerifier,
};
use wardens_protocol::validator::{BallotValidator, ValidityError};
use wardens_protocol::wire::{ExclusionsResponse, ResultResponse};
use wardens_protocol::zero::{ZeroPackage, ZeroProver};
use wardens_sdk::{
    BallotInclusion, ElectionData, TallyEvidence, VerifiedElectionData, Verifiers, VerifyError,
    verify_ballot_included, verify_election_data, verify_verified_election_data,
};

const NU: u8 = 4;
const DUMMY: [u8; 32] = [0xD0; 32];

/// The ballot "proof" the test validator accepts: a tag over the handle, nonce and `e`.
fn ballot_tag(voter: &[u8; 32], nonce: &[u8; 32], e: &[Fp]) -> Vec<u8> {
    let e: Vec<u8> = e.iter().flat_map(|x| x.to_le_bytes()).collect();
    h("sdk-test-ballot", &[voter, nonce, &e]).to_vec()
}

struct TagValidator;

impl BallotValidator for TagValidator {
    fn check(
        &self,
        _: &ElectionParams,
        p: &Package,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        (proof == Some(ballot_tag(&p.handle, &p.nonce, &p.e).as_slice()))
            .then_some(())
            .ok_or(ValidityError::Invalid("tag".into()))
    }
}

struct Fixture {
    params: ElectionParams,
    trusted: TrustedWardens,
    data: VerifiedElectionData,
    /// Each warden's sums, to re-sign partials, and the freeze digest they are bound to.
    sums: Vec<Vec<Fp>>,
    fd: Digest,
    complaints: DecapsComplaintVerifier,
    /// Package digests: voter 0's first and last, voter 2's (excluded), the dummy's.
    receipts: [Digest; 4],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    Honest,
    /// Batch 1 also holds voter 1's batch-0 package again.
    Replay,
    /// The (correctly rooted) dummy list holds voter 3's census id.
    Overlap,
}

/// nu = 4, theta = 2 (quorum 3), verified. Batch 0: voters 0, 1, 2; voter 2's package fails at
/// wardens 2 and 3, which prove it (excluded). Batch 1: voter 0 re-votes 0, voter 3 votes,
/// and a dummy votes 1. Counted: voter 0's last, voters 1 and 3; the dummy never counts.
/// Tally 0 + 1 + 1 = 2, n_selected = 3.
fn build(variant: Variant) -> Fixture {
    let mut r = rng(11);
    let organizer = UserSigningKey::generate(&mut r);
    let voters: Vec<UserSigningKey> = (0..4).map(voter_sk).collect();
    let mut census: Vec<[u8; 32]> = voters
        .iter()
        .map(|v| voter_id(v.public_key().as_bytes()))
        .collect();
    census.sort_unstable();
    let dummy = if variant == Variant::Overlap {
        voter_id(voters[3].public_key().as_bytes())
    } else {
        DUMMY
    };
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
        revotes: RevoteParams {
            dummy_root: dummy_root(&[dummy]).unwrap(),
            dummy_count: 1,
            epoch_secs: 1000,
            dummies_min: 1,
            dummies_max: 2,
            max_epoch_intake: 500,
            min_selected: 1,
        },
    };
    let eid = params.election_id;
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

    // Every ballot's opening, in intake order (its sequence number is its position).
    let mut intake: Vec<(Digest, HandleOpening)> = Vec::new();
    let mut ballot = |r: &mut rand::rngs::ChaCha20Rng, vid: [u8; 32], vote: u64, bad: &[u8]| {
        let o = HandleOpening::random(vid, r);
        let mut p = build_package(&vks, &o.handle(&eid), &[vote], r).unwrap();
        for &i in bad {
            p[PackageLayout::new(&params).ct_range(i).unwrap().start] ^= 1;
        }
        intake.push((pkg_digest(&p), o));
        p
    };
    let vid = |v: usize| voter_id(voters[v].public_key().as_bytes());
    let b0 = vec![
        ballot(&mut r, vid(0), 1, &[]),
        ballot(&mut r, vid(1), 1, &[]),
        ballot(&mut r, vid(2), 1, &[2, 3]),
    ];
    let mut b1 = vec![
        ballot(&mut r, vid(0), 0, &[]),
        ballot(&mut r, vid(3), 1, &[]),
        ballot(&mut r, dummy, 1, &[]),
    ];
    if variant == Variant::Replay {
        b1.push(b0[1].clone());
        let o = intake[1].1.clone();
        intake.push((pkg_digest(&b0[1]), o));
    }
    let receipts = [
        pkg_digest(&b0[0]),
        pkg_digest(&b1[0]),
        pkg_digest(&b0[2]),
        pkg_digest(&b1[2]),
    ];
    let batches = vec![b0, b1];

    let mut log = Vec::new();
    let mut head = vks.genesis;
    for (n, pkgs) in batches.iter().enumerate() {
        let n = n as u32;
        let d_b = batch_digest(&eid, &package_digests(pkgs));
        let k = pkgs.len() as u32;
        let acks = (1..=NU)
            .map(|i| {
                let sk = &wardens[usize::from(i - 1)];
                CustodyAck::create(eid, n, head, d_b, k, i, sk, &mut r).unwrap()
            })
            .collect();
        let log_head = log_head_next(&head, n, &d_b);
        log.push(LogEntryInfo {
            batch_no: n,
            prev_head: head,
            d_b,
            k,
            cert: CustodyCertificate {
                election_id: eid,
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
        election_id: eid,
        batch_count: 2,
        manifest_head: head,
    };
    let dks: Vec<KemDecapsKey> = seeds.iter().map(KemDecapsKey::from_seed).collect();
    let flat: Vec<&Vec<u8>> = batches.iter().flatten().collect();
    let parsed: Vec<Package> = flat
        .iter()
        .map(|p| parse_package(&params, p).unwrap())
        .collect();
    // Each warden's Ready: every logged package it cannot open, each with a test complaint.
    let mut complaints = BTreeMap::new();
    let readys: Vec<Ready> = (1..=NU)
        .map(|i| {
            let k = usize::from(i - 1);
            let ek = &key_set.keys[k].ek;
            let mut entries: Vec<ReadyEntry> = flat
                .iter()
                .zip(&parsed)
                .filter(|(_, pkg)| open_share_keyed(&params, i, &dks[k], pkg).is_err())
                .map(|(bytes, pkg)| {
                    let d = pkg_digest(bytes);
                    let (ct, ctx, hi) = complaint_inputs(i, pkg).unwrap();
                    let proof = complaint_tag(i, ek, ct, &ctx, hi);
                    complaints.insert((i, d), proof.clone());
                    ReadyEntry {
                        digest: d,
                        proof_digest: complaint_digest(&proof),
                    }
                })
                .collect();
            entries.sort_by_key(|e| e.digest);
            entries.dedup();
            Ready::create(&manifest, i, entries, &wardens[k], &mut r).unwrap()
        })
        .collect();
    let set =
        ExclusionSet::from_digests(eid, head, readys.iter().flat_map(|r| r.digests().copied()));
    assert_eq!(set.excluded.len(), 1);
    let x = set.as_set();

    // Zero packages, flag keys and the selection.
    let zero: Vec<ZeroPackage> = (1..=NU)
        .map(|d| {
            let (pkg, proof) = WitnessZeroProver.deal(&params, d, &vks.eks).unwrap();
            ZeroPackage::create(&params, d, pkg, proof, &wardens[usize::from(d - 1)], &mut r)
                .unwrap()
        })
        .collect();
    let kfs: Vec<Digest> = (1..=NU).map(|i| [0x70 + i; 32]).collect();
    let tags: Vec<Digest> = (1..=NU)
        .zip(&kfs)
        .map(|(i, k)| wardens_crypto::flag_tag(i, k))
        .collect();
    let flag_keys: Vec<FlagKeyAck> = (1..=NU)
        .map(|i| {
            let k = usize::from(i - 1);
            FlagKeyAck::create(&params, i, tags[k], &wardens[k], &mut r).unwrap()
        })
        .collect();
    let entries: Vec<SelectionEntry> = parsed
        .iter()
        .zip(&flat)
        .map(|(pkg, bytes)| SelectionEntry {
            handle: pkg.handle,
            excluded: x.contains(&pkg_digest(bytes)),
        })
        .collect();
    let openings: Vec<HandleOpening> = intake.iter().map(|(_, o)| o.clone()).collect();
    let seqs: Vec<u64> = (0..openings.len() as u64).collect();
    let dummies = vec![dummy];
    let st = SelectionStatement {
        params: &params,
        entries: &entries,
        census: &census,
        dummies: &dummies,
        flag_tags: &tags,
    };
    let selection = WitnessSelectionProver
        .prove(
            &st,
            &SelectionWitness {
                openings: &openings,
                seqs: &seqs,
                flag_keys: &kfs,
                seed: &[3; 32],
                cancel: &std::sync::atomic::AtomicBool::new(false),
            },
        )
        .unwrap();
    if variant != Variant::Overlap {
        assert_eq!(selection.n_selected, 3);
    }
    let request = FreezeRequest {
        manifest: manifest.clone(),
        set: set.clone(),
        readys,
        selection_digest: selection_digest(&selection.proof),
        flag_digest: flag_data_digest(&eid, NU, &selection.flags),
        n_selected: selection.n_selected,
        zero_set: zero.iter().map(|z| (z.dealer, z.digest())).collect(),
    };
    let freeze = request.freeze();
    let fd = freeze.digest();
    let acks = (1..=NU)
        .map(|i| {
            FreezeAck::create(freeze.clone(), i, &wardens[usize::from(i - 1)], &mut r).unwrap()
        })
        .collect();

    // Each warden's tally v2: flagged entries outside X and the zero packages.
    let mut partials = Vec::new();
    let mut proofs = Vec::new();
    let mut all_sums = Vec::new();
    for i in 1..=NU {
        let k = usize::from(i - 1);
        let mut sums = vec![Fp::ZERO];
        let (mut flagged, mut keys) = (Vec::new(), Vec::<SharedKey>::new());
        for (j, (pkg, e)) in parsed.iter().zip(&entries).enumerate() {
            if e.excluded {
                continue;
            }
            let (shares, key) = open_share_keyed(&params, i, &dks[k], pkg).unwrap();
            let flag = selection.flag(NU, j, i).unwrap();
            let w = flag - flag_pad(i, &kfs[k], j as u64);
            sums[0] += w * shares[0];
            flagged.push(FlaggedEntry {
                k: j as u32,
                entry: TallyEntry::from_package(&params, i, pkg).unwrap(),
                flag,
            });
            keys.push(key);
        }
        let (mut zero_entries, mut zero_keys) = (Vec::new(), Vec::new());
        for z in &zero {
            let pkg = parse_package(&params, &z.package).unwrap();
            let (shares, key) = open_share_keyed(&params, i, &dks[k], &pkg).unwrap();
            sums[0] += shares[0];
            zero_entries.push(ZeroEntry::from_package(&params, i, z.dealer, &pkg).unwrap());
            zero_keys.push(key);
        }
        let statement = TallyStatement {
            params: &params,
            index: i,
            freeze_digest: &fd,
            entries: &flagged,
            zero_entries: &zero_entries,
            flag_tag: &tags[k],
        };
        let proof = WitnessTallyProver
            .prove(&statement, &keys, &zero_keys, &kfs[k], &sums)
            .unwrap();
        partials.push(
            PartialResult::create_proven(
                eid,
                i,
                head,
                set.exclusion_digest,
                fd,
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
    let outcome = tally_partials(&params, &partials).unwrap();
    let ballot_proofs = batches
        .iter()
        .map(|pkgs| {
            pkgs.iter()
                .map(|p| {
                    let pkg = parse_package(&params, p).unwrap();
                    ballot_tag(&pkg.handle, &pkg.nonce, &pkg.e)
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
                election_id: eid,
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
                ballot_proofs: Some(ballot_proofs),
                dummies,
                flag_keys,
                zero_packages: zero,
                selection: Some(selection),
            },
        },
        sums: all_sums,
        fd,
        complaints: DecapsComplaintVerifier::new(lookup_in(
            seeds.iter().map(|s| *s.as_bytes()).collect(),
        )),
        receipts,
    }
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| build(Variant::Honest))
}

fn verifiers<'a>(f: &'a Fixture, validator: Option<&'a dyn BallotValidator>) -> Verifiers<'a> {
    Verifiers {
        tally: &WitnessTallyVerifier,
        complaints: &f.complaints,
        selection: &WitnessSelectionVerifier,
        zero: &WitnessZeroVerifier,
        validator,
    }
}

fn check(d: &VerifiedElectionData) -> Result<wardens_sdk::VerifiedOutcome, VerifyError> {
    let f = fixture();
    verify_verified_election_data(d, &f.trusted, &verifiers(f, None))
}

/// Warden `i`'s proven partial over `proof`, signed for the fixture's freeze.
fn proven(f: &Fixture, i: u8, proof: &[u8]) -> PartialResult {
    let set = f.data.data.exclusions.set.as_ref().unwrap();
    PartialResult::create_proven(
        f.params.election_id,
        i,
        set.manifest_head,
        set.exclusion_digest,
        f.fd,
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
    let audited =
        verify_verified_election_data(&f.data, &f.trusted, &verifiers(f, Some(&TagValidator)));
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
        verify_verified_election_data(d, &f.trusted, &verifiers(f, Some(&TagValidator)))
    };
    let mut missing = f.data.clone();
    missing.evidence.ballot_proofs = None;
    assert_eq!(audit(&missing), Err(VerifyError::MissingBallotProofs));
    let mut short = f.data.clone();
    short.evidence.ballot_proofs.as_mut().unwrap()[1].pop();
    assert!(matches!(
        audit(&short),
        Err(VerifyError::BallotProof { batch_no: 1, .. })
    ));
    let mut bad = f.data.clone();
    bad.evidence.ballot_proofs.as_mut().unwrap()[0][2] = vec![0; 32];
    assert!(matches!(
        audit(&bad),
        Err(VerifyError::BallotProof { batch_no: 0, .. })
    ));
}

#[test]
fn a_replayed_package_in_the_log_is_rejected() {
    let replayed = build(Variant::Replay);
    assert_eq!(
        verify_verified_election_data(
            &replayed.data,
            &replayed.trusted,
            &verifiers(&replayed, None)
        ),
        Err(VerifyError::RepeatedPackage {
            batch_no: 1,
            position: 3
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
fn exactly_2_theta_minus_1_proven_partials_give_an_unchecked_tally() {
    let f = fixture();
    let mut d = f.data.clone();
    d.data.result.partials.truncate(3);
    d.evidence.proofs.truncate(3);
    d.data.result.result.as_mut().unwrap().consistency = Consistency::Unchecked;
    let out = check(&d).unwrap();
    assert_eq!(
        (out.tally, out.consistency),
        (vec![2], Consistency::Unchecked)
    );
    // theta sums are not enough: the flags double the degree.
    d.data.result.partials.truncate(2);
    d.evidence.proofs.truncate(2);
    assert_eq!(
        check(&d),
        Err(VerifyError::Tally(TallyError::NotEnoughPartials))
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
    // Valid acks of every warden, over another selection.
    let mut other = f.data.clone();
    let mut freeze = other.evidence.certificate.as_ref().unwrap().freeze.clone();
    freeze.flag_digest = [0; 32];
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
    // Only the fetch makes a non-empty set of checked complaints, bound to its verifier.
    assert!(missing.evidence.checked_complaints.is_empty());
    // One Ready fewer than the quorum.
    let mut few = f.data.clone();
    few.evidence.request.as_mut().unwrap().readys.truncate(2);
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
fn zero_packages_selection_and_min_selected_are_checked() {
    let f = fixture();
    // Dealer 2 signs a package under its zero handle that shares a vote, not 0: only the zero
    // proof catches it.
    let mut bad = f.data.clone();
    let vks = f.data.data.key_set.verify(&f.trusted, None).unwrap();
    let handle = wardens_crypto::zero_handle(&f.params.election_id, 2);
    let (pkg, w) =
        wardens_protocol::package::build_package_with_witness(&vks, &handle, &[1], &mut rng(9))
            .unwrap();
    let keys: Vec<[u8; 32]> = w.keys.iter().map(|k| *k.as_bytes()).collect();
    let proof = wardens_protocol::wire::encode(&keys).unwrap();
    bad.evidence.zero_packages[1] =
        ZeroPackage::create(&f.params, 2, pkg, proof, &warden_sk(1), &mut rng(9)).unwrap();
    assert!(
        matches!(check(&bad), Err(VerifyError::ZeroPackages(ref why)) if why.contains("share 0")),
        "{:?}",
        check(&bad)
    );
    let mut missing = f.data.clone();
    missing.evidence.zero_packages.pop();
    assert!(matches!(check(&missing), Err(VerifyError::ZeroPackages(_))));
    let mut twice = f.data.clone();
    let z0 = twice.evidence.zero_packages[0].clone();
    twice.evidence.zero_packages[1] = z0;
    assert!(matches!(check(&twice), Err(VerifyError::ZeroPackages(_))));
    // A tampered flag, the selection missing, or a flag-key ack missing.
    let mut flag = f.data.clone();
    let out = flag.evidence.selection.as_mut().unwrap();
    out.flags[0] = (Fp::from_canonical(out.flags[0]).unwrap() + Fp::ONE).value();
    assert_eq!(
        check(&flag),
        Err(VerifyError::Tally(TallyError::SelectionMismatch))
    );
    let mut none = f.data.clone();
    none.evidence.selection = None;
    assert_eq!(check(&none), Err(VerifyError::MissingSelection));
    let mut acks = f.data.clone();
    acks.evidence.flag_keys.pop();
    assert_eq!(check(&acks), Err(VerifyError::FlagKeys));
    // n_selected below min_selected: no valid freeze.
    let mut low = f.data.clone();
    low.evidence.request.as_mut().unwrap().n_selected = 0;
    assert_eq!(
        check(&low),
        Err(VerifyError::Tally(TallyError::BelowMinSelected {
            got: 0,
            min: 1
        }))
    );
}

#[test]
fn a_receipt_is_included_excluded_or_not_found() {
    let f = fixture();
    let inc = |d: &Digest| {
        verify_ballot_included(&f.trusted, &f.params, d, &f.data, &verifiers(f, None)).unwrap()
    };
    // Both of voter 0's packages are entries of the selection; only the proof sees which counts.
    for d in [&f.receipts[0], &f.receipts[1], &f.receipts[3]] {
        assert!(matches!(inc(d), BallotInclusion::Included { .. }), "{d:?}");
    }
    assert_eq!(inc(&f.receipts[2]), BallotInclusion::Excluded);
    assert_eq!(inc(&[0xAB; 32]), BallotInclusion::NotFound);
    let mut other = f.params.clone();
    other.max_value += 1;
    assert_eq!(
        verify_ballot_included(
            &f.trusted,
            &other,
            &f.receipts[0],
            &f.data,
            &verifiers(f, None)
        ),
        Err(VerifyError::ParamsMismatch.into())
    );
}

/// Accepts every selection proof: the checks before it must stand on their own.
struct AcceptAll;

impl wardens_protocol::selection::SelectionVerifier for AcceptAll {
    fn verify(
        &self,
        _: &SelectionStatement<'_>,
        _: &[Fp],
        _: u32,
        _: &[u8],
    ) -> Result<(), wardens_protocol::selection::SelectionError> {
        Ok(())
    }
}

#[test]
fn overlapping_census_and_dummy_lists_are_refused() {
    // RH6 (M2): both lists match their roots, voter 3 is also a dummy, and the injected
    // selection verifier accepts anything: the verification still fails.
    let f = build(Variant::Overlap);
    let vs = Verifiers {
        selection: &AcceptAll,
        ..verifiers(&f, None)
    };
    assert_eq!(
        verify_verified_election_data(&f.data, &f.trusted, &vs),
        Err(VerifyError::Params(
            wardens_protocol::error::ParamsError::DummyInCensus
        ))
    );
}
