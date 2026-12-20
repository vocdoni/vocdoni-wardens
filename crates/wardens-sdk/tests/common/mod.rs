//! Deterministic offline fixtures: a complete finished election built in memory from protocol
//! objects (ceremony, two batches with certificates and fake ballot proofs, Readys with their
//! complaints, set, freeze certificate over the counted bodies, partials, result), plus a minimal
//! fake hub for the HTTP-facing tests that serves each proof from the body route.
#![allow(dead_code)]
use std::collections::BTreeSet;
use std::sync::OnceLock;

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::testing::{TEST_MAX_WEIGHT, fake_proof_of, test_mode, test_policy};
use wardens_crypto::lattice::{Matrix, OpeningSum};
use wardens_crypto::{Digest, Fp, KemDecapsKey, KemSeed, UserSigningKey, WardenSigningKey, share};
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, LogEntryInfo, batch_digest, log_head_next,
};
use wardens_protocol::body::{body_bytes, body_hash};
use wardens_protocol::ceremony::{ElectionKeySet, VerifiedKeySet, WardenElectionKey};
use wardens_protocol::complaint::{Ready, ReadyEntry, complaint_digest, prove_complaint};
use wardens_protocol::complaint_testing::{DecapsComplaintVerifier, TagComplaintProver, lookup_in};
use wardens_protocol::credential::{CspPublicKey, credential_tuple};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{
    Freeze, FreezeAck, FreezeCertificate, FreezeRequest, counted_set_digest, freeze_ack_body,
};
use wardens_protocol::package::{
    BallotEnvelope, FullPackage, PackageLayout, build_package, build_package_from_shares,
    check_full_share, full_pkg_digest, parse_full_package,
};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, FLAG_VERIFIED, PARAMS_VERSION, TrustedWardens,
    census_root, compute_election_id, sign_create, voter_id, warden_id,
};
use wardens_protocol::proofs::ProofsTree;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tags::sig as st;
use wardens_protocol::tally::{
    Abstain, CommitmentSums, ElectionResult, ExclusionSet, FinalManifest, LoggedPackage,
    PartialResult, counted_set, final_digests, partial_body, tally_partials,
};
use wardens_protocol::wire::{ExclusionsResponse, ResultResponse};
use wardens_sdk::{ElectionData, TallyEvidence, VerifiedElectionData};

pub fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

pub const NU: u8 = 3;
pub const THETA: u8 = 2;
pub const NF: u8 = 2;
/// The lane maximum of the test policy (`wardens_ballot::testing::test_mode`), one field a lane.
pub const MAX_VALUE: u64 = TEST_MAX_WEIGHT;

fn warden_key_bytes() -> &'static Vec<Vec<u8>> {
    static KEYS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut r = rng(0xFEED);
        (0..5)
            .map(|_| WardenSigningKey::generate(&mut r).to_bytes().to_vec())
            .collect()
    })
}

pub fn warden_sk(i: usize) -> WardenSigningKey {
    WardenSigningKey::from_bytes(&warden_key_bytes()[i]).unwrap()
}

/// Wardens 0..5 are trusted; the committee of the fixture is 0..NU.
pub fn trusted_all() -> TrustedWardens {
    TrustedWardens::from_public_keys((0..5).map(|i| warden_sk(i).public_key())).unwrap()
}

pub fn voter_sk(i: usize) -> UserSigningKey {
    UserSigningKey::from_seed(&[0x10 + i as u8; 32])
}

/// Voter 3's ballot (batch 1, position 1, votes `[9, 10]`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Last {
    Honest,
    /// Warden 3's shares are moved off the polynomial: three consistent-looking aggregates that
    /// fail the cross-check.
    OffPolynomial,
    /// Field 0 is shared as `9 + 4·MAX_VALUE`, past `max_value`, as an unsound proof would let
    /// through: the tally passes `max_value * min(N, Σ K)`. Every share is on one polynomial.
    OverMax,
    /// Field 0 is shared so that the tally (`3·MAX_VALUE + 15`) passes `max_value * min(N, Σ K)`
    /// but not `max_value * |C|`.
    SlightlyOver,
}

impl Last {
    /// What voter 3 adds to field 0 past its vote.
    fn excess(self) -> u64 {
        match self {
            Last::OverMax => 4 * MAX_VALUE,
            Last::SlightlyOver => 3 * MAX_VALUE - 2,
            _ => 0,
        }
    }
}

pub struct Election {
    pub organizer: UserSigningKey,
    pub voters: Vec<UserSigningKey>,
    pub wardens: Vec<WardenSigningKey>,
    pub seeds: Vec<KemSeed>,
    pub trusted: TrustedWardens,
    pub params: ElectionParams,
    /// The test policy of `params` (one field a lane, fake ballot proofs).
    pub policy: StarkElectionParams,
    /// The organizer's create signature over the params of the committee `0..NU`.
    pub organizer_sig: Vec<u8>,
    pub matrix: Matrix,
    pub key_set: ElectionKeySet,
    pub verified: VerifiedKeySet,
    /// Batch packages, one vec per batch.
    pub batch_packages: Vec<Vec<Vec<u8>>>,
    pub counted: Vec<LoggedPackage>,
    pub csd: Digest,
    pub data: ElectionData,
    /// The freeze request and certificate, and warden 3's complaint against voter 2.
    pub evidence: TallyEvidence,
    /// Checks the fixture's test complaints.
    pub complaints: DecapsComplaintVerifier,
    /// The tally the counted ballots' values give (`Failed(Inconsistent)` publishes none).
    pub expected_tally: Vec<u64>,
    /// CSP mode: the key that signed every logged envelope's credential (weight 1).
    pub csp: Option<UserSigningKey>,
}

static ELECTION: OnceLock<Election> = OnceLock::new();

/// Built once per test binary (SLH-DSA signing is slow); tests clone and tamper.
pub fn election() -> &'static Election {
    ELECTION.get_or_init(|| build_election(Last::Honest))
}

fn flip_ct(params: &ElectionParams, package: &mut [u8], index: u8) {
    let range = PackageLayout::new(params).ct_range(index).unwrap();
    package[range.start] ^= 1;
}

/// Warden `index`'s opening sum over `pkgs`.
pub fn opening_sum(
    params: &ElectionParams,
    matrix: &Matrix,
    seed: &KemSeed,
    index: u8,
    pkgs: &[FullPackage],
) -> OpeningSum {
    let dk = KemDecapsKey::from_seed(seed);
    let mut sum = OpeningSum::new(usize::from(params.num_fields));
    for p in pkgs {
        sum.add(&check_full_share(params, matrix, index, &dk, p).unwrap())
            .unwrap();
    }
    sum
}

/// The parsed packages of `e`'s counted set.
pub fn counted_packages(e: &Election) -> Vec<FullPackage> {
    e.counted
        .iter()
        .map(|c| {
            let bytes = &e.batch_packages[c.batch_no as usize][c.position as usize];
            parse_full_package(&e.params, bytes).unwrap()
        })
        .collect()
}

/// The packages of batch `n` as the hub serves them.
pub fn served_packages(e: &Election, n: usize) -> Vec<Vec<u8>> {
    e.data.batches[n]
        .iter()
        .map(|x| x.package.clone())
        .collect()
}

/// The public forms of full-form `packages`.
pub fn public_of(params: &ElectionParams, packages: &[Vec<u8>]) -> Vec<Vec<u8>> {
    (packages.iter())
        .map(|p| wardens_protocol::package::public_form(params, p).unwrap())
        .collect()
}

/// `pkgDigest` of each of the full-form `packages`.
pub fn digests_of(params: &ElectionParams, packages: &[Vec<u8>]) -> Vec<Digest> {
    (packages.iter())
        .map(|p| full_pkg_digest(params, p).unwrap())
        .collect()
}

/// `p` with `sums` and `randomness` in place of its own, validly signed by `sk`: what a lying
/// warden publishes.
pub fn forge_partial(
    p: &PartialResult,
    sums: &[Fp],
    randomness: &[u8],
    sk: &WardenSigningKey,
) -> PartialResult {
    let body = partial_body(
        &p.election_id,
        p.index,
        &p.manifest_head,
        &p.exclusion_digest,
        &p.counted_set_digest,
        sums,
        randomness,
    );
    PartialResult {
        sums: sums.iter().map(|s| s.value()).collect(),
        randomness: randomness.to_vec(),
        sig: sk.sign(st::PARTIAL, &body, &mut rng(3)).unwrap(),
        ..p.clone()
    }
}

/// `p`'s sums, `field` shifted by `delta`.
pub fn shifted_sums(p: &PartialResult, field: usize, delta: Fp) -> Vec<Fp> {
    let mut sums: Vec<Fp> = p
        .sums
        .iter()
        .map(|&v| Fp::from_canonical(v).unwrap())
        .collect();
    sums[field] += delta;
    sums
}

/// `p`'s encoded `R` with its first coefficient (an i32 LE) moved by `delta`.
pub fn shifted_randomness(p: &PartialResult, delta: i32) -> Vec<u8> {
    let mut r = p.randomness.clone();
    let c = i32::from_le_bytes(r[..4].try_into().unwrap());
    r[..4].copy_from_slice(&c.wrapping_add(delta).to_le_bytes());
    r
}

/// Voter 3's package for `last`: shares of `votes` by warden, some moved by `last`.
fn last_package(
    verified: &VerifiedKeySet,
    matrix: &Matrix,
    vid: &[u8; 32],
    votes: &[u64],
    last: Last,
    r: &mut ChaCha20Rng,
) -> Vec<u8> {
    let params = &verified.params;
    let mut votes = votes.to_vec();
    votes[0] += last.excess();
    let mut rows = vec![Vec::new(); usize::from(params.nu)];
    for v in votes {
        let shares = share(Fp::from_canonical(v).unwrap(), params.theta, params.nu, r).unwrap();
        for (row, s) in rows.iter_mut().zip(shares.iter()) {
            row.push(*s);
        }
    }
    if last == Last::OffPolynomial {
        for s in rows[usize::from(NU) - 1].iter_mut() {
            *s += Fp::ONE;
        }
    }
    let rows: Vec<_> = rows.into_iter().map(Into::into).collect();
    build_package_from_shares(verified, matrix, vid, 1, verified.params.start, &rows, r)
        .unwrap()
        .0
}

pub fn build_election(last: Last) -> Election {
    build_election_with(last, None)
}

/// [`build_election`], in CSP mode with `max_voters` when `csp_max` is set: no census, and each
/// logged envelope carries a weight-1 credential. The four voters may be over the cap.
pub fn build_election_with(last: Last, csp_max: Option<u32>) -> Election {
    build_election_full(last, csp_max, 0)
}

/// The organizer's election id under a committee of the trusted wardens `first..first + NU`,
/// complete and consistent, carrying the organizer's signature over the committee `0..NU`: what
/// a hub and wardens outside the real committee forge (`first > 0`).
pub fn build_forged_election(first: usize) -> Election {
    build_election_full(Last::Honest, None, first)
}

fn build_election_full(last: Last, csp_max: Option<u32>, first: usize) -> Election {
    let mut r = rng(7);
    let organizer = UserSigningKey::generate(&mut r);
    let voters: Vec<UserSigningKey> = (0..4).map(voter_sk).collect();
    let mut census: Vec<CensusEntry> = voters
        .iter()
        .map(|v| CensusEntry::unit(voter_id(v.public_key().as_bytes())))
        .collect();
    census.sort_unstable();
    let organizer_pk = organizer.public_key().as_bytes().to_vec();
    let nonce = [0x42u8; 32];
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&organizer_pk, &nonce),
        organizer_nonce: nonce,
        nu: NU,
        theta: THETA,
        quorum_q: 2,
        num_fields: NF,
        max_value: MAX_VALUE,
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
    let csp = csp_max.map(|max_voters| {
        let csp = UserSigningKey::from_seed(&[0xC5; 32]);
        params.eligibility = Eligibility::Csp {
            csp_pk: CspPublicKey::from_user_key(&csp.public_key()),
            max_voters,
        };
        census.clear();
        csp
    });
    // The rules follow the voter cap, so the policy follows the eligibility.
    test_policy(&mut params);
    let organizer_sig = sign_create(&params, &organizer, &mut rng(8)).unwrap();
    params.committee = (first..first + usize::from(NU))
        .map(|i| warden_id(&warden_sk(i).public_key()))
        .collect();
    let policy = StarkElectionParams::new(params.clone(), test_mode(NF), TEST_MAX_WEIGHT).unwrap();
    // The fixture counts the log whatever the cap; the verifier is what checks it.
    let mut uncapped = params.clone();
    uncapped.eligibility = Eligibility::Census {
        root: [0; 32],
        size: 100,
    };
    let wardens: Vec<WardenSigningKey> = (first..first + usize::from(NU)).map(warden_sk).collect();
    let seeds: Vec<KemSeed> = (0..NU).map(|_| KemSeed::generate(&mut r)).collect();
    let keys = (0..NU)
        .map(|i| {
            WardenElectionKey::create(
                &params,
                i + 1,
                &seeds[usize::from(i)],
                &wardens[usize::from(i)],
                &mut r,
            )
            .unwrap()
        })
        .collect();
    let key_set = ElectionKeySet {
        params: params.clone(),
        keys,
    };
    let trusted = trusted_all();
    let verified = key_set.verify(&trusted, None).unwrap();
    let matrix = Matrix::for_election(&params.election_id).unwrap();

    // Batch 0: voters 0, 1, 2 (voter 2's ct toward warden 3 is corrupted -> excluded).
    // Batch 1: voter 1 re-votes (its final package), voter 3 votes (shared as `last` says).
    let votes: [[u64; 2]; 5] = [[1, 2], [3, 4], [5, 6], [7, 8], [9, 10]];
    let plan: [Vec<(usize, usize, bool)>; 2] = [
        vec![(0, 0, false), (1, 1, false), (2, 2, true)],
        vec![(1, 3, false), (3, 4, false)],
    ];
    let mut batch_packages = Vec::new();
    for batch in &plan {
        let mut pkgs = Vec::new();
        for &(v, vote, corrupt) in batch {
            let vid = voter_id(voters[v].public_key().as_bytes());
            let mut p = if v == 3 && last != Last::Honest {
                last_package(&verified, &matrix, &vid, &votes[vote], last, &mut r)
            } else {
                build_package(
                    &verified,
                    &matrix,
                    &vid,
                    1,
                    verified.params.start,
                    &votes[vote],
                    &mut r,
                )
                .unwrap()
            };
            if corrupt {
                flip_ct(&params, &mut p, 3);
            }
            pkgs.push(p);
        }
        batch_packages.push(pkgs);
    }
    let mut log = Vec::new();
    let mut head = verified.genesis;
    for (n, pkgs) in batch_packages.iter().enumerate() {
        let n = n as u32;
        let d_b = batch_digest(&params.election_id, &digests_of(&params, pkgs));
        let k = pkgs.len() as u32;
        // Acks from wardens 1 and 2 (q = 2) in batch 0, from all three in batch 1.
        let signers: Vec<u8> = if n == 0 { vec![1, 2] } else { vec![1, 2, 3] };
        let acks = signers
            .iter()
            .map(|&i| {
                CustodyAck::create(
                    params.election_id,
                    n,
                    head,
                    d_b,
                    k,
                    i,
                    &wardens[usize::from(i) - 1],
                    &mut r,
                )
                .unwrap()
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
        batch_count: log.len() as u32,
        manifest_head: head,
    };

    let mut logged = Vec::new();
    let mut parsed = Vec::new();
    for (b, pkgs) in batch_packages.iter().enumerate() {
        for (pos, p) in pkgs.iter().enumerate() {
            let pkg = parse_full_package(&params, p).unwrap();
            logged.push(LoggedPackage {
                batch_no: b as u32,
                position: pos as u32,
                voter_id: pkg.voter_id,
                digest: pkg.digest(),
                cast_at: pkg.cast_at,
            });
            parsed.push(pkg);
        }
    }
    // Each warden's Ready: the final packages it cannot open, each with a test complaint. Only
    // warden 3 lists one, voter 2's corrupted package.
    let dks: Vec<KemDecapsKey> = seeds.iter().map(KemDecapsKey::from_seed).collect();
    let finals = final_digests(&uncapped, &logged).unwrap();
    let mut complaints = std::collections::BTreeMap::new();
    let readys: Vec<Ready> = (1..=NU)
        .map(|i| {
            let k = usize::from(i - 1);
            let ek = &key_set.keys[k].ek;
            let entries = (logged.iter().zip(&parsed))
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
                    complaints.insert((i, l.digest), proof.clone());
                    ReadyEntry {
                        digest: l.digest,
                        proof_digest: complaint_digest(&proof),
                    }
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
    assert_eq!(set.excluded.len(), 1);

    let counted = counted_set(&uncapped, &logged, &set.as_set()).unwrap();
    let csd = counted_set_digest(&params.election_id, &counted);
    // Final packages: voter 0 [1, 2], voter 1 re-votes votes[3] = [7, 8], voter 2 is excluded,
    // voter 3 [9, 10] (field 0 moved by `last.excess()`).
    let over = last.excess();
    let expected_tally = vec![1 + 7 + 9 + over, 2 + 8 + 10];
    let pkgs: Vec<FullPackage> = counted
        .iter()
        .map(|lp| {
            let bytes = &batch_packages[lp.batch_no as usize][lp.position as usize];
            parse_full_package(&params, bytes).unwrap()
        })
        .collect();
    let mut sums = CommitmentSums::new(&params);
    for p in &pkgs {
        sums.add(p).unwrap();
    }
    let mut sr = rng(99);
    let batches: Vec<Vec<BallotEnvelope>> = batch_packages
        .iter()
        .map(|pkgs| {
            pkgs.iter()
                .map(|p| {
                    let mut env = signed_by_its_voter(&params, &voters, p, &mut sr);
                    env.validity_proof = fake_proof_of(&params, p);
                    if let Some(csp) = &csp {
                        let vid: [u8; 32] = p[33..65].try_into().unwrap();
                        let tuple = credential_tuple(&params.election_id, &vid, 1);
                        env.csp_sig = Some(csp.sign(st::CSP_CREDENTIAL, &tuple, &mut sr).unwrap());
                    }
                    // Served as the hub logs it: the public form.
                    env.package = public_of(&params, std::slice::from_ref(p)).remove(0);
                    env
                })
                .collect()
        })
        .collect();
    let proofs_root = ProofsTree::new(counted.iter().map(|lp| {
        let env = &batches[lp.batch_no as usize][lp.position as usize];
        (lp.digest, body_of(env).0)
    }))
    .root();
    let freeze = Freeze {
        election_id: params.election_id,
        batch_count: log.len() as u32,
        manifest_head: head,
        exclusion_digest: set.exclusion_digest,
        counted_set_digest: csd,
        sums_digest: sums.digest(&params.election_id),
        proofs_root: Some(proofs_root),
    };
    let freeze_acks = (1..=NU)
        .map(|i| {
            FreezeAck::create(freeze.clone(), i, &wardens[usize::from(i - 1)], &mut r).unwrap()
        })
        .collect();
    let request = FreezeRequest {
        manifest: manifest.clone(),
        set: set.clone(),
        readys,
        counted_set_digest: csd,
        sums_digest: freeze.sums_digest,
        proofs_root,
    };
    let mut partials = Vec::new();
    for i in 1..=NU {
        let k = usize::from(i) - 1;
        let sum = opening_sum(&params, &matrix, &seeds[k], i, &pkgs);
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
    let (state, result) = match tally_partials(&params, &partials) {
        Ok(outcome) => {
            assert_eq!(outcome.tally, expected_tally);
            let result = ElectionResult {
                election_id: params.election_id,
                tally: outcome.tally,
                consistency: outcome.consistency,
            };
            (ElectionState::Finished, Some(result))
        }
        Err(TallyError::Inconsistent) if last == Last::OffPolynomial => {
            (ElectionState::Failed(FailReason::Inconsistent), None)
        }
        Err(e) => panic!("fixture tally: {e}"),
    };
    let result = ResultResponse {
        state,
        result,
        partials,
        abstains: Vec::<Abstain>::new(),
    };
    let data = ElectionData {
        key_set: key_set.clone(),
        organizer_sig: organizer_sig.clone(),
        census,
        log,
        batches,
        manifest,
        exclusions: ExclusionsResponse { set: Some(set) },
        result,
    };
    let evidence = TallyEvidence {
        request: Some(request),
        complaints,
        certificate: Some(FreezeCertificate {
            freeze,
            acks: freeze_acks,
        }),
    };
    let complaints =
        DecapsComplaintVerifier::new(lookup_in(seeds.iter().map(|s| *s.as_bytes()).collect()));
    Election {
        organizer,
        voters,
        wardens,
        seeds,
        trusted,
        params,
        policy,
        organizer_sig,
        matrix,
        key_set,
        verified,
        batch_packages,
        counted,
        csd,
        data,
        evidence,
        complaints,
        expected_tally,
        csp,
    }
}

impl Election {
    /// The served data with its freeze evidence.
    pub fn vdata(&self) -> VerifiedElectionData {
        VerifiedElectionData {
            data: self.data.clone(),
            evidence: self.evidence.clone(),
        }
    }

    /// `data` with this election's evidence, checked offline without ballot proofs.
    pub fn check(
        &self,
        data: &ElectionData,
    ) -> Result<wardens_sdk::VerifiedOutcome, wardens_sdk::VerifyError> {
        self.check_with(data, &self.evidence)
    }

    /// `data` and `evidence` checked offline without ballot proofs.
    pub fn check_with(
        &self,
        data: &ElectionData,
        evidence: &TallyEvidence,
    ) -> Result<wardens_sdk::VerifiedOutcome, wardens_sdk::VerifyError> {
        let d = VerifiedElectionData {
            data: data.clone(),
            evidence: evidence.clone(),
        };
        wardens_sdk::verify_verified_election_data(
            &d,
            &self.params.election_id,
            &self.trusted,
            &self.complaints,
            None,
        )
    }
}

/// The envelopes of `batch` as the hub serves them (the public form).
pub fn envelopes(e: &Election, batch: usize) -> Vec<BallotEnvelope> {
    e.data.batches[batch].clone()
}

/// The envelopes of `batch` as their voters submitted them (the full form, same signature).
pub fn submitted(e: &Election, batch: usize) -> Vec<BallotEnvelope> {
    (e.data.batches[batch].iter())
        .zip(&e.batch_packages[batch])
        .map(|(env, full)| BallotEnvelope {
            package: full.clone(),
            ..env.clone()
        })
        .collect()
}

/// `package` signed by the voter its header names.
fn signed_by_its_voter(
    params: &ElectionParams,
    voters: &[UserSigningKey],
    package: &[u8],
    r: &mut rand::rngs::ChaCha20Rng,
) -> BallotEnvelope {
    let v = voters
        .iter()
        .find(|v| voter_id(v.public_key().as_bytes()).as_slice() == &package[33..65])
        .expect("a census voter");
    BallotEnvelope::sign(params, package.to_vec(), v, r).unwrap()
}

/// The address and bytes of `env`'s body (its proof included), as the hub stores it.
pub fn body_of(env: &BallotEnvelope) -> (Digest, Vec<u8>) {
    let bytes = body_bytes(env).unwrap();
    (body_hash(&bytes), bytes)
}

/// `ev` as a protocol 12 hub serves it: a freeze without `proofs_root`, its acks signed by
/// `wardens` (committee order) under `freeze-ack-sums`.
pub fn legacy_evidence(ev: &TallyEvidence, wardens: &[WardenSigningKey]) -> TallyEvidence {
    let mut freeze = ev.certificate.as_ref().unwrap().freeze.clone();
    freeze.proofs_root = None;
    let acks = (1..=wardens.len() as u8)
        .map(|i| {
            let body = freeze_ack_body(&freeze, i);
            let sk = &wardens[usize::from(i - 1)];
            FreezeAck {
                freeze: freeze.clone(),
                index: i,
                sig: sk
                    .sign(st::FREEZE_ACK_SUMS, &body, &mut rng(70 + u64::from(i)))
                    .unwrap(),
            }
        })
        .collect();
    TallyEvidence {
        certificate: Some(FreezeCertificate { freeze, acks }),
        ..ev.clone()
    }
}

pub fn distinct(xs: &[[u8; 32]]) -> bool {
    xs.iter().collect::<BTreeSet<_>>().len() == xs.len()
}

// ------------------------------------------------------------------ fake hub

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// `(method, path) -> (status, body)`; handler may use shared state through closures.
pub type Handler = Arc<dyn Fn(&str, &str, &[u8]) -> (u16, Vec<u8>) + Send + Sync>;

/// Minimal HTTP/1.1 server (one request per connection). Returns its base URL.
pub async fn serve(handler: Handler) -> String {
    serve_with(handler, None).await
}

/// `(method, path, lowercased request head, body) -> (status, body)`.
pub type HeadHandler = Arc<dyn Fn(&str, &str, &str, &[u8]) -> (u16, Vec<u8>) + Send + Sync>;

/// `serve`, adding `Retry-After: <secs>` to every 503 when `retry_after` is set.
pub async fn serve_with(handler: Handler, retry_after: Option<u64>) -> String {
    serve_heads(Arc::new(move |m, p, _, b| handler(m, p, b)), retry_after).await
}

/// `serve_with` whose handler also reads the request head (headers included).
pub async fn serve_heads(handler: HeadHandler, retry_after: Option<u64>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let h = handler.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                let (head_end, content_len) = loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                        let cl = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (pos + 4, cl);
                    }
                };
                while buf.len() < head_end + content_len {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let mut it = head.split_whitespace();
                let method = it.next().unwrap_or("").to_string();
                let path = it.next().unwrap_or("").to_string();
                let lower = head.to_lowercase();
                let (status, body) = h(
                    &method,
                    &path,
                    &lower,
                    &buf[head_end..head_end + content_len],
                );
                let extra = match retry_after {
                    Some(secs) if status == 503 => format!("retry-after: {secs}\r\n"),
                    _ => String::new(),
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n{extra}connection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

/// Static routes: `"GET /path" -> (status, body)`; unknown routes answer 404 with a plain body.
pub fn static_routes(routes: HashMap<String, (u16, Vec<u8>)>) -> Handler {
    let routes = Arc::new(Mutex::new(routes));
    Arc::new(move |m, p, _| {
        routes
            .lock()
            .unwrap()
            .get(&format!("{m} {p}"))
            .cloned()
            .unwrap_or((404, b"not found".to_vec()))
    })
}

/// Batch requests a [`serve_election`] hub answered.
pub type Fetches = Arc<std::sync::atomic::AtomicUsize>;

/// A hub serving `data` (and its freeze `evidence`) on every read route, with
/// `organizer_sig` in `GET /election`. Counts the batch requests.
pub async fn serve_election(
    data: &ElectionData,
    evidence: Option<&wardens_sdk::TallyEvidence>,
) -> (String, Fetches) {
    let id = data.key_set.params.election_id;
    let fetches: Fetches = Arc::default();
    let counter = fetches.clone();
    let prefix = format!("{}/batches/", wardens_protocol::wire::routes::election(&id));
    let inner = static_routes(election_routes(data, evidence));
    let handler: Handler = Arc::new(move |meth, path, body| {
        if path.starts_with(&prefix) {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        inner(meth, path, body)
    });
    (serve(handler).await, fetches)
}

/// `e`'s routes as its hub serves them once finished: [`election_routes`] with its freeze
/// evidence and its ballot policy, and the counted route of each counted package.
pub fn hub_routes(e: &Election) -> HashMap<String, (u16, Vec<u8>)> {
    use wardens_protocol::counted::CountedTree;
    use wardens_protocol::wire::{CountedBody, CountedProofResponse, encode, routes};
    let id = e.params.election_id;
    let mut m = election_routes(&e.data, Some(&e.evidence));
    m.insert(
        format!("GET {}", routes::policy(&id)),
        (200, e.policy.encode()),
    );
    let pairs: Vec<(Digest, Digest)> = e
        .counted
        .iter()
        .map(|lp| {
            let env = &e.data.batches[lp.batch_no as usize][lp.position as usize];
            (lp.digest, body_of(env).0)
        })
        .collect();
    let tree = ProofsTree::new(pairs.iter().copied());
    let counted = CountedTree::new(pairs.iter().map(|(d, _)| *d));
    for (d, h) in &pairs {
        let r = CountedProofResponse {
            proof: counted.prove(d),
            body: Some(CountedBody {
                body_hash: *h,
                proofs_path: tree.path(d).unwrap(),
            }),
        };
        m.insert(
            format!("GET {}", routes::counted(&id, d)),
            (200, encode(&r).unwrap()),
        );
    }
    m
}

/// The routes of [`serve_election`].
pub fn election_routes(
    data: &ElectionData,
    evidence: Option<&wardens_sdk::TallyEvidence>,
) -> HashMap<String, (u16, Vec<u8>)> {
    use wardens_protocol::wire::{
        BatchPackagesResponse, BatchResponse, CensusResponse, ComplaintResponse, ElectionInfo,
        FreezeResponse, FreezeSummary, LogResponse, ManifestResponse, ReadyResponse, encode,
        routes,
    };
    let id = data.key_set.params.election_id;
    let mut m: HashMap<String, (u16, Vec<u8>)> = HashMap::new();
    let mut put = |path: String, body: Vec<u8>| {
        m.insert(format!("GET {path}"), (200, body));
    };
    let info = ElectionInfo {
        params: data.key_set.params.clone(),
        organizer_sig: data.organizer_sig.clone(),
        state: data.result.state,
        key_set: Some(data.key_set.clone()),
        batch_count: data.log.len() as u32,
        log_head: data.log.last().map(|e| e.log_head),
        close_sig: None,
    };
    put(routes::election(&id), encode(&info).unwrap());
    put(
        routes::manifest(&id),
        encode(&ManifestResponse {
            manifest: data.manifest.clone(),
        })
        .unwrap(),
    );
    put(
        routes::log(&id),
        encode(&LogResponse {
            entries: data.log.clone(),
        })
        .unwrap(),
    );
    put(
        routes::census(&id),
        encode(&CensusResponse {
            census: data.census.clone(),
        })
        .unwrap(),
    );
    put(routes::exclusions(&id), encode(&data.exclusions).unwrap());
    put(routes::result(&id), encode(&data.result).unwrap());
    for (entry, envelopes) in data.log.iter().zip(&data.batches) {
        let n = entry.batch_no;
        let bodies: Vec<(Digest, Vec<u8>)> = envelopes.iter().map(body_of).collect();
        let body_hashes: Vec<Digest> = bodies.iter().map(|(h, _)| *h).collect();
        let bare: Vec<BallotEnvelope> = envelopes
            .iter()
            .map(|e| BallotEnvelope {
                validity_proof: None,
                ..e.clone()
            })
            .collect();
        let full = BatchResponse {
            entry: entry.clone(),
            envelopes: bare.clone(),
            body_hashes: body_hashes.clone(),
        };
        let packages = BatchPackagesResponse {
            entry: entry.clone(),
            envelopes: bare,
            body_hashes,
        };
        put(routes::batch(&id, n), encode(&full).unwrap());
        put(routes::batch_packages(&id, n), encode(&packages).unwrap());
        // An envelope held without its proof has no body on the hub.
        for ((h, bytes), e) in bodies.into_iter().zip(envelopes) {
            if e.validity_proof.is_some() {
                put(routes::body(&id, &h), bytes);
            }
        }
    }
    let certificate = evidence.and_then(|e| e.certificate.clone());
    // A protocol 12 hub's summary has no proofs root.
    let legacy = certificate
        .as_ref()
        .is_some_and(|c| c.freeze.proofs_root.is_none());
    let freeze = FreezeResponse {
        summary: evidence
            .and_then(|e| e.request.as_ref())
            .map(FreezeSummary::of)
            .map(|s| FreezeSummary {
                proofs_root: s.proofs_root.filter(|_| !legacy),
                ..s
            }),
        certificate,
    };
    put(routes::freeze(&id), encode(&freeze).unwrap());
    if let Some(ev) = evidence {
        for r in ev.request.iter().flat_map(|r| &r.readys) {
            let resp = ReadyResponse {
                ready: r.clone(),
                complete: true,
            };
            put(routes::ready(&id, r.index), encode(&resp).unwrap());
        }
        for ((index, digest), proof) in &ev.complaints {
            let resp = ComplaintResponse {
                index: *index,
                digest: *digest,
                proof: proof.clone(),
            };
            put(
                routes::complaint(&id, *index, digest),
                encode(&resp).unwrap(),
            );
        }
    }
    m
}

// ------------------------------------------------------------------ protocol 12 transcripts

/// The protocol 12 encodings of the responses protocol 13 changed.
mod v12 {
    use serde::{Deserialize, Serialize};
    use wardens_crypto::Digest;
    use wardens_protocol::batch::LogEntryInfo;
    use wardens_protocol::counted::CountedProof;
    use wardens_protocol::package::BallotEnvelope;
    use wardens_protocol::tally::{ExclusionSet, FinalManifest};

    #[derive(Serialize, Deserialize)]
    pub struct Batch {
        pub entry: LogEntryInfo,
        pub envelopes: Vec<BallotEnvelope>,
    }

    #[derive(Serialize, Deserialize)]
    pub struct Digests {
        pub entry: LogEntryInfo,
        pub digests: Vec<Digest>,
    }

    #[derive(Serialize, Deserialize)]
    pub struct Freeze {
        pub election_id: [u8; 32],
        pub batch_count: u32,
        pub manifest_head: Digest,
        pub exclusion_digest: Digest,
        pub counted_set_digest: Digest,
        pub sums_digest: Digest,
    }

    #[derive(Serialize, Deserialize)]
    pub struct Ack {
        pub freeze: Freeze,
        pub index: u8,
        pub sig: Vec<u8>,
    }

    #[derive(Serialize, Deserialize)]
    pub struct Certificate {
        pub freeze: Freeze,
        pub acks: Vec<Ack>,
    }

    #[derive(Serialize, Deserialize)]
    pub struct Summary {
        pub manifest: FinalManifest,
        pub set: ExclusionSet,
        pub ready_indices: Vec<u8>,
        pub counted_set_digest: Digest,
        pub sums_digest: Digest,
    }

    #[derive(Serialize, Deserialize)]
    pub struct FreezeResponse {
        pub summary: Option<Summary>,
        pub certificate: Option<Certificate>,
    }

    #[derive(Serialize, Deserialize)]
    pub struct Counted {
        pub proof: CountedProof,
    }

    impl Freeze {
        pub fn upgraded(self) -> wardens_protocol::freeze::Freeze {
            wardens_protocol::freeze::Freeze {
                election_id: self.election_id,
                batch_count: self.batch_count,
                manifest_head: self.manifest_head,
                exclusion_digest: self.exclusion_digest,
                counted_set_digest: self.counted_set_digest,
                sums_digest: self.sums_digest,
                proofs_root: None,
            }
        }
    }
}

/// A transcript recorded from a protocol 12 hub, re-encoded as a protocol 13 hub serves the same
/// election after its upgrade (plan P5): batches without proofs, with each body's address (and
/// route, for a proof the recording holds; `GET /batches/{n}` from its packages route, as the two
/// are one now), the freeze without `proofs_root`, the counted route without a body. A response
/// that already decodes under protocol 13 is kept as it is.
pub fn upgrade_protocol_12(t: &mut wardens_sdk::Transcript) {
    use wardens_protocol::freeze::{FreezeAck, FreezeCertificate};
    use wardens_protocol::wire::{
        BatchDigestsResponse, BatchPackagesResponse, BatchResponse, CountedProofResponse,
        FreezeResponse, decode, encode,
    };
    fn fresh<T: serde::de::DeserializeOwned + serde::Serialize>(b: &[u8]) -> bool {
        decode::<T>(b).is_ok()
    }
    let mut bodies = Vec::new();
    for (path, (status, body)) in t.responses.iter_mut() {
        if *status != 200 {
            continue;
        }
        let last = path.rsplit('/').next().unwrap_or("");
        let batch = path.contains("/batches/");
        if batch && (last == "packages" || last.parse::<u32>().is_ok()) {
            if fresh::<BatchResponse>(body) {
                continue;
            }
            let old: v12::Batch = decode(body).unwrap();
            let body_hashes = old.envelopes.iter().map(|e| body_of(e).0).collect();
            for e in old.envelopes.iter().filter(|e| e.validity_proof.is_some()) {
                let id = &old.entry.cert.election_id;
                let (h, bytes) = body_of(e);
                bodies.push((wardens_protocol::wire::routes::body(id, &h), bytes));
            }
            let envelopes = (old.envelopes.into_iter())
                .map(|e| BallotEnvelope {
                    validity_proof: None,
                    ..e
                })
                .collect();
            *body = if last == "packages" {
                encode(&BatchPackagesResponse {
                    entry: old.entry,
                    envelopes,
                    body_hashes,
                })
            } else {
                encode(&BatchResponse {
                    entry: old.entry,
                    envelopes,
                    body_hashes,
                })
            }
            .unwrap();
        } else if batch && last == "digests" && !fresh::<BatchDigestsResponse>(body) {
            // A protocol 12 recording has no body addresses to list.
            let old: v12::Digests = decode(body).unwrap();
            let body_hashes = vec![[0; 32]; old.digests.len()];
            *body = encode(&BatchDigestsResponse {
                entry: old.entry,
                digests: old.digests,
                body_hashes,
            })
            .unwrap();
        } else if last == "freeze" && !fresh::<FreezeResponse>(body) {
            let old: v12::FreezeResponse = decode(body).unwrap();
            let summary = old.summary.map(|s| wardens_protocol::wire::FreezeSummary {
                manifest: s.manifest,
                set: s.set,
                ready_indices: s.ready_indices,
                counted_set_digest: s.counted_set_digest,
                sums_digest: s.sums_digest,
                proofs_root: None,
            });
            let certificate = old.certificate.map(|c| FreezeCertificate {
                freeze: c.freeze.upgraded(),
                acks: (c.acks.into_iter())
                    .map(|a| FreezeAck {
                        freeze: a.freeze.upgraded(),
                        index: a.index,
                        sig: a.sig,
                    })
                    .collect(),
            });
            *body = encode(&FreezeResponse {
                summary,
                certificate,
            })
            .unwrap();
        } else if path.contains("/counted/") && !fresh::<CountedProofResponse>(body) {
            let old: v12::Counted = decode(body).unwrap();
            *body = encode(&CountedProofResponse {
                proof: old.proof,
                body: None,
            })
            .unwrap();
        }
    }
    for (path, bytes) in bodies {
        t.responses.insert(path, (200, bytes));
    }
    let packages: Vec<(String, (u16, Vec<u8>))> = (t.responses.iter())
        .filter_map(|(p, r)| Some((p.strip_suffix("/packages")?.to_string(), r.clone())))
        .collect();
    for (path, r) in packages {
        t.responses.entry(path).or_insert(r);
    }
}
