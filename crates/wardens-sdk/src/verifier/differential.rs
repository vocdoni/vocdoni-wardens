//! Differential test of the full audit: the shipped stream against the two-pass one kept as the
//! oracle (`check::legacy`), on the same honest and malicious transcripts, with and without the
//! ballot proofs. Both must give the same verdict and error class; online runs must agree too.
#[path = "../../tests/common/mod.rs"]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::mem::{Discriminant, discriminant};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use common::{
    MAX_VALUE, NF, NU, THETA, digests_of, election_routes, opening_sum, rng, serve, trusted_all,
    voter_sk, warden_sk,
};
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::testing::{DigestBoundProof, fake_proof_of, test_policy};
use wardens_ballot::validator::PolicyValidator;
use wardens_crypto::lattice::Matrix;
use wardens_crypto::{KemDecapsKey, KemSeed, UserSigningKey, WardenSigningKey};
use wardens_protocol::batch::{CustodyAck, CustodyCertificate, batch_digest, log_head_next};
use wardens_protocol::ceremony::WardenElectionKey;
use wardens_protocol::complaint::{Ready, complaint_digest, prove_complaint};
use wardens_protocol::complaint_testing::{DecapsComplaintVerifier, TagComplaintProver, lookup_in};
use wardens_protocol::freeze::{Freeze, FreezeAck, counted_set_digest};
use wardens_protocol::package::{
    FullPackage, PackageLayout, build_package, check_full_share, parse_full_package, public_form,
};
use wardens_protocol::params::{
    Eligibility, FLAG_VERIFIED, PARAMS_VERSION, census_root, compute_election_id, sign_create,
    voter_id, warden_id,
};
use wardens_protocol::proofs::ProofsTree;
use wardens_protocol::tally::{
    Abstain, CommitmentSums, ElectionResult, ExclusionSet, PartialResult, TallyOutcome,
    counted_set, final_digests, tally_partials,
};
use wardens_protocol::wire::{BatchPackagesResponse, encode, routes};

use super::*;
use crate::transcript::Transcript;

/// Census voters; voter `CENSUS` is outside the census. The plans use the first `VOTERS`.
const CENSUS: usize = 200;
const VOTERS: usize = 6;

/// What every transcript shares: one election's committee, key set and census.
struct Base {
    params: ElectionParams,
    organizer_sig: Vec<u8>,
    census: Vec<CensusEntry>,
    voters: Vec<UserSigningKey>,
    voter_ids: Vec<VoterId>,
    wardens: Vec<WardenSigningKey>,
    seeds: Vec<KemSeed>,
    key_set: ElectionKeySet,
    verified: VerifiedKeySet,
    matrix: Matrix,
    trusted: TrustedWardens,
    policy: StarkElectionParams,
    complaints: DecapsComplaintVerifier,
}

fn base() -> &'static Base {
    static B: OnceLock<Base> = OnceLock::new();
    B.get_or_init(|| {
        let mut r = rng(0xD1FF);
        let organizer = UserSigningKey::generate(&mut r);
        let voters: Vec<UserSigningKey> = (0..=CENSUS).map(voter_sk).collect();
        let voter_ids: Vec<VoterId> = (voters.iter())
            .map(|v| voter_id(v.public_key().as_bytes()))
            .collect();
        let mut census: Vec<CensusEntry> = voter_ids[..CENSUS]
            .iter()
            .map(|v| CensusEntry::unit(*v))
            .collect();
        census.sort_unstable();
        let organizer_pk = organizer.public_key().as_bytes().to_vec();
        let nonce = [0xD1; 32];
        let mut params = ElectionParams {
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
        let policy = test_policy(&mut params);
        let organizer_sig = sign_create(&params, &organizer, &mut r).unwrap();
        let wardens: Vec<WardenSigningKey> = (0..usize::from(NU)).map(warden_sk).collect();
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
        let verified = key_set.verify(&trusted, None).unwrap();
        let complaints =
            DecapsComplaintVerifier::new(lookup_in(seeds.iter().map(|s| *s.as_bytes()).collect()));
        Base {
            matrix: Matrix::for_election(&params.election_id).unwrap(),
            params,
            organizer_sig,
            census,
            voters,
            voter_ids,
            wardens,
            seeds,
            key_set,
            verified,
            trusted,
            policy,
            complaints,
        }
    })
}

/// One logged package of a plan.
#[derive(Clone, Copy, Debug)]
enum Slot {
    /// `voter`'s package cast `at` seconds after the start with first field `vote`; warden
    /// `bad`'s share is broken, so it is excluded when it is the voter's final package.
    Cast {
        voter: usize,
        at: u64,
        vote: u64,
        bad: Option<u8>,
    },
    /// The package at `(batch, position)` of the plan logged again.
    Again(usize, usize),
}

fn cast(voter: usize, at: u64) -> Slot {
    Slot::Cast {
        voter,
        at,
        vote: 1,
        bad: None,
    }
}

fn broken(voter: usize, at: u64, warden: u8) -> Slot {
    Slot::Cast {
        voter,
        at,
        vote: 2,
        bad: Some(warden),
    }
}

/// What the wardens sign besides their honest Ready lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lie {
    None,
    /// A counted set of the same size with this voter's previous package in place of its final.
    OlderOf(usize),
    /// The sums (and partials) of each voter's last-logged package in place of its final one.
    LastLogged,
}

/// A change to the served data after everything is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Serve {
    Honest,
    SwapBatches(usize, usize),
    SwapInBatch(usize, usize, usize),
    DropEnvelope(usize),
    DropLastBatch,
}

/// The election a plan logs, every signature made by the test committee, as `serve` serves it.
fn build(plan: &[Vec<Slot>], lie: Lie, serve: Serve, seed: u64) -> VerifiedElectionData {
    let b = base();
    let params = &b.params;
    let eid = params.election_id;
    let mut r = rng(seed);
    let mut batches: Vec<Vec<Vec<u8>>> = Vec::new();
    for slots in plan {
        let mut pkgs: Vec<Vec<u8>> = Vec::new();
        for s in slots {
            let p = match *s {
                Slot::Cast {
                    voter,
                    at,
                    vote,
                    bad,
                } => {
                    let vid = b.voter_ids[voter];
                    let at = params.start + at;
                    let mut p =
                        build_package(&b.verified, &b.matrix, &vid, 1, at, &[vote, 1], &mut r)
                            .unwrap();
                    if let Some(i) = bad {
                        p[PackageLayout::new(params).ct_range(i).unwrap().start] ^= 1;
                    }
                    p
                }
                Slot::Again(n, k) if n == batches.len() => pkgs[k].clone(),
                Slot::Again(n, k) => batches[n][k].clone(),
            };
            pkgs.push(p);
        }
        batches.push(pkgs);
    }
    let mut log = Vec::new();
    let mut head = b.verified.genesis;
    for (n, pkgs) in batches.iter().enumerate() {
        let n = n as u32;
        let d_b = batch_digest(&eid, &digests_of(params, pkgs));
        let k = pkgs.len() as u32;
        let acks = [1u8, 2]
            .iter()
            .map(|&i| {
                let sk = &b.wardens[usize::from(i - 1)];
                CustodyAck::create(eid, n, head, d_b, k, i, sk, &mut r).unwrap()
            })
            .collect();
        let log_head = log_head_next(&head, n, &d_b);
        let cert = CustodyCertificate {
            election_id: eid,
            batch_no: n,
            prev_head: head,
            d_b,
            k,
            acks,
        };
        log.push(LogEntryInfo {
            batch_no: n,
            prev_head: head,
            d_b,
            k,
            cert,
            log_head,
        });
        head = log_head;
    }
    let manifest = FinalManifest {
        election_id: eid,
        batch_count: log.len() as u32,
        manifest_head: head,
    };
    let mut logged = Vec::new();
    let mut parsed = Vec::new();
    for (n, pkgs) in batches.iter().enumerate() {
        for (pos, p) in pkgs.iter().enumerate() {
            let pkg = parse_full_package(params, p).unwrap();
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
    // The fixture signs whatever the plan logs; the verifier is what checks it.
    let mut uncapped = params.clone();
    uncapped.eligibility = Eligibility::Census {
        root: [0; 32],
        size: u32::MAX,
    };
    let finals = final_digests(&uncapped, &logged).unwrap();
    let dks: Vec<KemDecapsKey> = b.seeds.iter().map(KemDecapsKey::from_seed).collect();
    let mut complaints = BTreeMap::new();
    let readys: Vec<Ready> = (1..=NU)
        .map(|i| {
            let k = usize::from(i - 1);
            let mut listed = BTreeSet::new();
            let entries = (logged.iter().zip(&parsed))
                .filter(|(l, pkg)| {
                    finals.contains(&l.digest)
                        && check_full_share(params, &b.matrix, i, &dks[k], pkg).is_err()
                        && listed.insert(l.digest)
                })
                .map(|(l, pkg)| {
                    let ek = &b.key_set.keys[k].ek;
                    let ct = pkg.ct(i).unwrap();
                    let proof = prove_complaint(
                        &TagComplaintProver,
                        params,
                        &b.matrix,
                        i,
                        &b.seeds[k],
                        ek,
                        pkg,
                        ct,
                    )
                    .unwrap();
                    complaints.insert((i, l.digest), proof.clone());
                    ReadyEntry {
                        digest: l.digest,
                        proof_digest: complaint_digest(&proof),
                    }
                })
                .collect();
            Ready::create(&manifest, i, entries, &b.wardens[k], &mut r).unwrap()
        })
        .collect();
    let set =
        ExclusionSet::from_digests(eid, head, readys.iter().flat_map(|r| r.digests().copied()));
    let excluded = set.as_set();
    let counted = counted_set(&uncapped, &logged, &excluded).unwrap();
    let signed: Vec<LoggedPackage> = match lie {
        Lie::None => counted.clone(),
        Lie::OlderOf(v) => {
            let vid = b.voter_ids[v];
            let fin = counted.iter().find(|c| c.voter_id == vid).unwrap();
            let older = (logged.iter())
                .filter(|p| p.voter_id == vid && p.rank() < fin.rank())
                .max_by_key(|p| p.rank())
                .unwrap();
            let mut s: Vec<LoggedPackage> = (counted.iter())
                .map(|c| if c == fin { *older } else { *c })
                .collect();
            s.sort_by_key(|p| (p.batch_no, p.position));
            s
        }
        Lie::LastLogged => {
            let mut last: BTreeMap<VoterId, LoggedPackage> = BTreeMap::new();
            for p in &logged {
                last.insert(p.voter_id, *p);
            }
            let mut s: Vec<LoggedPackage> = (last.into_values())
                .filter(|p| !excluded.contains(&p.digest))
                .collect();
            s.sort_by_key(|p| (p.batch_no, p.position));
            s
        }
    };
    // The counted set the freeze names: the lie's, unless only the sums lie.
    let named = if lie == Lie::LastLogged {
        &counted
    } else {
        &signed
    };
    let csd = counted_set_digest(&eid, named);
    let full = |lp: &LoggedPackage| -> FullPackage {
        parse_full_package(params, &batches[lp.batch_no as usize][lp.position as usize]).unwrap()
    };
    let pkgs: Vec<FullPackage> = signed.iter().map(full).collect();
    let mut sums = CommitmentSums::new(params);
    for p in &pkgs {
        sums.add(p).unwrap();
    }
    let mut sr = rng(seed ^ 0x5EED);
    let mut envelopes: Vec<Vec<BallotEnvelope>> = (batches.iter())
        .map(|pkgs| {
            pkgs.iter()
                .map(|p| {
                    let at = b.voter_ids.iter().position(|v| v.as_slice() == &p[33..65]);
                    let v = &b.voters[at.unwrap()];
                    let mut env = BallotEnvelope::sign(params, p.clone(), v, &mut sr).unwrap();
                    env.validity_proof = fake_proof_of(params, p);
                    env.package = public_form(params, p).unwrap();
                    env
                })
                .collect()
        })
        .collect();
    let proofs_root = ProofsTree::new(named.iter().map(|lp| {
        let env = &envelopes[lp.batch_no as usize][lp.position as usize];
        (lp.digest, common::body_of(env).0)
    }))
    .root();
    let freeze = Freeze {
        election_id: eid,
        batch_count: log.len() as u32,
        manifest_head: head,
        exclusion_digest: set.exclusion_digest,
        counted_set_digest: csd,
        sums_digest: sums.digest(&eid),
        proofs_root: Some(proofs_root),
    };
    let acks = (1..=NU)
        .map(|i| FreezeAck::create(freeze.clone(), i, &b.wardens[usize::from(i - 1)], &mut r))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let partials: Vec<PartialResult> = (1..=NU)
        .filter(|_| !pkgs.is_empty())
        .map(|i| {
            let k = usize::from(i - 1);
            let sum = opening_sum(params, &b.matrix, &b.seeds[k], i, &pkgs);
            let ed = set.exclusion_digest;
            PartialResult::create(eid, i, head, ed, csd, &sum, &b.wardens[k], &mut r).unwrap()
        })
        .collect();
    let outcome = if partials.is_empty() {
        TallyOutcome {
            tally: vec![0; usize::from(NF)],
            consistency: Consistency::Consistent,
        }
    } else {
        tally_partials(params, &partials).unwrap()
    };
    let request = FreezeRequest {
        manifest: manifest.clone(),
        set: set.clone(),
        readys,
        counted_set_digest: csd,
        sums_digest: freeze.sums_digest,
        proofs_root,
    };
    match serve {
        Serve::Honest => {}
        Serve::SwapBatches(i, j) => envelopes.swap(i, j),
        Serve::SwapInBatch(n, i, j) => envelopes[n].swap(i, j),
        Serve::DropEnvelope(n) => {
            envelopes[n].pop();
        }
        Serve::DropLastBatch => {
            envelopes.pop();
        }
    }
    let data = ElectionData {
        key_set: b.key_set.clone(),
        organizer_sig: b.organizer_sig.clone(),
        census: b.census.clone(),
        log,
        batches: envelopes,
        manifest,
        exclusions: ExclusionsResponse { set: Some(set) },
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
    VerifiedElectionData {
        data,
        evidence: TallyEvidence {
            request: Some(request),
            complaints,
            certificate: Some(FreezeCertificate { freeze, acks }),
        },
    }
}

/// A transcript, whether a hub can serve it as is (a missing batch is a failed fetch online,
/// not a verdict), and the error class both checks must give (`None` for a valid election).
struct Case {
    name: String,
    data: VerifiedElectionData,
    online: bool,
    want: Option<Class>,
}

/// The kind of a verdict: the error variant, and the tally error's inside `Tally`.
type Class = (Discriminant<VerifyError>, Option<Discriminant<TallyError>>);

/// A transcript to build: name, plan, lie, serving and expected class (`None`: not checked).
type Job = (String, Vec<Vec<Slot>>, Lie, Serve, Option<Option<Class>>);

fn class(e: &VerifyError) -> Class {
    match e {
        VerifyError::Tally(t) => (discriminant(e), Some(discriminant(t))),
        e => (discriminant(e), None),
    }
}

/// Outcome and verified log of a check, or the class of its error.
type Verdict = Result<
    (
        VerifiedOutcome,
        Vec<LoggedPackage>,
        BTreeSet<Digest>,
        Digest,
        u64,
    ),
    Class,
>;

fn verdict(r: Result<(VerifiedOutcome, CountedView), VerifyError>) -> Verdict {
    r.map(|(o, v)| (o, v.log, v.excluded, v.counted_digest, v.counted))
        .map_err(|e| class(&e))
}

fn validator() -> &'static DigestBoundProof {
    static V: OnceLock<DigestBoundProof> = OnceLock::new();
    V.get_or_init(|| {
        let v = DigestBoundProof::new();
        v.register(&base().policy).unwrap();
        v
    })
}

/// A small xorshift, so the random plans are the same on every run.
struct Xs(u64);

impl Xs {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// Batches of one to four packages from the census voters, revotes with `cast_at` ties and
/// out of order, a broken share now and then and, rarely, a package logged again.
fn random_plan(seed: u64) -> Vec<Vec<Slot>> {
    let mut x = Xs(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let batches = 2 + x.below(4) as usize;
    let mut plan: Vec<Vec<Slot>> = Vec::new();
    for n in 0..batches {
        let mut slots = Vec::new();
        for _ in 0..1 + x.below(4) {
            if x.below(20) == 0 && n > 0 {
                let m = x.below(n as u64) as usize;
                let k = x.below(plan[m].len() as u64) as usize;
                slots.push(Slot::Again(m, k));
                continue;
            }
            slots.push(Slot::Cast {
                voter: x.below(VOTERS as u64) as usize,
                at: x.below(8),
                vote: x.below(3),
                bad: (x.below(6) == 0).then(|| 1 + x.below(u64::from(NU)) as u8),
            });
        }
        plan.push(slots);
    }
    plan
}

fn cases() -> Vec<Case> {
    use VerifyError as V;
    let ok = None;
    let v = |e: VerifyError| Some(class(&e));
    let t = |e: TallyError| Some(class(&VerifyError::Tally(e)));
    // In log order: revotes in order, an excluded package, and voter 0's final package excluded
    // in a later batch than its earlier ones.
    let in_order = vec![
        vec![cast(0, 10), cast(1, 11), broken(2, 12, 3)],
        vec![cast(3, 20), cast(0, 21)],
        vec![cast(4, 30), cast(1, 31), cast(5, 32)],
        vec![broken(0, 40, 2)],
    ];
    // Voter 0's final package (cast at 50) is logged before an older one (cast at 20), and
    // voter 3's excluded final package before its older one.
    let out_of_order = vec![
        vec![cast(0, 50), broken(3, 60, 1)],
        vec![cast(1, 10), cast(3, 5)],
        vec![cast(0, 20), cast(2, 30)],
    ];
    let ties = vec![
        vec![cast(0, 10), cast(1, 10), cast(1, 10)],
        vec![cast(0, 10), cast(2, 3)],
        vec![cast(2, 3)],
    ];
    // Voter 1's packages far apart, batches between that hold none of its.
    let gaps = vec![
        vec![cast(1, 1)],
        vec![cast(2, 2)],
        vec![cast(3, 3)],
        vec![cast(4, 4)],
        vec![cast(5, 5)],
        vec![cast(1, 6), cast(0, 6)],
    ];
    let again_later = vec![
        vec![cast(0, 10), cast(1, 11)],
        vec![cast(2, 12), Slot::Again(0, 1)],
    ];
    let again_same = vec![vec![cast(0, 10), cast(1, 11), Slot::Again(0, 0)]];
    let all_out = vec![
        vec![broken(0, 1, 1), broken(1, 2, 2)],
        vec![broken(2, 3, 3)],
    ];
    let outsider = vec![vec![cast(0, 1)], vec![cast(1, 2), cast(CENSUS, 3)]];
    let named: Vec<(&str, &Vec<Vec<Slot>>, Lie, Serve, _)> = vec![
        ("in order", &in_order, Lie::None, Serve::Honest, ok),
        (
            "older cast_at logged later",
            &out_of_order,
            Lie::None,
            Serve::Honest,
            ok,
        ),
        ("cast_at ties", &ties, Lie::None, Serve::Honest, ok),
        ("gaps", &gaps, Lie::None, Serve::Honest, ok),
        (
            "every final excluded",
            &all_out,
            Lie::None,
            Serve::Honest,
            ok,
        ),
        (
            "batches served reordered",
            &in_order,
            Lie::None,
            Serve::SwapBatches(0, 2),
            v(V::BatchDataMismatch(0)),
        ),
        (
            "a batch served reordered inside",
            &out_of_order,
            Lie::None,
            Serve::SwapInBatch(2, 0, 1),
            v(V::BatchDataMismatch(0)),
        ),
        (
            "a batch served short",
            &gaps,
            Lie::None,
            Serve::DropEnvelope(5),
            v(V::BatchDataMismatch(0)),
        ),
        (
            "the last batch not served",
            &gaps,
            Lie::None,
            Serve::DropLastBatch,
            v(V::BatchCountMismatch {
                got: 0,
                expected: 0,
            }),
        ),
        (
            "counted set of the same size, other content",
            &in_order,
            Lie::OlderOf(1),
            Serve::Honest,
            t(TallyError::CountedSetMismatch),
        ),
        (
            "counted set of the same size, out of order",
            &out_of_order,
            Lie::OlderOf(0),
            Serve::Honest,
            t(TallyError::CountedSetMismatch),
        ),
        (
            "sums of the last-logged packages",
            &out_of_order,
            Lie::LastLogged,
            Serve::Honest,
            t(TallyError::SumsMismatch),
        ),
        (
            "a package logged twice",
            &again_later,
            Lie::None,
            Serve::Honest,
            v(V::RepeatedPackage {
                batch_no: 0,
                position: 0,
            }),
        ),
        (
            "a package twice in one batch",
            &again_same,
            Lie::None,
            Serve::Honest,
            v(V::RepeatedPackage {
                batch_no: 0,
                position: 0,
            }),
        ),
        (
            "a voter outside the census",
            &outsider,
            Lie::None,
            Serve::Honest,
            v(V::Ineligible {
                batch_no: 0,
                position: 0,
                error: wardens_protocol::wire::AdmissionError::Malformed,
            }),
        ),
    ];
    let mut jobs: Vec<Job> = named
        .into_iter()
        .map(|(n, p, l, s, w)| (n.to_string(), p.clone(), l, s, Some(w)))
        .collect();
    for seed in 1..=16u64 {
        let plan = random_plan(seed);
        jobs.push((
            format!("random {seed}"),
            plan,
            Lie::None,
            Serve::Honest,
            None,
        ));
    }
    // Built in parallel: each transcript signs about twenty SLH-DSA messages.
    std::thread::scope(|s| {
        let handles: Vec<_> = (jobs.iter().enumerate())
            .map(|(i, (name, plan, lie, serve, want))| {
                s.spawn(move || Case {
                    name: name.clone(),
                    data: build(plan, *lie, *serve, 100 + i as u64),
                    online: *serve != Serve::DropLastBatch,
                    want: want.unwrap_or(None),
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

fn all_cases() -> &'static [Case] {
    static C: OnceLock<Vec<Case>> = OnceLock::new();
    C.get_or_init(cases)
}

/// The offline check of `c`: the oracle's, or the shipped one keeping `keep` bytes of excluded
/// packages.
fn offline(c: &Case, proofs: bool, legacy: bool, keep: usize) -> Verdict {
    let b = base();
    let v: Option<&dyn BallotValidator> = proofs.then_some(validator() as &dyn BallotValidator);
    let check = TallyCheck {
        keep,
        ..evidence(&c.data.evidence, &b.complaints, v)
    };
    let id = b.params.election_id;
    verdict(if legacy {
        check::legacy::verify_data(&c.data.data, &id, &b.trusted, check, &c.data.evidence)
    } else {
        verify_data(&c.data.data, &id, &b.trusted, check, &c.data.evidence)
    })
}

/// The hub routes of `d`, as a replayable transcript.
fn transcript(d: &VerifiedElectionData) -> Transcript {
    let mut t = Transcript::new();
    for (k, v) in election_routes(&d.data, Some(&d.evidence)) {
        t.responses
            .insert(k.strip_prefix("GET ").unwrap().to_string(), v);
    }
    t
}

/// The online check against `client`, keeping `keep` bytes of excluded packages.
async fn online(client: &HubClient, proofs: bool, keep: usize) -> Verdict {
    let b = base();
    let tally = Online {
        complaints: &b.complaints,
        validator: proofs.then_some(validator() as &dyn BallotValidator),
        keep,
    };
    let id = b.params.election_id;
    match verify_online(client, &id, &b.trusted, tally, Pins::default(), None).await {
        Ok(p) => Ok((
            p.outcome,
            p.view.log,
            p.view.excluded,
            p.view.counted_digest,
            p.view.counted,
        )),
        Err(Stop::Verify(e)) => Err(class(&e)),
        Err(Stop::Fetch(e)) => panic!("failed fetch: {e}"),
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// Every transcript gives the oracle's verdict and error class, with and without the proofs;
/// a valid one the same outcome and verified log. The named ones give the class they name.
#[test]
fn the_audit_agrees_with_the_two_pass_oracle() {
    let cases = all_cases();
    let (mut valid, mut out_of_order, mut excluding) = (0, 0, 0);
    for c in cases {
        for proofs in [false, true] {
            let oracle = offline(c, proofs, true, 0);
            let got = offline(c, proofs, false, KEEP_EXCLUDED);
            assert_eq!(got, oracle, "{} (proofs {proofs})", c.name);
            // Every excluded package's batch read again, as past the bound.
            let reread = offline(c, proofs, false, 0);
            assert_eq!(reread, oracle, "{} (proofs {proofs}, nothing kept)", c.name);
            if !c.name.starts_with("random") {
                assert_eq!(got.as_ref().err(), c.want.as_ref(), "{}", c.name);
            } else if let (Ok((_, log, excluded, ..)), false) = (&got, proofs) {
                valid += 1;
                out_of_order += usize::from(older_logged_later(log));
                excluding += usize::from(!excluded.is_empty());
            }
        }
    }
    // Most random plans are valid, some with a revote logged before an older package.
    assert!(
        valid >= 8 && out_of_order > 0 && excluding > 0,
        "{valid} {out_of_order} {excluding}"
    );
}

/// A voter's package is logged after one of its with a later `cast_at`.
fn older_logged_later(log: &[LoggedPackage]) -> bool {
    log.iter().enumerate().any(|(i, p)| {
        log[i + 1..]
            .iter()
            .any(|q| q.voter_id == p.voter_id && q.cast_at < p.cast_at)
    })
}

/// The online check of each transcript a hub can serve gives the offline oracle's verdict.
#[test]
fn the_online_audit_agrees_with_the_oracle() {
    let rt = runtime();
    for c in all_cases().iter().filter(|c| c.online) {
        let client = HubClient::replay(transcript(&c.data));
        for proofs in [false, true] {
            let oracle = offline(c, proofs, true, 0);
            let got = rt.block_on(online(&client, proofs, KEEP_EXCLUDED));
            assert_eq!(got, oracle, "{} (proofs {proofs})", c.name);
        }
        // A hub that honours `Range`: bodies rebuilt from the batches' envelopes.
        let count = Arc::new(Mutex::new(Served::default()));
        let routes_map = election_routes(&c.data.data, Some(&c.data.evidence));
        let got = rt.block_on(async {
            let url = common::serve_heads(counting_hub(routes_map, true, count), None).await;
            let client = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
            online(&client, true, KEEP_EXCLUDED).await
        });
        assert_eq!(got, offline(c, true, true, 0), "{} (ranged)", c.name);
    }
}

/// With proofs, each counted body is read once: rebuilt from its batch's envelope where the hub
/// honours `Range` (but for those added while the first read probes it), whole where it does not.
#[test]
fn counted_bodies_are_read_once() {
    let d = revote_election();
    let counted = CENSUS - d.data.exclusions.set.as_ref().unwrap().excluded.len();
    let whole = served_to(d, "proofs", false);
    assert_eq!((whole.whole_bodies, whole.ranged_bodies), (counted, 0));
    let ranged = served_to(d, "proofs", true);
    assert_eq!(
        ranged.whole_bodies + ranged.ranged_bodies,
        counted,
        "{ranged:?}"
    );
    assert!(ranged.ranged_bodies > counted / 2, "{ranged:?}");
    // Each ranged read leaves out the envelope the batch already served.
    let envelope = d.data.batches[0][0].package.len();
    let saved = whole.bodies - ranged.bodies;
    assert!(
        saved > ranged.ranged_bodies * envelope,
        "{whole:?} {ranged:?}"
    );
}

/// SDK-9: a rebuilt body that does not hash to its listed address (the hub's body holds another
/// envelope) is read whole, never judged on the rebuilt bytes.
#[test]
fn a_rebuilt_body_that_misses_its_address_is_read_whole() {
    let id = base().params.election_id;
    let env = revote_election().data.batches[0][0].clone();
    let mut other = env.clone();
    if let Some(b) = other.voter_sig.first_mut() {
        *b ^= 1;
    }
    let (hash, body) = common::body_of(&other);
    let mut routes_map = std::collections::HashMap::new();
    routes_map.insert(
        format!("GET {}", routes::body(&id, &hash)),
        (200, body.clone()),
    );
    let count = Arc::new(Mutex::new(Served::default()));
    let handler = counting_hub(routes_map, true, count.clone());
    let read = runtime().block_on(async {
        let url = common::serve_heads(handler, None).await;
        let client = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
        read_body_of(&client, &id, &env, &hash, usize::MAX).await
    });
    assert_eq!(read.unwrap(), Some((body, true)));
    let c = *count.lock().unwrap();
    assert_eq!((c.ranged_bodies, c.whole_bodies), (1, 1));
}

/// The online check of case `name` keeping `keep` bytes, against a hub that serves batch `n`
/// with two envelopes swapped on any read after the first.
fn served_differently_when_read_again(name: &str, n: usize, keep: usize) -> Verdict {
    let c = all_cases().iter().find(|c| c.name == name).unwrap();
    let id = base().params.election_id;
    let routes_map = election_routes(&c.data.data, Some(&c.data.evidence));
    let entry = c.data.data.log[n].clone();
    let mut swapped = c.data.data.batches[n].clone();
    swapped.swap(0, 1);
    let second = encode(&BatchPackagesResponse {
        entry,
        envelopes: (swapped.iter())
            .map(|e| BallotEnvelope {
                validity_proof: None,
                ..e.clone()
            })
            .collect(),
        body_hashes: swapped.iter().map(|e| common::body_of(e).0).collect(),
    })
    .unwrap();
    let path = routes::batch_packages(&id, n as u32);
    let seen = Arc::new(AtomicUsize::new(0));
    let routes_map = Arc::new(Mutex::new(routes_map));
    let handler: common::Handler = Arc::new(move |m, p, _| {
        if p == path && seen.fetch_add(1, Ordering::Relaxed) > 0 {
            return (200, second.clone());
        }
        let r = routes_map.lock().unwrap();
        r.get(&format!("{m} {p}"))
            .cloned()
            .unwrap_or((404, b"not found".to_vec()))
    });
    runtime().block_on(async move {
        let url = serve(handler).await;
        let client = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
        online(&client, false, keep).await
    })
}

/// A hub that serves a batch read again with other bytes is refused by the second `D_b` check,
/// as the oracle's read again is: for a correction (batch 2 holds voter 0's older package,
/// logged after its final one), and for an excluded package past the bound (batch 0, voter 2).
#[test]
fn a_batch_served_differently_when_read_again_is_refused() {
    let mismatch = Some(class(&VerifyError::BatchDataMismatch(0)));
    let got = served_differently_when_read_again("older cast_at logged later", 2, KEEP_EXCLUDED);
    assert_eq!(got.err(), mismatch);
    let got = served_differently_when_read_again("in order", 0, 0);
    assert_eq!(got.err(), mismatch);
    // Kept from the pass, the excluded package's batch is not read again.
    assert!(served_differently_when_read_again("in order", 0, KEEP_EXCLUDED).is_ok());
}

/// Seven excluded packages spread over four batches, a final one excluded after older ones,
/// a revote logged out of rank order.
fn mixed() -> &'static Case {
    static D: OnceLock<Case> = OnceLock::new();
    D.get_or_init(|| {
        let plan = vec![
            vec![broken(0, 1, 1), cast(1, 2), broken(2, 3, 2), cast(3, 50)],
            vec![cast(3, 4), broken(4, 5, 3), cast(1, 1)],
            vec![broken(5, 6, 1), cast(6, 7), broken(7, 8, 2)],
            vec![broken(1, 9, 3), broken(8, 10, 1)],
        ];
        Case {
            name: "mixed".into(),
            data: build(&plan, Lie::None, Serve::Honest, 4242),
            online: true,
            want: None,
        }
    })
}

/// Batch reads of the online check of `d` keeping `keep` bytes.
fn batch_reads(d: &VerifiedElectionData, keep: usize) -> (Verdict, usize) {
    let id = base().params.election_id;
    let routes_map = election_routes(&d.data, Some(&d.evidence));
    let reads = Arc::new(AtomicUsize::new(0));
    let count = reads.clone();
    let batches = format!("{}/batches/", routes::election(&id));
    let handler: common::Handler = Arc::new(move |m, p, _| {
        if p.starts_with(&batches) {
            count.fetch_add(1, Ordering::Relaxed);
        }
        (routes_map.get(&format!("{m} {p}")).cloned()).unwrap_or((404, b"not found".to_vec()))
    });
    let got = runtime().block_on(async move {
        let url = serve(handler).await;
        let client = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
        online(&client, false, keep).await
    });
    (got, reads.load(Ordering::Relaxed))
}

/// Bounds that keep some excluded packages and read the batches of the others again give the
/// oracle's verdict, offline on every transcript and online on the mixed one; fewer are read
/// again as the bound grows.
#[test]
fn partly_kept_checks_agree_with_the_oracle() {
    let m = mixed();
    assert_eq!(
        m.data.data.exclusions.set.as_ref().unwrap().excluded.len(),
        7
    );
    let l = m.data.data.batches[0][0].package.len();
    let keeps = [
        0,
        l - 1,
        l,
        l + 1,
        2 * l,
        3 * l,
        4 * l + 7,
        6 * l,
        usize::MAX,
    ];
    for c in std::iter::once(m).chain(all_cases()) {
        for proofs in [false, true] {
            let oracle = offline(c, proofs, true, 0);
            for k in keeps {
                let got = offline(c, proofs, false, k);
                assert_eq!(got, oracle, "{} (proofs {proofs}, keep {k})", c.name);
            }
        }
    }
    let rt = runtime();
    let client = HubClient::replay(transcript(&m.data));
    for k in [0, l, 2 * l, 3 * l, 5 * l, usize::MAX] {
        for proofs in [false, true] {
            let oracle = offline(m, proofs, true, 0);
            assert!(oracle.is_ok());
            let got = rt.block_on(online(&client, proofs, k));
            assert_eq!(got, oracle, "online (proofs {proofs}, keep {k})");
        }
    }
    // 4 batches; the exclusions sit in all of them, voter 3's older package needs batch 1.
    let reads: Vec<usize> = [0, l, 3 * l, usize::MAX]
        .iter()
        .map(|&k| batch_reads(&m.data, k))
        .map(|(v, n)| {
            assert!(v.is_ok());
            n
        })
        .collect();
    assert_eq!(reads.first(), Some(&(4 + 4)), "{reads:?}");
    assert_eq!(reads.last(), Some(&(4 + 1)), "{reads:?}");
    assert!(reads.windows(2).all(|w| w[0] >= w[1]), "{reads:?}");
}

/// `finish` compares the sums' packages with the counted set by log index: a stream whose
/// bookkeeping swapped a counted package for another, with the count and the (certified) sums
/// unchanged, is refused. No served log reaches this, so the stream is driven by hand.
#[test]
fn the_sums_must_hold_the_counted_set_by_log_index() {
    let c = all_cases().iter().find(|c| c.name == "in order").unwrap();
    let (d, held) = (&c.data.data, &c.data.evidence);
    let b = base();
    let run = |flip: bool| {
        let id = b.params.election_id;
        let vks = check_key_set(&d.key_set, &d.organizer_sig, &b.trusted, &id).unwrap();
        let lines: Vec<LogLine> = d.log.iter().map(LogLine::from).collect();
        let check = evidence(held, &b.complaints, None);
        let mut s = Stream::begin(&vks, &b.trusted, served(d, &lines), check).unwrap();
        for envelopes in d.batches.iter().rev() {
            s.batch(envelopes, None).unwrap();
        }
        let plan = s.settle().unwrap();
        let kept = s.take_kept();
        prove_held(&mut s, kept, &held.complaints).unwrap();
        for (n, needs) in plan {
            let prove = s.revisit(n, &needs, &d.batches[n as usize]).unwrap();
            prove_held(&mut s, prove, &held.complaints).unwrap();
        }
        let counted: Vec<(u32, u32)> = (s.counted_bodies().iter())
            .map(|c| (c.batch_no, c.position))
            .collect();
        let at = |n: u32, k: u32| {
            d.batches[..n as usize].iter().map(Vec::len).sum::<usize>() + k as usize
        };
        // Voter 1's first package (batch 0, position 1) is superseded, its revote (batch 2,
        // position 1) counted.
        assert!(
            !counted.contains(&(0, 1)) && counted.contains(&(2, 1)),
            "{counted:?}"
        );
        if flip {
            s.flip_added(at(0, 1));
            s.flip_added(at(2, 1));
        }
        s.finish().map(|_| ())
    };
    assert_eq!(run(false), Ok(()));
    assert_eq!(
        run(true).err().map(|e| class(&e)),
        Some(class(&VerifyError::BadAggregate {
            index: 0,
            reason: String::new()
        }))
    );
}

/// Bytes a hub serves a check, by route: batches, bodies, complaints, everything else.
#[derive(Clone, Copy, Debug, Default)]
struct Served {
    batch_reads: usize,
    batches: usize,
    bodies: usize,
    /// Body reads answered whole, and from an offset on.
    whole_bodies: usize,
    ranged_bodies: usize,
    complaints: usize,
    rest: usize,
}

impl Served {
    fn total(&self) -> usize {
        self.batches + self.bodies + self.complaints + self.rest
    }
}

/// 200 voters vote once in batches of 10, then 20 of them again (10 %), spread over the
/// later batches in log order, as an honest hub logs them; the first package of each voter in
/// `broken` has a broken share.
fn revote_plan(broken_voters: &[usize]) -> Vec<Vec<Slot>> {
    let mut x = Xs(0xB17E5);
    let mut slots: Vec<Slot> = (0..CENSUS)
        .map(|v| match v {
            v if broken_voters.contains(&v) => broken(v, v as u64, 1 + (v % 3) as u8),
            v => cast(v, v as u64),
        })
        .collect();
    for i in 0..20usize {
        let at = 10 * (i + 2) + x.below(10) as usize;
        // A voter logged before, so the revote comes later in the log and in `cast_at`.
        let Slot::Cast { voter, .. } = slots[x.below(at as u64) as usize] else {
            unreachable!()
        };
        slots.insert(at, cast(voter, (CENSUS + i) as u64));
    }
    slots.chunks(10).map(<[Slot]>::to_vec).collect()
}

/// A hub serving `routes`, counting what it sends into `count`; with `ranged` it honours
/// `Range: bytes={n}-` on bodies, as a static mirror or a CDN does.
fn counting_hub(
    routes_map: std::collections::HashMap<String, (u16, Vec<u8>)>,
    ranged: bool,
    count: Arc<Mutex<Served>>,
) -> common::HeadHandler {
    let election = routes::election(&base().params.election_id);
    Arc::new(move |m, p, head, _| {
        let mut r =
            (routes_map.get(&format!("{m} {p}")).cloned()).unwrap_or((404, b"not found".to_vec()));
        let rest = p.strip_prefix(&election).unwrap_or(p);
        let from = (head.lines())
            .find_map(|l| l.strip_prefix("range: bytes="))
            .and_then(|v| v.trim().strip_suffix('-')?.parse::<usize>().ok());
        let mut c = count.lock().unwrap();
        if rest.starts_with("/bodies/") && r.0 == 200 {
            match from.filter(|_| ranged) {
                Some(n) if n < r.1.len() => {
                    r = (206, r.1[n..].to_vec());
                    c.ranged_bodies += 1;
                }
                Some(_) => r = (416, Vec::new()),
                None => c.whole_bodies += 1,
            }
        }
        let n = r.1.len();
        if rest.starts_with("/batches/") {
            c.batch_reads += 1;
            c.batches += n;
        } else if rest.starts_with("/bodies/") {
            c.bodies += n;
        } else if rest.starts_with("/complaints/") {
            c.complaints += n;
        } else {
            c.rest += n;
        }
        r
    })
}

/// What a hub serving `d` sends one check: an audit without (`"no proofs"`) or with
/// (`"proofs"`) the ballot proofs, or the full receipt check of the last logged package. With
/// `ranged` the hub honours `Range` on bodies.
fn served_to(d: &VerifiedElectionData, kind: &str, ranged: bool) -> Served {
    let id = base().params.election_id;
    let routes_map = election_routes(&d.data, Some(&d.evidence));
    let receipt = (d.data.batches.last())
        .and_then(|b| b.last())
        .map(|env| pkg_digest(&env.package));
    let seen = Arc::new(Mutex::new(Served::default()));
    let handler = counting_hub(routes_map, ranged, seen.clone());
    let b = base();
    runtime().block_on(async {
        let url = common::serve_heads(handler, None).await;
        let client = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
        if kind == "receipt" {
            let r = verify_ballot_counted_online(
                &client,
                &id,
                &b.trusted,
                &b.params,
                &receipt.unwrap(),
                &b.complaints,
                None,
            )
            .await;
            r.unwrap().unwrap();
        } else {
            let v = (kind == "proofs").then_some(validator() as &dyn BallotValidator);
            verify_verified_election(&client, &id, &b.trusted, &b.complaints, v)
                .await
                .unwrap();
        }
    });
    *seen.lock().unwrap()
}

/// Batches are read again only for corrections: excluded packages are kept from the pass, and
/// an excluded final package marks its voter, so an older package of its met later is not added.
#[test]
fn batches_are_read_again_for_corrections_only() {
    let case = |name: &str| &all_cases().iter().find(|c| c.name == name).unwrap().data;
    // 4 batches with two exclusions, revotes in order: each read once.
    assert_eq!(
        served_to(case("in order"), "no proofs", false).batch_reads,
        4
    );
    // 3 batches, read again: 1 (voter 3's older one, met before its excluded final) and 2
    // (voter 0's older one, logged after its final).
    let out_of_order = case("older cast_at logged later");
    assert_eq!(
        served_to(out_of_order, "no proofs", false).batch_reads,
        3 + 2
    );
    assert_eq!(served_to(case("gaps"), "no proofs", false).batch_reads, 6);
}

/// Download of the audit without and with the ballot proofs and of the full receipt check, on
/// the revote plan; `cargo test --release -p wardens-sdk --lib audit_bytes -- --ignored
/// --nocapture`.
#[test]
#[ignore = "measurement"]
fn audit_bytes() {
    let spread: Vec<usize> = (0..CENSUS).filter(|v| v % 20 == 7).collect();
    audit_bytes_of(&build(&revote_plan(&[7, 111]), Lie::None, Serve::Honest, 7));
    audit_bytes_of(&build(&revote_plan(&spread), Lie::None, Serve::Honest, 7));
}

fn audit_bytes_of(d: &VerifiedElectionData) {
    let logged: usize = d.data.batches.iter().map(Vec::len).sum();
    let excluded = d
        .data
        .exclusions
        .set
        .as_ref()
        .map_or(0, |s| s.excluded.len());
    println!(
        "{} batches, {logged} logged, {excluded} excluded",
        d.data.log.len()
    );
    for (kind, ranged) in [
        ("no proofs", false),
        ("proofs", false),
        ("proofs", true),
        ("receipt", false),
    ] {
        let s = served_to(d, kind, ranged);
        let kind = if ranged { "proofs, Range" } else { kind };
        println!(
            "{kind:>13}: {:>10} B total, batches {:>9} B in {} reads, bodies {:>9} B ({} whole, {} ranged), complaints {} B, rest {} B",
            s.total(),
            s.batches,
            s.batch_reads,
            s.bodies,
            s.whole_bodies,
            s.ranged_bodies,
            s.complaints,
            s.rest
        );
    }
}

/// The test validator, each check taking `cost` (as a real proof does) and recorded.
struct Timed {
    cost: std::time::Duration,
    spans: Mutex<Vec<(std::time::Instant, std::time::Instant)>>,
}

impl Timed {
    fn new(cost: std::time::Duration) -> Self {
        Timed {
            cost,
            spans: Mutex::new(Vec::new()),
        }
    }
}

impl BallotValidator for Timed {
    fn check(
        &self,
        params: &ElectionParams,
        package: &Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        let start = std::time::Instant::now();
        std::thread::sleep(self.cost);
        let r = validator().check(params, package, weight, proof);
        self.spans
            .lock()
            .unwrap()
            .push((start, std::time::Instant::now()));
        r
    }

    fn serves(
        &self,
        params: &ElectionParams,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        validator().serves(params)
    }

    fn max_weight(&self, params: &ElectionParams) -> Option<u64> {
        validator().max_weight(params)
    }

    fn check_census(
        &self,
        params: &ElectionParams,
        census: &[CensusEntry],
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        validator().check_census(params, census)
    }
}

/// The revote plan's election, built once.
fn revote_election() -> &'static VerifiedElectionData {
    static D: OnceLock<VerifiedElectionData> = OnceLock::new();
    D.get_or_init(|| build(&revote_plan(&[7, 111]), Lie::None, Serve::Honest, 7))
}

/// A hub serving `d` on a runtime of its own whose body reads each take `delay`, and the
/// arrival time of each body request.
fn slow_hub(
    d: &VerifiedElectionData,
    delay: std::time::Duration,
) -> (
    tokio::runtime::Runtime,
    String,
    Arc<Mutex<Vec<std::time::Instant>>>,
) {
    let id = base().params.election_id;
    let routes_map = election_routes(&d.data, Some(&d.evidence));
    let arrivals = Arc::new(Mutex::new(Vec::new()));
    let seen = arrivals.clone();
    let bodies = format!("{}/bodies/", routes::election(&id));
    let handler: common::Handler = Arc::new(move |m, p, _| {
        if p.starts_with(&bodies) {
            seen.lock().unwrap().push(std::time::Instant::now());
            std::thread::sleep(delay);
        }
        (routes_map.get(&format!("{m} {p}")).cloned()).unwrap_or((404, b"not found".to_vec()))
    });
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(16)
        .enable_all()
        .build()
        .unwrap();
    let url = rt.block_on(serve(handler));
    (rt, url, arrivals)
}

/// The audit with proofs against `url`, checked with `v`; its wall time.
fn timed_audit(url: &str, v: &Timed) -> std::time::Duration {
    let b = base();
    let id = b.params.election_id;
    let start = std::time::Instant::now();
    runtime().block_on(async {
        let client = HubClient::new(url, std::time::Duration::from_secs(30)).unwrap();
        verify_verified_election(&client, &id, &b.trusted, &b.complaints, Some(v))
            .await
            .unwrap();
    });
    start.elapsed()
}

/// SDK-4: body reads go on while the proofs already read are checked, so requests reach the hub
/// during the checks.
#[test]
fn body_reads_go_on_during_the_proof_checks() {
    let d = revote_election();
    let (_hub, url, arrivals) = slow_hub(d, std::time::Duration::from_millis(20));
    let v = Timed::new(std::time::Duration::from_millis(10));
    timed_audit(&url, &v);
    let spans = v.spans.lock().unwrap();
    let arrivals = arrivals.lock().unwrap();
    let during = (arrivals.iter())
        .filter(|t| spans.iter().any(|(a, b)| a < *t && *t < b))
        .count();
    assert!(
        during >= arrivals.len() / 4,
        "{during} of {}",
        arrivals.len()
    );
}

/// The proof phase on a simulated WAN: each body read takes a round trip of 80 ms plus 494 KB
/// at 6.25 MB/s (a 50 MB/s link shared by 8 reads), each check 2.2 ms; `cargo test --release -p
/// wardens-sdk --lib proofs_on_a_slow_link -- --ignored --nocapture`.
#[test]
#[ignore = "measurement"]
fn proofs_on_a_slow_link() {
    let d = revote_election();
    let (_hub, url, arrivals) = slow_hub(d, std::time::Duration::from_millis(80 + 79));
    let v = Timed::new(std::time::Duration::from_micros(2_200));
    let took = timed_audit(&url, &v);
    println!(
        "{} bodies read, audit with proofs {:.2} s",
        arrivals.lock().unwrap().len(),
        took.as_secs_f64()
    );
}
