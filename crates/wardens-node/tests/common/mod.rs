//! Shared fixtures for the node tests: deterministic warden keys, an election with a real
//! ceremony, ballots built with the real package code, and a node on an in-memory hub.
#![allow(dead_code)]
pub mod fake_hub;
/// Helpers of the verified set and the fetcher (N1, N2), kept apart so wave 2 never edits
/// this file.
pub mod fetch;
pub mod verified_set;

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::testing::{DigestBoundProof, fake_proof_of, test_policy};
use wardens_ballot::validator::PolicyValidator;
use wardens_crypto::lattice::{Matrix, OpeningSum};
use wardens_crypto::{KemDecapsKey, KemSeed, UserSigningKey, WardenSigningKey};
use wardens_node::{Node, NodeTimeouts, Proofs};
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, LogEntryInfo, batch_digest, log_head_next,
};
use wardens_protocol::ceremony::{ElectionKeySet, VerifiedKeySet, WardenElectionKey};
use wardens_protocol::complaint::{
    ComplaintProver, ComplaintVerifier, Ready, ReadyEntry, complaint_digest, complaint_inputs,
    encode_complaint,
};
use wardens_protocol::complaint_testing::{DecapsComplaintVerifier, TagComplaintProver, lookup_in};
use wardens_protocol::credential::{CspPublicKey, credential_tuple};
use wardens_protocol::freeze::{
    Freeze, FreezeAck, FreezeCertificate, FreezeRequest, counted_set_digest,
};
use wardens_protocol::package::{
    BallotEnvelope, Package, PackageLayout, build_package, check_full_share, full_pkg_digest,
    parse_full_package, public_form,
};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, PARAMS_VERSION, SignedClose, TrustedWardens,
    census_root, compute_election_id, sign_close, sign_create, voter_id, warden_id,
};
use wardens_protocol::proofs::ProofsTree;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tags;
use wardens_protocol::tally::{
    CommitmentSums, ExclusionSet, FinalManifest, LoggedPackage, counted_set,
};
use wardens_protocol::validator::{BallotValidator, ValidityError};
use wardens_protocol::wire::{ElectionInfo, HubToWarden, WardenToHub};
use wardens_protocol::{Digest, ElectionId, VoterId};

use fake_hub::FakeHub;

pub fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

pub fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("wardens-node")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The first [`now`] of this test binary: every election of one seed has the same params, so
/// the policy a fake hub serves for it is the one the test signed.
pub fn epoch() -> u64 {
    static T: OnceLock<u64> = OnceLock::new();
    *T.get_or_init(now)
}

/// Five warden identities, generated once per test binary. Warden 0 is the node under test.
pub fn warden_key_bytes() -> &'static Vec<Vec<u8>> {
    static KEYS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut r = rng(0xBEEF);
        (0..5)
            .map(|_| WardenSigningKey::generate(&mut r).to_bytes().to_vec())
            .collect()
    })
}

pub fn warden_sk(i: usize) -> WardenSigningKey {
    WardenSigningKey::from_bytes(&warden_key_bytes()[i]).unwrap()
}

pub fn trusted(ids: &[usize]) -> TrustedWardens {
    TrustedWardens::from_public_keys(ids.iter().map(|&i| warden_sk(i).public_key())).unwrap()
}

pub fn trusted_all() -> TrustedWardens {
    trusted(&[0, 1, 2, 3, 4])
}

/// A signed election whose committee is `members` (warden 0 = index 1 when listed first).
pub struct Election {
    pub params: ElectionParams,
    pub organizer_sig: Vec<u8>,
    /// The organizer's close request, issued at `start`, as `TallyStart` carries it.
    pub close_sig: SignedClose,
    /// A validly signed close issued a second before `start`: never valid (ADV-08).
    pub early_close: SignedClose,
    pub voters: Vec<UserSigningKey>,
    /// Weight 1 each, sorted by voter id.
    pub census: Vec<CensusEntry>,
    pub members: Vec<usize>,
    /// Seeds of the simulated wardens, by committee position (`None` for the node).
    pub seeds: Vec<Option<KemSeed>>,
    /// The election's lattice matrix.
    pub matrix: Arc<Matrix>,
    /// CSP mode: the key that signs each envelope's credential (empty census).
    pub csp: Option<UserSigningKey>,
    /// `ct_1..ct_ν` of every package made into an envelope, by its `pkgDigest`: what the hub
    /// keeps to offer each warden its own.
    pub cts: Arc<std::sync::Mutex<std::collections::HashMap<Digest, Vec<Vec<u8>>>>>,
    /// The ballot policy the params' `ballot_rules` bind (`wardens_ballot::testing::test_mode`).
    pub policy: StarkElectionParams,
}

/// A signed election under the test policy of `nf` fields, one lane each (`test_policy`).
pub fn election(
    members: &[usize],
    theta: u8,
    q: u8,
    nf: u8,
    n_voters: usize,
    seed: u64,
) -> Election {
    election_weighted(members, theta, q, nf, n_voters, seed, &[], None)
}

/// [`election`] in CSP mode with `max_voters`: no census, and every envelope carries a
/// credential of a fixed CSP key for its package's weight.
pub fn csp_election(members: &[usize], n_voters: usize, seed: u64, max_voters: u32) -> Election {
    election_weighted(members, 2, 2, 1, n_voters, seed, &[], Some(max_voters))
}

/// [`election`] where voter `v` weighs `w` for each `(v, w)` of `weights`.
pub fn weighted_election(
    members: &[usize],
    n_voters: usize,
    seed: u64,
    weights: &[(usize, u64)],
) -> Election {
    election_weighted(members, 2, 2, 1, n_voters, seed, weights, None)
}

#[allow(clippy::too_many_arguments)]
fn election_weighted(
    members: &[usize],
    theta: u8,
    q: u8,
    nf: u8,
    n_voters: usize,
    seed: u64,
    weights: &[(usize, u64)],
    csp_max: Option<u32>,
) -> Election {
    let mut r = rng(seed);
    let organizer = UserSigningKey::generate(&mut r);
    let voters: Vec<UserSigningKey> = (0..n_voters)
        .map(|_| UserSigningKey::generate(&mut r))
        .collect();
    let mut census: Vec<CensusEntry> = voters
        .iter()
        .enumerate()
        .map(|(i, v)| CensusEntry {
            voter_id: voter_id(v.public_key().as_bytes()),
            weight: weights.iter().find(|(j, _)| *j == i).map_or(1, |(_, w)| *w),
        })
        .collect();
    census.sort_unstable();
    let organizer_pk = organizer.public_key().as_bytes().to_vec();
    let mut organizer_nonce = [0u8; 32];
    organizer_nonce[..8].copy_from_slice(&seed.to_le_bytes());
    let t = epoch();
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&organizer_pk, &organizer_nonce),
        organizer_nonce,
        nu: members.len() as u8,
        theta,
        quorum_q: q,
        num_fields: nf,
        max_value: 10,
        start: t - 10,
        end: t + 3600,
        flags: 0,
        organizer_pk,
        eligibility: Eligibility::Census {
            root: census_root(&census).unwrap(),
            size: census.len() as u32,
        },
        ballot_rules: [0x52; 32],
        committee: members
            .iter()
            .map(|&i| warden_id(&warden_sk(i).public_key()))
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
    let policy = test_policy(&mut params);
    let organizer_sig = sign_create(&params, &organizer, &mut r).unwrap();
    let close_sig = sign_close(&params.election_id, params.start, &organizer, &mut r).unwrap();
    let early_close =
        sign_close(&params.election_id, params.start - 1, &organizer, &mut r).unwrap();
    let seeds = members
        .iter()
        .map(|&i| (i != 0).then(|| KemSeed::generate(&mut r)))
        .collect();
    let matrix = Arc::new(Matrix::for_election(&params.election_id).unwrap());
    Election {
        params,
        organizer_sig,
        close_sig,
        early_close,
        voters,
        census,
        members: members.to_vec(),
        seeds,
        matrix,
        csp,
        cts: Arc::default(),
        policy,
    }
}

impl Election {
    pub fn eid(&self) -> ElectionId {
        self.params.election_id
    }

    pub fn ceremony_request(&self) -> HubToWarden {
        HubToWarden::KeyCeremonyRequest {
            params: self.params.clone(),
            organizer_sig: self.organizer_sig.clone(),
        }
    }

    /// The node's (warden 0's) committee index.
    pub fn my_index(&self) -> u8 {
        let at = self.members.iter().position(|&m| m == 0).unwrap();
        u8::try_from(at + 1).unwrap()
    }

    pub fn voter_id(&self, v: usize) -> VoterId {
        voter_id(self.voters[v].public_key().as_bytes())
    }

    /// Full-form `pkg` as its voter's hub would forward it: signed by the voter its header names
    /// (no key or signature if none does), with the fake ballot proof (one byte for bytes that
    /// do not parse), in the public form (bytes that do not parse are kept as they are).
    pub fn envelope(&self, pkg: &[u8]) -> BallotEnvelope {
        let named = pkg.get(33..65);
        let mut env = match self
            .voters
            .iter()
            .find(|v| named == Some(voter_id(v.public_key().as_bytes()).as_slice()))
        {
            Some(v) => {
                BallotEnvelope::sign(&self.params, pkg.to_vec(), v, &mut rng(pkg.len() as u64))
                    .unwrap()
            }
            None => BallotEnvelope {
                version: wardens_protocol::package::ENVELOPE_VERSION,
                package: pkg.to_vec(),
                voter_pk: vec![],
                voter_sig: vec![],
                validity_proof: None,
                csp_sig: None,
            },
        };
        env.validity_proof = Some(fake_proof_of(&self.params, pkg).unwrap_or_else(|| vec![1]));
        if let (Some(csp), Some(vid), Some(w)) = (&self.csp, named, pkg.get(97..105)) {
            let vid: VoterId = vid.try_into().unwrap();
            let weight = u64::from_le_bytes(w.try_into().unwrap());
            let tuple = credential_tuple(&self.eid(), &vid, weight);
            let sig = csp.sign(tags::sig::CSP_CREDENTIAL, &tuple, &mut rng(weight));
            env.csp_sig = Some(sig.unwrap());
        }
        self.to_public(env)
    }

    /// `env` with its full-form package in the public form, as the hub forwards it; its
    /// ciphertexts are kept for [`Election::own_cts_of`]. Bytes that do not parse stay as they are.
    pub fn to_public(&self, mut env: BallotEnvelope) -> BallotEnvelope {
        if let Ok(full) = parse_full_package(&self.params, &env.package) {
            let cts = full.cts.iter().map(|c| c.as_bytes().to_vec()).collect();
            self.cts.lock().unwrap().insert(full.digest(), cts);
            env.package = full.package.to_bytes();
        }
        env
    }

    /// The node's own ciphertext of each envelope [`Election::envelope`] made (empty for one it
    /// did not make).
    pub fn own_cts_of(&self, envelopes: &[BallotEnvelope]) -> Vec<Vec<u8>> {
        let (cts, i) = (self.cts.lock().unwrap(), usize::from(self.my_index()) - 1);
        (envelopes.iter())
            .map(|e| {
                let d = wardens_protocol::package::pkg_digest(&e.package);
                cts.get(&d).map(|c| c[i].clone()).unwrap_or_default()
            })
            .collect()
    }

    pub fn envelopes(&self, packages: &[Vec<u8>]) -> Vec<BallotEnvelope> {
        packages.iter().map(|p| self.envelope(p)).collect()
    }

    pub fn seed(&self, index: u8) -> &KemSeed {
        self.seeds[usize::from(index) - 1].as_ref().unwrap()
    }

    pub fn sk(&self, index: u8) -> WardenSigningKey {
        warden_sk(self.members[usize::from(index) - 1])
    }

    /// The full key set with the node's key at its position.
    pub fn key_set(&self, node_key: &WardenElectionKey) -> ElectionKeySet {
        let mut r = rng(7);
        let keys = (1..=self.params.nu)
            .map(|i| {
                if self.members[usize::from(i) - 1] == 0 {
                    node_key.clone()
                } else {
                    WardenElectionKey::create(&self.params, i, self.seed(i), &self.sk(i), &mut r)
                        .unwrap()
                }
            })
            .collect();
        ElectionKeySet {
            params: self.params.clone(),
            keys,
        }
    }

    pub fn ack(&self, index: u8, n: u32, prev: &Digest, d_b: &Digest, k: u32) -> CustodyAck {
        CustodyAck::create(
            self.eid(),
            n,
            *prev,
            *d_b,
            k,
            index,
            &self.sk(index),
            &mut rng(n as u64),
        )
        .unwrap()
    }

    /// The aggregate opening of `packages` toward warden `index` under the KEM seed `seed`.
    pub fn opening_sum(&self, index: u8, seed: &KemSeed, packages: &[Vec<u8>]) -> OpeningSum {
        let dk = KemDecapsKey::from_seed(seed);
        let mut sum = OpeningSum::new(usize::from(self.params.num_fields));
        for p in packages {
            let pkg = parse_full_package(&self.params, p).unwrap();
            let o = check_full_share(&self.params, &self.matrix, index, &dk, &pkg).unwrap();
            sum.add(&o).unwrap();
        }
        sum
    }

    /// The commitment sums of `packages`, as a checker computes them.
    pub fn commitment_sums(&self, packages: &[Vec<u8>]) -> CommitmentSums {
        let mut sums = CommitmentSums::new(&self.params);
        for p in packages {
            sums.add(&parse_full_package(&self.params, p).unwrap())
                .unwrap();
        }
        sums
    }

    /// The encoded policy the hub serves for this election.
    pub fn policy_bytes(&self) -> Vec<u8> {
        self.policy.encode()
    }
}

/// Warden `index`'s own ciphertext of each full-form package (empty for bytes too short).
pub fn own_cts(params: &ElectionParams, index: u8, packages: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let r = PackageLayout::new(params).ct_range(index).unwrap();
    (packages.iter())
        .map(|p| p.get(r.clone()).map(<[u8]>::to_vec).unwrap_or_default())
        .collect()
}

/// `pkgDigest` of a full-form package the tests built; bytes that are no package (junk offers)
/// get the digest of their raw bytes.
pub fn digest_in(params: &ElectionParams, pkg: &[u8]) -> Digest {
    full_pkg_digest(params, pkg).unwrap_or_else(|_| wardens_protocol::package::pkg_digest(pkg))
}

/// [`digest_in`] of each package.
pub fn digests_in(params: &ElectionParams, packages: &[Vec<u8>]) -> Vec<Digest> {
    packages.iter().map(|p| digest_in(params, p)).collect()
}

/// Flips one byte of `ct_index` (bad KEM ciphertext toward that warden only).
pub fn corrupt_ct(params: &ElectionParams, mut pkg: Vec<u8>, index: u8) -> Vec<u8> {
    let r = PackageLayout::new(params).ct_range(index).unwrap();
    pkg[r.start + 5] ^= 0x01;
    pkg
}

/// Flips the low bit of `t0[0]` toward warden `index`: the word stays canonical (unless it was
/// `p - 1`), so the package parses but its commitment no longer opens there.
pub fn corrupt_t0(params: &ElectionParams, mut pkg: Vec<u8>, index: u8) -> Vec<u8> {
    let r = PackageLayout::new(params).t0_range(index).unwrap();
    pkg[r.start] ^= 0x01;
    pkg
}

pub struct Harness {
    pub dir: PathBuf,
    pub hub: FakeHub,
    pub node: Node<FakeHub>,
    pub e: Election,
    pub node_key: Option<WardenElectionKey>,
    pub vks: Option<VerifiedKeySet>,
    pub head: Digest,
    pub committed: Vec<Vec<Vec<u8>>>,
    pub rng: ChaCha20Rng,
}

/// The node (warden 0) on `dir`, trusting every test warden, with [`proofs`].
pub fn open_node(dir: &Path, hub: &FakeHub, e: &Election) -> Node<FakeHub> {
    open_node_trusting(dir, hub, trusted_all(), e)
}

/// [`open_node`] with another trusted list.
pub fn open_node_trusting(
    dir: &Path,
    hub: &FakeHub,
    trusted: TrustedWardens,
    e: &Election,
) -> Node<FakeHub> {
    Node::open(
        dir,
        warden_sk(0),
        hub.clone(),
        trusted,
        test_timeouts(),
        proofs(dir, e),
    )
    .unwrap()
}

/// The fakes: `DigestBoundProof`, the test complaint prover and [`complaint_verifier`].
pub fn proofs(dir: &Path, e: &Election) -> Proofs {
    proofs_with(
        dir,
        e,
        Arc::new(DigestBoundProof::new()),
        Arc::new(TagComplaintProver),
    )
}

/// [`proofs`] with another validator and prover.
pub fn proofs_with(
    dir: &Path,
    e: &Election,
    validator: Arc<dyn PolicyValidator>,
    prover: Arc<dyn ComplaintProver>,
) -> Proofs {
    Proofs {
        validator,
        complaint_prover: prover,
        complaint_verifier: complaint_verifier(dir, e),
    }
}

/// The fakes for a node whose tests prove and check no complaint.
pub fn plain_proofs() -> Proofs {
    Proofs {
        validator: Arc::new(DigestBoundProof::new()),
        complaint_prover: Arc::new(TagComplaintProver),
        complaint_verifier: Arc::new(DecapsComplaintVerifier::new(lookup_in(Vec::new()))),
    }
}

/// `DigestBoundProof`, counting its proof checks.
pub struct CountingProof {
    pub checks: Arc<std::sync::atomic::AtomicUsize>,
    inner: DigestBoundProof,
}

impl CountingProof {
    pub fn new() -> (Arc<CountingProof>, Arc<std::sync::atomic::AtomicUsize>) {
        let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let v = CountingProof {
            checks: checks.clone(),
            inner: DigestBoundProof::new(),
        };
        (Arc::new(v), checks)
    }
}

impl BallotValidator for CountingProof {
    fn check(
        &self,
        params: &ElectionParams,
        package: &Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        (self.checks).fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.check(params, package, weight, proof)
    }

    fn serves(&self, params: &ElectionParams) -> Result<(), ValidityError> {
        self.inner.serves(params)
    }

    fn max_weight(&self, params: &ElectionParams) -> Option<u64> {
        self.inner.max_weight(params)
    }

    fn check_census(
        &self,
        params: &ElectionParams,
        census: &[CensusEntry],
    ) -> Result<(), ValidityError> {
        self.inner.check_census(params, census)
    }
}

impl PolicyValidator for CountingProof {
    fn register(&self, policy: &StarkElectionParams) -> Result<(), ValidityError> {
        self.inner.register(policy)
    }

    fn unregister(&self, election_id: &ElectionId) {
        self.inner.unregister(election_id)
    }
}

/// The test complaint verifier over the simulated wardens' seeds and the node's own seed file.
pub fn complaint_verifier(dir: &Path, e: &Election) -> Arc<dyn ComplaintVerifier> {
    let sims: Vec<[u8; 64]> = e.seeds.iter().flatten().map(|s| *s.as_bytes()).collect();
    let (dir, eid) = (dir.to_path_buf(), e.eid());
    Arc::new(DecapsComplaintVerifier::new(Arc::new(move |ek| {
        let mut all = sims.clone();
        all.extend(read_node_seed(&dir, &eid));
        lookup_in(all)(ek)
    })))
}

pub fn test_timeouts() -> NodeTimeouts {
    NodeTimeouts::default()
}

/// An `end_time` `secs` past the seed retention deadline (`end + MAX_TALLY_DEADLINE`).
pub fn expired_end(secs: u64) -> i64 {
    (now() - wardens_protocol::params::MAX_TALLY_DEADLINE - secs) as i64
}

impl Harness {
    /// A node (warden 0) on a fresh data dir, with the election known to the fake hub in
    /// `KeyCeremony` state.
    pub fn new(name: &str, e: Election) -> Harness {
        let dir = tmpdir(name);
        let hub = FakeHub::default();
        hub.with(|s| {
            // A CSP election has no census: the hub serves none, so a fetch would fail.
            if e.csp.is_none() {
                s.censuses.insert(e.eid(), e.census.clone());
            }
            s.my_index = e.my_index();
            s.policies.insert(e.eid(), e.policy_bytes());
            s.info = Some(ElectionInfo {
                params: e.params.clone(),
                organizer_sig: e.organizer_sig.clone(),
                state: ElectionState::KeyCeremony,
                key_set: None,
                batch_count: 0,
                log_head: None,
                close_sig: None,
            })
        });
        let node = open_node(&dir, &hub, &e);
        Harness {
            dir,
            hub,
            node,
            e,
            node_key: None,
            vks: None,
            head: [0; 32],
            committed: vec![],
            rng: rng(1234),
        }
    }

    /// `pkgDigest` of a package built for this election.
    pub fn digest(&self, pkg: &[u8]) -> Digest {
        digest_in(&self.e.params, pkg)
    }

    pub fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.join(wardens_node::DB_FILE)).unwrap()
    }

    pub fn count(&self, sql: &str) -> i64 {
        self.db().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// Runs the ceremony on the node and publishes the key set (hub `Ready`).
    pub async fn ready(&mut self) {
        let reply = self.node.handle_push(self.e.ceremony_request()).await;
        let Some(WardenToHub::ElectionKey(key)) = reply else {
            panic!("expected ElectionKey, got {reply:?}");
        };
        let ks = self.e.key_set(&key);
        let vks = ks.verify(&trusted_all(), None).unwrap();
        self.head = vks.genesis;
        self.hub.with(|s| {
            let info = s.info.as_mut().unwrap();
            info.state = ElectionState::Ready;
            info.key_set = Some(ks);
            info.log_head = Some(vks.genesis);
        });
        self.node_key = Some(key);
        self.vks = Some(vks);
    }

    pub fn ballot(&mut self, voter: usize, votes: &[u64]) -> Vec<u8> {
        self.weighted_ballot(voter, votes, 1)
    }

    /// A package binding `weight`, the voter's census or credential weight.
    pub fn weighted_ballot(&mut self, voter: usize, votes: &[u64], weight: u64) -> Vec<u8> {
        let start = self.vks.as_ref().unwrap().params.start;
        self.ballot_cast(voter, votes, weight, start)
    }

    /// A ballot cast `secs` after the election's `start` (a revote).
    pub fn ballot_at(&mut self, voter: usize, votes: &[u64], secs: u64) -> Vec<u8> {
        let start = self.vks.as_ref().unwrap().params.start;
        self.ballot_cast(voter, votes, 1, start + secs)
    }

    fn ballot_cast(&mut self, voter: usize, votes: &[u64], weight: u64, cast_at: u64) -> Vec<u8> {
        let vid = self.e.voter_id(voter);
        let (vks, matrix) = (self.vks.as_ref().unwrap(), &self.e.matrix);
        build_package(vks, matrix, &vid, weight, cast_at, votes, &mut self.rng).unwrap()
    }

    /// A ballot whose ciphertext toward warden `index` is corrupted.
    pub fn bad_ballot(&mut self, voter: usize, votes: &[u64], index: u8) -> Vec<u8> {
        let b = self.ballot(voter, votes);
        corrupt_ct(&self.e.params, b, index)
    }

    /// A ballot whose commitment `t0` toward warden `index` is altered.
    pub fn bad_t0_ballot(&mut self, voter: usize, votes: &[u64], index: u8) -> Vec<u8> {
        let b = self.ballot(voter, votes);
        corrupt_t0(&self.e.params, b, index)
    }

    pub fn offer(&self, n: u32, prev: Digest, packages: &[Vec<u8>]) -> HubToWarden {
        self.offer_envelopes(n, prev, self.e.envelopes(packages))
    }

    pub fn offer_envelopes(
        &self,
        n: u32,
        prev: Digest,
        envelopes: Vec<BallotEnvelope>,
    ) -> HubToWarden {
        let digests: Vec<Digest> = (envelopes.iter())
            .map(|e| wardens_protocol::package::pkg_digest(&e.package))
            .collect();
        HubToWarden::CustodyOffer {
            election_id: self.e.eid(),
            batch_no: n,
            prev_head: prev,
            d_b: batch_digest(&self.e.eid(), &digests),
            body_hashes: envelopes.iter().map(|e| self.hub.put_body(e)).collect(),
            cts: self.e.own_cts_of(&envelopes),
            digests,
        }
    }

    /// The address of `pkg`'s body, as an offer or batch of the fake hub named it.
    pub fn body_hash_of(&self, pkg: &[u8]) -> Digest {
        let d = self.digest(pkg);
        self.hub.with(|s| s.body_of[&d])
    }

    /// The row the node stores for full-form `pkg`: its public form and the node's own `ct_i`.
    pub fn row(&self, pkg: &[u8]) -> wardens_node::store::PackageRow {
        let public = public_form(&self.e.params, pkg).unwrap();
        wardens_node::store::PackageRow {
            digest: self.digest(pkg),
            voter_id: pkg[33..65].try_into().unwrap(),
            nonce: pkg[65..97].try_into().ok(),
            cast_at: wardens_protocol::package::header_cast_at(pkg).unwrap(),
            bytes: public,
            own_ct: own_cts(&self.e.params, self.e.my_index(), &[pkg.to_vec()]).remove(0),
            body_hash: Some(self.hub.put_body(&self.e.envelope(pkg))),
        }
    }

    /// Appends a batch to the fake hub log with a certificate from `signers` (+ extra acks).
    pub fn hub_commit(
        &mut self,
        packages: Vec<Vec<u8>>,
        mut acks: Vec<CustodyAck>,
        signers: &[u8],
    ) -> LogEntryInfo {
        let n = self.committed.len() as u32;
        let k = packages.len() as u32;
        let d_b = batch_digest(&self.e.eid(), &digests_in(&self.e.params, &packages));
        for &i in signers {
            acks.push(self.e.ack(i, n, &self.head, &d_b, k));
        }
        let log_head = log_head_next(&self.head, n, &d_b);
        let entry = LogEntryInfo {
            batch_no: n,
            prev_head: self.head,
            d_b,
            k,
            cert: CustodyCertificate {
                election_id: self.e.eid(),
                batch_no: n,
                prev_head: self.head,
                d_b,
                k,
                acks,
            },
            log_head,
        };
        let envs = self.e.envelopes(&packages);
        self.hub.with(|s| {
            s.log.push(entry.clone());
            for e in &envs {
                s.put_body(e);
            }
            s.batches.push(envs);
            s.full.push(packages.clone());
            s.info.as_mut().unwrap().log_head = Some(log_head);
        });
        self.head = log_head;
        self.committed.push(packages);
        entry
    }

    /// Offer -> node ack -> certificate (node + warden index 2) -> BatchCommitted.
    pub async fn commit(&mut self, packages: Vec<Vec<u8>>) -> CustodyAck {
        let n = self.committed.len() as u32;
        let reply = self
            .node
            .handle_push(self.offer(n, self.head, &packages))
            .await;
        let Some(WardenToHub::CustodyAck(ack)) = reply else {
            panic!("expected CustodyAck, got {reply:?}");
        };
        let entry = self.hub_commit(packages, vec![ack.clone()], &[2]);
        let r = self
            .node
            .handle_push(HubToWarden::BatchCommitted {
                election_id: self.e.eid(),
                batch_no: n,
                d_b: entry.d_b,
                log_head: entry.log_head,
            })
            .await;
        assert_eq!(r, Some(WardenToHub::Ok));
        ack
    }

    /// A batch the hub committed with the acks of wardens 2 and 3 while this node was away
    /// (or acked nothing): the node learns it by catch-up, as after an outage.
    pub async fn commit_by_catch_up(&mut self, packages: Vec<Vec<u8>>) {
        let n = self.committed.len() as u32;
        let entry = self.hub_commit(packages, vec![], &[2, 3]);
        let r = self
            .node
            .handle_push(HubToWarden::BatchCommitted {
                election_id: self.e.eid(),
                batch_no: n,
                d_b: entry.d_b,
                log_head: entry.log_head,
            })
            .await;
        assert_eq!(r, Some(WardenToHub::Ok));
    }

    pub fn manifest(&self) -> FinalManifest {
        FinalManifest {
            election_id: self.e.eid(),
            batch_count: self.committed.len() as u32,
            manifest_head: self.head,
        }
    }

    /// The `TallyStart` of an organizer close of `m`, as the hub sends it.
    pub fn close_push(&self, m: FinalManifest) -> HubToWarden {
        HubToWarden::TallyStart {
            manifest: m,
            close_sig: Some(self.e.close_sig.clone()),
        }
    }

    /// Closes on the hub side and sends TallyStart until the node answers with its Ready (it reports progress while the background prover runs); returns the Ready
    /// and its complaint proofs, from the node's database, in list order.
    pub async fn tally_start_ready(&mut self) -> (Ready, Vec<Vec<u8>>) {
        let m = self.manifest();
        let sig = self.e.close_sig.clone();
        self.hub.with(|s| {
            s.manifest = Some(m.clone());
            let info = s.info.as_mut().unwrap();
            info.state = ElectionState::Closing;
            info.close_sig = Some(sig);
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            let push = self.close_push(m.clone());
            match self.node.handle_push(push).await {
                Some(WardenToHub::Ready(ready)) => {
                    let proofs = ready
                        .digests()
                        .map(|d| self.node_proof(d).unwrap())
                        .collect();
                    return (ready, proofs);
                }
                Some(WardenToHub::Progress(p)) if std::time::Instant::now() < deadline => {
                    assert!(p.remaining > 0);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                other => panic!("expected Ready, got {other:?}"),
            }
        }
    }

    /// The complaint proof the node stored for `digest`.
    pub fn node_proof(&self, digest: &Digest) -> Option<Vec<u8>> {
        self.db()
            .query_row(
                "SELECT proof FROM complaints WHERE pkg_digest = ?1 AND state = 'proved'",
                [digest.as_slice()],
                |r| r.get(0),
            )
            .ok()
    }

    /// Puts a Ready's complaints on the fake hub, where the node fetches them.
    pub fn store_complaints(&self, ready: &Ready, complaints: &[Vec<u8>]) {
        self.hub.with(|s| {
            for (d, p) in ready.digests().zip(complaints) {
                s.complaints.insert((ready.index, *d), p.clone());
            }
        });
    }

    /// Simulated warden `index`'s Ready listing the packages at `positions` (true or not), with
    /// test complaints stored on the fake hub.
    pub fn sim_ready(&self, index: u8, positions: &[usize]) -> Ready {
        let ek = self.hub.with(|s| {
            let ks = s.info.as_ref().unwrap().key_set.clone().unwrap();
            ks.keys[usize::from(index - 1)].ek.clone()
        });
        let logged = self.logged();
        let mut entries = Vec::new();
        let mut proofs = Vec::new();
        for &pos in positions {
            let (lp, bytes) = &logged[pos];
            let pkg = parse_full_package(&self.e.params, bytes).unwrap();
            let (_, ctx, _) = complaint_inputs(index, &pkg).unwrap();
            let ct = pkg.ct(index).unwrap();
            let (claim, tag) = TagComplaintProver
                .prove(&self.e.params, index, self.e.seed(index), &ek, ct, &ctx)
                .unwrap();
            let proof = encode_complaint(&claim, ct, &tag);
            entries.push(ReadyEntry {
                digest: lp.digest,
                proof_digest: complaint_digest(&proof),
            });
            proofs.push(proof);
        }
        entries.sort_by_key(|e| e.digest);
        let ready = Ready::create(
            &self.manifest(),
            index,
            entries,
            &self.e.sk(index),
            &mut rng(u64::from(index)),
        )
        .unwrap();
        // Proofs in list order.
        let proofs: Vec<Vec<u8>> = ready
            .digests()
            .map(|d| {
                let pos = logged.iter().position(|(lp, _)| lp.digest == *d).unwrap();
                proofs[positions.iter().position(|p| *p == pos).unwrap()].clone()
            })
            .collect();
        self.store_complaints(&ready, &proofs);
        ready
    }

    /// A freeze request over `readys`: `X` their union and the counted set that follows.
    pub fn freeze_request(&self, readys: Vec<Ready>) -> FreezeRequest {
        let set = ExclusionSet::from_digests(
            self.e.eid(),
            self.head,
            readys.iter().flat_map(|r| r.digests().copied()),
        );
        let logged = self.logged();
        let log: Vec<LoggedPackage> = logged.iter().map(|(p, _)| *p).collect();
        let counted = counted_set(&self.e.params, &log, &set.as_set()).unwrap();
        let mut sums = CommitmentSums::new(&self.e.params);
        for c in &counted {
            let (_, bytes) = logged.iter().find(|(p, _)| p == c).unwrap();
            sums.add(&parse_full_package(&self.e.params, bytes).unwrap())
                .unwrap();
        }
        let proofs = counted.iter().map(|c| {
            let (_, bytes) = logged.iter().find(|(p, _)| p == c).unwrap();
            (c.digest, self.body_hash_of(bytes))
        });
        FreezeRequest {
            manifest: self.manifest(),
            set,
            readys,
            counted_set_digest: counted_set_digest(&self.e.eid(), &counted),
            sums_digest: sums.digest(&self.e.eid()),
            proofs_root: ProofsTree::new(proofs).root(),
        }
    }

    /// Acks of `indices` over `f`, each signed with its member's key.
    pub fn certificate(&self, f: &Freeze, indices: &[u8]) -> FreezeCertificate {
        let acks = indices
            .iter()
            .map(|&i| {
                FreezeAck::create(f.clone(), i, &self.e.sk(i), &mut rng(u64::from(i))).unwrap()
            })
            .collect();
        FreezeCertificate {
            freeze: f.clone(),
            acks,
        }
    }

    /// The close and the freeze as the hub runs them: TallyStart until the node's Ready, then a
    /// request over it and the empty Readys of the next members up to the freeze quorum, served
    /// by the fake hub. Nothing is pushed.
    pub async fn close_and_freeze(&mut self) -> FreezeRequest {
        let (own, proofs) = self.tally_start_ready().await;
        self.store_complaints(&own, &proofs);
        let mut readys = vec![own];
        for i in 1..=self.e.params.nu {
            if readys.len() < self.e.params.freeze_quorum() && i != self.e.my_index() {
                readys.push(self.sim_ready(i, &[]));
            }
        }
        readys.sort_by_key(|r| r.index);
        let req = self.freeze_request(readys);
        self.hub.with(|s| s.freeze_request = Some(req.clone()));
        req
    }

    /// The certificate of `req`'s Ready signers, served by the fake hub, now `Tallying`, and
    /// pushed; the node's output (a partial, an abstain, nothing for an empty counted set, or an
    /// error).
    pub async fn certify(&self, req: &FreezeRequest) -> Option<WardenToHub> {
        let indices: Vec<u8> = req.readys.iter().map(|r| r.index).collect();
        let cert = self.certificate(&req.freeze(), &indices);
        self.hub.with(|s| {
            s.certificate = Some(cert.clone());
            s.info.as_mut().unwrap().state = ElectionState::Tallying;
        });
        (self.node)
            .handle_push(HubToWarden::FreezeCertificate { certificate: cert })
            .await
    }

    /// The whole tally of the committed log ([`Self::close_and_freeze`], the node's ack, then
    /// [`Self::certify`]); returns the request and the node's output.
    pub async fn verified_tally(&mut self) -> (FreezeRequest, Option<WardenToHub>) {
        let req = self.close_and_freeze().await;
        let ack = (self.node)
            .handle_push(HubToWarden::FreezeRequest {
                request: req.clone(),
            })
            .await;
        assert!(matches!(ack, Some(WardenToHub::FreezeAck(_))), "{ack:?}");
        let out = self.certify(&req).await;
        (req, out)
    }

    /// Every committed package of the fake log, in log order, for selection.
    pub fn logged(&self) -> Vec<(LoggedPackage, Vec<u8>)> {
        let mut out = vec![];
        for (n, batch) in self.committed.iter().enumerate() {
            for (pos, p) in batch.iter().enumerate() {
                out.push((
                    LoggedPackage {
                        batch_no: n as u32,
                        position: pos as u32,
                        voter_id: p[33..65].try_into().unwrap(),
                        digest: digest_in(&self.e.params, p),
                        cast_at: wardens_protocol::package::header_cast_at(p).unwrap(),
                    },
                    p.clone(),
                ));
            }
        }
        out
    }
}

/// Fails if `needle` occurs in any file directly under `dir` or `dir/secrets`.
pub fn assert_absent(dir: &Path, needle: &[u8], what: &str) {
    for d in [dir.to_path_buf(), dir.join("secrets")] {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_file() {
                let bytes = std::fs::read(&path).unwrap();
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle),
                    "{what} found in {}",
                    path.display()
                );
            }
        }
    }
}

pub fn read_node_seed(dir: &Path, eid: &ElectionId) -> Option<[u8; 64]> {
    let s = wardens_node::secrets::SecretStore::open(dir).unwrap();
    s.read_seed(eid).unwrap().map(|k| *k.as_bytes())
}
