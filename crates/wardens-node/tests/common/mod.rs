//! Shared fixtures for the node tests: deterministic warden keys, an election with a real
//! ceremony, ballots built with the real package code, and a node on an in-memory hub.
#![allow(dead_code)]
pub mod fake_hub;

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::{Fp, KemDecapsKey, KemSeed, UserSigningKey, WardenSigningKey};
use wardens_node::{Node, NodeTimeouts};
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, LogEntryInfo, batch_digest, log_head_next, package_digests,
};
use wardens_protocol::ceremony::{ElectionKeySet, VerifiedKeySet, WardenElectionKey};
use wardens_protocol::complaint::{ComplaintVerifier, Ready};
use wardens_protocol::complaint_testing::{DecapsComplaintVerifier, TagComplaintProver, lookup_in};
use wardens_protocol::package::{
    HandleOpening, Package, PackageLayout, build_package, open_share, parse_package, pkg_digest,
};
use wardens_protocol::params::{
    ElectionParams, FLAG_VERIFIED, PARAMS_VERSION, RevoteParams, TrustedWardens, census_root,
    compute_election_id, dummy_root, sign_create, voter_id, warden_id,
};
use wardens_protocol::selection::{SelectionEntry, SelectionOutput, SelectionStatement};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{ExclusionReport, ExclusionSet, FinalManifest, LoggedPackage};
use wardens_protocol::validator::{BallotValidator, ValidityError};
use wardens_protocol::wire::{ElectionInfo, HubToWarden, WardenToHub};
use wardens_protocol::zero::ZeroPackage;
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
    pub voters: Vec<UserSigningKey>,
    pub members: Vec<usize>,
    /// Seeds of the simulated wardens, by committee position (`None` for the node).
    pub seeds: Vec<Option<KemSeed>>,
    /// Verified elections: the sorted dummy voter ids `dummy_root` covers.
    pub dummies: Vec<VoterId>,
}

pub fn election(
    members: &[usize],
    theta: u8,
    q: u8,
    nf: u8,
    n_voters: usize,
    seed: u64,
) -> Election {
    election_flags(members, theta, q, nf, n_voters, seed, 0, false)
}

/// [`election`] with `FLAG_VERIFIED`.
pub fn verified_election(
    members: &[usize],
    theta: u8,
    q: u8,
    nf: u8,
    n_voters: usize,
    seed: u64,
) -> Election {
    // Verified elections need nu >= 3 theta - 2: add committee members up to that.
    let mut members = members.to_vec();
    while members.len() + 2 < 3 * usize::from(theta) {
        members.push(members.iter().max().map_or(0, |m| m + 1));
    }
    election_flags(&members, theta, q, nf, n_voters, seed, FLAG_VERIFIED, false)
}

/// [`verified_election`] whose dummy list (correctly rooted) holds a census member.
pub fn verified_election_overlapping(members: &[usize], n_voters: usize, seed: u64) -> Election {
    election_flags(members, 2, 2, 1, n_voters, seed, FLAG_VERIFIED, true)
}

#[allow(clippy::too_many_arguments)]
fn election_flags(
    members: &[usize],
    theta: u8,
    q: u8,
    nf: u8,
    n_voters: usize,
    seed: u64,
    flags: u8,
    overlap: bool,
) -> Election {
    let mut r = rng(seed);
    let organizer = UserSigningKey::generate(&mut r);
    let voters: Vec<UserSigningKey> = (0..n_voters)
        .map(|_| UserSigningKey::generate(&mut r))
        .collect();
    let mut census: Vec<VoterId> = voters
        .iter()
        .map(|v| voter_id(v.public_key().as_bytes()))
        .collect();
    census.sort_unstable();
    let organizer_pk = organizer.public_key().as_bytes().to_vec();
    let mut organizer_nonce = [0u8; 32];
    organizer_nonce[..8].copy_from_slice(&seed.to_le_bytes());
    let t = now();
    let dummies = if overlap {
        vec![census[0]]
    } else {
        vec![[0xD0; 32]]
    };
    let revotes = if flags & FLAG_VERIFIED != 0 {
        RevoteParams {
            dummy_root: dummy_root(&dummies).unwrap(),
            dummy_count: 1,
            epoch_secs: 3600,
            dummies_min: 1,
            dummies_max: 2,
            max_epoch_intake: 500,
            min_selected: 1,
        }
    } else {
        RevoteParams::default()
    };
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
        flags,
        organizer_pk,
        census_root: census_root(&census).unwrap(),
        census_size: census.len() as u32,
        committee: members
            .iter()
            .map(|&i| warden_id(&warden_sk(i).public_key()))
            .collect(),
        revotes,
    };
    let organizer_sig = sign_create(&params, &organizer, &mut r).unwrap();
    let seeds = members
        .iter()
        .map(|&i| (i != 0).then(|| KemSeed::generate(&mut r)))
        .collect();
    Election {
        params,
        organizer_sig,
        voters,
        members: members.to_vec(),
        seeds,
        dummies,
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

    pub fn voter_id(&self, v: usize) -> VoterId {
        voter_id(self.voters[v].public_key().as_bytes())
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

    /// Shares of simulated warden `index` summed over `packages`.
    pub fn share_sum(&self, index: u8, packages: &[Vec<u8>]) -> Vec<Fp> {
        let dk = KemDecapsKey::from_seed(self.seed(index));
        let mut sums = vec![Fp::ZERO; usize::from(self.params.num_fields)];
        for p in packages {
            let pkg = parse_package(&self.params, p).unwrap();
            let s = open_share(&self.params, index, &dk, &pkg).unwrap();
            wardens_protocol::tally::accumulate(&mut sums, &s);
        }
        sums
    }

    pub fn report(&self, index: u8, head: Digest, bad: Vec<Digest>) -> ExclusionReport {
        ExclusionReport::create(self.eid(), index, head, bad, &self.sk(index), &mut rng(99))
            .unwrap()
    }
}

/// Flips one byte of `ct_index` (bad KEM ciphertext toward that warden only).
pub fn corrupt_ct(params: &ElectionParams, mut pkg: Vec<u8>, index: u8) -> Vec<u8> {
    let r = PackageLayout::new(params).ct_range(index).unwrap();
    pkg[r.start + 5] ^= 0x01;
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
    /// Every ballot's handle opening, in intake order (its sequence number is its position).
    pub openings: Vec<(Digest, HandleOpening)>,
    /// Verified close side, once set up: each index's flag key and zero package.
    pub kfs: Vec<Digest>,
    pub zero: Vec<ZeroPackage>,
}

pub fn open_node(dir: &Path, hub: &FakeHub, trusted: TrustedWardens) -> Node<FakeHub> {
    Node::open(dir, warden_sk(0), hub.clone(), trusted, test_timeouts()).unwrap()
}

/// Accepts any package that carries a proof (the node tests do not test proof systems).
pub struct AnyProof;

impl BallotValidator for AnyProof {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        proof
            .map(|_| ())
            .ok_or(ValidityError::Invalid("missing proof".into()))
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

/// A node with the test validator, tally prover, complaint, zero and selection proof pairs,
/// for verified elections.
pub fn open_verified_node(dir: &Path, hub: &FakeHub, e: &Election) -> Node<FakeHub> {
    use wardens_protocol::testing::*;
    open_node(dir, hub, trusted_all())
        .with_validator(Some(Arc::new(AnyProof)))
        .with_tally_prover(Some(Arc::new(WitnessTallyProver)))
        .with_complaints(
            Some(Arc::new(TagComplaintProver)),
            Some(complaint_verifier(dir, e)),
        )
        .with_revotes(
            Some(Arc::new(WitnessZeroProver)),
            Some(Arc::new(WitnessZeroVerifier)),
            Some(Arc::new(WitnessSelectionVerifier)),
        )
}

pub fn test_timeouts() -> NodeTimeouts {
    NodeTimeouts {
        unreachable_destroy_after: Duration::from_secs(1),
        ..NodeTimeouts::default()
    }
}

impl Harness {
    /// A node (warden 0) on a fresh data dir, with the election known to the fake hub in
    /// `KeyCeremony` state.
    pub fn new(name: &str, e: Election) -> Harness {
        let dir = tmpdir(name);
        let hub = FakeHub::default();
        hub.with(|s| {
            s.info = Some(ElectionInfo {
                params: e.params.clone(),
                organizer_sig: e.organizer_sig.clone(),
                state: ElectionState::KeyCeremony,
                key_set: None,
                batch_count: 0,
                log_head: None,
                flag_keys: Vec::new(),
            })
        });
        let node = open_node(&dir, &hub, trusted_all());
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
            openings: vec![],
            kfs: vec![],
            zero: vec![],
        }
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
        let vid = self.e.voter_id(voter);
        if !self.e.params.verified() {
            return build_package(self.vks.as_ref().unwrap(), &vid, votes, &mut self.rng).unwrap();
        }
        let o = HandleOpening::random(vid, &mut self.rng);
        let handle = o.handle(&self.e.eid());
        let p = build_package(self.vks.as_ref().unwrap(), &handle, votes, &mut self.rng).unwrap();
        self.openings.push((pkg_digest(&p), o));
        p
    }

    /// Verified close side, once: the node's flag key and zero package through its handlers,
    /// the simulated wardens' made here, and the census and dummy lists on the fake hub.
    pub async fn close_side(&mut self) {
        use wardens_protocol::ceremony::FlagKeyAck;
        use wardens_protocol::zero::ZeroProver;
        if !self.kfs.is_empty() {
            return;
        }
        let ks = self
            .hub
            .with(|s| s.info.as_ref().unwrap().key_set.clone().unwrap());
        let vks = self.vks.clone().unwrap();
        let (mut acks, mut kfs, mut zero) = (vec![], vec![], vec![]);
        for i in 1..=self.e.params.nu {
            let ek =
                wardens_crypto::EncapsKey::from_bytes(&ks.keys[usize::from(i) - 1].ek).unwrap();
            let (ct, ss) = ek.encaps(&mut self.rng);
            let kf = *wardens_crypto::flag_key(i, &ss, &self.e.eid());
            let tag = wardens_crypto::flag_tag(i, &kf);
            if self.e.members[usize::from(i) - 1] == 0 {
                let push = HubToWarden::FlagKey {
                    election_id: self.e.eid(),
                    index: i,
                    ct: ct.as_bytes().to_vec(),
                    tag,
                };
                let Some(WardenToHub::FlagKeyAck(a)) = self.node.handle_push(push).await else {
                    panic!("no flag-key ack");
                };
                acks.push(a);
                let deal = HubToWarden::ZeroDeal {
                    key_set: ks.clone(),
                };
                match self.node.handle_push(deal).await {
                    Some(WardenToHub::ZeroPackage(z)) => zero.push(z),
                    other => panic!("no zero package: {other:?}"),
                }
            } else {
                acks.push(
                    FlagKeyAck::create(&self.e.params, i, tag, &self.e.sk(i), &mut self.rng)
                        .unwrap(),
                );
                let (pkg, proof) = wardens_protocol::testing::WitnessZeroProver
                    .deal(&self.e.params, i, &vks.eks)
                    .unwrap();
                zero.push(
                    ZeroPackage::create(
                        &self.e.params,
                        i,
                        pkg,
                        proof,
                        &self.e.sk(i),
                        &mut self.rng,
                    )
                    .unwrap(),
                );
            }
            kfs.push(kf);
        }
        let mut census: Vec<VoterId> = (0..self.e.voters.len())
            .map(|v| self.e.voter_id(v))
            .collect();
        census.sort_unstable();
        self.hub.with(|s| {
            s.info.as_mut().unwrap().flag_keys = acks;
            s.zero_packages = zero.clone();
            s.rolls = Some(wardens_protocol::wire::CensusResponse {
                census,
                dummies: self.e.dummies.clone(),
            });
        });
        self.kfs = kfs;
        self.zero = zero;
    }

    /// The honest selection over the fake log with `x` excluded, by intake order.
    pub fn selection(&self, x: &std::collections::BTreeSet<Digest>) -> SelectionOutput {
        use wardens_protocol::selection::{SelectionProver, SelectionWitness};
        let logged = self.logged();
        let entries: Vec<SelectionEntry> = logged
            .iter()
            .map(|(p, _)| SelectionEntry {
                handle: p.voter_id,
                excluded: x.contains(&p.digest),
            })
            .collect();
        let (mut openings, mut seqs) = (vec![], vec![]);
        for (p, _) in &logged {
            let k = self
                .openings
                .iter()
                .position(|(d, _)| *d == p.digest)
                .unwrap();
            openings.push(self.openings[k].1.clone());
            seqs.push(k as u64);
        }
        let rolls = self.hub.with(|s| s.rolls.clone().unwrap());
        let tags: Vec<Digest> = (1..=self.e.params.nu)
            .zip(&self.kfs)
            .map(|(i, k)| wardens_crypto::flag_tag(i, k))
            .collect();
        let st = SelectionStatement {
            params: &self.e.params,
            entries: &entries,
            census: &rolls.census,
            dummies: &rolls.dummies,
            flag_tags: &tags,
        };
        let w = SelectionWitness {
            openings: &openings,
            seqs: &seqs,
            flag_keys: &self.kfs,
            seed: &[5; 32],
            cancel: &std::sync::atomic::AtomicBool::new(false),
        };
        wardens_protocol::testing::WitnessSelectionProver
            .prove(&st, &w)
            .unwrap()
    }

    /// A ballot whose ciphertext toward warden `index` is corrupted.
    pub fn bad_ballot(&mut self, voter: usize, votes: &[u64], index: u8) -> Vec<u8> {
        let b = self.ballot(voter, votes);
        let b = corrupt_ct(&self.e.params, b, index);
        if let Some(last) = self.openings.last_mut() {
            last.0 = pkg_digest(&b);
        }
        b
    }

    pub fn offer(&self, n: u32, prev: Digest, packages: &[Vec<u8>]) -> HubToWarden {
        let proofs = if self.e.params.verified() {
            vec![vec![1]; packages.len()]
        } else {
            vec![]
        };
        HubToWarden::CustodyOffer {
            election_id: self.e.eid(),
            batch_no: n,
            prev_head: prev,
            d_b: batch_digest(&self.e.eid(), &package_digests(packages)),
            packages: packages.to_vec(),
            proofs,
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
        let d_b = batch_digest(&self.e.eid(), &package_digests(&packages));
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
        self.hub.with(|s| {
            s.log.push(entry.clone());
            s.batches.push(packages.clone());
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

    /// Closes on the hub side and sends TallyStart; returns the node's report.
    pub async fn tally_start(&mut self) -> ExclusionReport {
        let m = self.manifest();
        self.hub.with(|s| {
            s.manifest = Some(m.clone());
            s.info.as_mut().unwrap().state = ElectionState::Closing;
        });
        match self
            .node
            .handle_push(HubToWarden::TallyStart { manifest: m })
            .await
        {
            Some(WardenToHub::ExclusionReport(r)) => r,
            other => panic!("expected ExclusionReport, got {other:?}"),
        }
    }

    /// Verified elections: closes on the hub side and sends TallyStart until the node answers
    /// with its Ready (it reports progress while the background prover runs); returns the Ready
    /// and its complaint proofs, from the node's database, in list order.
    pub async fn tally_start_ready(&mut self) -> (Ready, Vec<Vec<u8>>) {
        self.close_side().await;
        let m = self.manifest();
        self.hub.with(|s| {
            s.manifest = Some(m.clone());
            s.info.as_mut().unwrap().state = ElectionState::Closing;
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            let push = HubToWarden::TallyStart {
                manifest: m.clone(),
            };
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

    /// Freezes X from `reports` on the hub side and returns the set.
    pub fn freeze(&self, reports: &[ExclusionReport]) -> ExclusionSet {
        let set = ExclusionSet::from_reports(self.e.eid(), self.head, reports);
        self.hub.with(|s| {
            s.set = Some(set.clone());
            s.info.as_mut().unwrap().state = ElectionState::Tallying;
        });
        set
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
                        digest: wardens_protocol::package::pkg_digest(p),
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
