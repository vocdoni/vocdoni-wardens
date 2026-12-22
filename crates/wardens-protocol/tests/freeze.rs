//! Verified-mode freeze: the Ready quorum, complaint blobs checked against the logged packages,
//! `X` as the union of the lists, and the quorum certificate.
mod common;

use std::collections::BTreeMap;

use rand::rngs::ChaCha20Rng;

use common::*;
use wardens_crypto::lattice::{Matrix, opens};
use wardens_crypto::{Ciphertext, Digest, KemDecapsKey, KemSeed, h, lattice_seed};
use wardens_protocol::complaint::{
    ComplaintClaim, ComplaintError, ComplaintProver, ComplaintVerifier, Ready, ReadyEntry,
    ReadyRefusal, complaint_digest, complaint_inputs, decode_complaint, encode_complaint,
    prove_complaint, ready_body, verify_complaint,
};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{
    ComplaintSet, Freeze, FreezeAck, FreezeCertificate, FreezeContext, FreezeRequest,
    counted_set_digest, freeze_ack_body,
};
use wardens_protocol::package::{
    FullPackage, Package, PackageLayout, build_package, check_full_share, parse_full_package,
};
use wardens_protocol::params::{ElectionParams, FLAG_VERIFIED};
use wardens_protocol::proofs::{ProofsTree, leaf, path_with, verify_path};
use wardens_protocol::tally::{
    CommitmentSums, ExclusionSet, FinalManifest, LoggedPackage, counted_set, final_digests,
};
use wardens_protocol::wire::MAX_COMPLAINT_PROOF_BYTES;

const HEAD: Digest = [7; 32];

fn tag(index: u8, ek: &[u8], ct: &Ciphertext, ctx: &Digest, claim: &ComplaintClaim) -> Vec<u8> {
    let claim = encode_complaint(claim, ct, &[]);
    h(
        "freeze-test-complaint",
        &[&[index], ek, ct.as_bytes(), ctx, &claim],
    )
    .to_vec()
}

/// Claims the seed of its own decapsulation, with a tag "proof".
struct TagProver;

impl ComplaintProver for TagProver {
    fn prove(
        &self,
        _params: &ElectionParams,
        index: u8,
        seed: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
    ) -> Result<(ComplaintClaim, Vec<u8>), ComplaintError> {
        let s = lattice_seed(&KemDecapsKey::from_seed(seed).decaps(ct), ctx, index);
        let claim = ComplaintClaim::Seed(*s);
        let proof = tag(index, ek, ct, ctx, &claim);
        Ok((claim, proof))
    }
}

/// Returns a fixed claim with a tag "proof".
struct FixedProver(ComplaintClaim);

impl ComplaintProver for FixedProver {
    fn prove(
        &self,
        _params: &ElectionParams,
        index: u8,
        _seed: &KemSeed,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
    ) -> Result<(ComplaintClaim, Vec<u8>), ComplaintError> {
        Ok((self.0.clone(), tag(index, ek, ct, ctx, &self.0)))
    }
}

/// A sound test verifier: the proof is a tag over the statement and claim, and the verifier
/// decapsulates with the warden's seed and accepts only a `Seed` claim equal to its own.
struct Decaps(Vec<[u8; 64]>);

impl ComplaintVerifier for Decaps {
    fn verify(
        &self,
        _params: &ElectionParams,
        index: u8,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        claim: &ComplaintClaim,
        proof: &[u8],
    ) -> Result<(), ComplaintError> {
        let invalid = |w: &str| Err(ComplaintError::Invalid(w.into()));
        if proof != tag(index, ek, ct, ctx, claim).as_slice() {
            return invalid("not a proof of this statement");
        }
        let ComplaintClaim::Seed(s) = claim else {
            return invalid("seed claims only");
        };
        let seed = KemSeed::from_bytes(&self.0[usize::from(index - 1)]);
        let dk = KemDecapsKey::from_seed(&seed);
        if dk.encaps_key().to_bytes() != ek {
            return invalid("wrong key");
        }
        if *lattice_seed(&dk.decaps(ct), ctx, index) != *s {
            return invalid("not the decapsulated seed");
        }
        Ok(())
    }
}

/// Accepts every proof: what a `Malformed` claim needs beyond its proof (nothing).
struct AcceptAll;

impl ComplaintVerifier for AcceptAll {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &Ciphertext,
        _: &Digest,
        _: &ComplaintClaim,
        _: &[u8],
    ) -> Result<(), ComplaintError> {
        Ok(())
    }
}

struct World {
    f: Fixture,
    params: ElectionParams,
    log: Vec<LoggedPackage>,
    /// Each logged package in its full form, as its voter built it.
    packages: BTreeMap<Digest, FullPackage>,
    /// The same packages in their public form, as a checker holds them.
    public: BTreeMap<Digest, Package>,
    eks: Vec<Vec<u8>>,
    verifier: Decaps,
    matrix: Matrix,
}

/// nu = 4, theta = 2 (quorum 3). Voter 0 honest (A); voter 1's package fails at warden 1 (B);
/// voter 2's at warden 2 (C); voter 3 first sends one failing at warden 3 (E1), then an honest
/// one (E2), so E1 is superseded and never needs a complaint.
fn world(seed: u64) -> World {
    let mut f = fixture(4, 2, 2, 1, 4, seed);
    let mut params = f.params.clone();
    params.flags |= FLAG_VERIFIED;
    let layout = PackageLayout::new(&params);
    let mut bytes = Vec::new();
    for (voter, bad) in [
        (0, None),
        (1, Some(1)),
        (2, Some(2)),
        (3, Some(3)),
        (3, None),
    ] {
        let vid = f.census[voter];
        let mut p = build_package(
            &f.verified,
            &f.matrix,
            &vid,
            1,
            f.verified.params.start,
            &[1],
            &mut f.rng,
        )
        .unwrap();
        if let Some(i) = bad {
            p[layout.ct_range(i).unwrap().start + 3] ^= 1;
        }
        bytes.push(p);
    }
    let mut log = Vec::new();
    let mut packages = BTreeMap::new();
    for (pos, b) in bytes.iter().enumerate() {
        let pkg = parse_full_package(&params, b).unwrap();
        log.push(LoggedPackage {
            batch_no: 0,
            position: pos as u32,
            voter_id: pkg.voter_id,
            digest: pkg.digest(),
            cast_at: pkg.cast_at,
        });
        packages.insert(pkg.digest(), pkg);
    }
    let public = (packages.iter())
        .map(|(d, p)| (*d, p.package.clone()))
        .collect();
    World {
        eks: f.key_set.keys.iter().map(|k| k.ek.clone()).collect(),
        verifier: Decaps(f.seeds.iter().map(|s| *s.as_bytes()).collect()),
        matrix: f.matrix.clone(),
        f,
        params,
        log,
        packages,
        public,
    }
}

fn manifest(w: &World) -> FinalManifest {
    FinalManifest {
        election_id: w.params.election_id,
        batch_count: 1,
        manifest_head: HEAD,
    }
}

impl World {
    fn digest(&self, pos: usize) -> Digest {
        self.log[pos].digest
    }

    /// Warden `index`'s seed-claim blob against `pkg`, whether or not it opens.
    fn blob(&self, index: u8, pkg: &FullPackage) -> Vec<u8> {
        let (_, ctx, _) = complaint_inputs(index, pkg).unwrap();
        let ct = pkg.ct(index).unwrap();
        let seed = &self.f.seeds[usize::from(index - 1)];
        let ek = &self.eks[usize::from(index - 1)];
        let (claim, proof) = TagProver
            .prove(&self.params, index, seed, ek, ct, &ctx)
            .unwrap();
        encode_complaint(&claim, ct, &proof)
    }

    fn prove(
        &self,
        prover: &dyn ComplaintProver,
        index: u8,
        pkg: &FullPackage,
    ) -> Result<Vec<u8>, ComplaintError> {
        let i = usize::from(index - 1);
        prove_complaint(
            prover,
            &self.params,
            &self.matrix,
            index,
            &self.f.seeds[i],
            &self.eks[i],
            pkg,
            pkg.ct(index).unwrap(),
        )
    }

    fn verify(
        &self,
        v: &dyn ComplaintVerifier,
        index: u8,
        pkg: &Package,
        blob: &[u8],
    ) -> Result<(), ComplaintError> {
        let ek = &self.eks[usize::from(index - 1)];
        verify_complaint(Some(v), &self.params, &self.matrix, index, ek, pkg, blob)
    }

    /// Warden `index`'s Ready listing the packages at `positions`, with tag-proof blobs.
    fn ready(&mut self, index: u8, positions: &[usize]) -> (Ready, Vec<(Digest, Vec<u8>)>) {
        let mut proofs = Vec::new();
        let mut entries = Vec::new();
        for &pos in positions {
            let d = self.digest(pos);
            let proof = self.blob(index, &self.packages[&d]);
            entries.push(ReadyEntry {
                digest: d,
                proof_digest: complaint_digest(&proof),
            });
            proofs.push((d, proof));
        }
        let sk = &self.f.wardens[usize::from(index - 1)];
        let r = Ready::create(&manifest(self), index, entries, sk, &mut self.f.rng).unwrap();
        (r, proofs)
    }

    /// A request over `readys` with `X` their union and the counted set that follows.
    fn request(&self, readys: Vec<Ready>) -> FreezeRequest {
        let set = ExclusionSet::from_digests(
            self.params.election_id,
            HEAD,
            readys.iter().flat_map(|r| r.digests().copied()),
        );
        let counted = counted_set(&self.params, &self.log, &set.as_set()).unwrap();
        FreezeRequest {
            manifest: manifest(self),
            set,
            readys,
            counted_set_digest: counted_set_digest(&self.params.election_id, &counted),
            sums_digest: self.sums(&counted).digest(&self.params.election_id),
            proofs_root: ProofsTree::new(self.bodies(&counted)).root(),
        }
    }

    /// `(package digest, body_hash)` of each package of `counted`; a body stands in by its hash.
    fn bodies(&self, counted: &[LoggedPackage]) -> Vec<(Digest, Digest)> {
        (counted.iter())
            .map(|p| (p.digest, h("test-body", &[&p.digest])))
            .collect()
    }

    /// The commitment sums of `counted`.
    fn sums(&self, counted: &[LoggedPackage]) -> CommitmentSums {
        let mut sums = CommitmentSums::new(&self.params);
        for p in counted {
            sums.add(&self.packages[&p.digest]).unwrap();
        }
        sums
    }

    fn check(
        &self,
        req: &FreezeRequest,
        proofs: &BTreeMap<(u8, Digest), Vec<u8>>,
    ) -> Result<wardens_protocol::freeze::Freeze, TallyError> {
        let cx = FreezeContext {
            params: &self.params,
            trusted: &self.f.trusted,
            log: &self.log,
        };
        let cs = ComplaintSet {
            eks: &self.eks,
            packages: &self.public,
            proofs,
            verifier: Some(&self.verifier),
            matrix: &self.matrix,
        };
        req.check(&cx, &cs)
    }
}

/// The honest request: Ready messages of wardens 1, 2 and 3 (warden 4's is late), and proofs.
fn honest(w: &mut World) -> (FreezeRequest, BTreeMap<(u8, Digest), Vec<u8>>) {
    let mut proofs = BTreeMap::new();
    let mut readys = Vec::new();
    for (i, pos) in [(1u8, vec![1]), (2, vec![2]), (3, vec![])] {
        let (r, p) = w.ready(i, &pos);
        proofs.extend(p.into_iter().map(|(d, b)| ((i, d), b)));
        readys.push(r);
    }
    (w.request(readys), proofs)
}

#[test]
fn honest_request_excludes_the_proven_packages() {
    let mut w = world(1);
    let (req, proofs) = honest(&mut w);
    let mut x = vec![w.digest(1), w.digest(2)];
    x.sort();
    assert_eq!(req.set.excluded, x);
    assert_eq!(w.check(&req, &proofs).unwrap(), req.freeze());
    // Counted: voter 0's package and voter 3's last; the superseded E1 needed no complaint.
    let counted = [w.log[0], w.log[4]];
    assert_eq!(
        req.counted_set_digest,
        counted_set_digest(&w.params.election_id, &counted)
    );
    // The freeze binds the sums of exactly that set; the superseded E1 added is refused.
    let freeze = req.freeze();
    freeze.check_sums(&w.sums(&counted)).unwrap();
    assert_eq!(
        freeze.check_sums(&w.sums(&[w.log[0], w.log[3], w.log[4]])),
        Err(TallyError::SumsMismatch)
    );
    assert_eq!(
        freeze.check_sums(&w.sums(&[w.log[0]])),
        Err(TallyError::SumsMismatch)
    );
    // SDK-7: the lists' check hands out the counted set it built, the one the digest binds.
    let cx = FreezeContext {
        params: &w.params,
        trusted: &w.f.trusted,
        log: &w.log,
    };
    let (f, set) = req.check_lists_counted(&cx).unwrap();
    assert_eq!((f, set), (req.freeze(), counted.to_vec()));
}

#[test]
fn a_request_needs_a_quorum_of_distinct_readys() {
    let mut w = world(2);
    let (req, proofs) = honest(&mut w);
    let mut few = req.clone();
    few.readys.pop();
    let few = w.request(few.readys);
    assert_eq!(
        w.check(&few, &proofs),
        Err(TallyError::TooFewReadys { got: 2, need: 3 })
    );
    let mut dup = req.clone();
    dup.readys[2] = dup.readys[1].clone();
    let dup = w.request(dup.readys);
    assert_eq!(w.check(&dup, &proofs), Err(TallyError::DuplicateIndex(2)));
    // A Ready moved to another index does not verify for it.
    let mut forged = req;
    forged.readys[2].index = 4;
    assert!(matches!(
        w.check(&forged, &proofs),
        Err(TallyError::Signature(_))
    ));
}

#[test]
fn x_must_be_the_union_of_the_lists() {
    let mut w = world(3);
    let (mut req, proofs) = honest(&mut w);
    // Drop C from X: voter 2 would count without anyone being able to open its share at 2.
    let keep = w.digest(1);
    req.set = ExclusionSet::from_digests(w.params.election_id, HEAD, [keep]);
    let counted = counted_set(&w.params, &w.log, &req.set.as_set()).unwrap();
    req.counted_set_digest = counted_set_digest(&w.params.election_id, &counted);
    assert_eq!(w.check(&req, &proofs), Err(TallyError::ExclusionMismatch));
}

#[test]
fn a_false_complaint_makes_the_request_invalid() {
    let mut w = world(4);
    let (req, mut proofs) = honest(&mut w);
    // Warden 3 lists voter 0's package, which opens: its tag proof is refused.
    let (liar, p) = w.ready(3, &[0]);
    proofs.extend(p.into_iter().map(|(d, b)| ((3, d), b)));
    let mut readys = req.readys.clone();
    readys[2] = liar;
    let lying = w.request(readys);
    match w.check(&lying, &proofs) {
        Err(TallyError::BadComplaint {
            index: 3, reason, ..
        }) => {
            assert!(reason.contains("opens"), "{reason}")
        }
        other => panic!("expected BadComplaint, got {other:?}"),
    }
    // Warden 3 cannot list the superseded E1 either.
    let (stale, p) = w.ready(3, &[3]);
    proofs.extend(p.into_iter().map(|(d, b)| ((3, d), b)));
    let mut readys = req.readys.clone();
    readys[2] = stale;
    let stale = w.request(readys);
    assert!(matches!(
        w.check(&stale, &proofs),
        Err(TallyError::NotFinal { index: 3, .. })
    ));
}

#[test]
fn every_complaint_must_be_the_signed_valid_proof() {
    let mut w = world(5);
    let (req, proofs) = honest(&mut w);
    let b = (1u8, w.digest(1));
    let mut swapped = proofs.clone();
    swapped.insert(b, vec![0; 32]);
    assert!(matches!(
        w.check(&req, &swapped),
        Err(TallyError::BadComplaint { index: 1, .. })
    ));
    // A valid proof, but warden 1 signed the digest of another one.
    let entry = ReadyEntry {
        digest: b.1,
        proof_digest: complaint_digest(b"another proof"),
    };
    let sk = &w.f.wardens[0];
    let unsigned = Ready::create(&manifest(&w), 1, vec![entry], sk, &mut w.f.rng).unwrap();
    let mut readys = req.readys.clone();
    readys[0] = unsigned;
    match w.check(&w.request(readys), &proofs) {
        Err(TallyError::BadComplaint {
            index: 1, reason, ..
        }) => {
            assert!(reason.contains("not the signed one"), "{reason}")
        }
        other => panic!("expected BadComplaint, got {other:?}"),
    }
    let mut missing = proofs.clone();
    missing.remove(&b);
    assert!(matches!(
        w.check(&req, &missing),
        Err(TallyError::BadComplaint { index: 1, .. })
    ));
    // No verifier: refused, never accepted.
    let cx = FreezeContext {
        params: &w.params,
        trusted: &w.f.trusted,
        log: &w.log,
    };
    let cs = ComplaintSet {
        eks: &w.eks,
        packages: &w.public,
        proofs: &proofs,
        verifier: None,
        matrix: &w.matrix,
    };
    match req.check(&cx, &cs) {
        Err(TallyError::BadComplaint { reason, .. }) => {
            assert!(reason.contains("no complaint verifier"), "{reason}")
        }
        other => panic!("expected BadComplaint, got {other:?}"),
    }
}

#[test]
fn a_resurrected_package_changes_the_counted_set_digest() {
    let mut w = world(6);
    let (mut req, proofs) = honest(&mut w);
    // Voter 3's last package counts, never its earlier E1.
    let resurrected = [w.log[0], w.log[3]];
    req.counted_set_digest = counted_set_digest(&w.params.election_id, &resurrected);
    assert_eq!(w.check(&req, &proofs), Err(TallyError::CountedSetMismatch));
    let mut other_head = req;
    other_head.manifest.manifest_head = [8; 32];
    assert_eq!(
        w.check(&other_head, &proofs),
        Err(TallyError::MismatchedInputs)
    );
}

#[test]
fn certificate_needs_a_quorum_over_one_freeze() {
    let mut w = world(7);
    let freeze = honest(&mut w).0.freeze();
    let acks: Vec<FreezeAck> = (1..=4u8)
        .map(|i| {
            let sk = &w.f.wardens[usize::from(i - 1)];
            FreezeAck::create(freeze.clone(), i, sk, &mut w.f.rng).unwrap()
        })
        .collect();
    let cert = |acks: Vec<FreezeAck>| FreezeCertificate {
        freeze: freeze.clone(),
        acks,
    };
    let (params, trusted) = (&w.params, &w.f.trusted);
    cert(acks.clone()).verify(params, trusted).unwrap();
    cert(acks[1..].to_vec()).verify(params, trusted).unwrap();
    assert_eq!(
        cert(acks[2..].to_vec()).verify(params, trusted),
        Err(TallyError::IncompleteCertificate { got: 2, need: 3 })
    );
    let mut dup = acks[..3].to_vec();
    dup[2] = dup[1].clone();
    assert_eq!(
        cert(dup).verify(params, trusted),
        Err(TallyError::DuplicateIndex(2))
    );
    // An ack moved to another index does not verify for that index.
    let mut forged = acks[..3].to_vec();
    forged[0] = FreezeAck {
        index: 4,
        ..acks[1].clone()
    };
    assert!(matches!(
        cert(forged).verify(params, trusted),
        Err(TallyError::Signature(_))
    ));
    // A warden's ack over another freeze cannot complete this certificate.
    let mut other = freeze.clone();
    other.exclusion_digest = [9; 32];
    let mut split = acks[..3].to_vec();
    split[0] = FreezeAck::create(other, 1, &w.f.wardens[0], &mut w.f.rng).unwrap();
    assert_eq!(
        cert(split).verify(params, trusted),
        Err(TallyError::FreezeMismatch)
    );
    // Nor can an ack over other commitment sums: r acks agree on the sums too.
    let mut other_sums = freeze.clone();
    other_sums.sums_digest = [9; 32];
    let mut split = acks[..3].to_vec();
    split[2] = FreezeAck::create(other_sums, 3, &w.f.wardens[2], &mut w.f.rng).unwrap();
    assert_eq!(
        cert(split).verify(params, trusted),
        Err(TallyError::FreezeMismatch)
    );
    // The signed body covers the sums digest: an ack edited to other sums fails its signature.
    let mut edited = acks[0].clone();
    edited.freeze.sums_digest = [9; 32];
    assert!(matches!(
        edited.verify(params, trusted),
        Err(TallyError::Signature(_))
    ));
}

/// The digest binds the set of counted package digests and its size, not their log order
/// (the leaves are sorted so a voter can be shown membership or absence).
#[test]
fn counted_set_digest_binds_the_set_not_its_order() {
    let pkg = |position: u32, voter: u8, digest: u8| LoggedPackage {
        batch_no: 0,
        position,
        voter_id: [voter; 32],
        digest: [digest; 32],
        cast_at: 0,
    };
    let eid = [3u8; 32];
    let a = [pkg(0, 1, 1), pkg(1, 2, 2)];
    let b = [pkg(1, 2, 2), pkg(0, 1, 1)];
    assert_eq!(counted_set_digest(&eid, &a), counted_set_digest(&eid, &b));
    assert_ne!(
        counted_set_digest(&eid, &a),
        counted_set_digest(&eid, &[pkg(0, 1, 1), pkg(1, 2, 3)])
    );
    assert_ne!(
        counted_set_digest(&eid, &a),
        counted_set_digest(&eid, &a[..1])
    );
    assert_ne!(
        counted_set_digest(&eid, &a),
        counted_set_digest(&[4; 32], &a)
    );
    // Its own tag over `election_id || count || root`, the empty root being zero.
    let bytes = [eid.as_slice(), &0u64.to_le_bytes(), &[0u8; 32]].concat();
    assert_eq!(
        counted_set_digest(&eid, &[]),
        wardens_crypto::h("counted-root", &[&bytes])
    );
    assert_ne!(
        counted_set_digest(&eid, &[]),
        wardens_crypto::h("counted-set", &[&bytes])
    );
}

#[test]
fn seed_claim_of_a_mismatched_package_is_valid() {
    let w = world(9);
    // Voter 1's ciphertext toward warden 1 is corrupted: its commitment does not open.
    let pkg = &w.packages[&w.digest(1)];
    let blob = w.prove(&TagProver, 1, pkg).unwrap();
    let (claim, ct, _) = decode_complaint(&blob).unwrap();
    assert!(matches!(claim, ComplaintClaim::Seed(_)));
    assert_eq!(&ct, pkg.ct(1).unwrap());
    assert_eq!(w.verify(&w.verifier, 1, pkg, &blob), Ok(()));
    // The other wardens open it, so none of them has a complaint.
    for i in 2..=4 {
        assert_eq!(w.prove(&TagProver, i, pkg), Err(ComplaintError::Opens));
    }
}

#[test]
fn seed_claim_that_opens_is_refused_by_prover_and_verifier() {
    let w = world(10);
    let honest = &w.packages[&w.digest(0)];
    for i in 1..=4 {
        assert_eq!(w.prove(&TagProver, i, honest), Err(ComplaintError::Opens));
        // The same claim, encoded by hand: the public opening check refuses it, whatever the
        // proof system says.
        let blob = w.blob(i, honest);
        assert_eq!(
            w.verify(&w.verifier, i, honest, &blob),
            Err(ComplaintError::Opens)
        );
        assert_eq!(
            w.verify(&AcceptAll, i, honest, &blob),
            Err(ComplaintError::Opens)
        );
    }
}

#[test]
fn prover_refuses_a_seed_claim_that_is_not_its_own() {
    let w = world(11);
    let pkg = &w.packages[&w.digest(1)];
    let forged = FixedProver(ComplaintClaim::Seed([9; 32]));
    assert!(matches!(
        w.prove(&forged, 1, pkg),
        Err(ComplaintError::Prover(_))
    ));
}

#[test]
fn malformed_claim_is_refused_before_proving_when_the_own_seed_opens() {
    let w = world(12);
    // A package whose decapsulated seed opens is no complaint, whatever claim a prover would
    // make: the wrapper refuses before it calls the prover.
    let honest = &w.packages[&w.digest(0)];
    let malformed = FixedProver(ComplaintClaim::Malformed);
    assert_eq!(w.prove(&malformed, 1, honest), Err(ComplaintError::Opens));
    // One whose seed does not open gets the malformed blob, with no seed in it.
    let bad = &w.packages[&w.digest(1)];
    let blob = w.prove(&malformed, 1, bad).unwrap();
    assert_eq!(blob[0], 0x04);
    assert_eq!(blob.len(), 1 + 1088 + 32);
    assert_eq!(
        decode_complaint(&blob).unwrap().0,
        ComplaintClaim::Malformed
    );
}

#[test]
fn copied_ciphertext_complaint_is_upheld_and_does_not_open_the_victim() {
    let mut w = world(13);
    let victim_bytes = build_package(
        &w.f.verified,
        &w.matrix,
        &w.f.census[0],
        1,
        w.f.verified.params.start,
        &[1],
        &mut w.f.rng,
    )
    .unwrap();
    let victim = parse_full_package(&w.params, &victim_bytes).unwrap();
    // Another voter's package carries the victim's ciphertext toward warden 1.
    let mut copy = build_package(
        &w.f.verified,
        &w.matrix,
        &w.f.census[1],
        1,
        w.f.verified.params.start,
        &[1],
        &mut w.f.rng,
    )
    .unwrap();
    let r = PackageLayout::new(&w.params).ct_range(1).unwrap();
    copy[r.clone()].copy_from_slice(&victim_bytes[r]);
    let copy = parse_full_package(&w.params, &copy).unwrap();
    let blob = w.prove(&TagProver, 1, &copy).unwrap();
    assert_eq!(w.verify(&w.verifier, 1, &copy, &blob), Ok(()));
    // The complaint publishes the copied ciphertext, which is the victim's; the published seed
    // is not the victim's: it opens neither the victim's commitment nor the copy's, and the
    // victim still opens for warden 1.
    let (claim, ct, _) = decode_complaint(&blob).unwrap();
    assert_eq!(&ct, victim.ct(1).unwrap());
    let ComplaintClaim::Seed(s) = claim else {
        panic!("seed claim expected")
    };
    let dk = KemDecapsKey::from_seed(&w.f.seeds[0]);
    let (_, vctx, vc) = complaint_inputs(1, &victim).unwrap();
    assert_ne!(
        s,
        *lattice_seed(&dk.decaps(victim.ct(1).unwrap()), &vctx, 1)
    );
    assert!(!opens(&w.matrix, &s, &vc.t0));
    assert!(check_full_share(&w.params, &w.matrix, 1, &dk, &victim).is_ok());
    assert_eq!(w.prove(&TagProver, 1, &victim), Err(ComplaintError::Opens));
}

#[test]
fn malformed_claim_excludes_on_its_proof_alone() {
    let w = world(14);
    let honest = &w.packages[&w.digest(0)];
    let malformed = encode_complaint(
        &ComplaintClaim::Malformed,
        honest.ct(2).unwrap(),
        b"any proof",
    );
    assert_eq!(w.verify(&AcceptAll, 2, honest, &malformed), Ok(()));
    // The test pair proves no Malformed claim: it is its verifier that refuses it.
    assert!(matches!(
        w.verify(&w.verifier, 2, honest, &malformed),
        Err(ComplaintError::Invalid(_))
    ));
}

#[test]
fn complaint_blob_decoding_is_strict() {
    let seed = [3u8; 32];
    let ct = Ciphertext::from_slice(&[0xC7; 1088]).unwrap();
    let s = encode_complaint(&ComplaintClaim::Seed(seed), &ct, b"pr");
    assert_eq!(s.len(), 1 + 1088 + 32 + 2);
    assert_eq!(
        (s[0], &s[1..1089], &s[1089..1121]),
        (0x03, &[0xC7; 1088][..], &seed[..])
    );
    assert_eq!(
        decode_complaint(&s),
        Ok((ComplaintClaim::Seed(seed), ct.clone(), &b"pr"[..]))
    );
    let m = encode_complaint(&ComplaintClaim::Malformed, &ct, b"pr");
    assert_eq!(m, [&[0x04][..], &[0xC7; 1088], b"pr"].concat());
    assert_eq!(
        decode_complaint(&m),
        Ok((ComplaintClaim::Malformed, ct.clone(), &b"pr"[..]))
    );
    // The retired tags of the blob without a ciphertext, unknown tags, a truncated ciphertext
    // or seed, and an empty proof are all refused.
    let retired_seed = [&[0x01][..], &s[1..]].concat();
    let retired_malformed = [&[0x02][..], &m[1..]].concat();
    for bad in [
        &[][..],
        &[0x00, 1, 2][..],
        &[0x01, 1, 2][..],
        &[0x02, 1, 2][..],
        &[0x05, 1, 2][..],
        &[0xFF][..],
        &retired_seed[..],
        &retired_malformed[..],
        &s[..1088],
        &s[..1089 + 31],
        &s[..1121],
        &m[..1089],
        &m[..100],
        &[0x04][..],
    ] {
        assert_eq!(
            decode_complaint(bad),
            Err(ComplaintError::Blob),
            "{:?}",
            &bad[..bad.len().min(4)]
        );
    }
    // The proof inside the blob is held to the complaint crate's 4 MiB, the blob to the cap.
    let inner = wardens_protocol::wire::MAX_COMPLAINT_INNER_PROOF_BYTES;
    let at_cap = encode_complaint(&ComplaintClaim::Seed(seed), &ct, &vec![1; inner]);
    assert_eq!(at_cap.len(), MAX_COMPLAINT_PROOF_BYTES);
    assert!(decode_complaint(&at_cap).is_ok());
    let over = encode_complaint(&ComplaintClaim::Malformed, &ct, &vec![1; inner + 1]);
    assert!(over.len() < MAX_COMPLAINT_PROOF_BYTES);
    assert_eq!(decode_complaint(&over), Err(ComplaintError::Blob));
    let w = world(15);
    let pkg = &w.packages[&w.digest(1)];
    let big = vec![0x04; MAX_COMPLAINT_PROOF_BYTES + 1];
    assert_eq!(
        w.verify(&AcceptAll, 1, pkg, &big),
        Err(ComplaintError::TooLarge)
    );
    assert_eq!(
        w.verify(&AcceptAll, 1, pkg, &[0x01; 20]),
        Err(ComplaintError::Blob)
    );
}

#[test]
fn the_complaint_blob_cap_is_pinned() {
    assert_eq!(MAX_COMPLAINT_PROOF_BYTES, 4_195_425);
    assert_eq!(MAX_COMPLAINT_PROOF_BYTES, 1 + 1088 + 32 + (4 << 20));
}

/// SPEC.md "Complaint proving": a blob whose ciphertext does not hash to `cd_i` of the package
/// is refused before its proof is looked at, whatever the claim.
#[test]
fn a_complaint_about_another_ciphertext_is_refused() {
    let w = world(18);
    let (bad, honest) = (&w.packages[&w.digest(1)], &w.packages[&w.digest(0)]);
    // Warden 1's valid complaint against the bad package, moved onto the honest one: the blob's
    // ciphertext is the bad package's, not the honest one's.
    let blob = w.prove(&TagProver, 1, bad).unwrap();
    assert_eq!(w.verify(&w.verifier, 1, bad, &blob), Ok(()));
    let refused = w.verify(&AcceptAll, 1, honest, &blob);
    assert!(
        matches!(&refused, Err(ComplaintError::Invalid(why)) if why.contains("cd_i")),
        "{refused:?}"
    );
    // A malformed claim, which needs no seed check, carrying any ciphertext but the package's.
    let other = encode_complaint(&ComplaintClaim::Malformed, bad.ct(1).unwrap(), b"proof");
    assert!(matches!(
        w.verify(&AcceptAll, 1, honest, &other),
        Err(ComplaintError::Invalid(_))
    ));
    // The prover refuses a ciphertext other than the package's before proving.
    let r = prove_complaint(
        &TagProver,
        &w.params,
        &w.matrix,
        1,
        &w.f.seeds[0],
        &w.eks[0],
        honest,
        bad.ct(1).unwrap(),
    );
    assert!(matches!(r, Err(ComplaintError::Invalid(_))), "{r:?}");
}

/// Kill test of [`a_complaint_about_another_ciphertext_is_refused`]: without the `cd_i`
/// comparison, the same moved malformed blob passes every other check.
#[test]
fn without_the_ct_binding_the_moved_complaint_would_pass() {
    let w = world(18);
    let (bad, honest) = (&w.packages[&w.digest(1)], &w.packages[&w.digest(0)]);
    let other = encode_complaint(&ComplaintClaim::Malformed, bad.ct(1).unwrap(), b"proof");
    // What `verify_complaint` runs after the binding: the cap, the decode, and the proof with
    // the package's ctx. All pass, so only the binding refuses it.
    assert!(other.len() <= MAX_COMPLAINT_PROOF_BYTES);
    let (claim, ct, proof) = decode_complaint(&other).unwrap();
    let (cd, ctx, _) = complaint_inputs(1, honest).unwrap();
    assert_ne!(wardens_protocol::package::kem_ct_digest(&ct), cd);
    assert_eq!(
        AcceptAll.verify(&w.params, 1, &w.eks[0], &ct, &ctx, &claim, proof),
        Ok(())
    );
}

#[test]
fn complaint_replayed_for_another_index_or_package_is_refused() {
    let w = world(16);
    // Voter 1's package fails at warden 1, voter 2's at warden 2.
    let (b, c) = (&w.packages[&w.digest(1)], &w.packages[&w.digest(2)]);
    let blob = w.prove(&TagProver, 1, b).unwrap();
    assert_eq!(w.verify(&w.verifier, 1, b, &blob), Ok(()));
    assert!(matches!(
        w.verify(&w.verifier, 2, b, &blob),
        Err(ComplaintError::Invalid(_))
    ));
    assert!(matches!(
        w.verify(&w.verifier, 1, c, &blob),
        Err(ComplaintError::Invalid(_))
    ));
    let ek = &w.eks[0];
    assert!(matches!(
        verify_complaint(Some(&w.verifier), &w.params, &w.matrix, 5, ek, b, &blob),
        Err(ComplaintError::Invalid(_))
    ));
}

#[cfg(feature = "test-complaints")]
#[test]
fn test_complaint_pair_upholds_only_a_mismatched_seed() {
    use wardens_protocol::complaint_testing::{
        DecapsComplaintVerifier, TagComplaintProver, lookup_in,
    };
    let w = world(17);
    let v = DecapsComplaintVerifier::new(lookup_in(w.verifier.0.clone()));
    let (mismatched, honest) = (&w.packages[&w.digest(1)], &w.packages[&w.digest(0)]);
    let blob = w.prove(&TagComplaintProver, 1, mismatched).unwrap();
    assert_eq!(w.verify(&v, 1, mismatched, &blob), Ok(()));
    assert!(matches!(
        w.verify(&v, 2, mismatched, &blob),
        Err(ComplaintError::Invalid(_))
    ));
    assert_eq!(
        w.prove(&TagComplaintProver, 1, honest),
        Err(ComplaintError::Opens)
    );
    let malformed = encode_complaint(
        &ComplaintClaim::Malformed,
        mismatched.ct(1).unwrap(),
        &blob[1 + 1088 + 32..],
    );
    assert!(matches!(
        w.verify(&v, 1, mismatched, &malformed),
        Err(ComplaintError::Invalid(_))
    ));
}

/// A Ready is checked for its signature before anything else: a wrong manifest, an unsorted
/// list or a non-final package is `SignedInvalid` (its warden may be refused) only when that
/// warden signed it for this election, and `Unauthenticated` otherwise.
#[test]
fn a_ready_is_attributed_only_once_its_signature_holds() {
    let mut w = world(9);
    let (honest, _) = w.ready(1, &[1, 2]);
    let mut sig_rng = rng(99);
    let finals = final_digests(&w.params, &w.log).unwrap();
    let m = manifest(&w);
    let check = |r: &Ready| r.check(&w.params, &w.f.trusted, &m, &finals);
    assert_eq!(check(&honest), Ok(()));
    assert!(!finals.contains(&w.digest(3)), "superseded by position 4");
    let sk = &w.f.wardens[0];
    let resign = |mut r: Ready, rng: &mut ChaCha20Rng| {
        let body = ready_body(
            &r.election_id,
            r.index,
            r.batch_count,
            &r.manifest_head,
            &r.unopenable,
        );
        r.sig = sk
            .sign(wardens_protocol::tags::sig::READY, &body, rng)
            .unwrap();
        r
    };
    let mut wrong_manifest = honest.clone();
    wrong_manifest.batch_count += 1;
    let mut unsorted = honest.clone();
    unsorted.unopenable.reverse();
    let mut not_final = honest.clone();
    not_final.unopenable[0].digest = w.digest(3);
    not_final.unopenable.sort_by_key(|e| e.digest);
    for (why, bad) in [
        ("wrong manifest", wrong_manifest),
        ("unsorted", unsorted),
        ("not final", not_final),
    ] {
        // Unsigned: an empty or another message's signature.
        let mut unsigned = bad.clone();
        unsigned.sig.clear();
        assert!(
            matches!(check(&unsigned), Err(ReadyRefusal::Unauthenticated(_))),
            "{why}, unsigned"
        );
        assert!(
            matches!(check(&bad), Err(ReadyRefusal::Unauthenticated(_))),
            "{why}, honest signature over other content"
        );
        let signed = resign(bad, &mut sig_rng);
        let got = check(&signed);
        assert!(
            matches!(got, Err(ReadyRefusal::SignedInvalid(_))),
            "{why}: {got:?}"
        );
        assert_eq!(
            signed.verify(&w.params, &w.f.trusted, &m, &finals),
            Err(got.unwrap_err().into_error())
        );
    }
    // Signed by its warden for another election: says nothing about it here.
    let mut other = resign(
        Ready {
            election_id: [0xEE; 32],
            ..honest.clone()
        },
        &mut sig_rng,
    );
    assert!(matches!(
        check(&other),
        Err(ReadyRefusal::Unauthenticated(_))
    ));
    other.election_id = w.params.election_id;
    assert!(matches!(
        check(&other),
        Err(ReadyRefusal::Unauthenticated(_))
    ));
}

// ---------------------------------------------------------------- proofs_root

/// The freeze with a proofs root is acked under `freeze-ack-proofs`, over the 165-byte body of
/// `freeze-ack-sums` followed by the root.
#[test]
fn a_proofs_freeze_signs_under_freeze_ack_proofs() {
    let mut w = world(31);
    let req = honest(&mut w).0;
    let freeze = req.freeze();
    assert_eq!(freeze.proofs_root, Some(req.proofs_root));
    let body = freeze_ack_body(&freeze, 2);
    assert_eq!(body.len(), 197);
    let legacy = Freeze {
        proofs_root: None,
        ..freeze.clone()
    };
    assert_eq!(body[..165], freeze_ack_body(&legacy, 2)[..]);
    assert_eq!(body[165..], req.proofs_root);
    let ack = FreezeAck::create(freeze.clone(), 2, &w.f.wardens[1], &mut w.f.rng).unwrap();
    ack.verify(&w.params, &w.f.trusted).unwrap();
    let pk = w.f.wardens[1].public_key();
    pk.verify("freeze-ack-proofs", &body, &ack.sig).unwrap();
    assert!(pk.verify("freeze-ack-sums", &body, &ack.sig).is_err());
    // The signed body covers the root: another root, or none, fails the signature.
    let mut moved = ack.clone();
    moved.freeze.proofs_root = Some([9; 32]);
    assert!(matches!(
        moved.verify(&w.params, &w.f.trusted),
        Err(TallyError::Signature(_))
    ));
    moved.freeze.proofs_root = None;
    assert!(matches!(
        moved.verify(&w.params, &w.f.trusted),
        Err(TallyError::Signature(_))
    ));
}

/// A protocol 12 freeze (no proofs root) still verifies under `freeze-ack-sums`, alone and in a
/// certificate, but no ack over one is created again.
#[test]
fn a_legacy_freeze_verifies_and_cannot_be_created() {
    let mut w = world(32);
    let legacy = Freeze {
        proofs_root: None,
        ..honest(&mut w).0.freeze()
    };
    assert_eq!(
        FreezeAck::create(legacy.clone(), 1, &w.f.wardens[0], &mut w.f.rng),
        Err(TallyError::LegacyFreeze)
    );
    let acks: Vec<FreezeAck> = (1..=3u8)
        .map(|i| {
            let sk = &w.f.wardens[usize::from(i - 1)];
            let body = freeze_ack_body(&legacy, i);
            assert_eq!(body.len(), 165);
            FreezeAck {
                freeze: legacy.clone(),
                index: i,
                sig: sk.sign("freeze-ack-sums", &body, &mut w.f.rng).unwrap(),
            }
        })
        .collect();
    acks[0].verify(&w.params, &w.f.trusted).unwrap();
    let cert = FreezeCertificate {
        freeze: legacy.clone(),
        acks: acks.clone(),
    };
    cert.verify(&w.params, &w.f.trusted).unwrap();
    // A legacy ack given a root does not verify under either tag.
    let mut rooted = acks[0].clone();
    rooted.freeze.proofs_root = Some([1; 32]);
    assert!(matches!(
        rooted.verify(&w.params, &w.f.trusted),
        Err(TallyError::Signature(_))
    ));
}

#[test]
fn acks_over_different_proofs_roots_do_not_form_a_certificate() {
    let mut w = world(33);
    let freeze = honest(&mut w).0.freeze();
    let mut acks: Vec<FreezeAck> = (1..=3u8)
        .map(|i| {
            let sk = &w.f.wardens[usize::from(i - 1)];
            FreezeAck::create(freeze.clone(), i, sk, &mut w.f.rng).unwrap()
        })
        .collect();
    let cert = |acks: Vec<FreezeAck>| FreezeCertificate {
        freeze: freeze.clone(),
        acks,
    };
    cert(acks.clone()).verify(&w.params, &w.f.trusted).unwrap();
    let other = Freeze {
        proofs_root: Some([9; 32]),
        ..freeze.clone()
    };
    acks[2] = FreezeAck::create(other, 3, &w.f.wardens[2], &mut w.f.rng).unwrap();
    assert_eq!(
        cert(acks).verify(&w.params, &w.f.trusted),
        Err(TallyError::FreezeMismatch)
    );
}

/// A warden recomputes the root from the `body_hash` it stored for each counted package.
#[test]
fn check_proofs_root_refuses_a_changed_body_hash() {
    let mut w = world(34);
    let req = honest(&mut w).0;
    let excluded = req.set.as_set();
    let counted = counted_set(&w.params, &w.log, &excluded).unwrap();
    let mut bodies = w.bodies(&counted);
    assert!(bodies.len() >= 2);
    assert_eq!(req.check_proofs_root(&bodies), Ok(()));
    // Order of the checker's list does not matter: the tree sorts by package digest.
    bodies.reverse();
    assert_eq!(req.check_proofs_root(&bodies), Ok(()));
    let mut changed = bodies.clone();
    changed[0].1[0] ^= 1;
    assert_eq!(
        req.check_proofs_root(&changed),
        Err(TallyError::ProofsRootMismatch)
    );
    assert_eq!(
        req.check_proofs_root(&bodies[1..]),
        Err(TallyError::ProofsRootMismatch)
    );
}

fn pairs(n: u8) -> Vec<(Digest, Digest)> {
    // Package digests in no particular order, each with its own body hash.
    (0..n)
        .map(|i| (h("pkg", &[&[i.wrapping_mul(37)]]), h("bh", &[&[i]])))
        .collect()
}

/// The proofs tree has the counted tree's shape and leaf order (package digests, sorted), its
/// own leaf and node tags, and the zero root when empty.
#[test]
fn proofs_tree_has_the_counted_tree_shape_and_order() {
    use wardens_protocol::counted::{CountedTree, level_widths};
    assert_eq!(ProofsTree::new([]).root(), [0; 32]);
    assert_eq!(ProofsTree::new([]).count(), 0);
    for n in 1..=9u8 {
        let p = pairs(n);
        let tree = ProofsTree::new(p.iter().copied());
        let mut reversed = p.clone();
        reversed.reverse();
        assert_eq!(ProofsTree::new(reversed).root(), tree.root());
        assert_eq!(tree.count(), u64::from(n));
        let widths: Vec<u64> = tree.levels().iter().map(|l| l.len() as u64).collect();
        assert_eq!(widths, level_widths(u64::from(n)));
        let counted = CountedTree::new(p.iter().map(|(d, _)| *d));
        let mut sorted = p.clone();
        sorted.sort();
        for (i, (pkg, bh)) in sorted.iter().enumerate() {
            assert_eq!(counted.levels()[0][i], *pkg);
            assert_eq!(tree.levels()[0][i], leaf(pkg, bh));
            assert_eq!(leaf(pkg, bh), h("proofs-leaf", &[pkg, bh]));
        }
        if n == 1 {
            assert_eq!(tree.root(), leaf(&p[0].0, &p[0].1));
        }
        if n == 2 {
            let l = &tree.levels()[0];
            assert_eq!(tree.root(), h("proofs-node", &[&l[0], &l[1]]));
        }
    }
}

#[test]
fn proofs_path_verifies_and_fails_for_another_body_hash() {
    for n in 1..=9u8 {
        let p = pairs(n);
        let tree = ProofsTree::new(p.iter().copied());
        let (root, count) = (tree.root(), tree.count());
        for (pkg, bh) in &p {
            let path = tree.path(pkg).unwrap();
            assert!(verify_path(&root, count, pkg, bh, &path));
            // The store reader's path is the same.
            let read = |level: usize, i: u64| -> Result<Digest, ()> {
                Ok(tree.levels()[level][i as usize])
            };
            assert_eq!(path_with(count, path.position, read), Ok(path.clone()));
            let mut other = *bh;
            other[31] ^= 1;
            assert!(!verify_path(&root, count, pkg, &other, &path));
            // The root binds no count (the counted-set digest does): a position past it fails.
            assert!(!verify_path(&root, path.position, pkg, bh, &path));
            let mut short = path.clone();
            if short.siblings.pop().is_some() {
                assert!(!verify_path(&root, count, pkg, bh, &short));
            }
        }
        assert!(tree.path(&[0xEE; 32]).is_none());
    }
}
