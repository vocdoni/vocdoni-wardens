//! Verified-mode freeze: the Ready quorum, complaints checked against the logged packages, `X`
//! as the union of the lists, the quorum certificate and the proven partial signature.
mod common;

use std::collections::BTreeMap;

use common::*;
use wardens_crypto::{Ciphertext, Digest, Fp, KemDecapsKey, h, warden_stream};
use wardens_protocol::complaint::{
    ComplaintError, ComplaintVerifier, Ready, ReadyEntry, complaint_digest, complaint_inputs,
};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{
    ComplaintSet, FreezeAck, FreezeCertificate, FreezeContext, FreezeRequest, counted_set_digest,
};
use wardens_protocol::package::{Package, PackageLayout, build_package, parse_package, pkg_digest};
use wardens_protocol::params::{ElectionParams, FLAG_VERIFIED};
use wardens_protocol::tally::{ExclusionSet, FinalManifest, LoggedPackage, select_counted};

const HEAD: Digest = [7; 32];

/// A sound test verifier: the proof is a tag over the statement, and the verifier decapsulates
/// with the warden's seed and accepts only a package that does not open.
struct Decaps(Vec<[u8; 64]>);

fn tag(index: u8, ek: &[u8], ct: &Ciphertext, ctx: &Digest, hi: &Digest) -> Vec<u8> {
    h(
        "freeze-test-complaint",
        &[&[index], ek, ct.as_bytes(), ctx, hi],
    )
    .to_vec()
}

impl ComplaintVerifier for Decaps {
    fn verify(
        &self,
        params: &ElectionParams,
        index: u8,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        hi: &Digest,
        proof: &[u8],
    ) -> Result<(), ComplaintError> {
        let invalid = |w: &str| Err(ComplaintError::Invalid(w.into()));
        if proof != tag(index, ek, ct, ctx, hi).as_slice() {
            return invalid("not a proof of this statement");
        }
        let seed = wardens_crypto::KemSeed::from_bytes(&self.0[usize::from(index - 1)]);
        let dk = KemDecapsKey::from_seed(&seed);
        if dk.encaps_key().to_bytes() != ek {
            return invalid("wrong key");
        }
        let nf = usize::from(params.num_fields);
        if warden_stream(&dk.decaps(ct), ctx, index, nf).0 == *hi {
            return invalid("the package opens");
        }
        Ok(())
    }
}

struct World {
    f: Fixture,
    params: ElectionParams,
    log: Vec<LoggedPackage>,
    packages: BTreeMap<Digest, Package>,
    eks: Vec<Vec<u8>>,
    verifier: Decaps,
}

/// nu = 4, theta = 2 (quorum 3). Voter 0 honest (A); voter 1's package fails at warden 1 (B);
/// voter 2's at warden 2 (C); voter 3 first sends one failing at warden 3 (E1), then an honest
/// one (E2), so E1 is superseded (a warden may still list it: it cannot know).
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
        let mut p = build_package(&f.verified, &vid, &[1], &mut f.rng).unwrap();
        if let Some(i) = bad {
            p[layout.ct_range(i).unwrap().start + 3] ^= 1;
        }
        bytes.push(p);
    }
    let mut log = Vec::new();
    let mut packages = BTreeMap::new();
    for (pos, b) in bytes.iter().enumerate() {
        let pkg = parse_package(&params, b).unwrap();
        log.push(LoggedPackage {
            batch_no: 0,
            position: pos as u32,
            voter_id: pkg.handle,
            digest: pkg_digest(b),
        });
        packages.insert(pkg_digest(b), pkg);
    }
    World {
        eks: f.key_set.keys.iter().map(|k| k.ek.clone()).collect(),
        verifier: Decaps(f.seeds.iter().map(|s| *s.as_bytes()).collect()),
        f,
        params,
        log,
        packages,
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

    /// Warden `index`'s Ready listing the packages at `positions`, with tag proofs.
    fn ready(&mut self, index: u8, positions: &[usize]) -> (Ready, Vec<(Digest, Vec<u8>)>) {
        let ek = &self.eks[usize::from(index - 1)];
        let mut proofs = Vec::new();
        let mut entries = Vec::new();
        for &pos in positions {
            let d = self.digest(pos);
            let (ct, ctx, hi) = complaint_inputs(index, &self.packages[&d]).unwrap();
            let proof = tag(index, ek, ct, &ctx, hi);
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
        let counted = select_counted(&self.log, &set.as_set());
        FreezeRequest {
            manifest: manifest(self),
            set,
            readys,
            counted_set_digest: counted_set_digest(&self.params.election_id, &counted),
        }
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
            packages: &self.packages,
            proofs,
            verifier: Some(&self.verifier),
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
    let counted = select_counted(&w.log, &req.set.as_set());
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
    // Warden 3 lists the superseded E1 too (it cannot know): that is a valid exclusion.
    let (stale, p) = w.ready(3, &[3]);
    proofs.extend(p.into_iter().map(|(d, b)| ((3, d), b)));
    let mut readys = req.readys.clone();
    readys[2] = stale;
    let stale = w.request(readys);
    assert!(w.check(&stale, &proofs).is_ok());
    // A package that is not in the log is never listed.
    let ghost = ReadyEntry {
        digest: [0xEE; 32],
        proof_digest: complaint_digest(&[1]),
    };
    let sk = &w.f.wardens[2];
    let r = Ready::create(&manifest(&w), 3, vec![ghost], sk, &mut w.f.rng).unwrap();
    let mut readys = req.readys.clone();
    readys[2] = r;
    let ghost = w.request(readys);
    assert!(matches!(
        w.check(&ghost, &proofs),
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
        packages: &w.packages,
        proofs: &proofs,
        verifier: None,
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
}

#[test]
fn counted_set_digest_binds_order_and_content() {
    let pkg = |position: u32, voter: u8, digest: u8| LoggedPackage {
        batch_no: 0,
        position,
        voter_id: [voter; 32],
        digest: [digest; 32],
    };
    let eid = [3u8; 32];
    let a = [pkg(0, 1, 1), pkg(1, 2, 2)];
    let b = [pkg(1, 2, 2), pkg(0, 1, 1)];
    assert_ne!(counted_set_digest(&eid, &a), counted_set_digest(&eid, &b));
    assert_ne!(
        counted_set_digest(&eid, &a),
        counted_set_digest(&eid, &a[..1])
    );
    assert_ne!(
        counted_set_digest(&eid, &a),
        counted_set_digest(&[4; 32], &a)
    );
    // Its own tag: the same bytes under another tag give another digest.
    let bytes = [eid.as_slice(), &0u32.to_le_bytes()].concat();
    assert_eq!(
        counted_set_digest(&eid, &[]),
        wardens_crypto::h("counted-set", &[&bytes])
    );
    assert_ne!(
        counted_set_digest(&eid, &[]),
        wardens_crypto::h("exclusion", &[&bytes])
    );
}

#[test]
fn proven_partial_binds_counted_set_and_proof() {
    use wardens_protocol::tally::PartialResult;
    let mut w = world(8);
    let params = w.params.clone();
    let sums = [Fp::from(5u8)];
    let p = PartialResult::create_proven(
        params.election_id,
        2,
        HEAD,
        [1; 32],
        [2; 32],
        b"proof",
        &sums,
        &w.f.wardens[1],
        &mut w.f.rng,
    )
    .unwrap();
    let trusted = &w.f.trusted;
    p.verify_proven(&params, trusted, &[2; 32], b"proof")
        .unwrap();
    assert!(
        p.verify_proven(&params, trusted, &[2; 32], b"other")
            .is_err()
    );
    assert!(
        p.verify_proven(&params, trusted, &[3; 32], b"proof")
            .is_err()
    );
    // Separate tags: neither kind of partial passes for the other.
    assert!(p.verify(&params, trusted).is_err());
    let plain = PartialResult::create(
        params.election_id,
        2,
        HEAD,
        [1; 32],
        &sums,
        &w.f.wardens[1],
        &mut w.f.rng,
    )
    .unwrap();
    assert!(
        plain
            .verify_proven(&params, trusted, &[2; 32], b"proof")
            .is_err()
    );
}
