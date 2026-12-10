//! The light receipt check's evidence: the counted-set Merkle tree with its membership and
//! absence proofs, and the commitment sums' canonical encoding and digest.
use wardens_crypto::{Digest, h};
use wardens_protocol::counted::{CountedProof, CountedTree, LeafPath, level_widths, prove_with};
use wardens_protocol::error::{DecodeError, TallyError};
use wardens_protocol::freeze::counted_set_digest;
use wardens_protocol::tally::LoggedPackage;

const EID: [u8; 32] = [5; 32];

fn digests(n: usize, seed: u64) -> Vec<Digest> {
    (0..n as u64)
        .map(|i| h("counted-test", &[&seed.to_le_bytes(), &i.to_le_bytes()]))
        .collect()
}

fn logged(ds: &[Digest]) -> Vec<LoggedPackage> {
    ds.iter()
        .enumerate()
        .map(|(i, d)| LoggedPackage {
            batch_no: 0,
            position: i as u32,
            voter_id: *d,
            digest: *d,
            cast_at: 0,
        })
        .collect()
}

/// A digest strictly between two others, or past either end.
fn between(lo: Option<&Digest>, hi: Option<&Digest>) -> Option<Digest> {
    let mut d = match lo {
        Some(l) => *l,
        None => {
            let h = hi?;
            if *h == [0; 32] {
                return None;
            }
            let mut d = *h;
            for b in d.iter_mut().rev() {
                if *b > 0 {
                    *b -= 1;
                    break;
                }
                *b = 0xff;
            }
            return Some(d);
        }
    };
    for b in d.iter_mut().rev() {
        if *b < 0xff {
            *b += 1;
            break;
        }
        *b = 0;
    }
    (hi.is_none_or(|h| d < *h) && lo.is_some_and(|l| d > *l)).then_some(d)
}

#[test]
fn every_member_and_every_gap_is_proven() {
    for n in (0..=33).chain([64, 65, 127, 1000]) {
        let ds = digests(n, n as u64);
        let tree = CountedTree::new(ds.iter().copied());
        let digest = tree.digest(&EID);
        let count = n as u64;
        assert_eq!(digest, counted_set_digest(&EID, &logged(&ds)), "n = {n}");
        let widths = level_widths(count);
        assert_eq!(tree.levels().len(), widths.len());
        for (level, w) in tree.levels().iter().zip(&widths) {
            assert_eq!(level.len() as u64, *w);
        }
        let mut sorted = ds.clone();
        sorted.sort();
        for (k, d) in sorted.iter().enumerate() {
            let proof = tree.prove(d);
            let CountedProof::Member(p) = &proof else {
                panic!("n = {n}: member {k} not proven");
            };
            assert_eq!(p.position, k as u64);
            assert!(p.siblings.len() <= 64 - count.leading_zeros() as usize);
            assert_eq!(proof.verify(&EID, count, &digest, d), Ok(true));
        }
        // Below the first leaf, between every two, and past the last.
        let mut gaps = vec![between(None, sorted.first()), between(sorted.last(), None)];
        for w in sorted.windows(2) {
            gaps.push(between(Some(&w[0]), Some(&w[1])));
        }
        if n == 0 {
            gaps = vec![Some([9; 32])];
        }
        for gap in gaps.into_iter().flatten() {
            let proof = tree.prove(&gap);
            assert!(matches!(proof, CountedProof::Absent { .. }), "n = {n}");
            assert_eq!(
                proof.verify(&EID, count, &digest, &gap),
                Ok(false),
                "n = {n}"
            );
        }
    }
}

#[test]
fn the_store_reader_gives_the_same_proofs() {
    let ds = digests(77, 1);
    let tree = CountedTree::new(ds.iter().copied());
    let mut reads = 0;
    let read = |level: usize, i: u64| -> Result<Digest, ()> {
        reads += 1;
        tree.levels()
            .get(level)
            .and_then(|l| l.get(i as usize))
            .copied()
            .ok_or(())
    };
    let proof = prove_with(77, &ds[3], read).unwrap();
    assert_eq!(proof, tree.prove(&ds[3]));
    // A binary search and one path: about 2 log2(77) reads, not 77.
    assert!(reads <= 2 * 7 + 2, "{reads} reads");
}

#[test]
fn a_tampered_membership_proof_is_refused() {
    let ds = digests(21, 2);
    let tree = CountedTree::new(ds.iter().copied());
    let digest = tree.digest(&EID);
    let d = ds[5];
    let CountedProof::Member(good) = tree.prove(&d) else {
        panic!("not a member")
    };
    let refused = |p: LeafPath, count: u64, receipt: &Digest| {
        assert_eq!(
            CountedProof::Member(p).verify(&EID, count, &digest, receipt),
            Err(TallyError::BadCountedProof)
        );
    };
    // Another receipt, another count, another election.
    refused(good.clone(), 21, &ds[6]);
    refused(good.clone(), 22, &d);
    refused(good.clone(), 20, &d);
    assert_eq!(
        CountedProof::Member(good.clone()).verify(&[6; 32], 21, &digest, &d),
        Err(TallyError::BadCountedProof)
    );
    let mut p = good.clone();
    p.siblings[0][0] ^= 1;
    refused(p, 21, &d);
    let mut p = good.clone();
    p.position ^= 1;
    refused(p, 21, &d);
    let mut p = good.clone();
    p.position = 21;
    refused(p, 21, &d);
    let mut p = good.clone();
    p.siblings.push([0; 32]);
    refused(p, 21, &d);
    let mut p = good.clone();
    p.siblings.pop();
    refused(p, 21, &d);
    // An inner node passed off as a leaf does not open: the depth follows from the position.
    let inner = tree.levels()[1][0];
    let mut p = tree_path(&tree, 0);
    p.leaf = inner;
    p.siblings.remove(0);
    refused(p, 21, &inner);
}

fn tree_path(tree: &CountedTree, k: usize) -> LeafPath {
    match tree.prove(&tree.levels()[0][k]) {
        CountedProof::Member(p) => p,
        _ => panic!("not a member"),
    }
}

#[test]
fn a_member_cannot_be_shown_absent() {
    let ds = digests(10, 3);
    let tree = CountedTree::new(ds.iter().copied());
    let digest = tree.digest(&EID);
    let leaves = &tree.levels()[0];
    let member = leaves[4];
    let absent = |below: Option<LeafPath>, above: Option<LeafPath>, receipt: &Digest| {
        CountedProof::Absent { below, above }.verify(&EID, 10, &digest, receipt)
    };
    // Its two neighbours skip it: not adjacent.
    assert_eq!(
        absent(
            Some(tree_path(&tree, 3)),
            Some(tree_path(&tree, 5)),
            &member
        ),
        Err(TallyError::BadCountedProof)
    );
    // Either end alone: the first leaf must be above it, the last below it.
    assert_eq!(
        absent(None, Some(tree_path(&tree, 0)), &member),
        Err(TallyError::BadCountedProof)
    );
    assert_eq!(
        absent(Some(tree_path(&tree, 9)), None, &member),
        Err(TallyError::BadCountedProof)
    );
    // A neighbour pair on the wrong side of it.
    assert_eq!(
        absent(
            Some(tree_path(&tree, 5)),
            Some(tree_path(&tree, 6)),
            &member
        ),
        Err(TallyError::BadCountedProof)
    );
    // Not an empty set.
    assert_eq!(
        absent(None, None, &member),
        Err(TallyError::BadCountedProof)
    );
    // The honest gap just above it still proves that digest absent.
    let gap = between(Some(&leaves[4]), Some(&leaves[5])).unwrap();
    assert_eq!(
        absent(Some(tree_path(&tree, 4)), Some(tree_path(&tree, 5)), &gap),
        Ok(false)
    );
}

#[test]
fn commitment_sums_encode_strictly_and_bind_the_election() {
    use wardens_crypto::Fp;
    use wardens_crypto::lattice::{Commitment, CommitmentSum, T0_LEN};
    use wardens_protocol::params::{ElectionParams, Eligibility, PARAMS_VERSION};
    use wardens_protocol::tally::CommitmentSums;
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: EID,
        organizer_nonce: [2; 32],
        nu: 3,
        theta: 2,
        quorum_q: 2,
        num_fields: 2,
        max_value: 10,
        start: 0,
        end: 1,
        flags: 0,
        organizer_pk: Vec::new(),
        eligibility: Eligibility::Census {
            root: [0; 32],
            size: 1,
        },
        ballot_rules: [0; 32],
        committee: Vec::new(),
    };
    let slots: Vec<CommitmentSum> = (0..3u64)
        .map(|i| CommitmentSum {
            t0: (0..T0_LEN as u64)
                .map(|j| Fp::from_canonical(i * 7919 + j).unwrap())
                .collect(),
            t1: vec![
                Fp::from_canonical(i + 1).unwrap(),
                Fp::from_canonical(i + 2).unwrap(),
            ],
        })
        .collect();
    let sums = CommitmentSums::from_parts(slots, 42);
    let bytes = sums.encode();
    assert_eq!(bytes.len(), 8 + 3 * Commitment::byte_len(2));
    let back = CommitmentSums::decode(&params, &bytes).unwrap();
    assert_eq!(back, sums);
    assert_eq!(back.count(), 42);
    assert!(CommitmentSums::decode(&params, &bytes[..bytes.len() - 1]).is_err());
    assert!(CommitmentSums::decode(&params, &[bytes.as_slice(), &[0]].concat()).is_err());
    let mut nc = bytes.clone();
    nc[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        CommitmentSums::decode(&params, &nc),
        Err(DecodeError::NonCanonicalField)
    );
    assert_ne!(sums.digest(&EID), sums.digest(&[6; 32]));
    let mut other = bytes.clone();
    other[0] ^= 1;
    let other = CommitmentSums::decode(&params, &other).unwrap();
    assert_ne!(other.digest(&EID), sums.digest(&EID));
}

/// The tree's cost at the voter cap: run with `--ignored --nocapture` (SPEC.md "Light receipt
/// check").
#[test]
#[ignore = "measurement: run with --ignored --nocapture"]
fn counted_tree_at_a_million_leaves() {
    let ds = digests(1_000_000, 7);
    let t = std::time::Instant::now();
    let tree = CountedTree::new(ds.iter().copied());
    let built = t.elapsed();
    let digest = tree.digest(&EID);
    let t = std::time::Instant::now();
    let proof = tree.prove(&ds[123_456]);
    assert_eq!(
        proof.verify(&EID, 1_000_000, &digest, &ds[123_456]),
        Ok(true)
    );
    let checked = t.elapsed();
    let CountedProof::Member(p) = proof else {
        panic!("member")
    };
    eprintln!(
        "counted tree, 10^6 leaves: built in {built:?}, proof of {} siblings built and checked in {checked:?}",
        p.siblings.len()
    );
}
