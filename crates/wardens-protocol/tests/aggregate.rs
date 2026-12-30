//! Aggregate-opening tally (R3, R9, R10, AC2, AC9, AC10): each warden signs `S_i`, `R_i` and
//! the counted set, and anyone checks them against its own commitment sums and count.
mod common;

use std::collections::BTreeSet;

use common::*;
use wardens_crypto::lattice::{Opening, OpeningSum, R_LEN, commit, expand_r};
use wardens_crypto::{Digest, Fp, KemDecapsKey, P};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::counted_set_digest;
use wardens_protocol::package::{
    FullPackage, Package, build_package, build_package_from_shares, check_full_share,
    full_pkg_digest, parse_full_package,
};
use wardens_protocol::tally::{
    CommitmentSums, LoggedPackage, PartialResult, compute_tally, counted_set, tally_partials,
};
use wardens_protocol::wire::{decode, encode};
use zeroize::Zeroizing;

const HEAD: Digest = [7; 32];
const EXCL: Digest = [8; 32];

/// The log of `ballots` `(voter, votes)` in order, with parsed packages.
fn submit(
    f: &mut Fixture,
    ballots: &[(usize, Vec<u64>)],
) -> (Vec<LoggedPackage>, Vec<FullPackage>) {
    let mut log = Vec::new();
    let mut pkgs = Vec::new();
    for (pos, (voter, votes)) in ballots.iter().enumerate() {
        let vid = f.census[*voter];
        let b = build_package(
            &f.verified,
            &f.matrix,
            &vid,
            1,
            f.verified.params.start,
            votes,
            &mut f.rng,
        )
        .unwrap();
        log.push(LoggedPackage {
            batch_no: 0,
            position: pos as u32,
            voter_id: vid,
            digest: full_pkg_digest(&f.params, &b).unwrap(),
            cast_at: f.verified.params.start,
        });
        pkgs.push(parse_full_package(&f.params, &b).unwrap());
    }
    (log, pkgs)
}

/// The packages of `counted`, in its order.
fn counted_pkgs<'a>(
    log: &[LoggedPackage],
    pkgs: &'a [FullPackage],
    counted: &[LoggedPackage],
) -> Vec<&'a FullPackage> {
    counted
        .iter()
        .map(|c| &pkgs[log.iter().position(|l| l.digest == c.digest).unwrap()])
        .collect()
}

/// Warden `index`'s opening sum over `pkgs`.
fn opening_sum(f: &Fixture, index: u8, pkgs: &[&FullPackage]) -> OpeningSum {
    let dk = KemDecapsKey::from_seed(&f.seeds[usize::from(index) - 1]);
    let mut sum = OpeningSum::new(usize::from(f.params.num_fields));
    for p in pkgs {
        sum.add(&check_full_share(&f.params, &f.matrix, index, &dk, p).unwrap())
            .unwrap();
    }
    sum
}

fn partial(f: &mut Fixture, index: u8, counted: &Digest, sum: &OpeningSum) -> PartialResult {
    let sk = &f.wardens[usize::from(index) - 1];
    let eid = f.params.election_id;
    PartialResult::create(eid, index, HEAD, EXCL, *counted, sum, sk, &mut f.rng).unwrap()
}

fn commitment_sums(f: &Fixture, pkgs: &[&Package]) -> CommitmentSums {
    let mut sums = CommitmentSums::new(&f.params);
    for p in pkgs {
        sums.add(p).unwrap();
    }
    sums
}

/// Every warden's checked partial over every package of `ballots`.
struct Tallied {
    f: Fixture,
    digest: Digest,
    sums: CommitmentSums,
    partials: Vec<PartialResult>,
}

fn tallied(nu: u8, theta: u8, nf: u8, ballots: &[(usize, Vec<u64>)], seed: u64) -> Tallied {
    let voters = ballots.iter().map(|b| b.0).max().unwrap_or(0) + 1;
    let mut f = fixture(nu, theta, theta, nf, voters, seed);
    let (log, pkgs) = submit(&mut f, ballots);
    let counted = counted_set(&f.params, &log, &BTreeSet::new()).unwrap();
    let cp = counted_pkgs(&log, &pkgs, &counted);
    let digest = counted_set_digest(&f.params.election_id, &counted);
    let sums = commitment_sums(&f, &cp.iter().map(|p| &p.package).collect::<Vec<_>>());
    let partials = (1..=nu)
        .map(|i| {
            let s = opening_sum(&f, i, &cp);
            partial(&mut f, i, &digest, &s)
        })
        .collect();
    Tallied {
        f,
        digest,
        sums,
        partials,
    }
}

impl Tallied {
    fn check(&self, p: &PartialResult) -> Result<(), TallyError> {
        p.check_aggregate(&self.f.params, &self.f.matrix, &self.digest, &self.sums)
    }
}

fn r_bytes(r: &[i64]) -> Vec<u8> {
    r.iter().flat_map(|x| (*x as i32).to_le_bytes()).collect()
}

#[test]
fn aggregate_partial_round_trips_and_checks() {
    let t = tallied(
        3,
        2,
        2,
        &[(0, vec![1, 2]), (1, vec![3, 4]), (2, vec![10, 0])],
        1,
    );
    assert_eq!(t.sums.count(), 3);
    for p in &t.partials {
        let back: PartialResult = decode(&encode(p).unwrap()).unwrap();
        assert_eq!(&back, p);
        back.verify(&t.f.params, &t.f.trusted).unwrap();
        t.check(&back).unwrap();
    }
    let out = tally_partials(&t.f.params, &t.partials).unwrap();
    assert_eq!(out.tally, vec![14, 6]);
}

#[test]
fn partial_signature_covers_s_r_and_the_counted_set() {
    let t = tallied(3, 2, 1, &[(0, vec![1]), (1, vec![2])], 2);
    let (params, trusted) = (&t.f.params, &t.f.trusted);
    let p = &t.partials[0];
    p.verify(params, trusted).unwrap();
    let mut s = p.clone();
    s.sums[0] = (s.sums[0] + 1) % P;
    let mut r = p.clone();
    r.randomness[100] ^= 1;
    let mut c = p.clone();
    c.counted_set_digest[0] ^= 1;
    let mut e = p.clone();
    e.exclusion_digest[0] ^= 1;
    for forged in [s, r, c, e] {
        assert!(matches!(
            forged.verify(params, trusted),
            Err(TallyError::Signature(_))
        ));
    }
}

#[test]
fn forged_aggregate_wrong_s_is_refused() {
    let t = tallied(3, 2, 2, &[(0, vec![1, 2]), (1, vec![3, 4])], 3);
    let mut p = t.partials[1].clone();
    p.sums[1] = (p.sums[1] + 1) % P;
    match t.check(&p) {
        Err(TallyError::BadAggregate { index: 2, reason }) => {
            assert!(reason.contains("message"), "{reason}")
        }
        other => panic!("expected BadAggregate, got {other:?}"),
    }
}

#[test]
fn forged_aggregate_wrong_r_is_refused() {
    let t = tallied(3, 2, 2, &[(0, vec![1, 2]), (1, vec![3, 4])], 4);
    let mut p = t.partials[2].clone();
    let mut r = p.randomness().unwrap();
    r[R_LEN - 1] += 1;
    p.randomness = r_bytes(&r);
    match t.check(&p) {
        Err(TallyError::BadAggregate { index: 3, reason }) => {
            assert!(reason.contains("randomness does not open"), "{reason}")
        }
        other => panic!("expected BadAggregate, got {other:?}"),
    }
}

/// Two packages whose every warden's `r` has `r[0] = 127`: their aggregate is at the bound.
fn at_the_bound(seed: u64) -> (Fixture, Vec<Package>, Vec<OpeningSum>) {
    let mut f = fixture(3, 2, 2, 1, 1, seed);
    let vid = f.census[0];
    let template = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1],
        &mut f.rng,
    )
    .unwrap();
    let template = parse_full_package(&f.params, &template).unwrap().package;
    let mut sums: Vec<OpeningSum> = (0..3).map(|_| OpeningSum::new(1)).collect();
    let mut pkgs = Vec::new();
    for k in 0..2u8 {
        let mut pkg = template.clone();
        pkg.nonce[0] = k;
        for (w, sum) in sums.iter_mut().enumerate() {
            let mut r = expand_r(&[k * 16 + w as u8; 32]).to_vec();
            r[0] = 127;
            let s = vec![Fp::from(k + w as u8)];
            pkg.commitments[w] = commit(&f.matrix, &s, &r).unwrap();
            sum.add(&Opening {
                s: s.into(),
                r: r.into(),
            })
            .unwrap();
        }
        pkgs.push(pkg);
    }
    (f, pkgs, sums)
}

#[test]
fn aggregate_at_the_bound_is_accepted() {
    let (mut f, pkgs, sums) = at_the_bound(5);
    let cs = commitment_sums(&f, &pkgs.iter().collect::<Vec<_>>());
    for (w, sum) in sums.iter().enumerate() {
        let p = partial(&mut f, w as u8 + 1, &[1; 32], sum);
        assert_eq!(p.randomness().unwrap()[0], 254);
        p.verify(&f.params, &f.trusted).unwrap();
        p.check_aggregate(&f.params, &f.matrix, &[1; 32], &cs)
            .unwrap();
    }
}

#[test]
fn aggregate_above_the_bound_is_refused() {
    let (mut f, pkgs, sums) = at_the_bound(6);
    let cs = commitment_sums(&f, &pkgs.iter().collect::<Vec<_>>());
    let mut p = partial(&mut f, 1, &[1; 32], &sums[0]);
    let mut r = p.randomness().unwrap();
    for x in [255, -255] {
        r[0] = x;
        p.randomness = r_bytes(&r);
        match p.check_aggregate(&f.params, &f.matrix, &[1; 32], &cs) {
            Err(TallyError::BadAggregate { index: 1, reason }) => {
                assert!(reason.contains("exceeds"), "{reason}")
            }
            other => panic!("expected BadAggregate, got {other:?}"),
        }
    }
}

#[test]
fn partial_over_another_counted_set_is_refused() {
    let t = tallied(3, 2, 1, &[(0, vec![1]), (1, vec![2])], 7);
    let other = counted_set_digest(&t.f.params.election_id, &[]);
    assert_eq!(
        t.partials[0].check_aggregate(&t.f.params, &t.f.matrix, &other, &t.sums),
        Err(TallyError::CountedSetMismatch)
    );
}

#[test]
fn empty_counted_set_aggregate_checks() {
    let mut f = fixture(3, 2, 2, 2, 1, 8);
    let digest = counted_set_digest(&f.params.election_id, &[]);
    let sums = commitment_sums(&f, &[]);
    assert_eq!(sums.count(), 0);
    let partials: Vec<_> = (1..=3)
        .map(|i| partial(&mut f, i, &digest, &OpeningSum::new(2)))
        .collect();
    for p in &partials {
        p.verify(&f.params, &f.trusted).unwrap();
        p.check_aggregate(&f.params, &f.matrix, &digest, &sums)
            .unwrap();
    }
    assert_eq!(tally_partials(&f.params, &partials).unwrap().tally, [0, 0]);
}

#[test]
fn checker_uses_its_own_count() {
    // The warden opened one package; the checker's counted set is empty. The partial names the
    // checker's digest, but R must then be zero: the bound is the checker's count times 127.
    let mut f = fixture(3, 2, 2, 1, 1, 9);
    let (_, pkgs) = submit(&mut f, &[(0, vec![1])]);
    let sum = opening_sum(&f, 1, &[&pkgs[0]]);
    assert_eq!(sum.count(), 1);
    let digest = counted_set_digest(&f.params.election_id, &[]);
    let p = partial(&mut f, 1, &digest, &sum);
    match p.check_aggregate(&f.params, &f.matrix, &digest, &commitment_sums(&f, &[])) {
        Err(TallyError::BadAggregate { index: 1, reason }) => {
            assert!(reason.contains("exceeds"), "{reason}")
        }
        other => panic!("expected BadAggregate, got {other:?}"),
    }
    // Against its own count of one package, the same partial's R is within the bound.
    let one = commitment_sums(&f, &[&pkgs[0]]);
    assert_eq!(one.count(), 1);
    assert_eq!(
        p.check_aggregate(&f.params, &f.matrix, &digest, &one),
        Ok(())
    );
}

#[test]
fn every_theta_subset_gives_the_same_tally() {
    let ballots = [
        (0, vec![1, 0]),
        (1, vec![2, 5]),
        (2, vec![3, 10]),
        (3, vec![4, 1]),
    ];
    let t = tallied(5, 3, 2, &ballots, 10);
    for p in &t.partials {
        p.verify(&t.f.params, &t.f.trusted).unwrap();
        t.check(p).unwrap();
    }
    let mut subsets = 0;
    for a in 0..5 {
        for b in a + 1..5 {
            for c in b + 1..5 {
                let ps = [&t.partials[a], &t.partials[b], &t.partials[c]].map(Clone::clone);
                assert_eq!(tally_partials(&t.f.params, &ps).unwrap().tally, [10, 16]);
                subsets += 1;
            }
        }
    }
    assert_eq!(subsets, 10);
    assert_eq!(
        tally_partials(&t.f.params, &t.partials).unwrap().tally,
        [10, 16]
    );
}

#[test]
fn off_polynomial_shares_are_inconsistent() {
    let mut f = fixture(3, 2, 2, 1, 1, 11);
    let vid = f.census[0];
    // Three points not on one line: theta = 2 interpolates two of them, the third disagrees.
    let shares: Vec<Zeroizing<Vec<Fp>>> = [1u8, 2, 4]
        .iter()
        .map(|v| Zeroizing::new(vec![Fp::from(*v)]))
        .collect();
    let (bytes, _, _) = build_package_from_shares(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &shares,
        &mut f.rng,
    )
    .unwrap();
    let pkg = parse_full_package(&f.params, &bytes).unwrap();
    let points: Vec<(u8, Vec<Fp>)> = (1..=3u8)
        .map(|i| (i, opening_sum(&f, i, &[&pkg]).s().to_vec()))
        .collect();
    assert_eq!(points[2].1, vec![Fp::from(4u8)]);
    assert_eq!(compute_tally(2, 1, &points), Err(TallyError::Inconsistent));
}

#[test]
fn revote_counts_only_the_final_package() {
    let mut f = fixture(3, 2, 2, 1, 2, 12);
    let (log, pkgs) = submit(&mut f, &[(0, vec![1]), (1, vec![2]), (0, vec![9])]);
    let counted = counted_set(&f.params, &log, &BTreeSet::new()).unwrap();
    assert_eq!(counted, [log[1], log[2]]);
    let cp = counted_pkgs(&log, &pkgs, &counted);
    let digest = counted_set_digest(&f.params.election_id, &counted);
    let sums = commitment_sums(&f, &cp.iter().map(|p| &p.package).collect::<Vec<_>>());
    let partials: Vec<_> = (1..=3)
        .map(|i| {
            let s = opening_sum(&f, i, &cp);
            partial(&mut f, i, &digest, &s)
        })
        .collect();
    for p in &partials {
        p.check_aggregate(&f.params, &f.matrix, &digest, &sums)
            .unwrap();
    }
    assert_eq!(tally_partials(&f.params, &partials).unwrap().tally, [11]);
}

#[test]
fn excluded_package_is_in_no_sum() {
    let mut f = fixture(3, 2, 2, 1, 3, 13);
    let (log, pkgs) = submit(&mut f, &[(0, vec![1]), (1, vec![7]), (2, vec![3])]);
    let x: BTreeSet<Digest> = [log[1].digest].into();
    let counted = counted_set(&f.params, &log, &x).unwrap();
    assert_eq!(counted, [log[0], log[2]]);
    let cp = counted_pkgs(&log, &pkgs, &counted);
    let digest = counted_set_digest(&f.params.election_id, &counted);
    let sums = commitment_sums(&f, &cp.iter().map(|p| &p.package).collect::<Vec<_>>());
    assert_eq!(sums.count(), 2);
    let partials: Vec<_> = (1..=3)
        .map(|i| {
            let s = opening_sum(&f, i, &cp);
            partial(&mut f, i, &digest, &s)
        })
        .collect();
    for p in &partials {
        p.check_aggregate(&f.params, &f.matrix, &digest, &sums)
            .unwrap();
    }
    assert_eq!(tally_partials(&f.params, &partials).unwrap().tally, [4]);
    // A warden that also adds the excluded package does not open the sums.
    let all: Vec<&FullPackage> = pkgs.iter().collect();
    let s = opening_sum(&f, 1, &all);
    let p = partial(&mut f, 1, &digest, &s);
    assert!(matches!(
        p.check_aggregate(&f.params, &f.matrix, &digest, &sums),
        Err(TallyError::BadAggregate { index: 1, .. })
    ));
}

#[test]
fn non_canonical_s_is_refused() {
    let t = tallied(3, 2, 1, &[(0, vec![1])], 14);
    let mut p = t.partials[0].clone();
    for v in [P, u64::MAX] {
        p.sums[0] = v;
        assert_eq!(
            p.verify(&t.f.params, &t.f.trusted),
            Err(TallyError::NonCanonical)
        );
        assert_eq!(t.check(&p), Err(TallyError::NonCanonical));
    }
    p.sums.push(0);
    assert_eq!(
        p.verify(&t.f.params, &t.f.trusted),
        Err(TallyError::FieldCount)
    );
}

#[test]
fn wrong_length_r_is_refused() {
    let t = tallied(3, 2, 1, &[(0, vec![1])], 15);
    for delta in [-1i64, 1, -4, 4] {
        let mut p = t.partials[0].clone();
        if delta < 0 {
            p.randomness
                .truncate(p.randomness.len() - delta.unsigned_abs() as usize);
        } else {
            p.randomness.extend(vec![0; delta as usize]);
        }
        assert!(matches!(
            p.verify(&t.f.params, &t.f.trusted),
            Err(TallyError::BadAggregate { index: 1, .. })
        ));
        assert!(p.randomness().is_err());
        assert!(matches!(
            t.check(&p),
            Err(TallyError::BadAggregate { index: 1, .. })
        ));
    }
}

#[test]
fn commitment_sums_refuse_a_package_of_another_shape() {
    let t = tallied(3, 2, 1, &[(0, vec![1])], 16);
    let mut f = fixture(4, 2, 2, 1, 1, 17);
    let (_, pkgs) = submit(&mut f, &[(0, vec![1])]);
    let mut sums = t.sums.clone();
    assert_eq!(sums.add(&pkgs[0]), Err(TallyError::FieldCount));
    assert_eq!(sums, t.sums);
    assert!(sums.warden(4).is_none() && sums.warden(0).is_none());
}
