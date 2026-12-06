//! D7: selection (AC-U5), tally and consistency (AC-U6), exclusion set and signed tally messages.
mod common;
use std::collections::BTreeSet;

use common::*;
use wardens_crypto::{Fp, eval_poly};
use wardens_protocol::error::TallyError;
use wardens_protocol::tally::*;

fn lp(batch_no: u32, position: u32, voter: u8, digest: u8) -> LoggedPackage {
    LoggedPackage {
        batch_no,
        position,
        voter_id: [voter; 32],
        digest: [digest; 32],
    }
}

#[test]
fn select_final_then_exclude_without_restore() {
    // voter 1: d10 (batch 0) then d11 (batch 1, excluded) -> counts nothing.
    // voter 2: d20 excluded then d21 valid -> d21 counts.
    let log = vec![
        lp(0, 0, 1, 10),
        lp(0, 1, 2, 20),
        lp(1, 0, 1, 11),
        lp(1, 1, 2, 21),
        lp(1, 2, 3, 30),
    ];
    let x: BTreeSet<_> = [[11u8; 32], [20u8; 32]].into_iter().collect();
    let c = select_counted(&log, &x);
    let digests: Vec<u8> = c.iter().map(|p| p.digest[0]).collect();
    assert_eq!(digests, vec![21, 30]);
}

#[test]
fn select_later_position_wins_within_batch() {
    let log = vec![lp(0, 0, 1, 10), lp(0, 1, 1, 11), lp(0, 2, 2, 20)];
    let c = select_counted(&log, &BTreeSet::new());
    assert_eq!(
        c.iter().map(|p| p.digest[0]).collect::<Vec<_>>(),
        vec![11, 20]
    );
}

#[test]
fn select_is_independent_of_input_order() {
    let mut log = vec![
        lp(2, 0, 1, 12),
        lp(0, 0, 1, 10),
        lp(1, 5, 1, 11),
        lp(1, 0, 2, 20),
    ];
    let a = select_counted(&log, &BTreeSet::new());
    log.reverse();
    assert_eq!(a, select_counted(&log, &BTreeSet::new()));
    assert_eq!(
        a.iter().map(|p| p.digest[0]).collect::<Vec<_>>(),
        vec![20, 12]
    );
}

/// Partials of a degree theta-1 polynomial per field with constant term `tally[f]`.
fn partials(theta: usize, nu: u8, tally: &[u64]) -> Vec<(u8, Vec<Fp>)> {
    let mut r = rng(99);
    let polys: Vec<Vec<Fp>> = tally
        .iter()
        .map(|&t| {
            let mut c = vec![Fp::from_canonical(t).unwrap()];
            c.extend((1..theta).map(|_| Fp::random(&mut r)));
            c
        })
        .collect();
    (1..=nu)
        .map(|i| (i, polys.iter().map(|c| eval_poly(c, Fp::from(i))).collect()))
        .collect()
}

#[test]
fn tally_from_exactly_theta_partials_is_unchecked() {
    let p = partials(3, 5, &[7, 0, 123]);
    let out = compute_tally(3, 3, &[p[4].clone(), p[1].clone(), p[2].clone()]).unwrap();
    assert_eq!(out.tally, vec![7, 0, 123]);
    assert_eq!(out.consistency, Consistency::Unchecked);
}

#[test]
fn tally_more_than_theta_consistent() {
    let p = partials(3, 5, &[7, 0, 123]);
    let out = compute_tally(3, 3, &p).unwrap();
    assert_eq!(out.tally, vec![7, 0, 123]);
    assert_eq!(out.consistency, Consistency::Consistent);
}

#[test]
fn tally_detects_corruption_inside_base_subset() {
    let mut p = partials(3, 5, &[7, 1]);
    p[0].1[1] += Fp::ONE; // index 1 is among the theta lowest
    assert_eq!(compute_tally(3, 2, &p), Err(TallyError::Inconsistent));
}

#[test]
fn tally_detects_corruption_outside_base_subset() {
    let mut p = partials(3, 5, &[7, 1]);
    p[4].1[0] += Fp::ONE; // index 5 is outside the base {1,2,3}
    assert_eq!(compute_tally(3, 2, &p), Err(TallyError::Inconsistent));
}

#[test]
fn tally_rejects_bad_inputs() {
    let p = partials(3, 5, &[7]);
    assert_eq!(
        compute_tally(3, 1, &p[..2]),
        Err(TallyError::NotEnoughPartials)
    );
    assert_eq!(
        compute_tally(3, 1, &[p[0].clone(), p[0].clone(), p[1].clone()]),
        Err(TallyError::DuplicateIndex(1))
    );
    assert_eq!(compute_tally(3, 2, &p), Err(TallyError::FieldCount));
}

#[test]
fn zero_batch_election_tallies_to_zero_vector() {
    let zero = vec![Fp::ZERO; 4];
    let p: Vec<(u8, Vec<Fp>)> = (1..=3).map(|i| (i, zero.clone())).collect();
    assert_eq!(compute_tally(2, 4, &p).unwrap().tally, vec![0; 4]);
    let set = ExclusionSet::from_reports([1; 32], [2; 32], &[]);
    assert!(set.excluded.is_empty());
    set.check().unwrap();
}

#[test]
fn signed_tally_messages_and_exclusion_set() {
    let mut f = fixture(3, 2, 2, 2, 1, 30);
    let eid = f.params.election_id;
    let head = [5u8; 32];
    let r1 = ExclusionReport::create(
        eid,
        1,
        head,
        vec![[9; 32], [3; 32], [9; 32]],
        &f.wardens[0],
        &mut f.rng,
    )
    .unwrap();
    assert_eq!(r1.bad, vec![[3; 32], [9; 32]]);
    r1.verify(&f.params, &f.trusted).unwrap();
    let r2 =
        ExclusionReport::create(eid, 2, head, vec![[4; 32]], &f.wardens[1], &mut f.rng).unwrap();
    let set = ExclusionSet::from_reports(eid, head, &[r1.clone(), r2]);
    assert_eq!(set.excluded, vec![[3; 32], [4; 32], [9; 32]]);
    set.check().unwrap();
    let mut bad = set.clone();
    bad.excluded.swap(0, 1);
    assert_eq!(bad.check(), Err(TallyError::BadExclusionSet));
    let mut unsorted = r1.clone();
    unsorted.bad.reverse();
    assert!(unsorted.verify(&f.params, &f.trusted).is_err());

    let sums = [Fp::from(3u8), Fp::from(4u8)];
    let p = PartialResult::create(
        eid,
        3,
        head,
        set.exclusion_digest,
        &sums,
        &f.wardens[2],
        &mut f.rng,
    )
    .unwrap();
    p.verify(&f.params, &f.trusted).unwrap();
    let mut wrong = p.clone();
    wrong.index = 1;
    assert!(wrong.verify(&f.params, &f.trusted).is_err());
    let mut nc = p.clone();
    nc.sums[0] = wardens_crypto::P;
    assert_eq!(
        nc.verify(&f.params, &f.trusted),
        Err(TallyError::NonCanonical)
    );
    let a = Abstain::create(
        eid,
        2,
        head,
        set.exclusion_digest,
        &f.wardens[1],
        &mut f.rng,
    )
    .unwrap();
    a.verify(&f.params, &f.trusted).unwrap();
    let mut other = p.clone();
    other.exclusion_digest = [0; 32];
    assert_eq!(
        tally_partials(&f.params, &[p, other]),
        Err(TallyError::MismatchedInputs)
    );
}

#[test]
fn exclusion_threshold_counts_distinct_reporters() {
    let report = |index: u8, bad: Vec<[u8; 32]>| ExclusionReport {
        election_id: [1; 32],
        index,
        manifest_head: [2; 32],
        bad,
        sig: vec![],
    };
    // d7 by 1 and 2, d8 by 1, 2 and 3, d9 by warden 1 twice (counts once).
    let reports = [
        report(1, vec![[7; 32], [8; 32], [9; 32]]),
        report(2, vec![[7; 32], [8; 32]]),
        report(3, vec![[8; 32]]),
        report(1, vec![[9; 32]]),
    ];
    let at = |n| ExclusionSet::from_reports_min([1; 32], [2; 32], &reports, n).excluded;
    assert_eq!(at(1), vec![[7; 32], [8; 32], [9; 32]]);
    assert_eq!(at(2), vec![[7; 32], [8; 32]]);
    assert_eq!(at(3), vec![[8; 32]]);
    assert!(at(4).is_empty());
    assert_eq!(
        ExclusionSet::from_reports([1; 32], [2; 32], &reports),
        ExclusionSet::from_reports_min([1; 32], [2; 32], &reports, 1)
    );
}

#[test]
fn first_offer_positions_follow_hold_markers() {
    use wardens_protocol::package::{hold_marker, pkg_digest};
    let (a, b, c) = (vec![0xA0u8; 100], vec![0xB0u8; 100], vec![0xC0u8; 100]);
    let (da, db, dc) = (pkg_digest(&a), pkg_digest(&b), pkg_digest(&c));
    let ghost = hold_marker(&[0xEE; 32]);
    let marker_b = hold_marker(&db);
    // Batch 0 holds a, a marker for b, and a marker for a package never logged; batch 1 logs c
    // then b (re-admitted): b keeps its first-offer slot (0, 1).
    let slots: Vec<(u32, u32, &[u8])> = vec![
        (0, 0, &a),
        (0, 1, &marker_b),
        (0, 2, &ghost),
        (1, 0, &c),
        (1, 1, &b),
    ];
    let ord = first_offer_positions(slots);
    assert_eq!(ord.len(), 3);
    assert_eq!(ord[&da], (0, 0));
    assert_eq!(ord[&db], (0, 1));
    assert_eq!(ord[&dc], (1, 0));
    // A marker after the package does not move it.
    let late: Vec<(u32, u32, &[u8])> = vec![(0, 0, &b), (1, 0, &marker_b)];
    assert_eq!(first_offer_positions(late)[&db], (0, 0));
}
