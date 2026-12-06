//! Hidden revotes, close side, end to end over the protocol types: the selection rule, the
//! zero packages, tally v2 and the interpolation from 2 theta - 1 sums, with the test proof
//! pairs of `wardens_protocol::testing`.
#![cfg(feature = "test-complaints")]
mod common;

use common::*;
use wardens_crypto::{Digest, Fp, KemDecapsKey, SharedKey, flag_pad, flag_tag, interpolate_at};
use wardens_protocol::package::{HandleOpening, build_package, open_share_keyed, parse_package};
use wardens_protocol::params::{ElectionParams, FLAG_VERIFIED};
use wardens_protocol::selection::{
    SelectionEntry, SelectionOutput, SelectionProver, SelectionStatement, SelectionWitness,
    count_selected, selected, verify_selection,
};
use wardens_protocol::tally_proof::{
    FlaggedEntry, TallyEntry, TallyProver, TallyStatement, ZeroEntry, verify_tally_proof,
};
use wardens_protocol::testing::{
    WitnessSelectionProver, WitnessSelectionVerifier, WitnessTallyProver, WitnessTallyVerifier,
    WitnessZeroProver, WitnessZeroVerifier,
};
use wardens_protocol::zero::{ZeroProver, ZeroVerifier};

struct Close {
    f: Fixture,
    params: ElectionParams,
    packages: Vec<Vec<u8>>,
    entries: Vec<SelectionEntry>,
    openings: Vec<HandleOpening>,
    seqs: Vec<u64>,
    dummies: Vec<[u8; 32]>,
    kfs: Vec<Digest>,
    tags: Vec<Digest>,
}

/// nu = 4, theta = 2, two fields. Log order (with intake seqs): A votes [1,0] (seq 25), C [1,0]
/// (30), B [0,1] (40), A's [0,1] (20: taken in first, logged later), the dummy [1,1] (50), B
/// again [1,0] (60, excluded). Selected (RM1, X plays no part): A's [1,0] (last by intake), C
/// and B's last; the tally and n_selected skip X, so B counts nothing; the dummy never counts.
/// Tally [2,0], n_selected = 2.
fn close(seed: u64) -> Close {
    let mut f = fixture(4, 2, 2, 2, 3, seed);
    let mut params = f.params.clone();
    params.flags |= FLAG_VERIFIED;
    let (a, b, c) = (f.census[0], f.census[1], f.census[2]);
    let dummy = [0xDD; 32];
    let plan: [([u8; 32], [u64; 2], u64, bool); 6] = [
        (a, [1, 0], 25, false),
        (c, [1, 0], 30, false),
        (b, [0, 1], 40, false),
        (a, [0, 1], 20, false),
        (dummy, [1, 1], 50, false),
        (b, [1, 0], 60, true),
    ];
    let mut packages = Vec::new();
    let mut entries = Vec::new();
    let mut openings = Vec::new();
    let mut seqs = Vec::new();
    for (vid, votes, seq, excluded) in plan {
        let o = HandleOpening::random(vid, &mut f.rng);
        let handle = o.handle(&params.election_id);
        packages.push(build_package(&f.verified, &handle, &votes, &mut f.rng).unwrap());
        entries.push(SelectionEntry { handle, excluded });
        openings.push(o);
        seqs.push(seq);
    }
    let kfs: Vec<Digest> = (1..=4u8).map(|i| [0x60 + i; 32]).collect();
    let tags = (1..=4u8).zip(&kfs).map(|(i, k)| flag_tag(i, k)).collect();
    Close {
        f,
        params,
        packages,
        entries,
        openings,
        seqs,
        dummies: vec![dummy],
        kfs,
        tags,
    }
}

impl Close {
    fn statement(&self) -> SelectionStatement<'_> {
        SelectionStatement {
            params: &self.params,
            entries: &self.entries,
            census: &self.f.census,
            dummies: &self.dummies,
            flag_tags: &self.tags,
        }
    }

    fn prove(&self) -> SelectionOutput {
        let w = SelectionWitness {
            openings: &self.openings,
            seqs: &self.seqs,
            flag_keys: &self.kfs,
            seed: &[9; 32],
            cancel: &std::sync::atomic::AtomicBool::new(false),
        };
        WitnessSelectionProver.prove(&self.statement(), &w).unwrap()
    }
}

#[test]
fn selection_counts_each_voters_last_entry_by_intake_order() {
    let c = close(1);
    let st = c.statement();
    let b = selected(&st, &c.openings, &c.seqs).unwrap();
    assert_eq!(b, [true, true, false, false, false, true]);
    assert_eq!(count_selected(&c.entries, &b), 2);
    // Log order instead of intake order would count A's other package.
    let by_log: Vec<u64> = (0..6).collect();
    assert_eq!(
        selected(&st, &c.openings, &by_log).unwrap(),
        [false, true, false, true, false, true]
    );
    // A repeated sequence number, an opening of another handle, or an id outside both lists.
    let mut seqs = c.seqs.clone();
    seqs[1] = seqs[0];
    assert_eq!(selected(&st, &c.openings, &seqs), None);
    let mut openings = c.openings.clone();
    openings.swap(0, 1);
    assert_eq!(selected(&st, &openings, &c.seqs), None);
    let mut stranger = c.openings.clone();
    stranger[2].voter_id = [0xAB; 32];
    assert_eq!(selected(&st, &stranger, &c.seqs), None);
    let out = c.prove();
    assert_eq!(out.n_selected, 2);
    assert_eq!(out.flags.len(), 6 * 4);
}

#[test]
fn a_tampered_selection_does_not_verify() {
    let c = close(2);
    let st = c.statement();
    let out = c.prove();
    verify_selection(&WitnessSelectionVerifier, &st, &out).unwrap();
    let mut flag = out.clone();
    flag.flags[0] = (Fp::from_canonical(flag.flags[0]).unwrap() + Fp::ONE).value();
    assert!(verify_selection(&WitnessSelectionVerifier, &st, &flag).is_err());
    let mut count = out.clone();
    count.n_selected = 3;
    assert!(verify_selection(&WitnessSelectionVerifier, &st, &count).is_err());
    let mut short = out.clone();
    short.flags.pop();
    assert!(verify_selection(&WitnessSelectionVerifier, &st, &short).is_err());
    // The same proof over another X: B's excluded entry made counted changes n_selected.
    let mut entries = c.entries.clone();
    entries[5].excluded = false;
    let other = SelectionStatement {
        entries: &entries,
        ..c.statement()
    };
    assert!(verify_selection(&WitnessSelectionVerifier, &other, &out).is_err());
}

#[test]
fn zero_packages_share_zero_and_a_changed_one_is_refused() {
    let c = close(3);
    let eks: Vec<Vec<u8>> = c.f.key_set.keys.iter().map(|k| k.ek.clone()).collect();
    for d in 1..=4u8 {
        let (pkg, proof) = WitnessZeroProver
            .deal(&c.params, d, &c.f.verified.eks)
            .unwrap();
        WitnessZeroVerifier
            .verify(&c.params, d, &eks, &pkg, &proof)
            .unwrap();
        assert!(
            WitnessZeroVerifier
                .verify(&c.params, d % 4 + 1, &eks, &pkg, &proof)
                .is_err(),
            "another dealer's handle"
        );
        let mut bad = pkg.clone();
        let at = bad.len() - 1;
        bad[at] ^= 1;
        assert!(
            WitnessZeroVerifier
                .verify(&c.params, d, &eks, &bad, &proof)
                .is_err()
        );
    }
}

/// Warden `index`'s tally v2 inputs and sum: flagged entries outside X, the zero entries.
type WardenInputs = (
    Vec<FlaggedEntry>,
    Vec<SharedKey>,
    Vec<ZeroEntry>,
    Vec<SharedKey>,
    Vec<Fp>,
);

fn warden_sum(c: &Close, out: &SelectionOutput, zeros: &[Vec<u8>], index: u8) -> WardenInputs {
    let dk = KemDecapsKey::from_seed(&c.f.seeds[usize::from(index - 1)]);
    let kf = &c.kfs[usize::from(index - 1)];
    let mut sums = vec![Fp::ZERO; 2];
    let (mut entries, mut keys) = (Vec::new(), Vec::new());
    for (k, (bytes, e)) in c.packages.iter().zip(&c.entries).enumerate() {
        if e.excluded {
            continue;
        }
        let pkg = parse_package(&c.params, bytes).unwrap();
        let (shares, key) = open_share_keyed(&c.params, index, &dk, &pkg).unwrap();
        let flag = out.flag(4, k, index).unwrap();
        let w = flag - flag_pad(index, kf, k as u64);
        for (s, x) in sums.iter_mut().zip(shares.iter()) {
            *s += w * *x;
        }
        entries.push(FlaggedEntry {
            k: k as u32,
            entry: TallyEntry::from_package(&c.params, index, &pkg).unwrap(),
            flag,
        });
        keys.push(key);
    }
    let (mut zero_entries, mut zero_keys) = (Vec::new(), Vec::new());
    for (dealer, bytes) in (1u8..).zip(zeros) {
        let pkg = parse_package(&c.params, bytes).unwrap();
        let (shares, key) = open_share_keyed(&c.params, index, &dk, &pkg).unwrap();
        for (s, x) in sums.iter_mut().zip(shares.iter()) {
            *s += *x;
        }
        zero_entries.push(ZeroEntry::from_package(&c.params, index, dealer, &pkg).unwrap());
        zero_keys.push(key);
    }
    (entries, keys, zero_entries, zero_keys, sums)
}

#[test]
fn tally_v2_reconstructs_from_2_theta_minus_1_sums() {
    let c = close(4);
    let out = c.prove();
    let zeros: Vec<Vec<u8>> = (1..=4u8)
        .map(|d| {
            WitnessZeroProver
                .deal(&c.params, d, &c.f.verified.eks)
                .unwrap()
                .0
        })
        .collect();
    let fd = [0xF0; 32];
    let mut points: Vec<(u8, Vec<Fp>)> = Vec::new();
    for i in 1..=4u8 {
        let (entries, keys, zero_entries, zero_keys, sums) = warden_sum(&c, &out, &zeros, i);
        let st = TallyStatement {
            params: &c.params,
            index: i,
            freeze_digest: &fd,
            entries: &entries,
            zero_entries: &zero_entries,
            flag_tag: &c.tags[usize::from(i - 1)],
        };
        let kf = c.kfs[usize::from(i - 1)];
        let proof = WitnessTallyProver
            .prove(&st, &keys, &zero_keys, &kf, &sums)
            .unwrap();
        verify_tally_proof(&WitnessTallyVerifier, &st, &sums, &proof).unwrap();
        let mut wrong = sums.clone();
        wrong[0] += Fp::ONE;
        assert!(verify_tally_proof(&WitnessTallyVerifier, &st, &wrong, &proof).is_err());
        // Zero entries under another dealer's handle, twice one dealer, or fewer than theta.
        let mut moved = zero_entries.clone();
        moved[0].dealer = 4;
        moved[3].dealer = 1;
        let mut twice = zero_entries.clone();
        twice[1].dealer = 1;
        for (zero, why) in [
            (&moved[..], "handle"),
            (&twice[..], "twice"),
            (&zero_entries[..1], "few"),
        ] {
            let st = TallyStatement {
                zero_entries: zero,
                ..st
            };
            assert!(
                verify_tally_proof(&WitnessTallyVerifier, &st, &sums, &proof).is_err(),
                "{why}"
            );
        }
        let other_fd = [0xF1; 32];
        let other = TallyStatement {
            freeze_digest: &other_fd,
            ..st
        };
        assert!(verify_tally_proof(&WitnessTallyVerifier, &other, &sums, &proof).is_err());
        points.push((i, sums));
    }
    assert_eq!(c.params.tally_points(), 3);
    let at0 = |pts: &[&(u8, Vec<Fp>)], lane: usize| {
        let p: Vec<(u8, Fp)> = pts.iter().map(|(x, s)| (*x, s[lane])).collect();
        interpolate_at(&p, Fp::ZERO).unwrap().value()
    };
    // Any 3 of the 4 sums give the tally; the dummy and B's earlier entry add nothing.
    for skip in 0..4 {
        let pts: Vec<&(u8, Vec<Fp>)> = points
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != skip)
            .map(|(_, p)| p)
            .collect();
        assert_eq!(
            [at0(&pts, 0), at0(&pts, 1)],
            [2, 0],
            "without index {}",
            skip + 1
        );
    }
    // theta = 2 sums alone are not enough: the product has degree 2.
    let two: Vec<&(u8, Vec<Fp>)> = points.iter().take(2).collect();
    assert_ne!([at0(&two, 0), at0(&two, 1)], [2, 0]);
}
