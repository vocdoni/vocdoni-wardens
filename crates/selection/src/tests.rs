//! Honest proofs, the protocol API, ZK, and a negative test per cheat; each `kill_*` test turns
//! off the groups that reject a cheat and shows the cheat then verifies. Cheats are built as an
//! `Assignment` without the native checks. Run in release: debug builds check constraints in the
//! prover and panic first.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use circuit::blind::{BLIND_RING, unmasked_terminal_with};
use circuit::config::Challenge;
use circuit::stark::StarkError;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::Val;
use crate::census::{C_CEN, C_CEN_INV, C_DATA, C_PAD, C_SUM, C_TOT};
use crate::groups::with_disabled;
use crate::hash::*;
use crate::logup::{Challenges, census_fields, coords, perm_fields};
use crate::native::*;
use crate::plan::{CENSUS_CAP, Caps, ENTRY_LIMBS, SORT_LIMBS, ranges};
use crate::proof::*;
use crate::sort::{S_B, S_BND, S_DATA, S_ORD, S_PERM, S_PERM_INV, S_RANGE, S_SUM, S_TOT};

/// Small chunks, so multi-chunk statements prove in about a second.
const CAPS: Caps = Caps {
    entries: 8,
    census: 8,
};
const MIX: [u8; 32] = [0x5A; 32];

#[derive(Clone)]
struct Fixture {
    p: SelectionPublic,
    w: SelectionWitness,
}

/// Entries cast by `voters[k]`: index `< census` is a real voter, otherwise dummy `v − census`.
fn fixture(
    seed: u64,
    voters: &[usize],
    census: usize,
    dummies: usize,
    excluded: &[u32],
) -> Fixture {
    let mut rng = StdRng::seed_from_u64(seed);
    let ids: Vec<[u8; 32]> = (0..census + dummies).map(|_| rng.random()).collect();
    let (mut cen, mut dum) = (ids[..census].to_vec(), ids[census..].to_vec());
    cen.sort_unstable();
    dum.sort_unstable();
    let ids: Vec<[u8; 32]> = cen.iter().chain(&dum).copied().collect();
    let eid: [u8; 32] = rng.random();
    let (nu, theta) = (4u8, 2u8);
    // Intake numbers: increasing in k, except entry 2, taken in early; distinct across the log,
    // so a test finds an entry by its seq.
    let mut seqs: Vec<u32> = (0..voters.len() as u32).map(|k| 5 * k + 3).collect();
    if let Some(o) = seqs.get_mut(2) {
        *o = 1;
    }
    let w = SelectionWitness {
        openings: (voters.iter())
            .map(|&v| Opening {
                voter_id: ids[v],
                rho: rng.random(),
            })
            .collect(),
        seqs,
        flag_keys: (0..nu).map(|_| rng.random()).collect(),
        coef_seed: rng.random(),
    };
    let mut p = SelectionPublic {
        eid,
        handles: (w.openings.iter())
            .map(|o| handle(&eid, &o.voter_id, &o.rho))
            .collect(),
        excluded: excluded.to_vec(),
        census: cen,
        dummies: dum,
        nu,
        theta,
        flag_tags: (1..=nu)
            .map(|i| flag_tag(i, &w.flag_keys[usize::from(i) - 1]))
            .collect(),
        flags: vec![0; voters.len() * usize::from(nu)],
        min_selected: 0,
    };
    let s = select(&p, &vids(&w), &w.seqs).unwrap();
    p.flags = masked_flags(p.nu(), p.theta(), &w.flag_keys, &w.coef_seed, &s.b);
    Fixture { p, w }
}

fn vids(w: &SelectionWitness) -> Vec<[u8; 32]> {
    w.openings.iter().map(|o| o.voter_id).collect()
}

/// Twelve entries over two chunks: revotes, a dummy, a re-admission and an exclusion.
fn revotes(seed: u64) -> Fixture {
    fixture(seed, &[0, 1, 0, 5, 2, 1, 3, 0, 4, 2, 6, 1], 5, 2, &[4])
}

fn salts(p: &SelectionPublic) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let m = ranges(p.n(), p.census.len() + p.dummies.len(), CAPS).len();
    let d = (0..m).map(|x| [0x10 + x as u8; 32]).collect();
    let c = (1..m).map(|y| [0x80 + y as u8; 32]).collect();
    (d, c)
}

/// The honest assignment of `f`.
fn honest(f: &Fixture) -> Assignment {
    let s = select(&f.p, &vids(&f.w), &f.w.seqs).unwrap();
    Assignment::honest(&f.p, &f.w, &s, salts(&f.p))
}

/// A log as a cheating hub builds it: handles from `vids`, the sort and `b` from `dummy`
/// whatever the lists say, then `edit` on `b`; flags and `n_selected` follow `b`.
fn forged(
    f: &Fixture,
    vids: &[[u8; 32]],
    dummy: &[bool],
    edit: impl FnOnce(&mut Vec<bool>, &[usize]),
) -> (SelectionPublic, Assignment) {
    forged_order(f, vids, dummy, |_| {}, edit)
}

/// `forged` with `reorder` applied to the sorted order before `last` is taken from adjacency.
fn forged_order(
    f: &Fixture,
    vids: &[[u8; 32]],
    dummy: &[bool],
    reorder: impl FnOnce(&mut Vec<usize>),
    edit: impl FnOnce(&mut Vec<bool>, &[usize]),
) -> (SelectionPublic, Assignment) {
    let mut p = f.p.clone();
    let mut w = f.w.clone();
    for (o, v) in w.openings.iter_mut().zip(vids) {
        o.voter_id = *v;
    }
    p.handles = (w.openings.iter())
        .map(|o| handle(&p.eid, &o.voter_id, &o.rho))
        .collect();
    let n = p.n();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&k| sort_key(&vids[k], w.seqs[k]));
    reorder(&mut order);
    let mut last = vec![false; n];
    for (r, &k) in order.iter().enumerate() {
        last[k] = order.get(r + 1).is_none_or(|&q| vids[q] != vids[k]);
    }
    let mut b: Vec<bool> = (0..n).map(|k| last[k] && !dummy[k]).collect();
    edit(&mut b, &order);
    p.flags = masked_flags(p.nu(), p.theta(), &w.flag_keys, &w.coef_seed, &b);
    let excl = p.excluded_bits();
    let s = Selection {
        dummy: dummy.to_vec(),
        last,
        n_selected: (0..n).filter(|&k| b[k] && !excl[k]).count() as u64,
        b,
        order,
    };
    let a = Assignment::honest(&p, &w, &s, salts(&p));
    (p, a)
}

/// `f`'s own voter ids and dummy flags.
fn ids_of(f: &Fixture) -> (Vec<[u8; 32]>, Vec<bool>) {
    let v = vids(&f.w);
    let d = v.iter().map(|x| f.p.dummies.contains(x)).collect();
    (v, d)
}

/// Proves `a` against `p` without native checks; verifies against `q`.
fn run(p: &SelectionPublic, a: &Assignment, q: &SelectionPublic) -> Result<u64, SelectionError> {
    let blob = prove_assignment(p, CAPS, a, &MIX)?;
    verify_with_caps(q, CAPS, &blob)
}

/// Release: the verifier rejects with `want` in its error. Debug: the prover may panic first.
fn assert_rejected(f: impl FnOnce() -> Result<u64, SelectionError>, want: &str) {
    match catch_unwind(AssertUnwindSafe(f)) {
        Err(_) if cfg!(debug_assertions) => {}
        Err(_) => panic!("prover panicked in a release build"),
        Ok(Err(SelectionError::Stark(StarkError::Verify(e)))) => {
            assert!(e.contains(want), "rejected for {e}")
        }
        Ok(other) => panic!("cheat not rejected: {other:?}"),
    }
}

/// The cheat `make` is rejected for `want`, and verifies with `groups` off.
fn neg_and_kill(
    make: impl Fn() -> (SelectionPublic, Assignment),
    want: &str,
    groups: &[&'static str],
) {
    let (p, a) = make();
    assert_rejected(|| run(&p, &a, &p), want);
    with_disabled(groups, || {
        let (p, a) = make();
        run(&p, &a, &p).unwrap_or_else(|e| panic!("{groups:?} off: {e}"))
    });
}

const OOD: &str = "OodEvaluationMismatch";
const LOOKUP: &str = "Lookup";

// --- honest proofs ---

fn assert_honest(f: &Fixture) -> u64 {
    let s = check_witness(&f.p, &f.w).unwrap();
    let proof = prove_with_caps(&f.p, &f.w, CAPS).unwrap();
    let n = verify_with_caps(&f.p, CAPS, &proof).unwrap();
    assert_eq!(n, s.n_selected);
    n
}

#[test]
fn honest_revotes_dummies_exclusions() {
    let f = revotes(1);
    let s = check_witness(&f.p, &f.w).unwrap();
    // Voter 0 cast entries 0, 2, 7; entry 2 has seq 1, so entry 7 is its last.
    assert!(s.b[7] && !s.b[0] && !s.b[2]);
    assert!(!s.b[3] && !s.b[10], "dummies are never selected");
    assert_eq!(assert_honest(&f), s.n_selected);
}

/// The excluded last entry is not counted and does not resurrect the voter's earlier one.
#[test]
fn honest_excluded_last_entry() {
    let f = fixture(2, &[0, 1, 0, 2, 1, 2, 0, 1, 3], 4, 0, &[6]);
    let s = check_witness(&f.p, &f.w).unwrap();
    assert!(s.b[6] && !s.b[0] && !s.b[2]);
    assert_eq!(s.n_selected, 3);
    assert_eq!(assert_honest(&f), 3);
}

#[test]
fn honest_single_voter_and_single_entry() {
    assert_eq!(
        assert_honest(&fixture(3, &[0, 0, 0, 0, 0, 0, 0, 0, 0], 1, 0, &[])),
        1
    );
    assert_eq!(assert_honest(&fixture(4, &[0], 3, 1, &[])), 1);
}

#[test]
fn honest_all_dummies() {
    assert_eq!(assert_honest(&fixture(5, &[2, 3, 2, 4, 3], 2, 3, &[])), 0);
}

#[test]
fn honest_empty_log() {
    assert_eq!(assert_honest(&fixture(6, &[], 3, 2, &[])), 0);
    assert_eq!(assert_honest(&fixture(7, &[], 0, 0, &[])), 0);
}

/// A census larger than the entries adds census-only chunks; many voters over three chunks.
#[test]
fn honest_census_only_chunks() {
    let voters: Vec<usize> = (0..20).map(|k| (7 * k) % 13).collect();
    let f = fixture(8, &voters, 30, 3, &[1, 19]);
    let m = ranges(f.p.n(), 33, CAPS).len();
    assert_eq!(m, 5);
    assert_honest(&f);
}

/// A voter's entries straddle a chunk boundary in sorted order: the lookahead row decides.
fn straddling() -> Fixture {
    (0..200)
        .map(|seed| fixture(seed, &[0, 1, 2, 0, 3, 1, 4, 2, 0, 3, 5, 4], 6, 0, &[]))
        .find(|f| {
            let s = select(&f.p, &vids(&f.w), &f.w.seqs).unwrap();
            let v = vids(&f.w);
            v[s.order[7]] == v[s.order[8]]
        })
        .expect("a seed with a voter across positions 7 and 8")
}

#[test]
fn honest_voter_across_chunks() {
    assert_honest(&straddling());
}

/// A voter's three entries at sorted positions 7, 8, 9 with seqs `0xFFFF`, `0x1_0000` and
/// `u32::MAX`: the chunk boundary and the lookahead compare across the 16-bit limb boundary.
fn straddling_limbs() -> Fixture {
    let mut f = (0..2000)
        .map(|seed| fixture(seed, &[0, 1, 2, 0, 3, 1, 4, 2, 0, 3, 5, 4], 6, 0, &[]))
        .find(|f| {
            let s = select(&f.p, &vids(&f.w), &f.w.seqs).unwrap();
            let v = vids(&f.w);
            v[s.order[7]] == v[s.order[8]] && v[s.order[8]] == v[s.order[9]]
        })
        .expect("a seed with one voter at positions 7, 8 and 9");
    let s = select(&f.p, &vids(&f.w), &f.w.seqs).unwrap();
    let o = &s.order;
    for (k, seq) in [(o[7], 0xFFFF), (o[8], 0x1_0000), (o[9], u32::MAX)] {
        f.w.seqs[k] = seq;
    }
    // Voter 0 has three entries, so position 9 is its last and the order and `b` are unchanged.
    let t = select(&f.p, &vids(&f.w), &f.w.seqs).unwrap();
    assert_eq!((t.order, t.b), (s.order, s.b));
    f
}

#[test]
fn honest_voter_across_chunks_at_limb_boundaries() {
    assert_honest(&straddling_limbs());
}

/// The public API at the protocol capacities: one chunk.
#[test]
fn prove_and_verify_selection_api() {
    let f = revotes(9);
    let proof = prove_selection(&f.p, &f.w).unwrap();
    assert_eq!(proof[0], SELECTION_PROOF_VERSION);
    let s = check_witness(&f.p, &f.w).unwrap();
    assert_eq!(verify_selection(&f.p, &proof).unwrap(), s.n_selected);
    // RH2: a min_selected above n_selected is refused by both sides.
    let mut q = f.p.clone();
    q.min_selected = s.n_selected + 1;
    assert!(matches!(
        verify_selection(&q, &proof),
        Err(SelectionError::MinSelected)
    ));
    assert!(matches!(
        prove_selection(&q, &f.w),
        Err(SelectionError::Relation(RelationError::MinSelected))
    ));
}

/// The prover refuses cheats natively before building traces, a voter's repeated `seq` too.
#[test]
fn prover_checks_the_relation() {
    let f = revotes(10);
    let refused =
        |w: &SelectionWitness, p: &SelectionPublic, want: RelationError| match prove_with_caps(
            p, w, CAPS,
        ) {
            Err(SelectionError::Relation(e)) => assert_eq!(e, want),
            other => panic!("not refused: {:?}", other.map(|_| ())),
        };
    let mut w = f.w.clone();
    w.openings[3].rho[0] ^= 1;
    refused(&w, &f.p, RelationError::Opening(3));
    let mut w = f.w.clone();
    w.flag_keys[1][0] ^= 1;
    refused(&w, &f.p, RelationError::Tag(2));
    let mut w = f.w.clone();
    w.coef_seed[0] ^= 1;
    refused(&w, &f.p, RelationError::Flag(0));
    let mut w = f.w.clone();
    w.seqs[7] = w.seqs[0];
    refused(&w, &f.p, RelationError::Seq(7));
    let mut p = f.p.clone();
    let gone = p.census.remove(0);
    let k = vids(&f.w).iter().position(|v| *v == gone).unwrap();
    refused(&f.w, &p, RelationError::NotEnrolled(k));
}

// --- protocol, wire and ZK ---

#[test]
fn wire_is_strict() {
    let f = revotes(11);
    let proof = prove_with_caps(&f.p, &f.w, CAPS).unwrap();
    let want = if cfg!(feature = "fri-p8") { 0x85 } else { 0x86 };
    assert_eq!(proof[0], want);
    // Another profile, the retired statement's, the zero proof's and the tallies' version bytes.
    for v in [want ^ 0x03, 0x83, 0x84, 0x73, 0x74, 0x54, 0x5D, 0x5E] {
        let mut other = proof.clone();
        other[0] = v;
        assert!(matches!(
            verify(&f.p, &other),
            Err(SelectionError::Wire("unsupported version"))
        ));
    }
    let mut trailing = proof.clone();
    trailing.push(0);
    assert!(matches!(
        verify(&f.p, &trailing),
        Err(SelectionError::Wire(_))
    ));
    let big = vec![SELECTION_PROOF_VERSION; 2 * (MAX_CHUNK_PROOF_BYTES + 96) + 33];
    assert!(matches!(
        verify(&f.p, &big),
        Err(SelectionError::Wire("over the size cap"))
    ));
    assert!(matches!(
        verify(&f.p, &[]),
        Err(SelectionError::Wire("empty"))
    ));
    let mut huge = vec![SELECTION_PROOF_VERSION];
    huge.extend_from_slice(&[0xFF; 12]);
    assert!(verify(&f.p, &huge).is_err());
}

/// `T` absorbs both capacities (and the version byte): capacities that derive the same chunks
/// still give other challenges, so the blob is refused.
#[test]
fn seed_binds_the_capacities() {
    let f = revotes(18);
    let proof = prove_with_caps(&f.p, &f.w, CAPS).unwrap();
    let wide = Caps {
        entries: 8,
        census: 16,
    };
    let table = f.p.census.len() + f.p.dummies.len();
    assert_eq!(ranges(f.p.n(), table, wide), ranges(f.p.n(), table, CAPS));
    assert!(matches!(
        verify_with_caps(&f.p, wide, &proof),
        Err(SelectionError::Stark(_))
    ));
}

fn verify(p: &SelectionPublic, proof: &[u8]) -> Result<u64, SelectionError> {
    verify_with_caps(p, CAPS, proof)
}

/// Truncations and byte flips of a valid proof are refused, and never by a panic.
#[test]
fn mutated_proofs_never_panic() {
    let f = revotes(12);
    let proof = prove_with_caps(&f.p, &f.w, CAPS).unwrap();
    let refused = |bytes: &[u8], what: &str| {
        let r = catch_unwind(AssertUnwindSafe(|| verify(&f.p, bytes)));
        match r {
            Ok(Ok(_)) => panic!("{what}: accepted"),
            Err(_) => panic!("{what}: panicked"),
            Ok(Err(_)) => {}
        }
    };
    let n = proof.len();
    for cut in [0, 1, 2, 40, n / 2, n - 8, n - 1] {
        refused(&proof[..cut], &format!("cut at {cut}"));
    }
    let mut rng = StdRng::seed_from_u64(0x5eed);
    for i in 0..120 {
        let mut bytes = proof.clone();
        let pos = rng.random_range(0..n);
        bytes[pos] ^= rng.random_range(1..=255u8);
        refused(&bytes, &format!("flip {i} at {pos}"));
    }
}

/// `bytes` with the one-byte varint at `at` spelled in two bytes: postcard decodes it as before.
fn overlong(bytes: &[u8], at: usize) -> Vec<u8> {
    assert!(bytes[at] < 0x80, "a one-byte varint");
    let mut out = bytes[..at].to_vec();
    out.extend([bytes[at] | 0x80, 0x00]);
    out.extend_from_slice(&bytes[at + 1..]);
    out
}

/// One accepted byte string per proof: an overlong varint in the blob (`n_selected`) or inside a
/// chunk proof (its last `degree_bits`) decodes to the same value and is refused.
#[test]
fn wire_is_canonical() {
    let f = revotes(19);
    let proof = prove_with_caps(&f.p, &f.w, CAPS).unwrap();
    verify(&f.p, &proof).unwrap();
    let b = decode_blob(&proof, 2).unwrap();
    let long = overlong(&proof, 1);
    assert_eq!(
        postcard::from_bytes::<Blob>(&long[1..]).unwrap().n_selected,
        b.n_selected
    );
    assert!(matches!(
        verify(&f.p, &long),
        Err(SelectionError::Wire("non-canonical encoding"))
    ));
    // `degree_bits` ends 17 bytes before the end: the lookup PoW witness (tag and 8 bytes) and
    // the out-of-domain one (8 bytes) follow.
    let inner = &b.chunks[1].proof;
    let at = inner.len() - 18;
    let last = decode_chunk(inner).unwrap().degree_bits.last().copied();
    assert_eq!(Some(usize::from(inner[at])), last);
    let mut c = b.clone();
    c.chunks[1].proof = overlong(inner, at);
    assert_eq!(
        postcard::from_bytes::<p3_batch_stark::BatchProof<circuit::config::Config>>(
            &c.chunks[1].proof
        )
        .unwrap()
        .degree_bits
        .last()
        .copied(),
        last
    );
    assert!(matches!(
        verify(&f.p, &encode_blob(&c).unwrap()),
        Err(SelectionError::Wire("non-canonical encoding"))
    ));
}

fn blob(f: &Fixture) -> Blob {
    let proof = prove_with_caps(&f.p, &f.w, CAPS).unwrap();
    decode_blob(&proof, 2).unwrap()
}

/// Structured edits of a decoded chunk proof, re-encoded canonically and given to
/// `verify_with_caps` itself (no `catch_unwind`): each is refused, none panics.
#[test]
fn mutated_batch_proofs_are_refused() {
    use p3_batch_stark::BatchProof;
    use p3_lookup::LookupTerminal;

    type Edit = fn(&mut BatchProof<circuit::config::Config>);
    let f = revotes(20);
    let b = blob(&f);
    let edits: [(&str, Edit); 14] = [
        ("degree bits + 1", |p| p.degree_bits[0] += 1),
        ("degree bits 0", |p| p.degree_bits[1] = 0),
        ("degree bits 63", |p| p.degree_bits[2] = 63),
        ("degree bits dropped", |p| p.degree_bits.truncate(4)),
        ("degree bits added", |p| p.degree_bits.push(7)),
        ("terminal dropped", |p| p.lookup_terminals[0] = None),
        ("terminals swapped", |p| p.lookup_terminals.swap(0, 1)),
        ("terminal added", |p| {
            p.lookup_terminals
                .push(Some(LookupTerminal(Challenge::ONE)))
        }),
        ("lookup witness dropped", |p| p.lookup_pow_witness = None),
        ("lookup witness + 1", |p| {
            p.lookup_pow_witness = p.lookup_pow_witness.map(|w| w + Val::ONE)
        }),
        ("ood witness + 1", |p| p.ood_pow_witness += Val::ONE),
        ("instance dropped", |p| {
            drop(p.opened_values.instances.pop())
        }),
        ("trace opening dropped", |p| {
            let v = &mut p.opened_values.instances[1].base_opened_values.trace_local;
            v.truncate(v.len() - 1);
        }),
        ("permutation commitment dropped", |p| {
            p.commitments.permutation = None
        }),
    ];
    for x in 0..2 {
        for (what, edit) in edits {
            let mut proof = decode_chunk(&b.chunks[x].proof).unwrap();
            edit(&mut proof);
            let mut c = b.clone();
            c.chunks[x].proof = postcard::to_allocvec(&proof).unwrap();
            let bytes = encode_blob(&c).unwrap();
            match catch_unwind(AssertUnwindSafe(|| verify(&f.p, &bytes))) {
                Ok(Err(_)) => {}
                Ok(Ok(_)) => panic!("chunk {x}, {what}: accepted"),
                Err(_) => panic!("chunk {x}, {what}: panicked"),
            }
        }
    }
}

#[test]
fn neg_chunks_reordered_dropped_or_relabelled() {
    let f = revotes(13);
    let b = blob(&f);
    let enc = |b: &Blob| encode_blob(b).unwrap();
    let mut swapped = b.clone();
    swapped.chunks.swap(0, 1);
    assert!(verify(&f.p, &enc(&swapped)).is_err());
    let mut proofs = b.clone();
    proofs.chunks[0].proof = b.chunks[1].proof.clone();
    proofs.chunks[1].proof = b.chunks[0].proof.clone();
    assert!(matches!(
        verify(&f.p, &enc(&proofs)),
        Err(SelectionError::Stark(_))
    ));
    let mut fewer = b.clone();
    fewer.chunks.pop();
    assert!(matches!(
        verify(&f.p, &enc(&fewer)),
        Err(SelectionError::Chain(_))
    ));
    let mut extra = b.clone();
    extra.chunks.push(b.chunks[1].clone());
    assert!(matches!(
        verify(&f.p, &enc(&extra)),
        Err(SelectionError::Chain(_))
    ));
    let mut no_out = b.clone();
    no_out.chunks[0].c_out = None;
    assert!(matches!(
        verify(&f.p, &enc(&no_out)),
        Err(SelectionError::Chain(_))
    ));
    // Another C_1 or D_0: the chain or the challenges change, and a chunk fails.
    let mut c = b.clone();
    c.chunks[0].c_out = Some([7; 32]);
    assert!(matches!(
        verify(&f.p, &enc(&c)),
        Err(SelectionError::Stark(_))
    ));
    let mut d = b.clone();
    d.chunks[0].d[0] ^= 1;
    assert!(matches!(
        verify(&f.p, &enc(&d)),
        Err(SelectionError::Stark(_))
    ));
    let mut n = b.clone();
    n.n_selected += 1;
    assert!(matches!(
        verify(&f.p, &enc(&n)),
        Err(SelectionError::Stark(_))
    ));
    n.n_selected = 13;
    assert!(matches!(
        verify(&f.p, &enc(&n)),
        Err(SelectionError::Wire(_))
    ));
}

/// Chunk 1 of the same log proved under another eid spliced in.
#[test]
fn neg_chunk_spliced_from_another_statement() {
    let f = revotes(14);
    let mut g = f.clone();
    g.p.eid = [0xE2; 32];
    g.p.handles = (g.w.openings.iter())
        .map(|o| handle(&g.p.eid, &o.voter_id, &o.rho))
        .collect();
    let theirs = blob(&g);
    let mut ours = blob(&f);
    ours.chunks[1] = theirs.chunks[1].clone();
    assert!(verify(&f.p, &encode_blob(&ours).unwrap()).is_err());
}

/// Public inputs changed after proving: a flag, a handle, an exclusion, the census.
#[test]
fn neg_public_inputs_changed_after_proving() {
    let f = revotes(15);
    let proof = prove_with_caps(&f.p, &f.w, CAPS).unwrap();
    type Edit = fn(&mut SelectionPublic);
    let edits: [Edit; 5] = [
        |p| p.flags[9] = (p.flags[9] + 1) % P,
        |p| p.handles[10][0] ^= 1,
        |p| p.excluded = vec![],
        |p| p.flag_tags[0][0] ^= 1,
        |p| p.census.push([0xFF; 32]),
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let mut q = f.p.clone();
        edit(&mut q);
        assert!(verify(&q, &proof).is_err(), "edit {i} accepted");
    }
}

#[test]
fn two_proofs_differ() {
    let f = revotes(16);
    let (a, b) = (blob(&f), blob(&f));
    for (x, y) in a.chunks.iter().zip(&b.chunks) {
        assert_ne!(x.d, y.d, "round-1 salts");
        assert!(x.c_out.is_none() || x.c_out != y.c_out, "boundary salts");
        assert_ne!(x.proof, y.proof);
    }
}

/// Each table's published LogUp terminal differs from the one its own tuples give, which an
/// observer could recompute from a guessed witness; with the ring off they are equal.
#[test]
fn terminals_are_masked() {
    let f = revotes(17);
    let proved = || {
        let a = honest(&f);
        let mut pr = Prover::new(&f.p, CAPS, &a);
        let (st, mut traces, _) = pr.chunk(0).unwrap();
        let pd = st.setup().unwrap();
        let proof = st.prove(&pd, &mut traces, &MIX).unwrap();
        (0..st.tables.len())
            .map(|i| {
                let published = proof.lookup_terminals[i].as_ref().map(|t| t.0);
                let (tables, cfg) = (&st.tables, public_config());
                let own =
                    unmasked_terminal_with(&cfg, tables, i, &traces, &st.pvs, &proof, &pd.common);
                assert!(own.is_some() && published.is_some(), "table {i}");
                (published, own)
            })
            .collect::<Vec<_>>()
    };
    for (i, (published, own)) in proved().into_iter().enumerate() {
        assert_ne!(published, own, "table {i} is not masked");
    }
    for (i, (published, own)) in with_disabled(&[BLIND_RING], proved).into_iter().enumerate() {
        assert_eq!(published, own, "table {i} without the ring");
    }
}

// --- security ---

/// The chunk shapes the plan derives at the protocol capacities: middle, first, last and single
/// full chunks, a census-only tail and chunk 0 of an empty log (tags, no entries).
fn chunk_shapes(nu: u8, theta: u8) -> Vec<(&'static str, Statement)> {
    let ne = Caps::protocol(usize::from(nu)).entries;
    let shapes = [
        ("middle", ne, true, true),
        ("first", ne, false, true),
        ("last", ne, true, false),
        ("single", ne, false, false),
        ("census-only", 0, true, true),
        ("empty-first", 0, false, true),
    ];
    (shapes.into_iter())
        .map(|(what, n, i, o)| {
            let c = crate::security::placeholder(nu, theta, n, CENSUS_CAP, i, o);
            (what, Statement::new(c).unwrap())
        })
        .collect()
}

/// Every chunk shape for every `1 ≤ θ ≤ ν ≤ 16` fits `2^14` T_keccak rows and keeps 100 bits
/// plus `log2(MAX_CHUNKS)`, all its error terms summed; the previous profile (the ballot's with
/// batch PoW 4 / 3) does not.
#[test]
fn full_chunks_keep_100_bits() {
    let need = 100.0 + (crate::plan::MAX_CHUNKS as f64).log2();
    let previous = circuit::config::Profile::with_batch_pow(if circuit::config::LOG_BLOWUP == 3 {
        3
    } else {
        4
    });
    let (mut lowest, mut proven) = (f64::INFINITY, f64::INFINITY);
    for nu in 1..=16u8 {
        for theta in 1..=nu {
            for (what, st) in chunk_shapes(nu, theta) {
                assert!(
                    st.heights
                        .iter()
                        .all(|&h| h <= 1 << crate::plan::CHUNK_LOG_HEIGHT),
                    "nu {nu} theta {theta} {what}: {:?}",
                    st.heights
                );
                let bits = crate::security::chunk_bits(&st, &SELECTION_PROFILE);
                assert!(
                    bits >= need,
                    "nu {nu} theta {theta} {what}: {bits:.2} {:?}",
                    circuit::security::conjectured_terms(
                        &SELECTION_PROFILE,
                        &circuit::security::instance(&st.tables, &st.heights)
                    )
                );
                lowest = lowest.min(bits);
                proven = proven.min(crate::security::bits(&st).proven);
                if what == "middle" {
                    assert_eq!(st.heights[4], 1 << crate::plan::CHUNK_LOG_HEIGHT);
                    if theta == nu || theta == 1 {
                        let old = crate::security::chunk_bits(&st, &previous);
                        assert!(old < need, "nu {nu}: {old:.2}");
                    }
                }
            }
        }
    }
    // The proven list-decoding bound of a whole proof, every chunk at the lowest.
    let whole = circuit::security::union_bits([
        circuit::security::times(crate::plan::MAX_CHUNKS, proven),
        crate::security::global_logup_bits(MAX_ENTRIES, MAX_CENSUS),
        crate::security::BINDING_BITS,
    ]);
    eprintln!(
        "{} chunk bits, every term summed: at least {lowest:.2} (need {need:.2}); {}; \
         proven at least {proven:.2} a chunk, {whole:.2} for {} chunks",
        circuit::config::PROFILE,
        crate::security::bits(&chunk_shapes(16, 16).swap_remove(0).1),
        crate::plan::MAX_CHUNKS
    );
}

/// A whole proof keeps 100 bits at the hard caps, census-only tails included, for every `ν`.
#[test]
fn composed_bound_at_the_caps() {
    assert_eq!(
        ranges(MAX_ENTRIES, MAX_CENSUS, Caps::protocol(16)).len(),
        512
    );
    let cases = [
        (MAX_ENTRIES, MAX_CENSUS),
        (MAX_ENTRIES, 1),
        (1, MAX_CENSUS),
        (MAX_ENTRIES / 3, 2 * CENSUS_CAP + 1),
    ];
    let mut lowest = f64::INFINITY;
    for nu in 1..=16u8 {
        for theta in [1, nu.div_ceil(2), nu] {
            for (n, table) in cases {
                let caps = Caps::protocol(usize::from(nu));
                assert!(ranges(n, table, caps).len() <= crate::plan::MAX_CHUNKS);
                let b = crate::security::composed_security_bits(nu, theta, n, table);
                assert!(
                    b >= 100.0,
                    "nu {nu} theta {theta} N {n} table {table}: {b:.2}"
                );
                lowest = lowest.min(b);
            }
        }
    }
    let global = crate::security::global_logup_bits(MAX_ENTRIES, MAX_CENSUS);
    eprintln!(
        "{} composed: at least {lowest:.2} bits; global LogUp {global:.2}",
        circuit::config::PROFILE
    );
    assert!(global >= 100.0);
}

// --- H-OUT: handles open, tags bind the keys ---

#[test]
fn neg_and_kill_wrong_opening() {
    neg_and_kill(
        || {
            let f = revotes(20);
            let mut a = honest(&f);
            a.rhos[3][5] ^= 1;
            (f.p, a)
        },
        OOD,
        &[H_OUT],
    );
}

/// Warden 2's tag row and pads both use another key; its flags follow that key.
#[test]
fn neg_and_kill_tag_from_another_key() {
    neg_and_kill(
        || {
            let f = revotes(21);
            let mut g = f.clone();
            g.w.flag_keys[1] = [0x77; 32];
            let (vids, dummy) = ids_of(&f);
            let (mut p, a) = forged(&g, &vids, &dummy, |_, _| {});
            p.flag_tags = f.p.flag_tags.clone();
            (p, a)
        },
        OOD,
        &[H_OUT],
    );
}

/// Warden 2's pad rows use another key than its tag row.
#[test]
fn neg_and_kill_pad_from_another_key() {
    neg_and_kill(
        || {
            let f = revotes(22);
            let mut g = f.clone();
            g.w.flag_keys[1] = [0x77; 32];
            let (vids, dummy) = ids_of(&f);
            let (mut p, mut a) = forged(&g, &vids, &dummy, |_, _| {});
            p.flag_tags = f.p.flag_tags.clone();
            a.tag_keys = f.w.flag_keys.clone();
            (p, a)
        },
        OOD,
        &[H_KEY],
    );
}

/// An empty log whose prover holds keys unrelated to the published tags: chunk 0 still opens
/// every tag.
#[test]
fn neg_and_kill_empty_log_unrelated_keys() {
    neg_and_kill(
        || {
            let f = fixture(59, &[], 3, 2, &[]);
            let mut a = honest(&f);
            a.tag_keys = vec![[0x77; 32]; f.p.nu()];
            (f.p, a)
        },
        OOD,
        &[H_OUT],
    );
}

/// Pad rows absorb block `j + 1` for block `j`; the flags follow.
#[test]
fn neg_and_kill_pad_block_shifted() {
    neg_and_kill(
        || {
            let f = revotes(23);
            let mut a = honest(&f);
            a.pad_shift = 1;
            let mut p = f.p.clone();
            let s = select(&p, &vids(&f.w), &f.w.seqs).unwrap();
            let nu = p.nu();
            for k in 0..p.n() {
                let coef = flag_poly(&f.w.coef_seed, k as u64, p.theta(), s.b[k]);
                for i in 1..=nu {
                    let pad = pad(i as u8, &f.w.flag_keys[i - 1], k as u64 + 8);
                    let v = eval_poly(&coef, i as u64) + Val::from_u64(pad);
                    p.flags[k * nu + i - 1] = p3_field::PrimeField64::as_canonical_u64(&v);
                }
            }
            (p, a)
        },
        OOD,
        &[H_CONST],
    );
}

/// Handles hashed under another eid, logged as such.
#[test]
fn neg_and_kill_handle_under_another_eid() {
    neg_and_kill(
        || {
            let f = revotes(24);
            let mut a = honest(&f);
            a.eid = [0x99; 32];
            let mut p = f.p.clone();
            p.handles = (f.w.openings.iter())
                .map(|o| handle(&a.eid, &o.voter_id, &o.rho))
                .collect();
            (p, a)
        },
        OOD,
        &[H_CONST],
    );
}

// --- flags: wrong share, wrong degree ---

#[test]
fn neg_and_kill_wrong_flag_share() {
    neg_and_kill(
        || {
            let f = revotes(25);
            let mut a = honest(&f);
            a.coefs[6][0] = (a.coefs[6][0] + 1) % P;
            (f.p, a)
        },
        LOOKUP,
        &[H_FLAG, H_PADS],
    );
}

/// Entry 5's published flags lie on a polynomial of degree θ with the right constant.
#[test]
fn neg_and_kill_wrong_degree() {
    neg_and_kill(
        || {
            let f = revotes(26);
            let a = honest(&f);
            let mut p = f.p.clone();
            let nu = p.nu();
            for i in 1..=nu as u64 {
                let x = Val::from_u64(i * i * 12345);
                let at = 5 * nu + i as usize - 1;
                p.flags[at] =
                    p3_field::PrimeField64::as_canonical_u64(&(Val::from_u64(p.flags[at]) + x));
            }
            (p, a)
        },
        LOOKUP,
        &[H_FLAG, H_PADS],
    );
}

// --- the selection rule ---

/// A dummy's last entry selected: flags and `n_selected` follow.
#[test]
fn neg_and_kill_dummy_selected() {
    neg_and_kill(
        || {
            let f = revotes(27);
            let (vids, dummy) = ids_of(&f);
            forged(&f, &vids, &dummy, |b, _| b[3] = true)
        },
        OOD,
        &[S_B],
    );
}

/// A dummy's entry claimed real: its lookup `(id, 0)` is in no table row.
#[test]
fn neg_and_kill_dummy_claimed_real() {
    neg_and_kill(
        || {
            let f = revotes(28);
            let (vids, mut dummy) = ids_of(&f);
            dummy[3] = false;
            forged(&f, &vids, &dummy, |_, _| {})
        },
        OOD,
        &[H_CEN, C_CEN],
    );
}

/// An entry by an id in neither list.
#[test]
fn neg_and_kill_voter_not_enrolled() {
    neg_and_kill(
        || {
            let f = revotes(29);
            let (mut vids, dummy) = ids_of(&f);
            vids[5] = [0xAB; 32];
            forged(&f, &vids, &dummy, |_, _| {})
        },
        OOD,
        &[H_CEN, C_CEN],
    );
}

/// The unenrolled id's census message cancelled by `m = 1` on a T_census padding row.
#[test]
fn neg_and_kill_census_padding_row() {
    neg_and_kill(
        || {
            let f = revotes(30);
            let (mut vids, dummy) = ids_of(&f);
            vids[5] = [0xAB; 32];
            let (p, mut a) = forged(&f, &vids, &dummy, |_, _| {});
            let ch = Challenges::derive(&Prover::new(&p, CAPS, &a).t);
            let v = ch
                .inverse(&census_fields(&words(&vids[5]), Val::ZERO))
                .unwrap();
            a.census_fix = Some((0, v));
            (p, a)
        },
        OOD,
        &[C_PAD],
    );
}

/// The unenrolled id's census message cancelled by shifting the sum `C_1` carries.
#[test]
fn neg_and_kill_boundary_sum_shifted() {
    neg_and_kill(
        || {
            let f = revotes(45);
            let (mut vids, dummy) = ids_of(&f);
            vids[5] = [0xAB; 32];
            let (p, mut a) = forged(&f, &vids, &dummy, |_, _| {});
            let ch = Challenges::derive(&Prover::new(&p, CAPS, &a).t);
            let v = ch
                .inverse(&census_fields(&words(&vids[5]), Val::ZERO))
                .unwrap();
            a.acc_shift = Some((1, -v));
            (p, a)
        },
        OOD,
        &[H_COUT],
    );
}

/// Two entries of one voter both selected.
#[test]
fn neg_and_kill_two_selected_per_voter() {
    neg_and_kill(
        || {
            let f = revotes(31);
            let (vids, dummy) = ids_of(&f);
            forged(&f, &vids, &dummy, |b, _| b[2] = true)
        },
        OOD,
        &[S_B],
    );
}

/// The excluded last entry's voter has its earlier entry selected too.
#[test]
fn neg_and_kill_excluded_last_resurrects() {
    neg_and_kill(
        || {
            let f = fixture(32, &[0, 1, 0, 2, 1, 2, 0, 1, 3], 4, 0, &[6]);
            let (vids, dummy) = ids_of(&f);
            forged(&f, &vids, &dummy, |b, _| b[2] = true)
        },
        OOD,
        &[S_B],
    );
}

/// The earlier-seq of a voter's two adjacent sorted rows put last: `seq` decreases.
#[test]
fn neg_and_kill_earlier_seq_selected() {
    neg_and_kill(
        || {
            let f = revotes(33);
            let (vids, dummy) = ids_of(&f);
            let same = |a: usize, b: usize| vids[a] == vids[b] && !dummy[a];
            forged_order(&f, &vids, &dummy, |o| swap_adjacent(o, same), |_, _| {})
        },
        LOOKUP,
        &[S_RANGE],
    );
}

/// Two entries of one voter with the same `seq`: the sorted key repeats, so the hub could pick
/// either as last.
#[test]
fn neg_and_kill_equal_seq_for_one_voter() {
    neg_and_kill(
        || {
            let mut f = revotes(60);
            let (vids, dummy) = ids_of(&f);
            assert_eq!(vids[0], vids[7], "voter 0 cast entries 0 and 7");
            f.w.seqs[7] = f.w.seqs[0];
            forged(&f, &vids, &dummy, |_, _| {})
        },
        LOOKUP,
        &[S_RANGE],
    );
}

/// Two adjacent sorted rows of different voters swapped.
#[test]
fn neg_and_kill_unsorted() {
    neg_and_kill(
        || {
            let f = revotes(34);
            let (vids, dummy) = ids_of(&f);
            let other = |a: usize, b: usize| vids[a] != vids[b];
            forged_order(&f, &vids, &dummy, |o| swap_adjacent(o, other), |_, _| {})
        },
        LOOKUP,
        &[S_RANGE],
    );
}

/// Swaps the first adjacent pair of one chunk whose entries match `pick`.
fn swap_adjacent(order: &mut [usize], pick: impl Fn(usize, usize) -> bool) {
    let r = (0..order.len() - 1)
        .find(|&r| r % CAPS.entries != CAPS.entries - 1 && pick(order[r], order[r + 1]))
        .expect("a pair");
    order.swap(r, r + 1);
}

/// A selected row claims the next row is the same voter (`same = 1` across two voters), which
/// unselects it.
#[test]
fn neg_and_kill_same_voter_claimed() {
    neg_and_kill(
        || {
            let f = revotes(35);
            let (vids, dummy) = ids_of(&f);
            let (p, a) = forged(&f, &vids, &dummy, |_, _| {});
            let r = (0..a.sorted.len() - 1)
                .find(|&r| {
                    let (x, y) = (&a.sorted[r], &a.sorted[r + 1]);
                    r % 8 != 7 && x.bit && x.vid != y.vid && y.seq > x.seq
                })
                .expect("a selected row before a later-offered other voter");
            let k = (0..p.n()).find(|&k| a.seqs[k] == a.sorted[r].seq).unwrap();
            let (p, mut a) = forged(&f, &vids, &dummy, |b, _| b[k] = false);
            a.pos[r] = Some(8);
            (p, a)
        },
        OOD,
        &[S_ORD],
    );
}

/// The same cheat with `same` claimed by an ordering position whose difference is negative.
#[test]
fn neg_and_kill_two_selected_by_a_false_difference() {
    neg_and_kill(
        || {
            let f = revotes(36);
            let (vids, dummy) = ids_of(&f);
            let (_, a) = forged(&f, &vids, &dummy, |_, _| {});
            let r = (0..a.sorted.len() - 1)
                .find(|&r| {
                    r % 8 != 7 && a.sorted[r].vid == a.sorted[r + 1].vid && !a.sorted[r].dummy
                })
                .expect("a revote");
            let k = (0..f.p.n())
                .find(|&k| f.w.seqs[k] == a.sorted[r].seq)
                .unwrap();
            let (p, mut a) = forged(&f, &vids, &dummy, |b, _| b[k] = true);
            a.pos[r] = Some(0);
            (p, a)
        },
        LOOKUP,
        &[S_RANGE],
    );
}

#[test]
fn neg_and_kill_wrong_n_selected() {
    neg_and_kill(
        || {
            let f = revotes(37);
            let mut a = honest(&f);
            a.n_selected += 1;
            (f.p, a)
        },
        OOD,
        &[H_FIN],
    );
}

/// An excluded selected entry counted in `n_selected`.
#[test]
fn neg_and_kill_excluded_counted() {
    neg_and_kill(
        || {
            let f = fixture(38, &[0, 1, 0, 2, 1, 2, 0, 1, 3], 4, 0, &[6]);
            let mut a = honest(&f);
            assert!(a.bit[6]);
            a.n_selected += 1;
            (f.p, a)
        },
        OOD,
        &[H_FIN],
    );
}

// --- the global permutation and the round-1 data ---

/// A sorted row between two other voters claims another `seq`: the order still holds, the tuple
/// is no entry's.
#[test]
fn neg_and_kill_sorted_tuple_modified() {
    neg_and_kill(
        || {
            let f = revotes(39);
            let mut a = honest(&f);
            let r = (1..7)
                .find(|&r| {
                    let s = &a.sorted;
                    s[r - 1].vid != s[r].vid && s[r + 1].vid != s[r].vid
                })
                .expect("a voter with one entry inside chunk 0");
            a.sorted[r].seq += 1_000_000;
            (f.p, a)
        },
        OOD,
        &[H_PERM, S_PERM],
    );
}

/// An entry's committed `seq` differs from its sorted row's: the order and the data hold, the
/// permutation tuples do not match.
#[test]
fn neg_and_kill_entry_seq_differs_from_the_sorted_row() {
    neg_and_kill(
        || {
            let f = revotes(61);
            let mut a = honest(&f);
            a.seqs[4] += 1_000_000;
            (f.p, a)
        },
        OOD,
        &[H_PERM, S_PERM],
    );
}

/// The entry side's `b` differs from the sorted row's.
#[test]
fn neg_and_kill_entry_bit_differs() {
    neg_and_kill(
        || {
            let f = revotes(40);
            let (vids, dummy) = ids_of(&f);
            let (p, mut a) = forged(&f, &vids, &dummy, |b, _| b[1] = true);
            let honest = select(&f.p, &vids, &f.w.seqs).unwrap();
            for row in &mut a.sorted {
                row.bit = honest.b[(0..p.n()).find(|&k| f.w.seqs[k] == row.seq).unwrap()];
            }
            (p, a)
        },
        OOD,
        &[H_PERM, S_PERM],
    );
}

/// A sorted row duplicated in place of another: rejected, by the order or the permutation.
#[test]
fn neg_duplicated_tuple() {
    let f = revotes(41);
    let mut a = honest(&f);
    a.sorted[4] = a.sorted[3];
    assert_rejected(|| run(&f.p, &a, &f.p), "");
}

/// The committed `b` limb of a sorted row differs from the one T_sort uses.
#[test]
fn neg_and_kill_commit_differs_from_data() {
    neg_and_kill(
        || {
            let f = revotes(42);
            let mut a = honest(&f);
            let row = a.sorted[2];
            let limb = u16::from(row.dummy) + 2 * u16::from(!row.bit);
            let at = ENTRY_LIMBS * 8 + SORT_LIMBS * 2 + 18;
            assert_eq!(a.data(0, &ranges(12, 7, CAPS)[0])[at], limb ^ 2);
            a.commit_tweak = Some((0, at, limb));
            (f.p, a)
        },
        LOOKUP,
        &[H_DATA, H_COMMIT, S_DATA, C_DATA],
    );
}

/// A sorted row's `seq` limbs rewritten to the same word, `(0x1_0000, 0)` for `0x1_0000` and
/// `(0x1FFFF, −1)` for `0xFFFF`: order and permutation hold, the committed limbs do not match.
#[test]
fn neg_and_kill_sorted_seq_limbs_not_16_bit() {
    use crate::sort::SEQL;
    let cases: [(usize, usize, u64, Val, Val); 2] = [
        (1, 0, 0x1_0000, Val::from_u32(0x1_0000), Val::ZERO),
        (0, 7, 0xFFFF, Val::from_u32(0x1FFFF), Val::NEG_ONE),
    ];
    for (x, row, seq, lo, hi) in cases {
        neg_and_kill(
            || {
                let f = straddling_limbs();
                let a = honest(&f);
                assert_eq!(u64::from(a.sorted[8 * x + row].seq), seq);
                let a = with_edit(a, x, move |_, t| {
                    *cell(&mut t[1], row, SEQL) = lo;
                    *cell(&mut t[1], row, SEQL + 1) = hi;
                });
                (f.p, a)
            },
            LOOKUP,
            &[H_DATA, H_COMMIT, S_DATA, C_DATA],
        );
    }
}

/// The committed high limb of entry 3's `seq` differs from the one its tuple uses.
#[test]
fn neg_and_kill_committed_seq_differs_from_the_entry() {
    neg_and_kill(
        || {
            let f = revotes(62);
            let mut a = honest(&f);
            let at = ENTRY_LIMBS * 3 + 2;
            assert_eq!(
                a.data(0, &ranges(12, 7, CAPS)[0])[at],
                (a.seqs[3] >> 16) as u16
            );
            a.commit_tweak = Some((0, at, 7));
            (f.p, a)
        },
        LOOKUP,
        &[H_DATA, H_COMMIT, S_DATA, C_DATA],
    );
}

#[test]
fn neg_and_kill_commit_chain_broken() {
    neg_and_kill(
        || {
            let f = revotes(43);
            let mut a = honest(&f);
            a.break_chain = Some(0);
            (f.p, a)
        },
        OOD,
        &[H_CHAIN],
    );
}

/// `C_1` carries another first row for chunk 1, so chunk 0's last row compares against it.
#[test]
fn neg_and_kill_boundary_row_forged() {
    neg_and_kill(
        || {
            let f = straddling();
            let (vids, dummy) = ids_of(&f);
            let (_, a) = forged(&f, &vids, &dummy, |_, _| {});
            let mut fake = a.sorted[8];
            fake.vid[31] ^= 0x80;
            fake.vid[0..4].copy_from_slice(&[0xFF; 4]);
            let k = (0..f.p.n())
                .find(|&k| f.w.seqs[k] == a.sorted[7].seq)
                .unwrap();
            let (p, mut a) = forged(&f, &vids, &dummy, |b, _| b[k] = !dummy[k]);
            a.fake_first = Some((1, fake));
            (p, a)
        },
        LOOKUP,
        &[H_BND, S_BND],
    );
}

// --- inverses, running sums, counts and boundaries: one trace cell edited after the fill ---

/// `a` with `f` editing chunk `at`'s traces (T_hash, T_sort, T_census, T_range, T_keccak).
fn with_edit(
    mut a: Assignment,
    at: usize,
    f: impl Fn(&Statement, &mut [RowMajorMatrix<Val>]) + Send + Sync + 'static,
) -> Assignment {
    a.edit = Some(Arc::new(move |x, st, t| {
        if x == at {
            f(st, t)
        }
    }));
    a
}

fn cell(t: &mut RowMajorMatrix<Val>, r: usize, c: usize) -> &mut Val {
    let w = t.width;
    &mut t.values[r * w + c]
}

fn height(t: &RowMajorMatrix<Val>) -> usize {
    t.values.len() / t.width
}

/// The extension element at columns `c, c + 1` of row `r`.
fn ext(t: &RowMajorMatrix<Val>, r: usize, c: usize) -> Challenge {
    Challenge::from_basis_coefficients_fn(|q| t.values[r * t.width + c + q])
}

/// Adds `v` to the extension element at columns `c, c + 1` of every row in `rows`.
fn add_ext(
    t: &mut RowMajorMatrix<Val>,
    rows: impl IntoIterator<Item = usize>,
    c: usize,
    v: Challenge,
) {
    let [v0, v1] = coords(v);
    for r in rows {
        *cell(t, r, c) += v0;
        *cell(t, r, c + 1) += v1;
    }
}

/// T_hash row of the chunk's entry `v`.
fn entry_row(st: &Statement, v: usize) -> usize {
    (st.hash().rows().iter())
        .position(|r| *r == Some(Row::Handle(v)))
        .expect("an entry row")
}

/// `revotes(seed)` with entry 5 by an unenrolled id, and the inverse `v` of its census message,
/// which no table row receives: the sums close only if something cancels `+v`.
fn unenrolled(seed: u64) -> (SelectionPublic, Assignment, Challenge) {
    let f = revotes(seed);
    let (mut vids, dummy) = ids_of(&f);
    vids[5] = [0xAB; 32];
    let (p, a) = forged(&f, &vids, &dummy, |_, _| {});
    let ch = Challenges::derive(&Prover::new(&p, CAPS, &a).t);
    let v = ch
        .inverse(&census_fields(&words(&vids[5]), Val::ZERO))
        .unwrap();
    (p, a, v)
}

/// Entry 1's perm inverse raised by one and its census inverse lowered by one: the row adds the
/// same to `s`, so only the inverse checks see it.
#[test]
fn neg_and_kill_entry_inverse_forged() {
    neg_and_kill(
        || {
            let f = revotes(46);
            let a = with_edit(honest(&f), 0, |st, t| {
                let r = entry_row(st, 1);
                add_ext(&mut t[0], [r], IPERM, Challenge::ONE);
                add_ext(&mut t[0], [r], ICEN, -Challenge::ONE);
            });
            (f.p, a)
        },
        OOD,
        &[H_PERM_INV, H_CEN_INV],
    );
}

/// An unused dummy's T_census inverse forged: with `m = 0` the sum holds, only `C-CEN` reads it.
#[test]
fn neg_and_kill_table_inverse_forged() {
    neg_and_kill(
        || {
            let f = fixture(47, &[0, 1, 0, 5, 2, 1, 3, 0, 4, 2, 6, 1], 5, 3, &[4]);
            let a = honest(&f);
            let r = a.mult.iter().position(|&m| m == 0).expect("an unused row");
            let a = with_edit(a, 0, move |_, t| {
                add_ext(&mut t[2], [r], crate::census::IP, Challenge::ONE)
            });
            (f.p, a)
        },
        OOD,
        &[C_CEN_INV],
    );
}

/// T_sort's inverse raised by one on row 1 and lowered by one on row 4, the sum between
/// following: the total holds.
#[test]
fn neg_and_kill_sorted_inverse_forged() {
    neg_and_kill(
        || {
            let f = revotes(48);
            let a = with_edit(honest(&f), 0, |_, t| {
                add_ext(&mut t[1], [1], crate::sort::IP, Challenge::ONE);
                add_ext(&mut t[1], [4], crate::sort::IP, -Challenge::ONE);
                add_ext(&mut t[1], 1..4, crate::sort::SUM, -Challenge::ONE);
            });
            (f.p, a)
        },
        OOD,
        &[S_PERM_INV],
    );
}

/// The unenrolled id's message cancelled by a jump of `−v` in the last chunk's T_hash sum.
#[test]
fn neg_and_kill_hash_sum_jump() {
    neg_and_kill(
        || {
            let (p, a, v) = unenrolled(49);
            let a = with_edit(a, 1, move |_, t| {
                let h = height(&t[0]);
                add_ext(&mut t[0], 2..h, SUM, -v);
            });
            (p, a)
        },
        OOD,
        &[H_SUM],
    );
}

/// The same with the jump in T_sort's sum, its total received as such.
#[test]
fn neg_and_kill_sort_sum_jump() {
    neg_and_kill(
        || {
            let (p, a, v) = unenrolled(50);
            let a = with_edit(a, 1, move |_, t| {
                let (h, hs) = (height(&t[0]), height(&t[1]));
                add_ext(&mut t[1], 1..hs, crate::sort::SUM, -v);
                add_ext(&mut t[0], [h - 1], TSORT, -v);
            });
            (p, a)
        },
        OOD,
        &[S_SUM],
    );
}

/// The same with the jump in T_census's sum (no table rows in this chunk).
#[test]
fn neg_and_kill_census_sum_jump() {
    neg_and_kill(
        || {
            let (p, a, v) = unenrolled(51);
            let a = with_edit(a, 1, move |_, t| {
                let (h, hc) = (height(&t[0]), height(&t[2]));
                add_ext(&mut t[2], 1..hc, crate::census::SUM, -v);
                add_ext(&mut t[0], [h - 1], TCEN, -v);
            });
            (p, a)
        },
        OOD,
        &[C_SUM],
    );
}

/// T_hash receives a T_sort total other than the one T_sort sends.
#[test]
fn neg_and_kill_total_mismatch() {
    neg_and_kill(
        || {
            let (p, a, v) = unenrolled(52);
            let a = with_edit(a, 1, move |_, t| {
                let h = height(&t[0]);
                add_ext(&mut t[0], [h - 1], TSORT, -v);
            });
            (p, a)
        },
        LOOKUP,
        &[H_TOT, S_TOT, C_TOT],
    );
}

/// `C_1` carries the running count plus one, and `n_selected` follows.
#[test]
fn neg_and_kill_boundary_count_shifted() {
    neg_and_kill(
        || {
            let f = revotes(53);
            let mut a = honest(&f);
            a.cnt_shift = Some((1, 1));
            a.n_selected += 1;
            (f.p, a)
        },
        OOD,
        &[H_COUT],
    );
}

/// Chunk 1 starts its sum from `C_1`'s minus `v` instead of opening it.
#[test]
fn neg_and_kill_boundary_sum_not_opened() {
    neg_and_kill(
        || {
            let (p, a, v) = unenrolled(54);
            let a = with_edit(a, 1, move |_, t| {
                let h = height(&t[0]);
                add_ext(&mut t[0], 0..h, SUM, -v);
            });
            (p, a)
        },
        OOD,
        &[H_SUM],
    );
}

/// Chunk 1 starts its count from `C_1`'s plus one, and `n_selected` follows.
#[test]
fn neg_and_kill_boundary_count_not_opened() {
    neg_and_kill(
        || {
            let f = revotes(55);
            let mut a = honest(&f);
            a.n_selected += 1;
            let a = with_edit(a, 1, |_, t| {
                for r in 0..height(&t[0]) {
                    *cell(&mut t[0], r, CNT) += Val::ONE;
                }
            });
            (f.p, a)
        },
        OOD,
        &[H_CNT],
    );
}

/// The count skips a selected entry of chunk 1, and `n_selected` follows.
#[test]
fn neg_and_kill_count_skips_an_entry() {
    neg_and_kill(
        || {
            let f = revotes(56);
            let mut a = honest(&f);
            let excl = f.p.excluded_bits();
            let k = (8..12)
                .find(|&k| a.bit[k] && !excl[k])
                .expect("a counted entry");
            a.n_selected -= 1;
            let a = with_edit(a, 1, move |st, t| {
                for r in entry_row(st, k - 8)..height(&t[0]) {
                    *cell(&mut t[0], r, CNT) -= Val::ONE;
                }
            });
            (f.p, a)
        },
        OOD,
        &[H_CNT],
    );
}

/// A selected entry of chunk 0 (committed limb 2) carries `dummy = 2, b = 0` in T_hash: it counts
/// 0 and its flags share 0. Its fractions then differ from the sorted row's, which `H-COUT` would
/// catch at chunk 0's end; with `H-COUT` off, only `H-BOOL` rejects the decomposition.
#[test]
fn neg_and_kill_bits_not_boolean() {
    let make = || {
        let f = revotes(57);
        let a = honest(&f);
        let excl = f.p.excluded_bits();
        let k = (0..8)
            .find(|&k| a.bit[k] && !excl[k])
            .expect("a counted entry");
        let mut p = f.p.clone();
        let mut b = a.bit.clone();
        b[k] = false;
        p.flags = masked_flags(p.nu(), p.theta(), &f.w.flag_keys, &f.w.coef_seed, &b);
        let (vid, seq) = (words(&a.vids[k]), a.seqs[k]);
        let a = with_edit(a, 0, move |st, t| {
            let (ch, r, h) = (&st.chunk.ch, entry_row(st, k), height(&t[0]));
            let two = Val::from_u64(2);
            let ip = ch.inverse(&perm_fields(&vid, seq, two, Val::ZERO)).unwrap();
            let ic = ch.inverse(&census_fields(&vid, two)).unwrap();
            let (old_ip, old_ic) = (ext(&t[0], r, IPERM), ext(&t[0], r, ICEN));
            add_ext(&mut t[0], [r], IPERM, ip - old_ip);
            add_ext(&mut t[0], [r], ICEN, ic - old_ic);
            add_ext(&mut t[0], r..h, SUM, ip + ic - old_ip - old_ic);
            *cell(&mut t[0], r, DUMMY) = two;
            *cell(&mut t[0], r, BIT) = Val::ZERO;
            for rr in r..h {
                *cell(&mut t[0], rr, CNT) -= Val::ONE;
            }
        });
        (p, a)
    };
    with_disabled(&[H_COUT], || neg_and_kill(make, OOD, &[H_BOOL]));
}

/// A capacity output limb of a handle row raised by one: only the keccak bus reads it. T_keccak
/// always sends, so no kill test can show the cheat verifying.
#[test]
fn neg_hash_not_received() {
    let f = revotes(58);
    let a = with_edit(honest(&f), 0, |st, t| {
        *cell(&mut t[0], entry_row(st, 2), OUT + 4 * 20) += Val::ONE;
    });
    assert_rejected(|| run(&f.p, &a, &f.p), LOOKUP);
}
