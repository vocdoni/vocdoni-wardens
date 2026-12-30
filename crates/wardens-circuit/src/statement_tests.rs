//! The lattice statement end to end: honest proofs and what they bind, the native refusals, one
//! cheat per group of STATEMENT.md §R-NTT to §R-W (each `neg_` is rejected with the group on, its
//! `kill_` verifies with the group off), the security report and the hiding suite on the
//! four-table ring. Run in release: a debug prover may panic on a cheat before the verifier runs.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, OnceLock};

use p3_batch_stark::BatchProof;
use p3_field::{PrimeCharacteristicRing, PrimeField64, TwoAdicField};
use p3_matrix::Matrix as _;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use wardens_ballot::layout::{LAYOUT_B6, layout, layout_b7};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::public::LayoutError;
use wardens_ballot::testing::{Fixture, fixture, fixture_with_census};
use wardens_crypto::lattice::{self as lat, BOUND, D, Matrix, R_LEN, RANK, ROWS, T0_LEN};
use wardens_crypto::{Fp, eval_poly};
use wardens_protocol::package::{
    Package, PackageWitness, build_package_with_witness, check_full_share, parse_full_package,
};
use zeroize::Zeroizing;

use crate::blind::{RING_MAIN, RING_PRE, RingValues, unmasked_terminal, with_ring_disabled};
use crate::circuit::{ElectionCircuit, ProveError, Proved, VerifyError, budgets, public_config};
use crate::config::{
    BALLOT_PROFILE, Challenge, Config, LEGACY_BALLOTS, MIN_PROVEN_LDR_BITS, MIN_TABLE_HEIGHT,
    NUM_RANDOM_CODEWORDS, ProverConfig, PublicConfig, Val, config_with_codewords, fri_parameters,
};
use crate::groups::with_disabled;
use crate::ring::{Ntt, b_hat, b0_hat, inverse_rows, lift, stage_cuts, val};
use crate::security::{Mca, bounds, measured_instance_at, proven};
use crate::stark::{self, StarkError};
use crate::tables::ballot::{BAL_RANGE, BAL_UNIQ, BUS_BALLOT, ballot_trace, fill_trace};
use crate::tables::ntt::{NTT_RANGE, NTT_SEND, NTT_STAGE, NttAir, ntt_trace};
use crate::tables::prod::{
    PROD_ACC, PROD_BALLOT, PROD_CARRY, PROD_RECV, PROD_T0, PROD_T1, PROD_W, ProdAir, prod_trace,
};
use crate::tables::range::{RANGE_TABLE, RANGE_WIDTH, RangeAir};
use crate::tables::{Table, fill_ring};
use crate::wire::{LEGACY_PROOF_VERSIONS, MAX_PROOF_BYTES, PROOF_VERSION, WireError, decode_proof};
use crate::witness::WitnessError;

const VOTES: [u64; 8] = [3, 1, 0, 2, 3, 3, 0, 1];
const WEIGHT: u64 = 7;
const OOD: &str = "OodEvaluationMismatch";
const LOOKUP: &str = "Lookup";

/// The benchmark mode of SPEC.md "Measured numbers": 8 quadratic weighted fields, 2 lanes at
/// census 6.
fn mode() -> BallotMode {
    BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 2,
        max_value_sum: 72,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    }
}

/// One circuit per election, built once per test binary.
fn circuit_of(f: &Fixture) -> Arc<ElectionCircuit> {
    static CACHE: OnceLock<Mutex<HashMap<[u8; 32], Arc<ElectionCircuit>>>> = OnceLock::new();
    let mut cache = (CACHE.get_or_init(Default::default).lock()).unwrap_or_else(|p| p.into_inner());
    cache
        .entry(f.policy.wardens.election_id)
        .or_insert_with(|| Arc::new(ElectionCircuit::new(f.policy.clone()).unwrap()))
        .clone()
}

struct Case {
    f: Arc<Fixture>,
    circuit: Arc<ElectionCircuit>,
    pkg: Package,
    w: PackageWitness,
}

fn case(nu: u8, theta: u8) -> Case {
    let f = fixture(nu, theta, mode(), 10, 6, 3);
    let (_, pkg, w) = f.ballot(4, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(4));
    Case {
        circuit: circuit_of(&f),
        f,
        pkg,
        w,
    }
}

fn fp(v: Val) -> Fp {
    Fp::from_canonical(v.as_canonical_u64()).unwrap()
}

/// T_range multiplicities of field values (tests only: cheats hold values `r` cannot).
fn range_of(r: &[Val], zeros: usize) -> RowMajorMatrix<Val> {
    let air = RangeAir;
    let width = RANGE_WIDTH + RING_MAIN;
    let mut t = RowMajorMatrix::new(Val::zero_vec(air.height() * width), width);
    for v in r.iter().copied().chain((0..zeros).map(|_| Val::ZERO)) {
        let row = (-BOUND..=BOUND).position(|x| lift(x as i8) == v);
        if let Some(row) = row {
            t.values[row * width] += Val::ONE;
        }
    }
    t
}

impl Case {
    fn tables(&self) -> &[Table] {
        &self.circuit.cached.statement.tables
    }

    fn ntt(&self) -> &NttAir {
        self.circuit.cached.statement.ntt().unwrap()
    }

    fn prod(&self) -> &ProdAir {
        self.circuit.cached.statement.prod().unwrap()
    }

    fn nu(&self) -> usize {
        usize::from(self.f.policy.wardens.nu)
    }

    fn lanes(&self) -> usize {
        self.prod().lanes
    }

    /// The witness's `r`, lifted, every polynomial in order.
    fn lifted(&self) -> Vec<Val> {
        (self.w.r.iter())
            .flat_map(|r| r.iter().map(|&x| lift(x)))
            .collect()
    }

    /// Unchecked traces (zero ring columns): T_ntt of `r`, T_prod of `hats` (else what T_ntt
    /// sends), the Shamir coefficients `coeffs` and `weight`, T_range of `r`.
    fn traces(
        &self,
        r: &[Val],
        hats: Option<&[Vec<Val>]>,
        coeffs: &[Zeroizing<Vec<Fp>>],
        weight: u64,
    ) -> Vec<RowMajorMatrix<Val>> {
        let Table::Ballot(ballot) = &self.tables()[0] else {
            unreachable!()
        };
        let (ntt, honest) = ntt_trace(self.ntt(), r);
        let prod = prod_trace(self.prod(), hats.unwrap_or(&honest), coeffs, weight);
        let zeros = (self.ntt().height() - r.len() / D) * D;
        vec![
            ballot_trace(ballot, &VOTES, weight).unwrap(),
            ntt,
            prod,
            range_of(r, zeros),
        ]
    }

    fn pvs(&self, pkg: &Package, weight: u64) -> Vec<Vec<Val>> {
        (self.circuit)
            .instance_pvs(&self.circuit.cached.statement, pkg, weight)
            .unwrap()
    }

    /// The package whose `t0` and `t1` are what T_prod computes from `hats`, with the shares of
    /// `coeffs`.
    fn package_of(&self, hats: &[Vec<Val>], coeffs: &[Zeroizing<Vec<Fp>>]) -> Package {
        let (prod, m) = (self.prod(), self.prod().matrix());
        let mut pkg = self.pkg.clone();
        for (i, c) in pkg.commitments.iter_mut().enumerate() {
            let hat = |j: usize, e: usize| hats[i * RANK + j][e];
            for k in 0..ROWS {
                for e in 0..D {
                    let v: Val = (0..RANK).map(|j| b0_hat(m, k, j, e) * hat(j, e)).sum();
                    c.t0[k * D + e] = fp(v);
                }
            }
            for (l, t1) in c.t1.iter_mut().enumerate() {
                let share = eval_poly(&coeffs[l], Fp::from(i as u8 + 1));
                let ip: Val = (0..RANK)
                    .flat_map(|j| (0..D).map(move |e| (j, e)))
                    .map(|(j, e)| prod.wb(l, j, e) * hat(j, e))
                    .sum();
                *t1 = share + fp(ip);
            }
        }
        pkg
    }
}

/// Setup under the current switches, prove and verify, as a fresh verifier does.
fn run(c: &Case, traces: &[RowMajorMatrix<Val>], pvs: &[Vec<Val>]) -> Result<(), StarkError> {
    let st = &c.circuit.cached.statement;
    let mut traces = traces.to_vec();
    fill_ring(
        &st.tables,
        &mut traces,
        &RingValues::from_os(st.tables.len())?,
    );
    let setup = || {
        let b = budgets(&st.tables);
        stark::setup_with_budgets(&PublicConfig::new(), &st.tables, &st.heights, &b)
    };
    let pd = setup()?;
    let proof = stark::prove(&ProverConfig::from_os()?, &pd, &st.tables, &traces, pvs)?;
    let vd = setup()?;
    stark::verify(
        &PublicConfig::new(),
        &vd.common,
        &st.tables,
        &st.heights,
        &proof,
        pvs,
    )
}

/// Release: the verifier rejects with `want` in its error. Debug: the prover may panic first.
fn assert_rejected(c: &Case, (traces, pvs): &Cheat, want: &str) {
    match catch_unwind(AssertUnwindSafe(|| run(c, traces, pvs))) {
        Err(_) if cfg!(debug_assertions) => {}
        Err(_) => panic!("prover panicked in a release build"),
        Ok(Err(StarkError::Verify(e))) => assert!(e.contains(want), "rejected for {e}"),
        Ok(other) => panic!("cheat not rejected: {other:?}"),
    }
}

/// The cheat verifies with `groups` off: they are what rejects it.
fn assert_killed_by(groups: &[&'static str], c: &Case, (traces, pvs): &Cheat) {
    with_disabled(groups, || run(c, traces, pvs)).unwrap();
}

/// Traces and public values of one cheat.
type Cheat = (Vec<RowMajorMatrix<Val>>, Vec<Vec<Val>>);

fn honest(c: &Case) -> Cheat {
    let traces = c.traces(&c.lifted(), None, &c.w.coeffs, WEIGHT);
    (traces, c.pvs(&c.pkg, WEIGHT))
}

// --- honest proofs, binding and native refusals ---

#[test]
fn honest_proof_verifies_and_binds_the_package() {
    for (nu, theta) in [(3, 2), (5, 3)] {
        let c = case(nu, theta);
        let cfg = ProverConfig::from_os().unwrap();
        let bytes = c.circuit.prove(&cfg, &c.pkg, &c.w, WEIGHT).unwrap();
        assert_eq!(bytes[0], PROOF_VERSION);
        c.circuit.verify(&c.pkg, WEIGHT, &bytes).unwrap();
        eprintln!("nu={nu} theta={theta}: proof {} bytes", bytes.len());
        type Edit = fn(&mut Package);
        let edits: [(&str, Edit); 5] = [
            ("t0", |p| p.commitments[1].t0[300] += Fp::ONE),
            ("t1", |p| p.commitments[0].t1[1] += Fp::ONE),
            ("nonce", |p| p.nonce[0] ^= 1),
            ("voter_id", |p| p.voter_id[31] ^= 1),
            ("ciphertext digest", |p| p.cds.swap(0, 1)),
        ];
        for (what, edit) in edits {
            let mut other = c.pkg.clone();
            edit(&mut other);
            let res = c.circuit.verify(&other, WEIGHT, &bytes);
            assert!(matches!(res, Err(VerifyError::Stark(_))), "{what}: {res:?}");
        }
        for w in [WEIGHT - 1, WEIGHT + 1] {
            assert!(c.circuit.verify(&c.pkg, w, &bytes).is_err(), "weight {w}");
        }
    }
}

/// The proof binds the whole public package, each `cd_i = H("kem-ct", ct_i)` included: two
/// slots' digests swapped, or one digest of another package, fail it.
#[test]
fn swapped_ciphertext_fails_the_proof() {
    let c = case(3, 2);
    let cfg = ProverConfig::from_os().unwrap();
    let bytes = c.circuit.prove(&cfg, &c.pkg, &c.w, WEIGHT).unwrap();
    c.circuit.verify(&c.pkg, WEIGHT, &bytes).unwrap();
    let mut swapped = c.pkg.clone();
    swapped.cds.swap(0, 1);
    assert!(matches!(
        c.circuit.verify(&swapped, WEIGHT, &bytes),
        Err(VerifyError::Stark(_))
    ));
    let (_, other, _) =
        c.f.ballot(2, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(99));
    let mut foreign = c.pkg.clone();
    foreign.cds[2] = other.cds[2];
    assert_ne!(foreign.cds[2], c.pkg.cds[2]);
    assert!(matches!(
        c.circuit.verify(&foreign, WEIGHT, &bytes),
        Err(VerifyError::Stark(_))
    ));
}

/// Every warden's own check (`check_share`: decapsulate, derive the seed, expand `r`) opens the
/// commitment the proof checks, to the share on the proven polynomial and the witness's `r`.
#[test]
fn wardens_open_the_proven_commitment() {
    let c = case(5, 3);
    let cfg = ProverConfig::from_os().unwrap();
    let bytes = c.circuit.prove(&cfg, &c.pkg, &c.w, WEIGHT).unwrap();
    c.circuit.verify(&c.pkg, WEIGHT, &bytes).unwrap();
    let params = &c.f.policy.wardens;
    // The case's ballot again (same voter and seed), in the full form a warden's ct_i comes from.
    let (full, _, _) = c.f.ballot(4, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(4));
    let full = parse_full_package(params, &full).unwrap();
    assert_eq!(full.package, c.pkg);
    for i in 1..=params.nu {
        let open = check_full_share(params, &c.f.matrix, i, &c.f.decaps_key(i), &full).unwrap();
        for (l, f) in c.w.coeffs.iter().enumerate() {
            assert_eq!(open.s[l], eval_poly(f, Fp::from(i)), "warden {i} lane {l}");
        }
        assert_eq!(*open.r, *c.w.r[usize::from(i) - 1], "warden {i}");
    }
}

/// The prover refuses natively an `r` that does not open the package: one of another seed, or
/// one coefficient moved.
#[test]
fn prover_refuses_a_witness_that_does_not_open() {
    let c = case(3, 2);
    let cfg = ProverConfig::from_os().unwrap();
    let mut seeds = c.w.seeds.clone();
    seeds[1][0] ^= 1;
    let mut r = c.w.r.clone();
    r[1] = lat::expand_r(&seeds[1]);
    let other_seed = PackageWitness {
        nonce: c.w.nonce,
        coeffs: c.w.coeffs.clone(),
        seeds,
        r,
    };
    let mut r = c.w.r.clone();
    r[2][7] = if r[2][7] < 0 {
        r[2][7] + 1
    } else {
        r[2][7] - 1
    };
    let moved = PackageWitness {
        nonce: c.w.nonce,
        coeffs: c.w.coeffs.clone(),
        seeds: c.w.seeds.clone(),
        r,
    };
    for w in [other_seed, moved] {
        let res = c.circuit.prove(&cfg, &c.pkg, &w, WEIGHT);
        assert!(
            matches!(res, Err(ProveError::Witness(WitnessError::Package))),
            "{res:?}"
        );
    }
}

/// Another election has another matrix and params digest: its verifier refuses the package
/// natively, the package relabelled to it in the STARK, and its prover refuses a package
/// committed with this election's matrix.
#[test]
fn proof_for_another_election_is_refused() {
    let a = case(3, 2);
    let fb = fixture(3, 2, mode(), 10, 6, 4);
    let b = circuit_of(&fb);
    assert_ne!(*fb.matrix, *a.f.matrix);
    let cfg = ProverConfig::from_os().unwrap();
    let bytes = a.circuit.prove(&cfg, &a.pkg, &a.w, WEIGHT).unwrap();
    let res = b.verify(&a.pkg, WEIGHT, &bytes);
    assert!(
        matches!(res, Err(VerifyError::Layout(LayoutError::WrongElection))),
        "{res:?}"
    );
    let mut relabelled = a.pkg.clone();
    relabelled.election_id = fb.policy.wardens.election_id;
    let res = b.verify(&relabelled, WEIGHT, &bytes);
    assert!(matches!(res, Err(VerifyError::Stark(_))), "{res:?}");
    let lanes = (fb.policy.packing())
        .pack(&fb.policy.mode, &VOTES, WEIGHT)
        .unwrap();
    let mut rng = StdRng::seed_from_u64(5);
    let vid = fb.voter_id(1);
    let (bytes, w) = build_package_with_witness(
        &fb.keys,
        &a.f.matrix,
        &vid,
        WEIGHT,
        fb.keys.params.start,
        &lanes,
        &mut rng,
    )
    .unwrap();
    let pkg = wardens_protocol::package::parse_full_package(&fb.policy.wardens, &bytes)
        .unwrap()
        .package;
    let res = b.prove(&cfg, &pkg, &w, WEIGHT);
    assert!(
        matches!(res, Err(ProveError::Witness(WitnessError::Package))),
        "{res:?}"
    );
}

/// The prover's salts and random codewords are hedged with the witness: one deterministic
/// config gives the same random-polynomial commitment for one ballot twice and another for a
/// second ballot, which an unhedged config would share.
#[test]
fn prover_randomness_is_hedged_with_the_witness() {
    let c = case(3, 2);
    let random = |pkg: &Package, w: &PackageWitness| {
        let bytes = (c.circuit)
            .prove(&ProverConfig::seeded(3), pkg, w, WEIGHT)
            .unwrap();
        c.circuit.verify(pkg, WEIGHT, &bytes).unwrap();
        postcard::to_allocvec(&decode_proof(&bytes).unwrap().commitments.random).unwrap()
    };
    let first = random(&c.pkg, &c.w);
    assert_eq!(first, random(&c.pkg, &c.w));
    let (_, other, ow) = c.f.ballot(4, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(5));
    assert_ne!(first, random(&other, &ow));
}

/// A package with a ciphertext or a commitment too few or too many, or a `t0` or `t1` one short
/// or long, is a layout error at the verifier and an error at the prover, never a panic.
#[test]
fn package_shape_mutations_are_layout_errors() {
    let c = case(3, 2);
    let cfg = ProverConfig::from_os().unwrap();
    let bytes = c.circuit.prove(&cfg, &c.pkg, &c.w, WEIGHT).unwrap();
    type Edit = fn(&mut Package);
    let (cts, com) = (LayoutError::CtCount, LayoutError::Commitments);
    let edits: [(&str, Edit, LayoutError); 8] = [
        ("cds short", |p| p.cds.truncate(2), cts),
        ("cds long", |p| p.cds.push(p.cds[0]), cts),
        ("commitments short", |p| p.commitments.truncate(2), com),
        (
            "commitments long",
            |p| p.commitments.push(p.commitments[0].clone()),
            com,
        ),
        (
            "t0 short",
            |p| p.commitments[1].t0.truncate(T0_LEN - 1),
            com,
        ),
        ("t0 long", |p| p.commitments[1].t0.push(Fp::ONE), com),
        ("t1 short", |p| p.commitments[2].t1.truncate(1), com),
        ("t1 long", |p| p.commitments[0].t1.push(Fp::ONE), com),
    ];
    for (what, edit, want) in edits {
        let mut pkg = c.pkg.clone();
        edit(&mut pkg);
        let res = catch_unwind(AssertUnwindSafe(|| c.circuit.verify(&pkg, WEIGHT, &bytes)));
        assert!(
            matches!(res, Ok(Err(VerifyError::Layout(e))) if e == want),
            "{what}: {res:?}"
        );
        let res = catch_unwind(AssertUnwindSafe(|| {
            c.circuit.prove(&cfg, &pkg, &c.w, WEIGHT)
        }));
        assert!(matches!(res, Ok(Err(_))), "{what}: prove {res:?}");
    }
}

/// A census weight other than the package header's is refused before decoding, even when the
/// lanes were packed with it (STATEMENT.md §R-W).
#[test]
fn weight_other_than_the_package_header_is_refused() {
    let c = case(3, 2);
    let cfg = ProverConfig::from_os().unwrap();
    let bytes = c.circuit.prove(&cfg, &c.pkg, &c.w, WEIGHT).unwrap();
    let mut relabelled = c.pkg.clone();
    relabelled.weight = WEIGHT - 1;
    let res = c.circuit.verify(&relabelled, WEIGHT, &bytes);
    assert!(
        matches!(res, Err(VerifyError::Layout(LayoutError::PackageWeight))),
        "{res:?}"
    );
    let res = c.circuit.prove(&cfg, &relabelled, &c.w, WEIGHT);
    assert!(
        matches!(res, Err(ProveError::Layout(LayoutError::PackageWeight))),
        "{res:?}"
    );
}

/// Proof bytes of the earlier ballot statements, and of the legacy profile for an election of
/// the current suite, are refused by their version byte.
#[test]
fn old_proof_versions_are_refused() {
    let c = case(3, 2);
    let cfg = ProverConfig::from_os().unwrap();
    let bytes = c.circuit.prove(&cfg, &c.pkg, &c.w, WEIGHT).unwrap();
    for v in [0x16, 0xA5, 0xB4].into_iter().chain(LEGACY_PROOF_VERSIONS) {
        let mut old = bytes.clone();
        old[0] = v;
        assert!(matches!(decode_proof(&old), Err(WireError::Version(x)) if x == v));
        let res = c.circuit.verify(&c.pkg, WEIGHT, &old);
        assert!(
            matches!(res, Err(VerifyError::Wire(WireError::Version(x))) if x == v),
            "{v:#x}: {res:?}"
        );
    }
}

/// At a field or lane maximum, with a census of `census` (which fixes the packing): the honest
/// ballot proves and verifies (not under another weight), and `cheat`, packed and shared
/// honestly, is refused natively and, proved anyway, rejected by `group` alone.
fn limit_case(
    mode: BallotMode,
    (max_weight, weight, lanes, census): (u64, u64, u8, u32),
    honest: &[u64],
    cheat: &[u64],
    group: &'static str,
) {
    let seed = u64::from(mode.num_fields);
    let f = fixture_with_census(5, 3, mode, max_weight, 4, census, seed);
    assert_eq!(f.policy.packing().lanes, lanes);
    let circuit = circuit_of(&f);
    let cfg = ProverConfig::from_os().unwrap();
    let (_, pkg, w) = f.ballot(1, honest, weight, &mut StdRng::seed_from_u64(24));
    let bytes = circuit.prove(&cfg, &pkg, &w, weight).unwrap();
    circuit.verify(&pkg, weight, &bytes).unwrap();
    assert!(circuit.verify(&pkg, weight + 1, &bytes).is_err());

    let (_, pkg, w) = f.ballot(1, cheat, weight, &mut StdRng::seed_from_u64(25));
    let res = circuit.prove(&cfg, &pkg, &w, weight);
    assert!(
        matches!(res, Err(ProveError::Witness(WitnessError::Ballot(_)))),
        "{res:?}"
    );
    let c = Case { f, circuit, pkg, w };
    let Table::Ballot(ballot) = &c.tables()[0] else {
        unreachable!()
    };
    let r = c.lifted();
    let (ntt, hats) = ntt_trace(c.ntt(), &r);
    let zeros = (c.ntt().height() - r.len() / D) * D;
    let traces = vec![
        fill_trace(ballot, cheat, weight),
        ntt,
        prod_trace(c.prod(), &hats, &c.w.coeffs, weight),
        range_of(&r, zeros),
    ];
    let cheat = (traces, c.pvs(&c.pkg, weight));
    assert_rejected(&c, &cheat, OOD);
    assert_killed_by(&[group], &c, &cheat);
}

/// `MAX_LANES`: 24 unique cubic weighted fields, one lane per field (`B = 40` at census 4); a
/// duplicate value is rejected by `BAL-UNIQ`.
#[test]
fn twenty_four_lanes_prove_and_a_duplicate_is_rejected() {
    let mode = BallotMode {
        num_fields: 24,
        min_value: 0,
        max_value: 255,
        unique_values: true,
        cost_exponent: 3,
        max_value_sum: 24 * 255u64.pow(3),
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    };
    let honest: Vec<u64> = (0..24).map(|j| 255 - 11 * j).collect();
    let mut dup = honest.clone();
    dup[23] = dup[0];
    let weight = (1 << 30) - 3;
    limit_case(mode, (1 << 30, weight, 24, 4), &honest, &dup, BAL_UNIQ);
}

/// `MAX_UNIQUE_FIELDS`: 32 unique weighted fields in 16 lanes (`B = 30` at census 4); a
/// duplicate value is rejected by `BAL-UNIQ`.
#[test]
fn thirty_two_unique_fields_prove_and_a_duplicate_is_rejected() {
    let mode = BallotMode {
        num_fields: 32,
        min_value: 0,
        max_value: 255,
        unique_values: true,
        cost_exponent: 1,
        max_value_sum: 32 * 255,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    };
    let honest: Vec<u64> = (0..32).map(|j| 255 - 7 * j).collect();
    let mut dup = honest.clone();
    dup[31] = dup[0];
    limit_case(mode, (1 << 20, 1000, 16, 4), &honest, &dup, BAL_UNIQ);
}

/// 64 approval fields, `MAX_NUM_FIELDS`.
fn approval_64() -> BallotMode {
    BallotMode {
        num_fields: 64,
        min_value: 0,
        max_value: 1,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 64,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    }
}

/// `MAX_NUM_FIELDS` in 4 lanes (`B = 3` at census 4); a value above `max_value` in the last
/// field is rejected by `BAL-RANGE`.
#[test]
fn sixty_four_fields_prove_and_a_value_above_the_maximum_is_rejected() {
    let honest: Vec<u64> = (0..64).map(|j| j % 2).collect();
    let mut above = honest.clone();
    above[63] = 2;
    limit_case(approval_64(), (1, 1, 4, 4), &honest, &above, BAL_RANGE);
}

/// `MAX_NUM_FIELDS` at a census of 10^6: 22 lanes (`B = 20`, three fields a lane), the shape
/// of SPEC.md "Parameters and limits"; a value above `max_value` in the first field is rejected.
#[test]
fn sixty_four_fields_in_twenty_two_lanes_prove_and_a_value_above_the_maximum_is_rejected() {
    let honest: Vec<u64> = (0..64).map(|j| (j + 1) % 2).collect();
    let mut above = honest.clone();
    above[0] = 2;
    limit_case(
        approval_64(),
        (1, 1, 22, 1_000_000),
        &honest,
        &above,
        BAL_RANGE,
    );
}

// --- the staged NTT and the lane functional ---

/// The circuit's NTT is the wardens' (`lattice::ntt`, roots `ZETAS`), and its root is Plonky3's
/// `two_adic_generator(9)`.
#[test]
fn ntt_is_wardens_crypto() {
    let psi = Val::two_adic_generator(9);
    assert_eq!(val(lat::PSI), psi);
    for (k, z) in lat::ZETAS.iter().enumerate() {
        let e = (k as u8).reverse_bits();
        assert_eq!(val(*z), psi.exp_u64(u64::from(e)), "zeta {k}");
    }
    let mut rng = StdRng::seed_from_u64(1);
    for stages in [1, 2, 3] {
        let mut a: lat::Poly = [Fp::ZERO; D];
        for x in a.iter_mut() {
            *x = Fp::from_u64_reduced(rng.random());
        }
        let mut ours: Vec<Val> = a.iter().copied().map(val).collect();
        Ntt::new(stages).forward(&mut ours);
        lat::ntt(&mut a);
        assert_eq!(ours, a.map(val), "stages {stages}");
    }
}

/// The stage maps compose to the transform, and `forward_stages` gives each stage's output.
#[test]
fn stage_maps_compose_to_the_ntt() {
    let mut rng = StdRng::seed_from_u64(3);
    let a: Vec<Val> = (0..D)
        .map(|_| Val::from_u64(rng.random::<u64>() >> 1))
        .collect();
    for stages in [1, 2, 3, 8] {
        let ntt = Ntt::new(stages);
        let snaps = ntt.forward_stages(&a);
        let mut full = a.clone();
        ntt.forward(&mut full);
        assert_eq!(snaps.last(), Some(&full));
        let mut cur = a.clone();
        for (map, snap) in ntt.stage_maps().iter().zip(&snaps) {
            cur = (map.iter())
                .map(|t| t.iter().map(|&(y, c)| cur[y as usize] * c).sum())
                .collect();
            assert_eq!(&cur, snap, "stages {stages}");
        }
    }
    assert_eq!(stage_cuts(8, LAYOUT_B6.stages), [(0, 4), (4, 8)]);
}

/// The last stage stays inside aligned blocks of `2^last_layers` positions, and every layout's
/// chunk width divides the block: each chunk T_ntt sends reads only its block's first-stage
/// outputs.
#[test]
fn last_stage_is_block_local() {
    for l in [LAYOUT_B6, layout_b7(3), layout_b7(4)] {
        let ntt = Ntt::new(l.stages);
        let block = 1 << ntt.last_layers();
        assert_eq!(block % l.chunk(), 0, "{l:?}");
        let maps = ntt.stage_maps();
        for (x, terms) in maps.last().unwrap().iter().enumerate() {
            assert_eq!(terms.len(), block);
            assert!(terms.iter().all(|&(y, _)| y as usize / block == x / block));
        }
    }
}

/// The NTT-domain functionals T_prod checks are the wardens' commitment: `Σ Â·r̂` is `t0` and
/// `Σ_{j,e} Vinv[l][e]·b̂_j[e]·r̂_j[e]` is `t1_l − s_l`.
#[test]
fn lane_functional_matches_the_commitment() {
    let f = fixture(3, 2, mode(), 10, 6, 3);
    let (m, lanes) = (&*f.matrix, 6);
    let r = lat::expand_r(&[9; 32]);
    let c = lat::commit(m, &[Fp::ZERO; 6], &r).unwrap();
    let l = layout(&f.policy).unwrap();
    let ntt = Ntt::new(l.stages);
    let hats: Vec<Vec<Val>> = (r.as_chunks::<D>().0.iter())
        .map(|rj| {
            let mut h: Vec<Val> = rj.iter().map(|&x| lift(x)).collect();
            ntt.forward(&mut h);
            h
        })
        .collect();
    let vinv = inverse_rows(lanes);
    let prod = ProdAir::new(3, 2, lanes, f.matrix.clone(), l);
    for (l, row) in vinv.iter().enumerate() {
        let mut sum = Val::ZERO;
        for (j, h) in hats.iter().enumerate() {
            for e in 0..D {
                let wb = row[e] * b_hat(m, j, e);
                assert_eq!(wb, prod.wb(l, j, e));
                sum += wb * h[e];
            }
        }
        assert_eq!(sum, val(c.t1[l]), "lane {l}");
    }
    for k in 0..ROWS {
        for (e, t0) in c.t0[k * D..][..D].iter().enumerate() {
            let v: Val = (hats.iter().enumerate())
                .map(|(j, h)| b0_hat(m, k, j, e) * h[e])
                .sum();
            assert_eq!(v, val(*t0), "row {k} slot {e}");
        }
    }
}

/// Padding rows hold no part of the statement: a T_ntt padding row with another in-range
/// polynomial still verifies (it sends nothing to T_prod), while a T_prod padding row with a
/// nonzero `r̂` value is rejected, as every product there must be zero.
#[test]
fn padding_rows_are_inert() {
    let c = case(3, 2);
    let (traces, pvs) = honest(&c);
    let (used, ntt_w) = (c.ntt().used(), traces[1].width);
    assert!(
        traces[1].values[used * ntt_w..]
            .iter()
            .all(|v| *v == Val::ZERO)
    );
    // T_prod's padding rows carry the coefficients and the weight (`PROD-CARRY`), nothing else.
    let (prod_w, prod_used, a) = (traces[2].width, c.prod().used(), c.prod().layout().a);
    for row in traces[2].values.chunks_exact(prod_w).skip(prod_used) {
        assert!(row[..a].iter().all(|v| *v == Val::ZERO));
    }
    run(&c, &traces, &pvs).unwrap();

    let mut r = c.lifted();
    r.extend((0..D).map(|x| lift(i8::try_from(x as i32 % 255 - 127).unwrap())));
    let (ntt, _) = ntt_trace(c.ntt(), &r);
    let mut padded = traces.clone();
    padded[1] = ntt;
    padded[3] = range_of(&r, (c.ntt().height() - used - 1) * D);
    run(&c, &padded, &pvs).unwrap();

    let mut bad = traces;
    bad[2].values[prod_used * prod_w + 3] = Val::ONE;
    assert_rejected(&c, &(bad, pvs), OOD);
}

/// The LogUp multiplicity bound `Σ weight·height < p` holds at the ν = 16 heights and fails
/// with the heights scaled past `p`.
#[test]
fn multiplicity_height_bound_holds() {
    let c = case(16, 9);
    let (st, pd) = (&c.circuit.cached.statement, &c.circuit.cached.pd);
    assert_eq!(st.heights, [128, 512, 512, 256]);
    p3_lookup::check_multiplicity_height_bound(&pd.common.lookups, &st.heights).unwrap();
    let scaled: Vec<usize> = st.heights.iter().map(|h| h << 50).collect();
    assert!(p3_lookup::check_multiplicity_height_bound(&pd.common.lookups, &scaled).is_err());
}

// --- security report ---

/// The bits of one policy's statement from its actual AIRs, heights, packed lookups, message
/// widths and the deployed FRI and grinding parameters; asserts the floors and the rate.
fn report(p: &StarkElectionParams, label: &str) -> usize {
    let matrix = Arc::new(Matrix::for_election(&p.wardens.election_id).unwrap());
    let s = ElectionCircuit::setup(p, matrix).unwrap();
    let (tables, heights) = (&s.statement.tables, &s.statement.heights);
    let fri = fri_parameters(());
    let lb = BALLOT_PROFILE.log_blowup;
    let i = measured_instance_at(tables, heights, &s.pd.common.lookups, lb);
    let (conj, ldr, conj_by, ldr_by, logup) =
        bounds(&fri.security_regime(), &fri.grinding_sites(), &i);
    eprintln!(
        "{label}: heights {heights:?}; conj {conj:.2} (binding {conj_by}), proven ldr {ldr:.2} \
         (binding {ldr_by}), logup {logup:.2}; degree {}, {} quotient chunks, {} constraints, \
         {} interactions of width <= {}, {} batched; individual-proof classical soundness \
         estimates, not joint extraction, election-wide or quantum bounds",
        i.air.max_constraint_degree,
        i.air.num_quotient_chunks,
        i.air.num_constraints,
        i.logup.num_interactions,
        i.logup.max_message_width,
        i.shape.num_batched_functions,
    );
    assert!(
        conj.is_finite() && conj >= 100.0,
        "{label}: conjectured {conj}"
    );
    assert!(ldr >= MIN_PROVEN_LDR_BITS, "{label}: proven {ldr}");
    for mca in [Mca::Bchks25, Mca::Bchks25Literal] {
        let older = proven(&fri.security_regime(), &fri.grinding_sites(), &i, mca);
        eprintln!("{label}: proven under {mca:?} {:.2}", older.weakest);
        assert!(
            older.weakest >= MIN_PROVEN_LDR_BITS,
            "{label}: proven under {mca:?} {}",
            older.weakest
        );
    }
    assert!(
        i.air.num_quotient_chunks <= 1 << lb,
        "{label}: {} chunks",
        i.air.num_quotient_chunks
    );
    i.air.num_quotient_chunks
}

/// The reference shapes 5/3 and 16/9, and the maxima: θ = ν = 16 with six lanes (widest
/// T_prod) and with n = 8, unique, cubic (widest T_ballot). Every term grows with ν, θ, L and n,
/// so these dominate the supported shapes (`config` enumerates the height transitions).
#[test]
fn security_report_meets_thresholds() {
    for (nu, theta) in [(5u8, 3u8), (16, 9)] {
        let c = case(nu, theta);
        let chunks = report(
            &c.f.policy,
            &format!("{} nu={nu} theta={theta} L=2", BALLOT_PROFILE.name),
        );
        let proof = c
            .circuit
            .prove(&ProverConfig::from_os().unwrap(), &c.pkg, &c.w, WEIGHT);
        let proof = decode_proof(&proof.unwrap()).unwrap();
        // One opened row per table: each chunk's values and random values but the last's.
        let per_chunk = 2 + NUM_RANDOM_CODEWORDS;
        let committed = (proof.opened_values.instances.iter())
            .map(|i| match i.base_opened_values.quotient_chunks.as_slice() {
                [row] => (row.len() + NUM_RANDOM_CODEWORDS) / per_chunk,
                _ => 0,
            })
            .max();
        assert_eq!(committed, Some(chunks), "nu {nu}");
    }
    for (n, max_weight, lanes, unique) in [(6u8, 1u64 << 30, 6u8, false), (8, 1 << 20, 4, true)] {
        let m = BallotMode {
            num_fields: n,
            min_value: 0,
            max_value: 15,
            unique_values: unique,
            cost_exponent: 3,
            max_value_sum: 1 << 30,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        };
        let f = fixture(16, 16, m, max_weight, 4, 1);
        assert_eq!(f.policy.packing().lanes, lanes);
        report(
            &f.policy,
            &format!("{} nu=16 theta=16 n={n} L={lanes}", BALLOT_PROFILE.name),
        );
    }
}

// --- hiding suite (STATEMENT.md §BLIND, §Zero knowledge) ---

fn terminals(p: &BatchProof<Config>) -> Vec<Option<Challenge>> {
    p.lookup_terminals.iter().map(|t| t.map(|t| t.0)).collect()
}

/// Ballot, Ntt, Prod, Range in ring order, each with the ring's columns, at least the hiding
/// height, two random codewords; with the ring on no table publishes the terminal an observer
/// recomputes from the witness, with it off every table does.
#[test]
fn ring_has_all_four_tables() {
    let c = case(3, 2);
    let tables = c.tables();
    assert!(matches!(
        tables,
        [
            Table::Ballot(_),
            Table::Ntt(_),
            Table::Prod(_),
            Table::Range(_)
        ]
    ));
    // Two opening points per table (`ζ`, `ζg`: lookups always open both).
    let budget = 2 * (BALLOT_PROFILE.num_queries + 2 * 2);
    assert_eq!(budget, 66);
    for (t, &h) in tables.iter().zip(&c.circuit.cached.statement.heights) {
        assert!(h >= MIN_TABLE_HEIGHT && h >= budget, "{h}");
        use p3_air::BaseAir;
        assert_eq!(BaseAir::<Val>::width(t), t.inner_width() + RING_MAIN);
        assert_eq!(
            BaseAir::<Val>::preprocessed_width(t),
            t.inner_preprocessed_width() + RING_PRE
        );
    }
    assert_eq!(NUM_RANDOM_CODEWORDS, 2);
    // The masked combined codeword has `2 * tallest` unknowns; FRI reveals the final
    // polynomial and `arity - 1` siblings per query and round, for every ballot profile.
    let tallest = *c.circuit.cached.statement.heights.iter().max().unwrap();
    for p in [BALLOT_PROFILE, LEGACY_BALLOTS[0].fri, LEGACY_BALLOTS[1].fri] {
        let bits = (2 * tallest).ilog2() as usize - p.log_final_poly_len;
        let per_query = (bits / p.max_log_arity) * ((1 << p.max_log_arity) - 1)
            + (1 << (bits % p.max_log_arity))
            - 1;
        let revealed = (1 << p.log_final_poly_len) + p.num_queries * per_query;
        assert!(
            revealed <= 2 * tallest,
            "{}: {revealed} > {}",
            p.name,
            2 * tallest
        );
    }
    let check = |circuit: &ElectionCircuit, masked: bool| {
        let cfg = ProverConfig::from_os().unwrap();
        let Proved { proof, traces } = circuit.prove_parts(&cfg, &c.pkg, &c.w, WEIGHT).unwrap();
        let s = &circuit.cached;
        let pvs = circuit.instance_pvs(&s.statement, &c.pkg, WEIGHT).unwrap();
        let tables = &s.statement.tables;
        for i in 0..tables.len() {
            let public = public_config(circuit.params()).unwrap();
            let unmasked =
                unmasked_terminal(&public, tables, i, &traces.0, &pvs, &proof, &s.pd.common);
            assert!(unmasked.is_some(), "table {i} has no data bus");
            let published = terminals(&proof)[i];
            if masked {
                assert_ne!(unmasked, published, "table {i}");
            } else {
                assert_eq!(unmasked, published, "table {i}");
            }
        }
        circuit.verify_pvs(&pvs, &proof).unwrap();
    };
    check(&c.circuit, true);
    with_ring_disabled(|| check(&ElectionCircuit::new(c.f.policy.clone()).unwrap(), false));
    // One random codeword (below the extension degree) is refused on the real statement.
    let s = &c.circuit.cached;
    let (mut traces, pvs) = honest(&c);
    fill_ring(
        &s.statement.tables,
        &mut traces,
        &RingValues::from_os(4).unwrap(),
    );
    let res = stark::prove(&config_with_codewords(1), &s.pd, tables, &traces, &pvs);
    assert!(matches!(res, Err(StarkError::Prove(ref e)) if e.contains("RandomCodewords")));
}

/// Two proofs of one ballot differ in bytes and in every table's terminal.
#[test]
fn repeated_proofs_of_one_ballot_differ() {
    let c = case(3, 2);
    let cfg = ProverConfig::from_os().unwrap();
    let [a, b] = [0, 1].map(|_| c.circuit.prove_parts(&cfg, &c.pkg, &c.w, WEIGHT).unwrap());
    let (ta, tb) = (terminals(&a.proof), terminals(&b.proof));
    assert_eq!(ta.len(), 4);
    for (i, (x, y)) in ta.iter().zip(&tb).enumerate() {
        assert!(x.is_some() && y.is_some(), "table {i} is outside the ring");
        assert_ne!(x, y, "table {i}");
    }
    let bytes = |p: &Proved| c.circuit.encode(&p.proof).unwrap();
    assert_ne!(bytes(&a), bytes(&b));
}

/// `r`, its NTT values and the range multiplicities are main (witness) columns only: the public
/// values are T_prod's package values, and the preprocessed commitment and periodic columns
/// come from the policy and the matrix, the same for any two ballots.
#[test]
fn witness_values_are_private_columns() {
    use p3_air::BaseAir;
    let c = case(3, 2);
    let (_, pkg2, _) =
        c.f.ballot(1, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(77));
    for t in c.tables() {
        let pv = BaseAir::<Val>::num_public_values(t);
        match t {
            Table::Prod(p) => assert_eq!(
                pv,
                wardens_ballot::public::num_public_values(c.nu(), p.lanes)
            ),
            _ => assert_eq!(pv, 0),
        }
        if !matches!(t, Table::Prod(_)) {
            assert_eq!(BaseAir::<Val>::num_periodic_columns(t), 0);
        }
    }
    let again = ElectionCircuit::new(c.f.policy.clone()).unwrap();
    let commit = |e: &ElectionCircuit| {
        let g = e.cached.pd.common.preprocessed.as_ref().unwrap();
        postcard::to_allocvec(&g.commitment).unwrap()
    };
    assert_eq!(commit(&c.circuit), commit(&again));
    let (p1, p2) = (c.pvs(&c.pkg, WEIGHT), c.pvs(&pkg2, WEIGHT));
    let p1 = &p1[2];
    assert_eq!(p1[..8], p2[2][..8], "params digest");
    // Every public value past the params digest is a package value or the weight.
    let words: Vec<u64> = (c.pkg.commitments.iter())
        .flat_map(|cm| cm.t0.iter())
        .chain(c.pkg.commitments.iter().flat_map(|cm| cm.t1.iter()))
        .map(|x| x.value())
        .chain([WEIGHT])
        .collect();
    assert!(p1[16..].iter().map(|v| v.as_canonical_u64()).eq(words));
    let (traces, _) = honest(&c);
    let r0: Vec<Val> = traces[1].values[..D].to_vec();
    assert_eq!(r0, c.lifted()[..D]);
    assert_eq!(
        traces[3].values[BOUND as usize * traces[3].width],
        Val::from_usize(
            c.w.r
                .iter()
                .flat_map(|r| r.iter())
                .filter(|&&x| x == 0)
                .count()
                + (c.ntt().height() - c.ntt().used()) * D
        )
    );
}

/// A zero LogUp denominator stops the prover (batch inversion panics) instead of producing a
/// proof: the ring and the lookups fail closed.
#[test]
fn zero_lookup_denominator_fails_closed() {
    let x = [Challenge::ONE, Challenge::ZERO, Challenge::TWO];
    let res = catch_unwind(|| p3_field::batch_multiplicative_inverse(&x));
    assert!(res.is_err());
}

// --- one cheat per group ---

/// A first-stage column of T_ntt that is not the stage map of its row's `r`, sent on as the
/// transform of that column and followed by T_prod, `t0` and `t1`.
fn mid_column_differs(c: &Case) -> Cheat {
    let r = c.lifted();
    let (mut ntt, mut hats) = ntt_trace(c.ntt(), &r);
    let (w, poly, x) = (ntt.width, 2 * RANK, 5);
    ntt.values[poly * w + D + x] += Val::ONE;
    let mid = ntt.values[poly * w + D..][..D].to_vec();
    let last = c.ntt().maps().last().unwrap();
    hats[poly] = (last.iter())
        .map(|terms| terms.iter().map(|&(y, k)| mid[y as usize] * k).sum())
        .collect();
    let pkg = c.package_of(&hats, &c.w.coeffs);
    let mut traces = c.traces(&r, Some(&hats), &c.w.coeffs, WEIGHT);
    traces[1] = ntt;
    (traces, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_ntt_stage_mid_column_differs() {
    let c = case(3, 2);
    assert_rejected(&c, &mid_column_differs(&c), OOD);
}

#[test]
fn kill_ntt_stage_mid_column_differs_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[NTT_STAGE], &c, &mid_column_differs(&c));
}

/// One coefficient of `r` at `value`, with the stages, the transform, `t0` and `t1` consistent
/// with it; T_range counts the other coefficients.
fn coefficient_at(c: &Case, value: Val) -> Cheat {
    let mut r = c.lifted();
    r[R_LEN + 9] = value;
    let (_, hats) = ntt_trace(c.ntt(), &r);
    let pkg = c.package_of(&hats, &c.w.coeffs);
    (c.traces(&r, None, &c.w.coeffs, WEIGHT), c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_ntt_range_coefficient_above_the_bound() {
    let c = case(3, 2);
    assert_rejected(&c, &coefficient_at(&c, Val::from_u64(128)), LOOKUP);
}

/// With `NTT-RANGE` off T_ntt queries nothing, so T_range with zero multiplicities balances.
#[test]
fn kill_ntt_range_coefficient_above_the_bound_verifies() {
    let c = case(3, 2);
    let (mut traces, pvs) = coefficient_at(&c, Val::from_u64(128));
    traces[3].values.fill(Val::ZERO);
    assert_killed_by(&[NTT_RANGE], &c, &(traces, pvs));
}

/// T_range provides exactly `[−127, 127]`, so `−128` has no entry. The range bus has fixed
/// counts on both ends: its kill takes both.
#[test]
fn neg_range_table_entry_outside_the_bound() {
    let c = case(3, 2);
    assert_rejected(&c, &coefficient_at(&c, -Val::from_u64(128)), LOOKUP);
}

#[test]
fn kill_range_table_entry_outside_the_bound_verifies() {
    let c = case(3, 2);
    let cheat = coefficient_at(&c, -Val::from_u64(128));
    assert_killed_by(&[RANGE_TABLE, NTT_RANGE], &c, &cheat);
}

/// T_prod holds a transform value T_ntt did not send, with `t0`, `t1` consistent with T_prod.
/// The `xfer` bus has fixed counts on both ends: its kills take both.
fn transferred_value_differs(c: &Case) -> Cheat {
    let r = c.lifted();
    let (_, mut hats) = ntt_trace(c.ntt(), &r);
    hats[RANK + 1][c.prod().chunk + 2] += Val::ONE;
    let pkg = c.package_of(&hats, &c.w.coeffs);
    (
        c.traces(&r, Some(&hats), &c.w.coeffs, WEIGHT),
        c.pvs(&pkg, WEIGHT),
    )
}

#[test]
fn neg_ntt_send_transferred_value_differs() {
    let c = case(3, 2);
    assert_rejected(&c, &transferred_value_differs(&c), LOOKUP);
}

#[test]
fn kill_ntt_send_transferred_value_differs_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[NTT_SEND, PROD_RECV], &c, &transferred_value_differs(&c));
}

/// Warden 2's rows of chunk 3 hold warden 1's chunk 3 for every `j`.
fn received_chunk_differs(c: &Case) -> Cheat {
    let r = c.lifted();
    let (_, mut hats) = ntt_trace(c.ntt(), &r);
    let w = c.prod().chunk;
    for j in 0..RANK {
        let from = hats[j][3 * w..][..w].to_vec();
        hats[RANK + j][3 * w..][..w].copy_from_slice(&from);
    }
    let pkg = c.package_of(&hats, &c.w.coeffs);
    (
        c.traces(&r, Some(&hats), &c.w.coeffs, WEIGHT),
        c.pvs(&pkg, WEIGHT),
    )
}

#[test]
fn neg_prod_recv_received_chunk_differs() {
    let c = case(3, 2);
    assert_rejected(&c, &received_chunk_differs(&c), LOOKUP);
}

#[test]
fn kill_prod_recv_received_chunk_differs_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[PROD_RECV, NTT_SEND], &c, &received_chunk_differs(&c));
}

/// A `t0` element that is not `Â·r̂` of the proven `r`.
fn wrong_t0(c: &Case) -> Cheat {
    let mut pkg = c.pkg.clone();
    pkg.commitments[1].t0[300] += Fp::ONE;
    (honest(c).0, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_t0_wrong_t0() {
    let c = case(3, 2);
    assert_rejected(&c, &wrong_t0(&c), OOD);
}

#[test]
fn kill_prod_t0_wrong_t0_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[PROD_T0], &c, &wrong_t0(&c));
}

/// A `t1` element that is not the share plus `coeff_l(⟨b, r⟩)`.
fn wrong_t1(c: &Case) -> Cheat {
    let mut pkg = c.pkg.clone();
    let last = pkg.commitments.len() - 1;
    pkg.commitments[last].t1[1] += Fp::ONE;
    (honest(c).0, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_t1_wrong_t1() {
    let c = case(3, 2);
    assert_rejected(&c, &wrong_t1(&c), OOD);
}

#[test]
fn kill_prod_t1_wrong_t1_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[PROD_T1], &c, &wrong_t1(&c));
}

/// Warden 2's accumulator skips chunk 5's contribution `d_l`, and its `t1_l` is `d_l` short:
/// `PROD-T1` holds on the skipped sum, only the accumulator's transition fails.
fn accumulator_skips_a_chunk(c: &Case) -> Cheat {
    let (mut traces, _) = honest(c);
    let (prod, l) = (c.prod(), c.prod().layout());
    let (w, base, skip) = (traces[2].width, prod.chunks, 5);
    let mut pkg = c.pkg.clone();
    for lane in 0..c.lanes() {
        let row = &traces[2].values[(base + skip) * w..][..w];
        let d: Val = (0..RANK)
            .flat_map(|j| (0..prod.chunk).map(move |t| (j, t)))
            .map(|(j, t)| prod.wb(lane, j, skip * prod.chunk + t) * row[l.r(j, t)])
            .sum();
        for r in base + skip + 1..base + prod.chunks {
            traces[2].values[r * w + l.acc1 + lane] -= d;
        }
        pkg.commitments[1].t1[lane] -= fp(d);
    }
    (traces, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_acc_accumulator_skips_a_chunk() {
    let c = case(3, 2);
    assert_rejected(&c, &accumulator_skips_a_chunk(&c), OOD);
}

#[test]
fn kill_prod_acc_accumulator_skips_a_chunk_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[PROD_ACC], &c, &accumulator_skips_a_chunk(&c));
}

/// Warden 1's share is on `f`, wardens 2.. on `f + δX`: no polynomial of degree `< θ` with the
/// packed lane as constant gives all of them. Each warden's `t1` is consistent with its own rows.
fn shares_not_on_one_polynomial(c: &Case) -> Cheat {
    let delta = Val::from_u64(12345);
    let mut pkg = c.pkg.clone();
    for (i, cm) in pkg.commitments.iter_mut().enumerate().skip(1) {
        cm.t1[0] += fp(delta * Val::from_u64(i as u64 + 1));
    }
    let (mut traces, _) = honest(c);
    let (col, w) = (c.prod().layout().a(0, 1), traces[2].width);
    for row in c.prod().chunks..traces[2].height() {
        traces[2].values[row * w + col] += delta;
    }
    (traces, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_carry_shares_not_on_one_polynomial() {
    let c = case(3, 2);
    assert_rejected(&c, &shares_not_on_one_polynomial(&c), OOD);
}

#[test]
fn kill_prod_carry_shares_not_on_one_polynomial_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[PROD_CARRY], &c, &shares_not_on_one_polynomial(&c));
}

/// T_prod's Shamir constant of lane 0 is T_ballot's lane plus one on every row, and every
/// warden's `t1_0` follows it. The `ballot_out` bus has fixed counts on both ends: its kill
/// takes both.
fn lane_differs_from_t_ballot(c: &Case) -> Cheat {
    let mut pkg = c.pkg.clone();
    for cm in &mut pkg.commitments {
        cm.t1[0] += Fp::ONE;
    }
    let (mut traces, _) = honest(c);
    let (col, w) = (c.prod().layout().a(0, 0), traces[2].width);
    for row in 0..traces[2].height() {
        traces[2].values[row * w + col] += Val::ONE;
    }
    (traces, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_ballot_lane_differs_from_t_ballot() {
    let c = case(3, 2);
    assert_rejected(&c, &lane_differs_from_t_ballot(&c), LOOKUP);
}

#[test]
fn kill_prod_ballot_lane_differs_from_t_ballot_verifies() {
    let c = case(3, 2);
    assert_killed_by(
        &[PROD_BALLOT, BUS_BALLOT],
        &c,
        &lane_differs_from_t_ballot(&c),
    );
}

/// A ballot packed and proved with weight `WEIGHT + 1` under the public weight `WEIGHT`: no
/// other constraint ties the weight T_ballot packs with to the census weight.
fn trace_weight_differs_from_public(c: &Case) -> Cheat {
    let (_, pkg, w) =
        c.f.ballot(4, &VOTES, WEIGHT + 1, &mut StdRng::seed_from_u64(4));
    let r: Vec<Val> = (w.r.iter())
        .flat_map(|r| r.iter().map(|&x| lift(x)))
        .collect();
    let traces = c.traces(&r, None, &w.coeffs, WEIGHT + 1);
    (traces, c.pvs(&relabelled(pkg, WEIGHT), WEIGHT))
}

/// `pkg` with its header weight replaced, so the public values can carry `weight` while the
/// commitments were packed at another (the native check refuses that pair; the cheat skips it).
fn relabelled(mut pkg: Package, weight: u64) -> Package {
    pkg.weight = weight;
    pkg
}

#[test]
fn neg_prod_w_trace_weight_differs_from_public() {
    let c = case(3, 2);
    assert_rejected(&c, &trace_weight_differs_from_public(&c), OOD);
}

#[test]
fn kill_prod_w_trace_weight_differs_from_public_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[PROD_W], &c, &trace_weight_differs_from_public(&c));
}

// --- adversarial cheats: bindings the per-group cheats above leave untested ---

/// Proves `traces` under `pvs` with the cached setup, without verifying.
fn prove_only(c: &Case, traces: &[RowMajorMatrix<Val>], pvs: &[Vec<Val>]) -> BatchProof<Config> {
    let st = &c.circuit.cached.statement;
    let mut traces = traces.to_vec();
    fill_ring(&st.tables, &mut traces, &RingValues::from_os(4).unwrap());
    let cfg = ProverConfig::from_os().unwrap();
    stark::prove(&cfg, &c.circuit.cached.pd, &st.tables, &traces, pvs).unwrap()
}

/// Verifies `proof` under `pvs` with a fresh setup.
fn verify_only(c: &Case, proof: &BatchProof<Config>, pvs: &[Vec<Val>]) -> Result<(), StarkError> {
    let st = &c.circuit.cached.statement;
    let b = budgets(&st.tables);
    let vd = stark::setup_with_budgets(&PublicConfig::new(), &st.tables, &st.heights, &b)?;
    stark::verify(
        &PublicConfig::new(),
        &vd.common,
        &st.tables,
        &st.heights,
        proof,
        pvs,
    )
}

/// Coefficient `at` of the concatenated `r` at `value`, with the stages, the transform, `t0` and
/// `t1` following it; T_range counts the other coefficients.
fn coefficient_at_index(c: &Case, at: usize, value: Val) -> Cheat {
    let mut r = c.lifted();
    r[at] = value;
    let (_, hats) = ntt_trace(c.ntt(), &r);
    let pkg = c.package_of(&hats, &c.w.coeffs);
    (c.traces(&r, None, &c.w.coeffs, WEIGHT), c.pvs(&pkg, WEIGHT))
}

/// Lifts of a negative coefficient `x` other than the signed one: its u8 two's complement, its
/// sign-extended u64 reduced mod `p` (`2^32 − 1 + x`), and the signed lift plus `2^32`.
fn wrong_lifts(x: i8) -> [Val; 3] {
    [
        Val::from_u64(u64::from(x as u8)),
        Val::from_u64(i64::from(x) as u64),
        lift(x) + Val::from_u64(1 << 32),
    ]
}

fn negative_coefficient(c: &Case) -> (usize, i8) {
    let j = (0..R_LEN).find(|&j| c.w.r[1][j] < 0).unwrap();
    (R_LEN + j, c.w.r[1][j])
}

#[test]
fn neg_ntt_range_coefficient_not_the_signed_lift() {
    let c = case(3, 2);
    let (at, x) = negative_coefficient(&c);
    for v in wrong_lifts(x) {
        assert_ne!(v, lift(x));
        assert_rejected(&c, &coefficient_at_index(&c, at, v), LOOKUP);
    }
}

#[test]
fn kill_ntt_range_coefficient_not_the_signed_lift_verifies() {
    let c = case(3, 2);
    let (at, x) = negative_coefficient(&c);
    let (mut traces, pvs) = coefficient_at_index(&c, at, wrong_lifts(x)[0]);
    traces[3].values.fill(Val::ZERO);
    assert_killed_by(&[NTT_RANGE], &c, &(traces, pvs));
}

/// A T_ntt padding row (it sends nothing on `xfer`) holding `128`: `NTT-RANGE` covers every row.
fn padding_row_out_of_range(c: &Case) -> Cheat {
    let (mut traces, pvs) = honest(c);
    let mut r = c.lifted();
    r.extend((0..D).map(|x| {
        if x == 3 {
            Val::from_u64(128)
        } else {
            Val::ZERO
        }
    }));
    traces[1] = ntt_trace(c.ntt(), &r).0;
    traces[3] = range_of(&r, (c.ntt().height() - c.ntt().used() - 1) * D);
    (traces, pvs)
}

#[test]
fn neg_ntt_range_padding_row_out_of_range() {
    let c = case(3, 2);
    assert_rejected(&c, &padding_row_out_of_range(&c), LOOKUP);
}

#[test]
fn kill_ntt_range_padding_row_out_of_range_verifies() {
    let c = case(3, 2);
    let (mut traces, pvs) = padding_row_out_of_range(&c);
    traces[3].values.fill(Val::ZERO);
    assert_killed_by(&[NTT_RANGE], &c, &(traces, pvs));
}

/// Sum of T_range's multiplicities.
fn total_multiplicity(t: &RowMajorMatrix<Val>) -> Val {
    t.values.chunks_exact(t.width).map(|row| row[0]).sum()
}

/// `r` holds `128`, which T_range counts as `127`: the multiplicities sum to the query count,
/// but no row provides `128`.
fn out_of_range_counted_as_the_bound(c: &Case) -> Cheat {
    let (mut traces, pvs) = coefficient_at(c, Val::from_u64(128));
    let w = traces[3].width;
    traces[3].values[2 * BOUND as usize * w] += Val::ONE;
    let queries = Val::from_usize(D * c.ntt().height());
    assert_eq!(total_multiplicity(&traces[3]), queries);
    (traces, pvs)
}

#[test]
fn neg_range_table_out_of_range_counted_as_the_bound() {
    let c = case(3, 2);
    assert_rejected(&c, &out_of_range_counted_as_the_bound(&c), LOOKUP);
}

#[test]
fn kill_range_table_out_of_range_counted_as_the_bound_verifies() {
    let c = case(3, 2);
    let cheat = out_of_range_counted_as_the_bound(&c);
    assert_killed_by(&[RANGE_TABLE, NTT_RANGE], &c, &cheat);
}

/// Honest `r`, one count moved from value 0 to value 1: same total, wrong histogram.
fn multiplicity_moved(c: &Case) -> Cheat {
    let (mut traces, pvs) = honest(c);
    let (w, zero) = (traces[3].width, BOUND as usize);
    let before = total_multiplicity(&traces[3]);
    traces[3].values[zero * w] -= Val::ONE;
    traces[3].values[(zero + 1) * w] += Val::ONE;
    assert_eq!(total_multiplicity(&traces[3]), before);
    (traces, pvs)
}

#[test]
fn neg_range_table_multiplicity_moved_between_values() {
    let c = case(3, 2);
    assert_rejected(&c, &multiplicity_moved(&c), LOOKUP);
}

#[test]
fn kill_range_table_multiplicity_moved_between_values_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[RANGE_TABLE, NTT_RANGE], &c, &multiplicity_moved(&c));
}

/// T_range's row 255 provides 0 a second time: every zero counted there instead of on row 127
/// still verifies, as zero is in range (§Padding rows).
#[test]
fn range_row_255_provides_only_zero() {
    let c = case(3, 2);
    let (mut traces, pvs) = honest(&c);
    let (w, zero) = (traces[3].width, BOUND as usize);
    let last = traces[3].height() - 1;
    let n = core::mem::replace(&mut traces[3].values[zero * w], Val::ZERO);
    traces[3].values[last * w] = n;
    run(&c, &traces, &pvs).unwrap();
}

/// Warden 2's `t1` lanes swapped in the package: each lane is checked against its own slot.
fn t1_lanes_swapped(c: &Case) -> Cheat {
    let mut pkg = c.pkg.clone();
    let t1 = &mut pkg.commitments[1].t1;
    assert_ne!(t1[0], t1[1]);
    t1.swap(0, 1);
    (honest(c).0, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_t1_lanes_swapped() {
    let c = case(3, 2);
    assert_rejected(&c, &t1_lanes_swapped(&c), OOD);
}

#[test]
fn kill_prod_t1_lanes_swapped_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[PROD_T1], &c, &t1_lanes_swapped(&c));
}

/// Wardens 1 and 2 trade commitments and `r`: `t0` matches on every row, but warden 1's `t1` is
/// then `s(2) + ⟨b, r_2⟩`, the share of the other index.
fn commitments_of_two_wardens_swapped(c: &Case) -> Cheat {
    let mut r = c.lifted();
    let (first, rest) = r.split_at_mut(R_LEN);
    first.swap_with_slice(&mut rest[..R_LEN]);
    let mut pkg = c.pkg.clone();
    pkg.commitments.swap(0, 1);
    let (_, hats) = ntt_trace(c.ntt(), &r);
    let fitted = c.package_of(&hats, &c.w.coeffs);
    for (a, b) in fitted.commitments.iter().zip(&pkg.commitments) {
        assert_eq!(a.t0, b.t0);
    }
    assert_ne!(fitted.commitments[0].t1, pkg.commitments[0].t1);
    (c.traces(&r, None, &c.w.coeffs, WEIGHT), c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_t1_commitments_of_two_wardens_swapped() {
    let c = case(3, 2);
    assert_rejected(&c, &commitments_of_two_wardens_swapped(&c), OOD);
}

#[test]
fn kill_prod_t1_commitments_of_two_wardens_swapped_verifies() {
    let c = case(3, 2);
    let cheat = commitments_of_two_wardens_swapped(&c);
    assert_killed_by(&[PROD_T1], &c, &cheat);
}

/// Two `t0` values of warden 2 traded between chunks 0 and 1 (row 2, slots 5 and 21).
fn t0_slots_swapped_between_chunks(c: &Case) -> Cheat {
    let mut pkg = c.pkg.clone();
    let t0 = &mut pkg.commitments[1].t0;
    let (a, b) = (2 * D + 5, 2 * D + 5 + c.prod().chunk);
    assert_ne!(t0[a], t0[b]);
    t0.swap(a, b);
    (honest(c).0, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_t0_slots_swapped_between_chunks() {
    let c = case(3, 2);
    assert_rejected(&c, &t0_slots_swapped_between_chunks(&c), OOD);
}

#[test]
fn kill_prod_t0_slots_swapped_between_chunks_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[PROD_T0], &c, &t0_slots_swapped_between_chunks(&c));
}

/// T_prod holds chunks 3 and 4 of `r̂_{2,4}` in swapped rows, `t0`, `t1` consistent with it.
fn chunks_swapped_within_a_polynomial(c: &Case) -> Cheat {
    let r = c.lifted();
    let (_, mut hats) = ntt_trace(c.ntt(), &r);
    let w = c.prod().chunk;
    let (lo, hi) = hats[RANK + 4].split_at_mut(4 * w);
    lo[3 * w..].swap_with_slice(&mut hi[..w]);
    let pkg = c.package_of(&hats, &c.w.coeffs);
    let traces = c.traces(&r, Some(&hats), &c.w.coeffs, WEIGHT);
    (traces, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_recv_chunks_swapped_within_a_polynomial() {
    let c = case(3, 2);
    assert_rejected(&c, &chunks_swapped_within_a_polynomial(&c), LOOKUP);
}

#[test]
fn kill_prod_recv_chunks_swapped_within_a_polynomial_verifies() {
    let c = case(3, 2);
    let cheat = chunks_swapped_within_a_polynomial(&c);
    assert_killed_by(&[PROD_RECV, NTT_SEND], &c, &cheat);
}

/// T_prod holds `r̂_{2,0}` and `r̂_{2,1}` in each other's columns, `t0`, `t1` consistent with it.
fn polynomials_swapped_within_a_warden(c: &Case) -> Cheat {
    let r = c.lifted();
    let (_, mut hats) = ntt_trace(c.ntt(), &r);
    hats.swap(RANK, RANK + 1);
    let pkg = c.package_of(&hats, &c.w.coeffs);
    let traces = c.traces(&r, Some(&hats), &c.w.coeffs, WEIGHT);
    (traces, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_recv_polynomials_swapped_within_a_warden() {
    let c = case(3, 2);
    assert_rejected(&c, &polynomials_swapped_within_a_warden(&c), LOOKUP);
}

#[test]
fn kill_prod_recv_polynomials_swapped_within_a_warden_verifies() {
    let c = case(3, 2);
    let cheat = polynomials_swapped_within_a_warden(&c);
    assert_killed_by(&[PROD_RECV, NTT_SEND], &c, &cheat);
}

/// Row 0 holds T_ballot's lane, so `ballot_out` balances; every later row shares lane 0 plus
/// `δ`, and every warden's `t1_0` follows: the shared ballot is not the proven one.
fn lane_constant_changes_after_row_0(c: &Case) -> Cheat {
    let delta = Val::from_u64(1 << 20);
    let mut pkg = c.pkg.clone();
    for cm in &mut pkg.commitments {
        cm.t1[0] += fp(delta);
    }
    let (mut traces, _) = honest(c);
    let (col, w) = (c.prod().layout().a(0, 0), traces[2].width);
    for row in 1..traces[2].height() {
        traces[2].values[row * w + col] += delta;
    }
    (traces, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_carry_lane_constant_changes_after_row_0() {
    let c = case(3, 2);
    assert_rejected(&c, &lane_constant_changes_after_row_0(&c), OOD);
}

#[test]
fn kill_prod_carry_lane_constant_changes_after_row_0_verifies() {
    let c = case(3, 2);
    let cheat = lane_constant_changes_after_row_0(&c);
    assert_killed_by(&[PROD_CARRY], &c, &cheat);
}

/// T_ballot checks and packs the votes at weight `WEIGHT + 1`; T_prod shares those lanes under
/// the public weight `WEIGHT`, so `PROD-W` holds and only the weight on `ballot_out` differs.
fn ballot_weight_differs_from_prod(c: &Case) -> Cheat {
    let (_, pkg, w) =
        c.f.ballot(4, &VOTES, WEIGHT + 1, &mut StdRng::seed_from_u64(4));
    let r: Vec<Val> = (w.r.iter())
        .flat_map(|r| r.iter().map(|&x| lift(x)))
        .collect();
    let mut traces = c.traces(&r, None, &w.coeffs, WEIGHT + 1);
    let (_, hats) = ntt_trace(c.ntt(), &r);
    traces[2] = prod_trace(c.prod(), &hats, &w.coeffs, WEIGHT);
    (traces, c.pvs(&relabelled(pkg, WEIGHT), WEIGHT))
}

#[test]
fn neg_prod_ballot_weight_differs_from_t_ballot() {
    let c = case(3, 2);
    assert_rejected(&c, &ballot_weight_differs_from_prod(&c), LOOKUP);
}

#[test]
fn kill_prod_ballot_weight_differs_from_t_ballot_verifies() {
    let c = case(3, 2);
    let cheat = ballot_weight_differs_from_prod(&c);
    assert_killed_by(&[PROD_BALLOT, BUS_BALLOT], &c, &cheat);
}

/// Warden 1's accumulator starts at `δ` on row 0 and its `t1` is `δ` higher: every transition
/// and `PROD-T1` hold, only the first-row zero fails.
fn accumulator_starts_nonzero(c: &Case) -> Cheat {
    let (mut traces, _) = honest(c);
    let (l, w) = (c.prod().layout(), traces[2].width);
    let delta = Val::from_u64(77);
    let mut pkg = c.pkg.clone();
    for lane in 0..c.lanes() {
        for row in 0..c.prod().chunks {
            traces[2].values[row * w + l.acc1 + lane] += delta;
        }
        pkg.commitments[0].t1[lane] += fp(delta);
    }
    (traces, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_acc_accumulator_starts_nonzero() {
    let c = case(3, 2);
    assert_rejected(&c, &accumulator_starts_nonzero(&c), OOD);
}

#[test]
fn kill_prod_acc_accumulator_starts_nonzero_verifies() {
    let c = case(3, 2);
    assert_killed_by(&[PROD_ACC], &c, &accumulator_starts_nonzero(&c));
}

/// At ν = 16 T_prod's 256 rows are all used: warden 16's last chunk is the trace's last row,
/// which no transition leaves. Its accumulator there is `δ` low, and its `t1` with it.
fn last_row_accumulator_differs(c: &Case) -> Cheat {
    let (mut traces, _) = honest(c);
    let (l, w, h) = (c.prod().layout(), traces[2].width, traces[2].height());
    assert_eq!(h, c.prod().used());
    let (delta, last) = (Val::from_u64(77), c.nu() - 1);
    let mut pkg = c.pkg.clone();
    for lane in 0..c.lanes() {
        traces[2].values[(h - 1) * w + l.acc1 + lane] -= delta;
        pkg.commitments[last].t1[lane] -= fp(delta);
    }
    (traces, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_acc_last_row_accumulator_differs() {
    let c = case(16, 9);
    assert_rejected(&c, &last_row_accumulator_differs(&c), OOD);
}

#[test]
fn kill_prod_acc_last_row_accumulator_differs_verifies() {
    let c = case(16, 9);
    assert_killed_by(&[PROD_ACC], &c, &last_row_accumulator_differs(&c));
}

/// At ν = 16, `a[0][1]` is `δ` higher on the trace's last row only (warden 16's last chunk), and
/// warden 16's `t1_0` follows: the last warden's share is off the polynomial.
fn last_row_coefficient_differs(c: &Case) -> Cheat {
    let (mut traces, _) = honest(c);
    let (col, w, h) = (
        c.prod().layout().a(0, 1),
        traces[2].width,
        traces[2].height(),
    );
    assert_eq!(h, c.prod().used());
    let delta = Val::from_u64(77);
    traces[2].values[(h - 1) * w + col] += delta;
    let mut pkg = c.pkg.clone();
    let last = c.nu() - 1;
    pkg.commitments[last].t1[0] += fp(delta * Val::from_usize(c.nu()));
    (traces, c.pvs(&pkg, WEIGHT))
}

#[test]
fn neg_prod_carry_last_row_coefficient_differs() {
    let c = case(16, 9);
    assert_rejected(&c, &last_row_coefficient_differs(&c), OOD);
}

#[test]
fn kill_prod_carry_last_row_coefficient_differs_verifies() {
    let c = case(16, 9);
    assert_killed_by(&[PROD_CARRY], &c, &last_row_coefficient_differs(&c));
}

/// No constraint reads the digests: a proof made under one other params- or package-digest
/// word fails under the right one, since the transcript absorbs them before any challenge.
#[test]
fn proof_under_another_digest_word_is_rejected() {
    use wardens_ballot::public::{PV_PARAMS_DIGEST, PV_PKG_DIGEST};
    let c = case(3, 2);
    let (traces, pvs) = honest(&c);
    verify_only(&c, &prove_only(&c, &traces, &pvs), &pvs).unwrap();
    for at in [PV_PARAMS_DIGEST, PV_PKG_DIGEST, PV_PKG_DIGEST + 7] {
        let mut other = pvs.clone();
        let x = &mut other[2][at];
        *x = Val::from_u64(x.as_canonical_u64() ^ 1);
        let proof = prove_only(&c, &traces, &other);
        verify_only(&c, &proof, &other).unwrap();
        // The first check the diverged transcript fails varies (batch PoW, FRI, OOD).
        let res = verify_only(&c, &proof, &pvs);
        assert!(
            matches!(res, Err(StarkError::Verify(_))),
            "word {at}: {res:?}"
        );
    }
}

/// The verifier refuses public values of another count, or on another instance, without a panic.
#[test]
fn public_value_count_is_checked() {
    let c = case(3, 2);
    let (traces, pvs) = honest(&c);
    let proof = prove_only(&c, &traces, &pvs);
    let mut short = pvs.clone();
    short[2].pop();
    let mut long = pvs.clone();
    long[2].push(Val::ZERO);
    let mut moved = pvs.clone();
    moved[0].push(Val::ZERO);
    for (what, bad) in [("short", short), ("long", long), ("on T_ballot", moved)] {
        let res = catch_unwind(AssertUnwindSafe(|| verify_only(&c, &proof, &bad)));
        let shape = |e: &str| e.contains("PublicValuesLengthMismatch");
        assert!(
            matches!(res, Ok(Err(StarkError::Verify(ref e))) if shape(e)),
            "{what}: {res:?}"
        );
    }
}

// --- proof size bounds (STATEMENT.md "Proof bytes") ---

/// A crafted proof of `MAX_PROOF_BYTES`: an honest proof's commitments, then as many empty
/// instances (8 bytes each) as fit. The verifier refuses it on the announced instance count,
/// before it builds any instance; without that check the decoder's memory bound refuses it.
/// One byte over the cap is refused on its size alone.
#[test]
fn inflated_proof_is_refused_before_its_instances_are_built() {
    let c = case(3, 2);
    let honest = c
        .circuit
        .prove(&ProverConfig::from_os().unwrap(), &c.pkg, &c.w, WEIGHT)
        .unwrap();
    let mut bytes = vec![PROOF_VERSION];
    bytes.extend(postcard::to_allocvec(&decode_proof(&honest).unwrap().commitments).unwrap());
    let n = (MAX_PROOF_BYTES - bytes.len() - 4) / 8;
    bytes.extend(postcard::to_allocvec(&n).unwrap());
    bytes.extend(std::iter::repeat_n([0u8; 8], n).flatten());
    assert!(bytes.len() <= MAX_PROOF_BYTES && bytes.len() > MAX_PROOF_BYTES - 16);
    let res = c.circuit.verify(&c.pkg, WEIGHT, &bytes);
    assert!(
        matches!(res, Err(VerifyError::Wire(WireError::InstanceCount(x))) if x == n),
        "{res:?}"
    );
    assert!(matches!(decode_proof(&bytes), Err(WireError::DecodeMemory)));
    // An honest proof announcing one instance more or less is refused the same way.
    let at = 1 + postcard::to_allocvec(&decode_proof(&honest).unwrap().commitments)
        .unwrap()
        .len();
    assert_eq!(honest[at], 4, "the instance count follows the commitments");
    for k in [3, 5] {
        let mut b = honest.clone();
        b[at] = k;
        let res = c.circuit.verify(&c.pkg, WEIGHT, &b);
        assert!(
            matches!(res, Err(VerifyError::Wire(WireError::InstanceCount(x))) if x == usize::from(k)),
            "{k}: {res:?}"
        );
    }
    let mut big = honest;
    big.resize(MAX_PROOF_BYTES + 1, 0);
    let res = c.circuit.verify(&c.pkg, WEIGHT, &big);
    assert!(
        matches!(res, Err(VerifyError::Wire(WireError::TooLarge(_)))),
        "{res:?}"
    );
}

/// The widest supported statements, at ν = θ = 16 with values of 20 bits and two decompositions
/// and a 62-bit cost range: 64 fields in 22 lanes (the widest T_ballot), 48 fields in 24 lanes
/// (the widest T_prod) and 32 unique fields. Each proves at most half the cap.
#[test]
fn largest_honest_proofs_fit_the_cap() {
    let wide = |num_fields: u8, unique_values: bool| BallotMode {
        num_fields,
        min_value: 0,
        max_value: (1 << 20) - 2,
        unique_values,
        cost_exponent: 1,
        max_value_sum: (1 << 62) - 1,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    };
    // (mode, voters = census, lanes)
    let shapes: [(BallotMode, u32, u8); 3] = [
        (wide(64, false), 1, 22),
        (wide(48, false), 4, 24),
        (wide(32, true), 4, 16),
    ];
    let mut largest = 0;
    for (seed, (m, census, lanes)) in (70..).zip(shapes) {
        let n = u64::from(m.num_fields);
        let votes: Vec<u64> = (0..n).map(|j| m.max_value - 7 * j).collect();
        let f = fixture_with_census(16, 16, m, 1, census as usize, census, seed);
        assert_eq!(f.policy.packing().lanes, lanes);
        let (_, pkg, w) = f.ballot(0, &votes, 1, &mut StdRng::seed_from_u64(9));
        let circuit = circuit_of(&f);
        let bytes = circuit
            .prove(&ProverConfig::from_os().unwrap(), &pkg, &w, 1)
            .unwrap();
        circuit.verify(&pkg, 1, &bytes).unwrap();
        eprintln!("n={n} L={lanes}: proof {} bytes", bytes.len());
        largest = largest.max(bytes.len());
    }
    assert!(largest * 2 <= MAX_PROOF_BYTES, "{largest} bytes");
}

/// Shape mutations of a decoded ballot proof (a vector one longer or shorter, an option dropped,
/// two entries swapped), re-encoded canonically: `verify` rejects each and none panics (checked
/// without the validator's own `catch_unwind`).
#[test]
fn structural_proof_mutations_never_panic() {
    type P = BatchProof<Config>;
    type Edit = Box<dyn Fn(&mut P)>;
    let c = case(3, 2);
    let cfg = ProverConfig::from_os().unwrap();
    let bytes = c.circuit.prove(&cfg, &c.pkg, &c.w, WEIGHT).unwrap();
    let z = Challenge::ZERO;
    let mut edits: Vec<(String, Edit)> = vec![
        (
            "terminals pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.lookup_terminals.pop();
            }),
        ),
        (
            "terminals push".into(),
            Box::new(|p: &mut P| p.lookup_terminals.push(None)),
        ),
        (
            "terminal 0 none".into(),
            Box::new(|p: &mut P| p.lookup_terminals[0] = None),
        ),
        (
            "terminals swap".into(),
            Box::new(|p: &mut P| p.lookup_terminals.swap(0, 1)),
        ),
        (
            "degree bits pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.degree_bits.pop();
            }),
        ),
        (
            "degree bits +1".into(),
            Box::new(|p: &mut P| p.degree_bits[1] += 1),
        ),
        (
            "instances pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opened_values.instances.pop();
            }),
        ),
        (
            "instances swap".into(),
            Box::new(|p: &mut P| p.opened_values.instances.swap(1, 2)),
        ),
        (
            "permutation commit none".into(),
            Box::new(|p: &mut P| p.commitments.permutation = None),
        ),
        (
            "random commit none".into(),
            Box::new(|p: &mut P| p.commitments.random = None),
        ),
        (
            "lookup pow none".into(),
            Box::new(|p: &mut P| p.lookup_pow_witness = None),
        ),
        (
            "pcs randoms pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.0.pop();
            }),
        ),
        (
            "pcs randoms inner pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.0[0].pop();
            }),
        ),
        (
            "fri commits pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.1.commit_phase_commits.pop();
            }),
        ),
        (
            "fri commit pow pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.1.commit_pow_witnesses.pop();
            }),
        ),
        (
            "fri inputs pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.1.input_openings.pop();
            }),
        ),
        (
            "fri input rows pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.1.input_openings[0].opened_values.pop();
            }),
        ),
        (
            "fri input row pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.1.input_openings[0].opened_values[0].pop();
            }),
        ),
        (
            "fri input value pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.1.input_openings[1].opened_values[0][0].pop();
            }),
        ),
        (
            "fri input salts pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.1.input_openings[0].opening_proof.0.pop();
            }),
        ),
        (
            "fri openings pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.1.commit_phase_openings.pop();
            }),
        ),
        (
            "fri siblings pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.1.commit_phase_openings[0]
                    .sibling_values
                    .pop();
            }),
        ),
        (
            "fri sibling pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.1.commit_phase_openings[0].sibling_values[0].pop();
            }),
        ),
        (
            "final poly pop".into(),
            Box::new(|p: &mut P| {
                let _ = p.opening_proof.1.final_poly.pop();
            }),
        ),
        (
            "final poly push".into(),
            Box::new(move |p: &mut P| p.opening_proof.1.final_poly.push(z)),
        ),
        (
            "final poly clear".into(),
            Box::new(|p: &mut P| p.opening_proof.1.final_poly.clear()),
        ),
    ];
    type Inst = p3_batch_stark::proof::OpenedValuesWithLookups<Challenge>;
    fn inst(p: &mut P, i: usize) -> &mut Inst {
        &mut p.opened_values.instances[i]
    }
    for i in 0..4 {
        let more: [(&str, Edit); 11] = [
            (
                "trace local pop",
                Box::new(move |p| {
                    let _ = inst(p, i).base_opened_values.trace_local.pop();
                }),
            ),
            (
                "trace local push",
                Box::new(move |p| inst(p, i).base_opened_values.trace_local.push(z)),
            ),
            (
                "trace next flip",
                Box::new(move |p| {
                    let n = &mut inst(p, i).base_opened_values.trace_next;
                    *n = match n.take() {
                        Some(mut v) => v.pop().map(|_| v),
                        None => Some(vec![z]),
                    }
                }),
            ),
            (
                "preprocessed flip",
                Box::new(move |p| {
                    let pre = &mut inst(p, i).base_opened_values.preprocessed;
                    *pre = match pre.take() {
                        Some(_) => None,
                        None => Some(p3_uni_stark::PreprocessedOpenedValues {
                            local: vec![z],
                            next: None,
                        }),
                    }
                }),
            ),
            (
                "quotient chunks pop",
                Box::new(move |p| {
                    let _ = inst(p, i).base_opened_values.quotient_chunks.pop();
                }),
            ),
            (
                "quotient chunks push",
                Box::new(move |p| {
                    let q = &mut inst(p, i).base_opened_values.quotient_chunks;
                    q.push(q[0].clone())
                }),
            ),
            (
                "quotient chunk pop",
                Box::new(move |p| {
                    let _ = inst(p, i).base_opened_values.quotient_chunks[0].pop();
                }),
            ),
            (
                "random none",
                Box::new(move |p| inst(p, i).base_opened_values.random = None),
            ),
            (
                "random pop",
                Box::new(move |p| {
                    if let Some(r) = &mut inst(p, i).base_opened_values.random {
                        r.pop();
                    }
                }),
            ),
            (
                "permutation local pop",
                Box::new(move |p| {
                    let _ = inst(p, i).permutation_local.pop();
                }),
            ),
            (
                "permutation next push",
                Box::new(move |p| inst(p, i).permutation_next.push(z)),
            ),
        ];
        edits.extend(
            more.into_iter()
                .map(|(w, e)| (format!("instance {i}: {w}"), e)),
        );
    }
    for (what, edit) in &edits {
        let mut p = decode_proof(&bytes).unwrap();
        edit(&mut p);
        let bad = c.circuit.encode(&p).unwrap();
        assert_ne!(bad, bytes, "{what}: no change");
        match catch_unwind(AssertUnwindSafe(|| c.circuit.verify(&c.pkg, WEIGHT, &bad))) {
            Ok(Err(_)) => {}
            Ok(Ok(())) => panic!("{what}: accepted"),
            Err(_) => panic!("{what}: verifier panicked"),
        }
    }
}

// --- compact openings (vendored p3-batch-stark, `CommonData::enable_compact_openings`) ---

/// A `0xB7` proof carries one quotient row per table and no preprocessed value. Either edited
/// back to the upstream shape, a chunk row per chunk or the preprocessed values it computes, it
/// is refused by shape before any check.
#[test]
fn a_compact_proof_in_the_upstream_shape_is_refused() {
    let c = case(3, 2);
    let cfg = ProverConfig::from_os().unwrap();
    let bytes = c.circuit.prove(&cfg, &c.pkg, &c.w, WEIGHT).unwrap();
    let pvs = c.pvs(&c.pkg, WEIGHT);
    let proof = decode_proof(&bytes).unwrap();
    for inst in &proof.opened_values.instances {
        let b = &inst.base_opened_values;
        assert!(b.preprocessed.is_none() && b.quotient_chunks.len() == 1);
    }
    let shape = |e: &str| e.contains("QuotientChunk") || e.contains("Preprocessed");
    let refused = |p: &BatchProof<Config>| match c.circuit.verify_pvs(&pvs, p) {
        Err(VerifyError::Stark(StarkError::Verify(e))) => assert!(shape(&e), "{e}"),
        other => panic!("not refused by shape: {other:?}"),
    };
    let mut split = decode_proof(&bytes).unwrap();
    for inst in &mut split.opened_values.instances {
        let row = core::mem::take(&mut inst.base_opened_values.quotient_chunks[0]);
        inst.base_opened_values.quotient_chunks = row.chunks(2).map(<[_]>::to_vec).collect();
    }
    refused(&split);
    let mut pre = decode_proof(&bytes).unwrap();
    let width = c.tables()[1].inner_preprocessed_width() + RING_PRE;
    pre.opened_values.instances[1]
        .base_opened_values
        .preprocessed = Some(p3_uni_stark::PreprocessedOpenedValues {
        local: vec![Challenge::ZERO; width],
        next: None,
    });
    refused(&pre);
    c.circuit.verify_pvs(&pvs, &proof).unwrap();
}

/// The opening flow is the verifier's setup's, never the proof's: an upstream-flow proof of the
/// same statement, profile and traces is refused by a `0xB7` verifier, and a `0xB7` proof by a
/// verifier set up for the upstream flow.
#[test]
fn the_opening_flow_follows_the_verifiers_setup() {
    let c = case(3, 2);
    let st = &c.circuit.cached.statement;
    let (mut traces, pvs) = honest(&c);
    fill_ring(&st.tables, &mut traces, &RingValues::from_os(4).unwrap());
    let upstream = PublicConfig::with_fri(BALLOT_PROFILE, crate::config::BALLOT_BATCH_POW_BITS);
    assert!(!upstream.compact() && PublicConfig::new().compact());
    let b = budgets(&st.tables);
    let setup = |p: &PublicConfig| stark::setup_with_budgets(p, &st.tables, &st.heights, &b);
    let (old, new) = (
        setup(&upstream).unwrap(),
        setup(&PublicConfig::new()).unwrap(),
    );
    let cfg = ProverConfig::from_os().unwrap();
    let old_proof = stark::prove(&cfg, &old, &st.tables, &traces, &pvs).unwrap();
    let new_proof = stark::prove(&cfg, &new, &st.tables, &traces, &pvs).unwrap();
    let verify = |p: &PublicConfig, common, proof| {
        stark::verify(p, common, &st.tables, &st.heights, proof, &pvs)
    };
    verify(&upstream, &old.common, &old_proof).unwrap();
    verify(&PublicConfig::new(), &new.common, &new_proof).unwrap();
    let res = verify(&PublicConfig::new(), &new.common, &old_proof);
    assert!(matches!(res, Err(StarkError::Verify(_))), "{res:?}");
    let res = verify(&upstream, &old.common, &new_proof);
    assert!(matches!(res, Err(StarkError::Verify(_))), "{res:?}");
}

/// Compact openings skip the preprocessed round, so the vendored verifier checks its metadata
/// itself: a proof claiming another height for a table with preprocessed columns is refused
/// before its openings are checked, without the caller's own height check (`stark::verify`).
#[test]
fn a_compact_proof_with_another_preprocessed_height_is_refused() {
    let c = case(3, 2);
    let cfg = ProverConfig::from_os().unwrap();
    let bytes = c.circuit.prove(&cfg, &c.pkg, &c.w, WEIGHT).unwrap();
    let pvs = c.pvs(&c.pkg, WEIGHT);
    let common = &c.circuit.cached.pd.common;
    let public = PublicConfig::new();
    let verify = |p: &BatchProof<Config>| {
        p3_batch_stark::verify_batch(public.inner(), c.tables(), p, &pvs, common)
            .map_err(|e| format!("{e:?}"))
    };
    let proof = decode_proof(&bytes).unwrap();
    verify(&proof).unwrap();
    let mut taller = decode_proof(&bytes).unwrap();
    taller.degree_bits[3] += 1;
    let res = verify(&taller);
    assert!(
        matches!(res, Err(ref e) if e.contains("PreprocessedMetadataMismatch { air: 3 }")),
        "{res:?}"
    );
}
