//! Negative and kill tests of every check (STATEMENT.md "Tests"): a tamper that breaks one
//! check is refused, and accepted once that check alone is switched off.

use std::sync::Arc;

use ballot_sumcheck_proof::config::LIGERO_B4;
use ballot_sumcheck_proof::field::K;
use ballot_sumcheck_proof::pcs::ligero::LigeroPcs;
use ballot_sumcheck_proof::prover::Prover;
use p3_field::{Field, PrimeCharacteristicRing};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::{Fixture, fixture_with_census};
use wardens_protocol::package::Package;

use crate::groups::with_disabled;
use crate::shard::{ShardBallot, ShardError, ShardProver, TamperFn, with_tamper};
use crate::tables::Table;
use crate::tables::fold::{COL_CLAIM, COL_EVALS, COL_NEXT, COL_R2, get_k, set_k};
use crate::tables::io::IO_WIDTH;

fn bench_mode() -> BallotMode {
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

struct Ballots {
    fixture: Arc<Fixture>,
    packages: Vec<Package>,
    weights: Vec<u64>,
    proofs: Vec<Vec<u8>>,
}

impl Ballots {
    fn shard(&self) -> Vec<ShardBallot<'_>> {
        self.packages
            .iter()
            .zip(&self.weights)
            .zip(&self.proofs)
            .map(|((package, weight), proof)| ShardBallot {
                package,
                weight: *weight,
                proof,
            })
            .collect()
    }
}

fn source() -> (Arc<Fixture>, Prover<LigeroPcs>) {
    let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
    let p = Prover::<LigeroPcs>::with_profile(f.policy.clone(), LIGERO_B4).unwrap();
    (f, p)
}

/// Three ballots of three voters, proved with Ligero B4 (the cheapest backend to prove).
fn ballots(p: &Prover<LigeroPcs>, f: &Arc<Fixture>) -> Ballots {
    let votes: [&[u64]; 3] = [
        &[3, 1, 0, 2, 3, 3, 0, 1],
        &[0, 0, 1, 1, 2, 2, 3, 3],
        &[1, 1, 1, 1, 0, 0, 0, 0],
    ];
    let weights = vec![7u64, 3, 10];
    let mut packages = Vec::new();
    let mut proofs = Vec::new();
    for (i, (v, w)) in votes.iter().zip(&weights).enumerate() {
        let (_, pkg, wit) = f.ballot(i, v, *w, &mut StdRng::seed_from_u64(10 + i as u64));
        proofs.push(p.prove(&pkg, &wit, *w).unwrap());
        packages.push(pkg);
    }
    Ballots {
        fixture: f.clone(),
        packages,
        weights,
        proofs,
    }
}

fn prover(k: usize) -> (ShardProver<LigeroPcs>, Ballots) {
    let (f, p) = source();
    let b = ballots(&p, &f);
    (ShardProver::new(p, k).unwrap(), b)
}

fn fold_air(sp: &ShardProver<LigeroPcs>) -> &crate::tables::fold::FoldAir {
    match sp.tables().first() {
        Some(Table::Fold(a)) => a.as_ref(),
        _ => panic!("table 0 is T_fold"),
    }
}

fn io_air(sp: &ShardProver<LigeroPcs>) -> &crate::tables::io::IoAir {
    match sp.tables().get(1) {
        Some(Table::Io(a)) => a,
        _ => panic!("table 1 is T_io"),
    }
}

fn prove_verify(sp: &ShardProver<LigeroPcs>, b: &Ballots) -> Result<(), ShardError> {
    let bytes = sp.prove(&b.shard())?;
    sp.verify(&bytes)
}

#[test]
fn roundtrip_three_ballots_in_a_shard_of_four() {
    let (sp, b) = prover(4);
    let bytes = sp.prove(&b.shard()).unwrap();
    sp.verify(&bytes).unwrap();
    eprintln!(
        "shard k=4 ({} ballots): {} rows per ballot, heights {:?}, proof {} bytes",
        b.proofs.len(),
        sp.schedule().rows_per_ballot(),
        sp.heights(),
        bytes.len()
    );
    // Another shape refuses the proof: heights are the verifier's, never the proof's.
    let (f, p) = source();
    let other = ShardProver::new(p, 64).unwrap();
    assert!(matches!(other.verify(&bytes), Err(ShardError::Stark(_))));
    drop(f);
}

#[test]
fn a_refused_source_proof_is_not_aggregated() {
    let (sp, mut b) = prover(4);
    b.proofs[1][40] ^= 0x01;
    match sp.prove(&b.shard()) {
        Err(ShardError::Source { index: 1, .. }) => {}
        other => panic!("not refused as ballot 1's source proof: {other:?}"),
    }
    assert!(matches!(sp.prove(&[]), Err(ShardError::Count)));
    let _ = &b.fixture;
}

/// The row of a middle round of `ZC-G` of ballot 0: degree 5, so no degree gate reads it.
fn zc_g_middle_row(sp: &ShardProver<LigeroPcs>) -> usize {
    let sc = sp
        .schedule()
        .sumchecks
        .iter()
        .position(|s| s.label == b"ZC-G-sc")
        .unwrap();
    fold_air(sp).row_of(0, sc, 3).unwrap()
}

/// The last row of ballot 0's first sumcheck (`ZC-F`, degree 4) and that sumcheck's io row.
fn zc_f_last(sp: &ShardProver<LigeroPcs>) -> (usize, usize) {
    let vars = sp.schedule().sumchecks[0].vars;
    (
        fold_air(sp).row_of(0, 0, vars - 1).unwrap(),
        io_air(sp).row_of(0, 0, true).unwrap(),
    )
}

fn set_io(t: &mut p3_matrix::dense::RowMajorMatrix<crate::config::Val>, row: usize, v: K) {
    let (a, b) = ballot_sumcheck_proof::field::k_to_base(v);
    t.values[row * IO_WIDTH] = a;
    t.values[row * IO_WIDTH + 1] = b;
}

/// SC-FOLD-SUM: a first-row claim that the round polynomial does not sum to (the io side
/// moved with it, so the bus balances).
#[test]
fn neg_fold_sum_first_claim_tamper_is_refused() {
    let (sp, b) = prover(4);
    let io_row = io_air(&sp).row_of(0, 0, false).unwrap();
    let tamper: TamperFn = Box::new(move |t| {
        let c = get_k(&t[0], 0, COL_CLAIM) + K::ONE;
        set_k(&mut t[0], 0, COL_CLAIM, c);
        set_io(&mut t[1], io_row, c);
    });
    let res = with_tamper(tamper, || prove_verify(&sp, &b));
    assert!(matches!(res, Err(ShardError::Stark(_))), "{res:?}");
}

#[test]
fn kill_fold_sum_off_passes_first_claim_tamper() {
    with_disabled(&["SC-FOLD-SUM"], || {
        let (sp, b) = prover(4);
        let io_row = io_air(&sp).row_of(0, 0, false).unwrap();
        let tamper: TamperFn = Box::new(move |t| {
            let c = get_k(&t[0], 0, COL_CLAIM) + K::ONE;
            set_k(&mut t[0], 0, COL_CLAIM, c);
            set_io(&mut t[1], io_row, c);
        });
        with_tamper(tamper, || prove_verify(&sp, &b)).unwrap();
    });
}

/// SC-FOLD-INTERP: a last row's folded value that is not the interpolation (the io side moved
/// with it).
fn interp_tamper(sp: &ShardProver<LigeroPcs>) -> TamperFn {
    let (row, io_row) = zc_f_last(sp);
    Box::new(move |t| {
        let n = get_k(&t[0], row, COL_NEXT) + K::ONE;
        set_k(&mut t[0], row, COL_NEXT, n);
        set_io(&mut t[1], io_row, n);
    })
}

#[test]
fn neg_fold_interp_tamper_is_refused() {
    let (sp, b) = prover(4);
    let res = with_tamper(interp_tamper(&sp), || prove_verify(&sp, &b));
    assert!(matches!(res, Err(ShardError::Stark(_))), "{res:?}");
}

#[test]
fn kill_fold_interp_off_passes_next_tamper() {
    with_disabled(&["SC-FOLD-INTERP"], || {
        let (sp, b) = prover(4);
        with_tamper(interp_tamper(&sp), || prove_verify(&sp, &b)).unwrap();
    });
}

/// SC-FOLD-POW: a wrong `r²` on a last row, with `next` recomputed from it so only the power
/// check sees the change.
fn pow_tamper(sp: &ShardProver<LigeroPcs>) -> TamperFn {
    let (row, io_row) = zc_f_last(sp);
    let air = fold_air(sp).clone();
    Box::new(move |t| {
        let r2 = get_k(&t[0], row, COL_R2);
        let bad = r2 + K::ONE;
        set_k(&mut t[0], row, COL_R2, bad);
        // next changes by (bad − r2) · Σ_j lagrange[j][2]·e_j.
        let mut term = K::ZERO;
        for j in 0..crate::tables::fold::EVALS {
            // lagrange[j][2] = coefficient of x² in L_j: recovered from L_j at three points
            // is heavier than reading the AIR; use the AIR's own evaluator instead.
            let e = get_k(&t[0], row, COL_EVALS + 2 * j);
            term += e * coeff_x2(&air, j);
        }
        let n = get_k(&t[0], row, COL_NEXT) + (bad - r2) * term;
        set_k(&mut t[0], row, COL_NEXT, n);
        set_io(&mut t[1], io_row, n);
    })
}

/// The `x²` coefficient of `L_j`, from `L_j` at `0, 1, 2, 3, 4, 5` by finite differences of
/// the Newton form: simpler, evaluate the AIR's `L_j` on six points and solve with the
/// inverse Vandermonde of the nodes, which the fold constants already encode as `L_m(x)`:
/// `coeff_x²(L_j) = Σ_m L_j(m)·[x²]L_m = [x²]L_j`, so just read `lagrange_at` and
/// differentiate twice at 0: `[x²] = L_j''(0)/2` by central differences in exact arithmetic
/// is not available on `K`; use the polynomial identity `[x²]p = Σ_m p(m)·[x²]L_m` with
/// `[x²]L_m` computed natively here.
fn coeff_x2(air: &crate::tables::fold::FoldAir, j: usize) -> K {
    // Lagrange basis on nodes 0..6: compute [x²]L_j directly.
    let nodes: Vec<K> = (0..crate::tables::fold::EVALS as u64)
        .map(K::from_u64)
        .collect();
    let mut poly = vec![K::ONE];
    let mut den = K::ONE;
    for (m, node) in nodes.iter().enumerate() {
        if m == j {
            continue;
        }
        let mut next = vec![K::ZERO; poly.len() + 1];
        for (i, c) in poly.iter().enumerate() {
            next[i + 1] += *c;
            next[i] -= *c * *node;
        }
        poly = next;
        den *= nodes[j] - *node;
    }
    let c = poly[2] * den.inverse();
    // Sanity against the AIR's evaluator at a point.
    let x = K::from_u64(11);
    let mut acc = K::ZERO;
    let mut pow = K::ONE;
    for coef in &poly {
        acc += *coef * pow;
        pow *= x;
    }
    assert_eq!(acc * den.inverse(), air.lagrange_at(j, x));
    c
}

#[test]
fn neg_fold_pow_tamper_is_refused() {
    let (sp, b) = prover(4);
    let res = with_tamper(pow_tamper(&sp), || prove_verify(&sp, &b));
    assert!(matches!(res, Err(ShardError::Stark(_))), "{res:?}");
}

#[test]
fn kill_fold_pow_off_passes_r2_tamper() {
    with_disabled(&["SC-FOLD-POW"], || {
        let (sp, b) = prover(4);
        with_tamper(pow_tamper(&sp), || prove_verify(&sp, &b)).unwrap();
    });
}

/// SC-FOLD-DEG: an extrapolated evaluation (`e_5` of a degree-4 row) off the sent polynomial,
/// with `next` recomputed so the interpolation check still holds.
fn deg_tamper(sp: &ShardProver<LigeroPcs>) -> TamperFn {
    let (row, io_row) = zc_f_last(sp);
    let air = fold_air(sp).clone();
    Box::new(move |t| {
        let r = get_k(&t[0], row, crate::tables::fold::COL_R);
        let e5 = get_k(&t[0], row, COL_EVALS + 2 * 5);
        set_k(&mut t[0], row, COL_EVALS + 2 * 5, e5 + K::ONE);
        let n = get_k(&t[0], row, COL_NEXT) + air.lagrange_at(5, r);
        set_k(&mut t[0], row, COL_NEXT, n);
        set_io(&mut t[1], io_row, n);
    })
}

#[test]
fn neg_fold_deg_tamper_is_refused() {
    let (sp, b) = prover(4);
    let res = with_tamper(deg_tamper(&sp), || prove_verify(&sp, &b));
    assert!(matches!(res, Err(ShardError::Stark(_))), "{res:?}");
}

#[test]
fn kill_fold_deg_off_passes_extrapolation_tamper() {
    with_disabled(&["SC-FOLD-DEG"], || {
        let (sp, b) = prover(4);
        with_tamper(deg_tamper(&sp), || prove_verify(&sp, &b)).unwrap();
    });
}

/// SC-FOLD-CHAIN: a middle row of `ZC-G` whose claim moves by Δ while `e_0`, `e_1` move so the
/// sum and the interpolation still hold: only the link from the previous row breaks.
fn chain_tamper(sp: &ShardProver<LigeroPcs>) -> TamperFn {
    let row = zc_g_middle_row(sp);
    let air = fold_air(sp).clone();
    Box::new(move |t| {
        let r = get_k(&t[0], row, crate::tables::fold::COL_R);
        let l0 = air.lagrange_at(0, r);
        let l1 = air.lagrange_at(1, r);
        let delta = K::from_u64(5);
        // δ0 + δ1 = Δ and δ0·L0 + δ1·L1 = 0.
        let d0 = -delta * l1 * (l0 - l1).inverse();
        let d1 = delta - d0;
        let c = get_k(&t[0], row, COL_CLAIM);
        set_k(&mut t[0], row, COL_CLAIM, c + delta);
        let e0 = get_k(&t[0], row, COL_EVALS);
        set_k(&mut t[0], row, COL_EVALS, e0 + d0);
        let e1 = get_k(&t[0], row, COL_EVALS + 2);
        set_k(&mut t[0], row, COL_EVALS + 2, e1 + d1);
    })
}

#[test]
fn neg_fold_chain_tamper_is_refused() {
    let (sp, b) = prover(4);
    let res = with_tamper(chain_tamper(&sp), || prove_verify(&sp, &b));
    assert!(matches!(res, Err(ShardError::Stark(_))), "{res:?}");
}

#[test]
fn kill_fold_chain_off_passes_claim_jump() {
    with_disabled(&["SC-FOLD-CHAIN"], || {
        let (sp, b) = prover(4);
        with_tamper(chain_tamper(&sp), || prove_verify(&sp, &b)).unwrap();
    });
}

/// The `sc_io` bus: a claim the io table provides that no fold row requires.
#[test]
fn neg_io_bus_mismatch_is_refused() {
    let (sp, b) = prover(4);
    let io_row = io_air(&sp).row_of(1, 2, false).unwrap();
    let tamper: TamperFn = Box::new(move |t| {
        let v = ballot_sumcheck_proof::field::base_to_k(
            t[1].values[io_row * IO_WIDTH],
            t[1].values[io_row * IO_WIDTH + 1],
        );
        set_io(&mut t[1], io_row, v + K::ONE);
    });
    let res = with_tamper(tamper, || prove_verify(&sp, &b));
    assert!(matches!(res, Err(ShardError::Stark(_))), "{res:?}");
}

/// Every check ID of STATEMENT.md has a negative and a kill test in this file.
#[test]
fn every_check_has_neg_and_kill() {
    let src = include_str!("statement_tests.rs");
    for id in ["SUM", "INTERP", "POW", "DEG", "CHAIN"] {
        let lower = id.to_lowercase();
        assert!(
            src.contains(&format!("fn neg_fold_{lower}_")),
            "{id}: negative test"
        );
        assert!(
            src.contains(&format!("fn kill_fold_{lower}_")),
            "{id}: kill test"
        );
        assert!(
            src.contains(&format!("\"SC-FOLD-{id}\"")),
            "{id}: kill switch used"
        );
    }
    assert!(src.contains("fn neg_io_bus_mismatch_is_refused"));
}

#[test]
fn k_inverse_sanity() {
    let x = K::from_u64(12345);
    assert_eq!(x * x.inverse(), K::ONE);
}

/// Sizes and times of a larger shard; `cargo test --release -p ballots-aggr-proof --
/// --ignored --nocapture bench_shard`.
#[test]
#[ignore]
fn bench_shard_of_64() {
    let (f, p) = source();
    let b = ballots(&p, &f);
    let k = 64;
    let t0 = std::time::Instant::now();
    let sp = ShardProver::new(p, k).unwrap();
    let setup = t0.elapsed();
    // Repeat the three ballots to fill the shard.
    let mut shard = Vec::with_capacity(k);
    for i in 0..k {
        let j = i % b.proofs.len();
        shard.push(ShardBallot {
            package: &b.packages[j],
            weight: b.weights[j],
            proof: &b.proofs[j],
        });
    }
    let t1 = std::time::Instant::now();
    let bytes = sp.prove(&shard).unwrap();
    let prove = t1.elapsed();
    let t2 = std::time::Instant::now();
    sp.verify(&bytes).unwrap();
    let verify = t2.elapsed();
    eprintln!(
        "shard k={k}: {} rows per ballot, heights {:?}, setup {setup:?}, prove {prove:?} (incl. {k} native re-verifications), verify {verify:?}, proof {} bytes",
        sp.schedule().rows_per_ballot(),
        sp.heights(),
        bytes.len()
    );
}

#[test]
fn public_words_have_the_fixed_length_and_bind_the_shape() {
    use crate::shard::{PUBLIC_WORDS, public_words};
    let a = public_words(0x6A, 4, 60);
    assert_eq!(a.len(), PUBLIC_WORDS);
    assert_ne!(a, public_words(0x6A, 8, 60));
    assert_ne!(a, public_words(0x69, 4, 60));
    assert_ne!(a, public_words(0x6A, 4, 61));
    assert!(
        crate::DOMAIN.len() <= 7 * (PUBLIC_WORDS - 5),
        "the domain fits its words"
    );
}
