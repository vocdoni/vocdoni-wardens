//! Negative and kill tests of every check (STATEMENT.md "Tests"): a tamper that breaks one
//! check alone is refused, and accepted once that check is switched off. Tampers are built by
//! re-executing the program with overridden wires, so the bus stays balanced and only the
//! intended gates lie.

use std::collections::HashMap;
use std::sync::Arc;

use ballot_sumcheck_proof::config::LIGERO_B4;
use ballot_sumcheck_proof::field::K;
use ballot_sumcheck_proof::pcs::ligero::LigeroPcs;
use ballot_sumcheck_proof::prover::Prover;
use ballots_aggr_proof::shard::{ShardBallot, ShardProver};
use p3_field::{Field, PrimeCharacteristicRing};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::{Fixture, fixture_with_census};

use crate::groups::with_disabled;
use crate::program::{Op, Program, ProgramError};
use crate::replay::replay;
use crate::root::{RootError, RootProver, TamperFn, with_tamper};
use crate::tables::Table;
use crate::tables::gate::{COL_A, get_k, set_k};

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

struct Child {
    _fixture: Arc<Fixture>,
    shard: ShardProver<LigeroPcs>,
    /// Three shard proofs: of ballots {0,1,2}, {0,1} and {2}.
    proofs: Vec<Vec<u8>>,
}

fn child() -> Child {
    let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
    let source = Prover::<LigeroPcs>::with_profile(f.policy.clone(), LIGERO_B4).unwrap();
    let votes: [&[u64]; 3] = [
        &[3, 1, 0, 2, 3, 3, 0, 1],
        &[0, 0, 1, 1, 2, 2, 3, 3],
        &[1, 1, 1, 1, 0, 0, 0, 0],
    ];
    let weights = [7u64, 3, 10];
    let mut packages = Vec::new();
    let mut ballot_proofs = Vec::new();
    for (i, (v, w)) in votes.iter().zip(&weights).enumerate() {
        let (_, pkg, wit) = f.ballot(i, v, *w, &mut StdRng::seed_from_u64(10 + i as u64));
        ballot_proofs.push(source.prove(&pkg, &wit, *w).unwrap());
        packages.push(pkg);
    }
    let shard = ShardProver::new(source, 4).unwrap();
    let mut proofs = Vec::new();
    for subset in [vec![0usize, 1, 2], vec![0, 1], vec![2]] {
        let ballots: Vec<ShardBallot<'_>> = subset
            .iter()
            .map(|&i| ShardBallot {
                package: &packages[i],
                weight: weights[i],
                proof: &ballot_proofs[i],
            })
            .collect();
        proofs.push(shard.prove(&ballots).unwrap());
    }
    Child {
        _fixture: f,
        shard,
        proofs,
    }
}

fn refs(c: &Child) -> Vec<&[u8]> {
    c.proofs.iter().map(Vec::as_slice).collect()
}

fn program_of<'a>(root: &'a RootProver<'_, LigeroPcs>) -> &'a Program {
    match root.tables().first() {
        Some(Table::Gate(a)) => &a.program,
        None => panic!("table 0 is T_gate"),
    }
}

/// Honest inputs of shard proof `index`.
fn inputs_of(c: &Child, root: &RootProver<'_, LigeroPcs>, index: usize) -> Vec<K> {
    let proof = c.shard.decode(&c.proofs[index]).unwrap();
    let opening = replay(
        c.shard.config(),
        c.shard.tables(),
        c.shard.common(),
        &c.shard.public_values(),
        &proof,
    )
    .unwrap();
    program_of(root).input_values(&opening).unwrap()
}

/// Which gates read each wire.
fn consumers(p: &Program) -> Vec<Vec<usize>> {
    let mut out = vec![Vec::new(); p.gates.len()];
    for (i, g) in p.gates.iter().enumerate() {
        match g.op {
            Op::Input | Op::Const => {}
            Op::Inv | Op::Assert => out[g.a].push(i),
            Op::Add | Op::Sub | Op::Mul => {
                out[g.a].push(i);
                out[g.b].push(i);
            }
        }
    }
    out
}

#[test]
fn program_identity_holds_on_honest_openings_and_fails_on_a_tampered_one() {
    let c = child();
    let root = RootProver::new(&c.shard, 3).unwrap();
    let p = program_of(&root);
    for index in 0..c.proofs.len() {
        let inputs = inputs_of(&c, &root, index);
        p.execute(&inputs).unwrap();
        // ζ is the first input gate; a trace opening is any later one.
        let mut bad = inputs.clone();
        bad[0] += K::ONE;
        assert!(matches!(p.execute(&bad), Err(ProgramError::Assert(_))));
        let mut bad = inputs.clone();
        bad[5] += K::ONE;
        assert!(matches!(p.execute(&bad), Err(ProgramError::Assert(_))));
    }
    eprintln!(
        "program: {} gates, {} inputs, {} asserts",
        p.len(),
        p.inputs.len(),
        p.gates.iter().filter(|g| g.op == Op::Assert).count()
    );
}

#[test]
fn roundtrip_three_shard_proofs_in_a_root_of_three() {
    let c = child();
    let root = RootProver::new(&c.shard, 3).unwrap();
    let bytes = root.prove(&refs(&c)).unwrap();
    root.verify(&bytes).unwrap();
    eprintln!(
        "root n=3: {} gates per shard, heights {:?}, proof {} bytes",
        program_of(&root).len(),
        root.heights(),
        bytes.len()
    );
    // Another shape refuses the proof, and a root takes exactly its n proofs.
    let other = RootProver::new(&c.shard, 16).unwrap();
    assert!(matches!(other.verify(&bytes), Err(RootError::Stark(_))));
    assert!(matches!(
        RootProver::new(&c.shard, 2).unwrap().prove(&refs(&c)),
        Err(RootError::Count)
    ));
}

#[test]
fn a_refused_shard_proof_is_not_aggregated() {
    let mut c = child();
    c.proofs[1][200] ^= 0x01;
    let root = RootProver::new(&c.shard, 3).unwrap();
    match root.prove(&refs(&c)) {
        Err(RootError::Shard { index: 1, .. }) => {}
        other => panic!("not refused as shard proof 1: {other:?}"),
    }
    assert!(matches!(root.prove(&[]), Err(RootError::Count)));
}

/// Wires of shard proof 0 with `overrides`, as a one-shard root input.
fn wires_with(
    c: &Child,
    root: &RootProver<'_, LigeroPcs>,
    overrides: &HashMap<usize, K>,
) -> Vec<Vec<K>> {
    let inputs = inputs_of(c, root, 0);
    vec![program_of(root).execute_with(&inputs, overrides).unwrap()]
}

/// GATE-ASSERT: a tampered ζ, every gate honest from it, so only the identity fails.
fn assert_tamper(c: &Child, root: &RootProver<'_, LigeroPcs>) -> Vec<Vec<K>> {
    let inputs = inputs_of(c, root, 0);
    let mut o = HashMap::new();
    o.insert(0usize, inputs[0] + K::ONE);
    // `execute_with` does not run the assert on an overridden path's end: build the wires
    // by hand so the failing assert is in the trace.
    let p = program_of(root);
    let wires = execute_lenient(p, &inputs, &o);
    vec![wires]
}

/// `execute_with` that records a failing assert instead of stopping.
fn execute_lenient(p: &Program, inputs: &[K], overrides: &HashMap<usize, K>) -> Vec<K> {
    let mut wires: Vec<K> = Vec::with_capacity(p.len());
    let mut next = 0usize;
    for (i, g) in p.gates.iter().enumerate() {
        let r = |w: usize| wires[w];
        let v = match overrides.get(&i) {
            Some(v) => {
                if g.op == Op::Input {
                    next += 1;
                }
                *v
            }
            None => match g.op {
                Op::Input => {
                    let v = inputs[next];
                    next += 1;
                    v
                }
                Op::Const => g.konst,
                Op::Add => r(g.a) + r(g.b),
                Op::Sub => r(g.a) - r(g.b),
                Op::Mul => r(g.a) * r(g.b),
                Op::Inv => r(g.a).inverse(),
                Op::Assert => K::ZERO,
            },
        };
        wires.push(v);
    }
    wires
}

#[test]
fn neg_gate_assert_tampered_zeta_is_refused() {
    let c = child();
    let root = RootProver::new(&c.shard, 1).unwrap();
    let w = assert_tamper(&c, &root);
    let res = root.prove_wires(&w).and_then(|b| root.verify(&b));
    assert!(matches!(res, Err(RootError::Stark(_))), "{res:?}");
}

#[test]
fn kill_gate_assert_off_passes_tampered_zeta() {
    with_disabled(&["GATE-ASSERT"], || {
        let c = child();
        let root = RootProver::new(&c.shard, 1).unwrap();
        let w = assert_tamper(&c, &root);
        let b = root.prove_wires(&w).unwrap();
        root.verify(&b).unwrap();
    });
}

/// A gate `g1` of `first`, with one consumer of `middle`, itself with one consumer of
/// `first`: the fold chain `acc·α` / `+ c` gives both patterns.
fn chain(p: &Program, first: Op, middle: Op) -> (usize, usize) {
    let cons = consumers(p);
    for (g1, g) in p.gates.iter().enumerate() {
        if g.op != first || cons[g1].len() != 1 {
            continue;
        }
        let m = cons[g1][0];
        if p.gates[m].op != middle || cons[m].len() != 1 {
            continue;
        }
        let g2 = cons[m][0];
        if p.gates[g2].op == first {
            return (g1, g2);
        }
    }
    panic!("no {first:?}-{middle:?}-{first:?} chain in the program");
}

/// Tampers `g1` by one and restores the honest value at `g2`: only the two gates of that
/// operation lie, everything between them is recomputed and everything after is honest.
fn chain_tamper(c: &Child, root: &RootProver<'_, LigeroPcs>, first: Op, middle: Op) -> Vec<Vec<K>> {
    let p = program_of(root);
    let (g1, g2) = chain(p, first, middle);
    let honest = p.execute(&inputs_of(c, root, 0)).unwrap();
    let mut o = HashMap::new();
    o.insert(g1, honest[g1] + K::ONE);
    o.insert(g2, honest[g2]);
    wires_with(c, root, &o)
}

#[test]
fn neg_gate_add_chain_tamper_is_refused() {
    let c = child();
    let root = RootProver::new(&c.shard, 1).unwrap();
    let w = chain_tamper(&c, &root, Op::Add, Op::Mul);
    let res = root.prove_wires(&w).and_then(|b| root.verify(&b));
    assert!(matches!(res, Err(RootError::Stark(_))), "{res:?}");
}

#[test]
fn kill_gate_add_off_passes_chain_tamper() {
    with_disabled(&["GATE-ADD"], || {
        let c = child();
        let root = RootProver::new(&c.shard, 1).unwrap();
        let w = chain_tamper(&c, &root, Op::Add, Op::Mul);
        let b = root.prove_wires(&w).unwrap();
        root.verify(&b).unwrap();
    });
}

#[test]
fn neg_gate_mul_chain_tamper_is_refused() {
    let c = child();
    let root = RootProver::new(&c.shard, 1).unwrap();
    let w = chain_tamper(&c, &root, Op::Mul, Op::Add);
    let res = root.prove_wires(&w).and_then(|b| root.verify(&b));
    assert!(matches!(res, Err(RootError::Stark(_))), "{res:?}");
}

#[test]
fn kill_gate_mul_off_passes_chain_tamper() {
    with_disabled(&["GATE-MUL"], || {
        let c = child();
        let root = RootProver::new(&c.shard, 1).unwrap();
        let w = chain_tamper(&c, &root, Op::Mul, Op::Add);
        let b = root.prove_wires(&w).unwrap();
        root.verify(&b).unwrap();
    });
}

/// The operand wires of every `Assert` gate: one identity per child table.
fn asserts(p: &Program) -> Vec<usize> {
    p.gates
        .iter()
        .filter(|g| g.op == Op::Assert)
        .map(|g| g.a)
        .collect()
}

/// Every identity's value when the gates in `over` are overridden (everything else honest).
fn identities_with(p: &Program, inputs: &[K], over: &[(usize, K)]) -> Vec<K> {
    let o: HashMap<usize, K> = over.iter().copied().collect();
    let wires = execute_lenient(p, inputs, &o);
    asserts(p).iter().map(|&w| wires[w]).collect()
}

/// Two gates of one operation whose outputs enter the identities linearly and in proportion:
/// `g1` moves by one and `g2` compensates, so every identity still holds and only those two
/// gates lie. Returns the overrides.
fn compensating_pair(p: &Program, inputs: &[K], candidates: &[usize]) -> HashMap<usize, K> {
    let honest = p.execute(inputs).unwrap();
    let effect = |g: usize, d: K| identities_with(p, inputs, &[(g, honest[g] + d)]);
    let usable: Vec<(usize, Vec<K>)> = candidates
        .iter()
        .copied()
        .map(|g| (g, effect(g, K::ONE)))
        .filter(|(g, e1)| {
            e1.iter().any(|v| *v != K::ZERO)
                && effect(*g, K::TWO) == e1.iter().map(|v| v.double()).collect::<Vec<_>>()
        })
        .collect();
    for (i, (g1, e1)) in usable.iter().enumerate() {
        for (g2, e2) in usable.iter().skip(i + 1) {
            let Some(k) = e2.iter().position(|v| *v != K::ZERO) else {
                continue;
            };
            let eps = -e1[k] * e2[k].inverse();
            let over: HashMap<usize, K> = [(*g1, honest[*g1] + K::ONE), (*g2, honest[*g2] + eps)]
                .into_iter()
                .collect();
            if p.execute_with(inputs, &over).is_ok() {
                return over;
            }
        }
    }
    panic!("no compensating pair among {} candidates", candidates.len());
}

fn pair_tamper(c: &Child, root: &RootProver<'_, LigeroPcs>, op: Op) -> Vec<Vec<K>> {
    let p = program_of(root);
    let inputs = inputs_of(c, root, 0);
    let candidates: Vec<usize> = p
        .gates
        .iter()
        .enumerate()
        .filter(|(_, g)| g.op == op)
        .map(|(i, _)| i)
        .collect();
    let o = compensating_pair(p, &inputs, &candidates);
    vec![p.execute_with(&inputs, &o).unwrap()]
}

#[test]
fn neg_gate_inv_compensated_pair_is_refused() {
    let c = child();
    let root = RootProver::new(&c.shard, 1).unwrap();
    let w = pair_tamper(&c, &root, Op::Inv);
    let res = root.prove_wires(&w).and_then(|b| root.verify(&b));
    assert!(matches!(res, Err(RootError::Stark(_))), "{res:?}");
}

#[test]
fn kill_gate_inv_off_passes_compensated_pair() {
    with_disabled(&["GATE-INV"], || {
        let c = child();
        let root = RootProver::new(&c.shard, 1).unwrap();
        let w = pair_tamper(&c, &root, Op::Inv);
        let b = root.prove_wires(&w).unwrap();
        root.verify(&b).unwrap();
    });
}

#[test]
fn neg_gate_const_compensated_pair_is_refused() {
    let c = child();
    let root = RootProver::new(&c.shard, 1).unwrap();
    let w = pair_tamper(&c, &root, Op::Const);
    let res = root.prove_wires(&w).and_then(|b| root.verify(&b));
    assert!(matches!(res, Err(RootError::Stark(_))), "{res:?}");
}

#[test]
fn kill_gate_const_off_passes_compensated_pair() {
    with_disabled(&["GATE-CONST"], || {
        let c = child();
        let root = RootProver::new(&c.shard, 1).unwrap();
        let w = pair_tamper(&c, &root, Op::Const);
        let b = root.prove_wires(&w).unwrap();
        root.verify(&b).unwrap();
    });
}

/// The wire bus: an operand cell changed in the trace without its provider.
#[test]
fn neg_wire_bus_mismatch_is_refused() {
    let c = child();
    let root = RootProver::new(&c.shard, 3).unwrap();
    let p = program_of(&root);
    let row = p.gates.iter().position(|g| g.op == Op::Add).unwrap();
    let tamper: TamperFn = Box::new(move |t| {
        let v = get_k(&t[0], row, COL_A) + K::ONE;
        set_k(&mut t[0], row, COL_A, v);
    });
    let res = with_tamper(tamper, || {
        root.prove(&refs(&c)).and_then(|b| root.verify(&b))
    });
    assert!(matches!(res, Err(RootError::Stark(_))), "{res:?}");
}

#[test]
fn every_check_has_neg_and_kill() {
    let src = include_str!("statement_tests.rs");
    for id in ["ADD", "MUL", "INV", "ASSERT", "CONST"] {
        let lower = id.to_lowercase();
        assert!(
            src.contains(&format!("fn neg_gate_{lower}_")),
            "{id}: negative test"
        );
        assert!(
            src.contains(&format!("fn kill_gate_{lower}_")),
            "{id}: kill test"
        );
        assert!(
            src.contains(&format!("\"GATE-{id}\"")),
            "{id}: kill switch used"
        );
    }
    assert!(src.contains("fn neg_wire_bus_mismatch_is_refused"));
}
