//! `prove_bytes`: its proofs pass the hub's verifier, bad inputs return `Err`, and the known
//! answers `lattice_kat` runs under wasm32 pass natively.

use std::sync::Arc;

use ballot_stark_wasm::{
    lattice_kat, prove_bytes, prove_bytes_wiping, prove_timed, prove_timed_wiping,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::{Fixture, fixture};
use wardens_ballot::witness::encode_witness;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_protocol::package::parse_full_package;

const VOTES: [u64; 4] = [3, 0, 2, 1];
const WEIGHT: u64 = 3;

fn fx() -> Arc<Fixture> {
    let mode = BallotMode {
        num_fields: 4,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 12,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    };
    fixture(3, 2, mode, 10, 4, 21)
}

/// policy, package and witness bytes of voter 0 and its weight.
#[derive(Clone)]
struct Inputs {
    bytes: [Vec<u8>; 3],
    weight: u64,
}

fn inputs(f: &Fixture) -> Inputs {
    let (package, _, w) = f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(5));
    Inputs {
        bytes: [f.policy.encode(), package, encode_witness(&w).to_vec()],
        weight: WEIGHT,
    }
}

fn prove(i: &Inputs) -> Result<Vec<u8>, String> {
    prove_bytes(&i.bytes[0], &i.bytes[1], &i.bytes[2], i.weight)
}

#[test]
fn proof_round_trips_through_the_hub_verifier() {
    let f = fx();
    let Inputs { bytes: i, weight } = inputs(&f);
    let c = ElectionCircuit::new(f.policy.clone()).unwrap();
    let pkg = parse_full_package(&f.policy.wardens, &i[1])
        .unwrap()
        .package;
    let cold = prove_timed(&i[0], &i[1], &i[2], weight, &|| 0.0).unwrap();
    let warm = prove_timed(&i[0], &i[1], &i[2], weight, &|| 0.0).unwrap();
    assert!(!cold.1.cached && warm.1.cached);
    for proof in [&cold.0, &warm.0] {
        c.verify(&pkg, weight, proof).unwrap();
    }
    // Another package of the same voter, or another weight, does not take this proof.
    let (_, other, _) = f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(6));
    assert!(c.verify(&other, weight, &cold.0).is_err());
    assert!(c.verify(&pkg, weight + 1, &cold.0).is_err());
}

#[test]
fn bad_inputs_are_errors() {
    let f = fx();
    let good = inputs(&f);
    let edit = |k: usize, g: &dyn Fn(&mut Vec<u8>)| {
        let mut i = good.clone();
        g(&mut i.bytes[k]);
        i
    };
    let weight = |w: u64| Inputs {
        weight: w,
        ..good.clone()
    };
    let mut cases = vec![
        ("empty policy", edit(0, &|b| b.clear())),
        ("truncated policy", edit(0, &|b| b.truncate(b.len() - 1))),
        ("policy trailing byte", edit(0, &|b| b.push(0))),
        ("short package", edit(1, &|b| b.truncate(b.len() - 1))),
        ("package nonce", edit(1, &|b| b[70] ^= 1)),
        ("witness version", edit(2, &|b| b[0] ^= 0xff)),
        ("witness truncated", edit(2, &|b| b.truncate(b.len() / 2))),
        ("witness coefficient", edit(2, &|b| b[40] ^= 1)),
        ("witness seed", edit(2, &|b| *b.last_mut().unwrap() ^= 1)),
        ("weight 0", weight(0)),
        ("weight the lanes were not packed with", weight(WEIGHT + 1)),
        ("weight above max_weight", weight(f.policy.max_weight + 1)),
    ];
    // Witness of another package.
    let (_, _, w1) = f.ballot(1, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(7));
    let mut other = good.clone();
    other.bytes[2] = encode_witness(&w1).to_vec();
    cases.push(("witness of another package", other));
    for (name, i) in &cases {
        assert!(prove(i).is_err(), "{name}");
    }
    // A weight other than the package's is refused before any proving.
    for w in [0, WEIGHT - 1, WEIGHT + 1] {
        let e = prove(&weight(w)).unwrap_err();
        assert!(e.contains("is not the package's weight 3"), "{e}");
    }
    prove(&good).unwrap();
}

/// The browser entry points zero the witness bytes they are given, on success and on error.
#[test]
fn witness_bytes_are_zeroed_after_proving() {
    let f = fx();
    let Inputs { bytes: i, weight } = inputs(&f);
    let c = ElectionCircuit::new(f.policy.clone()).unwrap();
    let pkg = parse_full_package(&f.policy.wardens, &i[1])
        .unwrap()
        .package;
    let mut w = i[2].clone();
    let proof = prove_bytes_wiping(&i[0], &i[1], &mut w, weight).unwrap();
    c.verify(&pkg, weight, &proof).unwrap();
    assert!(w.iter().all(|&b| b == 0));
    let mut w = i[2].clone();
    prove_timed_wiping(&i[0], &i[1], &mut w, weight, &|| 0.0).unwrap();
    assert!(w.iter().all(|&b| b == 0));
    let mut w = i[2].clone();
    assert!(prove_bytes_wiping(&i[0], &i[1], &mut w, weight + 1).is_err());
    assert!(w.iter().all(|&b| b == 0));
    let mut w = i[2].clone();
    w.truncate(w.len() / 2);
    assert!(prove_bytes_wiping(&i[0], &i[1], &mut w, weight).is_err());
    assert!(w.iter().all(|&b| b == 0));
}

#[test]
fn known_answers_pass_natively() {
    assert_eq!(lattice_kat(), "ok");
}
