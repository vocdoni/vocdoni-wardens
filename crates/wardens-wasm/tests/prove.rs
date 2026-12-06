//! `prove_bytes`: its proofs pass the hub's verifier, and bad inputs return `Err`.

use std::sync::Arc;

use ballot::mode::BallotMode;
use ballot::testing::{Fixture, fixture};
use ballot::witness::encode_witness;
use ballot_stark_wasm::{prove_bytes, prove_timed};
use circuit::circuit::ElectionCircuit;
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_protocol::package::parse_package;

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

/// policy, package, witness and credential bytes of voter 0.
fn inputs(f: &Fixture) -> [Vec<u8>; 4] {
    let (package, _, w) = f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(5));
    [
        f.policy.encode(),
        package,
        encode_witness(&w).to_vec(),
        f.credential(0, WEIGHT).to_bytes(),
    ]
}

fn prove(i: &[Vec<u8>; 4]) -> Result<Vec<u8>, String> {
    prove_bytes(&i[0], &i[1], &i[2], &i[3])
}

#[test]
fn proof_round_trips_through_the_hub_verifier() {
    let f = fx();
    let i = inputs(&f);
    let c = ElectionCircuit::new(f.policy.clone()).unwrap();
    let pkg = parse_package(&f.policy.wardens, &i[1]).unwrap();
    let cold = prove_timed(&i[0], &i[1], &i[2], &i[3], &|| 0.0).unwrap();
    let warm = prove_timed(&i[0], &i[1], &i[2], &i[3], &|| 0.0).unwrap();
    assert!(!cold.1.cached && warm.1.cached);
    for proof in [&cold.0, &warm.0] {
        c.verify(&pkg, proof).unwrap();
    }
    // Another package of the same voter does not take this proof.
    let (_, other, _) = f.ballot(0, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(6));
    assert!(c.verify(&other, &cold.0).is_err());
}

#[test]
fn bad_inputs_are_errors() {
    let f = fx();
    let good = inputs(&f);
    let edit = |k: usize, g: &dyn Fn(&mut Vec<u8>)| {
        let mut i = good.clone();
        g(&mut i[k]);
        i
    };
    let mut cases = vec![
        ("empty policy", edit(0, &|b| b.clear())),
        ("truncated policy", edit(0, &|b| b.truncate(b.len() - 1))),
        ("policy trailing byte", edit(0, &|b| b.push(0))),
        ("short package", edit(1, &|b| b.truncate(b.len() - 1))),
        ("package handle", edit(1, &|b| b[40] ^= 1)),
        ("package nonce", edit(1, &|b| b[70] ^= 1)),
        ("witness version", edit(2, &|b| b[0] ^= 0xff)),
        ("witness truncated", edit(2, &|b| b.truncate(b.len() / 2))),
        ("witness sk_v", edit(2, &|b| b[40] ^= 1)),
        ("witness rho", edit(2, &|b| b[70] ^= 1)),
        ("witness coefficient", edit(2, &|b| b[100] ^= 1)),
        ("credential length", edit(3, &|b| b.truncate(b.len() - 1))),
        (
            "credential signature",
            edit(3, &|b| *b.last_mut().unwrap() ^= 1),
        ),
        ("credential weight", edit(3, &|b| b[64] = 4)),
    ];
    // Credential of another voter; witness of another package.
    let (_, _, w1) = f.ballot(1, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(7));
    let mut other = good.clone();
    other[3] = f.credential(1, WEIGHT).to_bytes();
    cases.push(("credential of another voter", other));
    let mut other = good.clone();
    other[2] = encode_witness(&w1).to_vec();
    cases.push(("witness of another package", other));
    for (name, i) in &cases {
        assert!(prove(i).is_err(), "{name}");
    }
    prove(&good).unwrap();
}
