# ballots-root-proof

The second recursion level over the ballot sumcheck proofs: one batch STARK over `n` shard
proofs of [`ballots-aggr-proof`](../ballots-aggr-proof/README.md). Level one verifies `k`
`ballot-sumcheck-proof` proofs in one Plonky3 proof; this crate verifies `n` of those Plonky3
proofs in one more. `STATEMENT.md` is the exact statement, the gate program, the table and the
status of each check.

This is the first milestone, built the same way as level one's. In-circuit today: for every
shard proof and each of its tables, the batch-STARK verifier's field arithmetic at the
out-of-domain point: the Lagrange selectors, the α-folded constraints with the LogUp ones, the
quotient recomposition from the chunk openings and the final identity, as a gate program
compiled once per shard shape from Plonky3's own symbolic constraints. Not yet in-circuit: the
Merkle paths, the FRI folds and the Blake3 transcript, so the openings and challenges the gates
consume are inputs the prover supplies, taken from a native replay of the shard transcript. The
root prover runs the shard verifier on every shard proof first and refuses a bad one; the proof
alone does not yet.

## Prove and verify

```rust
use ballots_aggr_proof::shard::ShardProver;
use ballots_root_proof::root::RootProver;

let shard: ShardProver<LigeroPcs> = /* the shard shape every proof was made with */;
let root = RootProver::new(&shard, 3)?;          // exactly three shard proofs per root
let bytes = root.prove(&[&p0, &p1, &p2])?;
root.verify(&bytes)?;
```

A root holds exactly its `n` shard proofs: an empty slot has no valid rows, since a constant or
inverse gate cannot hold on zeros. The verifier takes the table height and the public words
from the shard shape and `n`, never from the proof.

## Test and lint

```sh
cargo test --release -p ballots-root-proof --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

At the `bench` shape (ν = 5, Ligero B4 ballot proofs, shards of 4) the program is 594 gates per
shard proof; a root over three shard proofs is a 2,048-row table and a 93 KB proof.
`BENCHMARK.md` has the measured roots of 10 to 1,000 shard proofs (`examples/root_bench.rs`,
`--features parallel`).
