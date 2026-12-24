# ballots-aggr-proof

One batch STARK over the verification of many `ballot-sumcheck-proof` proofs. A shard of `k`
ballots of one election becomes one proof whose tables replay the source verifier; a full
election is a few shards, checked natively or, later, under one root. `STATEMENT.md` is the
exact statement, the tables and the status of each check, and its "Status" section the plan
of the remaining tables.

This is the first milestone. In-circuit today: every sumcheck round of every ballot (the
`SC-FOLD-*` checks), the bus that hands each sumcheck its claim and takes its final value, and
the shard's domain, versions and shape in the transcript. Not yet in-circuit: the source
transcript (Blake3), the terminal identities of each sumcheck, the PCS openings and the
public-values binding. Until those land a shard proof does not stand on its own: the io
table's claims are the prover's, so the proof shows that the prover knows round polynomials
that fold consistently, not that the ballot proofs verify. The native re-verification the
shard prover runs on every ballot is what refuses a bad proof today.

## Prove and verify

```rust
use ballots_aggr_proof::shard::{ShardBallot, ShardProver};
use ballot_sumcheck_proof::config::LIGERO_B4;
use ballot_sumcheck_proof::pcs::ligero::LigeroPcs;
use ballot_sumcheck_proof::prover::Prover;

let source = Prover::<LigeroPcs>::with_profile(policy, LIGERO_B4)?;
let shard = ShardProver::new(source, 64)?;             // shards of up to 64 ballots
let bytes = shard.prove(&[ShardBallot { package: &pkg, weight, proof: &proof }])?;
shard.verify(&bytes)?;
```

The source profile fixes the schedule: a multilinear backend (Basefold, Ligero, WHIR) adds
the collapse sumcheck, FRI does not. The shard verifier takes the table heights from the
policy, the backend and `k`, never from the proof.

## Test and lint

```sh
cargo test --release -p ballots-aggr-proof --locked
cargo test --release -p ballots-aggr-proof --locked -- --ignored --nocapture bench_shard
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

`BENCHMARK.md` has the measured shards of 10 to 50,000 distinct ballots (`examples/bench.rs`,
`--features parallel`, 32 threads): on the `bench` fixture with Ligero B4 source proofs, a
shard of 1,000 ballots takes 0.50 s to aggregate (0.19 s of native re-verification, 0.31 s
of STARK) and one of 50,000 takes 34 s (11 s and 22 s); they verify in 1.5 and 2.3 ms and
are 172 and 284 KB. Memory peaks at 14 GiB for 10,000 ballots and 58 GiB for 50,000.
