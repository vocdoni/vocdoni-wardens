# Benchmark: one root over 10 to 1,000 shard proofs

Measured on 2026-12-22 on the working tree over commit `4d18cfb`, with the `parallel` feature.
One root per run holds every shard proof (`n` = number of shard proofs), each shard proof over
`k = 8` distinct ballot proofs, so each row is one root proof over `n` shard proofs over `8n`
ballot proofs. The root's cost does not depend on `k`: the gate program is fixed by the shard
shape, and `k` only changes a few domain constants. The root proof is the first milestone's:
the batch verifier's field arithmetic is in-circuit, the openings and challenges it consumes
are not yet bound (STATEMENT.md "Status"), so these figures are the floor of the full
statement.

## Machine and method

| Item | Value |
|---|---|
| CPU | AMD Ryzen 9 5900XT 16-Core Processor, 32 threads, 62 GiB of RAM |
| Toolchain | rustc 1.99.1 (58cf8f9c3 2026-10-13), release profile (`lto = "fat"`), `--features parallel` |
| Threads | rayon's default, 32; one process per `n`; peak RSS from `/proc/self/status` `VmHWM` |
| Ballot proofs | `ballot-sumcheck-proof`, Ligero `B4`, `bench` fixture at ν = 5, θ = 3, n = 8, L = 2, `8n` distinct ballots, proved in parallel |
| Shard proofs | `ballots-aggr-proof`, `ShardProver::new(source, 8)`, profile `P16X4`, `n` shards proved in parallel |
| Root | `RootProver::new(&shard, n)`, profile `P16X4`; 598 gates per shard proof at this shape |
| Runs | 3 STARK prove and verify runs per `n`, the median |

Commands:

```sh
cargo build --release -p ballots-root-proof --features parallel --example root_bench
for n in 10 100 1000; do target/release/examples/root_bench $n 8 3; done
```

`root_bench <n> [k] [repeats]` prints one line per run: the time to make the ballot proofs and
the shard proofs (not part of the root), the root setup, the root's native pass over the `n`
shard proofs (shard verification, transcript replay, program execution), the STARK alone
(`prove_wires`, after the shard proofs are dropped), the verify, the proof size, the table
height and the peak RSS.

## Results

| shard proofs | ballot proofs | gate rows per shard proof | table height | setup | native pass (verify, replay, execute) | STARK prove | root prove (native + STARK) | verify | root proof | shard proofs replaced | peak RSS |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 10 | 80 | 598 | 8,192 | 7 ms | 2 ms | 25 ms | 27 ms | 1.1 ms | 122 KB | 0.8 MB | 475 MiB |
| 100 | 800 | 598 | 65,536 | 59 ms | 8 ms | 168 ms | 176 ms | 1.4 ms | 166 KB | 8.0 MB | 1.3 GiB |
| 1,000 | 8,000 | 598 | 1,048,576 | 0.97 s | 65 ms | 3.02 s | 3.09 s | 1.9 ms | 238 KB | 80 MB | 12.0 GiB |

Per shard proof at 1,000: 65 µs of native verification and replay, 3 ms of STARK proving. The
root over 1,000 shard proofs is 238 KB and verifies in 1.9 ms, against 80 MB of shard proofs
that verify in about 65 ms on 32 threads, themselves standing for 8,000 ballot proofs.

## Reading the numbers

The gate table is six main columns wide, so its STARK is cheap per row, about 3 µs on 32
threads, and the root's cost is the program length times `n`: 598 gates per shard proof of two
tables at the bench shape, 1,048,576 rows at 1,000. The native pass is small because the shard
verifier is one batch-STARK verification per shard proof, 1 ms, in parallel.

Verification is one batch-STARK verification: 1.1 to 1.9 ms. Proof size grows with the log of
the height, 122 to 238 KB. Memory is about 11 KB per row, as the shard crate's tables, 12 GiB
at a million rows; the figure before the root, 2.5 GiB at 1,000, is the ballot and shard
proofs held in memory while they were made.

Caveat. A root proof of this milestone establishes only that the prover holds, for each of the
`n` slots, openings and challenges on which both final identities of the shard verifier hold
(STATEMENT.md "Status"). Binding them needs the Blake3 transcript, the Merkle paths and the
FRI folds of each shard proof in-circuit, the same hash-heavy tables the shard crate still owes
for the ballot proofs; the gate rows will then be a small part of the root, and these STARK
times will grow by one to two orders of magnitude while the verify time and proof size barely
move.
