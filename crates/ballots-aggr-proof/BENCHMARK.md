# Benchmark: one shard of 10 to 50,000 ballot proofs

Measured on 2026-12-22 at commit `436136e`, with the `parallel` feature
(multithreaded Plonky3 and re-verification). One shard per run holds every ballot (`k` =
number of ballots) and every ballot is a distinct proof, so each row is one aggregation proof
over `k` source proofs. The shard proof is the first milestone's: the sumcheck folds of
every ballot are in-circuit, the transcript, terminal identities, PCS openings and
public-values binding are not (STATEMENT.md "Status"), so these figures are the floor of the
full statement, not its cost.

## Machine and method

| Item | Value |
|---|---|
| CPU | AMD Ryzen 9 5900XT 16-Core Processor, 32 threads, 62 GiB of RAM |
| Toolchain | rustc 1.99.1 (58cf8f9c3 2026-10-13), release profile (`lto = "fat"`), `--features parallel` |
| Threads | rayon's default, 32; one process per `k`; peak RSS from `/proc/self/status` `VmHWM` |
| Source proofs | `ballot-sumcheck-proof`, Ligero `B4` (version byte `0x6A`), `bench` fixture at ν = 5, θ = 3, n = 8, L = 2 (`crates/wardens-wasm/examples/fixture.rs` config `bench`), `k` distinct ballots of up to 32 voters with random votes and weights, proved in parallel |
| Shard | `ShardProver::new(source, k)`, profile `P16X4` (log blowup 4, 46 queries, 16-bit query and batch PoW); `MAX_K = 65,536` |
| Runs | 3 STARK prove and verify runs per `k` up to 1,000, the median; one run at 10,000 and 50,000 |

Commands:

```sh
cargo build --release -p ballots-aggr-proof --features parallel --example bench
for k in 10 100 1000; do target/release/examples/bench $k 3; done
for k in 10000 50000; do target/release/examples/bench $k 1; done
```

`bench <k> [repeats]` prints one line per run: the time to make the `k` source proofs (not
part of the shard), the process's RSS once they are in memory, the shard setup, the native
re-verification of the `k` proofs (`ShardProver::records`), the STARK alone
(`prove_records`, after the proof bytes and packages are dropped), the verify, the proof
size, the table heights and the process's peak RSS, which covers the source proofs held in
memory as well as the shard.

## Results

| ballots | fold rows per ballot | table heights (fold, io) | setup | native re-verification of the `k` proofs | STARK prove | aggregation prove (re-verification + STARK) | verify | proof | source proofs, total | peak RSS |
|---|---|---|---|---|---|---|---|---|---|---|
| 10 | 61 | 1,024, 128 | 2 ms | 4 ms | 10 ms | 14 ms | 1.0 ms | 95 KB | 1.6 MB | 141 MiB |
| 100 | 61 | 8,192, 2,048 | 6 ms | 22 ms | 41 ms | 63 ms | 1.4 ms | 132 KB | 15.9 MB | 470 MiB |
| 1,000 | 61 | 65,536, 16,384 | 33 ms | 189 ms | 308 ms | 497 ms | 1.5 ms | 172 KB | 159 MB | 1.3 GiB |
| 10,000 | 61 | 1,048,576, 131,072 | 0.53 s | 1.82 s | 4.84 s | 6.66 s | 2.1 ms | 256 KB | 1.6 GB | 13.7 GiB |
| 50,000 | 61 | 4,194,304, 1,048,576 | 2.4 s | 11.2 s | 22.4 s | 33.5 s | 2.3 ms | 284 KB | 8.0 GB | 57.7 GiB |

Per ballot at 50,000: 0.22 ms of native re-verification and 0.45 ms of STARK proving on 32
threads. The 50,000-ballot proof is 284 KB against 8.0 GB of source proofs, and verifies in
2.3 ms against 11.2 s for the source proofs one by one on the same 32 threads, under the
caveat below.

## Reading the numbers

The STARK's share is linear in the fold table: 0.31 to 0.45 ms per ballot for 61 rows of 26
columns at blowup 16, with the io table a quarter of that. The native re-verification is
embarrassingly parallel and costs 0.2 ms per ballot across the threads; it is the price of
refusing a bad source proof today, and it stays once the tables cover the whole verifier,
since the prover must read every proof anyway. Setup is the preprocessed commitment of the
schedule columns.

Single-threaded (`RAYON_NUM_THREADS=1`, same binary), the 1,000-ballot shard costs 1.5 ms of
STARK proving and 2.4 ms of re-verification per ballot, 3.9 s in all, and peaks at 982 MiB.
The 32 threads give about 4.8 times on the STARK and 13 times on the re-verification; the
STARK's serial parts (the sumcheck-free trace fill, the lookup prefix sums, the FRI final
rounds) cap its gain.

Verification is one batch-STARK verification and does not depend on `k` beyond the FRI
depth: 1.0 ms at 10 ballots, 2.3 ms at 50,000. Proof size grows with the log of the
heights, 95 to 284 KB, which is the FRI opening of two tables at 46 queries; the floor of
about 90 KB is the opening's, not the ballots'.

Memory is the bound. The shard's own peak is about 11 KB per fold row single-threaded and
more with 32 threads (the parallel LDE and Merkle passes hold more chunks at once): 13.7 GiB
at 10,000 ballots and 57.7 GiB at 50,000 on this 62 GiB machine, the source proofs already
dropped. A shard of 50,000 is therefore the most this machine aggregates at once; above it,
or on a smaller machine, an election is several shards, which is the design's unit anyway.
The 50,000 distinct source proofs themselves took 12.2 GiB while held, released before the
STARK.

Caveat. A shard proof of this milestone establishes only that the prover holds round
polynomials and challenges that fold consistently from the io table's claims to its final
values (STATEMENT.md "Status"). The transcript (Blake3), the terminal identities, the linear
claims and the Ligero opening will add tables whose cost the design estimates at a few
million trace cells per ballot, dominated by hashing; the STARK time per ballot will grow by
one to two orders of magnitude when they land, and the verify time and proof size will barely
move.
