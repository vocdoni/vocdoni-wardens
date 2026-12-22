# Benchmark: one shard of 10 to 50,000 ballot proofs

Measured on 2026-12-21 on the working tree over commit `4d18cfb`, with the `parallel` feature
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
| 10 | 60 | 1,024, 128 | 2 ms | 5 ms | 11 ms | 16 ms | 1.0 ms | 95 KB | 1.6 MB | 139 MiB |
| 100 | 60 | 8,192, 2,048 | 7 ms | 22 ms | 53 ms | 75 ms | 1.3 ms | 131 KB | 15.9 MB | 449 MiB |
| 1,000 | 60 | 65,536, 16,384 | 35 ms | 190 ms | 352 ms | 542 ms | 1.5 ms | 175 KB | 159 MB | 1.4 GiB |
| 10,000 | 60 | 1,048,576, 131,072 | 0.53 s | 1.84 s | 5.04 s | 6.88 s | 2.1 ms | 260 KB | 1.6 GB | 14.0 GiB |
| 50,000 | 60 | 4,194,304, 1,048,576 | 2.4 s | 10.2 s | 23.1 s | 33.3 s | 2.4 ms | 287 KB | 8.0 GB | 59.1 GiB |

Per ballot at 50,000: 0.2 ms of native re-verification and 0.46 ms of STARK proving on 32
threads. The 50,000-ballot proof is 287 KB against 8.0 GB of source proofs, and verifies in
2.4 ms against 10.2 s for the source proofs one by one on the same 32 threads, under the
caveat below.

## Reading the numbers

The STARK's share is linear in the fold table: 0.35 to 0.46 ms per ballot for 60 rows of 26
columns at blowup 16, with the io table a quarter of that. The native re-verification is
embarrassingly parallel and costs 0.2 ms per ballot across the threads; it is the price of
refusing a bad source proof today, and it stays once the tables cover the whole verifier,
since the prover must read every proof anyway. Setup is the preprocessed commitment of the
schedule columns.

Single-threaded, the same shards cost 1.5 ms of STARK proving per ballot at 1,000 ballots and
2.4 ms at 50,000, plus 2.5 ms of re-verification per ballot: 3.9 s and 243 s in all. The
threads give about 4.5 times on the STARK and 12 times on the re-verification; the STARK's
serial parts (the sumcheck-free trace fill, the lookup prefix sums, the FRI final rounds)
cap its gain.

Verification is one batch-STARK verification and does not depend on `k` beyond the FRI
depth: 1.0 ms at 10 ballots, 2.4 ms at 50,000. Proof size grows with the log of the
heights, 95 to 287 KB, which is the FRI opening of two tables at 46 queries; the floor of
about 90 KB is the opening's, not the ballots'.

Memory is the bound. The shard's own peak is about 11 KB per fold row single-threaded and
more with 32 threads (the parallel LDE and Merkle passes hold more chunks at once): 14.0 GiB
at 10,000 ballots and 59.1 GiB at 50,000 on this 62 GiB machine, the source proofs already
dropped. A shard of 50,000 is therefore the most this machine aggregates at once; above it,
or on a smaller machine, an election is several shards, which is the design's unit anyway.
The 50,000 distinct source proofs themselves took 12.5 GiB while held, released before the
STARK.

Caveat. A shard proof of this milestone establishes only that the prover holds round
polynomials and challenges that fold consistently from the io table's claims to its final
values (STATEMENT.md "Status"). The transcript (Blake3), the terminal identities, the linear
claims and the Ligero opening will add tables whose cost the design estimates at a few
million trace cells per ballot, dominated by hashing; the STARK time per ballot will grow by
one to two orders of magnitude when they land, and the verify time and proof size will barely
move.
