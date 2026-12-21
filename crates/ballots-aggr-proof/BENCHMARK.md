# Benchmark: one shard of 10 to 50,000 ballot proofs

Measured on 2026-12-21 on the working tree over commit `e7d85b7` (the first milestone of this
crate, uncommitted at the time). One shard per run holds every ballot (`k` = number of
ballots), so each row is one aggregation proof over `k` source proofs. The shard proof is the first
milestone's: the sumcheck folds of every ballot are in-circuit, the transcript, terminal
identities, PCS openings and public-values binding are not (STATEMENT.md "Status"), so these
figures are the floor of the full statement, not its cost.

## Machine and method

| Item | Value |
|---|---|
| CPU | AMD Ryzen 9 5900XT 16-Core Processor (32 threads) |
| Toolchain | rustc 1.99.1 (58cf8f9c3 2026-10-13), release profile (`lto = "fat"`) |
| Threads | `RAYON_NUM_THREADS=1`, one process per `k`; peak RSS from `/proc/self/status` `VmHWM` |
| Source proofs | `ballot-sumcheck-proof`, Ligero `B4` (version byte `0x6A`), `bench` fixture at ν = 5, θ = 3, n = 8, L = 2 (`crates/wardens-wasm/examples/fixture.rs` config `bench`), up to 1,000 distinct ballots of up to 32 voters with random votes and weights; a shard above 1,000 cycles them (the aggregate's work does not depend on the proofs being distinct, and 50,000 distinct proofs are 8 GB that is not the shard's) |
| Shard | `ShardProver::new(source, k)`, profile `P16X4` (log blowup 4, 46 queries, 16-bit query and batch PoW); `MAX_K = 65,536` |
| Runs | 3 prove and verify runs per `k` up to 1,000, the median; one run at 10,000 and 50,000 |

Commands:

```sh
cargo build --release -p ballots-aggr-proof --example bench
for k in 10 100 1000; do RAYON_NUM_THREADS=1 target/release/examples/bench $k 3; done
for k in 10000 50000; do RAYON_NUM_THREADS=1 target/release/examples/bench $k 1; done
```

`bench <k> [repeats]` prints one line per run: the time to make the `k` source proofs (not
part of the shard), the shard setup, the native re-verification of the `k` proofs on its own,
the shard prove (which repeats that re-verification), the prove minus the re-verification
(the STARK's share), the verify, the proof size, the table heights and the peak RSS before and
after the shard.

## Results

| ballots | fold rows per ballot | table heights (fold, io) | setup | native re-verification of the `k` proofs | shard prove, total | of it the STARK | shard verify | shard proof | source proofs, total | peak RSS before / after the shard |
|---|---|---|---|---|---|---|---|---|---|---|
| 10 | 60 | 1,024, 128 | 2 ms | 25 ms | 69 ms | 45 ms | 0.9 ms | 97 KB | 1.6 MB | 22 / 22 MiB |
| 100 | 60 | 8,192, 2,048 | 27 ms | 245 ms | 406 ms | 161 ms | 1.2 ms | 132 KB | 15.9 MB | 46 / 124 MiB |
| 1,000 | 60 | 65,536, 16,384 | 254 ms | 2.46 s | 3.93 s | 1.47 s | 1.5 ms | 173 KB | 159 MB | 259 / 990 MiB |
| 10,000 | 60 | 1,048,576, 131,072 | 4.4 s | 24.9 s | 50.0 s | 25.1 s | 2.2 ms | 258 KB | 1.6 GB (1,000 distinct, cycled) | 260 / 11,694 MiB |
| 50,000 | 60 | 4,194,304, 1,048,576 | 19.9 s | 123 s | 243 s | 119 s | 2.5 ms | 285 KB | 8.0 GB (1,000 distinct, cycled) | 260 / 47,548 MiB |

Per ballot the STARK costs 1.5 ms at 1,000 ballots and 2.4 ms at 50,000 (the fold table is
only 72 percent full at 50,000, and the FRI depth grows), on top of 2.5 ms of native
re-verification. The 50,000-ballot proof is 285 KB against 8.0 GB of source proofs, and
verifies in 2.5 ms against 123 s for the source proofs one by one, under the caveat below.

## Reading the numbers

The STARK's share grows linearly with the fold table: 1.5 to 2.4 ms per ballot for 60 rows
of 26 columns at blowup 16, with the io table a quarter of that. The native re-verification
inside `prove` is about half at every size; it is the price of refusing a bad source proof
today, and it stays once the tables cover the whole verifier, since the prover must read
every proof anyway. Setup is the preprocessed commitment of the schedule columns, 20 s at
four million rows.

Verification is one batch-STARK verification and does not depend on `k` beyond the FRI
depth: 0.9 ms at 10 ballots, 2.5 ms at 50,000. Proof size grows with the log of the heights,
97 to 285 KB, which is the FRI opening of two tables at 46 queries; the floor of about 90 KB
is the opening's, not the ballots'.

Peak RSS is about 11 KB per fold row: 990 MiB at 65,536 rows, 11.7 GiB at 1,048,576 and
47.5 GiB at 4,194,304, from the fold table's extended domain (rows times 26 columns times
16), its Merkle tree and the lookup columns of the bus. On this 62 GiB machine a shard of
50,000 ballots is near the limit; above it an election is several shards, which is the
design's unit anyway. The before figure is the source proving's, which this process also
ran.

Caveat. A shard proof of this milestone establishes only that the prover holds round
polynomials and challenges that fold consistently from the io table's claims to its final
values (STATEMENT.md "Status"). The transcript (Blake3), the terminal identities, the linear
claims and the Ligero opening will add tables whose cost the design note estimates at a few
million trace cells per ballot, dominated by hashing; these rows will grow by one to two
orders of magnitude when they land, and the verify time and proof size will barely move.
