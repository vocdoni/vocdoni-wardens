# Benchmarks

Measured on one AMD Ryzen 9 9950X3D (16 cores, 32 threads, 59 GiB RAM, one NVMe SSD) at commit
`15d8a94`. Every component of an election ran on this one machine.

## Summary

| What | Result |
|---|---|
| Verified election on a LAN cluster (protocol 14) | about 120k ballots with real proofs, ν = 5: 141 ballots/s end to end while voting (3.3 times protocol 12), 207 ballots/s draining a full queue; tally exact, `Consistent`, full audit with every proof 195 s (67 GB) |
| Verified size sweep, one machine | 11 elections, ν = 3 to 16, all four layouts from 2 to 64 entries, 1k to 22k ballots, 8 elections at once, a warden and the hub killed mid-vote: every tally exact and every audit passed |
| Verified election on a LAN cluster (protocol 12, historical) | 100,000 voters, ~109.7k ballots, ν = 5: logged in 42 min (~43 ballots/s end to end, ~67/s while logging) because every warden received every proof |
| What limits verified ingest | the custody round: wardens take digests and fetch each body once, so a batch of about 1,000 ballots commits in 4.3 s (p50); with one request in flight a client waits about 2 s per request of about 125 ballots (0.8 s without the 2 s batch interval), so throughput grows with concurrent submitters |
| Largest end-to-end election (unverified, historical) | 1,000,000 voters, 1,100,073 ballots (10 % revotes), ν = 5, unverified: 35.5 min of submission (517 ballots/s on average), result 300 s after the close, full audit of the 131 GB log in 126 s, tally correct |
| What limited it (unverified, historical) | the ingest rate of one election (one batch in flight, each warden's per-batch work), which fell from 770 to 380 ballots/s as six SQLite databases on one disk grew to 389 GB (980 GB written, IO stalls 21 % of the time); not CPU (8 of 32 threads busy) and not memory (hub 1.6 GB, wardens under 0.9 GB) |
| Distributed test network (unverified, historical) | 100,000 voters, ν = 5, one hub and five wardens in 24 vCPU containers, two internet clients: 110,074 ballots in 14.5 min (126 ballots/s), result 112 s after the close, full audit 136 s (12 GB); the hub caps ingest at about 200 ballots/s whatever the CPU, and with the ingest queue a client waits 2 s instead of 16 s but the rate drops to about 100/s |
| Largest at ν = 16 (unverified, historical) | 100,000 voters (74 ballots/s): 10^6 would need about 3.5 TB of disk, this machine has 1.2 TB free |
| Ballot proof, suite 0xB7 (current) | ν = 5, 8 fields: 318.6 KB (26.8 % under 0xB6), 1.05 s to prove on one thread, 1.4 ms to verify; ν = 16, 16 fields: 347.6 KB (26.1 % under), 2.1 s, 1.9 ms; the widest admitted policy 984.6 KB (11.4 % under); WASM 2 to 4.6 s, at most 986.7 MB; at least 104.88 / 102.97 / 101.37 proven bits ([Ballot STARK, suite 0xB7](#ballot-stark-suite-0xb7)) |
| Ballot proof, profile P64x4 (0xB6, earlier elections) | ν = 5, 8 fields: 434.2 KB median (438.1 KB max), 371 ms median to prove on one thread, 1.69 ms to verify; ν = 16, 16 fields: 470.3 KB, 1.09 s, 2.17 ms (Intel i9-14900K, [Ballot STARK, profile P64x4](#ballot-stark-profile-p64x4)) |
| Ballot proof, native, one thread (P16x4) | 144 to 189 ms at ν ≤ 5 and 498 to 586 ms at ν = 16, every shape from 1 to 64 fields; the committee, not the fields, sets the cost |
| Ballot proof, WASM (Node, P64x4, 0xB6) | ν = 5, 8 fields: 0.79 to 0.85 s warm, 201.7 MB; ν = 16, 16 fields: 2.3 to 2.4 s warm, 594.8 MB; 32 ranked fields at ν = 5: 307.8 MB; near the widest policy (ν = 16, 64 fields of 20-bit values): 3.3 to 3.5 s warm, 4.0 s cold and 1,038.9 MB, 97 % of the 1 GiB gate ([Ballot STARK, WASM (Node)](#ballot-stark-wasm-node)) |
| Ballot proof, WASM (Node, P16x4) | 1.7 to 1.8 times native: 0.27 to 0.33 s warm at ν = 5, 0.90 to 0.99 s at ν = 16; at most 1.14 s cold and 178 MB |
| Ballot proof size and verify (P16x4) | 582 to 959 KB over the grid, 2.3 to 3.7 ms to verify; the widest policy the circuit accepts (20-bit values, 62-bit cost range, ν = θ = 16) reaches 1.82 MB, under half of `MAX_PROOF_BYTES` |
| Admission at the hub | 0.10 ms per envelope without a proof (0.14 ms with a CSP credential), 2.4 ms with one; 5,800 proved envelopes/s on 32 threads |
| Verified, single machine | largest 20,000 voters at ν = 5; 97 proofs/s on 32 threads (about 6 per physical core), 27/s at ν = 16; verified ingest about 110 ballots/s with one batch in flight |
| Warden tally | 1.44 ms of CPU per counted ballot per warden; 0.30 ms of wall time per counted ballot with five wardens on 32 threads (5 minutes at 10^6) |
| Receipt check | light: 220 KB and 3 ms at ν = 5 at any size; full: about 64 KB per ballot (verified; batches are read newest first, so a revote costs no second read, and excluded packages are kept for their complaints up to 64 MiB, so no batch is read twice for an honest hub: an in-memory election of 200 voters with 10 % revotes went from 13.0 MB to 9.2 MB, -29 %, and with 9 exclusions spread over its 22 batches from 12.3 MB to 8.9 MB once they are kept; the proof phase reads bodies while it checks those already read: on a simulated WAN of 159 ms per body read and 2.2 ms per check, 199 bodies, the audit with proofs took 4.7 to 5.2 s instead of 6.7 to 7.0 s, not measured on a real WAN; a server that honours `Range` on bodies sends only each counted proof, as the verifier rebuilds the body from its batch's envelope: about 57 KB less per counted ballot at ν = 5: against an in-process hub, 64 ballots in 8 batches, the audit with proofs went from 8.18 MB to 4.94 MB, the 7 other bodies of the first batch read whole while the first ranged read probed the hub), the unverified audit 119 KB per ballot at 1.1 GB/s (unverified, historical); verified LAN audit with every proof 104 s for 76 GB |
| Complaint proof, profile P32x4 (current, 0xC6) | 1.66 to 1.74 s on one thread, 0.30 to 0.32 s on 32; 2.0 MB; 1.12 to 1.16 GB peak, so a 1.25 GiB proving slot (15 slots in a 24 GB container); 28 to 32 ms cold verify, 6 ms cached; 105.05 / 101.99 / 100.20 proven bits (Intel i9-14900K, [Complaint proofs](#complaint-proofs)) |
| Complaint proof, profile P64x4 (0xC7, `0xB7 0xC7` elections) | 3.0 to 3.1 s on one thread, 0.53 s on 32; 1.70 MB; 2.20 to 2.24 GB peak; 28 to 38 ms cold verify, 6 ms cached; 104.90 / 101.95 / 100.14 proven bits ([Complaint proofs](#complaint-proofs)) |
| Complaint proof (P16, earlier elections) | 0.92 s on one thread, 0.21 s on 16; 2.44 MB; 30 ms cold verify, 7.5 ms cached (same Intel i9-14900K) |

Download and disk figures were measured with version 7 packages; a version 8 public package is
1,056 bytes per warden smaller.

## Machine and method

| Item | Value |
|---|---|
| Commit | `15d8a94` (`15d8a94199d70b5e97982c54ac8a84c138208969`) |
| CPU | AMD Ryzen 9 9950X3D, 16 cores, 32 threads, 128 MiB L3, boost to 5.76 GHz, `amd-pstate-epp` driver, governor `powersave` |
| Memory | 59 GiB RAM, 7 GiB swap |
| Disk | NVMe SSD (WD_BLACK SN7100 4 TB), ext4 on LVM, 1.2 TB free at the start |
| OS | Linux 7.0.0-43-generic (Ubuntu) |
| Toolchain | rustc 1.99.1, cargo 1.99.1, release profile (`lto = "fat"`, `codegen-units = 1`) |
| WASM | Node v22.22.1 (V8, one thread, `simd128`), wasm-bindgen 0.2.130 |

Method:

- One benchmark at a time. The machine had no other build or benchmark running, but it is shared:
  another user's test suites (Node and Go) ran in bursts of about 10 to 15 busy threads at times.
  The `/proc` samples of the end-to-end runs record the whole machine's busy CPU, and during the
  one-million-voter submission other processes used under one thread on average. Runs that
  overlapped one of our own stray processes, or a burst of the other user's load, were discarded
  and repeated.
- Every binary was built once at the commit and copied to a pinned directory before any
  measurement, so no rebuild could change it mid-run (SHA-256 sums recorded with the raw results).
  The release binaries carry no test hooks (the CI `strings` check passes on them).
- Timings are repeated at least three times; tables give the median and the spread (min to max)
  unless they say otherwise. The largest end-to-end runs ran once (each takes tens of minutes);
  they say so.
- Commands are given per section. `B` is the pinned binary directory. Where no existing tool
  measures something, a small throwaway harness did (not committed); the section names it and what
  it calls.
- Raw outputs (JSON lines, CSV samples, logs) were kept outside the repository.
- Runs against a hub with the ingest queue also record, from its once-a-minute writer log, the
  enqueue transactions per second (`enqueue_groups` / 60, one fsync each) and `writer_wait_ms_p95`
  (`writer_wait_ms_max` beside it): together they show whether the single writer limits ingest.

## Lattice primitives and per-ballot crypto

One thread, native, median of the per-call medians of three runs (1,000 calls each unless noted).
Harness: a throwaway binary calling `wardens_crypto::lattice` and `wardens_protocol::package`
directly (`expand_r`, `commit`, `check`, `OpeningSum::add`, `CommitmentSum::add`,
`check_aggregate`, `Matrix::for_election`, `build_package`, `check_share`) and the signature and
KEM wrappers.

| Operation | Median | Spread of the run medians | Note |
|---|---|---|---|
| `expand_r` (4,608 coefficients) | 585 µs | 582 to 586 µs | |
| `commit`, given `r` | 139 µs | 138 to 139 µs | same at 1, 8 and 64 lanes |
| `check`: expand, commit, compare | 719 µs | 718 to 722 µs | same at 1, 8 and 64 lanes |
| `Matrix::for_election` | 411 µs | 411 to 517 µs | 50 calls; the slow run was the process's first |
| `OpeningSum::add` | 15.9 µs | 15.8 to 16.0 µs | |
| `CommitmentSum::add` | 1.2 µs (1.6 µs at 64 lanes) | 1.2 to 1.6 µs | |
| `check_aggregate` | 131 µs | 131 to 131 µs | 200 calls, independent of lanes |
| `check_share` (decapsulate, derive, `check`) | 729 µs | 727 to 731 µs | same at every ν and lane count |
| `build_package`, ν = 3 | 2.19 ms | 2.19 to 2.20 ms | the voter's native cost, nf 2 to 64 |
| `build_package`, ν = 5 | 3.65 ms | 3.65 to 3.66 ms | |
| `build_package`, ν = 9 | 6.57 ms | 6.57 to 6.59 ms | |
| `build_package`, ν = 16 | 11.7 ms | 11.7 to 11.8 ms | |
| ML-DSA-65 sign / verify | 240 µs / 79 µs | 195 to 242 / 79 to 79 µs | sign is rejection sampling: p95 733 µs |
| ML-DSA-65 key from seed | 87 µs | 86 to 87 µs | |
| ML-KEM-768 encapsulate / decapsulate | 5.4 µs / 8.7 µs | | |
| SLH-DSA sign / verify | 101 ms / 99 µs | 100.7 to 101.0 ms / 95 to 103 µs | 20 / 200 calls |

```mermaid
xychart-beta
    title "Voter package build vs committee size (ms, one thread)"
    x-axis "wardens (nu)" [3, 5, 9, 16]
    y-axis "build_package (ms)" 0 --> 13
    line [2.19, 3.65, 6.57, 11.7]
```

A package costs `0.73·ν` ms to build (one opening and one ML-KEM encapsulation per warden), and
each warden's custody check is one `check_share`, 0.73 ms, whatever ν and the lane count. The
aggregate check and the commitment sums are negligible next to them.

## Ballot STARK, suite 0xB7

New elections prove under suite `[0xB7, 0xC6]` (SPEC.md "STARK security"): T_ntt packs seven range
lookups per LogUp column, T_prod takes chunks of 8 NTT positions when the policy's prover-memory
estimate with them is within 1 GiB (else 16), the FRI profile P64x4q29 (29 queries, query, commit
and batch proof of work of 22, 12 and 23 bits, a final polynomial of 128 coefficients, caps of 16
digests) and compact openings (one quotient matrix per table, no preprocessed opening). At its 27
shapes (`security_bound_holds_on_supported_shapes`) it keeps at least 104.88 proven bits under
DKT26, 102.97 under BCHKS25 at its proof's proximity parameter and 101.37 read literally, weakest
round (103.59, 101.72 and 99.53 summed over the rounds), 104.88 conjectured; at the chunk width the
rule did not pick, 104.88, 103.02 and 101.37.

Measured at each commit of the change on this machine while it was shared (times indicative; sizes
and memory exact): `scripts/wasm-bench.sh ballot 3 <fixture>` with `WASM_BENCH_REPORT_ONLY=1`
(three WASM calls, three native proofs), then `examples/verify` 21 times on the last proof. Proof
is the mean of the seven proofs, native prove the warm median, verify the median.

| Fixture | Step | Proof | Native prove | WASM warm (cold) | WASM memory | Verify |
|---|---|---|---|---|---|---|
| `5 3 8 light` | 0xB6 (P64x4) | 435,165 B | 0.65 s | 0.76 s (0.88 s) | 201.7 MB | 1.82 ms |
| | 0xB7 layout and P64x4q29 | 350,732 B | 1.08 s | 1.71 s (2.11 s) | 209.3 MB | 1.61 ms |
| | 0xB7 with compact openings (shipped) | 318,634 B | 1.05 s | 2.28 s (2.11 s) | 198.2 MB | 1.38 ms |
| `16 9 16 light` | 0xB6 (P64x4) | 470,397 B | 1.23 s | 2.13 s (2.43 s) | 594.8 MB | 2.34 ms |
| | 0xB7 layout and P64x4q29 | 383,298 B | 3.01 s | 3.54 s (3.07 s) | 612.0 MB | 2.13 ms |
| | 0xB7 with compact openings (shipped) | 347,613 B | 2.07 s | 4.01 s (3.80 s) | 585.4 MB | 1.90 ms |
| `16 16 48 c=4,m=1048574,w=1,e=2,u=0` (CI's widest) | 0xB6 (P64x4) | 1,111,312 B | 1.60 s | 3.06 s (3.47 s) | 961.2 MB | 4.00 ms |
| | 0xB7 layout and P64x4q29 | 1,022,876 B | 2.41 s | 4.36 s (4.24 s) | 931.9 MB | 3.78 ms |
| | 0xB7 with compact openings (shipped) | 984,635 B | 2.38 s | 3.59 s (4.02 s) | 909.0 MB | 3.53 ms |
| `5 3 32 c=1000000,m=63,w=1,e=1,u=1` (ranked) | shipped | 514,937 B | 1.21 s | 2.24 s (3.11 s) | 311.1 MB | 2.00 ms |
| `16 16 64 c=1,m=1048574,w=1,e=2,u=0` (refused at creation) | shipped | 1,139,291 B | 2.19 s | 4.57 s (4.43 s) | 986.7 MB | 3.88 ms |

The proof is 26.8 % smaller at ν = 5, 26.1 % at ν = 16 and 11.4 % at the widest admitted policy,
whose T_prod keeps chunks of 16 (the T_ballot columns dominate it). Verification is 15 to 25 %
faster. Proving takes about twice as long, most of it the 22- and 23-bit proof of work, whose
time is geometric: single calls ranged from 0.5 to 3 s at ν = 5. Memory stays within 2 % of
`0xB6` and below the 1 GiB gate for every policy the hub admits.

## Ballot STARK, profile P64x4

Elections of suite `0xB6` proved under P64x4 (blowup 64, 4-to-1 folding, caps of 32 digests); the
grids below were measured with P16x4, the profile of earlier elections. The
shipped profile has 31 queries and query, commit and batch proof of work of 20, 8 and 19 bits: at
least 104.96 proven bits under DKT26, 100.78 under BCHKS25 at its proof's proximity parameter and
100.13 under BCHKS25 read literally (weakest round, `security_bound_holds_on_supported_shapes`,
worst of its 27 shapes; summed over the rounds, a union bound, BCHKS25 gives 98.88 and 98.38).

Measured on an Intel Core i9-14900K (one P-core thread pinned with `taskset`): approval fixtures
(`fixture <dir> 5 3 8 light`, `fixture <dir> 16 9 16 light`), `examples/native <dir> 6` and
`examples/verify <dir> 3` for 8 rounds, so 40 warm proofs and 24 verifications per cell. Proof
sizes vary with the salts and proof-of-work witnesses.

| ν / θ, fields | Proof median / max | Prove, 1 thread: median (p90, max) | Verify |
|---|---|---|---|
| 5 / 3, 8 | 434,177 / 438,146 B | 371 ms (452, 636) | 1.69 ms |
| 16 / 9, 16 | 470,283 / 475,436 B | 1,085 ms (1,134, 1,266) | 2.17 ms |

The profile was chosen among these candidates, measured round robin in one earlier session on the
same host with other jobs running (40 warm proofs per cell). The proven columns are DKT26 /
BCHKS25 at its proof's `m` / BCHKS25 read literally; the literal figures of the first four rows
are over the two binding shapes only.

| Profile (queries, query / commit / batch PoW bits) | Proven | ν = 5: proof median / max | ν = 5: prove median (mean, p90) | ν = 5: verify | ν = 16: proof median / max | ν = 16: prove median | ν = 16: verify |
|---|---|---|---|---|---|---|---|
| start (28, 20 / 6 / 18) | 100.77 / 97.77 / 95.7 | 396,567 / 400,535 B | 381 ms (386, 437) | 1.62 ms | 429,160 / 432,760 B | 1,136 ms | 2.15 ms |
| (28, 21 / 9 / 21) | 102.55 / 100.15 / 97.6 | 396,791 / 399,831 B | 515 ms (548, 713) | 1.62 ms | 429,192 / 432,760 B | 1,232 ms | 2.12 ms |
| (29, 20 / 8 / 19) | 103.01 / 100.55 / 97.7 | 408,805 / 413,414 B | 375 ms (385, 457) | 1.65 ms | 442,441 / 446,698 B | 1,160 ms | 2.17 ms |
| (30, 17 / 8 / 19) | 102.87 / 100.33 / 97.5 | 421,715 / 424,756 B | 357 ms (365, 407) | 1.71 ms | 456,058 / 460,347 B | 1,113 ms | 2.22 ms |
| **shipped** (31, 20 / 8 / 19) | 104.96 / 100.78 / 100.13 | 434,865 / 439,170 B | 371 ms (387, 459) | 1.74 ms | 469,963 / 473,996 B | 1,148 ms | 2.25 ms |

Only the shipped profile clears 100 bits under all three accountings. It costs about 38 KB per
proof over the starting profile (72 % of a P16x4 proof instead of 67 %) and keeps its prove time;
28 queries with more proof of work would keep the size but widen the prove-time tail.

## Ballot STARK, native

Per shape: the fixture of `crates/wardens-wasm/examples/fixture.rs` (census cap 10^6), the native
prover of `examples/native` on one thread (one process, one cold call and four warm calls; the table
gives the warm median and range), the same prover built with Plonky3's `parallel` feature on 32
threads (same protocol), seven `examples/verify` calls on the hub's verifier, and the peak RSS of
each prove process (`/usr/bin/time`). Prove time includes the witness and trace generation and the
commitment check of every warden; the proof size varies by a few KB from proof to proof (proof of
work and salts), the table gives the one verified.

```sh
B/harness/zz-fixture <dir> <nu> <theta> <n> <config>    # fixture.rs plus an `s=` sum bound
/usr/bin/time -f '%M %e' B/examples/native <dir> 5
RAYON_NUM_THREADS=32 /usr/bin/time -f '%M %e' B/par/native <dir> 5
node B/run.mjs B/wasm-pkg/ballot_stark_wasm.js <dir> 3  # writes proof.bin
B/examples/verify <dir> 7
```

`B/par/native` is `examples/native` built with `p3-maybe-rayon/parallel` unified in
(`cargo build --release -p wardens-wasm --examples -p wardens-complaint --features
wardens-complaint/parallel`). `zz-fixture` is a throwaway copy of the fixture example with one
more key, `s` (`max_value_sum`), for the single-choice shape.

Configurations (`c` census cap, `m` max value, `w` max weight, `e` cost exponent, `u` unique values,
`s` sum bound):

| Name | Config | Meaning |
|---|---|---|
| approval | `c=1000000,m=1,w=1,e=1` | 0/1 per field, unweighted |
| single | `c=1000000,m=1,w=1,e=1,s=1` | one choice among the fields |
| range15 | `c=1000000,m=15,w=1,e=1` | values 0 to 15 |
| range20 | `c=1000000,m=1048575,w=1,e=1` | values 0 to 2^20 − 1 |
| quadratic | `c=1000000,m=15,w=1,e=2` | quadratic cost, budget `225·n` |
| ranked | `c=1000000,m=63,w=1,e=1,u=1` | unique values (a ranking) |
| weighted15 | `c=1000000,m=15,w=4294967295,e=1` | values 0 to 15, weights up to 2^32 − 1 |
| heavy | `c=1000000,m=15,w=4294967295,e=3` | the heaviest slot: one lane per field |

Fields and committee size, approval mode:

| ν / θ | Fields | Lanes | Prove, 1 thread | Prove, 32 threads | Verify | Proof | Peak RSS, 1 / 32 threads |
|---|---|---|---|---|---|---|---|
| 3 / 2 | 1 | 1 | 144 ms (141 to 149) | 84 ms (80 to 88) | 2.31 ms | 587 KB | 54 / 76 MB |
| 3 / 2 | 8 | 3 | 151 ms (143 to 156) | 105 ms (94 to 106) | 2.25 ms | 590 KB | 55 / 90 MB |
| 3 / 2 | 16 | 6 | 157 ms (148 to 166) | 136 ms (128 to 139) | 2.32 ms | 601 KB | 57 / 92 MB |
| 3 / 2 | 24 | 8 | 154 ms (153 to 158) | 150 ms (147 to 154) | 2.36 ms | 607 KB | 62 / 82 MB |
| 3 / 2 | 32 | 11 | 169 ms (166 to 176) | 177 ms (168 to 180) | 2.40 ms | 616 KB | 62 / 88 MB |
| 3 / 2 | 48 | 16 | 174 ms (161 to 175) | 221 ms (201 to 225) | 2.47 ms | 625 KB | 69 / 84 MB |
| 3 / 2 | 64 | 22 | 175 ms (171 to 192) | 274 ms (268 to 282) | 2.63 ms | 645 KB | 74 / 137 MB |
| 5 / 3 | 1 | 1 | 158 ms (153 to 174) | 90 ms (78 to 95) | 2.47 ms | 582 KB | 52 / 69 MB |
| 5 / 3 | 8 | 3 | 155 ms (152 to 170) | 105 ms (82 to 109) | 2.31 ms | 596 KB | 56 / 80 MB |
| 5 / 3 | 16 | 6 | 162 ms (155 to 174) | 135 ms (124 to 143) | 2.36 ms | 600 KB | 58 / 71 MB |
| 5 / 3 | 24 | 8 | 166 ms (156 to 169) | 153 ms (149 to 159) | 2.47 ms | 611 KB | 63 / 91 MB |
| 5 / 3 | 32 | 11 | 172 ms (164 to 175) | 179 ms (175 to 186) | 2.49 ms | 620 KB | 64 / 107 MB |
| 5 / 3 | 48 | 16 | 178 ms (175 to 181) | 225 ms (221 to 227) | 2.64 ms | 635 KB | 69 / 100 MB |
| 5 / 3 | 64 | 22 | 182 ms (178 to 186) | 282 ms (280 to 294) | 2.68 ms | 652 KB | 75 / 134 MB |
| 9 / 5 | 1 | 1 | 294 ms (290 to 298) | 105 ms (92 to 111) | 2.48 ms | 588 KB | 90 / 110 MB |
| 9 / 5 | 8 | 3 | 294 ms (288 to 309) | 127 ms (126 to 135) | 2.49 ms | 598 KB | 92 / 109 MB |
| 9 / 5 | 16 | 6 | 298 ms (293 to 315) | 154 ms (152 to 156) | 2.61 ms | 610 KB | 96 / 115 MB |
| 9 / 5 | 24 | 8 | 299 ms (292 to 301) | 170 ms (167 to 178) | 2.60 ms | 618 KB | 99 / 111 MB |
| 9 / 5 | 32 | 11 | 318 ms (301 to 322) | 198 ms (193 to 201) | 2.68 ms | 635 KB | 108 / 139 MB |
| 9 / 5 | 48 | 16 | 320 ms (314 to 327) | 236 ms (226 to 251) | 2.78 ms | 651 KB | 115 / 140 MB |
| 9 / 5 | 64 | 22 | 337 ms (329 to 344) | 286 ms (277 to 302) | 2.91 ms | 672 KB | 125 / 161 MB |
| 16 / 9 | 1 | 1 | 498 ms (494 to 504) | 134 ms (110 to 140) | 2.70 ms | 608 KB | 145 / 165 MB |
| 16 / 9 | 8 | 3 | 505 ms (497 to 514) | 112 ms (107 to 117) | 2.84 ms | 621 KB | 147 / 182 MB |
| 16 / 9 | 16 | 6 | 520 ms (512 to 532) | 163 ms (144 to 182) | 2.90 ms | 644 KB | 149 / 189 MB |
| 16 / 9 | 24 | 8 | 531 ms (512 to 554) | 185 ms (164 to 192) | 2.94 ms | 652 KB | 153 / 177 MB |
| 16 / 9 | 32 | 11 | 538 ms (527 to 549) | 221 ms (199 to 224) | 3.02 ms | 673 KB | 158 / 203 MB |
| 16 / 9 | 48 | 16 | 547 ms (539 to 559) | 244 ms (232 to 274) | 3.13 ms | 698 KB | 169 / 204 MB |
| 16 / 9 | 64 | 22 | 545 ms (541 to 554) | 308 ms (288 to 330) | 3.25 ms | 727 KB | 179 / 294 MB |
| 16 / 16 | 64 | 22 | 576 ms (570 to 586) | 312 ms (282 to 327) | 3.43 ms | 795 KB | 188 / 222 MB |

```mermaid
xychart-beta
    title "Prove time vs fields, nu = 5, approval (ms, 1 thread)"
    x-axis "fields" [1, 8, 16, 24, 32, 48, 64]
    y-axis "prove (ms)" 0 --> 600
    line [158, 155, 162, 166, 172, 178, 182]
```

```mermaid
xychart-beta
    title "Prove time vs fields, nu = 16, approval (ms, 1 thread)"
    x-axis "fields" [1, 8, 16, 24, 32, 48, 64]
    y-axis "prove (ms)" 0 --> 600
    line [498, 505, 520, 531, 538, 547, 545]
```

```mermaid
xychart-beta
    title "Prove time vs committee size, 8 approval fields (ms, 1 thread)"
    x-axis "wardens (nu)" [3, 5, 9, 16]
    y-axis "prove (ms)" 0 --> 600
    line [151, 155, 294, 505]
```

```mermaid
xychart-beta
    title "Proof size vs fields, nu = 5, approval (KB)"
    x-axis "fields" [1, 8, 16, 24, 32, 48, 64]
    y-axis "proof (KB)" 0 --> 800
    line [582, 596, 600, 611, 620, 635, 652]
```

```mermaid
xychart-beta
    title "Proof size vs fields, nu = 16, approval (KB)"
    x-axis "fields" [1, 8, 16, 24, 32, 48, 64]
    y-axis "proof (KB)" 0 --> 800
    line [608, 621, 644, 652, 673, 698, 727]
```

The committee dominates prove time, the fields barely matter. Prove time is flat from ν = 3 to
ν = 5 and then steps up (294 ms at ν = 9, about 500 ms at ν = 16), as a power-of-two trace height
filled by the ν commitment openings would make it (the trace heights were not instrumented here).
From 1 to 64 fields it grows by 15 % at ν = 5 and 10 % at ν = 16. The proof stays between 580 KB
and 800 KB in approval mode, under a fifth of `MAX_PROOF_BYTES`.

Ballot modes:

| Mode | ν / θ | Fields | B, k, L | Prove, 1 thread | Prove, 32 threads | Verify | Proof |
|---|---|---|---|---|---|---|---|
| single | 5 / 3 | 8 | 20, 3, 3 | 154 ms (150 to 158) | 108 ms | 2.44 ms (2.35 to 2.73) | 589 KB |
| approval | 5 / 3 | 8 | 20, 3, 3 | 155 ms (152 to 170) | 105 ms | 2.31 ms | 596 KB |
| range15 | 5 / 3 | 8 | 24, 2, 4 | 162 ms (160 to 172) | 120 ms | 2.37 ms (2.36 to 2.50) | 606 KB |
| range20 | 5 / 3 | 8 | 40, 1, 8 | 167 ms (158 to 196) | 152 ms | 2.65 ms (2.56 to 3.47) | 678 KB |
| quadratic | 5 / 3 | 8 | 24, 2, 4 | 157 ms (152 to 177) | 118 ms | 2.37 ms (2.35 to 2.52) | 613 KB |
| ranked | 5 / 3 | 8 | 26, 2, 4 | 158 ms (155 to 169) | 115 ms | 2.40 ms (2.39 to 2.54) | 629 KB |
| weighted15 | 5 / 3 | 8 | 56, 1, 8 | 172 ms (158 to 175) | 157 ms | 2.44 ms (2.44 to 2.57) | 619 KB |
| heavy | 5 / 3 | 8 | 56, 1, 8 | 165 ms (159 to 170) | 151 ms | 2.47 ms (2.45 to 2.67) | 631 KB |
| single | 5 / 3 | 32 | 20, 3, 11 | 170 ms (165 to 175) | 180 ms | 2.44 ms (2.43 to 2.58) | 617 KB |
| range15 | 5 / 3 | 32 | 24, 2, 16 | 173 ms (166 to 184) | 224 ms | 2.66 ms (2.65 to 2.80) | 680 KB |
| quadratic | 5 / 3 | 32 | 24, 2, 16 | 170 ms (163 to 177) | 225 ms | 2.66 ms (2.65 to 2.79) | 684 KB |
| ranked | 5 / 3 | 32 | 26, 2, 16 | 189 ms (188 to 205) | 220 ms | 3.12 ms (3.10 to 3.25) | 896 KB |
| single | 5 / 3 | 64 | 20, 3, 22 | 182 ms (180 to 192) | 276 ms | 2.67 ms (2.66 to 3.00) | 651 KB |
| heavy | 5 / 3 | 1 | 56, 1, 1 | 150 ms (147 to 161) | 90 ms | 2.31 ms (2.27 to 2.43) | 596 KB |
| heavy | 5 / 3 | 16 | 56, 1, 16 | 168 ms (162 to 176) | 226 ms | 2.63 ms (2.62 to 2.75) | 665 KB |
| heavy | 5 / 3 | 24 | 56, 1, 24 | 179 ms (174 to 182) | 294 ms | 2.79 ms (2.78 to 3.13) | 695 KB |
| range20 | 16 / 9 | 8 | 40, 1, 8 | 543 ms (531 to 564) | 193 ms | 3.08 ms (3.05 to 3.29) | 721 KB |
| heavy | 16 / 9 | 24 | 56, 1, 24 | 561 ms (558 to 567) | 320 ms | 3.42 ms (3.40 to 3.58) | 781 KB |
| ranked | 16 / 9 | 32 | 26, 2, 16 | 586 ms (582 to 594) | 239 ms | 3.69 ms (3.68 to 3.86) | 959 KB |

`B` is the slot width in bits, `k` the slots per lane and `L` the lanes. The policy refuses more
than 24 lanes (`PolicyError::Lanes`), so at a census cap of 10^6 these shapes do not exist: range15,
quadratic and range20 at 64 fields, range20 and weighted15 at 32 fields (32 or more lanes), and any
weighted mode above 24 fields.

```mermaid
xychart-beta
    title "Prove time by mode, 8 fields, nu = 5 (ms, 1 thread)"
    x-axis ["single", "approval", "range15", "range20", "quadratic", "ranked", "weighted", "heavy"]
    y-axis "prove (ms)" 0 --> 200
    bar [154, 155, 162, 167, 157, 158, 172, 165]
```

```mermaid
xychart-beta
    title "Proof size by mode, 8 fields, nu = 5 (KB)"
    x-axis ["single", "approval", "range15", "range20", "quadratic", "ranked", "weighted", "heavy"]
    y-axis "proof (KB)" 0 --> 700
    bar [589, 596, 606, 678, 613, 629, 619, 631]
```

The mode changes the cost by at most 12 % at 8 fields. Lanes are what costs: a weight bound of
2^32 − 1 makes every slot 56 bits (one per lane), which doubles the lanes of range15 and halves the
fields that fit. Unique values cost most in size, `n(n−1)/2` comparison columns: 896 KB at 32
fields against 680 KB for range15. The largest proof in this grid is 959,225 bytes (ranked, 32
fields, ν = 16), under a quarter of `MAX_PROOF_BYTES`; the largest prove time 586 ms on one thread. The widest policy the circuit accepts (64 fields of 20-bit values with a 62-bit cost range, ν = θ = 16, 22 lanes) is outside this grid and gives 1,816,281 bytes (`largest_honest_proofs_fit_the_cap` in `wardens-circuit`), still under half of `MAX_PROOF_BYTES`.
Verification costs 2.3 to 3.7 ms on one thread in every shape.

Plonky3's multithreading helps mainly at large ν:

```mermaid
xychart-beta
    title "Prove time on 32 threads vs fields, nu = 5, approval (ms)"
    x-axis "fields" [1, 8, 16, 24, 32, 48, 64]
    y-axis "prove (ms)" 0 --> 600
    line [90, 105, 135, 153, 179, 225, 282]
```

```mermaid
xychart-beta
    title "Prove time on 32 threads vs fields, nu = 16, approval (ms)"
    x-axis "fields" [1, 8, 16, 24, 32, 48, 64]
    y-axis "prove (ms)" 0 --> 600
    line [134, 112, 163, 185, 221, 244, 308]
```

At ν = 16 32 threads cut one proof from about 500 ms to 110 to 310 ms. At ν ≤ 5 they help only
below about 24 fields; from 32 fields up one proof on 32 threads is slower than on one thread (282
against 182 ms at 64 fields). A server proving many ballots should run one single-threaded proof
per core instead (the verified end-to-end section measures that).

## Ballot STARK, WASM (Node)

Under the `0xB6` suite's P64x4 profile, at commit `d08b43d` on this machine while it was shared (load
average 5 to 14, so the times are indicative; memory and sizes are exact): the fixtures of
`crates/wardens-wasm/examples/fixture.rs` with the arguments given, `run.mjs` with three calls per
process, and `/usr/bin/time` on `examples/native`.

| Fixture | WASM warm (cold) | WASM memory | Native prove, 1 thread | Native peak RSS | Proof |
|---|---|---|---|---|---|
| `5 3 8 light` | 0.79 to 0.85 s (1.3 s) | 201.7 MB | 447 ms | 199.3 MB | 436.6 KB |
| `16 9 16 light` | 2.3 to 2.4 s (3.1 s) | 594.8 MB | 1.22 s | 583.2 MB | 472.3 KB |
| `5 3 32 c=1000000,m=63,w=1,e=1,u=1` (ranked) | about 1.06 s (1.6 s) | 307.8 MB | about 0.58 s | 303.0 MB | 642.8 KB |
| `16 16 64 c=1,m=1048574,w=1,e=2,u=0` | 3.3 to 3.5 s (4.0 s) | 1,038.9 MB | about 1.75 s | 1,015.2 MB | 1,270.6 KB |

The last fixture is 99 % of the widest T_ballot a policy can have (packing allows it only with a
voter cap of 1 or 2), and its memory is 97 % of the 1 GiB gate of `scripts/wasm-bench.sh`. Memory
is about four times the P16x4 figures below, as the blowup is: it is almost all low-degree
extensions, each width × height × blowup. The rest of this section was measured with P16x4.

The same prover compiled to `wasm32-unknown-unknown` with `simd128`, wrapped by wasm-bindgen and run
by `crates/wardens-wasm/run.mjs` in Node 22 on one thread. The first call of a process is cold (it
builds the per-election setup), the next are warm; memory is the WASM linear memory after the last
call (its peak). Native is `examples/native` on the same fixture, one thread, warm.

```sh
B/harness/zz-fixture <dir> <nu> <theta> <n> <config>
node B/run.mjs B/wasm-pkg/ballot_stark_wasm.js <dir> 4   # three processes per shape
B/examples/native <dir> 4
```

Main shapes, approval mode, census cap 10^6, three Node processes of four calls each (median,
range):

| ν / θ | Fields | WASM cold | WASM warm | WASM memory | Native warm | WASM / native | Proof |
|---|---|---|---|---|---|---|---|
| 5 / 3 | 8 | 351 ms (347 to 353) | 281 ms (272 to 291) | 56 MB | 160 ms | 1.76 | 593 KB |
| 5 / 3 | 24 | 380 ms (363 to 385) | 297 ms (283 to 312) | 60 MB | 165 ms | 1.80 | 610 KB |
| 5 / 3 | 64 | 406 ms (402 to 408) | 328 ms (322 to 343) | 81 MB | 191 ms | 1.72 | 657 KB |
| 16 / 9 | 8 | 1,064 ms (1,040 to 1,065) | 918 ms (914 to 941) | 146 MB | 519 ms | 1.77 | 627 KB |
| 16 / 9 | 24 | 1,082 ms (1,076 to 1,083) | 950 ms (939 to 983) | 151 MB | 539 ms | 1.76 | 653 KB |
| 16 / 9 | 64 | 1,136 ms (1,136 to 1,136) | 993 ms (977 to 1,003) | 178 MB | 558 ms | 1.78 | 730 KB |

`bench` configuration of `scripts/wasm-bench.sh` (quadratic, weighted, 8 fields, `L` 2) and
range15 (values 0 to 15), three Node processes of four calls each (median, range):

| ν / θ | Shape | WASM cold | WASM warm | WASM memory | Native warm | Proof |
|---|---|---|---|---|---|---|
| 5 / 3 | bench, 8 fields | 336 ms (330 to 341) | 275 ms (270 to 306) | 53 MB | 161 ms | 602 KB |
| 16 / 9 | bench, 8 fields | 1,021 ms (1,020 to 1,033) | 905 ms (901 to 910) | 146 MB | 513 ms | 627 KB |
| 5 / 3 | range15, 8 fields | 350 ms (346 to 354) | 279 ms (273 to 297) | 58 MB | 165 ms | 612 KB |
| 5 / 3 | range15, 24 fields | 371 ms (358 to 395) | 299 ms (288 to 327) | 69 MB | 165 ms | 660 KB |

Every field count, from the native grid's one Node process per shape (one cold, two warm calls;
warm median, approval):

| Fields | 1 | 8 | 16 | 24 | 32 | 48 | 64 |
|---|---|---|---|---|---|---|---|
| ν = 5, WASM warm | 265 ms | 276 ms | 285 ms | 290 ms | 290 ms | 309 ms | 326 ms |
| ν = 16, WASM warm | 903 ms | 922 ms | 921 ms | 935 ms | 957 ms | 981 ms | 980 ms |

```mermaid
xychart-beta
    title "WASM prove time vs fields, warm, nu = 5, approval (ms)"
    x-axis "fields" [1, 8, 16, 24, 32, 48, 64]
    y-axis "prove (ms)" 0 --> 1100
    line [265, 276, 285, 290, 290, 309, 326]
```

```mermaid
xychart-beta
    title "WASM prove time vs fields, warm, nu = 16, approval (ms)"
    x-axis "fields" [1, 8, 16, 24, 32, 48, 64]
    y-axis "prove (ms)" 0 --> 1100
    line [903, 922, 921, 935, 957, 981, 980]
```

WASM costs 1.7 to 1.8 times native, whatever the shape. Under P16x4 the worst case of this grid,
64 fields at ν = 16, proves in 1.14 s cold with 178 MB of linear memory; under P64x4 the same
committee needs over 0.59 GB, and a policy near the widest about 1.04 GB (the table above).

## Complaint proofs

New complaints (`0xC6`) prove under P32x4: blowup 32, 4-to-1 folding, 36 queries, query, commit
and batch proof of work of 20, 8 and 20 bits, caps of 32 digests. They have at least 105.05 proven
bits under DKT26, 101.99 under BCHKS25 at its proof's proximity parameter and 100.20 under BCHKS25
read literally (weakest round; 103.05, 100.69 and 97.94 summed over the rounds), 107.06
conjectured, for both claims by every warden index (`complaint_keeps_100_bits`). The earlier
profiles had 100.48, 97.73 and 95.08 (P16 with 45 queries and a 14-bit batch proof of work,
`0xC5`) and 104.90, 101.95 and 100.14 (P64x4, `0xC7`, below).

Measured on an Intel Core i9-14900K with `complaint-bench`, built with `--features parallel`, one
thread pinned with `taskset`. Each configuration ran in fresh processes of five proofs each, so
each process gives one cold verification (the first, which builds the setup) and four with the
setup cached. Prove is each process's median; the ranges are across two processes. Two more rounds
ran while other jobs loaded the host to a load average of 24 to 31 (up to 3.6 s on one thread)
and are left out.

```sh
B/complaint-bench --threads <t> --kind <seed|malformed> --runs 5
```

| Kind | Threads | Prove | Verify, cold | Verify, setup cached | Proof | Peak RSS |
|---|---|---|---|---|---|---|
| seed claim | 1 | 1.663 to 1.744 s | 31 to 32 ms | 6 ms | 1.99 to 2.00 MB | 1.12 GB |
| seed claim | 8 | 0.361 to 0.377 s | 30 to 35 ms | 7 to 8 ms | 1.99 to 2.00 MB | 1.13 GB |
| seed claim | 16 | 0.355 to 0.359 s | 30 to 32 ms | 6 ms | 2.00 MB | 1.13 to 1.14 GB |
| seed claim | 32 | 0.311 to 0.316 s | 28 ms | 6 ms | 1.99 MB | 1.15 to 1.16 GB |
| malformed claim | 1 | 1.682 to 1.701 s | 31 ms | 6 ms | 1.99 to 2.00 MB | 1.12 GB |
| malformed claim | 32 | 0.302 to 0.320 s | 28 to 29 ms | 6 to 7 ms | 1.99 MB | 1.16 GB |

Both claims cost the same; one thread to 32 is 5.4 times faster.

The `0xC7` complaints of `0xB7 0xC7` elections prove under P64x4: blowup 64, 30 queries, query,
commit and batch proof of work of 20, 9 and 21 bits (a query fewer or a bit less at any site falls
below 100), caps of 32 digests: 104.90 / 101.95 / 100.14 proven bits (weakest round; 102.91, 99.81
and 97.86 summed), 107.06 conjectured. Measured with `complaint-bench --runs 3` on the AMD Ryzen 9
9950X3D while it was shared (times indicative):

| Kind | Threads | Prove | Verify, cold | Verify, setup cached | Proof | Peak RSS |
|---|---|---|---|---|---|---|
| seed claim | 1 | 3.107 s | 38 ms | 6 ms | 1,704,735 B | 2.20 GB |
| malformed claim | 1 | 3.049 s | 38 ms | 6 ms | 1,702,655 B | 2.20 GB |
| seed claim | 32 | 0.531 s | 28 ms | 6 ms | 1,703,295 B | 2.24 GB |
| malformed claim | 32 | 0.533 s | 28 ms | 6 ms | 1,702,047 B | 2.24 GB |

That proof is 15 % smaller than P32x4's for about 1.8 times the prove time and twice the memory: a
proving slot of 2.5 GiB instead of 1.25 GiB. A 24 GB container (2 GiB of headroom, 0.7 GB used)
runs 7 complaint proofs at once instead of 15, so by `ready_deadline` (30 min) a warden proves
about 7 × 1800 / 3.1 ≈ 4,060 complaints instead of 15 × 1800 / 1.7 ≈ 15,900 (−74 %; −45 % at a
fixed 4 slots). Failing an election with forced complaints gets that much cheaper, while
complaints are rare enough that their size barely matters, so new elections went back to P32x4
(`0xC6`); `0xC7` proofs are verified, never made.

The profile was chosen among these candidates, each the cheapest setting at its blowup that clears
100 proven bits under all three accountings (measured in one session on the same host with
another job running, seed claim, seven proofs per cell; batch PoW 20 bits in each). The proven
columns are DKT26 / BCHKS25 at its proof's `m` / BCHKS25 read literally, weakest round.

| Profile (queries, query / commit PoW bits, cap) | Proven | Proof | Prove, 1 / 16 threads | Verify, cold / cached | Peak RSS |
|---|---|---|---|---|---|
| earlier `0xC5`: P16 (45, 16 / 0, 1 digest; batch PoW 14) | 100.48 / 97.73 / 95.08 | 2,442,640 B | 0.918 / 0.214 s | 29.8 / 7.5 ms | 0.58 GB |
| P16 (45, 19 / 6, 1 digest) | 105.06 / 102.29 / 100.05 | 2,440,720 B | 0.953 / 0.225 s | 29.5 / 7.5 ms | 0.58 GB |
| P16x4 (44, 21 / 8, 32 digests) | 105.25 / 102.70 / 100.46 | 2,383,611 B | 1.063 / 0.217 s | 29.5 / 7.2 ms | 0.57 GB |
| **shipped** P32x4 (36, 20 / 8, 32 digests) | 105.05 / 101.99 / 100.20 | 1,997,099 B | 1.696 / 0.325 s | 31.7 / 6.1 ms | 1.15 GB |
| P64x4 (31, 20 / 8, 32 digests) | 105.57 / 100.95 / 100.13 | 1,756,241 B | 3.180 / 0.514 s | 37.8 / 5.4 ms | 2.21 GB |

At blowup 16 proof of work alone reaches the floors at the old size and speed. P32x4 cuts the proof
by 18 % at 1.8 times the one-thread prove time and twice the memory; P64x4 would cut 12 % more for
1.9 and 1.9 times again (`0xC7` took it at 30 queries). A warden proves about `proving_slots` / 1.7
complaints a second, and the default slot budget is one per 1.25 GiB of free memory (SPEC.md
"Sizing").

## Admission

Harness: a throwaway ignored test in `wardens-e2e-verified` that starts the in-process cluster of
`tests/common` (ν = 5, θ = 3), creates a verified census election and a verified CSP election
(8 fields, values 0 to 3, weight 1, 512 voters each) and proves 512 ballots for each. It then times
the per-envelope checks the hub runs (`wardens_protocol::admission::check_eligibility`, then
`check_proof` with the hub's `StarkValidator`) on one thread, and the batch check
`check_batch_digests_on` (the same per-envelope checks plus the in-batch duplicate checks) at 1 to
32 threads, on batches of 64 envelopes (a verified envelope is about 660 KB, and 64 of them stay
under the 48 MiB `MAX_BATCH_BYTES`). "Without proofs" is the same envelopes against the same params
without `FLAG_VERIFIED`, which is what an unverified election checks. Each rate is the median of
three passes over the 512 envelopes.

```sh
B/harness/zz-admission-bench --ignored --nocapture --test-threads=1
```

Per envelope, one thread (median of 512, p95 in brackets):

| Mode | Envelope | Eligibility (header, census or credential, ML-DSA) | Ballot proof |
|---|---|---|---|
| census | 659,649 bytes | 0.104 ms (0.107) | 2.41 ms (2.45) |
| CSP | 662,606 bytes | 0.138 ms (0.143) | 2.42 ms (2.47) |

Batch admission throughput (envelopes per second, median, range in brackets):

| Threads | Census, with proofs | Census, without proofs | CSP, with proofs | CSP, without proofs |
|---|---|---|---|---|
| 1 | 400 (399 to 401) | 10,209 (10,116 to 10,225) | 393 (393 to 393) | 7,546 (7,499 to 7,548) |
| 4 | 1,506 (1,501 to 1,509) | 31,362 (29,831 to 34,929) | 1,466 (1,459 to 1,481) | 25,832 (24,450 to 27,459) |
| 8 | 2,955 (2,795 to 2,957) | 47,304 (46,130 to 47,904) | 2,877 (2,798 to 2,895) | 41,152 (39,006 to 41,786) |
| 16 | 4,284 (4,226 to 4,288) | 37,055 (36,398 to 40,966) | 4,379 (4,305 to 4,817) | 36,480 (36,437 to 36,617) |
| 32 | 5,774 (5,756 to 6,227) | 27,205 (27,173 to 27,594) | 5,803 (5,652 to 6,150) | 25,850 (25,699 to 26,111) |

```mermaid
xychart-beta
    title "Batch admission with ballot proofs vs threads, census (envelopes/s)"
    x-axis "threads" [1, 4, 8, 16, 32]
    y-axis "envelopes per second" 0 --> 6500
    line [400, 1506, 2955, 4284, 5774]
```

```mermaid
xychart-beta
    title "Batch admission without proofs vs threads, census (envelopes/s)"
    x-axis "threads" [1, 4, 8, 16, 32]
    y-axis "envelopes per second" 0 --> 50000
    line [10209, 31362, 47304, 37055, 27205]
```

With proofs, the ballot STARK is 96 % of the cost and admission scales with the cores: about 5,800
envelopes per second on the whole machine, 14 times one thread. Without proofs an envelope costs 0.1
ms (mostly the voter's ML-DSA verification), and the rate peaks at 8 threads: with 64-envelope
batches, starting more threads per batch apparently costs more than it saves. The hub sizes its pool
the same way (one thread per 8 envelopes, `MIN_CHUNK`, at most the core count), so it never runs 32
threads on such a batch. A CSP credential adds 0.034 ms per envelope. Building and proving the 512
ballots took 5.5 s on 32 threads (93 proved ballots per second).

## Verified elections on a LAN cluster

Elections are always verified: every ballot carries a ballot STARK. Setup: one hub and three
wardens on a 32-core machine, two wardens on an 8-core machine, 1 GbE LAN; ν = 5, θ = 3, q = 4;
layout `yesno:8`; clients on three hosts.

### Protocol 14: digest-only custody

The hub offers custody with digests only; each warden fetches the bodies by content address (the
two wardens on the 8-core machine through a caching mirror there), checks every proof and acks. Proofs
are profile P64x4 (about 434 KB). Stage 1 branch before its last review fixes (commit `69017d0`);
one run each.

| Step | Live run (voting and logging at once) | Drain run (queue filled first, then logged) |
|---|---|---|
| Ballots | 120,420 accepted, 0 failed | 118,630 |
| Rate | 141.4 ballots/s end to end (first submit to empty queue); accepted at about 166/s, bound by the clients | 207.2 ballots/s drained (572.5 s); about 290/s accepted while no custody ran |
| Queue empty after the last accepted request | 128.4 s | – |
| Batches | 191 (about 630 ballots each) | 119 (about 1,000 each); custody round p50 4.3 s, p95 6.8 s, p99 8.3 s |
| Hub body egress | – | 51.0 GB to each of the 3 local wardens, 30.1 and 28.9 GB to the 2 behind the mirror: about 1.78 MB per ballot, against 3.3 MB under protocol 12 |
| Result | `Finished`, `Consistent`, 5 partials, tally exact (109,441 counted) | `Finished` 48.2 s after the close, `Consistent`, tally exact (109,459 counted) |
| Full audit with every proof | 195 s, 67 GB | passed |
| Errors | 0 | 0 |

The local wardens fetched from the hub, not from a mirror, so this layout does not show the
one-copy egress a mirror per site gives.

### Protocol 12 (historical): every proof pushed to every warden

Each proof was about 592 KB and each envelope about 660 KB.

#### 100,000 voters

| Step | Result |
|---|---|
| Ballots | about 109.7k: 100,000 voters, about 9k revotes, 1,517 bad packages (one warden's ciphertext corrupted under an honest proof) |
| Submission (clients, 5 shards on 3 hosts) | all 202 requests in about 12 min, about 150 ballots/s accepted |
| Logging (hub to wardens' custody) | about 56 batches/min of about 72 ballots (the 48 MiB byte cap), about 67 ballots/s; about 2.8 GB/min pushed to each warden |
| First submit to empty queue | 42 min (about 43 ballots/s end to end), 1,424 batches |
| Bad packages | 1,517 rejected at admission (warden NACK and complaint proof); 0 excluded at the freeze |
| Close to exclusion frozen / `Finished` | 2.0 s / 44.5 s; all 5 partials within the grace; `Consistent` |
| Tally | exact (99,514 counted) |
| Full audit with every ballot proof checked | 104 s, 76 GB downloaded, about 1,034 ballots/s, 799 CPU-s |
| Full receipt check / light receipt | 35 s and 12 GB / 10 to 25 ms |
| Hub disk after `Finished` | 67 GB (audit core including proofs, about 610 KB per ballot); the wardens held about 6 GB each and purged it |
| Errors | 0 `ERROR`, 0 panic on the hub and the wardens |

Proving the ballots (the load driver, native, 32 cores) before and after the prover deadlock fix
(PR #45):

| Prover | Proofs/s | CPU-s per proof | Deadlocks |
|---|---|---|---|
| Before the fix | 22.3 | 1.35 | 3 in about 66k proofs |
| After the fix | 48.8 | 0.16 | none |

A batch holds about 72 ballots because 72 envelopes of about 660 KB fill the 48 MiB cap
(`MAX_BATCH_BYTES`), against 512 to 768 ballots per batch without proofs.

#### Hard-kill round

20,000 voters (about 22k ballots with revotes and 291 bad packages), same cluster and shape, real
ballot STARKs built beforehand, fixed prover. Faults were SIGKILLs, each restarted with the same
command: the hub at +20 s and +93 s of submission, warden 4 for 30 s, wardens 4 and 5 together for
60 s (3 wardens left, under q: no custody possible), and the hub 2 s into `Tallying`.

| | Result |
|---|---|
| Clients | all ballots answered, 0 failed requests, 30 transport retries |
| Hub restarts | healthy 0.2 to 0.4 s after each start |
| Queue | drained 11 min after submission started (including the 60 s custody outage), 285 batches |
| Bad packages | rejected at admission; one was logged and excluded at the freeze by its complaint proof |
| Result | `Finished` 12 s after the close, `Consistent`, 5 partials, tally exact (19,902 counted) |
| Full audit with every ballot proof | ok, 16 s |
| Errors | 0 `ERROR`, 0 panic on the hub and all wardens |

### What limits verified ingest

Under protocol 12 the hub pushed every envelope, proof included, to every warden, so each warden
received about 2.8 GB/min and the 1 GbE link saturated at about 67 ballots/s while logging. Protocol
14 takes the proofs off the custody push: wardens hold digests and fetch each body once, which
tripled the end-to-end rate. What bounds it now is the custody round (fetch, check every proof,
ack), about 4 s per batch, and how many requests are in flight: one client with one request at a
time waits about 2 s per request, the default 2 s batch interval (about 1 s with `--batch-interval-ms
0`). `wardens-sim stress`, ν = 5, 2,000 voters, one submitter, idle machine: request p50 2,482 to
1,995 ms (p95 4,523 to 2,014) once the poll hint follows the custody round, 1,478 to 820 ms without
the interval.

## Verified size sweep (one machine, protocol 14)

`wardens-sim stress`, a hub and the wardens as separate processes from the release binaries of main
(`e5bf21f`, simulator fix `64dcac8`), on the machine above. Every ballot is built and proved with a real
ballot STARK before submission; each election is closed, checked against its expected tally and
audited with `verify_election`. Revote 10 % unless the ballots equal the voters. Batches are split
under the hub's byte limits (about 125 proven ballots per request). Other work shared the machine
during some runs, so the rates are indicative; the results are not.

```sh
B/wardens-sim stress --hub-bin B/wardens-hub --warden-bin B/warden --work-dir <dir> --out <report.md> \
  --wardens <N> --elections <K> --nu <nu> --theta <theta> --q <q> --ballot <layout:n> \
  --voters <n> --revote 0.1 [--submitters <s>] [--fault <spec>]
```

| Run | ν / θ / q | Layout | Ballots | Submitters | Ingest (ballots/s) | Close to `Finished` | Result |
|---|---|---|---|---|---|---|---|
| smallest | 3 / 2 / 3 | `single:2` | 1,100 | 1 | 62 | 0.8 s | exact, audit ok |
| 10k voters | 5 / 3 / 4 | `yesno:8` | 11,000 | 2 | 83 | 3.5 s | exact, audit ok |
| ν = 7 | 7 / 4 / 6 | `multiple:12` | 3,300 | 1 | 46 | 1.8 s | exact, audit ok |
| ν = 16 | 16 / 9 / 12 | `ranked:8` | 2,200 | 1 | 15 | 4.8 s | exact, audit ok |
| ν = 16 | 16 / 9 / 12 | `ranked:8` | 2,200 | 4 | 47 | 4.6 s | exact, audit ok |
| widest ballot | 5 / 3 / 4 | `yesno:64` | 1,000 | 1 | 22 | 0.8 s | exact, audit ok |
| most options | 5 / 3 / 4 | `single:12` | 1,000 | 1 | 53 | 0.8 s | exact, audit ok |
| 8 elections at once (8 wardens) | 5 / 3 / 4 | `single:5` | 8 × 2,750 | 1 each | 146 together | 7.4 to 8.6 s | 8 of 8 exact, audits ok |
| warden 2 killed 15 s mid-vote | 5 / 3 / 4 | `ranked:5` | 5,500 | 1 | 46 | 2.1 s | exact, audit ok; back 0.3 s after restart |
| hub killed 5 s mid-vote | 5 / 3 / 4 | `multiple:8` | 5,500 | 1 | 45 | 2.2 s | exact, audit ok; 6 client retries, back 1.8 s after restart |

At 11,000 ballots the hub peaked at 877 MiB and each warden at about 250 MiB; each warden wrote
about 1.9 GiB (the bodies and proofs it keeps until the election ends).

## End to end, verified (real proofs, one machine)

`crates/wardens-e2e-verified/tests/bench.rs`: a hub and ν warden nodes in one process, each with its
`StarkValidator` and the real complaint verifier; 1,000 voters of weight 1, 8 fields (values 0 to
3, sum at most 16); 1,000 ballots proved on 32 threads (one single-threaded proof per thread), then
admitted in batches of 50 one after the other, then closed. Three runs.

```sh
# cargo test --release -p wardens-e2e-verified --test bench -- --ignored --nocapture
B/e2e-verified-bench --ignored --nocapture
```

| ν / θ | Prove 1,000 ballots (32 threads) | Admit 1,000 (batches of 50) | Close to result | Peak RSS |
|---|---|---|---|---|
| 5 / 3 | 10.31 s (10.21 to 10.32) | 8.84 s (8.77 to 9.01) | 626 ms (615 to 716) | 10 GB (whole test) |
| 16 / 9 | 36.65 s (36.29 to 36.87) | 20.78 s (20.48 to 21.32) | 1,662 ms (1,658 to 1,685) | 10 GB (whole test) |

Proving throughput is 97 ballots per second at ν = 5 on the whole machine, about 6 per second per
physical core (3 per hardware thread), and 27 per second at ν = 16. Admission of a verified ballot
(the hub checks the proof, then each warden checks it again with its custody check) runs at 113
ballots per second at ν = 5 and 48 at ν = 16 here, with one batch of 50 in flight at a time; the
close takes under two seconds at 1,000 ballots.
The hub's tick is 200 ms and the test polls every 100 ms, so close-to-result carries a few hundred
milliseconds of timer granularity.

Larger verified elections, ν = 5, one run each (a throwaway copy of the test with the voter count
from the environment; the in-process cluster as above):

```sh
VOTERS=<n> NU=5 B/harness/zz-verified-big --ignored --nocapture
```

| Voters | Prove (32 threads) | Admit (batches of 50) | Close to result | Peak RSS of the test |
|---|---|---|---|---|
| 1,000 | 10.3 s (97/s) | 8.8 s (113/s) | 0.63 s | 10 GB (both ν) |
| 5,000 | 51.7 s (97/s) | 45.7 s (109/s) | 1.80 s | 6.5 GB |
| 20,000 | 210.7 s (95/s) | 191.0 s (105/s) | 6.37 s | 17.8 GB |

20,000 is the largest verified election run here. It is bounded by this test's design, which holds
every proved envelope (about 660 KB each) in memory before it submits them and runs the hub and the
wardens in the same process, and by time: at 95 proofs per second on this machine a verified
election of 10^6 voters would need about 3 hours of proving alone (an extrapolation), which in a
real election the voters' devices do. Verified admission ran at about 105 to 113 ballots per second
with one batch of 50 in flight; each warden verifies every proof again in its custody check.

## End to end (unverified, historical)

Elections are now always verified, so the figures from here to "Hub storage per ballot" ran
without ballot proofs and describe an election mode that no longer exists; they are kept as
history. The verified figures are in "Verified elections on a LAN cluster" above.

### `wardens-sim run`, processes mode

One election, a hub and ν wardens as separate processes from the release binaries, 8 fields with
values 0 to 10, weight 1. The simulator builds every ballot first on one thread, then submits them
in batches of 256 with one sequencer (one batch in flight), closes, waits for `Finished`, and checks
the result with `verify_election`. A `/proc` sampler (every 2 s) gives each process's CPU time and
peak RSS; disk is `du` of each data directory after the run. Three runs per row.

```sh
B/wardens-sim run --mode processes --nu <nu> --theta <theta> --q <q> --nf 8 --max-value 10 \
  --voters <n> --revote <r> --batch 256 --hub-bin B/wardens-hub --warden-bin B/warden \
  --work-dir <dir> --out <report.md>
```

| ν / θ / q | Voters | Revote | Ballots | Ingest (ballots/s) | Batch ack p50 | Close to result | Hub CPU | CPU per warden | Warden peak RSS | Hub disk | Disk per warden |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 5 / 3 / 4 | 1,000 | 0 | 1,000 | 737 (708 to 748) | 347 ms | 3.45 s (3.44 to 3.46) | 0.9 s | 3.6 s | 143 MB | 68 MB | 58 MB |
| 5 / 3 / 4 | 1,000 | 0.1 | 1,100 | 734 (721 to 746) | 323 ms | 2.84 s (2.84 to 2.85) | 0.9 s | 3.8 s | 150 MB | 84 MB | 64 MB |
| 5 / 3 / 4 | 10,000 | 0 | 10,000 | 765 (761 to 766) | 325 ms | 5.12 s (4.91 to 5.13) | 7.5 s | 31.6 s | 209 MB | 652 MB | 580 MB |
| 5 / 3 / 4 | 10,000 | 0.1 | 11,000 | 765 (764 to 775) | 330 ms | 5.52 s (4.73 to 5.74) | 8.5 s | 33.2 s | 209 MB | 717 MB | 637 MB |
| 16 / 9 / 12 | 1,000 | 0 | 1,000 | 170 (170 to 171) | 1,467 ms | 3.54 s (3.51 to 3.71) | 16.4 s | 5.7 s | 238 MB | 242 MB | 185 MB |
| 16 / 9 / 12 | 1,000 | 0.1 | 1,100 | 167 (166 to 168) | 1,494 ms | 3.69 s (3.55 to 3.71) | 17.9 s | 6.2 s | 298 MB | 261 MB | 204 MB |
| 16 / 9 / 12 | 10,000 | 0 | 10,000 | 167 (155 to 186) | 1,518 ms | 10.75 s (10.54 to 11.23) | 170 s | 53.8 s | 286 MB | 1.94 GB | 1.85 GB |
| 16 / 9 / 12 | 10,000 | 0.1 | 11,000 | 165 (144 to 181) | 1,532 ms | 11.22 s (11.02 to 11.70) | 193 s | 57.8 s | 271 MB | 2.14 GB | 2.03 GB |

Close to result includes the hub's 2 s partial grace (`--partial-grace-secs 2`). The simulator's
own peak RSS is 386 MB at 1,000 voters, 3.8 GB at 10,000 (ν = 5) and 5.1 GB at 10,000 (ν = 16).

`wardens-sim run` cannot reach 100,000 voters on this machine. It keeps every voter (ML-DSA key
and a per-voter copy of the 216 KB commitment matrix, which `Voter` caches) and every built envelope
in memory before it submits anything: at ν = 5 its RSS reached 20.7 GB after about 200 s of the
single-threaded build (about 44,000 of 110,000 ballots), on course for about 55 GB with 59 GB of RAM
(and the swap already full), so the run was stopped. The limit is the simulator's design, not the
hub or the wardens; the streaming driver below removes it.

### Streaming driver, up to the largest election

Harness: a throwaway driver that drives the same SDK calls as the simulator (`Organizer`,
`Sequencer::submit_batch`, `verify_election`) on a hub and ν wardens started as processes with the
simulator's flags. It derives each voter's ML-DSA key from a seed when it needs it and builds the
package with `wardens_protocol::package::build_package` and one shared matrix, on 16 build threads,
streaming batches to 4 concurrent sequencers through a bounded queue, so its memory stays flat at
any size. Revotes are submitted after every first ballot is committed. It checks the hub's tally
against the expected one, then a separate process runs the full audit (`verify_election`).
Loopback traffic is the `lo` byte counter of `/proc/net/dev` over the run (the machine's other
loopback traffic is about 6 KB/s).

```sh
cluster.sh start <dir> <nu> <batch>     # warden keygen, hub, wardens: the simulator's flags
B/harness/zz-stream run --hub <url> --trusted <dir>/trusted.txt --nu <nu> --theta <theta> --q <q> \
  --nf 8 --max-value 10 --voters <n> --revote 0.1 --batch <768 or 256> --submitters 4 \
  --build-threads 16 --out <run.json>
B/harness/zz-stream check --hub <url> --trusted <dir>/trusted.txt --election <id> \
  --receipt <digest> --which audit
```

One run per row (the largest takes 41 minutes):

| ν / θ / q | Voters | Ballots (10 % revote) | Ingest (ballots/s) | Batch ack p50 / p95 | Close to result | Full audit | Driver peak RSS |
|---|---|---|---|---|---|---|---|
| 5 / 3 / 4 | 100,000 | 110,028 | 895 | 3.1 s / 3.8 s (768 per batch) | 32.4 s | 13.1 GB in 11.5 s, 0.6 GB RSS | 3.4 GB |
| 5 / 3 / 4 | 1,000,000 | 1,100,073 | 517 | 5.4 s / 10.1 s (768 per batch) | 300 s | 131.1 GB in 126 s, 1.2 GB RSS | 3.8 GB |
| 16 / 9 / 12 | 100,000 | 110,028 | 74 | 13.7 s / 18.6 s (256 per batch) | 94.8 s | 39.6 GB in 34.9 s, 0.7 GB RSS | 3.7 GB |

Every election finished with the expected tally and passed the full audit (`Finished`,
`Consistent`, ν partials, 0 excluded).

Per process, from the `/proc` samples:

| Run | Hub CPU | CPU per warden | Hub peak RSS | Warden peak RSS | Hub disk | Disk per warden | Written to disk, hub / each warden | Loopback traffic |
|---|---|---|---|---|---|---|---|---|
| ν = 5, 100,000 voters | 112 s | 326 s | 0.95 GB | 0.28 to 0.34 GB | 7.0 GB | 6.4 GB | 16.7 / 14.5 GB | 41.4 GB |
| ν = 5, 1,000,000 voters | 1,158 s | 3,182 s | 1.59 GB | 0.65 to 0.84 GB | 69.7 GB | 63.8 GB | 207 / 155 GB | 416 GB |
| ν = 16, 100,000 voters | 1,899 s | 578 to 596 s | 1.67 GB | 0.32 to 0.59 GB | 20.9 GB | 20.4 GB | 46.9 / 43.2 GB | 354 GB |

The one-million-voter election is the largest this machine ran: 1,000,000 voters in the census,
1,100,073 ballots in 35.5 minutes of submission (517 ballots per second on average), the result
5 minutes after the close, and a full audit of the 131 GB log in 2 minutes. Nothing ran out: the
hub and the wardens stayed under 1.6 GB of RSS, the disk kept over 800 GB free, and the CPU
averaged 8 of 32 threads busy during submission (other users' processes took under one thread).
What limited it is the ingest rate of one election, which fell as the databases grew:

| Minutes into submission | 0 to 2 | 4 to 6 | 8 to 10 | 12 to 14 | 16 to 18 | 20 to 22 | 24 to 26 | 28 to 30 | 32 to 34 |
|---|---|---|---|---|---|---|---|---|---|
| Ballots per second | 768 | 666 | 634 | 506 | 448 | 461 | 358 | 390 | 378 |

```mermaid
xychart-beta
    title "Ingest rate of one election vs time, 1,000,000 voters, nu = 5 (ballots/s)"
    x-axis "minutes into submission" [1, 5, 9, 13, 17, 21, 25, 29, 33]
    y-axis "ballots per second" 0 --> 900
    line [768, 666, 634, 506, 448, 461, 358, 390, 378]
```

Two things set that rate. The hub handles the batches of one election one at a time, so one election
commits one batch after the other (a 768-ballot batch about every 0.9 s at 100,000 voters, every 2 s
at the end of the 10^6 run; the sequencers' ack latency above includes the wait in that queue): the
per-batch work at each warden (decapsulate and check every package, ML-DSA, store, sign once with
SLH-DSA) is on the critical path, while most cores stay idle. And the six SQLite databases share one
NVMe: by the end of the run they held 389 GB, far more than the 40 GB page cache, the machine had
written 980 GB to the disk (each database writes about 2.3 times its final size: WAL, then
checkpoint), and `/proc/pressure/io` showed tasks stalled on IO about 21 % of the time. Running
several elections on the same wardens does not raise the total (stress below: four elections
together ingest 887 ballots per second), so the per-election pipeline is not the only limit: each
warden process, with its one SQLite store for every election, keeps about 1.6 cores busy and no
more. Separate disks per warden would lift the IO part; this machine cannot show by how much.

At ν = 16 both limits are tighter. The hub sends every envelope to all 16 wardens (3.2 MB of
loopback traffic per ballot against 0.38 MB at ν = 5), and its CPU per ballot grows to 17 ms,
against 1 ms at ν = 5; 17 databases take 3.2 MB per ballot (347 GB for this run) and wrote 737 GB.
With the IO stall share at about 44 %, the 100,000-voter election ingested 74 ballots per second,
against 165 per second for 10,000 voters (`wardens-sim run`, databases still in the page cache).
At 10^6 voters ν = 16 would need about 3.5 TB of disk on one machine, more than this one has free
(1.2 TB): 100,000 voters is the largest ν = 16 run here. At the measured 74 ballots per second a
million-voter ν = 16 election would take over 4 hours of submission on one machine, an
extrapolation. With each warden on its own machine and disk, the hub's 17 ms of CPU per ballot
(about 60 ballots per second for each core it can use) sets the ceiling.

## Stress: parallel elections and faults (unverified, historical)

`wardens-sim stress`: one cluster of warden processes and one hub, K elections at once (committee of
election `e` is wardens `e, e+1, ...` modulo N), ballots built first on 16 threads, then submitted
by every election at once; then all close; each election is checked against its expected tally and
with `verify_election`. 8 fields, values 0 to 10, ν = 5, θ = 3, q = 4. One run each.

```sh
B/wardens-sim stress --hub-bin B/wardens-hub --warden-bin B/warden --work-dir <dir> \
  --out <report.md> --wardens <N> --elections <K> --nu 5 --theta 3 --q 4 --nf 8 \
  --max-value 10 --voters <n> --revote <r> --batch 512 [--submitters 2] [--fault <spec>]
```

| Run | Wardens | Elections | Voters each | Ballots | Aggregate ingest (ballots/s) | Batch latency p50 / p95 | Close phase | Result |
|---|---|---|---|---|---|---|---|---|
| K = 4 | 5 | 4 | 25,000 (10 % revote) | 110,000 | 887 | 4.1 s / 7.4 s | 27.5 s | 4 of 4 correct and verified |
| K = 16 | 8 | 16 | 6,000 (10 % revote) | 105,600 | 991 | 7.4 s / 12.4 s | 26.1 s | 16 of 16 correct and verified |
| warden killed | 5 | 1 | 50,000 | 50,000 | 657 | 1.1 s / 3.0 s | 16.6 s | correct and verified |
| hub killed | 5 | 1 | 50,000 | 50,000 | 582 | 1.3 s / 3.1 s | 15.3 s | correct and verified |

```mermaid
xychart-beta
    title "Aggregate ingest vs parallel elections, nu = 5 (ballots/s)"
    x-axis "elections at once" [1, 4, 16]
    y-axis "ballots per second" 0 --> 1100
    bar [895, 887, 991]
```

(One election: the 100,000-voter streaming run, the same ballot shape.) A batch of 1,024 envelopes
of 16 fields no longer fits in `MAX_BATCH_BYTES` (48 MiB) at ν = 5: the stress tool refused it
client-side, so at most about 770 envelopes fit in one batch. Parallel elections share the
warden processes and the disk, and the total stays near 900 to 1,000 ballots per second: in K = 4
each warden averaged 1.6 cores during submission (peaks of 7 to 10), with up to 38 threads in
uninterruptible IO sleep at a sample. Peak RSS stayed at 1.6 GB (hub) and 0.5 to 1.0 GB (wardens)
for K = 4, 2.7 GB for the hub at K = 16.

Faults, `--fault kill-warden:2@submit+5/5` (SIGKILL warden 2 five seconds into submission, restart
it five seconds later) and `--fault kill-hub@submit+5/3` (SIGKILL the hub, restart it three seconds
later):

| Fault | Down for | Reconnected after restart | First commit after restart | Ingest in the 5 s buckets around it | Client errors |
|---|---|---|---|---|---|
| warden 2 killed | 5.0 s | 2.3 s | 3.5 s | 922, 717, 410, then 819 | none |
| hub killed | 3.0 s | 3.8 s (all wardens) | 3.5 s | 922, 0, 410, then 614 | 9 connect and 2 other transport errors, retried |

Both elections finished with the expected tally and passed `verify_election` with all 5 partials:
the restarted warden caught up and published its partial, and the restarted hub resumed from its
database while the sequencers retried.

## Verification: full audit vs light receipt check

A voter's receipt is its package digest. The light check (`verify_ballot_counted_light`) downloads
the key set, the partials, the r acks, the ν commitment sums and one Merkle path of the counted set,
and checks the receipt against them; the full check (`verify_ballot_counted_online`) first rebuilds
and checks the whole election from the log (without the ballot proofs). Both exist for verified
elections only: on an unverified election they return `NotVerifiedElection`, and the full audit
there is `verify_election`. Downloads are the client's received bytes over loopback.

Verified elections (`tests/bench.rs` at 1,000 ballots, three runs; a throwaway copy of it with the
voter count from the environment at 5,000 and 20,000, one run each), ν = 5 unless noted:

```sh
B/e2e-verified-bench --ignored --nocapture
VOTERS=<n> NU=5 B/harness/zz-verified-big --ignored --nocapture
```

| ν | Ballots | Light check: download, time | Full check: download, time |
|---|---|---|---|
| 5 | 1,000 | 220,252 bytes, 3 ms | 63.9 MB, 151 ms (127 to 173) |
| 5 | 5,000 | 220,348 bytes, 3 ms | 318.9 MB, 478 ms |
| 5 | 20,000 | 220,487 bytes, 4 ms | 1,275.7 MB, 2,812 ms |
| 16 | 1,000 | 664,812 bytes, 8 ms (8 to 10) | 192.6 MB, 266 ms (240 to 284) |

```mermaid
xychart-beta
    title "Full receipt check time vs ballots, verified, nu = 5 (ms)"
    x-axis "ballots" ["1,000", "5,000", "20,000"]
    y-axis "full check (ms)" 0 --> 3000
    line [151, 478, 2812]
```

```mermaid
xychart-beta
    title "Light receipt check time vs ballots, verified, nu = 5 (ms)"
    x-axis "ballots" ["1,000", "5,000", "20,000"]
    y-axis "light check (ms)" 0 --> 3000
    line [3, 3, 4]
```

The full check downloads 63.8 KB per ballot and takes 0.10 to 0.15 ms per ballot (download and
rebuild), about linear; at 10^6 ballots it would download about 64 GB. The light check grows by 32
bytes per doubling of the counted set (235 bytes from 1,000 to 20,000 ballots). The memory of the
two receipt checks cannot be separated inside the in-process test; the light check's evidence is
about 220 KB.

Unverified elections, full audit `verify_election` in its own process (`/usr/bin/time` for the
peak RSS):

| ν | Logged ballots | Downloaded | Time | Peak RSS | Download rate |
|---|---|---|---|---|---|
| 5 | 110,028 | 13.1 GB | 11.5 s | 0.61 GB | 1.14 GB/s |
| 5 | 1,100,073 | 131.1 GB | 126 s | 1.19 GB | 1.04 GB/s |
| 16 | 110,028 | 39.6 GB | 34.9 s | 0.69 GB | 1.13 GB/s |

```mermaid
xychart-beta
    title "Full audit download vs logged ballots, nu = 5 (GB, unverified)"
    x-axis "logged ballots" ["110,028", "1,100,073"]
    y-axis "downloaded (GB)" 0 --> 140
    bar [13.1, 131.1]
```

The full audit streams: its memory grows by 0.6 GB from 110,000 to 1.1 million ballots while the
download grows tenfold, and it runs at the loopback rate of about 1.1 GB/s, so at 10^6 voters it
costs 131 GB and two minutes on one machine (about 119 KB per logged ballot at ν = 5 and 360 KB at
ν = 16, about twice the envelope; this run did not break the rest down). The light check does not
grow with the
election except by its Merkle path (32 bytes per doubling): 220 KB at ν = 5 whether 1,000 or
20,000 ballots were cast, and a few milliseconds.

## Warden tally time vs counted ballots

Close to result is the organizer's close request to the `Finished` result: the hub freezes the
log, each warden re-opens its share of every counted package (decapsulate, derive `r`, check the
commitment, sum), signs its partial, and the hub waits the 2 s partial grace after the θ-th partial.
Warden CPU in the close is each warden's CPU time from the end of submission to the end of the run,
from the `/proc` samples (1,000 and 10,000 voters from `wardens-sim run`, the rest from the
streaming driver). On this machine all five wardens share the 32 threads.

| ν | Counted ballots | Logged ballots | Close to result | Minus the 2 s grace, per counted ballot | Warden CPU in the close, per counted ballot |
|---|---|---|---|---|---|
| 5 | 1,000 | 1,000 | 3.45 s | 1.45 ms | |
| 5 | 10,000 | 10,000 | 5.12 s | 0.31 ms | |
| 5 | 100,000 | 110,028 | 32.4 s | 0.30 ms | 1.43 ms (143 s per warden) |
| 5 | 1,000,000 | 1,100,073 | 300 s | 0.30 ms | 1.44 ms (1,435 s per warden) |
| 16 | 1,000 | 1,000 | 3.54 s | 1.54 ms | |
| 16 | 10,000 | 10,000 | 10.75 s | 0.88 ms | |
| 16 | 100,000 | 110,028 | 94.8 s | 0.93 ms | 1.49 ms (149 s per warden) |

```mermaid
xychart-beta
    title "Close to result per counted ballot, nu = 5, 5 wardens on one machine (ms, minus 2 s grace)"
    x-axis "counted ballots" ["1,000", "10,000", "100,000", "1,000,000"]
    y-axis "ms per counted ballot" 0 --> 1.6
    line [1.45, 0.31, 0.30, 0.30]
```

The tally is linear in the counted ballots once the fixed cost (ceremony messages, signatures, the
grace) is amortized: 0.30 ms of wall time per counted ballot at ν = 5 with five wardens on 32
threads, 5 minutes at 10^6. Each warden spends 1.44 ms of CPU per counted ballot, twice the
0.73 ms `check_share` of the micro-benchmark (the rest was not broken down here), and spreads it
over the cores: during the close the machine ran 25 of 32 threads busy, so the close is CPU-bound
here. A warden on its own 16-core machine would need about 1.44 ms × 10^6 / 16 ≈ 90 s at 10^6 if
its tally used every core, an estimate.

## End to end on a distributed test network (unverified, historical)

The same election code, run the way it is deployed: one hub and five wardens, each in its own
container (24 vCPU, network-attached SSD volume, private network between them), and two client
machines (8 and 32 cores) submitting over the internet. Stock census election, 100,000 voters,
ν = 5, θ = 3, 4 candidates in two questions (one single choice, one multiple choice, at most 2).
Unverified (no ballot proofs), as in the single-machine runs above.

Method:

- A throwaway streaming driver (not in the repository) derives the census from a seed, builds
  ballots on both clients (one shard each, two submitters per shard) and records every batch.
- Revotes are 10 %: 110,074 ballots in total (100,000 first ballots, 9,098 plain revotes, 490
  bad revotes, 486 bad first ballots).
- Invalid ballots are deterministic: 1,519 packages carry one warden's ciphertext corrupted, so
  the hub admits them (it cannot open ciphertexts) and the wardens exclude them. The tally must
  then equal the plan exactly: 98,967 voters counted, 1,033 whose final ballot was excluded.
- Admission refusals are probed on purpose (bad signature, not in census, wrong election, stale
  `cast_at`, malformed, duplicate package and others): each returns its specific code in 44 to
  140 ms.

### Per-step costs, protocol 10 baseline

Before submission the hub's per-batch query was fixed (see "A regression the large run found").

| Step | Result |
|---|---|
| Census (100,000 ML-DSA keys) + create + key ceremony | 5 s |
| Submission, 218 batches of 512 | 871 s, 126 ballots/s on average |
| Hub batch interval | 3.4 s at batch 32, 4.25 s at batch 217; 8 to 10 s when a warden catches up |
| Client latency per 512-envelope batch (4 submitters, queue wait included) | p50 16.0 s, p95 19.3 s, max 27.0 s; 0 failed |
| Close to the five exclusion reports | 2.5 s |
| Close to 4 / 5 partials | 89.9 s / 92.1 s |
| Close to `Finished` | 111.7 s, `Consistent` with 5 partials |
| Full audit from the 32-core client | 135.7 s, 12.0 GB (88 MB/s), 79 s of CPU, 0.84 GB RSS |
| Ballot build on the client, per thread | 5.5 ms (8 cores) and 8.1 ms (32 cores): package 4.7 to 7.0, signature 0.6 to 0.85, key 0.16 to 0.25 |
| Envelope | 62,344 bytes (full package 57,073, public form 51,793) |

The full audit is 109 KB per ballot, in line with the 119 KB measured on one machine. The upload
from the client is 62 KB per ballot plus TLS.

### Batch size, ν and parallel elections

12,000-voter elections, one submitter per client, rounds read from the hub's `batch committed`
log.

| Run | Median round | Per ballot | Rate |
|---|---|---|---|
| ν = 5, batch 128 | 0.98 s | 7.6 ms | about 120/s |
| ν = 5, batch 256 | 1.77 s | 6.9 ms | about 140/s |
| ν = 5, batch 512 | 3.10 s | 6.0 ms | about 158/s |
| ν = 3, batch 512 | 2.19 s | 4.3 ms | 233/s |
| 3 elections at once, ν = 5, batch 512 | 7.8 s each | - | 67/s each, about 202/s total |

The fit is round ≈ 0.27 s + k × (1.75 ms + ν × 0.85 ms) for a batch of k ballots. The fixed part
per batch is small, so larger batches add little (about 170/s at 800). Three elections in parallel
share the same cap of about 200 ballots/s, so the limit belongs to the hub, not to one election's
serial chain. CPU stays low throughout (hub at most 0.8 vCPU, wardens at most 1.3 of 24).

```mermaid
xychart-beta
    title "Median round vs batch size, nu = 5 (s)"
    x-axis "batch (ballots)" [128, 256, 512]
    y-axis "round (s)" 0 --> 4
    line [0.98, 1.77, 3.10]
```

### A regression the large run found

The first 100k attempt showed the hub's batch interval growing with the election: a per-package
lookup (`max(cast_at)` for one voter) used a newer `(election_id, cast_at)` index and visited
every logged package, so ingest was quadratic. Wardens were unaffected. It showed up as under
one vCPU, not as load. After the fix the interval is flat:

| Batch number | 1 | 8 | 16 | 25 | 32 | 68 | 103 | 136 | 217 |
|---|---|---|---|---|---|---|---|---|---|
| Interval before the fix (s) | 2.9 | 5.1 | 8.0 | 11.7 | - | - | - | - | - |
| Interval after the fix (s) | - | - | - | - | 3.4 | 3.7 | 4.0 | 4.1 | 4.25 |

```mermaid
xychart-beta
    title "Hub batch interval before the fix (s)"
    x-axis "batch number" [1, 8, 16, 25]
    y-axis "interval (s)" 0 --> 14
    line [2.9, 5.1, 8.0, 11.7]
```

The run was stopped at 57 batches. Behind a proxy with a 100 s limit, batches submitted by eight
submitters also failed with a gateway timeout; with 512-envelope bodies of about 32 MB a client
batch has to commit well inside that limit.

### Protocol 11: ingest queue

The hub accepts small requests (8 envelopes), answers `202` once the group is durable in a queue,
and forms 512-ballot batches from the queue. Same testnet and clients, 16 requests in flight per
machine, `MALLOC_ARENA_MAX=2`.

| | Queue run (protocol 11) | Baseline (protocol 10) |
|---|---|---|
| Ballots | 110,009 (1,531 unopenable) | 110,074 (1,519) |
| Submit window, first request to empty queue | 18.3 min, about 100 ballots/s | 14.5 min, about 126 ballots/s |
| Logged rate while clients submit / after | 85 to 100/s / about 125/s | about 126/s |
| Hub batch | 512 every 5.1 s while enqueueing, 4 s after | 512 every 3.4 to 4.25 s |
| Client request latency | p50 2.0 s, p95 2.9 s, p99 3.4 s, max 4.0 s (202) | p50 16 s, p95 19 s |
| Failures | 0 ballots, one 502 retried, no timeout | 0 |
| Queue | peak 34,361 queued, oldest 285 s | none |
| Enqueue writer | 83 to 93 group commits/min, writer wait p95 about 1 s (max 1.7 s) | none |
| Close to `Finished` | 51 s, θ = 3 partials at +14 s, `NoCrossCheck` | 112 s, `Consistent` |
| Full audit | 136 s, 12.07 GB, 79 s CPU, 0.76 GB RSS | 136 s, 12.0 GB |

The tally matches the plan (98,995 counted, 1,531 excluded as expected) and nothing is lost. The
request latency is the point of the queue: a client waits seconds instead of 16 s, and the
platform's gateway limit is out of reach. Throughput is lower, not higher: enqueue and commit
share the hub's one SQLite writer and every ballot is written twice. A 30k run with `--max-batch
1024` (881-envelope batches every 7.0 s) logged 117 ballots/s while enqueueing, 17 % more, but
the writer wait (p95 1.8 s) and the 202 latency (p95 3.2 s) got worse, as bigger commits hold the
writer longer.

`NoCrossCheck`: the partials arrived at +10, +11, +14, +28 and +51 s; the hub finished at +51 s
holding three, so the optional cross-check was lost although all five wardens were healthy. The
tally is still correct (θ valid partials); the grace after θ is shorter than the wardens' spread.

### Resources, 100k voters

| | CPU, average / peak | Memory, peak | Disk, per 110k ballots |
|---|---|---|---|
| Hub | 0.31 to 0.34 / 0.56 to 0.61 vCPU | 8.4 to 8.8 GB | 7.2 to 10.6 GB |
| Each warden | about 0.34 to 0.39 / 2.0 to 5.3 vCPU | 6.1 to 7.4 GB | 6.1 to 6.2 GB |

Memory is the container's figure, which includes the page cache of the database files, so it
overstates what the processes hold: on one machine the hub stayed at 0.95 GB and a warden at
0.3 GB at 10^5 voters. Setting `MALLOC_ARENA_MAX=2` is advised for the long-lived processes. Disk
is about 96 KB per ballot at the hub and 56 KB at each warden, close to the 63 and 58 KB of the
one-machine run. The 24 vCPU limit is never close to being used.

### What limits it

- Fan-out per hub: every envelope goes to all ν wardens, so the round grows by about 0.85 ms per
  warden per ballot and several elections share one cap of about 200 ballots/s. The figures fit
  the hub's outbound network on the private network being the bottleneck; this is a hypothesis
  still to confirm by timing the push per warden.
- One SQLite writer and a double write: with the queue, enqueue and commit share one writer on a
  network volume and each ballot is written twice.
- One batch in custody at a time: a second batch in flight does not help while the fan-out is
  the cap.
- Periodic catch-ups: a warden that missed a batch catches up while the hub waits, which shows as
  8 to 10 s intervals; and the grace after θ partials can be shorter than the wardens' spread.

Next stages: store each package once (see "Hub storage per ballot" below), and shard elections
across hubs so that the cap applies to a shard instead of the whole deployment.

## Hub storage per ballot: the store-once schema

Harness: `crates/wardens-hub/tests/store_once_cost.rs`, an ignored release test on the hub's own
store calls (`store::enqueue`, `store::commit_batch`) and a real `hub.db`, so the writer runs
alone, without HTTP or wardens. Envelopes have the sizes of SPEC "Sizes" at ν = 5 and 16 fields
(52,113-byte public package, 5,261 bytes of voter key and signature, five 1,088-byte
ciphertexts) and random-looking digests, voters and nonces. The test logs `STORE_ONCE_COST_ROWS`
ballots, keeps 4,096 queued, then measures 40 rounds of 512 ballots (enqueued 64 a transaction,
the group size the 100k testnet run saw, then committed as one batch): bytes sent to storage per
ballot (`/proc/self/io` `write_bytes` less `cancelled_write_bytes`), and how long each enqueue
and commit transaction held the writer. A last round runs alone with the WAL truncated before
each step, for the WAL of its enqueues and of its commit. One run per row, on an Intel Core
i9-14900K with one NVMe SSD (ext4 on LVM), release build, the checkpoint task on (as the hub runs)
unless the row says otherwise.

```sh
STORE_ONCE_COST_ROWS=1000000 STORE_ONCE_COST_CHECKPOINT=task \
  cargo test --release -p wardens-hub --test store_once_cost -- --ignored --nocapture
```

| Logged | Storage | Written per ballot | WAL of a 512 commit | Enqueue hold p95 / p99 / max (64 rows) | Commit hold p50 / p95 / max | `hub.db` |
|---|---|---|---|---|---|---|
| 10^5 | schema 19, SQLite's checkpoint | 537 KB | 45.4 MB | 30 / 33 / 36 ms | 77 / 84 / 84 ms | 8.2 GB |
| 10^5 | bodies, SQLite's checkpoint | 428 KB | 15.6 MB | 186 / 242 / 321 ms | 56 / 207 / 226 ms | 9.2 GB |
| 10^5 | bodies | 380 KB | 15.6 MB | 95 / 262 / 877 ms | 41 / 115 / 676 ms | 9.2 GB |
| 10^5 | + ciphertexts appended | 210 KB | 15.7 MB | 13 / 47 / 94 ms | 36 / 47 / 101 ms | 9.2 GB |
| 10^5 | + bodies in parts | 204 KB | 15.7 MB | 80 / 85 / 88 ms | 31 / 84 / 86 ms | 8.6 GB |
| 10^5 | + task RESTART at 256 MiB | 207 KB | 15.7 MB | 11 / 17 / 23 ms | 29 / 31 / 35 ms | 8.6 GB |
| 10^6 | schema 19, SQLite's checkpoint | 617 KB | 50.7 MB | 571 / 738 / 829 ms | 103 / 1,770 / 1,933 ms | 66.9 GB |
| 10^6 | bodies, SQLite's checkpoint | 505 KB | 20.9 MB | 182 / 250 / 307 ms | 89 / 351 / 438 ms | 75.2 GB |
| 10^6 | bodies | 459 KB | 20.9 MB | 176 / 666 / 1,389 ms | 77 / 218 / 324 ms | 75.2 GB |
| 10^6 | + ciphertexts appended | 255 KB | 20.9 MB | 85 / 102 / 1,465 ms | 46 / 103 / 208 ms | 74.8 GB |
| 10^6 | + bodies in parts | 243 KB | 20.9 MB | 92 / 116 / 673 ms | 37 / 104 / 327 ms | 70.7 GB |
| 10^6 | + task RESTART at 256 MiB | 244 KB | 20.9 MB | 91 / 152 / 369 ms | 36 / 99 / 242 ms | 70.7 GB |
| 10^6 | same, 256 MiB page cache | 243 KB | 20.9 MB | 81 / 97 / 228 ms | 27 / 116 / 149 ms | 70.7 GB |

The acceptance bounds the test asserts (store-once AC8 and AC1, ruling R15b) are at most
250 KB written per ballot, and at most 16 MB of WAL for a 512-ballot commit with 10^5 ballots
logged and 22 MB with 10^6; the last rows of each size meet them (207 KB and 15.7 MB at 10^5,
244 KB and 20.9 MB at 10^6). Each "+" row adds one change to the row above. With the RESTART from the checkpoint task the
writer forced no RESTART (311 and 292 before it at 10^6); the task's RESTARTs, writer jobs
between two transactions, took at most 50 ms at 10^5 and 492 ms at 10^6.

Where the bytes go at 10^6 logged, all changes in (one round alone, per ballot): the enqueue
writes 95 KB of WAL (by table, estimated from the round 1 breakdown at 10^5: the body about
65 KB, the queue row and its six indexes about 24 KB, the ciphertexts about 6 KB) and its
checkpoint 73 KB more; the commit writes 41 KB of WAL and 41 KB
at its checkpoint, almost all of it for the two random-key unique indexes of `log_packages`
(digest, and voter and nonce), whose leaves a 512-batch touches nearly one each. Before the
ciphertexts were appended, `cts` took 104 KB of WAL per ballot (five 1.1 KB rows into random
leaves of a WITHOUT ROWID tree, about five pages rebalanced per ballot).

- The commit no longer copies a ballot: at 10^6 its WAL fell from 51 MB to 21 MB and its p95
  hold from 1.8 s to 0.1 s; bytes written per ballot fell from 617 KB to 244 KB.
- What is left is index pages: the log's two unique indexes and the queue's three random ones
  set the commit's WAL (16-21 MB) and about 40 % of the bytes. A larger page cache changes
  neither.

## Conclusions

Bottlenecks, in the order a growing election meets them (items 1 to 3 measured on unverified
elections, historical; verified ingest is limited by bandwidth, see above):

1. **One election's ingest pipeline.** The hub handles one election's batches one at a time, and
   every warden must check, store and sign each batch before the next goes out, so one election
   ingests one batch after the other: 700 to 900 ballots/s at ν = 5 with small databases, 165/s at
   ν = 16. Most cores stay idle while it runs. More elections on the same wardens do not add up
   (887 ballots/s for four, 991 for sixteen on eight wardens): each warden process keeps about 1.6
   cores busy.
2. **Storage.** Each ballot costs about 63 KB at the hub and 58 KB at every warden at ν = 5 (3.2 MB
   in all at ν = 16), and SQLite writes about 2.3 times that. With every database on one disk the
   IO stall share reached 21 % (ν = 5, 10^6 voters) and 44 % (ν = 16, 10^5 voters), and the ingest
   rate halved while the databases grew past the 40 GB page cache. Disk size, not RAM or CPU, is
   what stops a 10^6-voter ν = 16 election on this machine (about 3.5 TB).
3. **The hub's fan-out at large ν.** The hub forwards every envelope to every warden: loopback
   traffic is about ν + 1 envelopes per ballot (0.38 MB at ν = 5, 3.2 MB at ν = 16), and the hub's
   CPU per ballot grows from 1 ms to 17 ms. At ν = 16 the hub, not the wardens, is the busiest
   process.
4. **Proving, for verified elections.** Under P64x4 a proof costs 0.45 to 1.75 s of one core
   natively and about twice that in WASM: a desktop browser proves in about 0.8 s at ν = 5 and
   2.4 s at ν = 16, up to 4.0 s cold near the widest policy, with 0.2 to 0.6 GB of memory and up
   to 1.04 GB. A server proving for voters gets about 6 proofs per second per physical core at
   ν = 5 (P16x4). Verifying a proof (2.4 ms)
   is 96 % of the hub's admission cost, and admission scales with the cores (5,800 proofs/s).

Scaling laws measured here:

- Prove time ≈ a step function of ν (flat to ν = 5, about 2 times at ν = 9, 3.3 times at ν = 16),
  plus 0.4 (ν = 5) to 0.8 ms (ν = 16) per field; proof size ≈ 580 to 610 KB plus 3 (ν = 5) to
  6 KB (ν = 16) per lane, more with `unique_values`.
- Voter package build ≈ 0.73·ν ms; warden custody check 0.73 ms per package; warden tally 1.44 ms of
  CPU per counted ballot; hub close: a fixed few seconds plus the wardens' tally.
- Storage and audit download are linear in the ballots: 63 KB (hub), 58 KB (each warden) and
  119 KB (full audit) per ballot at ν = 5; the light receipt check stays at about 220 KB.
- Memory grows slowly with the election: the hub peaked at 0.95 GB at 10^5 and 1.6 GB at 10^6
  voters, each warden at 0.3 and 0.8 GB, the full audit at 0.6 and 1.2 GB, while the data grew
  tenfold. The component that grows in step with the voters is the simulator's `run` mode, which
  keeps every voter and envelope in memory (about 0.47 MB per ballot at ν = 5) and fails well
  before 100,000 voters on 59 GB.

What dominates the cost of a 10^6-voter election at ν = 5 on one machine: submission time (35 min,
pipeline and disk bound), then the wardens' tally CPU (5 × 24 CPU-minutes, 5 minutes of wall time on
32 threads), then the audit (2 minutes for 131 GB). Proving adds about 44 CPU-hours for a verified
election (10^6 × 0.16 s on one core), spread over the voters' own devices.
