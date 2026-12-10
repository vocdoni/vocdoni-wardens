# Benchmarks

> Work in progress (snapshot of 2026-12-10, 09:50 UTC): the sections below are measured and final; the
> one-million-voter run, WASM proving, stress and fault runs, audit versus light check at scale, the
> tally and the summary are still running and will be added.

<!-- summary: filled in when every section is measured -->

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

- One benchmark at a time on an otherwise idle machine (background services only, load average
  about 1 before each run).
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
ν = 5 and then steps up (294 ms at ν = 9, about 500 ms at ν = 16): the trace height is a power of
two, and the ν commitment openings fill it. From 1 to 64 fields it grows by 15 % at ν = 5 and 10 %
at ν = 16. The proof stays between 580 KB and 800 KB in approval mode, under a fifth of `MAX_PROOF_BYTES`.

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
fields against 680 KB for range15. The largest honest proof measured is 959,225 bytes (ranked, 32
fields, ν = 16), under a quarter of `MAX_PROOF_BYTES`; the largest prove time 586 ms on one thread.
Verification costs 2.3 to 3.7 ms on one thread in every shape.

Plonky3's multithreading helps only where the trace is tall (large ν) and narrow:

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

<!-- wasm section -->

## Complaint proofs

`complaint-bench` (P16, 45 queries, 14-bit batch proof of work; conjectured 107.06 bits, proven
100.48 bits), built with `--features parallel`. Each configuration ran in three fresh processes of
five proofs each, so each process gives one cold verification (the first, which builds the setup)
and four with the setup cached. Prove is the median of each process's median; ranges are across the
three processes.

```sh
B/complaint-bench --threads <t> --kind <seed|malformed> --runs 5
```

| Kind | Threads | Prove | Verify, cold | Verify, setup cached | Proof | Peak RSS |
|---|---|---|---|---|---|---|
| seed claim | 1 | 0.893 s (0.891 to 0.901) | 30 ms (29 to 30) | 8 ms | 2.44 MB | 0.58 GB |
| seed claim | 4 | 0.306 s (0.305 to 0.306) | 27 ms (27 to 28) | 8 ms | 2.44 MB | 0.59 GB |
| seed claim | 8 | 0.219 s (0.219 to 0.221) | 27 ms | 8 ms | 2.44 MB | 0.59 GB |
| seed claim | 16 | 0.184 s (0.182 to 0.191) | 27 ms (27 to 28) | 8 to 9 ms | 2.44 MB | 0.58 GB |
| seed claim | 32 | 0.190 s (0.190 to 0.191) | 27 ms | 8 to 9 ms | 2.44 MB | 0.61 GB |
| malformed claim | 1 | 0.901 s (0.897 to 0.902) | 29 ms (29 to 30) | 8 ms | 2.44 MB | 0.57 GB |
| malformed claim | 32 | 0.194 s (0.193 to 0.196) | 28 ms (27 to 29) | 8 to 10 ms | 2.44 MB | 0.60 GB |

```mermaid
xychart-beta
    title "Complaint proof, seed claim: prove time vs threads (s)"
    x-axis "threads" [1, 4, 8, 16, 32]
    y-axis "prove (s)" 0 --> 1
    line [0.893, 0.306, 0.219, 0.184, 0.190]
```

The complaint proof scales to the 16 physical cores (4.9 times faster) and no further: the 16 SMT
siblings add nothing. Both claims cost the same. A complaint is rare (one per misbehaving ballot and
warden), so even one thread is cheap next to a batch acknowledgement.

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

With proofs, the ballot STARK is 96 % of the cost and admission scales with the cores: about
5,800 envelopes per second on the whole machine, 14 times one thread. Without proofs an envelope
costs 0.1 ms (mostly the voter's ML-DSA verification); a 64-envelope batch is then too small to
feed more than 8 threads, and above that thread start-up costs more than it saves. The hub sizes
its pool the same way (one thread per 8 envelopes, `MIN_CHUNK`, at most the core count), so it
never runs 32 threads on such a batch. A CSP credential adds 0.034 ms per envelope.
Building and proving the 512 ballots took 5.5 s on 32 threads (93 proved ballots per second).

## End to end, verified (real proofs)

`crates/wardens-e2e-verified/tests/bench.rs`: a hub and ν warden nodes in one process, each with its
`StarkValidator` and the real complaint verifier; 1,000 voters of weight 1, 8 fields (values 0 to
3, sum at most 16); 1,000 ballots proved on 32 threads (one single-threaded proof per thread), then
admitted in batches of 50 one after the other, then closed. Three runs.

```sh
B/e2e-verified-bench --ignored --nocapture   # cargo test --release -p wardens-e2e-verified --test bench
```

| ν / θ | Prove 1,000 ballots (32 threads) | Admit 1,000 (batches of 50) | Close to result | Peak RSS |
|---|---|---|---|---|
| 5 / 3 | 10.31 s (10.21 to 10.32) | 8.84 s (8.77 to 9.01) | 626 ms (615 to 716) | 10 GB (whole test) |
| 16 / 9 | 36.65 s (36.29 to 36.87) | 20.78 s (20.48 to 21.32) | 1,662 ms (1,658 to 1,685) | 10 GB (whole test) |

Proving throughput is 97 ballots per second at ν = 5 on the whole machine, about 6 per second per
physical core (3 per hardware thread), and 27 per second at ν = 16. Admission of a verified ballot
(the hub checks the proof, then each warden checks it again with its custody check) runs at 113
ballots per second at ν = 5 and 48 at ν = 16 here, with one batch of 50 in flight at a time; the
close costs well under two seconds at either size because the hub keeps running commitment sums.
The hub's tick is 200 ms and the test polls every 100 ms, so close-to-result carries a few hundred
milliseconds of timer granularity.

<!-- verified big -->

## End to end, unverified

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

<!-- stream table -->
