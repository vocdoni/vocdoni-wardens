# Benchmark: sumcheck (two PCS backends) vs. STARK, native

Measured on 2027-01-02 at commit `66bc256` (`66bc2560a30e76b73edcefbb6b1877d7fba84b7d`). The sumcheck prover of
this crate, once per PCS backend and profile (STATEMENT.md §PCS backends, §Profiles), and
the deployed STARK of `wardens-circuit` prove the same ballot STATEMENT (crate STATEMENT.md
§Statement); this table compares them on the same fixtures with the same toolchain, binary,
thread setting and harness.

## Machine and method

| Item | Value |
|---|---|
| CPU | AMD Ryzen 9 5900XT 16-Core Processor (32 cores) |
| Toolchain | rustc 1.99.1 (58cf8f9c3 2026-10-13) (release profile, `lto = "fat"`) |
| Threads | `RAYON_NUM_THREADS=1`, one process per prover; peak RSS from `/proc/self/status` `VmHWM` |
| Fixtures | `crates/wardens-wasm/examples/fixture.rs` config `bench` at ν = 5 θ = 3 n = 8 and ν = 16 θ = 9 n = 8 |
| Prove runs | 6 per (fixture, prover): run 1 cold, the rest warm. Table gives warm median. |
| Verify | 7 verify calls on the last proof per (fixture, prover); table gives median |

Commands (`scripts/sumcheck-bench.sh`; the pinned binaries and fixtures live under
`SUMCHECK_BENCH_BIN` and `SUMCHECK_BENCH_DIR`, by default under `~/.cache/vocdoni-wardens`):

```sh
cargo build --release --locked -p ballot-sumcheck-proof --example compare
cargo build --release --locked -p wardens-wasm --example fixture
fixture <dir>/fixture-5-3-8-bench  5  3 8 bench
fixture <dir>/fixture-16-9-8-bench 16 9 8 bench
for p in stark fri-b16 fri-b4 whir-b16 whir-b4 whir-w6 whir-w5; do
  RAYON_NUM_THREADS=1 compare <dir>/fixture-5-3-8-bench $p 6
done
# repeat for ν = 16
```

## Results

Summary (weakest proven security bits, warm prove median, proof size, verify median; the
full tables with cold prove and peak RSS follow):

| Prover | Proven bits | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|---|
| STARK (P64x4q29) | 101.4 | 984 ms | 313 KB | 3001 ms | 330 KB | 2.5 ms |
| fri-b16 | 94.6 | 336 ms | 134 KB | 1572 ms | 162 KB | 2.2 ms |
| whir-b16 | 86.4 | 128 ms | 82 KB | 475 ms | 94 KB | 1.3 ms |
| fri-b4 | 96.2 | 152 ms | 195 KB | 607 ms | 246 KB | 3.2 ms |
| whir-b4 | 90.4 | 74 ms | 114 KB | 240 ms | 132 KB | 1.6 ms |
| whir-w6 | 100.4 | 516 ms | 61 KB | 1691 ms | 70 KB | 1.2 ms |
| whir-w5 | 100.4 | 348 ms | 63 KB | 1167 ms | 81 KB | 1.2 ms |

The sumcheck figures are the proven bits at `N = 2^17`, the weaker of the two sizes, the
minimum over the PCS terms and the outer protocol's field terms
(`security::bits_table_every_backend`); the STARK's is the weakest of its three accountings,
BCHKS25 (SPEC.md "STARK security").

ν = 5, θ = 3, n = 8 (`bench` fixture, `N = 2^15`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P64x4q29) | 984.2 ms | 1296.9 ms | 320601 (313.1 KB) | 194 MB | 1.91 ms |
| sumcheck fri-b16 | 336.2 ms | 434.2 ms | 136897 (133.7 KB) | 220 MB | 1.65 ms |
| sumcheck fri-b4 | 152.5 ms | 185.0 ms | 199802 (195.1 KB) | 67 MB | 2.39 ms |
| sumcheck whir-b16 | 127.5 ms | 135.0 ms | 84182 (82.2 KB) | 54 MB | 0.91 ms |
| sumcheck whir-b4 | 73.8 ms | 73.3 ms | 116899 (114.2 KB) | 20 MB | 1.15 ms |
| sumcheck whir-w6 | 516.3 ms | 534.1 ms | 62775 (61.3 KB) | 138 MB | 0.71 ms |
| sumcheck whir-w5 | 348.4 ms | 494.2 ms | 64822 (63.3 KB) | 82 MB | 0.75 ms |

ν = 16, θ = 9, n = 8 (`bench` fixture, `N = 2^17`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P64x4q29) | 3001.3 ms | 3591.5 ms | 337469 (329.6 KB) | 543 MB | 2.55 ms |
| sumcheck fri-b16 | 1571.6 ms | 1816.3 ms | 165868 (162.0 KB) | 863 MB | 2.25 ms |
| sumcheck fri-b4 | 607.3 ms | 740.7 ms | 251748 (245.8 KB) | 258 MB | 3.17 ms |
| sumcheck whir-b16 | 474.6 ms | 567.7 ms | 96237 (94.0 KB) | 210 MB | 1.30 ms |
| sumcheck whir-b4 | 239.9 ms | 266.7 ms | 135095 (131.9 KB) | 69 MB | 1.61 ms |
| sumcheck whir-w6 | 1691.0 ms | 1808.7 ms | 71204 (69.5 KB) | 507 MB | 1.18 ms |
| sumcheck whir-w5 | 1167.0 ms | 1151.9 ms | 83015 (81.1 KB) | 303 MB | 1.23 ms |

## Ratios against the STARK

Prove time and proof size of every profile over the STARK's, at each size (warm medians):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof |
|---|---|---|---|---|
| fri-b16 | 0.34x | 0.43x | 0.52x | 0.49x |
| whir-b16 | 0.13x | 0.26x | 0.16x | 0.29x |
| fri-b4 | 0.15x | 0.62x | 0.20x | 0.75x |
| whir-b4 | 0.07x | 0.36x | 0.08x | 0.40x |
| whir-w6 | 0.52x | 0.20x | 0.56x | 0.21x |
| whir-w5 | 0.35x | 0.20x | 0.39x | 0.25x |

## Security

The STARK row is the deployed ballot proof, suite `0xB7`: Plonky3 FRI at profile `P64x4q29`
(log blowup 6, 29 queries, 22-bit query PoW, 23-bit batch PoW, 12-bit commit PoW, compact
openings), at least 104.88 proven bits under DKT26 and 101.37 under BCHKS25 (SPEC.md "STARK
security"). The sumcheck's `B16` profiles keep the dial of the STARK's earlier profile
`P16x4` (log blowup 4, 46 queries, 16-bit query PoW; the `0xB5` ballots) for both backends,
and `B4` is the low-blowup dial (log blowup 2, 93 queries). Neither reaches the proven bar on
the flat witness of `N ∈ {2^15, 2^17}`: FRI has 94.6 to 97.9 proven Johnson bits, the
equal-dial WHIR profiles 86 to 95 with every round accounted (STATEMENT.md §Profiles,
§Security status). Read the
`B16` and `B4` ratios as the cost of each backend at a lighter dial than the STARK's, not as a
comparison at equal proven security. The `whir-w6` and `whir-w5` rows are the two profiles
proven at 100 bits in both readings of STATEMENT.md §Profiles, grinding included, and the
rows to set against the STARK at the project's proven bar. Their cost over the equal-dial
WHIR profiles is that bar: about 4.5 million single-threaded Blake3 evaluations of grinding
per proof (query, fold and batch grinds of 12 to 20 bits) and a codeword domain 4× (`W6`) or
2× (`W5`) larger than `B16`'s.

Caveat. Neither prover is constant time; both are proofs of concept. The sumcheck prover is
not wired into the protocol, the hub, the wardens, the SDK or `PROOF_SUITE`. The BENCHMARK.md
at the repository root is the measured cost of the deployed proof on the reference machine.
