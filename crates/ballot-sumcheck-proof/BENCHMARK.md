Benchmarkrk: sumcheck (four PCS backends) vs. STARK, native

Measured on 2026-12-22 at commit `436136e` (`436136e0ce020a1cc28b81c9f0baf5b60b364aa9`). The sumcheck prover of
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
for p in stark fri-b16 fri-b4 basefold-b16 basefold-b4 ligero-b16 ligero-b4 whir-b16 whir-b4 whir-w6 whir-w5; do
  RAYON_NUM_THREADS=1 compare <dir>/fixture-5-3-8-bench $p 6
done
# repeat for ν = 16
```

## Results

Summary (warm prove median, proof size, verify median; the full tables with cold prove and
peak RSS follow):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|
| STARK (P16x4) | 214 ms | 585 KB | 770 ms | 615 KB | 3.7 ms |
| fri-b16 | 327 ms | 135 KB | 1605 ms | 166 KB | 7.8 ms |
| basefold-b16 | 307 ms | 96 KB | 1256 ms | 123 KB | 4.4 ms |
| ligero-b16 | 99 ms | 109 KB | 449 ms | 191 KB | 6.9 ms |
| whir-b16 | 198 ms | 82 KB | 774 ms | 94 KB | 4.2 ms |
| fri-b4 | 152 ms | 192 KB | 596 ms | 246 KB | 8.6 ms |
| basefold-b4 | 97 ms | 134 KB | 378 ms | 175 KB | 4.9 ms |
| ligero-b4 | 46 ms | 155 KB | 169 ms | 272 KB | 5.7 ms |
| whir-b4 | 80 ms | 114 KB | 293 ms | 133 KB | 4.6 ms |
| whir-w6 | 891 ms | 62 KB | 3228 ms | 70 KB | 3.9 ms |
| whir-w5 | 491 ms | 64 KB | 1664 ms | 80 KB | 4.0 ms |

ν = 5, θ = 3, n = 8 (`bench` fixture, `N = 2^15`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 213.7 ms | 243.7 ms | 598579 (584.5 KB) | 55 MB | 3.08 ms |
| sumcheck fri-b16 | 326.7 ms | 423.6 ms | 138696 (135.4 KB) | 220 MB | 3.32 ms |
| sumcheck fri-b4 | 152.3 ms | 175.9 ms | 196724 (192.1 KB) | 68 MB | 3.97 ms |
| sumcheck basefold-b16 | 307.1 ms | 322.3 ms | 98538 (96.2 KB) | 59 MB | 1.98 ms |
| sumcheck basefold-b4 | 97.0 ms | 101.1 ms | 137442 (134.2 KB) | 21 MB | 2.48 ms |
| sumcheck ligero-b16 | 98.7 ms | 116.1 ms | 111882 (109.3 KB) | 37 MB | 3.01 ms |
| sumcheck ligero-b4 | 45.7 ms | 52.9 ms | 158493 (154.8 KB) | 19 MB | 2.42 ms |
| sumcheck whir-b16 | 197.6 ms | 208.5 ms | 84443 (82.5 KB) | 54 MB | 2.01 ms |
| sumcheck whir-b4 | 80.2 ms | 113.8 ms | 116482 (113.8 KB) | 21 MB | 2.36 ms |
| sumcheck whir-w6 | 890.8 ms | 1206.1 ms | 63142 (61.7 KB) | 138 MB | 1.71 ms |
| sumcheck whir-w5 | 491.4 ms | 440.8 ms | 66046 (64.5 KB) | 82 MB | 1.81 ms |

ν = 16, θ = 9, n = 8 (`bench` fixture, `N = 2^17`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 770.5 ms | 814.4 ms | 630186 (615.4 KB) | 148 MB | 3.69 ms |
| sumcheck fri-b16 | 1605.0 ms | 1802.9 ms | 169756 (165.8 KB) | 863 MB | 7.76 ms |
| sumcheck fri-b4 | 595.7 ms | 722.1 ms | 252154 (246.2 KB) | 258 MB | 8.65 ms |
| sumcheck basefold-b16 | 1256.3 ms | 1322.1 ms | 126053 (123.1 KB) | 224 MB | 4.44 ms |
| sumcheck basefold-b4 | 377.8 ms | 398.2 ms | 179321 (175.1 KB) | 71 MB | 4.88 ms |
| sumcheck ligero-b16 | 448.9 ms | 487.9 ms | 195641 (191.1 KB) | 133 MB | 6.94 ms |
| sumcheck ligero-b4 | 169.3 ms | 193.1 ms | 278584 (272.1 KB) | 63 MB | 5.69 ms |
| sumcheck whir-b16 | 773.8 ms | 836.5 ms | 96129 (93.9 KB) | 205 MB | 4.23 ms |
| sumcheck whir-b4 | 292.7 ms | 308.6 ms | 135776 (132.6 KB) | 69 MB | 4.62 ms |
| sumcheck whir-w6 | 3227.7 ms | 3353.4 ms | 71645 (70.0 KB) | 513 MB | 3.91 ms |
| sumcheck whir-w5 | 1664.5 ms | 1780.9 ms | 82391 (80.5 KB) | 318 MB | 3.98 ms |

## Ratios against the STARK

Prove time and proof size of every profile over the STARK's, at each size (warm medians):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof |
|---|---|---|---|---|
| fri-b16 | 1.53x | 0.23x | 2.08x | 0.27x |
| basefold-b16 | 1.44x | 0.16x | 1.63x | 0.20x |
| ligero-b16 | 0.46x | 0.19x | 0.58x | 0.31x |
| whir-b16 | 0.92x | 0.14x | 1.00x | 0.15x |
| fri-b4 | 0.71x | 0.33x | 0.77x | 0.40x |
| basefold-b4 | 0.45x | 0.23x | 0.49x | 0.28x |
| ligero-b4 | 0.21x | 0.26x | 0.22x | 0.44x |
| whir-b4 | 0.38x | 0.19x | 0.38x | 0.22x |
| whir-w6 | 4.17x | 0.11x | 4.19x | 0.11x |
| whir-w5 | 2.30x | 0.11x | 2.16x | 0.13x |

## Security

The `B16` and `B4` rows run at the same proximity dial: the STARK at Plonky3's `P16x4` (46
queries, log blowup 4, 16-bit query PoW), the sumcheck's `B16` profiles at that rate, query
count and PoW for every backend, and `B4` at log blowup 2 with 93 queries. The dial is
equal; the proven security is not. The STARK has 100.18 proven Johnson bits at its own trace
shape; FRI on the flat witness of `N ∈ {2^15, 2^17}` has 94.6 to 97.9 proven Johnson bits,
the equal-dial WHIR profiles 86 to 95 with every round accounted, and Basefold and Ligero are
accounted by their query phase only (STATEMENT.md §Profiles, §Security status). Read those
ratios as a comparison at equal dial, not at equal proven security. The `whir-w6` and
`whir-w5` rows are the two profiles proven at 100 bits in both readings of STATEMENT.md
§Profiles, grinding included; their ratios are the cost of the proven bar: about 4.5 million
single-threaded Blake3 evaluations of grinding per proof (query, fold and batch grinds of 12
to 20 bits) and a codeword domain 4× (`W6`) or 2× (`W5`) larger than `B16`'s.

Caveat. Neither prover is constant time; both are proofs of concept. The sumcheck prover is
not wired into the protocol, the hub, the wardens, the SDK or `PROOF_SUITE`. The BENCHMARK.md
at the repository root is the measured cost of the deployed proof on the reference machine.
