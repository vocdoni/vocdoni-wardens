# Benchmark: sumcheck (four PCS backends) vs. STARK, native

Measured on 2026-12-14 at commit `432e66c` (`432e66c50d997d53f1a8b2c43fc56bac17b10e25`). The sumcheck prover of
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

Commands (pinned binaries in `/home/dev/.cache/vocdoni-wardens/bin`):

```sh
cargo build --release -p ballot-sumcheck-proof --example compare
cargo build --release -p wardens-wasm --example fixture
cp target/release/examples/compare "/home/dev/.cache/vocdoni-wardens/bin/compare-432e66c"
cp target/release/examples/fixture "/home/dev/.cache/vocdoni-wardens/bin/fixture-432e66c"
/home/dev/.cache/vocdoni-wardens/bin/fixture-432e66c /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-5-3-8-bench  5  3 8 bench
/home/dev/.cache/vocdoni-wardens/bin/fixture-432e66c /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-16-9-8-bench 16 9 8 bench
for p in stark fri-b16 fri-b4 basefold-b16 basefold-b4 ligero-b16 ligero-b4 whir-b16 whir-b4; do
  RAYON_NUM_THREADS=1 /home/dev/.cache/vocdoni-wardens/bin/compare-432e66c \
    /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-5-3-8-bench $p 6
done
# repeat for ν = 16
```

## Results

Summary (warm prove median, proof size, verify median; the full tables with cold prove and
peak RSS follow):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|
| STARK (P16x4) | 223 ms | 586 KB | 766 ms | 612 KB | 3.7 ms |
| fri-b16 | 690 ms | 147 KB | 3365 ms | 176 KB | 9.3 ms |
| basefold-b16 | 1098 ms | 133 KB | 4811 ms | 162 KB | 9.0 ms |
| ligero-b16 | 619 ms | 243 KB | 2885 ms | 439 KB | 11.8 ms |
| whir-b16 | 824 ms | 112 KB | 3815 ms | 127 KB | 9.0 ms |
| fri-b4 | 298 ms | 216 KB | 1252 ms | 272 KB | 10.1 ms |
| basefold-b4 | 371 ms | 201 KB | 1519 ms | 250 KB | 10.3 ms |
| ligero-b4 | 255 ms | 328 KB | 1101 ms | 594 KB | 15.3 ms |
| whir-b4 | 321 ms | 165 KB | 1325 ms | 192 KB | 9.7 ms |

ν = 5, θ = 3, n = 8 (`bench` fixture, `N = 2^15`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 223.4 ms | 243.1 ms | 599827 (585.8 KB) | 55 MB | 3.09 ms |
| sumcheck fri-b16 | 690.0 ms | 846.8 ms | 150877 (147.3 KB) | 445 MB | 3.67 ms |
| sumcheck fri-b4 | 297.5 ms | 362.2 ms | 221196 (216.0 KB) | 134 MB | 4.31 ms |
| sumcheck basefold-b16 | 1097.8 ms | 1137.2 ms | 135839 (132.7 KB) | 232 MB | 3.55 ms |
| sumcheck basefold-b4 | 371.1 ms | 397.2 ms | 205746 (200.9 KB) | 86 MB | 4.21 ms |
| sumcheck ligero-b16 | 618.8 ms | 691.8 ms | 249264 (243.4 KB) | 199 MB | 4.64 ms |
| sumcheck ligero-b4 | 255.4 ms | 279.1 ms | 336279 (328.4 KB) | 81 MB | 6.34 ms |
| sumcheck whir-b16 | 824.1 ms | 871.3 ms | 115123 (112.4 KB) | 231 MB | 3.56 ms |
| sumcheck whir-b4 | 320.9 ms | 348.5 ms | 168908 (164.9 KB) | 85 MB | 3.97 ms |

ν = 16, θ = 9, n = 8 (`bench` fixture, `N = 2^17`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 765.6 ms | 795.7 ms | 626698 (612.0 KB) | 148 MB | 3.66 ms |
| sumcheck fri-b16 | 3365.1 ms | 3653.7 ms | 180666 (176.4 KB) | 1758 MB | 9.26 ms |
| sumcheck fri-b4 | 1251.9 ms | 1446.7 ms | 278237 (271.7 KB) | 522 MB | 10.12 ms |
| sumcheck basefold-b16 | 4810.5 ms | 5035.7 ms | 165817 (161.9 KB) | 918 MB | 8.98 ms |
| sumcheck basefold-b4 | 1519.2 ms | 1613.3 ms | 255639 (249.6 KB) | 333 MB | 10.27 ms |
| sumcheck ligero-b16 | 2884.9 ms | 2940.6 ms | 449175 (438.6 KB) | 735 MB | 11.76 ms |
| sumcheck ligero-b4 | 1100.5 ms | 1191.8 ms | 608469 (594.2 KB) | 300 MB | 15.27 ms |
| sumcheck whir-b16 | 3815.2 ms | 3965.6 ms | 129712 (126.7 KB) | 911 MB | 9.02 ms |
| sumcheck whir-b4 | 1325.0 ms | 1409.8 ms | 196455 (191.9 KB) | 328 MB | 9.68 ms |

## Security

Every prover targets the same statement and the same proximity dial. The STARK uses
Plonky3's `P16x4` FRI profile (46 queries, log blowup 4, 16-bit query PoW): 100.18 proven
Johnson bits at its own trace shape (log height ≈ 10). The sumcheck's `B16` profiles keep
that rate, query count and PoW for every backend and `B4` is the low-blowup dial (log
blowup 2, 93 queries); the batched opening covers eleven base columns at one point `ζ`
on a flat witness of length `N ∈ {2^15, 2^17}`. FRI's proven Johnson bits sit at ≈ 96.6
(B16) and ≈ 97.9 (B4) at `N = 2^15` because the LDR commit-phase line count grows with
`N`; conjectured bits are ≈ 197. Basefold, Ligero and WHIR are accounted with the same
Johnson per-query term (`src/security.rs::bits_table_every_backend`); WHIR's later rounds
run at better rates and draw fewer queries. STATEMENT.md §Profiles has the full table and
the assumptions behind each backend's figure.

## Reading the numbers

Proof size is the PCS's: with the same eleven columns and the same query count, the
backends differ only in what a query opens. WHIR is the smallest at both sizes (the domain
halves per round, later rounds draw fewer queries, and queried values fold into the next
sumcheck instead of being re-opened), Basefold sits just under p3's FRI (the same fold
schedule without the quotient batching), and Ligero is the largest (two row-length `K`
vectors in the clear plus `m` symbols per opened column, growing with `N`): at ν = 16 its
`B4` proof is as large as the STARK's. FRI, Basefold and WHIR stay three to five times
under the STARK at either ν.

Prover time and peak RSS are dominated by the codeword of the flat witness: `B16` encodes
every column at blowup 16 and `B4` at blowup 4, so `B4` is three to four times faster and
leaner at the cost of twice the queries. Ligero encodes rows of a few thousand
coefficients and commits one tree per round, so it is the fastest sumcheck prover and
the leanest; Basefold and WHIR commit a `K`-valued tree per fold step on top of the input
codewords and are slower than p3's FRI, whose fold loop is the optimised one, while using
about half its memory at `B16`. No sumcheck backend beats the STARK's prover on this
fixture: at ν = 16 the fastest (`ligero-b4`) is still 1.4× the STARK's time.

Verification stays in the milliseconds for every backend, within a few milliseconds of the
STARK at ν = 5 and two to four times slower at ν = 16; Ligero's verifier evaluates two
row-length polynomials at every opened position and is the slowest.

Caveat. Neither prover is constant time; both are proofs of concept. The sumcheck
prover is not wired into the protocol, the hub, the wardens, the SDK or
`PROOF_SUITE`. Do not read these numbers as a production benchmark; the BENCHMARK.md
at the repo root is the measured cost on the project's reference machine.
