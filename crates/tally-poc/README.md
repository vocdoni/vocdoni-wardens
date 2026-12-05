# tally-poc: the warden tally proof, proof of concept

A spike that answers one question: can warden `i` prove, with the ballot circuit's Plonky3 stack, that its
published sum is the sum of its shares of every counted ballot, without revealing the keys, the shares or
any running subtotal? And how does that scale with the number of ballots?

Short answer: yes, it is realistic. The cost is linear in the ballots, about one Keccak-f permutation
(24 trace rows) per ballot. Chunks of a few hundred ballots prove in seconds and verify in milliseconds. A
million ballots per warden cost hours of CPU and gigabytes of proof; see
[Extrapolation](#extrapolation) for the numbers. Everything below is measured on this branch, nothing is
from another repo.

The stack is `crates/circuit`'s: Plonky3 0.8.0 batch STARK with LogUp, Goldilocks (vendored, no
Poseidon), hiding FRI with BLAKE3 Merkle trees and challenger, the stock `p3-keccak-air` behind the
ballot circuit's `KeccakTable` wrapper, its FRI profiles (P16 default, P8 with `--features fri-p8`)
and its blind ring. The crate reuses them as a library. The only circuit changes make a few items
`pub` and add `KeccakTable::with_perms` (no 42-permutation cap). The ballot circuit is unchanged.

## Statement

Package format v3 has one SHAKE256 stream per warden and ballot:
`X = SHAKE256(76 02 04 i || K || ctx)`, with `K` and `ctx` 32 bytes each. Then `h = X[0..32]` and mask
field `f` (`f < L ≤ 6`) is `X[32+16f .. 48+16f]` as a u128 LE reduced mod `p`. The 68-byte input and
its SHAKE padding fit one 136-byte block, and `h` and six masks fit the first squeeze, so each ballot
costs one Keccak-f permutation.

**Counting context.** The verifier builds warden `i`'s counted set from the authenticated log: per ballot
`ctx`, `e_{v,l}` and `h_v`, in log order. These entries are public verifier inputs and never come from
the prover. The warden announces a chunk count `m`. Then
`T = SHAKE256("vocdoni-wardens tally-context v1" || eid || i || D || m u32 LE)[0..32]`, where
`D = SHAKE256("vocdoni-wardens tally-set v1" || L || count u64 LE || Σ_v (ctx_v || e_v as u64 LE || h_v))`.

**Boundaries.** Boundary `k` (`0 ≤ k ≤ m`) carries the subtotal `S_k`. `S_0 = 0` is a public constant and
`S_m = S` is published. For `0 < k < m`,
`C_k = SHAKE256(76 02 05 i || T || k u32 LE || S_k as u64 LE || r_k)[0..32]`, with `r_k` a fresh secret
256-bit salt. That is `72 + 8L ≤ 120` bytes, so one permutation.

**Chunk `k`** covers a contiguous range of the counted set and proves boundaries `k` and `k + 1`:

- Public: `i`, `T`, `k`; the range's entries (`ctx_v`, `e_v`, `h_v`); `C_k` unless `k = 0`; `C_{k+1}`, or
  `S` when `k + 1 = m`.
- Private: `K_v` for each entry, and `S_k, r_k, S_{k+1}, r_{k+1}`.
- Relation: for every entry, the permutation input is exactly `76 02 04 i || K_v || ctx_v || pad`, and
  `h_v` is output bytes `[0,32)`. `S_{k+1} = S_k + Σ_v (e_v − mask_v)` lane by lane in `F_p`, with
  `mask_v` reduced soundly. `S_k = 0` at `k = 0`, or `C_k` opens to `S_k` (canonical u64 lanes) under
  `T` and `k`. `C_{k+1}` opens to `S_{k+1}` under `T` and `k + 1`, or `S_{k+1} = S`.

The relation reads the authenticated `e` (public, the GPT Astra audit's point). The prover never supplies
an `e`. A wrong `K` cannot satisfy `h_v`, so the share `s_v = e_v − mask_v` is the one the voter's ballot
STARK bound.

**Verifier** (`chunk::verify_tally`): it checks that the claims number `m`, that their ranges tile the
counted set in order (no gap, repeat or reorder), and that each chunk's `C_k` is the previous claim's
`C_{k+1}`. It then builds every chunk's public side from its own data and verifies each proof. Only the
last chunk may reveal. A chunk proved under another `T` (other set, eid, warden or chunk count) or at
another position fails its own proof, because `T` and `k` are public values and are inside every
commitment.

## Design

Two tables, in blind-ring order:

| Table | Rows | Columns | Job |
|---|---|---|---|
| T_tally | `max(128, next_pow2(n + 2))` | `168 + 3L` main, `21 + L` preprocessed (+ ring) | Rows: 0 start, `1..n` ballots, `n+1` end. Block layout, public bindings, running sum |
| T_keccak | `max(128, next_pow2(24·P))` | 2633 main, 2 preprocessed (+ ring) | Upstream `KeccakAir`, unmodified, via `circuit::tables::keccak::KeccakTable` |

`P = n + [k > 0] + [k + 1 < m]` permutations. T_tally receives each one on the `keccak` bus under the tag
`TAG_KECCAK + 64·p + 2ℓ + io`, fixed by its preprocessed `tag0`.

**Per-chunk preprocessed data.** p3-batch-stark gives an AIR no way to select a per-row public value
without a selector per row (`O(n²)`). So the entries (`ctx`, `h`, `e`) and the row selectors are
preprocessed columns of T_tally. The verifier rebuilds the preprocessed commitment from its own data for
every chunk. That commitment covers T_keccak's two `kperm`/`kexp` columns as well, because batch-stark
commits all preprocessed traces together. This setup is the `setup` share of the verify time in the
table below, and it grows linearly with `n`.

## Constraints

`limbs(x, a, k) = Σ_t x[a+t]·2^{16t}`; all limbs are 16-bit because T_keccak decomposes its input and
output into bits and the bus forces equality. `hash = brow + cin + cout`, `crow = cin + cout`
(preprocessed selectors; `cin` exists only when `k > 0`, `cout` only when `k + 1 < m`, `fin` on row
`n + 1` of the last chunk). Every group has a kill switch (`groups.rs`) for its kill test.

| ID | Constraint |
|---|---|
| `TAL-RECV` | for `ℓ < 17` receive `(tag0 + 2ℓ, in[4ℓ..4ℓ+4])`, for `ℓ ≥ 17` `(tag0 + 2ℓ, 0, 0, 0, 0)`, for `ℓ < 25` `(tag0 + 2ℓ + 1, out[4ℓ..4ℓ+4])`, count `−hash` |
| `TAL-BLK` | the constant limbs: `in[0] = 0x0276`, the `0x1F` pad, `in[67] = 0x8000`, zeros; per row kind |
| `TAL-IDX` | `brow·(in[1] − 4 − 256·pv_i)`, `crow·(in[1] − 5 − 256·pv_i)` |
| `TAL-CTX` | `brow·(limbs(in, 18+2w, 2) − ctx_w)`, `w < 8` |
| `TAL-H` | `brow·(limbs(out, 2w, 2) − h_w)`, `w < 8` |
| `TAL-T` | `crow·(limbs(in, 2+2w, 2) − pv_T_w)`, `w < 8` |
| `TAL-K` | `cin·(limbs(in, 18, 2) − pv_k)`, `cout·(limbs(in, 18, 2) − pv_k − 1)` |
| `TAL-ZERO` | first row `acc_l = 0` (only when `k = 0`) |
| `TAL-SUM` | transition `next.acc_l = acc_l + brow·(e_l − Σ_{t<8} out[16+8l+t]·(2^{16t} mod p))` |
| `TAL-OPEN` | `crow·(acc_l − limbs(in, 20+4l, 4))` |
| `TAL-CANON` | `crow·(zc + d·cinv − 1)`, `crow·d·zc`, `crow·zc·lo` with `lo, hi` the halves of lane `l` and `d = hi − (2^32 − 1)` |
| `TAL-CIN` | `cin·(limbs(out, 2w, 2) − pv_Cin_w)` |
| `TAL-COUT` | `cout·(limbs(out, 2w, 2) − pv_Cout_w)` |
| `TAL-REVEAL` | `fin·(acc_l − pv_S_l)` |

Soundness notes:
- The mask is the u128 of eight 16-bit limbs, each weighted by `2^{16t} mod p`. That is exactly the u128
  reduced mod `p`, as in T_tmss `MASK-E`, so it is the native `from_u128_reduced`.
- `acc` before row `r` sums the ballots above it. It is `S_k` on row 0 (`TAL-OPEN` or `TAL-ZERO`), and
  on row `n + 1` it must open `C_{k+1}` (`TAL-OPEN`) or equal `S` (`TAL-REVEAL`). All of it is in `F_p`;
  the ballot packing keeps honest lane tallies below `2^63 < p`.
- `TAL-CANON` makes the committed bytes of a subtotal its canonical encoding. Commitment binding alone
  would already force consistent openings, so this is defence in depth.
- Every input limb of a hash row has exactly one rule per row kind; `limb_rules_match_the_native_blocks`
  checks the rules against the native blocks. The capacity input is the constant 0 through the bus.
- Constraint degree is at most 3 (`TAL-CANON`).

## Zero knowledge

- Hiding PCS. `ProverConfig::from_os` gives hiding FRI with two random codewords and salted BLAKE3
  Merkle leaves. Keys, masks, subtotals and salts live only in committed main columns, so the openings
  reveal nothing beyond the public values.
- LogUp terminals. Both tables are in the ballot circuit's blind ring (`circuit::blind`): each sends a
  fresh random pair to the next and receives the previous one's. The published terminals are therefore
  uniform among vectors that sum to zero. Without the ring, T_tally's terminal would be a function of
  every received tuple (keys, masks, `S_k`, `r_k`). Recomputing it would need every `K_v` and both
  salts, but blinding it is cheap (4 main and 2 preprocessed columns a table), so the PoC keeps it.
  Prover and verifier reject a base-field `β` (`circuit::blind::ring_hides`) as the ballot circuit does.
- Public values and preprocessed data are `i`, `T`, `k`, the log's entries and the boundary
  commitments. `C_k` hides `S_k` under SHAKE256 with a fresh secret 256-bit `r_k`; `S_0 = 0` and `S`
  are public by design.

## Measurements

Machine: AMD Ryzen 9 9950X3D (16 cores, 32 threads), 62 GB RAM, Linux 7.0, Rust 1.99.1, release
build with fat LTO. The machine was shared with other agents (load average 2 to 3 during the runs), so
the 32-thread figures are noisy. One random middle chunk per run (both ends committed, so
`P = n + 2`), from `scripts/bench.sh`: one configuration at a time, each in a systemd scope with
`MemoryMax=22G`. Prove time covers the native check, the preprocessed commitment, both traces and
the STARK; the STARK is 95 to 99 % of it. Verify covers decoding, rebuilding the statement and its
preprocessed commitment from public data ("setup"), the STARK check and the ring's `β` check. CPU is
user plus system time of the process. RSS is `VmHWM`.

| Profile | n | L | Threads | Prove wall | Prove CPU | Verify (of it setup) | Proof | Peak RSS | Rows T_tally / T_keccak | Conj. bits |
|---|---|---|---|---|---|---|---|---|---|---|
| P16 | 64 | 2 | 32 | 0.51 s | 6.6 s | 15 ms (9 ms) | 0.72 MB | 1.5 GB | 128 / 2048 | 101.4 |
| P16 | 64 | 2 | 1 | 2.64 s | 2.6 s | 21 ms (15 ms) | 0.72 MB | 1.5 GB | 128 / 2048 | 101.4 |
| P16 | 128 | 2 | 32 | 0.93 s | 16.3 s | 17 ms (11 ms) | 0.73 MB | 3.0 GB | 256 / 4096 | 100.4 |
| P16 | 128 | 2 | 1 | 5.95 s | 5.9 s | 38 ms (32 ms) | 0.73 MB | 3.0 GB | 256 / 4096 | 100.4 |
| P16 | 256 | 2 | 32 | 2.36 s | 30.9 s | 27 ms (18 ms) | 0.74 MB | 6.0 GB | 512 / 8192 | 99.4 |
| P16 | 256 | 2 | 1 | 11.19 s | 11.2 s | 48 ms (42 ms) | 0.74 MB | 6.0 GB | 512 / 8192 | 99.4 |
| P16 | 512 | 2 | 32 | 4.19 s | 95.3 s | 25 ms (19 ms) | 0.76 MB | 12.0 GB | 1024 / 16384 | 98.4 |
| P16 | 512 | 2 | 1 | 22.89 s | 22.9 s | 91 ms (85 ms) | 0.76 MB | 11.9 GB | 1024 / 16384 | 98.4 |
| P8 | 64 | 2 | 32 | 0.34 s | 5.2 s | 17 ms (9 ms) | 1.03 MB | 0.8 GB | 128 / 2048 | 100.3 |
| P8 | 64 | 2 | 1 | 1.58 s | 1.6 s | 18 ms (12 ms) | 1.03 MB | 0.8 GB | 128 / 2048 | 100.3 |
| P8 | 128 | 2 | 32 | 0.61 s | 10.0 s | 18 ms (11 ms) | 1.06 MB | 1.6 GB | 256 / 4096 | 99.4 |
| P8 | 128 | 2 | 1 | 3.27 s | 3.3 s | 22 ms (15 ms) | 1.04 MB | 1.5 GB | 256 / 4096 | 99.4 |
| P8 | 256 | 2 | 32 | 1.20 s | 23.8 s | 18 ms (11 ms) | 1.07 MB | 3.1 GB | 512 / 8192 | 98.4 |
| P8 | 256 | 2 | 1 | 6.49 s | 6.5 s | 30 ms (24 ms) | 1.07 MB | 3.1 GB | 512 / 8192 | 98.4 |
| P8 | 512 | 2 | 32 | 2.61 s | 55.4 s | 24 ms (16 ms) | 1.08 MB | 6.2 GB | 1024 / 16384 | 97.4 |
| P8 | 512 | 2 | 1 | 14.53 s | 14.5 s | 53 ms (45 ms) | 1.08 MB | 6.1 GB | 1024 / 16384 | 97.4 |
| P8 | 1024 | 2 | 32 | 6.11 s | 119.9 s | 30 ms (23 ms) | 1.10 MB | 12.3 GB | 2048 / 32768 | 96.4 |
| P8 | 1024 | 2 | 1 | 26.90 s | 26.9 s | 88 ms (81 ms) | 1.10 MB | 12.3 GB | 2048 / 32768 | 96.4 |
| P16 | 512 | 6 | 32 | 4.04 s | 90.7 s | 24 ms (18 ms) | 0.76 MB | 12.0 GB | 1024 / 16384 | 98.4 |
| P16 | 512 | 6 | 1 | 22.91 s | 22.9 s | 82 ms (77 ms) | 0.76 MB | 11.9 GB | 1024 / 16384 | 98.4 |

Growth stopped where the next size would pass about 20 GB. The bench estimates the main LDE, which
comes within about 10 % below the measured peak, and refused P16 at n = 1024 and P8 at n = 2048 (22.2 GB
each). Not measured: n ≥ 1024 at P16, n ≥ 2048 at P8.

What the numbers say:
- Linear in `n`. One-thread CPU is 41 to 46 ms a ballot at P16 and 25 to 28 ms at P8, flat from 64 to
  1024. Memory is about 23 MB a ballot at P16 and 12 MB at P8, all of it T_keccak's LDE (2637 columns ×
  24 rows a ballot × 32 or 16). `L` does not matter: L = 6 costs the same as L = 2, because T_tally is
  under 1 % of the trace.
- Proof size barely grows with `n` (0.72 to 0.76 MB at P16, 1.03 to 1.10 MB at P8). Each FRI query opens
  one full T_keccak row, so the size follows width × queries, plus log-height Merkle paths.
- Verification is 6 ms of STARK checking plus the rebuild of the preprocessed commitment, which grows with
  `n` (85 ms of 91 at P16, n = 512, one thread).
- 32 threads give 4.4 to 6.4 times the one-thread speed. The CPU column shows the rest goes to
  scheduling overhead (rayon spinning) and to memory bandwidth on the LDE, so one-thread CPU is the
  honest measure of work.
- Soundness. The ballot circuit's profiles target 100 conjectured bits at its own heights. Above them
  the batch-combination term loses one bit per doubling of the trace: below 100 from n = 256 at P16 and
  n = 128 at P8 (table). Queries cannot lift it. Raising `BATCH_POW_BITS` does, at a cost of `2^b`
  hashes, which is negligible: 100 bits at P16 need batch PoW 4 for n = 512 and 7 for n = 4096
  (`security::bits`, test `security_bits_of_measured_shapes`). Proven bits are about 60 (P16) and 51
  (P8), as for the ballot proof.

## Extrapolation

For `N` counted ballots per warden in chunks of `c`: `m = ⌈N/c⌉` chunks. CPU = `m` × one-thread CPU.
Wall on one 32-thread machine = the better of two layouts: chunks one after another at 32 threads
each, or one-thread chunks side by side, as many as fit 32 GB (estimated, not measured; memory
bandwidth will cost some of it). Proof = `m` × size. Verify = `m` × one-thread verify
(`scripts/extrapolate.py`, L = 2).

| Profile | c | N | Chunks | Prove CPU | Wall, 32 threads | Total proof | Total verify | Conj. bits |
|---|---|---|---|---|---|---|---|---|
| P16 | 64 | 10k | 157 | 0.12 h | 0.4 min | 0.11 GB | 3 s | 101.4 |
| P16 | 64 | 100k | 1,563 | 1.15 h | 3.3 min | 1.12 GB | 33 s | 101.4 |
| P16 | 64 | 1M | 15,625 | 11.5 h | 33 min | 11.2 GB | 5.5 min | 101.4 |
| P16 | 512 | 10k | 20 | 0.13 h | 1.4 min | 0.02 GB | 2 s | 98.4 |
| P16 | 512 | 100k | 196 | 1.25 h | 14 min | 0.15 GB | 18 s | 98.4 |
| P16 | 512 | 1M | 1,954 | 12.4 h | 2.3 h | 1.48 GB | 3.0 min | 98.4 |
| P8 | 64 | 10k | 157 | 0.07 h | 0.1 min | 0.16 GB | 3 s | 100.3 |
| P8 | 64 | 100k | 1,563 | 0.69 h | 1.3 min | 1.61 GB | 28 s | 100.3 |
| P8 | 64 | 1M | 15,625 | 6.9 h | 13 min | 16.1 GB | 4.7 min | 100.3 |
| P8 | 1024 | 10k | 10 | 0.07 h | 1.0 min | 0.01 GB | 1 s | 96.4 |
| P8 | 1024 | 100k | 98 | 0.73 h | 10 min | 0.11 GB | 9 s | 96.4 |
| P8 | 1024 | 1M | 977 | 7.3 h | 1.7 h | 1.08 GB | 1.4 min | 96.4 |

CPU per ballot does not depend on `c`, so the chunk size trades wall time against total proof size.
Small chunks run side by side and finish soonest; large chunks amortise the fixed 0.7 to 1 MB per proof.
For one warden machine and an archived proof, **P16 with `c = 512` (batch PoW raised to 4)** is the
balanced pick: 12 CPU-hours, 2.3 hours on 32 threads, 1.5 GB of proof and 3 minutes to verify per
million ballots. If wall time matters most, use `c = 64` (33 minutes, 11 GB of proof). P8 cuts the
CPU by about 40 % but makes larger proofs. Every warden proves its own sum, so wardens work in parallel on their own
machines; a verifier checking all `ν` wardens pays `ν` times the verify column.

Verdict: realistic. Up to about 100k ballots, one 32-thread machine proves a warden's tally in minutes.
At a million it takes hours and gigabytes, which is acceptable for a one-off tally but not for an
interactive one. Nothing in the statement is super-linear. The constant factor is the upstream
`KeccakAir` (2633 columns, 24 rows a permutation); see below for how to cut it.

## Tests

`cargo test --release -p tally-poc -- --test-threads=2` (47 tests, about 20 s; also with
`--features fri-p8`):
- Native reference against Python `hashlib.shake_256` vectors (`scripts/kat.py`, pasted as KATs) for
  L = 1, 2, 6: `h`, masks, `T`, `C_k` and the full chunk relation. The one-permutation schedule the AIR
  proves gives the sponge's bytes. Every tamper of the relation is refused natively.
- Honest proofs verify for n ∈ {1, 2, 64} × L ∈ {1, 2, 6}, as a middle chunk and as a single chunk (zero
  start, revealed end). A three-chunk chain verifies with `verify_tally` and reveals the sum of the
  shares, computed independently.
- Negative tests, all rejected by the verifier, with the cheating traces built without the honest
  witness path: wrong `K` (`TAL-H`); `e` changed after proving, and a prover proving changed `e`
  (`TAL-SUM`); an entry omitted or repeated inside a chunk; coverage with a gap, overlap, short end or
  reorder; chunk proofs swapped; a chunk spliced from another context `T`; another chunk count; wrong
  warden index (after proving, and `TAL-IDX`); ctx of another ballot (`TAL-CTX`); pad byte `0x1E`
  (`TAL-BLK`); a forged output limb (`TAL-RECV`, bus); boundaries under another `T` (`TAL-T`) or index
  (`TAL-K`); a nonzero start (`TAL-ZERO`); a broken chain; `C_k` not opened (`TAL-CIN`); `S + 1`
  committed (`TAL-OPEN`); `S + p` committed (`TAL-CANON`); another `C_{k+1}` (`TAL-COUT`); a wrong final
  `S` (`TAL-REVEAL`).
- Kill tests. Each group but `TAL-RECV` has one: with the group off, its cheat verifies, so the negative
  test fails for that group's reason. `TAL-RECV` has none because its sender, `KEC-SEND`, lives in
  the circuit crate and cannot be turned off from here.

## Running it

```sh
cargo run --release -p tally-poc --features parallel --bin tally-bench -- --n 512 --lanes 2 --threads 32
cargo run --release -p tally-poc --features parallel,fri-p8 --bin tally-bench -- --n 1024 --lanes 2 --threads 1
crates/tally-poc/scripts/bench.sh            # the grid above, into target/bench/results.txt
python3 -I crates/tally-poc/scripts/extrapolate.py target/bench/results.txt 32
```

`parallel` is off by default. Turning it on unifies `p3-maybe-rayon/parallel` into every crate of the
build, and the kill switches of both crates are thread-local. So the workspace tests stay
single-threaded, and the bench without `parallel` refuses `--threads` above 1. `--max-gb` (default 20)
refuses a size whose estimated LDE is larger.

## Limitations and what production needs

- Profile. The PoC uses the ballot circuit's P16/P8 unchanged, so chunks above 128 (P16) or 64 (P8)
  ballots are below 100 conjectured bits. A tally profile needs a higher batch PoW (4 at P16 for 512, 7
  for 4096). A low-blowup server profile (`log_blowup = 1`) was not added: it is not a one-line change
  in `circuit::config` (feature, profile module, proof version), and `security::bits` would have to
  re-derive its query count.
- Verifier setup is linear in `n`. Every chunk's entries are preprocessed columns, and batch-stark commits
  all preprocessed traces as one, so the verifier re-commits T_keccak's `kperm`/`kexp` columns too. A
  production verifier would take T_keccak's tags from a main-trace counter (no preprocessed data there)
  and evaluate the public columns itself at the out-of-domain point and the query points (barycentric,
  `O(n)` field operations per point, no LDE or Merkle tree). Both need changes to p3-batch-stark's
  verifier.
- The constant factor is the upstream `KeccakAir`, 2633 columns and 24 rows per permutation, in which a
  ballot is one permutation. A narrower Keccak AIR (fewer committed intermediate bits, or several rounds
  per row) would shrink time, memory and proof size proportionally. Measuring the alternatives is the
  next step if a million ballots per warden must take minutes.
- Memory, not time, caps the chunk size: 23 MB a ballot at P16. Over about 1000 ballots a chunk needs
  more than 20 GB.
- Coverage of the counted set (the order and range of entries, `T`) is checked by the verifier natively.
  How the verifier obtains the authenticated counted set and the warden's chunk count, and who verifies
  every warden, is outside this spike.
- Only L ≤ 6 (one squeeze block). L = 7, 8 would need a second squeeze row per ballot, as in the v3
  design's S3 step.
- Not done: no wire format beyond `TALLY_PROOF_VERSION || postcard(BatchProof)` with a 64 MiB cap, no
  proof aggregation or recursion (a recursive or folding layer would make the total proof and verify
  time constant in `N`), no WASM build, no constant-time review of the native code.
