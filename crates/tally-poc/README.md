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

<!-- MEASUREMENTS -->
