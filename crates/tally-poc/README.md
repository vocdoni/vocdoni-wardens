# tally-poc: the warden tally proof, proof of concept

A spike that answers one question: can warden `i` prove, with the ballot circuit's Plonky3 stack, that its
published sum is the sum of its shares of every counted ballot, without revealing the keys, the shares or
any running subtotal? And how does that scale with the number of ballots?

Short answer: yes, it is realistic. The cost is linear in the ballots, about one Keccak-f permutation
(24 trace rows) per ballot. The protocol proves fixed chunks of 680 ballots; a chunk proves in 21 s on
one thread (4 s on 32) and verifies in under 0.1 s, with at least 100 conjectured bits. A million ballots
per warden cost about 9 CPU-hours and 1.1 GB of proof at P16; see [Extrapolation](#extrapolation).
Everything below is measured on this branch.

The stack is `crates/circuit`'s: Plonky3 0.8.0 batch STARK with LogUp, Goldilocks (vendored, no
Poseidon), hiding FRI with BLAKE3 Merkle trees and challenger, the stock `p3-keccak-air` behind the
ballot circuit's `KeccakTable` wrapper, its FRI profiles (P16 default, P8 with `--features fri-p8`),
its blind ring and its security computation (`circuit::security`). The circuit changes are additive and
leave the ballot proof unchanged: a few items made `pub`, `KeccakTable::with_perms` (no 26-permutation
cap), configs with another batch PoW, `circuit::security` (feature `security`) and
`blind::unmasked_terminal` for tests (feature `test-utils`).

The crate holds two relations. **Relation v1** (the sections from [Statement](#statement) on) sums the
shares of a counted set. It is deprecated and test-only (`#[deprecated]` on its `TallyProver` and
`TallyVerifier`): it has no chunk cap and keeps the ballot's FRI parameters, so no composed bound holds
for a whole tally, and nothing outside its tests uses it. **Relation v2** (`tally_poc::v2`, next
section) is the hidden-revotes tally: flagged shares of every non-excluded log entry plus the zero
packages. The wardens adapter (`wardens.rs`) puts it behind the wardens `TallyProver`/`TallyVerifier`
traits v2, and through it the node and e2e crates use it.

## Relation v2 (hidden revotes)

Spec: `vocdoni-wardens/docs/specs/2026-12-06-hidden-revotes-design.md`, sections "Tally", "Zero
sharing", "Selection proof" item 5, and the rulings RH3, RM1, RM3. Per warden `i` and lane `l`:

`S_i[l] = Σ_{k ∉ X} f_{k,i}·s_{k,i}[l] + Σ_{d ∈ Z} z_{d,i}[l]`, with `f_{k,i} = f~_{k,i} − pad_i(k)`.

`s_{k,i} = e − mask(K_{k,i})` exactly as in v1 (the proof opens `h = X[0..32]` under the private `K`);
`z_{d,i}` is opened from zero entry `d` the same way. `f~_{k,i}` is public per entry (the selection
proof publishes it), `Kf_i` is a private opaque 32-byte key bound to the public tag `hf_i`. `F_k` and
the ballot shares have degree `< θ`, the zero sharings degree `≤ 2(θ − 1)`, so `S_i` is a share of
degree `2(θ − 1)` of the selected tally and any `2θ − 1` sums reconstruct it
(`sums_reconstruct_the_selected_tally`). The running sums stay field elements, so the chunk chain is
unchanged.

**Pad and tag, exact** (the selection crate must produce `f~` with exactly this mapping):

- `k` is the 0-based position of the entry among the logged ballot entries. Zero packages are not in
  this index space. Flags do not depend on exclusions: every logged entry has an `f~`.
- `j = k div 8`, `c = k mod 8`.
- `P_{i,j} = SHAKE256(76 02 0A i || Kf_i || j as u64 LE)[0..128]`: 44 input bytes, one permutation.
- `pad_i(k) = u128_le(P_{i,j}[16c .. 16c + 16]) mod p`, and `f~_{k,i} = F_k(i) + pad_i(k) mod p`.
- `hf_i = SHAKE256(76 02 0B i || Kf_i)[0..32]`: 36 input bytes, one permutation.

`scripts/kat_v2.py` is the Python reference (`pad`, `flag_tag`); `v2::native::tests::python_kats`
pastes its vectors.

**Inputs.** Both sides take `eid`, `L`, `i`, the freeze digest, `hf_i`, the whole ballot log (per entry
`ctx`, `e`, `h`, `f~`), the exclusion set `X` (strictly increasing positions), the valid zero entries
in the freeze's order (`ZeroEntry`: `ctx`, `e`, `h` and, when the caller has them, the dealer `d` and
the package nonce), and `S_i`. The prover adds `Kf_i`, one `K` per counted entry (log order) and one per
zero entry. Excluded entries are not read at all: they may not even open.

**Chunks.** The counted entries (the log minus `X`) are packed greedily: a chunk takes entries while its
entries plus the pad blocks they open fit `CHUNK_BUDGET = 682 − 3 = 679` permutations. The three others
are `C_k`, the tag and `C_{k+1}`, so a chunk fills T_keccak's `2^14` rows as in v1. A chunk holds at
most 603 entries (`FULL_CHUNK_ENTRIES`): consecutive positions from a block boundary give 603 entries
and 76 blocks, from inside a block 602 and 77; one entry per block gives 339. All zero entries form
one last chunk (RM3; at most the budget). `m` = log chunks + 1,
derived by the verifier, at most `MAX_CHUNKS = 4096` (any log of `2^20` entries), and
`T = SHAKE256("vocdoni-wardens tally-context v2" || eid || i || freeze digest || m u32 LE)[0..32]`.
Boundary commitments `C_k` are v1's (kind 5) under this `T`.

**Rows of chunk `k`**: row 0 opens `C_k` (or is the zero start at `k = 0`); row 1 is the tag; then per
item, a pad row for its block if the previous item of the chunk was in another block, and the item's
stream row; the last row opens `C_{k+1}` or meets `S`. The tag and pad rows add one permutation per
chunk and one per started block of 8 positions per chunk; each item costs one stream permutation and
one more multiplication per lane.

Public values: `i`, the words of `T`, `k`, the words of `hf_i`, the words of `C_k` unless `k = 0`,
then the words of `C_{k+1}` or the `L` lanes of `S`.

**Constraints v2** (`v2/air.rs`). Main columns add `f` (an item's weight), `pads[8]` (carried) and
`kf[16]` (carried limbs of `Kf`); preprocessed columns are the row selectors `lrow` (log item), `zrow`
(zero item), `cin`, `cout`, `fin`, `prow` (pad), `trow` (tag), `pkeep` (1 unless the next row is a pad
row), `tag0`, `flag` (`f~`), `blk` (`j`), `csel[8]` (one-hot `k mod 8`), `ctx`, `h`, `e`. With
`brow = lrow + zrow` and `hash = brow + cin + cout + prow + trow`, the v1 groups `TAL-RECV`, `TAL-IDX`,
`TAL-CTX`, `TAL-H`, `TAL-T`, `TAL-K`, `TAL-ZERO`, `TAL-OPEN`, `TAL-CANON`, `TAL-CIN`, `TAL-COUT`,
`TAL-REVEAL` keep their meaning. `TAL-BLK` has one rule per limb for each of the four hash-row kinds
(stream `04`, boundary `05`, pad `0A`, tag `0B`; `limb_rules_match_the_native_blocks`). New or changed:

| ID | Constraint |
|---|---|
| `TAL-KF` | `(prow + trow)·(in[2+t] − kf_t)`, `t < 16` |
| `TAL-KFC` | transition `next.kf_t = kf_t` |
| `TAL-HF` | `trow·(limbs(out, 2w, 2) − pv_hf_w)`, `w < 8` |
| `TAL-BIDX` | `prow·(limbs(in, 18, 2) − blk)`; `in[20] = in[21] = 0` by `TAL-BLK` |
| `TAL-PAD` | `prow·(pads_c − Σ_{t<8} out[8c+t]·(2^{16t} mod p))`, `c < 8` |
| `TAL-PKEEP` | transition `pkeep·(next.pads_c − pads_c)` |
| `TAL-FLAG` | `lrow·(f − flag + Σ_c csel_c·pads_c)` |
| `TAL-ZW` | `zrow·(f − 1)` |
| `TAL-SUM` | transition `next.acc_l = acc_l + brow·f·(e_l − mask_l)` |

Soundness notes:
- The pad an item reads is its own: `TAL-PKEEP` carries `pads` down from the last pad row, the
  verifier's layout puts `Pad(j)` before the chunk's first item of block `j` and no other pad row
  before its last, and `csel` picks chunk `k mod 8`. `TAL-PAD` makes `pads` the eight output chunks of
  a permutation whose input `TAL-BLK`, `TAL-IDX`, `TAL-KF` and `TAL-BIDX` fix to `76 02 0A i || kf || j`.
- `kf` is one value on every row (`TAL-KFC`) and the tag row's key, whose output is the public `hf_i`
  (`TAL-HF`). Another `Kf` needs a 256-bit collision of truncated SHAKE256.
- `f` is `f~ − pad` on log items and 1 on zero items; `TAL-SUM` adds `f·(e − mask)`. The highest
  constraint degree stays 3 (`TAL-FLAG`, `TAL-SUM`, `TAL-CANON`).
- Excluded entries are skipped by derivation: a proof that counts one has other items, rows and
  preprocessed data, and fails (`neg_excluded_entry_included`).
- A whole tally: `m` chunk proofs chained by binding SHAKE256 commitments, so a cheat needs one
  chunk to accept a false statement and the tally's error is at most the sum of every chunk's terms
  plus 2^-128 for the binding (`security::composed_security_bits`). Under v1's profile a full v2
  chunk has about 100.0 (P16) or 99.7 (P8) bits with its terms summed, so 88 at `MAX_CHUNKS`. v2
  chunks therefore run under `TALLY_V2_PROFILE`: batch PoW 19 / 18, 25 queries and query PoW 17 at
  P16 (34 queries and PoW 15 at P8), commit PoW 6 / 5, lookup PoW 12 and out-of-domain PoW 6, which
  lift every term to 115 (air-composition stays at 116.2). Every full chunk shape (dense, sparse,
  first, a full zero chunk) for `L = 1..6` keeps at least 112.9 bits summed, above the
  `100 + log2(4096)` asked (`full_chunks_keep_100_bits`), and a tally of 4096 chunks at least 100.9
  (`composed_bound_at_the_cap`). These are conjectured bits; the proven list-decoding bound is about
  67 bits a chunk at P16 (66 at P8), so about 55 (54) for a tally of 4096 chunks
  (`full_chunks_keep_100_bits` prints both). Relation v1 keeps `TALLY_PROFILE`. The grinding adds
  about 2^19 (P16) or 2^18 (P8) hashes per chunk to the prover, and at P16 three queries per chunk
  proof.

**API** (`v2/chunk.rs`):

```rust
use tally_poc::v2::{TallyParams, TallyProver, TallyPublic, TallySecrets, TallyVerifier};
let public = TallyPublic { warden, freeze, hf, log: &log, excluded: &x, zeros: &zeros, sum: &s };
let secrets = TallySecrets { kf: &kf, keys: &counted_keys, zero_keys: &zero_keys };
let proof = TallyProver::new(TallyParams::new(eid, lanes, nu, theta)).prove(&public, &secrets)?;
TallyVerifier::new(TallyParams::new(eid, lanes, nu, theta)).verify(&public, &proof)?; // never panics
```

The blob is `TALLY_PROOF_VERSION || postcard([(C_{k+1} unless last, chunk proof)])` with
`v2::TALLY_PROOF_VERSION` `0x5D` (P8) or `0x5E` (P16), never v1's `0x53`/`0x54` or the retired
`0x5B`/`0x5C`. The blob and every chunk proof must be their decoded values' own encoding (postcard
accepts overlong varints; v1 too). The verifier checks `L`, the index, `X`, canonical counted `e`,
`f~`, zero `e` and `S`, the zero entries (`θ..=ν` of them with distinct `ctx`; a dealer given must be
in `1..=ν`, not repeat, and own its `ctx`: `ballot_ctx(eid, t_d, nonce)` with the zero crate's
`t_d = SHAKE256(76 02 0C 00 || eid || d)[0..32]`; RC1), then derives
the counted list, the chunks, `m` (at most `MAX_CHUNKS`) and `T`, and refuses any other chunk count,
a middle chunk without `C_{k+1}` or a last chunk with one, as v1 does.

**Cost, v2 against v1** (P16, one thread, `L = 2`, a middle chunk with both ends committed, each run
in a `MemoryMax=22G` scope on the machine of [Measurements](#measurements), shared at a load of about
6; `tally-bench --relation v1|v2`):

| Relation | Entries | Prove wall | Prove CPU | CPU per entry | Verify (of it setup) | Proof | Peak RSS | Conj. bits |
|---|---|---|---|---|---|---|---|---|
| v1 | 680 | 22.28 s | 22.27 s | 32.8 ms | 83 ms (78 ms) | 0.76 MB | 11.9 GB | 100.39 |
| v2 | 603 | 23.01 s | 23.00 s | 38.1 ms | 83 ms (78 ms) | 0.76 MB | 11.9 GB | 100.38 |

A chunk costs the same in both: T_keccak's `2^14` rows dominate, and T_tally v2 (203 columns against
178) stays under 1 % of the trace. v2 fits 603 entries instead of 680, because the 76 pad blocks and
the tag take 77 permutations, so an entry costs 680/603 = 1.13 times as much (1.16 measured, within
the noise of a shared machine). A million consecutive counted entries per warden take 1,660 log
chunks plus the zero chunk: about 10.6 CPU-hours and 1.26 GB of proof at P16, against 9.1 hours and
1.11 GB for v1. These figures predate `TALLY_V2_PROFILE` and were not re-run under it.

## Statement

Package format v3 has one SHAKE256 stream per warden and ballot:
`X = SHAKE256(76 02 04 i || K || ctx)`, with `K` and `ctx` 32 bytes each. Then `h = X[0..32]` and mask
field `f` (`f < L ≤ 6`) is `X[32+16f .. 48+16f]` as a u128 LE reduced mod `p`. The 68-byte input and
its SHAKE padding fit one 136-byte block, and `h` and six masks fit the first squeeze, so each ballot
costs one Keccak-f permutation.

**Inputs.** Both sides take the election's `eid` and `L`, the warden index `i`, the authenticated
counted-set digest `D` and the counted set itself, in log order: per entry `ctx`, `e_{v,l}` and `h_v`.
The entries are public verifier inputs, never private. The prover adds the keys `K_v`. Both take the
sum `S` the warden publishes.

**Chunks.** The chunk capacity is the protocol constant `c = 680` (`CHUNK_CAPACITY`). Chunk `k` covers
entries `[k·c, min((k+1)·c, N))`, so `m = ⌈N/c⌉` and every range are derived, never chosen by the prover.
The counting context is `T = SHAKE256("vocdoni-wardens tally-context v1" || eid || i || D || m u32 LE)[0..32]`.

**Boundaries.** Boundary `k` (`0 ≤ k ≤ m`) carries the subtotal `S_k`. `S_0 = 0` is a constant and
`S_m = S`. For `0 < k < m`, `C_k = SHAKE256(76 02 05 i || T || k u32 LE || S_k as u64 LE || r_k)[0..32]`,
with `r_k` a fresh secret 256-bit salt from OS randomness. That is `72 + 8L ≤ 120` bytes, one permutation.

**Chunk `k`** proves boundaries `k` and `k + 1`:

- Public: `i`, `T`, `k`; its entries; `C_k` unless `k = 0`; `C_{k+1}`, or `S` when `k + 1 = m`.
- Private: `K_v` for each entry, and `S_k, r_k, S_{k+1}, r_{k+1}`.
- Relation: for every entry, the permutation input is exactly `76 02 04 i || K_v || ctx_v || pad`, and
  `h_v` is output bytes `[0,32)`. `S_{k+1} = S_k + Σ_v (e_v − mask_v)` lane by lane in `F_p`, with
  `mask_v` reduced soundly. `S_k = 0` at `k = 0`, or `C_k` opens to `S_k` (canonical u64 lanes) under
  `T` and `k`. `C_{k+1}` opens to `S_{k+1}` under `T` and `k + 1`, or `S_{k+1} = S`.

The relation reads the authenticated `e` (public, the GPT Astra audit's point). A wrong `K` cannot
satisfy `h_v`, so the share `s_v = e_v − mask_v` is the one the voter's ballot STARK bound.

**API** (`chunk.rs`), shaped for the wardens integration:

```rust
TallyProver::new(TallyParams::new(eid, lanes)).prove(i, &digest, &entries, &keys, &sum) -> Vec<u8>
TallyVerifier::new(TallyParams::new(eid, lanes)).verify(i, &digest, &entries, &sum, &proof) -> Result<()>
```

This is the v1 API; `wardens.rs` wraps v2's (`TallyParams::new(eid, lanes, nu, theta)`, `eid`, `L`,
`ν` and `θ` from the election params) behind the wardens traits.

The proof is one opaque blob, `TALLY_PROOF_VERSION || postcard([(C_{k+1} unless last, chunk proof)])`.
The verifier checks the inputs (index, `L`, non-empty set, canonical `e` and `S`), derives `m`, `T` and
the ranges, and refuses a blob with any other chunk count, a middle chunk without `C_{k+1}`, or a last
chunk with one. It takes each `C_k` from the previous chunk, builds each chunk's public side and tables
from its own data, and verifies every chunk proof. It never panics (`catch_unwind`, as the hub's
`StarkValidator`). The blob is capped at `m` times 2 MiB plus framing before decoding, and each chunk
proof at 2 MiB, against at most 1.1 MB for a full chunk.

## Design

Two tables, in blind-ring order:

| Table | Rows (full chunk) | Columns | Job |
|---|---|---|---|
| T_tally | `max(128, next_pow2(n + 2))` (1024) | `168 + 3L` main, `21 + L` preprocessed (+ ring) | Rows: 0 start, `1..n` ballots, `n+1` end. Block layout, public bindings, running sum |
| T_keccak | `max(128, next_pow2(24·P))` (16384) | 2633 main, 2 preprocessed (+ ring) | Upstream `KeccakAir`, unmodified, via `circuit::tables::keccak::KeccakTable` |

`P = n + [k > 0] + [k + 1 < m]` permutations. T_tally receives each one on the `keccak` bus under the tag
`TAG_KECCAK + 64·p + 2ℓ + io`, fixed by its preprocessed `tag0`.

**Capacity and profile.** `c = ⌊2^14/24⌋ − 2 = 680`, so a middle chunk's `c + 2` permutations fill
T_keccak's `2^14` rows (16368 of 16384). `2^14` is the largest height whose LDE stays under 20 GB at P16.
Above the ballot proof's heights the batch-combination term of the soundness bound loses one bit per
doubling of the trace, and queries cannot lift it. The tally profile is therefore the build's FRI profile
with `TALLY_BATCH_POW_BITS` (4 at P16, 3 at P8) instead of the ballot's `BATCH_POW_BITS` (2, 0). That is
the fewest bits that keep a full chunk at 100 conjectured bits; `security::tests` asserts this and that
one bit fewer fails. Grinding `2^4` hashes costs nothing measurable.

**Per-chunk preprocessed data.** p3-batch-stark gives an AIR no way to select a per-row public value
without a selector per row (`O(n²)`). So the entries (`ctx`, `h`, `e`) and the row selectors are
preprocessed columns of T_tally. The verifier rebuilds the preprocessed commitment from its own data for
every chunk. That commitment covers T_keccak's two `kperm`/`kexp` columns as well, because batch-stark
commits all preprocessed traces together. This setup is most of the verify time.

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
- `TAL-CANON` makes the committed bytes of a subtotal its canonical encoding, on both commitment rows.
  Commitment binding alone would already force consistent openings, so this is defence in depth.
- Every input limb of a hash row has exactly one rule per row kind; `limb_rules_match_the_native_blocks`
  checks the rules against the native blocks. The capacity input is the constant 0 through the bus.
- Constraint degree is at most 3 (`TAL-CANON`).

## Zero knowledge

- Hiding PCS. The prover config is OS-seeded hiding FRI with two random codewords and salted BLAKE3
  Merkle leaves. Keys, masks, subtotals and salts live only in committed main columns, so the openings
  reveal nothing beyond the public values. Two proofs of one chunk differ
  (`two_proofs_of_one_chunk_differ`).
- LogUp terminals. Both tables are in the ballot circuit's blind ring (`circuit::blind`): each sends a
  fresh random pair to the next and receives the previous one's. Each published terminal is then uniform
  among vectors that sum to zero. `terminals_are_masked` shows, for both tables, that the published
  terminal differs from the one their own tuples give (what an observer could recompute from a guessed
  witness) and equals it with the ring off. Prover and verifier reject a base-field `β`
  (`circuit::blind::ring_hides`), as the ballot circuit does. The transcript up to the LogUp challenges
  does not depend on FRI parameters, so this replay holds under the tally profile.
- Public values and preprocessed data are `i`, `T`, `k`, the log's entries and the boundary
  commitments. `C_k` hides `S_k` under SHAKE256 with a fresh secret 256-bit `r_k`; `S_0 = 0` and `S`
  are public by design.

## Measurements

Machine: AMD Ryzen 9 9950X3D (16 cores, 32 threads), 62 GB RAM, Linux 7.0, Rust 1.99.1, release
build with fat LTO. The machine was shared with other agents, so the 32-thread figures are noisy. One
random middle chunk per run (both ends committed, so `P = n + 2`), one configuration at a time, each in
a systemd scope with `MemoryMax=22G` (`scripts/bench.sh`). Prove time covers the native check, the
preprocessed commitment, both traces and the STARK; the STARK is 95 to 99 % of it. Verify covers
decoding, rebuilding the statement and its preprocessed commitment from public data ("setup"), the
STARK check and the ring's `β` check. CPU is user plus system time of the process. RSS is `VmHWM`.

Full chunks (`n = c = 680`) under the tally profile, which is what the protocol proves:

| Profile | n | L | Threads | Prove wall | Prove CPU | Verify (of it setup) | Proof | Peak RSS | Rows T_tally / T_keccak | Conj. / proven bits |
|---|---|---|---|---|---|---|---|---|---|---|
| P16 | 680 | 2 | 32 | 4.03 s | 102.1 s | 28 ms (22 ms) | 0.75 MB | 12.0 GB | 1024 / 16384 | 100.39 / 59.98 |
| P16 | 680 | 2 | 1 | 21.45 s | 21.4 s | 77 ms (72 ms) | 0.76 MB | 11.9 GB | 1024 / 16384 | 100.39 / 59.98 |
| P8 | 680 | 2 | 32 | 2.43 s | 57.6 s | 20 ms (13 ms) | 1.09 MB | 6.2 GB | 1024 / 16384 | 100.33 / 50.98 |
| P8 | 680 | 2 | 1 | 12.82 s | 12.8 s | 49 ms (42 ms) | 1.09 MB | 6.1 GB | 1024 / 16384 | 100.33 / 50.98 |

Scaling runs, measured before the capacity and the tally profile existed, with the ballot profile's
batch PoW (2 at P16, 0 at P8; the difference is `2^4` hashes, not measurable). Under the tally profile
every one of these shapes up to 680 has at least 100.39 (P16) or 100.33 (P8) conjectured bits
(`security_bits_of_measured_chunks`). P8 at n = 1024 is over capacity and is kept only as a scaling
point.

| Profile | n | L | Threads | Prove wall | Prove CPU | Verify (of it setup) | Proof | Peak RSS | Rows T_tally / T_keccak |
|---|---|---|---|---|---|---|---|---|---|
| P16 | 64 | 2 | 32 | 0.51 s | 6.6 s | 15 ms (9 ms) | 0.72 MB | 1.5 GB | 128 / 2048 |
| P16 | 64 | 2 | 1 | 2.64 s | 2.6 s | 21 ms (15 ms) | 0.72 MB | 1.5 GB | 128 / 2048 |
| P16 | 128 | 2 | 32 | 0.93 s | 16.3 s | 17 ms (11 ms) | 0.73 MB | 3.0 GB | 256 / 4096 |
| P16 | 128 | 2 | 1 | 5.95 s | 5.9 s | 38 ms (32 ms) | 0.73 MB | 3.0 GB | 256 / 4096 |
| P16 | 256 | 2 | 32 | 2.36 s | 30.9 s | 27 ms (18 ms) | 0.74 MB | 6.0 GB | 512 / 8192 |
| P16 | 256 | 2 | 1 | 11.19 s | 11.2 s | 48 ms (42 ms) | 0.74 MB | 6.0 GB | 512 / 8192 |
| P16 | 512 | 2 | 32 | 4.19 s | 95.3 s | 25 ms (19 ms) | 0.76 MB | 12.0 GB | 1024 / 16384 |
| P16 | 512 | 2 | 1 | 22.89 s | 22.9 s | 91 ms (85 ms) | 0.76 MB | 11.9 GB | 1024 / 16384 |
| P8 | 64 | 2 | 32 | 0.34 s | 5.2 s | 17 ms (9 ms) | 1.03 MB | 0.8 GB | 128 / 2048 |
| P8 | 64 | 2 | 1 | 1.58 s | 1.6 s | 18 ms (12 ms) | 1.03 MB | 0.8 GB | 128 / 2048 |
| P8 | 128 | 2 | 32 | 0.61 s | 10.0 s | 18 ms (11 ms) | 1.06 MB | 1.6 GB | 256 / 4096 |
| P8 | 128 | 2 | 1 | 3.27 s | 3.3 s | 22 ms (15 ms) | 1.04 MB | 1.5 GB | 256 / 4096 |
| P8 | 256 | 2 | 32 | 1.20 s | 23.8 s | 18 ms (11 ms) | 1.07 MB | 3.1 GB | 512 / 8192 |
| P8 | 256 | 2 | 1 | 6.49 s | 6.5 s | 30 ms (24 ms) | 1.07 MB | 3.1 GB | 512 / 8192 |
| P8 | 512 | 2 | 32 | 2.61 s | 55.4 s | 24 ms (16 ms) | 1.08 MB | 6.2 GB | 1024 / 16384 |
| P8 | 512 | 2 | 1 | 14.53 s | 14.5 s | 53 ms (45 ms) | 1.08 MB | 6.1 GB | 1024 / 16384 |
| P8 | 1024 | 2 | 32 | 6.11 s | 119.9 s | 30 ms (23 ms) | 1.10 MB | 12.3 GB | 2048 / 32768 |
| P8 | 1024 | 2 | 1 | 26.90 s | 26.9 s | 88 ms (81 ms) | 1.10 MB | 12.3 GB | 2048 / 32768 |
| P16 | 512 | 6 | 32 | 4.04 s | 90.7 s | 24 ms (18 ms) | 0.76 MB | 12.0 GB | 1024 / 16384 |
| P16 | 512 | 6 | 1 | 22.91 s | 22.9 s | 82 ms (77 ms) | 0.76 MB | 11.9 GB | 1024 / 16384 |

The bench estimates the main LDE, which comes within about 10 % below the measured peak, and refused
P16 at n = 1024 (22.2 GB).

What the numbers say:
- Linear in the trace. Cost follows T_keccak's power-of-two height, not `n` itself: a full chunk uses 99.9
  % of its 2^14 rows, n = 512 only 75 %. Per ballot, one-thread CPU is 31.5 ms at P16 and 18.8 ms at P8
  for a full chunk, against 41 to 46 ms and 25 to 28 ms for the partly empty shapes. Memory is about 17.5
  MB (P16) and 9 MB (P8) per ballot of a full chunk, all of it T_keccak's LDE. `L` does not matter: L = 6
  costs the same as L = 2, because T_tally is under 1 % of the trace.
- Proof size barely grows with `n` (0.72 to 0.76 MB at P16, 1.03 to 1.10 MB at P8). Each FRI query opens
  one full T_keccak row, so the size follows width × queries, plus log-height Merkle paths.
- Verification is about 6 ms of STARK checking plus the rebuild of the preprocessed commitment, which
  grows with the chunk (72 of 77 ms at P16, full chunk, one thread).
- 32 threads give 4.4 to 6.4 times the one-thread speed (5.3 for a full P16 chunk). The CPU column shows
  the rest goes to scheduling overhead (rayon spinning) and memory bandwidth, so one-thread CPU is the
  honest measure of work.
- Soundness. A full chunk has 100.39 (P16) or 100.33 (P8) conjectured bits under the tally profile;
  proven bits are about 60 and 51, as for the ballot proof.

## Extrapolation

For `N` counted ballots per warden: `m = ⌈N/680⌉` chunks. CPU = `m` × one-thread CPU. Wall on one
32-thread machine = chunks one after another at 32 threads each. That beats running one-thread chunks
side by side, since only two full P16 chunks (five at P8) fit 32 GB. Proof = `m` × size. Verify = `m` ×
one-thread verify (`scripts/extrapolate.py`, L = 2). A last, partial chunk costs less, so these are upper
bounds.

| Profile | N | Chunks | Prove CPU | Wall, 32 threads | Total proof | Total verify |
|---|---|---|---|---|---|---|
| P16 | 10k | 15 | 0.09 h | 1.0 min | 0.01 GB | 1 s |
| P16 | 100k | 148 | 0.88 h | 9.9 min | 0.11 GB | 11 s |
| P16 | 1M | 1,471 | 8.8 h | 1.65 h | 1.12 GB | 1.9 min |
| P8 | 10k | 15 | 0.05 h | 0.6 min | 0.02 GB | 1 s |
| P8 | 100k | 148 | 0.53 h | 6.0 min | 0.16 GB | 7 s |
| P8 | 1M | 1,471 | 5.2 h | 1.0 h | 1.60 GB | 1.2 min |

Every warden proves its own sum, so wardens work in parallel on their own machines; a verifier
checking all `ν` wardens pays `ν` times the verify column. P8 costs about 40 % less CPU and makes proofs
about 40 % larger.

Verdict: realistic. Up to about 100k ballots, one 32-thread machine proves a warden's tally in minutes.
At a million it takes 1 to 1.7 hours and 1.1 to 1.6 GB of proof, acceptable for a one-off tally but not
for an interactive one. Nothing in the statement is super-linear. The constant factor is the upstream
`KeccakAir` (2633 columns, 24 rows a permutation); see below for how to cut it.

## Tests

`cargo test --release -p tally-poc -- --test-threads=2` (139 tests, about 45 s; CI runs them under both
profiles). Relation v2 (`v2/tests.rs`, `v2/native.rs`, `v2/air.rs`, 81 tests, and the wardens adapter, 1):
- Python KATs (`scripts/kat_v2.py`) for the pad blocks, the pads of single entries, `hf`, the v2 `T` and
  one tally's flagged sum with an exclusion and two zero entries, and the zero crate's `t_d` vectors;
  the limb rules of all four row kinds; the greedy chunking and the exclusion checks.
- Honest chunks (first, middle with two pad blocks, the zero chunk) for `L` in 1, 2, 6, and whole
  tallies through the public API, including a tally whose every entry is excluded; each fails for
  another sum, `hf`, freeze digest, eid or warden.
- Reconstruction at θ = 2 and 3 with ν = 3θ − 2: flags 0/1 and ballots shared at degree `< θ`, θ zero
  packages at degree `2(θ − 1)`; any `2θ − 1` sums interpolate to the selected tally, `2θ − 2` do not;
  some wardens prove and verify.
- Protocol: an excluded entry counted, a zero entry omitted, `f~`, `e` or a zero `e` changed after
  proving, chunk counts not derived, chunks spliced from another freeze digest or reordered; strict
  and canonical wire, mutated proofs never panic, input checks; `θ − 1` zero entries, more than `ν`, a
  `ctx` twice, a dealer twice, a `ctx` not its dealer's, dealer 0 and a dealer above `ν` refused by both
  sides; ZK (masked terminals, two proofs differ).
- Wardens adapter: proves and verifies through the traits with excluded positions inside and past the
  last counted entry; another sum, warden, freeze digest, flag tag, dropped, moved or reflagged entry,
  dropped zero entry, election, index 0 or above `ν`, `L > 6`, positions out of order and a bit flip
  are refused; the prover refuses a false sum, a wrong `Kf` and a missing key.
- Security: every full chunk shape (dense, sparse, first, zero) for `L = 1..6` keeps
  `100 + log2(4096)` bits with its terms summed under `TALLY_V2_PROFILE` and not under v1's; a tally
  of `MAX_CHUNKS` chunks keeps 100 conjectured bits (about 55 proven at P16); the verifier refuses more chunks.
- Negative tests with their kill tests for every group: a wrong weight and the pad of another entry of
  the block (`TAL-FLAG`), a zero entry weighted 2 (`TAL-ZW`), an unweighted product and a changed `e`
  (`TAL-SUM`), pads of another key (`TAL-KF`), `kf` switched after the tag row (`TAL-KFC`), a `Kf` that
  does not match `hf` (`TAL-HF`), the pad of another block (`TAL-BIDX`), a forged pad on the pad row
  (`TAL-PAD`) and after it (`TAL-PKEEP`), a pad row whose block index has a nonzero high word, a pad
  or tag message one byte longer (`TAL-BLK`), a pad row under the tag's kind (`TAL-IDX`), and the v1
  cheats ported to v2 (`TAL-H`, `TAL-CTX`, `TAL-IDX`,
  `TAL-BLK`, `TAL-T`, `TAL-K`, `TAL-ZERO`, `TAL-CIN`, `TAL-OPEN`, `TAL-CANON` twice, `TAL-COUT`,
  `TAL-REVEAL`; `TAL-RECV` by the bus, without a kill test).

Relation v1 (57 tests):
- Native reference against Python `hashlib.shake_256` vectors (`scripts/kat.py`, pasted as KATs) for
  L = 1, 2, 6: `h`, masks, `T`, `C_k` and the full chunk relation. The one-permutation schedule the AIR
  proves gives the sponge's bytes. Every tamper of the relation is refused natively.
- Honest proofs verify for n ∈ {1, 2, 64} × L ∈ {1, 2, 6}, as a middle chunk and as a single chunk. A
  three-chunk tally verifies through the public `TallyProver` (OS salts) and `TallyVerifier`, and
  fails for another sum, digest or warden.
- Security: the capacity fills `2^14` exactly, keeps 100 conjectured bits with `TALLY_BATCH_POW_BITS`
  and loses them with one bit fewer; every measured size up to 680 keeps them.
- ZK: `terminals_are_masked`, `two_proofs_of_one_chunk_differ`.
- Robustness: `mutated_proofs_never_panic` (truncations, 200 byte flips), strict wire, size caps, a
  length prefix that overflows, empty input, warden 0, a revealed `S + p`, a non-canonical `e`.
- Negative tests, rejected by the verifier, with cheating traces built without the honest witness path:
  wrong `K` (`TAL-H`); `e` changed after proving, and a prover proving changed `e` (`TAL-SUM`); an entry
  omitted or repeated in a chunk; a chunk over capacity, and a prover chunking by 4 where the verifier
  derives 3 (`neg_chunk_over_cap`); another chunk count, extra or missing chunk proofs
  (`neg_chunk_count_not_derived`); a middle chunk that reveals or a last one that commits; chunk proofs
  reordered; a chunk spliced from another context; a broken chain; wrong warden index (after proving,
  and `TAL-IDX`); ctx of another ballot (`TAL-CTX`); pad byte `0x1E` (`TAL-BLK`); a forged capacity
  output limb, and a forged mask limb with `acc` and `C_{k+1}` made consistent (`TAL-RECV`, bus);
  boundaries under another `T` (`TAL-T`) or index (`TAL-K`); a nonzero start (`TAL-ZERO`); `C_k` not
  opened (`TAL-CIN`); `S + 1` committed (`TAL-OPEN`); `S + p` committed in `C_k` and in `C_{k+1}`
  (`TAL-CANON`); another `C_{k+1}` (`TAL-COUT`); a wrong final `S` (`TAL-REVEAL`).
- Kill tests. Each group but `TAL-RECV` has one: with the group off, its cheat verifies, so the negative
  test fails for that group's reason. `TAL-RECV` has none because its sender, `KEC-SEND`, lives in the
  circuit crate and cannot be turned off from here.

## Running it

```sh
cargo run --release -p tally-poc --features parallel --bin tally-bench -- --threads 32       # full chunk
cargo run --release -p tally-poc --features parallel,fri-p8 --bin tally-bench -- --n 256 --threads 1
cargo run --release -p tally-poc --bin tally-bench -- --relation v2 --threads 1    # full v2 chunk
crates/tally-poc/scripts/bench.sh            # the grid, into target/bench/results.txt
python3 -I crates/tally-poc/scripts/extrapolate.py target/bench/results.txt 32
```

`parallel` is off by default. Turning it on unifies `p3-maybe-rayon/parallel` into every crate of the
build, and the kill switches of both crates are thread-local. So the workspace tests stay
single-threaded, and the bench without `parallel` refuses `--threads` above 1. `--n` is at most the
capacity; `--max-gb` (default 20) refuses a size whose estimated LDE is larger.

## Limitations and what production needs

- Verifier setup grows with the chunk. Every chunk's entries are preprocessed columns, and batch-stark
  commits all preprocessed traces as one, so the verifier re-commits T_keccak's `kperm`/`kexp` columns
  too. A production verifier would take T_keccak's tags from a main-trace counter (no preprocessed data
  there) and evaluate the public columns itself at the out-of-domain point and the query points
  (barycentric, `O(n)` field operations per point, no LDE or Merkle tree). Both need changes to
  p3-batch-stark's verifier.
- The constant factor is the upstream `KeccakAir`, 2633 columns and 24 rows per permutation, in which a
  ballot is one permutation. A narrower Keccak AIR (fewer committed intermediate bits, or several rounds
  per row) would shrink time, memory and proof size proportionally, and would allow a larger capacity
  in the same memory.
- Memory caps the capacity: a full chunk needs 12 GB at P16. The next height (2^15, capacity 1363) would
  need about 24 GB.
- A low-blowup server profile (`log_blowup = 1`) was not added: it is not a one-line change in
  `circuit::config` (feature, profile module, proof version).
- Relation v2 takes the freeze digest, `X`, the flags and the zero entries from the caller, as v1 takes
  `D`: the wardens hub and SDK build them from the frozen log and the verified selection and zero
  proofs. The wardens trait passes the counted entries with their positions and the zero entries as
  `(ctx, e, h)` only; the adapter rebuilds the log with the gaps as `X` and leaves each zero entry's
  dealer binding to the caller, which checked every zero package's signature and dealer handle
  (`ZeroPackage::check`) and whose freeze digest binds the zero set.
- The counted-set digest `D` comes from the caller. This crate binds it into `T` but cannot check it
  against the entries, because its format is the wardens'. The wardens hub and SDK recompute it from
  their own log before they call the verifier.
- The stream header is `wardens_crypto::shake_header`, and a test checks `native::open` against
  `wardens_crypto::warden_stream` and the ballot circuit's `shake_ref`. Kind 5 (boundary commitments)
  is tally-only: `native::tally_header` builds it locally from the same `76 02` prefix.
- Only L ≤ 6 (one squeeze block). L = 7, 8 would need a second squeeze row per ballot, as in the v3
  design's S3 step.
- Not done: proof aggregation or recursion (a recursive or folding layer would make the total proof and
  verify time constant in `N`), a WASM build, a constant-time review of the native code.
