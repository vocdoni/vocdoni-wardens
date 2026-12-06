# selection: the hub's public selection proof

The hub publishes the log of handles `t_k`, the exclusion set, the census and dummy lists and, for
every entry and warden, a masked flag `f~_{k,i}`. This crate proves, in zero knowledge, that the
flags share exactly the right selection bits: the last entry of each real voter counts, every
earlier entry and every dummy entry does not. It reveals the number of counted entries
`n_selected` and nothing about which entries they are. It implements the "Selection proof" section
of `docs/specs/2026-12-06-hidden-revotes-design.md` (wardens repo) with the rulings after its audit
(RC2, RH2, RH3, RM1); the admission-side review replaced RH1's public first-offer position with
the hub's private intake number `seq_k`.

The stack is `crates/circuit`'s, as for `tally-poc` and `complaint`: Plonky3 0.8.0 batch STARK with
LogUp over Goldilocks (vendored, no Poseidon), hiding FRI with salted BLAKE3 Merkle trees, the stock
`p3-keccak-air` behind `circuit::tables::keccak::KeccakTable`, the FRI profiles (P16 default, P8
with `--features fri-p8`), the blind ring and `circuit::security`. Nothing in `crates/circuit`
changed.

## Statement

**Formats** (SHAKE256, one 136-byte block each, `native.rs`, checked against Python
`hashlib.shake_256` in `scripts/kat.py`):

- Handle `t_k = SHAKE256(76 02 07 00 || eid || voter_id_k || rho_k)[0..32]`.
- Flag-key tag `hf_i = SHAKE256(76 02 0B i || Kf_i)[0..32]`.
- Pad block `P_{i,j} = SHAKE256(76 02 0A i || Kf_i || j as u64 LE)[0..128]`. Entry `k` (0-based over
  the logged ballot entries) uses block `j = k div 8`, chunk `c = k mod 8`: `pad_i(k)` is bytes
  `[16c, 16c+16)` as a u128 LE reduced mod p. One permutation gives eight pads.

**Public input** (`SelectionPublic`): `eid`; the handles `t_k` in log order; the exclusion list
(ascending entry indices); the census and the dummy list (each strictly ascending, disjoint);
`ν ≤ 16`, `θ ≤ ν`; the tags `hf_1..hf_ν`; the flags `f~_{k,i}` (canonical); `min_selected`. The
verifier refuses anything else.

**Witness** (`SelectionWitness`): every opening `(voter_id_k, rho_k)`, every intake number `seq_k`
(a u32, distinct among one voter's entries), the flag keys `Kf_i`, and the seed the flag
polynomials' coefficients come from (RM1). The relative order of one voter's entries is the hub's
private intake order, which the proof does not check against anything public: a hub that
misorders a voter's entries can only make an earlier one count, which is no more power than
dropping the later revote, which it can always do.

**Relation.**
1. `t_k = handle(eid, voter_id_k, rho_k)` for every entry.
2. `voter_id_k` is in the census (`dummy_k = 0`) or the dummy list (`dummy_k = 1`).
3. The entries sorted by `(voter_id, seq)` (the voter id as its eight LE u32 words, word 0 first:
   a canonical total order, compared limb by limb, never compressed) are strictly increasing.
4. `last_k = 1` iff the next sorted entry has another voter id or there is none, over the whole
   log; `b_k = last_k·(1 − dummy_k)`. Exclusions do not enter `b_k` (RM1): an excluded last entry
   keeps its voter's earlier entries unselected.
5. For every entry and warden, `f~_{k,i} = F_k(i) + pad_i(k)` with `F_k` of degree `< θ` (its `θ`
   coefficients are the witness) and `F_k(0) = b_k`, and `Kf_i` opens `hf_i`.
6. `n_selected = Σ b_k` over the entries not excluded; the verifier also requires
   `n_selected ≥ min_selected` (RH2).

**API** (`proof.rs`):

```rust
prove_selection(&public, &witness) -> Result<Vec<u8>, SelectionError>      // the hub
verify_selection(&public, &proof) -> Result<u64 /* n_selected */, SelectionError>  // anyone
```

`prove_selection` checks the whole relation natively first (`native::check_witness`), and verifies
the blob before returning it. `verify_selection` turns a panic into `SelectionError::Panic`
(`catch_unwind`), which needs `panic = "unwind"`: under `panic = "abort"`, wasm32's default, a panic
aborts instead. The tests find none (`mutated_proofs_never_panic`, and
`mutated_batch_proofs_are_refused`, which calls the verifier without the guard). The hub makes the
flags with `native::masked_flags` and the coefficients with `native::flag_poly` (coefficient
`c ≥ 1` of `F_k` is a BLAKE3 PRF of the seed, `k` and `c`; hub-internal, no verifier sees it).
`wardens.rs` puts both behind the wardens `SelectionProver`/`SelectionVerifier` traits: it builds
`SelectionPublic` from the statement (X as the indices of excluded entries, `min_selected` 0 on both
sides: the hub, the wardens' freeze check and the SDK refuse a low `n_selected` themselves, so the
hub reports `BelowMinSelected` rather than a refused proof) and
passes each private `seq_k` as its rank among all of them, which keeps every voter's order. It reads
the hub's cancel flag before and after proving; a proof in progress is not interrupted.

## Chunks (RC2)

A Keccak-f permutation costs 24 rows of the 2633-column upstream `KeccakAir`, and an entry needs
about `1 + ν/8 + 0.45` of them, so one proof holds a few hundred entries. The proof is therefore a
sequence of chunk proofs with one global permutation and one global lookup across them, in two
rounds.

**Ranges.** With capacities `c_e` (`Caps::protocol(ν)`: the most entries, a multiple of 8, whose
full chunk fits `2^14` T_keccak rows; 280 at `ν = 5`, 160 at `ν = 16`) and `c_t = 2048` table rows,
`m = max(⌈N/c_e⌉, ⌈(|census| + |dummies|)/c_t⌉, 1)`. Chunk `x` holds log entries and sorted
positions `[x·c_e, (x+1)·c_e) ∩ [0, N)` and table rows `[x·c_t, (x+1)·c_t)`. All of it is derived
by the verifier.

**Round 1.** For each chunk the hub commits its private data, salted:
`D_x` is the last digest of a chain of blocks `SHAKE256(76 02 0F 00 || prev || 96 data bytes)`,
`prev` being a fresh 256-bit salt for the first block and the previous digest after. The data are
16-bit limbs: `dummy + 2b` and the two of `seq` per entry, the 19 limbs of each sorted row (voter
id, `seq`, `dummy + 2b`), and each table row's multiplicity `m` (two limbs).

**Challenges.** `T = H("selection-challenge", statement digest || version || c_e || c_t || m ||
D_0 || … || D_{m−1})` (BLAKE3, `wardens_crypto::h`; the capacities and `m` as u32 LE), and
`α, γ ∈ F_{p²}` from `T`. Every message of the two global buses
adds `count/(γ − Σ_i α^i f_i)`:

| Global bus | Fields `f_0..` | Sent by | Received by |
|---|---|---|---|
| perm (1) | `1, w_0..w_7, seq, dummy, b` | each entry (count 1) | each sorted row (count 1) |
| census (2) | `2, w_0..w_7, dummy` | each entry (count 1) | each table row (count `m`) |

**Tags.** Chunk 0 and every chunk with entries open each `hf_i` (a chunk's pad blocks absorb the
key its tag row opened), so even an empty log proves the tags
(`neg_and_kill_empty_log_unrelated_keys`).

**Round 2.** The chunks are proven in order. Chunk `x` computes its partial sum in-circuit, with
the inverses checked in `F_{p²}`, and the running sum `acc` and the running count `cnt` travel
between chunks in salted boundary commitments
`C_x = SHAKE256(76 02 0E 00 || T || x u32 || acc || cnt || w || seq || salt)[0..32]` (132 bytes;
`acc` as two u64, `cnt` as u64, `(w, seq)` the first sorted row of chunk `x`). Chunk `x` opens `C_x`
(unless `x = 0`, which starts from 0) and `C_{x+1}` (unless last); the last chunk proves
`acc = 0` and `cnt = n_selected`. The `(w, seq)` field lets chunk `x` compare its last sorted row
with chunk `x + 1`'s first.

**Wire.** `SELECTION_PROOF_VERSION || postcard({ n_selected, [(D_x, C_{x+1} unless last, chunk
proof)] })`, version `0x86` (P16) or `0x85` (P8); `0x83`/`0x84` are retired. The verifier checks
the public input, caps the blob at `m·(3 MiB + 96) + 32` bytes before decoding, requires the blob
and every chunk proof to re-encode to exactly their bytes (postcard decodes overlong varints, so
this makes one byte string per proof), refuses another chunk count or a boundary on the wrong
chunk, derives `T`, and verifies every chunk against the public side it builds itself.

**Hard cap.** Until the cross-chunk design is audited (RC2), `N ≤ MAX_ENTRIES = 2^16` and
`|census| + |dummies| ≤ 2^20`; the verifier refuses more. The wardens params and the hub must
enforce the same cap.

## Tables

Five tables per chunk, in blind-ring order. Heights are powers of two, at least 128.

| Table | Rows (full chunk, ν = 5 / 16) | Main / preprocessed columns (+ ring) | Job |
|---|---|---|---|
| T_hash | one per permutation (1024) | `182 + θ` / `219 + ν` | Boundary in, handles (with the entry logic), tags, pads, commit blocks, boundary out on the last row |
| T_sort | `n + 1` (512 / 256) | 37 / 7 | Sorted rows, then the next chunk's first row |
| T_census | table rows (2048) | 6 / 12 | Census rows (flag 0), dummy rows (flag 1), multiplicities |
| T_range | 256 | 1 / 1 | Bytes for T_sort's differences |
| T_keccak | `24 × perms` (16384) | 2633 / 2 | Upstream `KeccakAir`, unmodified |

T_hash's preprocessed `cm_j, cv_j` say, per row and input limb, whether the limb is a constant and
which: headers, kinds and warden indices, `eid`, `T` and the boundary index, the pad block index,
padding, unused data slots. The verifier builds them, so it fixes every block layout. Selectors
read on the next row (`ent`, `cntw`, `act`) are stored shifted, so no table reads a preprocessed
next row.

## Constraints

`word(x, at) = x[at] + 2^16·x[at+1]`; `limbs(x, at, n) = Σ_t x[at+t]·2^{16t}`. All T_hash input and
output limbs are 16-bit because T_keccak decomposes them into bits and the bus forces equality;
committed data limbs inherit that through `sel_data`. Every group has a kill switch (`groups.rs`);
`H-PERM-INV`, `H-CEN-INV`, `S-PERM-INV` and `C-CEN-INV` turn off an inverse check alone, leaving
the inverse counted in its running sum.

| ID | Constraint |
|---|---|
| `H-RECV` | each hashing row receives its permutation's 25 input lanes (rate limbs; capacity 0) and 25 output lanes on `keccak` under `tag0 + 2ℓ + io`, count `−hrow` |
| `H-CONST` | `cm_j·(in_j − cv_j)` for `j < 68` |
| `H-OUT` | `om·(word(out, 2w) − ov_w)`: `t_k`, `hf_i`, `D_x` (last commit block), `C_x`, `C_{x+1}` |
| `H-KEY` | transition `same·(next.in[2+t] − in[2+t])`: a warden's pad rows absorb its tag row's key |
| `H-CHAIN` | transition `chn·(next.in[2+t] − out[t])`: commit block `b + 1` absorbs block `b`'s digest |
| `H-PADS` | pad row `(i, j)` sends `(256·(8j + c) + i, Σ_q out[8c+q]·(2^{16q} mod p))` on `sel_pad`, count `valid_c` |
| `H-FLAG` | entry row receives `(256k + i, f~_{k,i} − b − Σ_{c≥1} a_c·i^c)` on `sel_pad`, `i = 1..ν` |
| `H-BOOL` | `ent·dummy·(1 − dummy)`, `ent·b·(1 − b)` |
| `H-DATA` | entry row `v` sends `(3v, dummy + 2b)`, `(3v + 1, seq_lo)`, `(3v + 2, seq_hi)` on `sel_data` |
| `H-COMMIT` | commit row `b` receives `(48b + s, in[18+s])` on `sel_data` for its data slots |
| `H-PERM` | `ent·(ip·(γ − fp(1, w(in[18..34]), word(seq), dummy, b)) − 1) = 0` in `F_{p²}` |
| `H-CEN` | `ent·(ic·(γ − fp(2, w, dummy)) − 1) = 0` |
| `H-SUM` | first row `s = cin·limbs(in, 20 + 4q, 4) + ent·(ip + ic)`; transition `next.s = s + ent'·(next.ip + next.ic)` |
| `H-CNT` | first row `cnt = cin·limbs(in, 28, 4) + cntw·b`; transition `next.cnt = cnt + cntw'·next.b`, `cntw = 1 − excluded_k` |
| `H-TOT` | last row receives `(1, t_sort)` and `(2, t_census)` on `sel_tot` |
| `H-COUT` | `cout·(limbs(in, 20 + 4q, 4) − s − t_sort − t_census)`, `cout·(limbs(in, 28, 4) − cnt)` |
| `H-FIN` | `fin·(s + t_sort + t_census) = 0`, `fin·(cnt − n_selected)` |
| `H-BND` | boundary-in sends `(1, w(in[32..48]), word(in, 48))` (count `fl`), boundary-out `(2, …)` (count `lk`) on `sel_bnd` |
| `S-DATA` | active row `r` sends its 19 limbs at `3n + 19r + t` |
| `S-BOOL` | `dummy·(1 − dummy)` |
| `S-ORD` | `e_j` boolean, `pair·(Σ e_j − 1)`, `(1 − pair)·e_j`; transition `(Σ_{j>i} e_j)·(next.x_i − x_i)` and `Σ_j e_j·(next.x_j − x_j) − pair = Σ_t d_t·2^{8t}`, with `x_0..x_7` the words, `x_8 = seq` |
| `S-RANGE` | sends `d_0..d_3` on `sel_byte`, count `pair` |
| `S-B` | `act·(b − (1 − e_8)·(1 − dummy))` |
| `S-PERM` | `act·(ip·(γ − fp(1, w, seq, dummy, b)) − 1) = 0` |
| `S-SUM` | first row `s = −act·ip`; transition `next.s = s − act'·next.ip` |
| `S-TOT` | last row sends `(1, s)` |
| `S-BND` | row 0 receives `(1, w, seq)` (count `fl`), row `n` receives `(2, w, seq)` (count `lk`) |
| `C-DATA` | active row `r` sends `m`'s limbs at `22n + 2r + t` |
| `C-PAD` | `(1 − act)·m = 0` |
| `C-CEN` | `act·(ip·(γ − fp(2, id, flag)) − 1) = 0` |
| `C-SUM` | first row `s = −m·ip`; transition `next.s = s − next.m·next.ip` |
| `C-TOT` | last row sends `(2, s)` |
| `R-LOOK` | T_range receives `(v)` on `sel_byte` with its provided multiplicity |

`pair` marks a sorted row followed by another (the lookahead row for the last one when the next
chunk has rows); `fl` is 1 on row 0 of a chunk with entries and an incoming boundary; `lk` is 1
when the chunk's last sorted row has a successor. Constraint degree is at most 3.

Soundness notes:
- Everything a global fingerprint reads is fixed before `α, γ`: an entry's voter id by its public
  handle, the table by the public input, an entry's `(dummy, b, seq)`, every sorted tuple and every
  multiplicity by `D_x`, which `T` hashes. An entry's `seq` limbs are 16-bit because they equal
  committed limbs (`H-DATA`), which T_keccak decomposes. `H-BOOL`, `S-BOOL` and `S-B` make each
  `dummy + 2b` limb decompose one way; without them a prover could pick the bits after `α, γ`.
- The global LogUp over `F_{p²}`: at the caps (3·2^16 + 2^20 messages of width 12) its
  Schwartz-Zippel term is about 104 bits (§Soundness).
- `C-PAD` is not defence in depth: off the table, `ip` is unconstrained, so a nonzero `m` there
  could cancel any imbalance (`neg_and_kill_census_padding_row`). Likewise `H-COUT`
  (`neg_and_kill_boundary_sum_shifted`).
- The order is strict: `next − cur − 1` is a sum of four range-checked bytes, so it is in
  `[0, 2^32)`, and the words and `seq` are below `2^32 < p`. So `seq` is distinct among a voter's
  entries, the sorted list is the entries' unique order, `last` is unique, and each perm tuple names
  its entry without `k` (`neg_and_kill_equal_seq_for_one_voter`).
- The boundary commitments are binding (SHAKE256) and absorb `T` and their index, so a chunk proof
  cannot be spliced from another statement or position (`neg_chunk_spliced_from_another_statement`,
  `neg_chunks_reordered_dropped_or_relabelled`). `acc` and `cnt` are opened as u64 limbs without a
  canonicity check: both chunks open the same bytes, so the field values agree.
- `n_selected ≤ N < p`, so the count is exact; the verifier also refuses `n_selected > N`.

## Soundness

A proof has up to `MAX_CHUNKS = 512` chunk proofs (the table cap, `2^20 / 2048`, at any `ν`) and
the global LogUp, so `security::composed_security_bits` takes the union bound of every error term
of every chunk (all of a chunk's conjectured terms summed, not only the smallest), plus the global
LogUp term and 128 bits for the binding of `D_x`, `C_x` and `T`. A full chunk under the ballot's
FRI profile and batch PoW 4 / 3 has about 99.6 bits with its terms summed, which 512 chunks bring
to about 91, so every chunk runs under `SELECTION_PROFILE`, which lifts each term that
`p3-security` charges below 112 bits:

| Term | Before (P16 / P8) | `SELECTION_PROFILE` (P16 / P8) | Lever |
|---|---|---|---|
| batch-combination | 100.2 / 101.2 | 112.2 | batch PoW 16 / 15 |
| ldt-query-phase | 102.7 / 100.3 | 112.6 / 112.3 | 24 queries and query PoW 18 / 34 queries and PoW 12 |
| logup-fingerprint | 101.7 | 112.7 | lookup PoW 11 |
| deep-ali | 109.8 | 112.8 | out-of-domain PoW 3 |
| ldt-commit-phase | 109 / 110 | 112 | commit PoW 3 / 2 |
| air-composition, collision | 116, 128 | 116, 128 | none needed |

Every chunk shape (middle, first, last, single and census-only, for every `1 ≤ θ ≤ ν ≤ 16`) then
has at least 110.0 bits with its terms summed (`full_chunks_keep_100_bits`, above the 109 that
`100 + log2(512)` asks), and a whole proof at the caps at least 101.0 bits for every `ν`
(`composed_bound_at_the_caps`), the global LogUp at 104.2. These are conjectured bits. The proven
list-decoding bound is about 66 bits a chunk at P16 (63 at P8), so about 57 (54) for a whole proof
of 512 chunks (`full_chunks_keep_100_bits` prints both). The grinding adds about 2^18 (P16) or
2^15 (P8) hashes per chunk to the prover; at P16 the two extra queries should grow each chunk proof
by under a tenth (not re-measured).

## Zero knowledge

- Hiding PCS and the blind ring in every chunk: `terminals_are_masked` shows each table's published
  terminal differs from the one its own tuples give, and equals it with the ring off. A base-field
  `β` is refused (`ring_hides`).
- Hedged randomness, as `complaint`: the PCS seeds, ring pairs and every salt are BLAKE3 of fresh OS
  bytes and a mix of the hub's secrets (keys, seed, openings) and the statement, so a broken OS RNG
  alone does not repeat them across statements or witnesses. Freshness between two proofs of the
  same statement and witness rests on the OS RNG: if it repeats, so do those two proofs, which then
  are identical (linkable as the same run, revealing nothing more).
- What a proof shows besides the statement: the chunk count and per-chunk sizes (derived from `N`
  and the lists), `D_x` and `C_x` (salted with 256 bits), and `n_selected`. Per-chunk sums and
  counts stay inside the `C_x`, and the intake numbers inside `D_x`; which voter ids land in which
  chunk's sorted slice is committed, not shown. With a working OS RNG, two proofs of one statement
  differ in every chunk (`two_proofs_differ`).

## Measurements

Machine: AMD Ryzen 9 9950X3D (16 cores, 32 threads), 62 GB RAM, Linux 7.0, Rust 1.99.1, release
build with fat LTO, shared with other agents (load 8 to 25), so the 32-thread figures are noisy. One
random honest log per run (voters vote one to three times, one entry in eight is a dummy's, one in
a hundred is excluded, census `N` voters), one run at a time in a systemd scope with
`MemoryMax=22G` (`scripts/bench.sh`). Prove is `prove_selection` end to end: the native check, all
chunks, and its own verification of the blob. Verify is `verify_selection`. RSS is `VmHWM`; chunks
are proven one after another, so it is one chunk's.

| Profile | N | ν / θ | Threads | Chunks | Prove wall | Prove CPU | Verify | Proof | Peak RSS |
|---|---|---|---|---|---|---|---|---|---|
| P16 | 256 | 5 / 3 | 32 | 1 | 4.25 s | 100 s | 36 ms | 0.87 MB | 12.1 GB |
| P16 | 1024 | 5 / 3 | 32 | 4 | 15.9 s | 279 s | 147 ms | 3.43 MB | 12.2 GB |
| P16 | 4096 | 5 / 3 | 32 | 15 | 61.4 s | 1397 s | 534 ms | 12.9 MB | 12.5 GB |
| P16 | 16384 | 5 / 3 | 32 | 57 | 239 s | 5616 s | 2.11 s | 49.3 MB | 12.4 GB |
| P16 | 256 | 16 / 9 | 32 | 2 | 6.14 s | 139 s | 63 ms | 1.73 MB | 12.1 GB |
| P16 | 1024 | 16 / 9 | 32 | 7 | 25.7 s | 574 s | 242 ms | 6.05 MB | 12.2 GB |
| P16 | 4096 | 16 / 9 | 32 | 25 | 104 s | 2440 s | 889 ms | 21.7 MB | 12.4 GB |
| P16 | 16384 | 16 / 9 | 32 | 98 | 415 s | 9796 s | 3.62 s | 85.1 MB | 12.6 GB |
| P16 | 256 | 5 / 3 | 1 | 1 | 23.0 s | 22.9 s | 201 ms | 0.86 MB | 12.0 GB |
| P16 | 256 | 16 / 9 | 1 | 2 | 34.4 s | 34.4 s | 301 ms | 1.72 MB | 12.0 GB |
| P8 | 256 | 5 / 3 | 32 | 1 | 2.70 s | 54 s | 29 ms | 1.25 MB | 6.2 GB |
| P8 | 1024 | 5 / 3 | 32 | 4 | 9.21 s | 161 s | 119 ms | 4.97 MB | 6.3 GB |
| P8 | 4096 | 5 / 3 | 32 | 15 | 37.6 s | 739 s | 425 ms | 18.7 MB | 6.5 GB |
| P8 | 256 | 16 / 9 | 32 | 2 | 4.11 s | 69 s | 57 ms | 2.49 MB | 6.2 GB |
| P8 | 1024 | 16 / 9 | 32 | 7 | 16.2 s | 306 s | 202 ms | 8.73 MB | 6.4 GB |
| P8 | 4096 | 16 / 9 | 32 | 25 | 64.2 s | 1253 s | 697 ms | 31.3 MB | 6.6 GB |
| P8 | 256 | 16 / 9 | 1 | 2 | 20.4 s | 20.4 s | 170 ms | 2.48 MB | 6.2 GB |
| P8 | 256 | 5 / 3 | 1 | 1 | 13.9 s | 13.9 s | 110 ms | 1.25 MB | 6.2 GB |

The table was measured under the previous profile (the ballot's FRI parameters with batch PoW
4 / 3), with 100.17 to 100.21 conjectured bits per chunk; it has not been re-run under
`SELECTION_PROFILE` (§Soundness), whose chunks have 112.0 conjectured (the commit phase binds) and
66.0 (P16) or 63.0 (P8) proven list-decoding bits.

What the numbers say:
- Linear in the chunk count, about 4.2 s of wall time per chunk at 32 threads (P16) and 2.5 s (P8),
  and about 23 s (P16) or 14 s (P8) on one thread for a full chunk. A full chunk fills its `2^14`
  T_keccak rows (681 of 682 permutations), so memory stays at one chunk's: 12.5 GB at P16, 6.5 GB at
  P8, whatever `N`.
- `ν` sets the chunk count through the capacity: 288 entries a chunk at `ν = 5`, 168 at `ν = 16`
  when measured; with `seq` committed per entry it is now 280 and 160.
- Proof size: 0.87 MB a chunk at P16, 1.25 MB at P8. Verification: about 37 ms a chunk at 32
  threads, mostly the rebuild of the preprocessed commitment.
- At the hard cap (`N = 2^16`), extrapolating at P16 and 32 threads: `ν = 5` takes 228 chunks, about
  16 minutes, 197 MB of proof and 8 s to verify; `ν = 16` takes 391 chunks, about 27 minutes, 340 MB
  and 14 s. A million entries (beyond the cap) would be about 6000 chunks at `ν = 16`: 7 hours and
  5 GB of proof.

## Tests

`cargo test --release -p selection -- --test-threads=2` (75 tests, about 80 s at P16):
- Native reference: Python `hashlib.shake_256` vectors for handles, tags and pad blocks
  (`scripts/kat.py`), one permutation per format, the selection rule (revotes, a dummy, an excluded
  last entry, `seq` deciding over `k`, a voter's repeated `seq` refused), the public checks.
- Honest proofs: revotes, dummies and an exclusion over two chunks; an excluded last entry whose
  voter's earlier entry stays unselected; a single voter; a single entry; all dummies; the empty log
  (with and without lists), whose chunk 0 still opens the tags; census-only chunks (five chunks); a
  voter whose entries straddle a chunk boundary in sorted order, also with seqs `0xFFFF`, `0x1_0000`
  and `u32::MAX` across the 16-bit limb boundary; the public API at the protocol
  capacities with `min_selected`.
- Security: every chunk shape for every `1 ≤ θ ≤ ν ≤ 16` keeps `100 + log2(512)` bits with its
  terms summed under `SELECTION_PROFILE` and not under the ballot's parameters; a whole proof keeps
  100 conjectured bits at the caps (census-only tails included; about 57 proven at P16); `T` binds the capacities.
- ZK: `terminals_are_masked`, `two_proofs_differ`.
- Robustness: strict wire, size cap, an overflowing length prefix, overlong varints in the blob and
  in a chunk proof, truncations and 120 byte flips (never a panic), 14 structured edits of each
  decoded chunk proof given to the unguarded verifier, chunks swapped, dropped, added, relabelled
  or spliced from another statement, another `C_1`, `D_0` or `n_selected`, public inputs changed
  after proving.
- Negative tests built from an `Assignment` without the honest witness path, each rejected, and each
  with a kill test (the cheat verifies with the named groups off): wrong opening (`H-OUT`); tag
  from another key (`H-OUT`); pads from another key (`H-KEY`); pad block shifted (`H-CONST`);
  handles under another eid (`H-CONST`); wrong flag share and wrong degree (`H-FLAG`, `H-PADS`);
  dummy selected, two selected per voter, an excluded last entry resurrecting an earlier one
  (`S-B`); a dummy claimed real and a voter not enrolled (`H-CEN`, `C-CEN`); the latter cancelled by
  a census padding row (`C-PAD`) or by a shifted boundary sum (`H-COUT`); an earlier-`seq` entry
  put last, a voter's two entries with one `seq`, an unsorted pair, two selected through a false
  difference (`S-RANGE`); a false "same voter" (`S-ORD`); wrong `n_selected` and an excluded entry
  counted (`H-FIN`); a sorted tuple modified, an entry `seq` and an entry bit that differ from the
  sorted row's (`H-PERM`, `S-PERM`); committed data that differ from the data used, a sorted bit,
  an entry `seq` or a sorted `seq` split into limbs that are not 16-bit (`H-DATA`, `H-COMMIT`,
  `S-DATA`, `C-DATA`); a broken commit chain (`H-CHAIN`); a
  forged boundary row (`H-BND`, `S-BND`). A duplicated tuple is rejected.
- Negative tests that edit trace cells after the honest fill (`Assignment::edit`), each with a kill
  test: an entry's two inverses moved against each other (`H-PERM-INV`, `H-CEN-INV`), an unused
  table row's inverse (`C-CEN-INV`), two sorted inverses moved against each other (`S-PERM-INV`);
  the unenrolled id's message cancelled by a jump in T_hash's, T_sort's or T_census's sum (`H-SUM`,
  `S-SUM`, `C-SUM`), by a T_sort total T_sort does not send (`H-TOT`, `S-TOT`, `C-TOT`) or by a
  chunk that does not open `C_1`'s sum (`H-SUM`); `C_1` carrying the count plus one (`H-COUT`), a
  chunk not opening `C_1`'s count and a count skipping an entry (`H-CNT`); an entry with
  `dummy = 2, b = 0` against its committed limb 2 (`H-BOOL`, with `H-COUT` off, since the
  permutation would catch it too). A capacity output limb no other constraint reads is caught by
  the keccak bus (`H-RECV`; T_keccak always sends, so no kill test).
- The prover refuses a wrong opening, a wrong key, a wrong seed, an unenrolled voter and a voter's
  repeated `seq` natively.
- Wardens adapter (`wardens.rs`): proves and verifies through the wardens traits, with a voter whose
  last ballot by intake order is not its last in the log, a dummy, an exclusion and a `seq` above
  `2^32` (the adapter passes each `seq` as its rank); every flag interpolates to the wardens rule's
  bit (RM1, the excluded entry's included). A changed flag, `n_selected`, X, entry order, flag tag, tag count, rolls,
  election and a bit flip are refused (a `min_selected` above `n_selected` is left to the callers); the prover refuses a
  missing opening, `seq` or key, a key off its tag, an opening off its handle, a `seq` repeated by
  one voter or across two (as the wardens rule) and an id outside the rolls, and returns `Cancelled` once the hub's cancel flag is set.

## Running it

```sh
cargo run --release -p selection --features parallel --bin selection-bench -- --n 1024 --nu 16 --theta 9 --threads 32
cargo run --release -p selection --features parallel,fri-p8 --bin selection-bench -- --n 256 --nu 5 --threads 1
crates/selection/scripts/bench.sh            # the grid, into target/bench/selection.txt
```

`parallel` is off by default (the kill switches are thread-local), so the bench without it refuses
`--threads` above 1. `--max-gb` (default 20) refuses a chunk whose estimated LDE is larger.

## Limits and what remains

- The cross-chunk design is new and unaudited; hence the hard cap (RC2). The audit should look first
  at what is bound before `α, γ` and at the boundary commitments.
- The voter id order is by LE u32 words, not byte order. Any canonical total order serves: equal ids
  end up adjacent, and the order is internal to the proof.
- `ν` up to 16 and `θ ≤ ν`; the liveness rule `ν ≥ 3θ − 2` belongs to election creation, not here.
- Cost is the upstream `KeccakAir`: about `1.45 + ν/8` permutations per entry, so linear in `N` with
  a large constant, and proof size grows by about 0.9 MB per chunk. A narrower Keccak AIR, or
  recursion to aggregate chunk proofs, would cut both.
- Verification rebuilds every chunk's preprocessed commitment, most of the verify time.
- Not done: wiring into the wardens hub and SDK, a WASM build, a constant-time review of the native
  code.
