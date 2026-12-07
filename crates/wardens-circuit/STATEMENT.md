# Statement of the per-ballot STARK

## §Conventions

- Field: Goldilocks, `p = 2^64 − 2^32 + 1`; challenges are in its quadratic extension. Every equation is
  over `F_p`. Where a section argues about integers, it names the range checks that make the field
  equation exact.
- Columns are main (witness, committed by the prover) or preprocessed (public, committed by prover and
  verifier from the policy with the public config). AIR constants come from the policy.
- `bits(x[0..m]) = Σ_k x_k·2^k`. A bit column is Boolean only where a group says so.
- A word is the little-endian u32 of 4 consecutive bytes. A 64-bit Keccak lane travels as four 16-bit
  limbs, little-endian.
- The statement has three tables (§Statement). `pv[i]` is public value `i` of the T_tmss instance,
  laid out as in §Public values (`ballot::public`); no other instance has any.
- A transition constraint holds on every row but the last. A selector that gates a transition is stored
  on the local row and named `*_next`; no constraint reads a preprocessed next row.
- On a bus, a send has count `+c` and a receive `−c`; every count is a preprocessed 0/1 selector or the
  constant 1. A bus balances when the sent and received tuples are equal as multisets.
- Each row of an `ID` table is one constraint group with a kill switch (`circuit::groups`), which only
  unit tests can turn off.

## §Statement

Instance order is ring order: table `i` receives the blind pair of table `i−1 mod m`.

| Instances in order | Public values |
|---|---|
| Ballot, Tmss, Keccak (`ν` perms) | T_tmss only (§Public values) |

Proof bytes: `PROOF_VERSION (0x06 for P8, 0x16 for P16) || postcard(BatchProof)`. The size cap
applies before decoding; trailing or missing bytes and any other version are rejected, the bytes
of earlier statements of this repository (`0x01` to `0x05`, `0x12` to `0x15`) included. Bytes that
are not the decoded proof's own encoding (postcard accepts overlong varints) are rejected too
(`WireError::NonCanonical`).

Verification, in order: refuse a census weight outside `[1, max_weight]`; public values from the
package, the weight and the policy, `ctx` and the package digest computed there (§Public
values); decode the proof; the statement and its setup are the election's, built once from the
policy; `stark::verify`; then the LogUp `β` check of §BLIND.

The statement names no voter beyond the public `voter_id` inside `ctx`: anyone who builds a
package for a voter id can prove it. Voter authentication is the voter's ML-DSA signature over
the package digest, which the hub, every warden and any auditor check outside the STARK (wardens
`admission::check_eligibility`), together with the census entry that gives the weight.

## §Public values

`ballot::public::public_values` builds them from the parsed package and the verifier's policy,
and the voter's census weight, never from a proof; it refuses a package of another election or
with the wrong `e`, `h` or ciphertext count, and a weight outside `[1, max_weight]`. A word is the
LE u32 of 4 bytes; total `121 + νL + 8ν`.

| Offset | Count | Value |
|---|---|---|
| 0 | 8 | params_digest words of the policy |
| 8 | 32 | eid bytes |
| 40 | 32 | voter_id bytes |
| 72 | 32 | nonce bytes |
| 104 (`PV_CTX`) | 8 | words of `ctx = ballot_ctx(eid, voter_id, nonce)` (`TMSS-BLK`) |
| 112 (`PV_PKG_DIGEST`) | 8 | words of `pkg_digest(package_bytes(pkg))` (transcript only) |
| 120 (`PV_E`) | `νL` | `e_{i,l}`, warden-major (`MASK-E`) |
| `120 + νL` | `8ν` | words of `h_i` (`COM-H`) |
| `120 + νL + 8ν` (`PV_WEIGHT`) | 1 | the voter's census weight (`TMSS-W`) |

No constraint reads the eid, voter_id or nonce bytes: they enter through `ctx`, which only the
verifier computes. A proof whose nonce bytes and package digest are another package's but whose
`ctx` is its own satisfies every constraint and is rejected for that package
(`ctx_is_recomputed_from_the_package_nonce`). All public values enter the transcript.

The package digest is the wardens `pkg_digest` (BLAKE3 under the `pkg-digest` tag), the digest the
hub computes, over `ballot::public::package_bytes`, which re-encodes the parsed package byte for byte
(`parse_package` is strict, so it has one encoding; `package_bytes_round_trip_builder_packages`).
It covers what no other public value does, the ML-KEM ciphertexts, so the proof binds the whole
package without the voter's signature: a relay that changes or swaps a ciphertext gets the proof
rejected (`ac4_proof_for_another_ciphertext_or_nonce`).

No constraint reads these words. They are bound by the transcript only: p3-batch-stark 0.8.0
absorbs every instance's public values after the main commitment and before any challenge, on
both sides (`prover.rs:271` → `transcript.rs:601-612`, `add_public_scalars` absorbing each value at
p3-challenger `fs/state/prover.rs:182-206`; `verifier/mod.rs:650` → `transcript.rs:805-815`,
`observe_public_scalars` at `fs/state/verifier.rs:574-598`). The first draw is the lookup grind
and `α, β` (`transcript.rs:644-652` and `878-887`, called at `prover.rs:282` and
`verifier/mod.rs:658`); the verifier rejects a public-value count other than the AIR's
(`verifier/mod.rs:487`). So another digest gives other challenges, and reusing the proof needs a
new one, which needs the witness. The voter, who has the witness, can prove any digest, but the
verifier only takes the one of the package it holds. This is non-malleability, not plain
soundness: it rests on the proof being zero-knowledge (hiding PCS) and on the simulation
extractability of the Fiat-Shamir transform, and is no stronger than the profile's conjectured
bits.

## §R-BAL

Table T_ballot (`tables/ballot.rs`), height 128. Every constraint is multiplied by the
preprocessed selector `active` (1 on row 0 only); the other rows are unconstrained and zero in an
honest trace. Mode constants (`n`, `min`, `max`, `e`, `min_sum`, `max_sum`, `unique`,
`cost_from_weight`, `weighted`) are AIR constants from the validated policy.
`bits(x[0..m]) = Σ_k x_k·2^k` with constants `2^k` (never `pack_bits_le`).

Main columns: `v[n]`, `vlo[n][20]`, `vhi[n][20]`, `inv[n(n−1)/2]` (if `unique`), `p2[n]` (`e ≥ 2`),
`p3[n]` (`e = 3`), `cost`, `clo[62]`, `chi[62]`, `weight`, `t[n]` (if `weighted`), `lane[L]`.
Absent groups have no columns.

| ID | Constraint (each times `active`) |
|---|---|
| `BAL-BITS` | every column of `vlo, vhi, clo, chi` is Boolean |
| `BAL-RANGE` | `v_j − min = bits(vlo_j)`, `max − v_j = bits(vhi_j)` |
| `BAL-UNIQ` | `(v_a − v_b)·inv_ab = 1` for `a < b < n` (only if `unique`) |
| `BAL-POW` | `p2_j = v_j·v_j`; `p3_j = p2_j·v_j` |
| `BAL-COST` | `cost = Σ_j v_j^e`, read from `v`, `p2` or `p3` |
| `BAL-MIN` | `cost − min_sum = bits(clo)` |
| `BAL-MAX` | `limit − cost = bits(chi)`, `limit = cost_from_weight ? weight : max_sum` |

Integer safety. The policy (`StarkElectionParams::validate`) guarantees `max < 2^20`,
`min ≤ max`, `n·max^e < 2^62`, `min_sum, max_sum < 2^62` and `1 ≤ max_weight ≤ 2^32 − 1`, and
`p > 2^63`. Then:
- `BAL-RANGE` with `BAL-BITS` gives `v_j − min ∈ [0, 2^20)` and `max − v_j ∈ [0, 2^20)` as field
  elements; since both sides are below `2^21 ≪ p`, `v_j` is the integer in `[min, max]`.
- `v_j^3 < 2^60`, so `p2`, `p3` and `cost < n·max^e < 2^62` are the integers, without wrap.
- `weight` is the integer in `[1, max_weight]`: `TMSS-W` makes it the public weight, which the
  verifier range-checks natively (§R-W).
- `BAL-MIN`/`BAL-MAX`: both operands are integers below `2^62`. A negative difference is
  `p − d ≥ p − 2^62 > 2^62 − 1`, outside the 62-bit range, so the comparison is exact.
- The upper bound is always enforced (`max_sum ≥ 1` when not `cost_from_weight`); a zero never
  disables it. davinci-stark's modular cost and comparison are not reproduced.

## §R-PACK

Packing `(B, k, L)` is derived from the policy (`ballot::packing::Packing::derive`): field `j` goes
to lane `j / k`, slot `j % k`. `t_j = weight·v_j < 2^52` when `weighted`, else `t_j = v_j`. Each
`t_j ≤ S_max < 2^B` and `k·B ≤ 63`, so a lane is the integer `Σ t_j·2^(B·slot) < 2^63 < p`.

| ID | Constraint |
|---|---|
| `PACK-T` | `active·(t_j − weight·v_j) = 0` (only if `weighted`) |
| `PACK-LANE` | `active·(lane_l − Σ_{j: j/k = l} t_j·2^(B·(j%k))) = 0` |
| `BUS-BALLOT` | send `(TAG_BALLOT, weight, lane_0..lane_{L−1})` on `ballot_out` with count `active` |

The receiver (T_tmss) takes `lane_l` as the Shamir constant `a_{l,0}` and `weight` for §R-W.

## §R-SHA

Table T_tmss (`tables/tmss.rs`), height 128: row `i−1` holds the stream permutation of warden
`i = 1..ν` (`ballot::shake_ref::shake_schedule`, wardens package v3); rows `≥ ν` are unused. Each
row is one Keccak-f permutation of a fresh state that absorbs one padded SHAKE256 rate block (136
bytes): `H(i) || K_i || ctx`, `0x1F` in byte 68, zeros and `0x80` in byte 135, with
`H(i) = 76 02 04 i` (format 0x02, stream kind 0x04) and `ctx = ballot_ctx(eid, voter_id, nonce)`
(wardens BLAKE3 `h`, 32 bytes; computed by the verifier, never proved). Its output is the first
squeeze block of `X_i = SHAKE256(H(i) || K_i || ctx)`, which gives both `h_i` (§R-COM) and the
masks (§R-MASK). Row 0 also receives `ballot_out` and ties the weight to the public one (§R-W).

Main columns: `in[68]` (16-bit limbs of the input's rate lanes 0..16, limb `j` = bytes `2j, 2j+1`
LE), `out[100]` (limbs of all 25 output lanes), `weight`, `a[L][θ]`; no bit columns: the limbs are
16-bit because `KEC-AIR` decomposes T_keccak's input and output into bits and the bus forces
equality. Preprocessed: `hash_row` (rows `< ν`), `wsel[ν]` (the row of warden `i`), `hdr1`
(`0x04 + 256·i`), `tag0` (`TAG_KECCAK + 64·p`, `p = i−1`), `ipow[θ]` (`i^k`), `ballot_row`
(row 0). No constraint reads a preprocessed next row (F1).

Limb map (one rule per limb, unit-tested against `shake_ref::rate_block`): `in[0] = 0x0276`,
`in[1] = hdr1`, `in[2..18] = K_i`, `in[18..34] = ctx` (word `w = in[18+2w] + 2^16·in[19+2w]`),
`in[34] = 0x001F`, `in[35..67] = 0`, `in[67] = 0x8000`.

| ID | Constraint |
|---|---|
| `TMSS-CARRY` | transition: `next.a = a`, `next.weight = weight` |
| `TMSS-BALLOT` | receive `(TAG_BALLOT, weight, a[0][0]..a[L−1][0])` on `ballot_out` with count `−ballot_row` |
| `KEC-RECV` | for `ℓ < 17` receive `(tag0 + 2ℓ, in[4ℓ..4ℓ+4])`; for `17 ≤ ℓ < 25` receive `(tag0 + 2ℓ, 0, 0, 0, 0)`; for `ℓ < 25` receive `(tag0 + 2ℓ + 1, out[4ℓ..4ℓ+4])`; all on `keccak` with count `−hash_row` |
| `TMSS-BLK` | `hash_row·(in[0] − 0x0276)`, `hash_row·(in[1] − hdr1)`, `hash_row·(in[18+2w] + 2^16·in[19+2w] − pv[104+w])` (`w < 8`), `hash_row·(in[j] − c_j)` for the other constant limbs of the map |

Soundness.
- `KEC-RECV` against `KEC-SEND` (unique tags, `tag0` preprocessed): the row's `in` and `out` are
  the input and output of T_keccak's permutation `p`, its capacity input is zero, and every one of
  the 50 tuples T_keccak sends is consumed. A row cannot take another warden's permutation or a
  padding slot, which sends nothing.
- With `TMSS-BLK` every rate limb is the padded block of `H(i) || K_i || ctx`, `i` and the padding
  fixed by the verifier and ctx by the public values. `K_i` itself is a witness, bound only through
  `e` and `h_i`; both come from the one permutation of the row, so they are of the same `K_i`
  without a constraint across rows.
- `a[l][0]` is the lane T_ballot packed, and the θ coefficients are the same on every row, so
  `MASK-E` (§R-MASK) masks `s_{i,l} = f_l(i)` with `deg f_l < θ` for every warden: the shares are
  a Shamir sharing of the lanes by construction. No column holds a share; it exists only as
  `Σ_k a[l][k]·i^k` inside `MASK-E`, so shares shifted by `δ_i = g(i)` while `a` stays fail it.
- Domain separation (audit F8, as in the wardens README): every wardens SHAKE input is 68 bytes;
  `i` separates the inputs, and format 0x02 with kind 0x04 separates them from package v2's
  `76 01 02 i` (mask) and `76 01 03 i` (commitment).

## §R-MASK

Mask field `l` of warden `i` is `from_u128_reduced` of `X_i` bytes `32+16l..48+16l`, i.e. output
lanes `4+2l` (low) and `5+2l`, limbs `out[16+8l..24+8l]`. `L ≤ 6` keeps every field in the first
squeeze block, which the row's permutation outputs: the policy refuses `L > 6`
(`PolicyError::Lanes`) and so does `TmssAir::new`. With `pv_e(i, l) = pv[120 + (i−1)·L + l]`:

| ID | Constraint |
|---|---|
| `MASK-E` | `hash_row·(Σ_i wsel_i·pv_e(i,l) − Σ_k a[l][k]·ipow_k − Σ_{q<8} out[16+8l+q]·c_q) = 0`, `l < L`, `c_q = 2^{16q} mod p` |

`Σ_k a[l][k]·ipow_k = f_l(i)` is the share (§R-SHA). The eight 16-bit limbs summed with weights
`2^{16q}` reduced mod `p` give exactly `from_u128_reduced` of the u128, and `pv_e` is canonical
from the verifier, so `e_{i,l} = s_{i,l} + mask_{i,l}` in `F_p`, which the warden's `open_share`
inverts. The constraint has degree 3 (`hash_row·a·ipow`). No share is ever encoded as bytes, so
no canonicity check is needed.

## §R-COM

`h_i = X_i[0..32]`, output lanes 0..3. With `pv_h(i, w) = pv[120 + νL + 8(i−1) + w]`:

| ID | Constraint |
|---|---|
| `COM-H` | `hash_row·(out[2w] + 2^16·out[2w+1] − Σ_i wsel_i·pv_h(i,w)) = 0`, `w < 8` |

`out[2w] + 2^16·out[2w+1]` is output lanes 0..3 as LE u32 words. `h_i` binds `K_i` (and `i`,
ctx) only, not the shares. A warden that decapsulates `K' ≠ K_i` accepts only on a 256-bit
collision of truncated SHAKE256, and with `K_i` fixed, `s_i = e_i − mask_i` is the share
`MASK-E` proves. `e_i` itself is bound by the proof's public values and the package digest
(§Public values), not by `h_i`: an `e_i` altered after proving opens at the warden to a shifted
share, but the package no longer verifies against the proof. The STARK does not prove that `ct_i`
encapsulates `K_i`; the warden's recomputation of `h_i` does.

## §R-W

The weight is public. The verifier takes it from the voter's census entry, which the
organizer-signed `census_root` fixes, and refuses one outside `[1, max_weight]` before it builds
the public values. Row 0 of T_tmss holds the weight T_ballot sends on `ballot_out`
(`TMSS-BALLOT`).

| ID | Constraint |
|---|---|
| `TMSS-W` | `ballot_row·(weight − pv[PV_WEIGHT]) = 0` |

So the weight T_ballot uses for the cost limit (`BAL-MAX` with `cost_from_weight`) and the
packing (`PACK-T`) is the census weight, an integer in `[1, max_weight] ⊂ [1, 2^32 − 1]`, and a
proof made for another weight is rejected (`neg_tmss_w_trace_weight_differs_from_public`,
`ac4_proof_for_another_weight`). No AIR range check is needed because the verifier supplies the
value; a weight above `max_weight` would let `t_j` overflow its slot and move other fields'
tallies, so the native check is what stops it.

## §KECCAK

Table T_keccak (`tables/keccak.rs`), height `max(128, next_pow2(24·P))` for its `P` permutations
(`1 ≤ P ≤ 16`). The statement has `P = ν`: permutation `i−1` is warden `i`'s stream (§R-SHA).
That is 128 rows for `ν ≤ 5`, 256 for `ν` 6..10 and 512 for `ν` 11..16 (16 of 21 slots used at
`ν = 16`). Every height is at least 128, above the hiding budget `2·(queries + 2·openings)`. The
table is the upstream `p3-keccak-air` 0.8.0 `KeccakAir` under `SubAirBuilder` on its own columns,
unmodified (24 rows per permutation, round flags fixed from row 0, every state bit Boolean,
`preimage` carried through the 24 rows and equal to the first round's input). Trace: `generate_trace_rows` over the `P`
permutation inputs, padded with all-zero permutations to `height / 24`. The upstream `export`
column is not used (always 0). Preprocessed: `kperm = ⌊r/24⌋`, `kexp` (1 on row `24p + 23` for `p < P`).

| ID | Constraint |
|---|---|
| `KEC-AIR` | the upstream `KeccakAir` constraints on every row |
| `KEC-SEND` | for each lane `ℓ = x + 5y`: send `(TAG_KECCAK + 64·kperm + 2ℓ, preimage[y][x][0..4])` and `(TAG_KECCAK + 64·kperm + 2ℓ + 1, a'''[y][x][0..4])` on `keccak` with count `kexp` |

The 50 sends of one row and the ring pair are 52 interactions; batch-stark packs same-bus
interactions into shared fraction columns within the quotient budget, which leaves 17 fraction
columns plus the accumulator (18 extension columns). `a'''` on the final round row is the permutation output; limbs are 16-bit
(range-checked by the AIR's bit decompositions). The tag holds the permutation index, so the
prover cannot reorder permutations.

## §BLIND

Every table, with no exception, appends four main columns `rho_s0, rho_s1, rho_r0, rho_r1` and
two preprocessed columns `b_send` (1 on row 0) and `b_recv` (1 on row 1) after its own columns
(`tables::Table`). Ring order is instance order: table `i` receives the pair table `i−1 mod m`
sends. The prover draws each pair uniformly in `[0, p)^2` from OS entropy, separately from the
proving salts. Each published LogUp terminal is then uniform among vectors that sum to zero.

That holds only while the shared combiner `β ∈ F_{p^2}` is outside `F_p`. The `blind` denominator
is `prefix(blind) − (β·rho0 + rho1)`; for `β ∉ F_p` the map `(rho0, rho1) ↦ β·rho0 + rho1` is a
bijection of `F_p^2`, so the denominator is uniform whatever `α` is. For `β ∈ F_p` (probability
about 2^-64) it stays on a line, the masks are not uniform, and an observer could test candidate
ballots against the terminals. So both sides replay the transcript from public data
(`blind::ring_hides`): the prover discards such a proof and proves again with fresh salts and ring
pairs (at most three attempts), and the verifier rejects a proof whose `β` is in `F_p`. This is a
privacy guard, not a soundness one.

| ID | Constraint |
|---|---|
| `BLIND-RING` | send `(rho_s0, rho_s1)` on `blind` with count `b_send`; receive `(rho_r0, rho_r1)` with count `−b_recv` |

## §BUS

Buses (`circuit::bus`); widths are uniform per bus and checked in `stark::setup`. Every receive
count is a preprocessed selector or a constant; a send whose count is a witness value is
Boolean-constrained. This section has no group ID.

| Bus | Width | Tuple | Sender → receiver |
|---|---|---|---|
| `blind` | 2 | `(rho0, rho1)` | every table `+b_send` → next table `−b_recv` |
| `ballot_out` | 2+L | `(TAG_BALLOT=1, weight, lane_0..lane_{L−1})` | Ballot `+active` → Tmss `−ballot_row` |
| `keccak` | 5 | `(0x1000+64p+2ℓ+io, limb0..3)` | Keccak `+kexp` ×50 → Tmss `−hash_row` |
