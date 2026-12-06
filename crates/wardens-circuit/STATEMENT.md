# Statement of the per-ballot STARK

## §Conventions

- Field: Goldilocks, `p = 2^64 − 2^32 + 1`; challenges are in its quadratic extension. Every equation is
  over `F_p`. Where a section argues about integers, it names the range checks that make the field
  equation exact.
- Columns are main (witness, committed by the prover) or preprocessed (public, committed by prover and
  verifier from the policy with the public config). AIR constants come from the policy or the CSP key.
- `bits(x[0..m]) = Σ_k x_k·2^k`. A bit column is Boolean only where a group says so.
- A word is the little-endian u32 of 4 consecutive bytes. A 64-bit Keccak lane travels as four 16-bit
  limbs, little-endian.
- The statement has six tables (§Levels). `pv[i]` is public value `i` of the T_tmss instance, laid
  out as in §Public values (`ballot::public`); no other instance has any.
- A transition constraint holds on every row but the last. A selector that gates a transition is stored
  on the local row and named `*_next`; no constraint reads a preprocessed next row.
- On a bus, a send has count `+c` and a receive `−c`; every count is a preprocessed 0/1 selector or the
  constant 1. A bus balances when the sent and received tuples are equal as multisets.
- Each row of an `ID` table is one constraint group with a kill switch (`circuit::groups`), which only
  unit tests can turn off.

## §Levels

The policy's level byte is 0 and nothing of the credential is public. Instance order is ring
order: table `i` receives the blind pair of table `i−1 mod m`.

| Instances in order | Public beyond §Public values |
|---|---|
| Ballot, Tmss, Keccak (`10 + ν + 2` perms), Sponge (perms 0..9), Sib, Poly | — |

Proof bytes: `PROOF_VERSION (0x05 for P8, 0x15 for P16) || postcard(BatchProof)`. The size cap applies before decoding;
trailing or missing bytes and any other version are rejected, the package v3 statement's `0x04` and `0x14` (public
voter_id) and the package v2 statement's `0x03` and `0x13` included. Bytes that are not the decoded proof's own
encoding (postcard accepts overlong varints) are rejected too (`WireError::NonCanonical`).

Verification, in order: decode the proof; the statement and its setup are the election's, built
once from the policy and the trusted CSP key (`tr` for T_sponge, `Â`, `T̂` for T_poly); public
values from the package and the policy, `ctx` and the package digest computed there (§Public
values); `stark::verify`; then the LogUp `β` check of §BLIND. Nothing of the credential is public
or checked natively: the full chain `(eid, voter_id, weight)` → `μ` → `c̃'` → `c` → `w1` is in the
STARK (§R-CRED, §SPONGE, §SIB, §R-MLDSA), and so is voter_id itself, derived from the voter's
enrolment secret and hidden behind the public handle `t` (§R-HANDLE).
The prover maps a credential whose SampleInBall exhausts one squeeze block to
`ProveError::Exhausted`.

## §Public values

`ballot::public::public_values` builds them from the parsed package and the verifier's policy,
never from a proof; it refuses a package of another election or with the wrong `e`, `h` or
ciphertext count. A word is the LE u32 of 4 bytes; total `120 + νL + 8ν`.

| Offset | Count | Value |
|---|---|---|
| 0 | 8 | params_digest words of the policy |
| 8 | 32 | eid bytes |
| 40 (`PV_HANDLE`) | 32 | handle bytes `t`, the package's identity field (`HDL-T`) |
| 72 | 32 | nonce bytes |
| 104 (`PV_CTX`) | 8 | words of `ctx = ballot_ctx(eid, t, nonce)` (`TMSS-BLK`) |
| 112 (`PV_PKG_DIGEST`) | 8 | words of `pkg_digest(package_bytes(pkg))` (transcript only) |
| 120 (`PV_E`) | `νL` | `e_{i,l}`, warden-major (`MASK-E`) |
| `120 + νL` | `8ν` | words of `h_i` (`COM-H`) |

No constraint reads the eid or nonce bytes: eid is a T_sponge and T_tmss constant from the policy
(§R-CRED, §R-HANDLE) and the nonce enters through `ctx`, which only the verifier computes.
voter_id is not a public value; it enters them only through `t`. A proof whose nonce bytes
and package digest are another package's but whose `ctx` is its own satisfies every constraint
and is rejected for that package (`ctx_is_recomputed_from_the_package_nonce`). All public values
enter the transcript.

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
honest trace. Mode constants (`n`, `min`, `max`, `e`, `min_sum`, `max_sum`, `max_weight`,
`unique`, `cost_from_weight`, `weighted`) are AIR constants from the validated policy.
`bits(x[0..m]) = Σ_k x_k·2^k` with constants `2^k` (never `pack_bits_le`).

Main columns: `v[n]`, `vlo[n][20]`, `vhi[n][20]`, `inv[n(n−1)/2]` (if `unique`), `p2[n]` (`e ≥ 2`),
`p3[n]` (`e = 3`), `cost`, `clo[62]`, `chi[62]`, `weight`, `wlo[32]`, `whi[32]`, `t[n]` (if
`weighted`), `lane[L]`. Absent groups have no columns.

| ID | Constraint (each times `active`) |
|---|---|
| `BAL-BITS` | every column of `vlo, vhi, clo, chi, wlo, whi` is Boolean |
| `BAL-RANGE` | `v_j − min = bits(vlo_j)`, `max − v_j = bits(vhi_j)` |
| `BAL-UNIQ` | `(v_a − v_b)·inv_ab = 1` for `a < b < n` (only if `unique`) |
| `BAL-POW` | `p2_j = v_j·v_j`; `p3_j = p2_j·v_j` |
| `BAL-COST` | `cost = Σ_j v_j^e`, read from `v`, `p2` or `p3` |
| `BAL-MIN` | `cost − min_sum = bits(clo)` |
| `BAL-MAX` | `limit − cost = bits(chi)`, `limit = cost_from_weight ? weight : max_sum` |
| `BAL-W` | `weight − 1 = bits(wlo)`, `max_weight − weight = bits(whi)` |

Integer safety. The policy (`StarkElectionParams::validate`) guarantees `max < 2^20`,
`min ≤ max`, `n·max^e < 2^62`, `min_sum, max_sum < 2^62` and `1 ≤ max_weight ≤ 2^32 − 1`, and
`p > 2^63`. Then:
- `BAL-RANGE` with `BAL-BITS` gives `v_j − min ∈ [0, 2^20)` and `max − v_j ∈ [0, 2^20)` as field
  elements; since both sides are below `2^21 ≪ p`, `v_j` is the integer in `[min, max]`.
- `v_j^3 < 2^60`, so `p2`, `p3` and `cost < n·max^e < 2^62` are the integers, without wrap.
- `BAL-W` gives `weight ∈ [1, 2^32]` and then `weight ≤ max_weight`.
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

The receiver (T_tmss) takes `lane_l` as the Shamir constant `a_{l,0}` and `weight` for R-CRED.

## §R-SHA

Table T_tmss (`tables/tmss.rs`), height 128: row `i−1` holds the stream permutation of warden
`i = 1..ν` (`ballot::shake_ref::shake_schedule`, wardens package v3), row ν the voter_id
permutation and row `ν+1` the handle permutation (§R-HANDLE); rows `≥ ν+2` are unused. Each used
row is one Keccak-f permutation of a fresh state that absorbs one padded SHAKE256 rate block (136
bytes). A stream row absorbs `H(i) || K_i || ctx`, `0x1F` in byte 68, zeros and `0x80` in byte
135, with `H(i) = 76 02 04 i` (format 0x02, stream kind 0x04) and `ctx = ballot_ctx(eid, t, nonce)`
(wardens BLAKE3 `h`, 32 bytes, `t` the public handle; computed by the verifier, never proved). Its
output is the first squeeze block of `X_i = SHAKE256(H(i) || K_i || ctx)`, which gives both `h_i`
(§R-COM) and the masks (§R-MASK). Row 0 also receives `ballot_out`; row ν sends `cred` (§R-CRED).

Main columns: `in[68]` (16-bit limbs of the input's rate lanes 0..16, limb `j` = bytes `2j, 2j+1`
LE), `out[100]` (limbs of all 25 output lanes), `weight`, `a[L][θ]`; no bit columns: the limbs are
16-bit because `KEC-AIR` decomposes T_keccak's input and output into bits and the bus forces
equality. Preprocessed: `hash_row` (rows `< ν+2`), `stream_row` (rows `< ν`), `vid_row` (row ν),
`hdl_row` (row `ν+1`), `wsel[ν]` (the row of warden `i`), `hdr1` (`0x04 + 256·i`), `tag0`
(`TAG_KECCAK + 64·p` with `p = 10 + r` on used row `r`: `p = 10 + (i−1)` for warden `i`, `10 + ν`
for voter_id, `11 + ν` for the handle), `ipow[θ]` (`i^k`), `ballot_row` (row 0); every selector is
0 on the rows it does not name. No constraint reads a preprocessed next row (F1).

Limb map of a stream row (one rule per limb, unit-tested against `shake_ref::rate_block`):
`in[0] = 0x0276`, `in[1] = hdr1`, `in[2..18] = K_i`, `in[18..34] = ctx` (word
`w = in[18+2w] + 2^16·in[19+2w]`), `in[34] = 0x001F`, `in[35..67] = 0`, `in[67] = 0x8000`.

| ID | Constraint |
|---|---|
| `TMSS-CARRY` | transition: `next.a = a`, `next.weight = weight` |
| `TMSS-BALLOT` | receive `(TAG_BALLOT, weight, a[0][0]..a[L−1][0])` on `ballot_out` with count `−ballot_row` |
| `KEC-RECV` | for `ℓ < 17` receive `(tag0 + 2ℓ, in[4ℓ..4ℓ+4])`; for `17 ≤ ℓ < 25` receive `(tag0 + 2ℓ, 0, 0, 0, 0)`; for `ℓ < 25` receive `(tag0 + 2ℓ + 1, out[4ℓ..4ℓ+4])`; all on `keccak` with count `−hash_row` |
| `TMSS-BLK` | `stream_row·(in[0] − 0x0276)`, `stream_row·(in[1] − hdr1)`, `stream_row·(in[18+2w] + 2^16·in[19+2w] − pv[104+w])` (`w < 8`), `stream_row·(in[j] − c_j)` for the other constant limbs of the map |

Soundness.
- `KEC-RECV` against `KEC-SEND` (unique tags, `tag0` preprocessed): the row's `in` and `out` are
  the input and output of T_keccak's permutation `p`, its capacity input is zero, and every one of
  the 50 tuples T_keccak sends for `p ≥ 10` is consumed. A row cannot take another warden's
  permutation, the voter_id or handle permutation, or a T_sponge slot.
- With `TMSS-BLK` every rate limb is the padded block of `H(i) || K_i || ctx`, `i` and the padding
  fixed by the verifier and ctx by the public values. `K_i` itself is a witness, bound only through
  `e` and `h_i`; both come from the one permutation of the row, so they are of the same `K_i`
  without a constraint across rows.
- `a[l][0]` is the lane T_ballot packed, and the θ coefficients are the same on every row, so
  `MASK-E` (§R-MASK) masks `s_{i,l} = f_l(i)` with `deg f_l < θ` for every warden: the shares are
  a Shamir sharing of the lanes by construction. No column holds a share; it exists only as
  `Σ_k a[l][k]·i^k` inside `MASK-E`, so shares shifted by `δ_i = g(i)` while `a` stays fail it.
- Domain separation (audit F8, as in the wardens README): every wardens SHAKE input is 68 bytes,
  the voter_id one 36 and the handle one 100 (§R-HANDLE), the ML-DSA ones 172 (`μ`), 832 (`c̃'`)
  and 48 (SampleInBall, §SPONGE), so no length is shared. Within wardens, `i` separates the
  inputs, and format 0x02 with kind 0x04 separates them from package v2's `76 01 02 i` (mask) and
  `76 01 03 i` (commitment) and from kinds 0x07 (handle) and 0x08 (voter_id).

## §R-MASK

Mask field `l` of warden `i` is `from_u128_reduced` of `X_i` bytes `32+16l..48+16l`, i.e. output
lanes `4+2l` (low) and `5+2l`, limbs `out[16+8l..24+8l]`. `L ≤ 6` keeps every field in the first
squeeze block, which the row's permutation outputs: the policy refuses `L > 6`
(`PolicyError::Lanes`) and so does `TmssAir::new`. With `pv_e(i, l) = pv[120 + (i−1)·L + l]`:

| ID | Constraint |
|---|---|
| `MASK-E` | `stream_row·(Σ_i wsel_i·pv_e(i,l) − Σ_k a[l][k]·ipow_k − Σ_{q<8} out[16+8l+q]·c_q) = 0`, `l < L`, `c_q = 2^{16q} mod p` |

`Σ_k a[l][k]·ipow_k = f_l(i)` is the share (§R-SHA). The eight 16-bit limbs summed with weights
`2^{16q}` reduced mod `p` give exactly `from_u128_reduced` of the u128, and `pv_e` is canonical
from the verifier, so `e_{i,l} = s_{i,l} + mask_{i,l}` in `F_p`, which the warden's `open_share`
inverts. The constraint has degree 3 (`stream_row·a·ipow`). No share is ever encoded as bytes, so
no canonicity check is needed.

## §R-COM

`h_i = X_i[0..32]`, output lanes 0..3. With `pv_h(i, w) = pv[120 + νL + 8(i−1) + w]`:

| ID | Constraint |
|---|---|
| `COM-H` | `stream_row·(out[2w] + 2^16·out[2w+1] − Σ_i wsel_i·pv_h(i,w)) = 0`, `w < 8` |

`out[2w] + 2^16·out[2w+1]` is output lanes 0..3 as LE u32 words. `h_i` binds `K_i` (and `i`,
ctx) only, not the shares. A warden that decapsulates `K' ≠ K_i` accepts only on a 256-bit
collision of truncated SHAKE256, and with `K_i` fixed, `s_i = e_i − mask_i` is the share
`MASK-E` proves. `e_i` itself is bound by the proof's public values and the package digest
(§Public values), not by `h_i`: an `e_i` altered after proving opens at the warden to a shifted
share, but the package no longer verifies against the proof. The STARK does not prove that `ct_i`
encapsulates `K_i`; the warden's recomputation of `h_i` does.

## §R-CRED

The CSP credential is an ML-DSA-65 signature over the raw tuple `eid || voter_id || weight (u64
LE)`; T_sponge absorbs it into `μ` (§SPONGE). `eid` is a T_sponge constant from the policy, which
`public_values` requires to equal the package's. Row ν of T_tmss, the voter_id row (§R-HANDLE),
sends the other two fields:

| ID | Constraint |
|---|---|
| `TMSS-CRED` | send `(TAG_CRED + w, out[2w] + 2^16·out[2w+1])` for `w < 8` and `(TAG_CRED + 8, weight)` on `cred` with count `vid_row` |

`out[0..16]` of row ν are the limbs of the private voter_id, the output of the voter_id
permutation, so the credential, the derivation from `sk_v` and the handle use one voter_id; the
public handle is never a credential field (`neg_tmss_cred_credential_for_the_handle`). `weight` on
row ν is, by `TMSS-CARRY`, the value `TMSS-BALLOT` receives on row 0 from T_ballot, which
range-checks it to `[1, max_weight]`, below `2^32`. T_sponge receives each word as
`blk_{2s} + 2^16·blk_{2s+1}` of Boolean bits (`SPG-CRED`) and fixes the weight's high word to 0, so
`μ` absorbs exactly the voter's id and the u64 LE bytes of the ballot's weight.

## §R-HANDLE

The voter's identity is hidden (spec "Hidden revotes", ballot proof v4). The enrolment secret
`sk_v` is 32 random bytes the voter generates and keeps; the CSP signs the credential for
`voter_id = SHAKE256(76 02 08 00 || sk_v)[0..32]` and never learns `sk_v`. Each package carries,
in its 32-byte identity field, the handle `t = SHAKE256(76 02 07 00 || eid || voter_id || rho)[0..32]`
with `rho` 32 fresh random bytes per submission (`ballot::handle`). `sk_v` and `rho` are private
and free; the statement proves knowledge of an `sk_v` whose voter_id holds the credential and
gives `t` with some `rho`. Rows ν and `ν+1` of T_tmss each hold one permutation of one padded
rate block, from the zero state, received on `keccak` like the stream rows (`KEC-RECV`).

Byte and limb map of row ν (36-byte message; limb `j` = bytes `2j, 2j+1` LE): bytes `0..4` =
`76 02 08 00` (`in[0] = 0x0276`, `in[1] = 0x0008`); bytes `4..36` = `sk_v` (`in[2..18]`, free);
byte 36 = `0x1F` (`in[18] = 0x001F`); `in[19..67] = 0`; `in[67] = 0x8000`. Output: voter_id =
bytes `0..32` of the squeeze, `out[0..16]`.

Byte and limb map of row `ν+1` (100-byte message): bytes `0..4` = `76 02 07 00` (`in[0] = 0x0276`,
`in[1] = 0x0007`); bytes `4..36` = eid (`in[2+q] = eid[2q] + 256·eid[2q+1]`, AIR constants from the
policy); bytes `36..68` = voter_id (`in[18..34]`); bytes `68..100` = `rho` (`in[34..50]`, free); byte
100 = `0x1F` (`in[50] = 0x001F`); `in[51..67] = 0`; `in[67] = 0x8000`. Output: `t = out[0..16]`.

| ID | Constraint |
|---|---|
| `VID-BLK` | `vid_row·(in[j] − c_j)` for every constant limb `j` of row ν's map |
| `HDL-BLK` | `hdl_row·(in[j] − c_j)` for every constant limb `j` of row `ν+1`'s map, eid limbs included |
| `HDL-VID` | transition: `vid_row·(next.in[18+q] − out[q]) = 0`, `q < 16` |
| `HDL-T` | `hdl_row·(out[q] − pv[40+2q] − 256·pv[41+2q]) = 0`, `q < 16` |

Soundness.
- `KEC-RECV` with `VID-BLK`: row ν's input is the padded block of `76 02 08 00 || s` for the 32
  bytes `s` of `in[2..18]` (16-bit limbs: T_keccak decomposes them into bits), from a zero
  capacity, so `out[0..16]` is `SHAKE256(76 02 08 00 || s)[0..32]`, the first squeeze block's
  lanes 0..3. `TMSS-CRED` sends these limbs, so the credential is for the voter_id of `s`.
- `HDL-VID`: `vid_row` is 1 on row ν only and `ν+1 < 128`, so the transition binds row `ν+1`'s
  `in[18..34]` to row ν's `out[0..16]`, limb by limb (16-bit on both sides).
- `KEC-RECV` with `HDL-BLK` and `HDL-VID`: row `ν+1`'s output is
  `SHAKE256(76 02 07 00 || eid || voter_id || r)[0..32]` for the policy's eid, the voter_id of `s`
  and the 32 bytes `r` of `in[34..50]`. `HDL-T` equates its limbs with the public handle bytes
  (`pv` bytes are below 256 and limbs below `2^16`, so the equation is exact), so `t` is that
  handle. A handle of another election, voter_id or `rho` gives another output
  (`neg_hdl_blk_eid_of_another_election`, `neg_hdl_vid_handle_of_another_voter_id`,
  `neg_hdl_t_handle_of_another_rho`).
- The CSP, which knows voter_id but not `sk_v`, cannot prove a ballot for an enrolled voter
  without a SHAKE256 preimage. The proof is zero-knowledge (§BLIND), so a verifier learns `t`
  but not voter_id; with `rho` fresh, the proofs and handles of two submissions of one voter do
  not link them without the opening `(voter_id, rho)`, which the hub checks against the census
  outside the STARK.
- Domain separation: lengths 36 and 100 occur nowhere else in the statement (§R-SHA), and the
  kinds 0x08 and 0x07 with a zero fourth byte separate both inputs from the wardens streams.

## §KECCAK

Table T_keccak (`tables/keccak.rs`), height `max(128, next_pow2(24·P))` for its `P` permutations
(`1 ≤ P ≤ 28 = 10 + 16 + 2`; 256 for P = 9, 10; 512 for 11..21; 1024 for 22..28). The statement
has `P = 10 + ν + 2`: permutations 0..9 are T_sponge's, `10 + (i−1)` warden `i`'s stream (§R-SHA),
`10 + ν` voter_id and `11 + ν` the handle (§R-HANDLE). That is 512 rows for `ν ≤ 9` (21 slots)
and 1024 for `ν` 10..16 (28 of 42 slots used at `ν = 16`).
Every height is at least 128, above the hiding budget `2·(queries + 2·openings)`. The table is the upstream
`p3-keccak-air` 0.8.0 `KeccakAir` under `SubAirBuilder` on its own columns, unmodified (24 rows per
permutation, round flags fixed from row 0, every state bit Boolean, `preimage` carried through the
24 rows and equal to the first round's input). Trace: `generate_trace_rows` over the `P`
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

## §SPONGE

Table T_sponge (`tables/sponge.rs`), height 256: the only table that knows SHAKE256. Row
`r = P·ℓ + p` holds lane `ℓ < 25` of permutation `p < P`; rows `≥ 25P` are unused (all
preprocessed zero). Main: `in[4]` (input limbs), `ob[64]` (output bits), `bb[64]` (block bits);
`out_t = Σ_{k<16} ob[16t+k]·2^k`, `blk_t = Σ_{k<16} bb[16t+k]·2^k`, `byte_u = Σ_{k<8} ob[8u+k]·2^k`.
Preprocessed (F1: transition selectors are stored on the row before): `used`, `fresh`,
`chain_next`, `copy_next`, `fix[4]`, `cblk[4]`, `dsel[2]`, `dtag[2]`, `wsel`, `wtag0`, `tag_in`,
`tag_out`, `sign_send`, `byte_send`, `btag0`.

| ID | Constraint |
|---|---|
| `SPG-BITS` | `ob`, `bb` Boolean |
| `SPG-FIX` | `fix_t·(blk_t − cblk_t) = 0` |
| `SPG-COPY` | `copy_next·(next.blk_t − out_t) = 0` |
| `SPG-FRESH` | `fresh·(in_t − blk_t) = 0` |
| `SPG-CHAIN` | `chain_next·(next.in_t − Σ_k (ob_{16t+k} + next.bb_{16t+k} − 2·ob_{16t+k}·next.bb_{16t+k})·2^k) = 0` |
| `SPG-KIN` | receive `(tag_in, in_0..3)` on `keccak` with count `−used` |
| `SPG-KOUT` | receive `(tag_out, out_0..3)` on `keccak` with count `−used` |
| `SPG-CRED` | receive `(dtag_s, blk_{2s} + 2^16·blk_{2s+1})` on `cred` with count `−dsel_s`, `s ∈ {0, 1}` |
| `SPG-W1` | receive `(wtag0 + t, blk_t)` on `w1` with count `−wsel`, `t < 4` |
| `SPG-SIGN` | send `(TAG_SIGN, out_0..3)` on `sib_sign` with count `sign_send` |
| `SPG-BYTES` | send `(btag0 + u, byte_u)` on `sib_byte` with count `byte_send`, `u < 8` |

Schedule (normative, built by `sponge::schedule`; `tag_in = TAG_KECCAK + 64p + 2ℓ`,
`tag_out = tag_in + 1` on every used row). Lanes `ℓ ≥ 17` (capacity) have block 0 (`fix`) in
every permutation. Padding is SHAKE's `0x1F` after the message and `0x80` in byte 135.
- `p = 0, 1` (`μ = SHAKE256(tr || 0x00 0x00 || tag(33) || 0x00 || eid || voter_id || weight u64 LE,
  64)`, 172 bytes: `eid` at 100, voter_id at 132, weight at 164, `0x1F` at 172, `0x80` at 271).
  `p = 0` (`fresh`): `ℓ 0..7` `cblk = tr`; `ℓ 8..11` and `ℓ 12` limbs 0, 1 constants (`00 00`, tag
  bytes, `0x00`); `ℓ 12` limbs 2, 3 to `ℓ 16` limbs 0, 1 `eid` (constants from the policy);
  `ℓ 16` limbs 2, 3 `cred` word 0 (`dsel_1`). `p = 1` (`chain`): `ℓ 0..2` `cred` words `2ℓ + 1`
  (`dsel_0`) and `2ℓ + 2` (`dsel_1`); `ℓ 3` `cred` word 7 (`dsel_0`) and word 8, the weight
  (`dsel_1`); `ℓ 4` limbs 0, 1 = 0 (the weight's high word), limb 2 = `0x001F`, limb 3 = 0;
  `ℓ 5..15` 0; `ℓ 16` limbs 0..2 = 0, limb 3 = `0x8000`.
- `p = 2` (`fresh`; first block of `SHAKE256(μ || w1Encode(w1))`, 832 bytes = 7 blocks):
  `ℓ 0..7` `copy` of perm 1's output (μ); `ℓ 8..16` w1 lanes `0..8` (`wtag0 = TAG_W1 + 4Λ`).
- `p = 3..7` (`chain`): `ℓ 0..16` w1 lane `Λ = 9 + 17(p − 3) + ℓ`.
- `p = 8` (`chain`): `ℓ 0, 1` w1 lanes 94, 95; `ℓ 2` limb 0 = `0x001F`; `ℓ 16` limb 3 = `0x8000`;
  other rate limbs 0.
- `p = 9` (`fresh`; SampleInBall): `ℓ 0..5` `copy` of perm 8's output (`c̃'` is never a
  witness); `ℓ 6` limb 0 = `0x001F`; `ℓ 16` limb 3 = `0x8000`. Row `ℓ = 0` sends the sign lane,
  rows `ℓ 1..16` send squeeze bytes `8ℓ..8ℓ+7` (`btag0 = TAG_SIBB + 8ℓ`).

`SpongeAir::new(tr, eid)`: the preprocessed trace holds the CSP key's `tr` and the election's
`eid`, so the setup is per election.

Soundness.
- Each used row has exactly one input rule (`fresh`, or `chain_next` on the row before) and each
  block limb exactly one source (`fix`, `copy_next` on the row before, `dsel`, `wsel`); a unit test
  checks both on the preprocessed columns, that `dsel` is set exactly on the nine `cred` word
  positions above, and that the schedule evaluated natively equals the ten permutation inputs
  `mldsa_ref` records.
- `SPG-KIN`/`SPG-KOUT` against `KEC-SEND` with unique tags: the sponge's `(in, out)` of every
  `(p, ℓ)` are the input and output of T_keccak's permutation `p`, so `out = Keccak-f(in)`.
- Fresh rows: `in = blk`, so the capacity starts at zero. Chain rows: `in = out_prev ⊕ blk` limb by
  limb, with `ob`, `bb` Boolean (the XOR is exact on bits), and capacity blocks fixed to 0.
- `SPG-CRED` receives the 9 words T_tmss sends (`TMSS-CRED`: the private voter_id of `sk_v` and
  the ballot's weight); a word is `< 2^32` on both sides, and `eid` is fixed, so the μ input
  carries the credential tuple of this election, voter and ballot weight byte for byte.
  `SPG-W1` receives the 384 limbs T_poly sends (`POLY-W1`, the w1Encode byte order, tags unique),
  so the absorbed message is `μ || w1Encode(w1)` byte for byte.
- With T_poly this is ML-DSA-65 verification of the credential message for the ballot's weight: a
  credential for another weight gives another μ and `c̃'`, hence another `c` than the one T_poly
  verifies (`neg_tmss_cred_other_weight_l0`).
- `SPG-SIGN` and `SPG-BYTES` send perm 9's squeeze block (sign lane, then bytes 8..135 with
  unique tags) to T_sib, which samples the private `c` from it (§SIB).
- Every constraint has degree ≤ 3 (`SPG-CHAIN` is 3); T_sponge opens all own columns on the next
  row, T_keccak `KeccakAir`'s list (F1).

## §SIB

Table T_sib (`tables/sib.rs`), height 256: `c = SampleInBall(c̃')` exactly as FIPS 204 Algorithm 29
(ml-dsa 0.1.2 `sampling.rs`) on the first SHAKE256 squeeze block of perm 9 (§SPONGE), whose input is
`c̃'` copied from perm 8's output, so `c̃'` is never a witness. Bytes 0..7 are the sign bits
(LE u64), bytes 8..135 the position candidates. Row `r < 128` holds the state before byte `8 + r`;
row 128 holds the final state; rows 128..255 emit it. Step `s < 49` places position `i = 207 + s`.

Main: `c[256]` (state), `hb[64]` (sign bits, carried), `st[50]` (one-hot step, `st[49]` = done),
`bb[8]` (byte bits), `db[8]` (comparison gap bits), `acc`, `as[49]`, `sel[256]`, `sgn`, `mv` (694
columns). Preprocessed (transition selectors on the local row, F1): `proc` (rows 0..127), `stc`
(rows 0..128), `first` (row 0), `done_chk` (row 128), `shift` (rows 128..254), `emit` (rows
128..255), `btag = TAG_SIBB + 8 + r` (rows 0..127), `mtag = TAG_C + 2(r − 128)` (rows 128..255).
With `b = Σ bb_k·2^k`, `i = Σ_{s<49} st_s·(207 + s) + 255·st_49`, `ae = Σ_{s<49} as_s`:

| ID | Constraint (all rows unless stated) |
|---|---|
| `SIB-BITS` | `hb`, `st`, `bb`, `acc`, `sel` Boolean |
| `SIB-INIT` | first row: `c[k] = 0` for every `k`, `st_0 = 1`, `st_s = 0` for `s ≥ 1` |
| `SIB-ONE` | `stc·(Σ_s st_s − 1) = 0` |
| `SIB-BYTE` | receive `(btag, b)` on `sib_byte` with count `−proc` |
| `SIB-CMP` | `db` Boolean; `proc·(i − b + 256·(1 − acc) − Σ db_k·2^k) = 0` |
| `SIB-AS` | `as_s = st_s·acc`, `s < 49` |
| `SIB-SEL` | `proc·(Σ_k sel_k − ae) = 0`; `proc·(Σ_k k·sel_k − b·ae) = 0` |
| `SIB-SGN` | `sgn = Σ_{s<49} st_s·hb_s` |
| `SIB-MV` | `mv = Σ_k sel_k·c[k]` |
| `SIB-UPD` | transition: `proc·(next.c[k] − c[k] − sel_k·(1 − 2·sgn − c[k]) − [k ≥ 207]·as_{k−207}·mv) = 0` |
| `SIB-STEP` | transition: `proc·(next.st_s − st_s + as_s − as_{s−1}) = 0`, `s ≤ 49` (`as_{−1} = as_49 = 0`) |
| `SIB-HB` | transition: `next.hb = hb` |
| `SIB-SIGN` | receive `(TAG_SIGN, Σ_{k<16} hb_{16t+k}·2^k for t < 4)` on `sib_sign` with count `−first` |
| `SIB-DONE` | `done_chk·(st_49 − 1) = 0` |
| `SIB-SHIFT` | transition: `shift·(next.c[k] − c[k+2]) = 0`, `k < 254` |
| `SIB-EMIT` | send `(mtag, c[0])` and `(mtag + 1, c[1])` on `c_coef` with count `emit` |

Every constraint has degree ≤ 3 (`SIB-SEL`, `SIB-UPD`); all own columns are opened on the next row
(F1). `SIB-CMP`'s gap bits belong to its group (F8), so its kill switch removes the whole range check.

Soundness.
- Steps: `SIB-INIT`, `SIB-AS` and `SIB-STEP` keep `st` one-hot on rows 0..128 and advance it by `acc`
  exactly when a position is placed (`SIB-ONE` restates this as defence in depth); `i` is the
  current step's position, and 255 once done.
- Comparison: `i ∈ [207, 255]` and `b ∈ [0, 255]` give `i − b ∈ [−48, 255]`. With `acc = 1` the gap
  `i − b` must be an 8-bit value, so `b ≤ i`; with `acc = 0` the gap `i − b + 256` must be one, so
  `b > i`. Hence `acc = [b ≤ i]` on every processing row: every rejected byte and the first
  acceptable byte of each step are forced (FIPS 204 Alg. 29). Once done, `i = 255` forces
  `acc = 1` and `as = 0`, so the remaining bytes change nothing.
- Placement: on an accepting step `ae = 1` and `SIB-SEL` makes `sel` one-hot at `j = b ≤ i`;
  otherwise `sel = 0`. `SIB-UPD` then sets `c[j] = 1 − 2·sgn` (sign bit 1 gives −1, ml-dsa
  `sampling.rs`) and adds `mv = c[j]` (the old value) at position `i`. This is `c[i] ← c[j]`,
  `c[j] ← ±1` because `c[i] = 0` before step `i`: every earlier write is at a position ≤ an
  earlier `i`, and nothing else changes `c` while `proc = 1`. For `j = i` it gives `c[i] = ±1`.
- Signs: `hb` is the received sign lane (16-bit limbs of the squeeze's lane 0, `SPG-SIGN`), carried
  unchanged, and step `s` uses bit `s` = bit `i + τ − 256` of FIPS 204.
- Bytes: `SIB-BYTE` against `SPG-BYTES` with unique tags `TAG_SIBB + 8 + r` binds row `r` to squeeze
  byte `8 + r` of perm 9; both sides decompose the byte into 8 Boolean bits.
- Exhaustion: `SIB-DONE` requires all 49 steps within the 128 candidate bytes of one block (spec
  R-MLDSA; an honest signature needs more with probability about 2^-140, and the prover returns
  `ProveError::Exhausted`). Exactly 49 positions are written, so `c` has weight 49.
- Emit: `SIB-SHIFT` moves the frozen state two positions per row, so row `128 + t` holds
  `c[2t]`, `c[2t+1]` in its first two columns, sent with tags `TAG_C + 2t`, `TAG_C + 2t + 1`.
  T_poly receives each `(TAG_C + m, c[m])` once (`POLY-C`), so T_poly verifies with this `c`.
- Credential binding at L0: T_sponge absorbs `eid || voter_id || weight` into `μ`, with `eid` fixed
  by the policy and voter_id and the ballot's private weight from T_tmss (§R-CRED), derives
  `c̃' = SHAKE256(μ || w1Encode(w1))` with `w1` from T_poly and squeezes perm 9 from `c̃'`, T_sib
  samples `c` from it, and T_poly proves `w1 = UseHint(h, A·z − c·t1·2^13)`. A credential for
  another weight or voter gives another `c` than the one T_poly verifies
  (`neg_tmss_cred_other_weight_l0`, `neg_tmss_cred_voter_id_other_credential_l0`, rejected on
  `cred` or `c_coef`); one for another election or under another CSP key absorbs an `eid` or `tr`
  other than T_sponge's constants (`neg_spg_fix_eid_other_election_l0`,
  `neg_spg_fix_other_csp_key_l0`).

## §R-MLDSA

Table T_poly (`tables/poly.rs`), height 256; row `r` holds coefficient `m = 255 − r` of every
polynomial. It proves `w1 = UseHint(h, A·z − c·t1·2^13)`, `‖z‖∞ ≤ 524091` and `Σh ≤ 55` for
`c` received on `c_coef` and `w1` sent on `w1`.

AIR constants, derived by the verifier from the trusted CSP key (`ballot::cspvk::CspVk`), never from
a proof: `w_k = ψ^(2k+1)` (`ψ = 7^((p−1)/512)`, the 256 roots of `X^256 + 1` in Goldilocks),
`Â[i][j][k] = A_ij(w_k)` with `A = INTT_q(ExpandA(ρ))` in COEFFICIENT form lifted to `[0, q)`
(ExpandA samples in the q-NTT domain), `T̂[i][k] = (t1_i·2^13)(w_k)` with coefficients in `[0, q)`.

Main columns: `zb[5][20]`, `zs[5][20]`, `z[5]`, `c`; per `i < 6`: `r1b[4]`, `mb[18]`, `sb[18]`,
`neg`, `zinv`, `pos`, `sinv`, `zq`, `r0`, `qb[31]`, `h`, `d`, `wb[4]`, `W`, `u`; then `H`, `hs[6]`,
`D[6][256]` (2259 columns). Preprocessed: `mtag = TAG_C + m`, `gstart_next` and `lend` (both 1 on
`r ≡ 3 mod 4`: the next row starts a limb, this row ends one), `lidx = m / 4`. With
`bits(x) = Σ_k x_k·2^k`: `Zv_j = bits(zb_j)`, `mag = bits(mb)`, `s = bits(sb)`, `r1 = bits(r1b)`,
`Qv = bits(qb) − 2^30`, `w1 = bits(wb)`; `γ2 = 261888`, `q = 8380417`.

| ID | Constraint (all rows unless stated) |
|---|---|
| `POLY-BITS` | `r1b`, `wb`, `neg`, `h`, `pos` Boolean |
| `POLY-ZR` | `zb`, `zs` Boolean; `z_j = Zv_j − 524091`; `1048182 − Zv_j = bits(zs_j)` |
| `POLY-C` | receive `(mtag, c)` on `c_coef` with count `−1`; `c·(c−1)·(c+1) = 0` |
| `POLY-DEC` | `mb`, `sb` Boolean; `mag + s = γ2`; `mag − mag²·zinv = 0`; `neg − neg·mag·zinv = 0`; `pos + neg − mag·zinv = 0`; `zq + s·sinv − 1 = 0`; `s·zq = 0`; `neg·zq·r1 = 0`; `r0 = mag − 2·neg·mag` |
| `POLY-QR` | `qb` Boolean; `u = r1·2γ2 + r0 + q·Qv` |
| `POLY-HINT` | `d = h·(2·pos − 1)`; `(w1−r1−d)·(w1−r1−d−16)·(w1−r1−d+16) = 0` |
| `POLY-HSUM` | `hs` Boolean; first row `H = Σ_i h_i`; transition `next.H = H + Σ_i next.h_i`; last row `55 − H = bits(hs)` |
| `POLY-W1` | first row `W_i = w1_i`; transition `next.W_i = (1 − gstart_next)·16·W_i + next.w1_i`; send `(TAG_W1 + 64·i + lidx, W_i)` on `w1` with count `lend` |
| `POLY-ACC` | for each `(i, k)`, `E_ik = Σ_j Â[i][j][k]·z_j − T̂[i][k]·c − u_i`: first row `D_ik = 0`; transition `next.D_ik = w_k·D_ik + E_ik`; last row `w_k·D_ik + E_ik = 0` |

Each range check (bits and its equation) is one group with one kill switch (F8); the mandatory kill
tests are `POLY-ZR`, `POLY-QR`, `POLY-DEC` and `POLY-HSUM`. Every constraint has degree ≤ 3; only
`H`, `W`, `D`, `h` and `wb` are read on the next row (all own columns are opened, F1).

Soundness.
- `POLY-ZR`: `Zv_j` and `1048182 − Zv_j` are both in `[0, 2^20)`, so `Zv_j ∈ [0, 1048182]` and
  `z_j ∈ [−524091, 524091] = [−(γ1−β−1), γ1−β−1]`, the bound `sigDecode` enforces natively.
- `POLY-DEC` (F10): `mag, s ∈ [0, 2^18)` with `mag + s = γ2 < 2^18` give `mag ∈ [0, γ2]`. If
  `mag ≠ 0` then `mag·zinv = 1`; `neg = 1` forces `mag·zinv = 1`, so there is no negative zero; then
  `pos = [r0 > 0]`. `zq = [s = 0] = [mag = γ2]`, and `neg·zq·r1 = 0` allows `r0 = −γ2` only with
  `r1 = 0`. The reduced value `V = r1·2γ2 + r0` then ranges over `[−γ2, 31γ2]` with one
  representation per residue mod `q` (`q = 32γ2 + 1`); this is FIPS 204 Decompose (Algorithm 36)
  including its `q − 1` corner, as `ballot::mldsa_ref::decompose` checks over all `q` residues.
- `POLY-HINT` is UseHint (Algorithm 40) with `m = 16`: `h = 0` forces `w1 = r1`; `h = 1` forces
  `w1 = r1 + 1` or `r1 − 1` (by `pos`), and the roots `±16` are the wraps `15 → 0`, `0 → 15`;
  `w1, r1 ∈ [0, 15]` leave exactly one root.
- `POLY-HSUM`: `h` is Boolean, so `H ≤ 1536` is the integer count, and `55 − H ∈ [0, 64)` gives
  `H ≤ 55 = ω`.
- `POLY-QR`: `Q ∈ [−2^30, 2^30)` (stored as `Q + 2^30` in 31 bits, plan finding 4; honest
  `|Q| ≤ 670 836 450`). Without it the reduction is vacuous.
- `POLY-ACC` (F10): `D_ik` on the last row is `Σ_r w_k^(255−r)·E_ik(r)`, so the last-row constraint
  is `P_i(w_k) = 0` for `P_i = Σ_j A_ij·z_j − c·t1_i·2^13 − u_i` reduced mod `X^256 + 1` (row `r`
  carries `X^m`, `m = 255 − r`; the first-row boundary leaves no free start value and the
  last-row one keeps `m = 0`). `X^256 + 1` splits into the 256 distinct factors `X − w_k`, so
  `P_i ≡ 0 mod p` coefficient-wise. Integer bound: `|(A·z)_m| ≤ 5·256·(q−1)·524091 < 2^53`,
  `|(c·t1·2^13)_m| ≤ 256·(q−1)` without assuming the weight of `c`, `|u| ≤ 31γ2 + q·2^30 < 2^54`,
  so `|P_i[m]| < 2^55 < p/2` and `P_i = 0` over `Z`: `u_i = Y_i` exactly, hence `V ≡ Y_i mod q` and
  `(r1, r0) = Decompose(Y_i mod q)` by uniqueness.
- `POLY-W1`: the limb sent for group `g` is `Σ_{u<4} w1[4g+u]·16^u` (rows `m = 4g+3 .. 4g`),
  bytes `2g, 2g+1` of `w1Encode` little-endian; tags `TAG_W1 + 64·i + g` are unique.
- `POLY-C`: `c` is ternary and is the one T_sib emits on `c_coef` (§SIB).

Consult resolution: root-evaluation accumulators (Fable §1.6, spec) instead of a 512-point
Goldilocks NTT (plonky3-research §4): the identity lives in `Z[X]/(X^256 + 1)`, so 256 evaluations
at its roots are exact given the bound, need no butterflies or transformed witness, and every
accumulator constraint has degree 2 with constant coefficients. Decompose as F10's `(r1, r0)`
representation (equal to GPT's `t = ⌊(r + γ2 − 1)/α⌋` form, division-free). Accumulator boundaries
per F10, not Fable's "D = 0 on the last row" (which drops `m = 0`). `A` in coefficient form (GPT,
audit). `d` as a column to keep UseHint at degree 3. `Q` offset `2^30` in 31 bits (both consults).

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
| `cred` | 2 | `(0x100+w, word_w)`, `w < 8` voter_id words, `w = 8` weight | Tmss `+vid_row` ×9 → Sponge `−dsel_s` |
| `keccak` | 5 | `(0x1000+64p+2ℓ+io, limb0..3)` | Keccak `+kexp` ×50 → Sponge `−used` (`p < 10`), Tmss `−hash_row` (`p ≥ 10`) |
| `w1` | 2 | `(0x200+64i+g, limb16)` | Poly `+lend` → Sponge `−wsel` |
| `sib_sign` | 5 | `(0x400, limb0..3)` | Sponge `+sign_send` → Sib `−first` |
| `sib_byte` | 2 | `(0x500+idx, byte)` | Sponge `+byte_send` → Sib `−proc` |
| `c_coef` | 2 | `(0x600+m, c[m])` | Sib `+emit` → Poly `−1` |
