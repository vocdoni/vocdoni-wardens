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
- `pv[i]` is public value `i` of the T_tmss instance (`ballot::public`); no other instance has any.
- A transition constraint holds on every row but the last. A selector that gates a transition is stored
  on the local row and named `*_next`; no constraint reads a preprocessed next row.
- On a bus, a send has count `+c` and a receive `−c`; every count is a preprocessed 0/1 selector or the
  constant 1. A bus balances when the sent and received tuples are equal as multisets.
- Each row of an `ID` table is one constraint group with a kill switch (`circuit::groups`), which only
  unit tests can turn off.

## §Levels

The policy fixes the level (F8). Instance order is ring order: table `i` receives the blind pair
of table `i−1 mod m`.

| Level | Instances in order | Public beyond §Public values |
|---|---|---|
| L2 | Ballot, Tmss (no digest rows, weight public value), Blake3, Poly, PubC, PubW1 | `c_tilde`, `w1`, `weight` |
| L1 | Ballot, Tmss, Blake3, Keccak (8 perms), Sponge (perms 0..7), Poly, PubC, PubCt | `c_tilde` |
| L0 | Ballot, Tmss, Blake3, Keccak (9 perms), Sponge (perms 0..8), Sib, Poly | — |

Proof bytes (F8 deviation record). L0: `0x01 || postcard(BatchProof)`. L1/L2:
`0x01 || u32 LE len || postcard(BatchProof) || extras`, with extras L1 = `c_tilde` (48 B) and
L2 = `c_tilde (48) || w1Encode(w1) (768) || weight u64 LE (8)`. The size cap applies before
decoding; the extras length is fixed by the level and anything else is rejected.

L1/L2 carry per-ballot public data in the PREPROCESSED columns of the `Pub*` tables, so their
setup is per ballot (with the public config); at L0 it is per election and cached. The
verifier never reads a preprocessed commitment from a proof. L2 verification, in order:
1. decode the proof and the extras (every `w1` coefficient is a nibble, so `< 16` by decoding);
2. natively: `digest = credential_digest(eid, voter_id, weight)` from the package and the public
   weight, `μ = SHAKE256(tr || 0x00 || 0x00 || M, 64)` with `tr` of the trusted CSP key and `M`
   the 66-byte credential message, then `c_tilde = SHAKE256(μ || w1Encode(w1), 48)`, else reject;
3. `c = SampleInBall(c_tilde)` on the first squeeze block (more is rejected), PubC from `c`,
   PubW1 from `w1`, the statement and its setup;
4. public values with `weight` last (`TMSS-WPV` binds it to T_ballot's weight); `stark::verify`.

At L2 only step 2 ties the signature to `voter_id` and to the public weight; the STARK proves the
lattice relation for that `c` and `w1` and that the ballot's weight is the public one.

L0 verification, in order: decode the proof (unframed, no extras); the statement and its setup
are the election's, built once from the policy and the trusted CSP key (`tr` for T_sponge, `Â`, `T̂`
for T_poly); public values without a weight; `stark::verify`. Nothing of the credential is public
and nothing is checked natively: the full chain digest → `μ` → `c̃'` → `c` → `w1` is in the STARK
(§R-DIG, §SPONGE, §SIB, §R-MLDSA). The prover maps a credential whose SampleInBall exhausts one
squeeze block to `ProveError::Exhausted`.

L1 verification, in order: decode the proof and `c_tilde`; `c = SampleInBall(c_tilde)` on the first
squeeze block (more is rejected); PubC from `c`, PubCt from `c_tilde`, T_sponge's constants from
`tr` of the trusted CSP key; the statement and its setup; public values without a weight;
`stark::verify`. Nothing is checked natively: T_tmss digests `eid || voter_id || weight` with the
ballot's private weight (§R-DIG), T_sponge derives `μ` from it and `c̃' = SHAKE256(μ || w1Encode(w1))`
with `w1` from T_poly (§SPONGE), and `SPG-CT` binds `c̃'` to the public `c_tilde`.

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

The receiver (T_tmss) takes `lane_l` as the Shamir constant `a_{l,0}` and `weight` for R-DIG.

## §R-SHA

Table T_tmss (`tables/tmss.rs`), height 128: one row per compression of
`ballot::blake3_ref::schedule`, in its order. Per warden `i = 1..ν`: `MB0`, `MO0` (`MO1` if
`L > 4`), `CB0..CB2` (`CB3` if `L = 8`); then `DB0`, `DB1` at L0/L1 (`digest_rows`). At most
`16·7 + 2 = 114` rows; the rest are padding. Row 0 also receives `ballot_out`.

Main columns: `cv[8]`, `blk[16]`, `out[16]` (32-bit word values), `weight`, `a[L][θ]`, `kb[256]`
(bits of `K_i`, bit `u` of byte `q` at `8q+u`), `sb[L][64]` (bits of `s_{i,l}`), `cinv[L]`.
Preprocessed: `hash_row`, kind one-hot `{MB0, MO0, MO1, CB0..CB3, DB0, DB1}`, `com_last`,
`wsel[ν]` (1 on the rows of warden `i`), `index` (`i`), `ipow[θ]` (`i^k`), `ctr_lo`, `ctr_hi`,
`len`, `flags`, `cv_key`, `cv_const`, `cvc[8]`, `chain_next`, `same_cv_next`,
`same_warden_next`, `ballot_row` (row 0), `dig_send` (`DB1`). Transition selectors are stored on
the local row (`*_next`); no constraint reads a preprocessed next row (F1).
`S_l = Σ_k sb[l][k]·2^k` (in the field).

| ID | Constraint |
|---|---|
| `TMSS-CARRY` | transition: `next.a = a`, `next.weight = weight`; `same_warden_next·(next.x − x) = 0` for `x ∈ kb ∪ sb` |
| `TMSS-BITS` | every `kb`, `sb` Boolean (every row) |
| `TMSS-BALLOT` | receive `(TAG_BALLOT, weight, a[0][0]..a[L−1][0])` on `ballot_out` with count `−ballot_row` |
| `SHA-EVAL` | `MB0·(S_l − Σ_k a[l][k]·ipow_k) = 0` for every lane |

`a[l][0]` is the lane T_ballot packed, and the θ coefficients are the same on every row, so
`s_{i,l} = f_l(i)` with `deg f_l < θ` for every warden: the shares are a Shamir sharing of the
lanes by construction. Shares shifted by `δ_i = g(i)` while `a` stays fail `SHA-EVAL`.

## §R-MASK

Mask of warden `i`: BLAKE3 keyed by `K_i` over the 120-byte message
`"vocdoni-wardens v1 mask" (23) || eid || voter_id || nonce || i`; lane `l` is bytes
`16·(l mod 4)..+16` of XOF output block `l div 4`, read as a u128 LE and reduced mod `p`. With
`pv_e(i, l) = pv[104 + (i−1)·L + l]` (lanes `l = 0..L−1`):

| ID | Constraint |
|---|---|
| `MASK-E` | on `MO_t` rows, lane `l = 4t+q < L`: `MO_t·(Σ_i wsel_i·pv_e(i,l) − S_l − Σ_{r<4} out[4q+r]·2^{32r}) = 0` |

The 128 output bits summed with weights `2^k` are exactly `from_u128_reduced`; `out` words are
32-bit through the `blake3` bus. Constants `2^{32r}` are taken mod `p`.

## §R-COM

Commitment of warden `i`: BLAKE3 derive-key with context `"vocdoni-wardens v1 share-commit"`
over `eid || voter_id || nonce || i || s_{i,1}..s_{i,L} (u64 LE) || K_i` (`129 + 8L` bytes);
`s_{i,l}` and `K_i` start at the unaligned offsets 97 and `97 + 8L`. With
`pv_h(i, w) = pv[104 + νL + 8(i−1) + w]`:

| ID | Constraint |
|---|---|
| `COM-CANON` | per lane, `hi = Σ_{k≥32} sb·2^{k−32}`, `lo = Σ_{k<32} sb·2^k`, `d = hi − (2^32−1)`, `z = 1 − d·cinv`: `d·z = 0`, `z·lo = 0` |
| `COM-H` | `com_last·(out_w − Σ_i wsel_i·pv_h(i,w)) = 0`, `w < 8` |

`COM-CANON` is degree 3, so it is ungated and holds on every row; the trace generator writes
`cinv = (−(2^32−1))^{−1}` on rows with `sb = 0` (F11). It holds iff `hi < 2^32−1` or `lo = 0`,
i.e. the 64-bit integer is `< p`: the bytes hashed are `Fp::to_le_bytes` of the canonical
`s_{i,l}`, which the warden's `open_share` recomputes. The STARK does not prove that `ct_i`
encapsulates `K_i`; the warden's recomputation of `h_i` does.

## §R-DIG

Credential digest (rows `DB0`, `DB1`, L0/L1 only): BLAKE3 derive-key with context
`"vocdoni-wardens v1 csp-credential"` over `eid || voter_id || weight (u64 LE)` (72 bytes). At L2
there are no digest rows and the weight is the last public value.

| ID | Constraint |
|---|---|
| `DIG-SEND` | send `(TAG_DIGEST + w, out_w)` on `digest` with count `dig_send` (`DB1`), `w < 8` |
| `TMSS-WPV` | L2 only: `ballot_row·(weight − pv[104 + νL + 8ν]) = 0` |

`DB1` word 0 is `weight` and word 1 is 0 (`B3-MSG`), so the digested weight is the integer
`< 2^32` that T_ballot range-checks and `TMSS-CARRY` carries from row 0.

## §BLAKE3

Table T_blake3 (`tables/blake3.rs`), height 128: the upstream `p3-blake3-air` 0.8.0 `Blake3Air`
under `SubAirBuilder` on its own columns, unmodified (one compression per row, all 16 output
words, every input bit Boolean). Preprocessed `used` is 1 on the first `hash_rows` rows (the
T_tmss schedule length); padding rows are valid zero compressions that send nothing.

| ID | Constraint |
|---|---|
| `B3-AIR` | the upstream `Blake3Air` constraints on every row |
| `B3-SEND` | send `(cv[8], block[16], ctr_lo, ctr_hi, len, flags, out[16])` on `blake3`, each word `Σ b_i·2^i`, with count `used` |

Schedule (F11, normative; all preprocessed in T_tmss, so no mode is prover-chosen). Flags:
CHUNK_START 1, CHUNK_END 2, ROOT 8, KEYED_HASH 16, DERIVE_KEY_MATERIAL 64. Every message is one
chunk, chunk counter 0, unused bytes zero.

| Row | cv rule | counter | len | flags | message bytes |
|---|---|---|---|---|---|
| `MB0` | `cv_key`: `cv = K_i` words | 0 | 64 | 17 | mask 0..63 |
| `MO_t` | `MO0`: `chain_next` from `MB0`; `MO1`: `same_cv_next` from `MO0` | `t` | 56 | 26 | mask 64..119 |
| `CB0` | `cv_const`: share-commit context key | 0 | 64 | 65 | commitment 0..63 |
| `CB_b`, `b ≥ 1` | `chain_next` from `CB_{b−1}` | 0 | 64, last `129 + 8L − 64(n−1)` | 64 (`+10` if last) | commitment `64b..` |
| `DB0` | `cv_const`: credential context key | 0 | 64 | 65 | digest 0..63 |
| `DB1` | `chain_next` from `DB0` | 0 | 8 | 74 | digest 64..71 |

Context keys are BLAKE3 of the context string with DERIVE_KEY_CONTEXT (flags 43), computed
natively by prover and verifier (`blake3_ref::context_key`). `TmssAir::new` refuses a schedule
in which a hash row has other than exactly one cv rule. T_tmss constraints:

| ID | Constraint |
|---|---|
| `B3-RECV` | receive `(cv, blk, ctr_lo, ctr_hi, len, flags, out)` on `blake3` with count `−hash_row`; `ctr`, `len`, `flags` are preprocessed |
| `B3-CV` | `cv_key·(cv_w − Σ_b kb[32w+b]·2^b)`, `cv_const·(cv_w − cvc_w)`, `chain_next·(next.cv_w − out_w)`, `same_cv_next·(next.cv_w − cv_w)` |
| `B3-MSG` | per kind and word: `kind·(blk_w − Σ_t byte(4w+t)·256^t) = 0` |

`byte(p)` is a constant (label or 0), a public byte (`pv[8..104]`), `index`, a `K_i` byte
`Σ_u kb[8q+u]·2^u` or an `s_{i,l}` byte `Σ_u sb[l][8q+u]·2^u`, following the layouts of §R-MASK,
§R-COM and §R-DIG; `DB1` word 0 is `weight`, word 1 is 0. Bytes built from Boolean bits are in
`[0, 255]`, so one set of bits gives both the aligned key words of `MB0` and the shifted bytes
of the commitment.

## §KECCAK

Table T_keccak (`tables/keccak.rs`), height 256: the upstream `p3-keccak-air` 0.8.0 `KeccakAir`
under `SubAirBuilder` on its own columns, unmodified (24 rows per permutation, round flags fixed
from row 0, every state bit Boolean, `preimage` carried through the 24 rows and equal to the first
round's input). Trace: `generate_trace_rows` over the `P` permutation inputs (P = 8 at L1, 9 at L0),
padded with all-zero permutations to 10 (240 rows, rounded to 256). The upstream `export` column
is not used (always 0). Preprocessed: `kperm = ⌊r/24⌋`, `kexp` (1 on row `24p + 23` for `p < P`).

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
`tag_out`, `sign_send`, `byte_send`, `btag0`, `ct_send`, `ctag`.

| ID | Constraint |
|---|---|
| `SPG-BITS` | `ob`, `bb` Boolean |
| `SPG-FIX` | `fix_t·(blk_t − cblk_t) = 0` |
| `SPG-COPY` | `copy_next·(next.blk_t − out_t) = 0` |
| `SPG-FRESH` | `fresh·(in_t − blk_t) = 0` |
| `SPG-CHAIN` | `chain_next·(next.in_t − Σ_k (ob_{16t+k} + next.bb_{16t+k} − 2·ob_{16t+k}·next.bb_{16t+k})·2^k) = 0` |
| `SPG-KIN` | receive `(tag_in, in_0..3)` on `keccak` with count `−used` |
| `SPG-KOUT` | receive `(tag_out, out_0..3)` on `keccak` with count `−used` |
| `SPG-DIG` | receive `(dtag_s, blk_{2s} + 2^16·blk_{2s+1})` on `digest` with count `−dsel_s`, `s ∈ {0, 1}` |
| `SPG-W1` | receive `(wtag0 + t, blk_t)` on `w1` with count `−wsel`, `t < 4` |
| `SPG-CT` | L1: send `(ctag, out_0..3)` on `ctilde` with count `ct_send` |
| `SPG-SIGN` | L0: send `(TAG_SIGN, out_0..3)` on `sib_sign` with count `sign_send` |
| `SPG-BYTES` | L0: send `(btag0 + u, byte_u)` on `sib_byte` with count `byte_send`, `u < 8` |
| `PUB-CT` | PubCt (height 128, main = ring only): receive preprocessed `(TAG_CT + ℓ, c̃ limbs of lane ℓ)` on `ctilde` with count `−used` (rows `ℓ < 6`) |

Schedule (normative, built by `sponge::schedule`; `tag_in = TAG_KECCAK + 64p + 2ℓ`,
`tag_out = tag_in + 1` on every used row). Lanes `ℓ ≥ 17` (capacity) have block 0 (`fix`) in
every permutation. Padding is SHAKE's `0x1F` after the message and `0x80` in byte 135.
- `p = 0` (`fresh`; `μ = SHAKE256(tr || 0x00 0x00 || tag(33) || 0x00 || digest(32), 64)`, 132 bytes):
  `ℓ 0..7` `cblk = tr`; `ℓ 8..11` constants (`00 00`, tag bytes 0..29); `ℓ 12` limbs 0, 1 constants
  (tag bytes 30..32, `0x00`), limbs 2, 3 digest word 0 (`dsel_1`); `ℓ 13..15` digest words
  `2ℓ − 25` (`dsel_0`) and `2ℓ − 24` (`dsel_1`); `ℓ 16` limbs 0, 1 digest word 7 (`dsel_0`),
  limb 2 = `0x001F`, limb 3 = `0x8000`.
- `p = 1` (`fresh`; first block of `SHAKE256(μ || w1Encode(w1))`, 832 bytes = 7 blocks):
  `ℓ 0..7` `copy` of perm 0's output (μ); `ℓ 8..16` w1 lanes `0..8` (`wtag0 = TAG_W1 + 4Λ`).
- `p = 2..6` (`chain`): `ℓ 0..16` w1 lane `Λ = 9 + 17(p − 2) + ℓ`.
- `p = 7` (`chain`): `ℓ 0, 1` w1 lanes 94, 95; `ℓ 2` limb 0 = `0x001F`; `ℓ 16` limb 3 = `0x8000`;
  other rate limbs 0. L1: rows `ℓ < 6` send `c̃' = out` lanes 0..5 on `ctilde` (`ctag = TAG_CT + ℓ`).
- `p = 8` (L0, `fresh`; SampleInBall): `ℓ 0..5` `copy` of perm 7's output (`c̃'` is never a
  witness); `ℓ 6` limb 0 = `0x001F`; `ℓ 16` limb 3 = `0x8000`. Row `ℓ = 0` sends the sign lane,
  rows `ℓ 1..16` send squeeze bytes `8ℓ..8ℓ+7` (`btag0 = TAG_SIBB + 8ℓ`).

Soundness.
- Each used row has exactly one input rule (`fresh`, or `chain_next` on the row before) and each
  block limb exactly one source (`fix`, `copy_next` on the row before, `dsel`, `wsel`); a unit test
  checks both on the preprocessed columns, and that the schedule evaluated natively equals the nine
  permutation inputs `mldsa_ref` records.
- `SPG-KIN`/`SPG-KOUT` against `KEC-SEND` with unique tags: the sponge's `(in, out)` of every
  `(p, ℓ)` are the input and output of T_keccak's permutation `p`, so `out = Keccak-f(in)`.
- Fresh rows: `in = blk`, so the capacity starts at zero. Chain rows: `in = out_prev ⊕ blk` limb by
  limb, with `ob`, `bb` Boolean (the XOR is exact on bits), and capacity blocks fixed to 0.
- `SPG-DIG` receives the 8 words T_tmss sends (`DIG-SEND`, the BLAKE3 credential digest of
  `eid || voter_id || weight` with the ballot's weight); a word is `< 2^32` on both sides.
  `SPG-W1` receives the 384 limbs T_poly sends (`POLY-W1`, the w1Encode byte order, tags unique),
  so the absorbed message is `μ || w1Encode(w1)` byte for byte.
- `SPG-CT` + `PUB-CT`: `c̃'` equals the public `c_tilde`, from which the verifier builds PubC's `c`.
  Together with T_poly this is ML-DSA-65 verification of the credential message for the ballot's
  weight: a credential for another weight gives another digest, μ and `c̃'` (`neg_dig_send_other_weight_l1`).
- L0: `SPG-SIGN` and `SPG-BYTES` send perm 8's squeeze block (sign lane, then bytes 8..135 with
  unique tags) to T_sib, which samples the private `c` from it (§SIB); no `ctilde` bus.
- Every constraint has degree ≤ 3 (`SPG-CHAIN` is 3); T_sponge opens all own columns on the next
  row, T_keccak `KeccakAir`'s list (F1).

## §SIB

Table T_sib (`tables/sib.rs`), height 256: `c = SampleInBall(c̃')` exactly as FIPS 204 Algorithm 29
(ml-dsa 0.1.2 `sampling.rs`) on the first SHAKE256 squeeze block of perm 8 (§SPONGE), whose input is
`c̃'` copied from perm 7's output, so `c̃'` is never a witness. Bytes 0..7 are the sign bits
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
  byte `8 + r` of perm 8; both sides decompose the byte into 8 Boolean bits.
- Exhaustion: `SIB-DONE` requires all 49 steps within the 128 candidate bytes of one block (spec
  R-MLDSA; an honest signature needs more with probability about 2^-140, and the prover returns
  `ProveError::Exhausted`). Exactly 49 positions are written, so `c` has weight 49.
- Emit: `SIB-SHIFT` moves the frozen state two positions per row, so row `128 + t` holds
  `c[2t]`, `c[2t+1]` in its first two columns, sent with tags `TAG_C + 2t`, `TAG_C + 2t + 1`.
  T_poly receives each `(TAG_C + m, c[m])` once (`POLY-C`), so T_poly verifies with this `c`.
- Credential binding at L0: T_tmss digests `eid || voter_id || weight` with the ballot's private
  weight (§R-DIG), T_sponge derives `μ` and `c̃' = SHAKE256(μ || w1Encode(w1))` with `w1` from
  T_poly and squeezes perm 8 from `c̃'`, T_sib samples `c` from it, and T_poly proves
  `w1 = UseHint(h, A·z − c·t1·2^13)`. A credential for another weight gives another `c` than the
  one T_poly verifies (`neg_dig_send_other_weight_l0`, rejected on `c_coef`).

## §R-MLDSA

Table T_poly (`tables/poly.rs`), height 256; row `r` holds coefficient `m = 255 − r` of every
polynomial. It proves `w1 = UseHint(h, A·z − c·t1·2^13)`, `‖z‖∞ ≤ 524091` and `Σh ≤ 55` for
`c` received on `c_coef` and `w1` sent on `w1`. T_poly is the same table at L2, L1 and L0.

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
| `PUB-C` | PubC (height 256, main = ring only): send preprocessed `(TAG_C + m, c[m])` on `c_coef` with count `+1` on row `m` |
| `PUB-W1` | PubW1 (height 512, main = ring only): receive preprocessed `(TAG_W1 + 64·i + g, limb_{i,g})` on `w1` with count `−used` (rows `< 384`) |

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
- `POLY-C`, `PUB-C`: `c` is ternary; at L1/L2 it is SampleInBall of the public `c_tilde`, computed
  by the verifier (§Levels), so the receive with constant count binds every coefficient.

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
| `blake3` | 44 | `(cv[8], block[16], ctr_lo, ctr_hi, len, flags, out[16])` | Blake3 `+used` → Tmss `−hash_row` |
| `digest` | 2 | `(0x100+w, word_w)` | Tmss `+dig_send` → Sponge `−dsel_s` |
| `keccak` | 5 | `(0x1000+64p+2ℓ+io, limb0..3)` | Keccak `+kexp` → Sponge `−used` |
| `w1` | 2 | `(0x200+64i+g, limb16)` | Poly `+lend` → Sponge `−wsel` (L0/L1) or PubW1 `−used` (L2) |
| `sib_sign` | 5 | `(0x400, limb0..3)` | Sponge `+sign_send` → Sib `−first` |
| `sib_byte` | 2 | `(0x500+idx, byte)` | Sponge `+byte_send` → Sib `−proc` |
| `c_coef` | 2 | `(0x600+m, c[m])` | Sib `+emit` (L0) or PubC `+1` (L1/L2) → Poly `−1` |
| `ctilde` | 5 | `(0x700+ℓ, limb0..3)` | Sponge `+ct_send` (L1) → PubCt `−used` |
