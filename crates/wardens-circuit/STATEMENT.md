# Statement of the per-ballot STARK

## §Conventions

TODO

## §Levels

TODO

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

TODO

## §SPONGE

TODO

## §SIB

TODO

## §R-MLDSA

TODO

## §BLIND

Every table, with no exception, appends four main columns `rho_s0, rho_s1, rho_r0, rho_r1` and
two preprocessed columns `b_send` (1 on row 0) and `b_recv` (1 on row 1) after its own columns
(`tables::Table`). Ring order is instance order: table `i` receives the pair table `i−1 mod m`
sends. The prover draws each pair uniformly in `[0, p)^2` from OS entropy, separately from the
proving salts. Each published LogUp terminal is then uniform among vectors that sum to zero.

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
