# Statement of the per-ballot STARK

## §Conventions

- Field: Goldilocks, `p = 2^64 − 2^32 + 1`; challenges are in its quadratic extension. Every equation is
  over `F_p`. Where a section argues about integers, it names the range checks that make the field
  equation exact.
- Columns are main (witness, committed by the prover), preprocessed (public, committed by prover and
  verifier from the policy with the public config) or periodic (public, evaluated by both sides from
  the election's matrix, never committed). AIR constants come from the policy.
- `bits(x[0..m]) = Σ_k x_k·2^k`. A bit column is Boolean only where a group says so.
- A word is the little-endian u32 of 4 consecutive bytes.
- The lattice profile is `wardens_crypto::lattice` (`PROFILE_ID = 0x01`): ring `R = F_p[X]/(X^256 + 1)`,
  `d = 256`, `n = 5` rows of `A`, rank `m = 18`, bound `B = 127`. Its NTT (roots `ZETAS`, slot `e`
  the evaluation at `ψ^(2·bitrev8(e)+1)`) is the "NTT form"; `x̂` is the NTT form of `x`.
- `i` is a warden index `1..ν`; rows and polynomials are numbered from 0, so warden `i`'s rows start
  at `(i−1)·18` in T_ntt and `(i−1)·C` in T_prod.
- The suite fixes the layout (`wardens_ballot::layout`): T_prod's chunk width `w` and its `C = 256/w`
  chunks per warden, and T_ntt's LogUp packing budget. Under `0xB7`, `w = 8` when the policy's
  frozen copy of its prover-memory estimate with it is within 1 GiB (`layout::b7_rule_bytes`,
  `b7_chunk_rule_golden_vectors`), else `w = 16`, and the budget is 8; under `0xB5` and `0xB6`, `w = 16` and the budget is 4. The packing
  budget only sets how many lookups share an aux column; no constraint below depends on it.
- The statement has four tables (§Statement). `pv[k]` is public value `k` of the T_prod instance,
  laid out as in §Public values (`wardens_ballot::public`); no other instance has any.
- A transition constraint holds on every row but the last; no constraint reads a preprocessed next
  row.
- On a bus, a send has count `+c` and a receive `−c`. A query count is a preprocessed 0/1 selector or
  the constant 1; T_range's provided count is a witness multiplicity (§Multiplicity bound). A bus
  balances when the sent and received tuples are equal as multisets.
- Each row of an `ID` table is one constraint group with a kill switch (`wardens_circuit::groups`), which only
  unit tests can turn off.

## §Statement

Instance order is ring order: table `t` receives the blind pair of table `t−1 mod 4`.

| Instances in order | Public values |
|---|---|
| Ballot, Ntt, Prod, Range | T_prod only (§Public values) |

For one ballot, with every warden's commitment `(t0_i, t1_i)` of the package, the eligibility
weight and the policy, the proof shows that the prover knows votes, Shamir coefficients `a[l][k]` and
`r_i ∈ R^18` for every warden such that:

- the votes satisfy the ballot mode and pack into the lanes at the public weight (§R-BAL, §R-PACK,
  §R-W);
- `a[l][0] = lane_l`, and warden `i`'s share is `s_{i,l} = Σ_k a[l][k]·i^k` (§R-SHARE): one
  polynomial of degree `< θ` per lane;
- every coefficient of every `r_i` is an integer in `[−127, 127]` (§R-RANGE);
- `t̂0_i = Â·r̂_i` (§R-NTT, §R-COM);
- `t1_{i,l} = s_{i,l} + [X^l]⟨b, r_i⟩` for `l < L` (§R-SHARE).

`(t0_i, t1_i)` is exactly `wardens_crypto::lattice::commit(matrix, s_i, r_i)`; the prover refuses a
witness for which it is not the package's commitment (`prover_refuses_a_witness_that_does_not_open`),
and every warden's `check_share` opens the proven commitment to the proven share
(`wardens_open_the_proven_commitment`). The statement has no Keccak and no SHAKE.

Proof bytes: `PROOF_VERSION (0xB7, the P64x4q29 profile) || postcard(BatchProof)`. The size cap
applies before decoding; trailing or missing bytes and any other version are rejected. The
bytes `0x01` to `0x06`, `0x12` to `0x16`, `0xA5` and `0xB4` are reserved and refused
(`old_proof_versions_are_refused`). `LEGACY_PROOF_VERSIONS` (`0xB5`, the P16x4 profile, and `0xB6`,
P64x4, both with `w = 16` and packing 4) are verified only for an election whose `ballot_rules`
name a legacy suite, and never proved. Every commitment, of the batch and of each FRI round, is a
cap of exactly 16 digests (one at 0xB5, 32 at 0xB6; `WireError::Cap`). Bytes that are not the decoded proof's own encoding (postcard accepts overlong
varints) are rejected too (`WireError::NonCanonical`).

Verification, in order: refuse an eligibility weight outside `[1, max_weight]`; public values from the
package, the weight and the policy, the package digest computed there (§Public values); decode the
proof; the statement, the election's matrix and the setup are the election's, built once from the
policy; `stark::verify`; then the LogUp `β` check of §BLIND.

The statement names no voter: anyone who builds a package for a voter id can prove it. Voter
authentication is the voter's ML-DSA signature over the package digest, which the hub, every warden
and any auditor check outside the STARK (wardens `admission::check_eligibility`), together with
the census entry or CSP credential that gives the weight and that the package header must bind.

## §Public values

`wardens_ballot::public::public_values` builds them from the parsed package in its public form
(`wardens_protocol::package` v8), the voter's eligibility weight and the verifier's policy, never from a
proof; it refuses a package of another election or with the wrong `cd_i` or commitment count or shape, and a weight
outside `[1, max_weight]`. A word is the LE u32 of 4 bytes; total `17 + 1280ν + νL`.

| Offset | Count | Value |
|---|---|---|
| 0 (`PV_PARAMS_DIGEST`) | 8 | params_digest words of the policy |
| 8 (`PV_PKG_DIGEST`) | 8 | words of `pkg_digest` of the public package bytes (transcript only) |
| 16 (`PV_T0`) | `1280ν` | `t̂0_i[k][e]` as in the package: warden, row `k < 5`, NTT slot `e < 256` (`PROD-T0`) |
| `16 + 1280ν` (`pv_t1`) | `νL` | `t1_{i,l}`, warden-major (`PROD-T1`) |
| `16 + 1280ν + νL` (`pv_weight`) | 1 | the voter's eligibility weight (`PROD-W`) |

`t0` is public in NTT form, as the package carries it, so the verifier runs no NTT. Every value is
canonical: `parse_package` refuses a field element `≥ p`.

The package digest is the wardens `pkg_digest` (BLAKE3 under the `pkg-digest` tag), the digest the
hub computes, over the public form of the package: the bytes `parse_package` reads, or the public form
a voter derives from the full form it built (the parse is strict, so `wardens_ballot::public`
re-encodes them byte for byte; `package_digest_is_over_the_builder_bytes`). It covers what no other
public value does: the header (election id, voter id, nonce, weight) and each `cd_i = H("kem-ct",
ct_i)`, so the ML-KEM ciphertexts through their digests. The proof binds the whole package without the
voter's signature: a relay that changes or swaps a ciphertext, the nonce or the voter id gets the proof
rejected (`swapped_ciphertext_fails_the_proof`, `ac4_proof_for_another_ciphertext_or_nonce`). The proof
alone does not detect a ciphertext substituted on a private path: a warden compares `H("kem-ct", ct_i)`
with `cd_i` before it uses one.

No constraint reads these words. They are bound by the transcript only: p3-batch-stark 0.8.0 (vendored)
absorbs every instance's public values after the main commitment and before any challenge, on
both sides (`prover.rs:274` → `transcript.rs:601-612`, `add_public_scalars` absorbing each value at
p3-challenger `fs/state/prover.rs:182-206`; `verifier/mod.rs:653` → `transcript.rs:805-815`,
`observe_public_scalars` at `fs/state/verifier.rs:574-598`). The first draw is the lookup grind
and `α, β` (`transcript.rs:644-652` and `878-887`, called at `prover.rs:285` and
`verifier/mod.rs:661`); the verifier rejects a public-value count other than the AIR's
(`verifier/mod.rs:490`). So another digest gives other challenges, and reusing the proof needs a
new one, which needs the witness. The voter, who has the witness, can prove any digest, but the
verifier only takes the one of the package it holds. This is non-malleability, not plain
soundness: it rests on the proof being zero-knowledge (hiding PCS) and on the simulation
extractability of the Fiat-Shamir transform, and is no stronger than the profile's conjectured
bits.

## §R-BAL

Table T_ballot (`tables/ballot.rs`), height 128. Every constraint is multiplied by the
preprocessed selector `active` (1 on row 0 only); the other rows are unconstrained and zero in an
honest trace. Mode constants (`n`, `min`, `max`, `e`, `min_sum`, `max_sum`, `unique`,
`cost_from_weight`, `weighted`) are AIR constants from the validated policy: `n ≤ 64`, and
`n ≤ 32` and `n ≤ max − min + 1` with `unique`.
`bits(x[0..m]) = Σ_k x_k·2^k` with constants `2^k` (never `pack_bits_le`).

Bit widths come from the policy (`tables::ballot::{value_bits, cost_bits}`), sized for the
honest values only. With `d = max − min` and `b = bitlen(d)` (the smallest `b` with `d < 2^b`):
`vlo` and `vhi` have `b` bits per field; `vhi` is absent when `d = 2^b − 1`; both are absent when
`d ≤ 1`. With `limit_max = max_weight` if `cost_from_weight`, else `max_sum`, `clo` and `chi` have
`c = bitlen(limit_max − min_sum)` bits (`c ≤ 62`).

Main columns: `v[n]`, `vlo[n][b]`, `vhi[n][b]`, `inv[n(n−1)/2]` (if `unique`), `p2[n]` (`e = 3`),
`cost`, `clo[c]`, `chi[c]`, `weight`, `lane[L]`. Absent groups have no columns.

| ID | Constraint (each times `active`) |
|---|---|
| `BAL-BITS` | every column of `vlo, vhi, clo, chi` is Boolean |
| `BAL-RANGE` | `v_j − min = bits(vlo_j)` and, if `vhi` is present, `max − v_j = bits(vhi_j)`; if `d = 1`, `(v_j − min)·(v_j − min − 1) = 0` |
| `BAL-UNIQ` | `(v_a − v_b)·inv_ab = 1` for `a < b < n` (only if `unique`) |
| `BAL-POW` | `p2_j = v_j·v_j` (only if `e = 3`) |
| `BAL-COST` | `cost = Σ_j v_j` (`e = 1`), `Σ_j v_j·v_j` (`e = 2`), `Σ_j p2_j·v_j` (`e = 3`) |
| `BAL-MIN` | `cost − min_sum = bits(clo)` |
| `BAL-MAX` | `limit − cost = bits(chi)`, `limit = cost_from_weight ? weight : max_sum` |

Integer safety. The policy (`StarkElectionParams::validate`) guarantees `max < 2^20`,
`min ≤ max`, `n·max^e < 2^62`, `min_sum, max_sum < 2^62` and `1 ≤ max_weight ≤ 2^32 − 1`, and
`p > 2^63`. Then:
- `BAL-RANGE` with `BAL-BITS` gives `v_j − min = X ∈ [0, 2^b)` as a field element, `b ≤ 20`, so
  `v_j` is the integer `min + X < 2^21`, without wrap. If `vhi` is absent, `X ≤ 2^b − 1 = d`. If
  present, `max − v_j ∈ [0, 2^b)`, while for `v_j > max` it is `p − (v_j − max) > 2^62`. If
  `d = 1`, `X ∈ {0, 1}`; if `d = 0`, `X = 0`. Either way `v_j` is the integer in `[min, max]`.
- `v_j^3 < 2^60`, so `p2`, the terms and `cost ≤ n·max^e < 2^62` are the integers, without wrap.
- `weight` is the integer in `[1, max_weight]`: `PROD-W` makes it the public weight, which the
  verifier range-checks natively (§R-W).
- `BAL-MIN`/`BAL-MAX`: both operands are integers below `2^62` and `c ≤ 62`. A negative difference
  is `p − d ≥ p − 2^62 > 2^62 − 1`, outside the `c`-bit range, so the comparison is exact. The
  width `c` only decides which honest ballots fit, and every honest difference is at most
  `limit_max − min_sum < 2^c`.
- The upper bound is always enforced (`max_sum ≥ 1` when not `cost_from_weight`); a zero never
  disables it.

## §R-PACK

Packing `(B, k, L)` is derived from the policy (`wardens_ballot::packing::Packing::derive`): field `j` goes
to lane `j / k`, slot `j % k`. A field counts `t_j = weight·v_j < 2^52` when `weighted`, else
`t_j = v_j`; `t_j` has no column. Each `t_j ≤ S_max < 2^B` and `k·B ≤ 63`, so a lane is the
integer `Σ t_j·2^(B·slot) < 2^63 < p`.

| ID | Constraint |
|---|---|
| `PACK-LANE` | `active·(lane_l − w·Σ_{j: j/k = l} v_j·2^(B·(j%k))) = 0`, `w = weight` if `weighted`, else 1 |
| `BUS-BALLOT` | send `(TAG_BALLOT, weight, lane_0..lane_{L−1})` on `ballot_out` with count `active` |

The receiver (T_prod, `PROD-BALLOT`) takes `lane_l` as the Shamir constant `a[l][0]` and `weight`
for §R-W. `L ≤ 24` (`wardens_ballot::packing::MAX_LANES`, `PolicyError::Lanes`).

## §R-NTT

Table T_ntt (`tables/ntt.rs`), height `max(128, next_pow2(18ν))`: 128 rows up to `ν = 7`, 256 up to
14, 512 above. Row `(i−1)·18 + j` holds `r_{i,j}`, the lifted coefficients of polynomial `j` of
warden `i`; rows from `18ν` on are padding (§Padding rows). The NTT's eight butterfly layers are
cut into two stages, layers 0..3 and 4..7 (`ring::stage_cuts(8, 2)`). Each is a sparse linear map
with 16 constant terms per output (`ring::Ntt::stage_maps`), `M_0` and `M_1`; `M_1 ∘ M_0` is the
wardens' `lattice::ntt` (`ntt_is_wardens_crypto`, `stage_maps_compose_to_the_ntt`).

Main columns: `r[256]`, `u[256]` (the first stage's output). Preprocessed: `active` (rows `< 18ν`),
`poly` (the row index). No transition constraint.

| ID | Constraint |
|---|---|
| `NTT-STAGE` | `u[x] = Σ_{(y, c) ∈ M_0[x]} c·r[y]`, `x < 256` |
| `NTT-SEND` | for each chunk `c < C`: send `(TAG_XFER + c, poly, r̂[wc..wc+w])` on `xfer` with count `active`, where `r̂[x] = Σ_{(y, c) ∈ M_1[x]} c·u[y]` |

`r̂` is the second stage written as expressions of `u`, so it has no columns. `M_1` keeps every
output inside its aligned block of 16 positions, and `w` divides 16 (`last_stage_is_block_local`):
chunk `c` reads only the block that holds `u[wc..wc+w]`. With `NTT-STAGE`, the tuple T_ntt sends
for `(c, poly)` is chunk `c` of the NTT form of the row's `r`. The pair `(TAG_XFER + c, poly)` is
unique per sent tuple and the count is a preprocessed selector, so T_prod receives exactly these
`C·18ν` tuples (§R-COM).

## §R-RANGE

Table T_range (`tables/range.rs`), height 256. Preprocessed `value`: row `t ≤ 254` holds the lift
of `t − 127`, row 255 holds 0. Main: `mult`, the multiplicity of the row's value.

| ID | Constraint |
|---|---|
| `NTT-RANGE` | T_ntt, every row: send `(r[x])` on `range` with count 1, `x < 256` |
| `RANGE-TABLE` | T_range: provide `(value)` on `range` with count `−mult` |

The provided values are preprocessed, so a balanced `range` bus makes every `r` cell of T_ntt the
lift of an integer in `[−127, 127]` (multiplicities cannot wrap: §Multiplicity bound). So `r_{i,j}`
is a ring element with coefficients in `[−127, 127]`, the wardens' `BOUND`; the NTT of §R-NTT then
acts on that integer vector. A coefficient `±128` has no entry
(`neg_ntt_range_coefficient_above_the_bound`, `neg_range_table_entry_outside_the_bound`). The bus
has fixed query counts on one end and the provided entries on the other, so a kill test turns off
the sending end, or both ends.

## §R-COM

Table T_prod (`tables/prod.rs`), height `max(128, next_pow2(Cν))`: with `w = 8` (`C = 32`) 128 rows
up to `ν = 4`, 256 up to 8, 512 above; with `w = 16` (`C = 16`) 128 rows up to `ν = 8`, 256 above
(`heights_step_with_nu`). Row `(i−1)·C + c` holds chunk `c` of warden `i`; rows from `Cν` on are
padding.

Main columns: `R[18][w]` (`R[j][t] = r̂_{i,j}[wc + t]`), `acc[L]`, `a[L][θ]`, `weight`; `acc`, `a` and
`weight` are read on the next row. Preprocessed: `wsel_i` (`ν` columns, 1 on warden `i`'s rows),
`widx` (`i − 1`), `active` (rows `< Cν`), `ballot_row` (row 0), `cidx` (`c`). Periodic, period `C`
(`csel_c` is 1 on chunk `c`'s rows): `csel_c` (`C`), `Â[k][j][wc + t]` (`5·18·w`), `wb[l][j][wc + t]`
(`L·18·w`, §R-SHARE). The periodic columns are public matrix data of the election
(§Matrix and sampler).

| ID | Constraint |
|---|---|
| `PROD-RECV` | for each `j < 18`: receive `(TAG_XFER + cidx, 18·widx + j, R[j][0..w])` on `xfer` with count `−active` |
| `PROD-T0` | `Σ_j Â[k][j][wc+t]·R[j][t] = Σ_i wsel_i·Σ_c csel_c·pv[16 + ((i−1)·5 + k)·256 + wc + t]`, `k < 5`, `t < w` |

`PROD-RECV` against `NTT-SEND` (§R-NTT) makes `R` on warden `i`'s chunk-`c` row the NTT form of
`r_{i,j}` on slots `wc..wc+w`, for every `j`: tags and polynomial indices are unique and both
counts are preprocessed. `PROD-T0` then states `t̂0_i[k][e] = Σ_j Â[k][j][e]·r̂_{i,j}[e]` for every
slot `e = wc + t`, which is `t0_i = A·r_i` in `R`, slot by slot; each public `t0` value appears in
exactly one row's constraint. `Â` is the wardens' `Matrix::a_hat` (`ring::b0_hat`), so the proven
`t0` is the one `lattice::commit` computes (`lane_functional_matches_the_commitment`).

## §R-SHARE

With `lastc = csel_{C−1}`, `cont = 1 − lastc`, `inner_l = Σ_{j,t} wb[l][j][wc + t]·R[j][t]` and
`ipow_k = lastc·Σ_i wsel_i·i^k`:

| ID | Constraint |
|---|---|
| `PROD-ACC` | first row: `acc_l = 0`; transition: `next.acc_l = cont·(acc_l + inner_l)` |
| `PROD-T1` | `lastc·(acc_l + inner_l − Σ_i wsel_i·pv[pv_t1 + (i−1)·L + l]) + Σ_k a[l][k]·ipow_k = 0`, `l < L` |
| `PROD-CARRY` | transition: `next.a = a`, `next.weight = weight` |
| `PROD-BALLOT` | receive `(TAG_BALLOT, weight, a[0][0]..a[L−1][0])` on `ballot_out` with count `−ballot_row` |

`wb[l][j][e] = Vinv[l][e]·b̂_j[e]`, with `Vinv[l]` row `l` of the wardens' inverse NTT
(`ring::inverse_rows`), so `Σ_{j,e} wb[l][j][e]·r̂_{i,j}[e]` is coefficient `l` of `⟨b, r_i⟩`
(`lane_functional_matches_the_commitment`). `PROD-ACC` sets `acc` to 0 on row 0 and after every
warden's last chunk, so on warden `i`'s last chunk `acc_l + inner_l` is that coefficient summed
over all `C` chunks. `PROD-T1` on that row states `t1_{i,l} = Σ_k a[l][k]·i^k + [X^l]⟨b, r_i⟩`; on
other rows it is `0 = 0`. `PROD-CARRY` keeps one `a` for every row, so the shares of all wardens
lie on one polynomial per lane of degree `< θ`, and `PROD-BALLOT` with `BUS-BALLOT` makes its
constant term the lane T_ballot packed. No column holds a share. The constraint has degree 3
(`lastc·wb·R` and `a·ipow`).

## §R-W

The weight is public. The verifier takes it from the voter's census entry, which the
organizer-signed census root fixes, or in CSP mode from the credential the params' CSP key signed;
eligibility requires the package header to bind the same weight. It refuses one outside
`[1, max_weight]` before it builds the public values. Row 0 of T_prod holds the weight T_ballot sends on `ballot_out`
(`PROD-BALLOT`).

| ID | Constraint |
|---|---|
| `PROD-W` | `ballot_row·(weight − pv[pv_weight]) = 0` |

So the weight T_ballot uses for the cost limit (`BAL-MAX` with `cost_from_weight`) and the
packing (`PACK-LANE`) is the eligibility weight, an integer in `[1, max_weight] ⊂ [1, 2^32 − 1]`, and a
proof made for another weight is rejected (`neg_prod_w_trace_weight_differs_from_public`,
`ac4_proof_for_another_weight`). No AIR range check is needed because the verifier supplies the
value; a weight above `max_weight` would let `t_j` overflow its slot and move other fields'
tallies, so the native check is what stops it.

## §Matrix and sampler

The matrix `A ∈ R^{5×18}`, `b ∈ R^{1×18}` is `wardens_crypto::lattice::Matrix::for_election` of
the election id: SHAKE256 expansion under the profile, with the first counter whose leading 6×6
block of `[A; b]` is invertible at every NTT slot. The prover and the verifier derive it natively,
once per election (`ElectionCircuit::new`); it enters the statement as the periodic columns
`Â` and `wb`, so a proof for another election's matrix is refused
(`proof_for_another_election_is_refused`). The policy's `ballot_rules` digest covers the 40
profile bytes (`lattice::profile_bytes`: profile id, `d`, `n`, `m`, `B`, `σ` and the sampler
table's digest), so a verifier only serves elections under this profile.

The statement does not prove `r_i = ExpandR(seed_i)` nor that `seed_i` derives from the ciphertext:
each warden checks it natively (`check_share`: decapsulate, `lattice_seed`, `expand_r`,
`A·r = t0`). A passing warden check and a valid proof give two short openings of `t0_i`; unless
they are equal they solve MSIS, so the warden's opening is the proven one. A failing check is a
proven complaint (the wardens-complaint crate).

## §Padding rows

T_ntt rows from `18ν`: `active = 0`, so they send nothing on `xfer`; `NTT-STAGE` and `NTT-RANGE`
still hold, so their `r` is in range and is counted by T_range, and nothing else reads them. An
honest trace has zeros there; another in-range polynomial in a padding row still verifies and
changes nothing proven (`padding_rows_are_inert`). T_prod rows from `Cν`: every `wsel_i` is 0, so
`PROD-T0` forces every product `Σ_j Â·R` to 0 and `PROD-T1` forces `acc + inner = 0` on chunk `C − 1`:
their `R` is constrained to the kernel of `Â` (5 equations on 18 unknowns per slot), not to 0; they
receive nothing (`active = 0`), and carry `a` and `weight`, so an `R` in that kernel is inert. One
outside it is rejected (`padding_rows_are_inert`). T_range row 255 provides 0 with multiplicity 0; a
nonzero multiplicity there provides only zeros, which are in range anyway.

## §Multiplicity bound

LogUp proves a multiset equality over `F_p`; a provided multiplicity wraps modulo `p` only if the
total query count can reach `p`. Every query count is at most 1 per row and tuple, and setup checks
`Σ_t weight_t·height_t < p` over the query counts of every table (`stark::setup_with_budgets`,
`p3_lookup::check_multiplicity_height_bound`; `multiplicity_height_bound_holds`). At `ν = 16` that
is below `2^18`, against `p > 2^63`. T_range's provided count has weight 0 in the check: it is the
receiving side.

## §Zero knowledge

The argument is the profile's: hiding FRI with two random codewords, salted hiding Merkle
commitments, fresh OS randomness per proof, and the blind ring (§BLIND) over all four tables. `r`,
its first-stage NTT values, the transferred chunks, the accumulators, the Shamir coefficients and
the range multiplicities (a histogram of `r`) are main witness columns only; the public values are
package values and the weight, and the preprocessed and periodic columns come from the policy and
the matrix (`witness_values_are_private_columns`). Every table is at least 128 rows high, above the
hiding budget `2·(29 + 2·2) = 66` of the ballot profile's 29 queries and two opening points
(`2·(31 + 2·2) = 70` and `2·(46 + 2·2) = 100` under the legacy profiles); two proofs of one ballot differ in bytes and in
every terminal (`repeated_proofs_of_one_ballot_differ`), and with the ring on no table publishes the
terminal an observer recomputes from the witness (`ring_has_all_four_tables`). A zero LogUp
denominator stops the prover (`zero_lookup_denominator_fails_closed`).

The prover is not constant time: the range histogram indexes rows by coefficients of `r`, and trace
generation and proving branch and allocate on witness data. It must run where timing and cache
observers cannot see it. The native lattice operations it calls (`commit`, `expand_r`, the
signed lift) are the wardens' constant-time ones.

## §BLIND

Every table, with no exception, appends four main columns `rho_s0, rho_s1, rho_r0, rho_r1` and
two preprocessed columns `b_send` (1 on row 0) and `b_recv` (1 on row 1) after its own columns
(`tables::Table`). Ring order is instance order: table `t` receives the pair table `t−1 mod 4`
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

Buses (`wardens_circuit::bus`); widths are uniform per bus and checked at setup. Every query count is a
preprocessed selector or a constant; T_range's provided count is the multiplicity column. This
section has no group ID.

| Bus | Width | Tuple | Sender → receiver |
|---|---|---|---|
| `blind` | 2 | `(rho0, rho1)` | every table `+b_send` → next table `−b_recv` |
| `ballot_out` | 2+L | `(TAG_BALLOT=1, weight, lane_0..lane_{L−1})` | Ballot `+active` → Prod `−ballot_row` |
| `range` | 1 | `(r)` | Ntt `+1` ×256 per row → Range `−mult` |
| `xfer` | 2+w | `(0x2000 + c, poly, r̂[wc..wc+w])` | Ntt `+active` ×C → Prod `−active` ×18 |
