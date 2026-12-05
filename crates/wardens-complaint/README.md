# complaint: proven complaints about unopenable packages

Warden `i` cannot open a package when its ML-KEM-768 decapsulation of `ct_i` does not reproduce the
package's `h_i`. Verified mode then needs to exclude the package on one warden's word, which is only safe
if that word is a proof. This crate proves it: a zero-knowledge STARK that the FIPS 203 decapsulation by
warden `i`'s key does not reproduce `h_i`, revealing nothing else (no `m'`, no key, no shares), and the
native code around it. Design: `vocdoni-wardens/docs/specs/2026-12-05-proven-complaints-design.md`; the
relation is the one after the Fable audit (M4 option: no `J`, no `z`, no ceremony change).

One complaint per proof. A complaint proves in 0.59 s on one thread (0.13 s on 32) and verifies in 23 ms at
P16, with a 1.23 MB proof and 101.5 conjectured bits ([Measurements](#measurements)).

The stack is `crates/circuit`'s: Plonky3 0.8.0 batch STARK with LogUp over Goldilocks, hiding FRI with
salted BLAKE3 Merkle trees, the stock `p3-keccak-air` behind `KeccakTable`, the FRI profiles (P16
default, P8 with `--features fri-p8`), the blind ring and `circuit::security`. The circuit change is
additive and leaves the ballot proof unchanged: `ProverConfig::hedged_with_batch_pow` and
`RingValues::hedged` (prover randomness hedged with a secret, [Zero knowledge](#zero-knowledge)).

## Relation

Public, rebuilt by the verifier from the trusted key set and the logged package: the warden's
encapsulation key `ek` (so `A = INTT(ExpandA(ρ))`, `t = INTT(t̂)` in coefficient form in `[0, q)`, and
`H(ek) = SHA3-256(ek)`), the ciphertext `ct = c1 || c2`, the warden index `i ≥ 1`, `ctx` and `h`.
Private: `s, e ∈ R_q^3` and every intermediate value. With `q = 3329`, `n = 256`, `k = 3`, `η = 2`:

1. `t = A·s + e` in `R_q`, every coefficient of `s` and `e` in `[−2, 2]`.
2. `m' = ByteEncode_1(Compress_1(Decompress_4(c2) − sᵀ·Decompress_10(c1)))`.
3. `(K', r') = G(m' || H(ek))` (SHA3-512, `K'` first); `r_j = CBD_2(PRF(r', j))`, `e1_j = CBD_2(PRF(r', 3 + j))`,
   `e2 = CBD_2(PRF(r', 6))` with `PRF(r', N) = SHAKE256(r' || N, 128)`; `u = Aᵀ·r + e1`,
   `v = tᵀ·r + e2 + Decompress_1(m')`; `c' = ByteEncode_10(Compress_10(u)) || ByteEncode_4(Compress_4(v))`.
4. `eqC = [c' = ct]` and `eqH = [SHAKE256(76 02 04 i || K' || ctx)[0..32] = h]`, each proved both ways,
   and `eqC·eqH = 0`.

Why this is "the warden cannot open": FIPS 203 Decaps (Algorithm 18, ml-kem 0.3.4 `decapsulate`) returns
`K'` when `c' = ct` and `J(z || ct)` otherwise. If `eqC = 1` the warden's key is `K'` and `eqH = 0` says its
stream misses `h`. If `eqC = 0` its key is `J(z || ct)`, which matches `h` only if the voter knows the
warden's secret `z` (probability 2^-256). An honest package has `c' = ct` (decryption failure 2^-164.8 for
an honestly generated key, see L1 below) and `h = stream(K')`, so `eqC = eqH = 1`: no valid complaint
exists, and the prover refuses (`ComplaintError::Opens`). A copied honest ciphertext in another package
(another ctx) has a valid complaint, which reveals only that the copier's `h` is wrong.

`s, e` come from the warden's seed: K-PKE.KeyGen from `d = seed[0..32]` (ml-kem's `(d, z)` split),
checked by re-encoding `ek` byte for byte, so they are exactly ml-kem's.

```rust
complaint::prove_complaint(&seed, &ek, &ct, i, &ctx, &h) -> Result<Vec<u8>, ComplaintError>
complaint::verify_complaint(&ek, &ct, i, &ctx, &h, &proof) -> Result<(), ComplaintError>
```

## Design

Three tables, in ring order, all with the blind ring columns after their own:

| Table | Height | Width (ring included) | Rows |
|---|---|---|---|
| T_cpoly | 256 | 2460 | row `r` holds coefficient `m = 255 − r` of every polynomial |
| T_hash | 128 | 205 | rows 0..8: G, `PRF(r', 0..6)`, the stream; the rest unused |
| T_keccak | 256 | 2637 | upstream `KeccakAir`, nine permutations, 24 rows each |

Every hash is one fresh single-block sponge (64, 33 and 68 bytes), so no permutation chains another and
T_hash needs no bit columns: its limbs are 16-bit because T_keccak decomposes them and the `keccak` bus
forces equality. T_hash follows T_tmss and the tally PoC: one row per permutation, the 50 lane tuples
received from T_keccak under the tag `0x1000 + 64·p + 2ℓ + io`, and one rule per input limb and row kind.

T_cpoly follows T_poly (circuit STATEMENT.md §R-MLDSA): each ring identity `P ≡ 0 mod (X^256 + 1)` over
the integers is checked at the 256 roots `w_k = ψ^(2k+1)` of `X^256 + 1` in Goldilocks by Horner
accumulators `D` (first row 0, `D' = w_k·D + E`, last row `w_k·D + E + C(w_k) = 0`). The public polynomials
are AIR constants evaluated at the roots: `A_ij(w_k)`, `t_i(w_k)`, `u'_j(w_k)`, `v'(w_k)`. Four identities
(key ×3, decryption, `u` ×3, `v`) give 2048 accumulators.

Buses: `keccak` (width 5), `blind` (2) and the statement's `cpl` (2), `(tag, value)`:

| Tag | Value | Sender → receiver |
|---|---|---|
| `0x01` | `eqH` | T_hash stream row → T_cpoly row 0 |
| `0x10 + j` | limb `j` of `m'` | T_cpoly (row `m = 16j`) → T_hash G row |
| `0x20 + j` | limb `j` of `r'` | T_hash G row, count 7 → each PRF row |
| `0x30 + j` | limb `j` of `K'` | T_hash G row → stream row |
| `0x100 + 64N + g` | limb `g` of `PRF(r', N)` | T_hash PRF row `N` → T_cpoly (row `m = 4g`) |

Limbs are 16-bit LE. `m'` limb `j = Σ_u b[16j + u]·2^u`; PRF limb `g = Σ_u nibble[4g + u]·16^u`, and
coefficient `m`'s nibble bits `b0..b3` (bits `4m..4m+3` of the PRF output) give `CBD_2 = b0 + b1 − b2 − b3`.

## Constraints

Notation: `bits(x)` sums Boolean cells with weights `2^t`. `Q_x = bits − 2048` (12 bits). `Y = bits(yb)`,
`y = Y − 832`. Per compressed polynomial `x` (`u_0..2`, `v`; `d = 10` or `4`): `val = bits` (12),
`quot = bits − 2048` (12), `c = bits` (11 or 5 bits), `rem = bits` (12), `d_x = (c mod 2^d) − ct_x[m]` with
`ct_x` the ciphertext's `ByteDecode_d` coefficients (preprocessed). Every group has a kill switch.

T_cpoly (`cpoly.rs`):

| ID | Constraint |
|---|---|
| `CP-SR` | `sq_j = s_j²`, `sq_j·(sq_j − 1)·(sq_j − 4) = 0` |
| `CP-ER` | the same for `e_i` |
| `CP-Q1` | key quotient bits Boolean |
| `CP-KEY` | accumulators of `Σ_j A_ij·s_j + e_i − q·Q1_i − t_i` |
| `CP-BIT` | `b` (bit of `m'`) Boolean |
| `CP-RND` | `yb`, `ys` Boolean; `bits(ys) = 1664 − b − Y` |
| `CP-Q2` | decryption quotient bits Boolean |
| `CP-DEC` | accumulators of `v' − Σ_j u'_j·s_j − 1665·b − y − q·Q2` |
| `CP-M` | `MW = b` on row 0; `MW' = (1 − mstart')·2·MW + b'` |
| `CP-MSEND` | send `(0x10 + m/16, MW)` on `cpl` on the last row of each limb |
| `CP-CBD` | CBD nibble bits Boolean |
| `CP-PW` | `PW_N = nibble_N` on row 0; `PW_N' = (1 − gstart')·16·PW_N + nibble_N'` |
| `CP-PRF` | receive `(0x100 + 64N + m/4, PW_N)` on `cpl` on the last row of each limb |
| `CP-UR` | `u_i` value and slack bits Boolean; `slack = 3328 − val` |
| `CP-QU` | `u_i` quotient bits Boolean |
| `CP-ENCU` | accumulators of `Σ_j A_ji·r_j + e1_i − u_i − q·Qu_i` |
| `CP-CU` | `c`, `rem`, rem slack bits Boolean; `rslack = 3328 − rem`; `1024·u_i + 1664 = 3329·c + rem` |
| `CP-VR` | `v` value and slack bits Boolean; `slack = 3328 − val` |
| `CP-QV` | `v` quotient bits Boolean |
| `CP-ENCV` | accumulators of `Σ_j t_j·r_j + e2 + 1665·b − v − q·Qv` |
| `CP-CV` | as `CP-CU` with `16·v + 1664 = 3329·c + rem` |
| `CP-EQC` | `eqC` Boolean and constant; `eqC·d_x = 0`; `pick_x` Boolean, `pick_x·(d_x·inv_x − 1) = 0`; running pick sum `= 1 − eqC` on the last row |
| `CP-EQH` | receive `(0x01, eqH)` on `cpl` on row 0 |
| `CP-NOTBOTH` | row 0: `eqC·eqH = 0` |

T_hash (`hash.rs`):

| ID | Constraint |
|---|---|
| `CG-RECV` | receive the 50 lane tuples of the row's permutation on `keccak`, capacity input 0 |
| `CG-BLK` | constant limbs and paddings per row kind; PRF limb 16 `= N + 0x1F00` |
| `CG-HEK` | G row: limbs 16..31 `= H(ek)` |
| `CG-CTX` | stream row: limb 1 `= 0x04 + 256·i`, limbs 18..33 `= ctx` |
| `CG-M` | G row receives `m'` limbs 0..15 |
| `CG-K` | G row sends output limbs 0..15 (`K'`); the stream row receives them as limbs 2..17 |
| `CG-R` | G row sends output limbs 16..31 (`r'`) with count 7; each PRF row receives them as limbs 0..15 |
| `CG-PRF` | each PRF row sends output limbs 0..63 |
| `CG-EQH` | `eqH`, `pick_j` Boolean; stream row: `eqH·(X_j − h_j) = 0`, `Σ pick_j = 1 − eqH`; `pick_j·((X_j − h_j)·inv_j − 1) = 0`, picks only on the stream row; send `(0x01, eqH)` |

T_keccak keeps `KEC-AIR` and `KEC-SEND` (circuit STATEMENT.md §KECCAK) and every table `BLIND-RING`.
Every constraint has degree ≤ 3.

## Soundness

- Ranges. `x² ∈ {0, 1, 4}` has exactly the roots `0, ±1, ±2` in `F_p`, so `CP-SR`/`CP-ER` are the exact
  two-sided `[−2, 2]` check on all 1536 coefficients. Values in `[0, q)` have value and slack bits; the
  quotients are 12-bit with offset 2048, honest `|Q| ≤ 1538`. Without a quotient range the identities
  hold mod `p` for any `s`, `m'` or `c'`: `CP-Q1`'s kill test proves a complaint with `s = e = 0`.
- Exact identities. With the ranges, every coefficient of each identity is an integer below
  `3·256·3328·2 + 3329·2048 + 6000 < 2^25 ≪ p/2`, so `P(w_k) = 0` at the 256 distinct roots gives
  `P = 0` over the integers (`identities_stay_below_half_p`).
- Decryption. `CP-DEC` gives `w ≡ 1665·b + y (mod q)` with `y ∈ [−832, 832 − b]` (`CP-RND`): the residues are
  `[0, 832] ∪ [2497, 3328]` for `b = 0` and `[833, 2496]` for `b = 1`, exactly Compress_1's preimages, so
  `b = Compress_1(w mod q)` (`rounding_range_is_compress_1`, all residues).
- Compression. With `val, rem ∈ [0, q)` and `c` 11 (5) bits, `2^d·val + 1664 = q·c + rem` is exact over the
  integers, so `c = ⌊(2^d·val + ⌊q/2⌋)/q⌋ ≤ 2^d` and `c mod 2^d` (its low `d` bits) is `Compress_d(val)`.
  Every 1088-byte string is the canonical encoding of one `(c1, c2)`, so comparing coefficients is
  comparing bytes.
- Flags. `eqC = 1` forces all 1024 differences to 0; `eqC = 0` forces exactly one picked difference with an
  inverse, i.e. nonzero. The same holds for `eqH` over the 16 limbs of `X[0..32]`. Both flags are forced
  to their true values, and `CP-NOTBOTH` states "not both".
- Binding to the key. For hash-derived `A`, a second small `(s', e')` with `t = A·s' + e'` needs a nonzero
  `(Δs, Δe) ∈ [−4, 4]^1536` with `A·Δs = Δe`: about 2^4869 candidates against 2^8985 images, so none exists
  except with negligible probability over `ρ` (audit, statistical, ExpandA as a random oracle). So `m'`
  is the decryption under the warden's real `s`.
- Hashes. Each T_hash row is bound to T_keccak's permutation `p` by unique tags and fixed capacity zero;
  its rate limbs are constants, AIR constants (`H(ek)`, `i`, ctx, `h`) or bus values from a unique sender.
- Statement binding. T_cpoly's public values are the BLAKE3 statement digest of `(ek, ct, i, ctx, h)`,
  absorbed before any challenge (as the ballot proof's package digest). `ct`'s compressed coefficients
  are preprocessed, in the commitment the verifier recomputes; `A`, `t`, `u'`, `v'`, `H(ek)`, `i`, ctx and
  `h` are AIR constants the verifier derives from the public inputs, covered by the digest. A proof for
  one statement does not verify for another (`wrong_h_is_a_valid_complaint`).
- Bits. 101.49 conjectured at P16 (binding: batch combination) and 100.33 at P8 (query phase), with batch
  PoW 0 on both; proven list-decoding 59.9 (P16) and 50.9 (P8). A forged complaint censors one ballot,
  so the README relies on the conjectured figure, as the ballot proof does (audit L5).
- L1 (not closed). The relation accepts any key with `s, e ∈ [−2, 2]`, not only CBD keys. For a key with
  every coefficient at ±2 the decryption failure rate is about 2^-42 per ciphertext, so a malicious warden
  could exclude a random honest ballot with probability about `n·2^-42` (not targetable). Proving KeyGen
  from `d` (G and six PRF calls) would restore 2^-164.8, at seven more permutations, which doubles
  T_keccak to 512 rows.

## Zero knowledge

The witness is the warden's election-long key, proven on attacker-chosen statements (audit H2), so each
proof must be zero knowledge on its own:

- Hiding PCS. `HidingFriPcs` randomizes every committed matrix (traces, LogUp aux and quotient chunks) by
  extending its domain to twice the trace height with fresh random rows, and adds
  `NUM_RANDOM_CODEWORDS = 2` random codewords to the FRI batch. A proof opens each committed polynomial
  at `ζ`, `g·ζ` (trace) and at the `NUM_QUERIES` FRI query points of the extended domain (22 at P16, 34 at
  P8), all outside the trace domain. Each randomized polynomial has at least `height` random
  coefficients, and every table is at least `2·(queries + 2·openings)` rows tall (76 at P8; 128, 256
  and 256 here), the budget circuit `config.rs` sets as `MIN_TABLE_HEIGHT` for the ballot proof, so the
  opened values are statistically independent of the witness. Quotient chunks are randomized as in
  eprint 2024/1037 §4.2.
  Merkle leaves carry 128-bit salts (`MerkleTreeHidingMmcs`), so unopened leaves reveal nothing either.
- LogUp terminals. batch-stark publishes each table's terminal unmasked; the blind ring (all three
  tables, circuit STATEMENT.md §BLIND) makes them uniform among vectors summing to zero, and a proof whose
  LogUp `β` is in `F_p` is redrawn and refused (`terminals_are_masked`).
- Public values. Only the statement digest; `m'`, `K'`, `r'`, `X` never appear
  (`copied_ciphertext_is_a_valid_complaint_revealing_nothing`).
- Randomness. Salts, random codewords and ring pairs come from seeds
  `BLAKE3("stark-hedge", os32 || mix || domain)` with fresh OS bytes per proof attempt and
  `mix = BLAKE3("complaint-hedge", seed || digest)`: a broken OS RNG alone cannot repeat salts across two
  statements, and public data alone never determines them.
- Shape and timing. Heights are fixed (256, 128, 256), all nine permutations and both flag branches are
  always computed, and the proving work does not depend on `eqC`, `eqH`, `m'` or `s`. Witness code that
  handles `s` is branch-free where it can be: schoolbook products skip zero coefficients of the public
  operand only, centering and inverses (`x^(p−2)`) do not branch. Remaining data-dependent choices: the
  index of the first differing coefficient or limb, and ml-kem's own decapsulation in the refusal check.
- Hygiene. Proving runs on the warden; the witness, values and traces are zeroized after proving, except
  the copy upstream `generate_trace_rows` takes (circuit `fill_keccak` documents it).

## Wire format

`COMPLAINT_PROOF_VERSION (0x63 for P8, 0x64 for P16) || postcard(BatchProof)`, never a ballot (`0x04`,
`0x14`) or tally (`0x53`, `0x54`) version. The 4 MiB cap applies before decoding; any other version,
trailing or missing bytes are refused; `verify_complaint` catches panics and returns `Panic`.

## Measurements

`scripts/bench.sh` (each run in a `systemd-run` scope capped at 8 GB), `complaint-bench`, medians of
5 runs, `--features parallel` with rayon at 1 or 32 threads, on this 32-thread machine. Prove is
`prove_complaint` end to end (key derivation, refusal check, setup, traces, STARK); verify is
`verify_complaint` (statement, setup, STARK). A valid ciphertext with a wrong `h` and a garbage
ciphertext cost the same.

| Profile | Threads | Prove | Verify | Proof | Peak RSS | Conjectured bits |
|---|---|---|---|---|---|---|
| P16 | 1 | 0.590 s | 0.023 s | 1 234 255 B | 0.38 GB | 101.49 |
| P16 | 32 | 0.129 s | 0.022 s | 1 236 400 B | 0.41 GB | 101.49 |
| P8 | 1 | 0.375 s | 0.024 s | 1 787 580 B | 0.21 GB | 100.33 |
| P8 | 32 | 0.100 s | 0.024 s | 1 789 308 B | 0.24 GB | 100.33 |

## Tests

`cargo test --release -p complaint` (and `--features fri-p8`). Release only: debug builds check the
constraints in the prover, which panics first.

- ml-kem differentials: compress and decompress against the rational FIPS roundings for every residue
  (ties of Decompress included); NTT round trip and FIPS zetas; KeyGen from `d` re-encodes ml-kem's `ek`;
  native encrypt, decrypt and `G` against ml-kem's deterministic encapsulation; native Decaps against
  ml-kem's on the audit L3 ciphertexts (valid, a bit flipped in `c1` and in `c2`, all zero, all `0xFF`,
  Decompress ties 512 and 8, valid for another key, random); in the circuit, the trace's `eqC` and the
  G row's `K'` against ml-kem's Decaps on the same ciphertexts; T_hash's rows against the sha3, shake and
  wardens crates.
- Protocol: a wrong `h` and a garbage ciphertext are valid complaints (and the real decapsulation misses
  `h`); an honest package is refused and its forced proof fails; a copied ciphertext is a valid complaint
  revealing nothing; every other public input refuses the proof; wire strictness, mutated proofs never
  panic, two proofs differ, terminals masked, 100 bits, degree ≤ 3, quotient chunks within the FRI rate.
- A negative test per group, each with a kill test showing the cheat verifies once that group is off;
  a bus group is killed with its counterpart across the bus (`CG-M` with `CP-MSEND`, `CG-PRF` with
  `CP-PRF`, `CG-EQH` with `CP-EQH`). `CG-RECV` has a negative test only, as T_keccak's sends stay on.
  `kill_switches_cover_the_readme` checks the constraint tables against the code and the kill calls.

## Limitations

- One complaint per proof. Batching a warden's complaints would share the key identity: one key table
  with `s`, `e` and `CP-KEY`, and per complaint a T_cpoly without it, linked to `s` by a bus, plus nine
  permutations each. Not done.
- L1 above: proving KeyGen from `d` is the fix if the 2^-42 bound for malicious keys is not acceptable.
- The wardens integration (Ready messages, freeze rule, gossip) is out of scope; `ek` and the package
  are inputs the caller must take from the signed key set and the log (audit M4).
