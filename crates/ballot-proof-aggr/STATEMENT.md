# Statement

The crate aggregates the algebraic half of `ballot-sumcheck-proof`'s WHIR verifier over a chunk
of ballots, under the design spec
`docs/specs/2027-01-01-ballot-proof-aggr-design.md`.

## Record layout

The record type is `ballot_sumcheck_proof::record::BallotRecord`, sized by `RecordLayout::new`
from `(Layout, Profile, BallotMode)`. Version byte is `RECORD_VERSION`; every value is
canonical Goldilocks, encoded as little-endian `u64`; a `K` element is two words in `WireK`
order. The aggregator writes the record's slot index `b` with `BallotRecord::set_slot`; the
split verifier leaves the slot word zero and `verify_algebra` never reads it.

## Preprocessed-trace layout of the `RecordTable`

`C = 2^chunk_log2` rows, `record_len + 1` columns. Row `b < count` holds `records[b]`'s words
with a liveness cell `live_b = 1` at column `record_len`; row `b >= count` is all zeros with
`live_b = 0`. `preprocessed_next_row_columns` declares column `record_len` so the AIR reads
`live_{b+1}` on transitions. One main column `live_m = live_b` gives the AIR its own data to
constrain.

Twelve public values the verifier builds and passes to the STARK: eight `params_digest` words
(as `wardens_ballot::public::words_le`), the profile byte, `chunk_index` low and high
`u32 LE`, `count`.

## Digest preimage

Under `blake3::Hasher::new_derive_key("vocdoni-wardens aggregate v1 preprocessed")`, for every
instance `i` in order with a preprocessed trace:
`i as u64 LE || width as u64 LE || height as u64 LE || every cell as canonical u64 LE,
row-major`; 32-byte output. The aggregator has one such instance per chunk (the
`RecordTable`); the transcript absorbs its digest in place of the preprocessed PCS
commitment (vendored digest mode, `REC-DIGEST`).

## Group IDs

- `REC-DIGEST` — the transcript absorbs the preprocessed-traces digest. Negative: a record
  word altered after extraction diverges the transcript and the STARK refuses the proof
  (`neg_record_word_altered_after_extraction`). Kill: `groups::with_disabled(["REC-DIGEST"])`
  absorbs `[0u8; 32]` on both sides and the same tamper verifies
  (`kill_record_word_binding`).
- `REC-LIVE` — shape checks on the preprocessed liveness column and the main column
  `live_m`: `live_b · (1 − live_b) = 0`, `live_b − live_{b+1} ∈ {0, 1}` on transitions,
  `live_m = live_b`. Negative: a dead slot with `live_b = 2` refuses at prove time
  (`neg_liveness_not_boolean`). Kill: `groups::with_disabled(["REC-LIVE"])` disables the
  shape checks and the same trace proves and verifies (`kill_liveness`).

## Check inventory

From the spec §Design "The aggregate statement". Ticks under the AIR column name the tables
that later rounds instantiate; they bind to the records already bound here.

| Check | Native | AIR |
|---|:---:|:---:|
| decode, `check_lengths`, shapes | yes | |
| transcript replay, every challenge | yes | |
| grinding checks (`check_witness`) | yes | |
| Merkle paths of every queried leaf | yes | |
| `pkgDigest`, `paramsDigest`, `ỹ(ρ)` | yes | |
| initial claims `λ·G_S` and `S + λ·G_S` | yes | |
| WHIR query folds `batched_coset` + `fold_leaf` | yes | |
| sumcheck rounds of ZC-F/P/S/G/T/SC-SUM/collapse/WHIR | | yes |
| zero-check final equations | | yes |
| claim batching and claim MLEs | | yes |
| `M̃(ρ, r)` (the `eq_out_lo × eq_out_hi` split) | | yes |
| collapse final identity | | yes |
| WHIR: `β`-batched, OOD, `Constraints`, final poly | | yes |

## Sizing

Not yet measured. The trace cells per ballot are counted for each table and a chunk geometry
is picked under a 48 GB prover budget with the STARK verify share under 0.05 ms per ballot.

## Security

The chunk STARK is accounted through `wardens_circuit::security` at the chunk's trace
shapes (DKT26 and BCHKS25 under the repository's 100-bit bar); `security.rs`'s measured
report is not yet shipped.
