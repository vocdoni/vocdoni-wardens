# ballot-proof-aggr

Plonky3 batch-STARK that aggregates the algebraic checks of
[`ballot-sumcheck-proof`](../ballot-sumcheck-proof) for a chunk of ballots. The verifier runs
the native half (hashing, transcript, Merkle, folds, `ỹ(ρ)`) through
`Prover<WhirPcs>::verify_record`, and the chunk's records are bound to the STARK as
preprocessed columns under the vendored digest mode of `p3-batch-stark`. See
`STATEMENT.md` for the record layout and the table's preprocessed layout, the design spec
`docs/specs/2027-01-01-ballot-proof-aggr-design.md` for the trust model.

The crate is library plus tests; nothing in the protocol reads it. It is not in
`default-members`; build with `-p ballot-proof-aggr`.

## What is in

- `config.rs` — `AGGREGATE_VERSION = 0x81`, `AggrProfile`, `DEFAULT_PROFILE` (chunk size
  `2^7 = 128`, body profile byte `0x01`), `AggrError`.
- `wire.rs` — `AggregateProof { profile, params_digest, chunk_index, count, stark }` encoded as
  `version || postcard(body)`, strict decoder with the memory budget and a canonical re-encode.
- `record_table.rs` — the `RecordTable` AIR: `C = 2^chunk_log2` rows of `record_len + 1`
  preprocessed columns, main column `live_m`, 12 public values. Shape checks on the
  liveness column sit behind `REC-LIVE`.
- `aggregator.rs` — `Aggregator::{new, prove, verify}` and the preprocessed-traces digest
  absorbed through `stark::setup_with_digest`. `REC-DIGEST` gates the digest absorption.
- `groups.rs`, `security.rs` — kill-switch registry and the chunk STARK's proven-bit report
  (placeholder until the trace cells are measured).
