# Upstream record

Vendored from `p3-batch-stark` 0.8.0 (crates.io, Plonky3 commit
`a21e3ed42905040ad49c519e402f018381c12d0c`, `batch-stark/`) with one change: the quotient-degree
cache described in `crates/wardens-circuit/UPSTREAM-p3-batch-stark.md`, applied unchanged.

Why: `verify_batch` re-infers each instance's quotient degree (a symbolic walk of the AIR and its
LogUp constraints) on every proof, which is most of a ballot verification. The patch computes it
once in `ProverData::from_airs_and_degrees_with_lookup_budgets` and stores it in
`CommonData::log_quotient_chunks`; prover and verifier use it when the instance's degree matches
and fall back to the inference otherwise. The cache comes from the verifier's own setup, as
`CommonData::lookups` does, never from a proof. Proofs are byte-identical with and without it.
Drop this copy once a released `p3-batch-stark` carries the change.

- Upstream `.crate` sha256: `3de9ea6d9df5aaa3bcd70a2deb1be64b88281f0908f7b5032079dc1b1b1ead02`
  (the `Cargo.lock` checksum of the registry crate).
- Exact source difference: `upstream-src.diff` (`diff -ru upstream/src vendored/src`, paths
  normalised). Its hunks are the PR text's, line for line, including that text's whitespace.
- Checked by `scripts/check-vendor.sh`, run from `crates/wardens-circuit/tests/vendor.rs`.

## Edited files
`src/common.rs`, `src/prover.rs`, `src/verifier/mod.rs`. No file is added or removed.

## Cargo.toml
Upstream's normalised manifest with `publish = false` and without its `[[test]]`, `[[bench]]` and
dev-dependencies (none of those files are vendored). The script checks that the dependency names
and the features equal upstream's. `CHANGELOG.md` and `README.md` (the crate doc, included by
`src/lib.rs`) are byte-identical to upstream. The crate archive ships no license files;
`LICENSE-MIT` and `LICENSE-APACHE` are copied from the Plonky3 repository (MIT OR Apache-2.0, as in
`Cargo.toml`), the same texts as `vendor/p3-goldilocks`.
