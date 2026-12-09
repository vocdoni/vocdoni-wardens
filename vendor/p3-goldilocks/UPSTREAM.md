# Upstream record

Vendored from `p3-goldilocks` 0.8.0 (crates.io). No arithmetic line is edited; the only changes are
the Poseidon removals below, so that `p3-poseidon1`/`p3-poseidon2` stay out of `Cargo.lock`.

- Upstream `.crate` sha256: `325a854e1232dd1ce270245d9c978b71897c286f072d2fa31740956a800e70c5`
- Exact source difference: `upstream-src.diff` (`diff -ru upstream/src vendored/src`, paths normalised).
- Checked by `scripts/check-vendor.sh`, run from `crates/wardens-circuit/tests/vendor.rs`.

## Removed files
`src/poseidon1.rs`, `src/poseidon2.rs`, `src/bin/`,
`src/aarch64_neon/{poseidon1.rs,poseidon1_asm.rs,poseidon2.rs,poseidon2_asm.rs}`,
`src/wasm32_simd128/poseidon2.rs`, `src/x86_64_avx2/poseidon2.rs`, `src/x86_64_avx512/poseidon2.rs`.

## Edited files (deletions only)
`src/lib.rs`, `src/aarch64_neon/mod.rs`, `src/wasm32_simd128/mod.rs`, `src/x86_64_avx2/mod.rs`,
`src/x86_64_avx512/mod.rs` (the `mod`/`pub use poseidon*` lines), `src/wasm32_simd128/mds.rs`
(the `check_poseidon1` helper and its test).

## Cargo.toml
Rewritten: `publish = false`, no bins, examples or benches, and no `p3-poseidon1`/`p3-poseidon2`
dependencies. The script checks that the `[dependencies]` names equal upstream's minus those two.
`CHANGELOG.md` is byte-identical to upstream.
The crate archive ships no license files; `LICENSE-MIT` and `LICENSE-APACHE` are copied from the Plonky3 repository (MIT OR Apache-2.0, as in `Cargo.toml`).
