# Upstream record

Vendored from `p3-batch-stark` 0.8.0 (crates.io, Plonky3 commit
`a21e3ed42905040ad49c519e402f018381c12d0c`, `batch-stark/`) with two changes: the quotient-degree
cache described in `crates/wardens-circuit/UPSTREAM-p3-batch-stark.md`, applied unchanged, and
the deadlock fix under "Local fix" below.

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
  normalised). Its hunks are the PR text's, line for line, including that text's whitespace,
  plus those of the local fix below.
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

## Local fix: quotient LDEs outside the parallel loop
Upstream `prove_batch` calls `get_quotient_ldes` inside its parallel loop over instances.
`HidingFriPcs` 0.8.0 holds its RNG spin lock across that call's parallel DFTs, so a rayon worker
waiting on them can steal another instance of the same proof and spin forever on the lock its own
stack holds, which hangs concurrent ballot proving for good. Here the loop computes each
instance's quotient in parallel and its masked LDEs afterwards in instance order, each still
parallel inside. Upstream fixed the lock in `p3-fri` instead (Plonky3 #2368, first released in
0.9.0-rc.1); drop these hunks when upgrading. Regression test:
`crates/wardens-circuit/tests/concurrent_provers.rs`.

```diff
--- upstream/src/prover.rs
+++ vendored/src/prover.rs
@@ -40,7 +40,7 @@
 };
 use crate::transcript::{BatchProverTranscript, BatchShape};
 
-/// Per-instance quotient output: the chunk domains and their committed LDE matrices.
+/// Per-instance quotient output: the chunk domains and their evaluation matrices.
 type InstanceQuotient<SC> = (Vec<Domain<SC>>, Vec<RowMajorMatrix<Val<SC>>>);
 
 /// A single AIR instance bundled with its execution trace, public inputs,
@@ -397,7 +400,7 @@
     // Each instance's quotient chunks are independent, so compute them in
     // parallel. `quotient_values` already parallelises over rows; with many
     // instances this fills the cores that a single instance leaves idle.
-    let per_instance: Result<Vec<InstanceQuotient<SC>>, PcsProverError<SC>> = (0..n_instances)
+    let per_instance: Vec<InstanceQuotient<SC>> = (0..n_instances)
         .into_par_iter()
         .map(|i| {
             let _air_span = info_span!("compute quotient", air_idx = i).entered();
@@ -491,11 +494,7 @@
             let chunk_mats = quotient_domain.split_evals(n_chunks, q_flat);
             let chunk_domains = quotient_domain.split_domains(n_chunks);
 
-            // Compute low-degree extensions of each chunk for commitment.
-            let evals = chunk_domains.iter().zip(chunk_mats).map(|(d, m)| (*d, m));
-            let ldes = pcs.get_quotient_ldes(evals, n_chunks)?;
-
-            Ok((chunk_domains, ldes))
+            (chunk_domains, chunk_mats)
         })
         .collect();
 
@@ -503,14 +502,17 @@
     let mut quotient_chunk_domains = Vec::new();
     let mut quotient_chunk_mats = Vec::new();
     let mut quotient_chunk_ranges = Vec::with_capacity(n_instances);
-    for (chunk_domains, ldes) in
-        per_instance
+    for (i, (chunk_domains, chunk_mats)) in per_instance.into_iter().enumerate() {
+        // Outside the parallel loop: a hiding PCS holds a spin lock across these LDEs' parallel
+        // DFTs, and a worker waiting on them could run another instance that spins on it forever.
+        let evals = chunk_domains.iter().zip(chunk_mats).map(|(d, m)| (*d, m));
+        let ldes = pcs
+            .get_quotient_ldes(evals, num_quotient_chunks[i])
             .inspect_err(|_| transcript.abort())
             .map_err(|source| ProvingError::Pcs {
                 phase: "quotient evaluations",
                 source,
-            })?
-    {
+            })?;
         let start = quotient_chunk_domains.len();
         quotient_chunk_domains.extend(chunk_domains);
         quotient_chunk_mats.extend(ldes);
```
