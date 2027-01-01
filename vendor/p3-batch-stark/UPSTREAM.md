# Upstream record

Vendored from `p3-batch-stark` 0.8.0 (crates.io, Plonky3 commit
`a21e3ed42905040ad49c519e402f018381c12d0c`, `batch-stark/`) with four changes: the
quotient-degree cache described in `crates/wardens-circuit/UPSTREAM-p3-batch-stark.md`, applied
unchanged, the deadlock fix under "Local fix" below, the compact openings of ballot suite 0xB7
under "Local change: compact openings" below and the preprocessed digest mode under "Local
change: preprocessed digest mode" below.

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
  normalised). With the compact-openings diff below undone, its hunks are the PR text's, line for
  line, including that text's whitespace, plus those of the local fix below.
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

## Local change: compact openings (ballot suite 0xB7)
`CommonData::enable_compact_openings` switches a batch to two PCS bookkeeping changes; without it
the prover and verifier run upstream's flow unchanged, which earlier ballot proofs (0xB5, 0xB6)
and complaint proofs need. The verifier's setup decides, never the proof.

- The prover commits each instance's quotient chunks as one matrix (their LDEs side by side, each
  chunk's random columns kept), so the proof carries one salt and one opened row per instance
  instead of one per chunk. The verifier checks the row's exact width and splits it back.
- The preprocessed traces are not opened. Their commitment is still absorbed in the transcript;
  the verifier keeps the public traces from its setup and evaluates at `zeta` (and its next
  point) the polynomial the hiding PCS commits, of degree `< 2h` with zero rows interleaved, and
  refuses a `zeta` inside that domain. It checks each preprocessed trace's degree bits against the
  proof's, as the skipped round does, and that domain against twice the trace's height.

The hunks of this change and the preprocessed digest mode below live in a single ` ```diff
compact ` block after the next section; `scripts/check-vendor.sh` undoes that one block before
comparing the rest of the tree against upstream plus the cache patch and the local fix.

## Local change: preprocessed digest mode
`ProverData::from_airs_and_degrees_with_digest` absorbs a caller-supplied 32-byte digest into
the transcript in place of the PCS preprocessed commitment and lets the verifier skip
`commit_preprocessing` for its preprocessed traces, while the prover still commits (the quotient
needs the preprocessed LDE). Compact openings are always on in this mode, so the preprocessed
polynomials are never opened through the PCS. The existing `enable_compact_openings` and
`from_airs_and_degrees_with_lookup_budgets` keep their signatures and behaviour: ballot suite
0xB7 runs unchanged, with byte-identical proofs and transcripts.

- Why: without it the verifier would LDE and hash `C · record_len · 2^{log_blowup + 1}` Goldilocks
  elements per aggregate chunk to recompute the preprocessed commitment, spending the whole
  per-ballot verify share before any algebra (spec audit finding F1 / ruling R3).
- What: a new public constructor on `ProverData` plus a private helper that the existing public
  constructor also calls, so the two paths stay one code body. `prover.rs`, `verifier/mod.rs`
  and `transcript.rs` are not edited: they already absorb `GlobalPreprocessed.commitment`, so
  setting that field to the caller's digest suffices on both sides.
- Soundness: under compact openings the preprocessed polynomials are never opened through the
  PCS; the verifier evaluates the public preprocessed traces itself at the OOD point. The digest
  binds the statement to the transcript as the PCS commitment did: if a verifier holds a
  different preprocessed trace, its digest differs (or its algebra diverges) and the proof is
  refused. The caller derives the digest from every preprocessed trace's contents or the public
  traces are unbound.

The hunks of both local changes are inside the ` ```diff compact ` block below, which the script
undoes as one patch.

```diff compact
diff -ru base/src/common.rs vendored/src/common.rs
--- base/src/common.rs
+++ vendored/src/common.rs
@@ -10,12 +10,13 @@
 use alloc::vec;
 use alloc::vec::Vec;
 
-use p3_air::Air;
 use p3_air::symbolic::{AirLayout, SymbolicExpressionExt};
+use p3_air::{Air, BaseAir};
 use p3_commit::{Pcs, PolynomialSpace, UnivariateStarkPcs};
 use p3_field::{Algebra, BasedVectorSpace};
 use p3_lookup::{InteractionSymbolicBuilder, LogUpGadget, Lookups};
 use p3_matrix::Matrix;
+use p3_matrix::dense::RowMajorMatrix;
 use p3_uni_stark::Val;
 use p3_util::log2_strict_usize;
 
@@ -77,6 +78,17 @@
     /// `(base degree bits, log quotient chunks)` per instance, inferred once at setup. Prover
     /// and verifier use it for an instance at that degree instead of inferring it per proof.
     pub log_quotient_chunks: Vec<Option<(usize, usize)>>,
+    /// Compact openings ([`CompactOpenings`]) when set; upstream's otherwise.
+    pub compact: Option<CompactOpenings<Val<SC>>>,
+}
+
+/// A batch whose prover commits each instance's quotient chunks as one matrix and opens no
+/// preprocessed trace: the verifier evaluates the public traces it keeps here at the OOD point.
+pub struct CompactOpenings<F> {
+    /// Instance `i`'s preprocessed trace, `None` where it has none.
+    pub preprocessed: Vec<Option<RowMajorMatrix<F>>>,
+    /// Random columns the hiding PCS adds to every quotient chunk.
+    pub random_codewords: usize,
 }
 
 /// Prover-exclusive data not shared with the verifier.
@@ -111,9 +123,32 @@
             preprocessed,
             lookups,
             log_quotient_chunks: Vec::new(),
+            compact: None,
         }
     }
 
+    /// Switches this batch to compact openings, keeping each AIR's preprocessed trace for the
+    /// verifier. The preprocessed commitment is still absorbed into the transcript.
+    pub fn enable_compact_openings<A: BaseAir<Val<SC>>>(
+        &mut self,
+        airs: &[A],
+        random_codewords: usize,
+    ) {
+        let preprocessed = (airs.iter().enumerate())
+            .map(|(i, air)| {
+                let meta = self
+                    .preprocessed
+                    .as_ref()
+                    .and_then(|g| g.instances[i].as_ref());
+                meta.and(air.preprocessed_trace())
+            })
+            .collect();
+        self.compact = Some(CompactOpenings {
+            preprocessed,
+            random_codewords,
+        });
+    }
+
     /// The setup's log quotient chunk count of instance `i`, if it was set up at `base_db`.
     pub fn cached_log_quotient_chunks(&self, i: usize, base_db: usize) -> Option<usize> {
         match self.log_quotient_chunks.get(i) {
@@ -131,6 +166,7 @@
             preprocessed: None,
             lookups,
             log_quotient_chunks: Vec::new(),
+            compact: None,
         }
     }
 }
@@ -251,6 +287,68 @@
         SymbolicExpressionExt<Val<SC>, SC::Challenge>: Algebra<SC::Challenge>,
         A: Air<InteractionSymbolicBuilder<Val<SC>, SC::Challenge>>,
     {
+        Self::from_airs_and_degrees_impl(
+            config,
+            airs,
+            trace_ext_degree_bits,
+            lookup_budget_overrides,
+            log_blowup,
+            None,
+        )
+    }
+
+    /// As [`Self::from_airs_and_degrees_with_lookup_budgets`], but the transcript absorbs the
+    /// caller-supplied `digest` in place of the PCS's preprocessed commitment, and the verifier
+    /// can skip the preprocessed LDE.
+    ///
+    /// The prover calls this with `commit = true`: the quotient needs the preprocessed LDE, so
+    /// the PCS still commits; its commitment is dropped and `digest` replaces it. The verifier
+    /// calls it with `commit = false`: `commit_preprocessing` is skipped entirely (no LDE, no
+    /// Merkle), and `digest` is what the transcript absorbs. Compact openings are always on, so
+    /// the preprocessed polynomials are never opened through the PCS; the caller must derive
+    /// `digest` from every preprocessed trace's contents or the public traces are unbound.
+    pub fn from_airs_and_degrees_with_digest<A>(
+        config: &SC,
+        airs: &[A],
+        trace_ext_degree_bits: &[usize],
+        lookup_budget_overrides: &[usize],
+        log_blowup: usize,
+        random_codewords: usize,
+        digest: Commitment<SC>,
+        commit: bool,
+    ) -> Result<Self, ProvingError<PcsProverError<SC>>>
+    where
+        SymbolicExpressionExt<Val<SC>, SC::Challenge>: Algebra<SC::Challenge>,
+        A: Air<InteractionSymbolicBuilder<Val<SC>, SC::Challenge>>,
+    {
+        Self::from_airs_and_degrees_impl(
+            config,
+            airs,
+            trace_ext_degree_bits,
+            lookup_budget_overrides,
+            log_blowup,
+            Some(DigestMode {
+                digest,
+                commit,
+                random_codewords,
+            }),
+        )
+    }
+
+    /// Shared body of the two public constructors. `digest_mode = None` reproduces the upstream
+    /// flow (commit the preprocessed traces, absorb the PCS commitment, no compact openings).
+    fn from_airs_and_degrees_impl<A>(
+        config: &SC,
+        airs: &[A],
+        trace_ext_degree_bits: &[usize],
+        lookup_budget_overrides: &[usize],
+        log_blowup: usize,
+        digest_mode: Option<DigestMode<SC>>,
+    ) -> Result<Self, ProvingError<PcsProverError<SC>>>
+    where
+        SymbolicExpressionExt<Val<SC>, SC::Challenge>: Algebra<SC::Challenge>,
+        A: Air<InteractionSymbolicBuilder<Val<SC>, SC::Challenge>>,
+    {
         assert_eq!(
             airs.len(),
             trace_ext_degree_bits.len(),
@@ -308,23 +406,50 @@
             }));
         }
 
-        let (preprocessed, preprocessed_prover_data) = if domains_and_traces.is_empty() {
-            (None, None)
-        } else {
-            let (commitment, prover_data) =
-                pcs.commit_preprocessing(domains_and_traces)
-                    .map_err(|source| ProvingError::Pcs {
-                        phase: "preprocessing commitment",
-                        source,
+        // Digest mode may skip the PCS commit (verifier) but always absorbs `digest`; upstream
+        // commits every preprocessed trace and absorbs the PCS commitment.
+        let (preprocessed, preprocessed_prover_data) = match &digest_mode {
+            None if domains_and_traces.is_empty() => (None, None),
+            None => {
+                let (commitment, prover_data) =
+                    pcs.commit_preprocessing(domains_and_traces).map_err(|source| {
+                        ProvingError::Pcs {
+                            phase: "preprocessing commitment",
+                            source,
+                        }
                     })?;
-            (
-                Some(GlobalPreprocessed {
-                    commitment,
-                    instances: instances_meta,
-                    matrix_to_instance,
-                }),
-                Some(prover_data),
-            )
+                (
+                    Some(GlobalPreprocessed {
+                        commitment,
+                        instances: instances_meta,
+                        matrix_to_instance,
+                    }),
+                    Some(prover_data),
+                )
+            }
+            Some(dm) => {
+                let prover_data = if dm.commit && !domains_and_traces.is_empty() {
+                    // The PCS commitment is dropped; `digest` is what the transcript absorbs.
+                    let (_commitment, prover_data) =
+                        pcs.commit_preprocessing(domains_and_traces).map_err(|source| {
+                            ProvingError::Pcs {
+                                phase: "preprocessing commitment",
+                                source,
+                            }
+                        })?;
+                    Some(prover_data)
+                } else {
+                    None
+                };
+                (
+                    Some(GlobalPreprocessed {
+                        commitment: dm.digest.clone(),
+                        instances: instances_meta,
+                        matrix_to_instance,
+                    }),
+                    prover_data,
+                )
+            }
         };
 
         // Build each AIR's lookups, then fold same-bus globals into shared columns.
@@ -442,11 +567,32 @@
             })
             .collect();
 
+        // Digest mode always opens through compact openings: the preprocessed polynomials are
+        // never opened through the PCS, and the verifier evaluates the public traces it kept.
+        let compact = digest_mode.map(|dm| {
+            let preprocessed = airs
+                .iter()
+                .enumerate()
+                .map(|(i, air)| {
+                    let has_meta = preprocessed
+                        .as_ref()
+                        .and_then(|g| g.instances.get(i).and_then(|m| m.as_ref()))
+                        .is_some();
+                    has_meta.then(|| air.preprocessed_trace()).flatten()
+                })
+                .collect();
+            CompactOpenings {
+                preprocessed,
+                random_codewords: dm.random_codewords,
+            }
+        });
+
         Ok(Self {
             common: CommonData {
                 preprocessed,
                 lookups,
                 log_quotient_chunks,
+                compact,
             },
             prover_only: ProverOnlyData {
                 preprocessed_prover_data,
@@ -454,3 +600,10 @@
         })
     }
 }
+
+/// Configuration of [`ProverData::from_airs_and_degrees_with_digest`].
+struct DigestMode<SC: SGC> {
+    digest: Commitment<SC>,
+    commit: bool,
+    random_codewords: usize,
+}
diff -ru base/src/prover.rs vendored/src/prover.rs
--- base/src/prover.rs
+++ vendored/src/prover.rs
@@ -499,6 +499,7 @@
         .collect();
 
     // Concatenate in instance order so the commit layout stays deterministic.
+    let compact = common.compact.is_some();
     let mut quotient_chunk_domains = Vec::new();
     let mut quotient_chunk_mats = Vec::new();
     let mut quotient_chunk_ranges = Vec::with_capacity(n_instances);
@@ -515,6 +516,12 @@
             })?;
         let start = quotient_chunk_domains.len();
         quotient_chunk_domains.extend(chunk_domains);
+        if compact {
+            // One matrix per instance: its chunks' LDEs side by side, random columns included.
+            quotient_chunk_mats.push(hconcat(ldes));
+            quotient_chunk_ranges.push((i, i + 1));
+            continue;
+        }
         quotient_chunk_mats.extend(ldes);
         let end = quotient_chunk_domains.len();
         quotient_chunk_ranges.push((start, end));
@@ -602,7 +609,8 @@
 
         // Round 3 (optional): preprocessed columns. Open at zeta, and also
         // at the next-row point if the AIR reads preprocessed next-row columns.
-        if let Some(global) = &common.preprocessed {
+        // Compact openings leave them to the verifier, which holds the public traces.
+        if let Some(global) = common.preprocessed.as_ref().filter(|_| !compact) {
             let preprocessed_prover_data = prover_data
                 .prover_only
                 .preprocessed_prover_data
@@ -653,6 +661,7 @@
                 common
                     .preprocessed
                     .as_ref()
+                    .filter(|_| !compact)
                     .map(|_| opening_layout.preprocessed),
             )
         })
@@ -669,7 +678,7 @@
     // Parse opened values into per-instance structures
 
     // Permutation round follows preprocessed (if present), else takes its slot.
-    let permutation_idx = if common.preprocessed.is_some() {
+    let permutation_idx = if common.preprocessed.is_some() && !compact {
         opening_layout.preprocessed + 1
     } else {
         opening_layout.preprocessed
@@ -685,6 +694,7 @@
     let preprocessed_openings = common
         .preprocessed
         .as_ref()
+        .filter(|_| !compact)
         .map(|_| &opened_values[opening_layout.preprocessed]);
 
     // Iterator over permutation opened values (one per instance with lookups).
@@ -1080,3 +1090,19 @@
 
     result
 }
+
+/// The rows of `mats`, all of one height, side by side. Each input is dropped once copied, so the
+/// peak is the output and one input.
+fn hconcat<F: Clone + Default + Send + Sync>(mats: Vec<RowMajorMatrix<F>>) -> RowMajorMatrix<F> {
+    let width = mats.iter().map(|m| m.width).sum();
+    let height = mats.first().map_or(0, |m| m.height());
+    let mut values = vec![F::default(); width * height];
+    let mut at = 0;
+    for m in mats {
+        for (out, row) in values.chunks_exact_mut(width).zip(m.values.chunks_exact(m.width)) {
+            out[at..at + m.width].clone_from_slice(row);
+        }
+        at += m.width;
+    }
+    RowMajorMatrix::new(values, width)
+}
diff -ru base/src/verifier/mod.rs vendored/src/verifier/mod.rs
--- base/src/verifier/mod.rs
+++ vendored/src/verifier/mod.rs
@@ -10,7 +10,9 @@
 use p3_commit::{
     CommitmentWithOpeningPoints, Pcs, PeriodicColumns, PolynomialSpace, UnivariateStarkPcs,
 };
-use p3_field::{Algebra, BasedVectorSpace, ExtensionField, PrimeCharacteristicRing, PrimeField64};
+use p3_field::{
+    Algebra, BasedVectorSpace, ExtensionField, Field, PrimeCharacteristicRing, PrimeField64,
+};
 use p3_lookup::logup::LogUpGadget;
 use p3_lookup::{
     InteractionSymbolicBuilder, LookupError, LookupProtocol, check_multiplicity_height_bound,
@@ -119,6 +121,18 @@
     let is_zk = config.is_zk();
     let mut coms_to_verify = vec![];
 
+    // Compact openings skip the preprocessed round, so they check its metadata here.
+    if let (Some(_), Some(global)) = (&common.compact, &common.preprocessed) {
+        for (i, meta) in global.instances.iter().enumerate() {
+            if meta
+                .as_ref()
+                .is_some_and(|m| degree_bits.get(i) != Some(&m.degree_bits))
+            {
+                return Err(InvalidProofShapeError::PreprocessedMetadataMismatch { air: i }.into());
+            }
+        }
+    }
+
     // Trace round: per instance, open at zeta and zeta_next.
     //
     // The extended domain size is `1 << degree_bits[i]`, gated by `validate_degree_bits` so
@@ -236,6 +250,17 @@
         let inst_qcs = &opened_values.instances[i]
             .base_opened_values
             .quotient_chunks;
+        if common.compact.is_some() {
+            // One matrix of all chunks, all on the same domain; the row is checked in full.
+            let (Some(d), [vals]) = (domains.first(), inst_qcs.as_slice()) else {
+                return Err(VerificationError::from(
+                    InvalidProofShapeError::QuotientDomainsCountMismatch { air: i },
+                )
+                .into());
+            };
+            qc_round.push((*d, vec![(zeta, vals.clone())]));
+            continue;
+        }
         for (d, vals) in zip_eq(
             domains.iter(),
             inst_qcs,
@@ -250,8 +275,13 @@
 
     // Preprocessed rounds: a single global commitment with one matrix per
     // instance that has preprocessed columns.
-    let preprocessed_index = common.preprocessed.as_ref().map(|_| coms_to_verify.len());
-    if let Some(global) = &common.preprocessed {
+    // Compact openings open no preprocessed trace: the verifier evaluates the public ones.
+    let opened_preprocessed = common
+        .preprocessed
+        .as_ref()
+        .filter(|_| common.compact.is_none());
+    let preprocessed_index = opened_preprocessed.map(|_| coms_to_verify.len());
+    if let Some(global) = opened_preprocessed {
         let mut pre_round = Vec::new();
 
         for (matrix_index, &inst_idx) in global.matrix_to_instance.iter().enumerate() {
@@ -518,7 +548,20 @@
 
         // Validate quotient chunks structure
         let n_chunks = num_quotient_chunks[i];
-        if inst_base_opened_vals.quotient_chunks.len() != n_chunks {
+        if let Some(compact) = &common.compact {
+            // One row: each chunk's `DIMENSION` values and random values, but the last chunk's
+            // random values, which the PCS proof carries.
+            let per_chunk = Challenge::<SC>::DIMENSION + compact.random_codewords;
+            let want = n_chunks * per_chunk - compact.random_codewords;
+            match inst_base_opened_vals.quotient_chunks.as_slice() {
+                [row] if row.len() == want => {}
+                _ => {
+                    return Err(
+                        InvalidProofShapeError::QuotientChunkDimensionMismatch { air: i }.into(),
+                    );
+                }
+            }
+        } else if inst_base_opened_vals.quotient_chunks.len() != n_chunks {
             return Err(InvalidProofShapeError::QuotientChunksCountMismatch {
                 air: i,
                 expected: n_chunks,
@@ -527,7 +570,9 @@
             .into());
         }
 
-        for chunk in &inst_base_opened_vals.quotient_chunks {
+        for chunk in
+            (inst_base_opened_vals.quotient_chunks.iter()).filter(|_| common.compact.is_none())
+        {
             if chunk.len() != Challenge::<SC>::DIMENSION {
                 return Err(
                     InvalidProofShapeError::QuotientChunkDimensionMismatch { air: i }.into(),
@@ -556,6 +601,12 @@
         let pre_w = preprocessed_widths[i];
         let pre_next_used = !airs[i].preprocessed_next_row_columns().is_empty();
         match &inst_base_opened_vals.preprocessed {
+            Some(_) if common.compact.is_some() => {
+                return Err(
+                    InvalidProofShapeError::UnexpectedPreprocessedValues { air: Some(i) }.into(),
+                );
+            }
+            None if common.compact.is_some() => {}
             Some(_) if pre_w == 0 => {
                 return Err(
                     InvalidProofShapeError::UnexpectedPreprocessedValues { air: Some(i) }.into(),
@@ -729,13 +780,21 @@
         let qc_domains = &quotient_domains[i];
 
         // Recompose quotient(zeta) from chunks using utility function.
-        let quotient = recompose_quotient_from_chunks::<SC>(
-            qc_domains,
-            &opened_values.instances[i]
-                .base_opened_values
-                .quotient_chunks,
-            zeta,
-        );
+        let opened_chunks = &opened_values.instances[i]
+            .base_opened_values
+            .quotient_chunks;
+        let split_chunks;
+        let chunks = match &common.compact {
+            Some(c) => {
+                let per_chunk = Challenge::<SC>::DIMENSION + c.random_codewords;
+                split_chunks = (opened_chunks[0].chunks(per_chunk))
+                    .map(|v| v[..Challenge::<SC>::DIMENSION].to_vec())
+                    .collect::<Vec<_>>();
+                &split_chunks
+            }
+            None => opened_chunks,
+        };
+        let quotient = recompose_quotient_from_chunks::<SC>(qc_domains, chunks, zeta);
 
         // Recompose permutation openings into extension-field columns.
         //
@@ -784,11 +843,37 @@
                 &trace_next_zeros
             }
         };
+        // Compact openings: the committed zero-interleaved polynomials at zeta (and zeta's
+        // next point), from the public traces the setup kept.
+        let compact_pre = match (&common.compact, &common.preprocessed) {
+            (Some(c), Some(global)) => match (&c.preprocessed[i], &global.instances[i]) {
+                (Some(trace), Some(meta)) => {
+                    let dom = pcs.natural_domain_for_degree(1 << meta.degree_bits);
+                    let local = interleaved_at::<SC>(trace, dom, zeta, i)?;
+                    let next = match airs[i].preprocessed_next_row_columns().is_empty() {
+                        true => None,
+                        false => {
+                            let zeta_next = trace_domains[i]
+                                .next_point(zeta)
+                                .ok_or(VerificationError::NextPointUnavailable)?;
+                            Some(interleaved_at::<SC>(trace, dom, zeta_next, i)?)
+                        }
+                    };
+                    Some((local, next))
+                }
+                _ => None,
+            },
+            _ => None,
+        };
         let pre_next_zeros;
-        let pre_next_ref = match opened_values.instances[i]
-            .base_opened_values
-            .preprocessed_next()
-        {
+        let pre_next_ref = match compact_pre.as_ref().map_or_else(
+            || {
+                opened_values.instances[i]
+                    .base_opened_values
+                    .preprocessed_next()
+            },
+            |(_, next)| next.as_deref(),
+        ) {
             Some(v) => v,
             None => {
                 pre_next_zeros = SC::Challenge::zero_vec(preprocessed_widths[i]);
@@ -806,10 +891,14 @@
         let verifier_data = VerifierData {
             trace_local: &opened_values.instances[i].base_opened_values.trace_local,
             trace_next: trace_next_ref,
-            preprocessed_local: opened_values.instances[i]
-                .base_opened_values
-                .preprocessed_local()
-                .unwrap_or(&[]),
+            preprocessed_local: compact_pre.as_ref().map_or_else(
+                || {
+                    (opened_values.instances[i].base_opened_values)
+                        .preprocessed_local()
+                        .unwrap_or(&[])
+                },
+                |(local, _)| local.as_slice(),
+            ),
             preprocessed_next: pre_next_ref,
             permutation_local: &perm_local_ext,
             permutation_next: &perm_next_ext,
@@ -847,3 +936,43 @@
 
     Ok(())
 }
+
+/// The polynomial the hiding PCS commits for instance `air`'s `trace` on `dom` (size `2h`, trace
+/// rows on the even points, zeros on the odd ones), at `point`: barycentric over `dom`, `point`
+/// outside it.
+fn interleaved_at<SC: SGC>(
+    trace: &p3_matrix::dense::RowMajorMatrix<Val<SC>>,
+    dom: Domain<SC>,
+    point: Challenge<SC>,
+    air: usize,
+) -> Result<Vec<Challenge<SC>>, VerificationError<PcsError<SC>>> {
+    let z = dom.vanishing_poly_at_point(point);
+    if z == Challenge::<SC>::ZERO {
+        return Err(VerificationError::OodPointInDomain);
+    }
+    let g = dom
+        .next_point(Challenge::<SC>::ONE)
+        .ok_or(VerificationError::NextPointUnavailable)?;
+    let g2 = g.square();
+    let width = trace.width;
+    if width == 0 {
+        return Ok(vec![]);
+    }
+    let h = trace.values.len() / width;
+    if dom.size() != 2 * h {
+        return Err(InvalidProofShapeError::PreprocessedMetadataMismatch { air }.into());
+    }
+    // `x_i = g^(2i)` holds row `i`; its weight is `z·x_i / (2h·(point − x_i))`.
+    let xs: Vec<Challenge<SC>> = g2.powers().take(h).collect();
+    let dens: Vec<Challenge<SC>> = xs.iter().map(|&x| point - x).collect();
+    let invs = p3_field::batch_multiplicative_inverse(&dens);
+    let scale = z * Challenge::<SC>::from_usize(2 * h).inverse();
+    let mut out = Challenge::<SC>::zero_vec(width);
+    for (row, (&x, &inv)) in trace.values.chunks_exact(width).zip(xs.iter().zip(&invs)) {
+        let w = scale * x * inv;
+        for (o, &v) in out.iter_mut().zip(row) {
+            *o += w * v;
+        }
+    }
+    Ok(out)
+}
```
