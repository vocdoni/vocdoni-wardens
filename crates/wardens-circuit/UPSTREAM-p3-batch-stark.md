**batch-stark: infer each instance's quotient degree once, at setup**

`verify_batch` and `prove_batch` call `get_log_num_quotient_chunks_for_domain` for every
instance on every proof. That is a full symbolic evaluation of the AIR, the LogUp constraints
rebuilt from the lookups, and an unmemoized degree walk when the AIR has periodic columns. The
result depends only on the AIR, its degree and the setup's lookups, so it is the same for every
proof. For AIRs with a few thousand constraints it is 68 to 85% of verification time: 3.7 of
5.4 ms on one of our statements and about 13 of 16 ms on another.

This PR records `(base degree bits, log quotient chunks)` per instance in `CommonData`,
computed in `from_airs_and_degrees_with_lookup_budgets`. It uses the verifier's own layout,
lookups and domain. `prove_batch` and `verify_batch` use the cached value when the instance's
degree matches and fall back to the existing inference otherwise, including for `CommonData`
built with `new` or `empty`. The verifier trusts the cache exactly as far as it already trusts
`CommonData::lookups`: both come from the verifier's own setup, never from a proof.

Compatibility: `CommonData` gains a public field, so struct-literal construction outside the
crate breaks; a private field with an accessor would avoid that. Proofs are byte-identical.
Measured: verify from 5.4 to 2.8 ms and from 16.3 to 2.9 ms on our statements.

## Change

```diff
diff --git a/batch-stark/src/common.rs b/batch-stark/src/common.rs
index 1040d4f..ffc6979 100644
--- a/batch-stark/src/common.rs
+++ b/batch-stark/src/common.rs
@@ -70,10 +70,13 @@ pub struct CommonData<SC: SGC> {
     ///
     /// When `None`, no instance uses preprocessed columns.
     pub preprocessed: Option<GlobalPreprocessed<SC>>,
-    /// The lookups used by each STARK instance.
+        /// The lookups used by each STARK instance.
     /// There is one `Lookups<Val<SC>>` per STARK instance.
     /// They are stored in the same order as the STARK instance inputs provided to `new`.
     pub lookups: Vec<Lookups<Val<SC>>>,
+    /// `(base degree bits, log quotient chunks)` per instance, inferred once at setup. Prover
+    /// and verifier use it for an instance at that degree instead of inferring it per proof.
+    pub log_quotient_chunks: Vec<Option<(usize, usize)>>,
 }
 
 /// Prover-exclusive data not shared with the verifier.
@@ -104,9 +107,18 @@ impl<SC: SGC> CommonData<SC> {
         preprocessed: Option<GlobalPreprocessed<SC>>,
         lookups: Vec<Lookups<Val<SC>>>,
     ) -> Self {
-        Self {
+                Self {
             preprocessed,
             lookups,
+            log_quotient_chunks: Vec::new(),
+        }
+    }
+
+    /// The setup's log quotient chunk count of instance `i`, if it was set up at `base_db`.
+    pub fn cached_log_quotient_chunks(&self, i: usize, base_db: usize) -> Option<usize> {
+        match self.log_quotient_chunks.get(i) {
+            Some(&Some((db, chunks))) if db == base_db => Some(chunks),
+            _ => None,
         }
     }
 
@@ -115,9 +127,10 @@ impl<SC: SGC> CommonData<SC> {
     /// Use this when none of your [`Air`] implementations have preprocessed columns or lookups.
     pub fn empty(num_instances: usize) -> Self {
         let lookups = vec![Lookups::default(); num_instances];
-        Self {
+                Self {
             preprocessed: None,
             lookups,
+            log_quotient_chunks: Vec::new(),
         }
     }
 }
@@ -402,10 +415,38 @@ where
             })
             .collect();
 
+                // The verifier's inference, with its layout, run once here instead of on every proof.
+        let log_quotient_chunks = (airs.iter().zip(trace_ext_degree_bits).zip(&lookups))
+            .enumerate()
+            .map(|(i, ((air, &ext_db), lookups))| {
+                let base_db = ext_db - is_zk;
+                let layout = AirLayout {
+                    preprocessed_width: preprocessed
+                        .as_ref()
+                        .and_then(|g| g.instances[i].as_ref().map(|m| m.width))
+                        .unwrap_or(0),
+                    main_width: air.width(),
+                    num_public_values: air.num_public_values(),
+                    num_periodic_columns: air.num_periodic_columns(),
+                    ..Default::default()
+                };
+                let chunks = get_log_num_quotient_chunks_for_domain::<_, SC::Challenge, A, _>(
+                    air,
+                    layout,
+                    pcs.natural_domain_for_degree(1usize << base_db),
+                    lookups,
+                    is_zk,
+                    &lookup_gadget,
+                );
+                Some((base_db, chunks))
+            })
+            .collect();
+
         Ok(Self {
             common: CommonData {
                 preprocessed,
                 lookups,
+                log_quotient_chunks,
             },
             prover_only: ProverOnlyData {
                 preprocessed_prover_data,
diff --git a/batch-stark/src/prover.rs b/batch-stark/src/prover.rs
index 60224f9..aaea433 100644
--- a/batch-stark/src/prover.rs
+++ b/batch-stark/src/prover.rs
@@ -207,16 +207,19 @@ where
             };
 
             // Infer the log of the quotient polynomial degree from symbolic analysis.
-            let lq_chunks =
-                info_span!("infer log of constraint degree", air_idx = i).in_scope(|| {
-                    get_log_num_quotient_chunks_for_domain::<_, SC::Challenge, A, _>(
-                        air,
-                        layout,
-                        pcs.natural_domain_for_degree(degrees[i]),
-                        all_lookups[i],
-                        config.is_zk(),
-                        &lookup_gadget,
-                    )
+                        let lq_chunks = common
+                .cached_log_quotient_chunks(i, log_degrees[i])
+                .unwrap_or_else(|| {
+                    info_span!("infer log of constraint degree", air_idx = i).in_scope(|| {
+                        get_log_num_quotient_chunks_for_domain::<_, SC::Challenge, A, _>(
+                            air,
+                            layout,
+                            pcs.natural_domain_for_degree(degrees[i]),
+                            all_lookups[i],
+                            config.is_zk(),
+                            &lookup_gadget,
+                        )
+                    })
                 });
             // Actual number of quotient chunks (doubled when ZK is enabled).
             let n_chunks = 1 << (lq_chunks + config.is_zk());
diff --git a/batch-stark/src/verifier/mod.rs b/batch-stark/src/verifier/mod.rs
index ef49dab..233f370 100644
--- a/batch-stark/src/verifier/mod.rs
+++ b/batch-stark/src/verifier/mod.rs
@@ -448,16 +448,19 @@ where
             num_periodic_columns: air.num_periodic_columns(),
             ..Default::default()
         };
-        let log_num_chunks =
-            info_span!("infer log of constraint degree", air_idx = i).in_scope(|| {
-                get_log_num_quotient_chunks_for_domain::<_, SC::Challenge, A, _>(
-                    air,
-                    layout,
-                    pcs.natural_domain_for_degree(1usize << base_db),
-                    &all_lookups[i],
-                    config.is_zk(),
-                    &lookup_gadget,
-                )
+                let log_num_chunks = common
+            .cached_log_quotient_chunks(i, base_db)
+            .unwrap_or_else(|| {
+                info_span!("infer log of constraint degree", air_idx = i).in_scope(|| {
+                    get_log_num_quotient_chunks_for_domain::<_, SC::Challenge, A, _>(
+                        air,
+                        layout,
+                        pcs.natural_domain_for_degree(1usize << base_db),
+                        &all_lookups[i],
+                        config.is_zk(),
+                        &lookup_gadget,
+                    )
+                })
             });
         log_num_quotient_chunks.push(log_num_chunks);
 
```
