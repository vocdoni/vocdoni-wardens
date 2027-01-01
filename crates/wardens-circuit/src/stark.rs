//! Generic batch-STARK engine over the table set. `setup` and `verify` take only the public
//! config, `prove` only the OS-seeded one, so salts are never public and the preprocessed
//! commitment is always rebuilt from public data, never read from a proof.

use p3_air::{Air, BaseAir};
use p3_batch_stark::folder::{
    ProverConstraintFolderWithLookups, VerifierConstraintFolderWithLookups,
};
use p3_batch_stark::{
    BatchProof, CommonData, ProverData, StarkInstance, prove_batch, verify_batch,
};
use p3_lookup::{InteractionSymbolicBuilder, check_bus_widths, check_multiplicity_height_bound};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Hash;
use p3_uni_stark::StarkGenericConfig;

use crate::config::{
    Challenge, Config, ConfigError, MIN_TABLE_HEIGHT, NUM_RANDOM_CODEWORDS, ProverConfig,
    PublicConfig, Val,
};

#[derive(Debug, thiserror::Error)]
pub enum StarkError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("setup failed: {0}")]
    Setup(String),
    #[error("proving failed: {0}")]
    Prove(String),
    #[error("verification failed: {0}")]
    Verify(String),
    #[error("proof or batch shape does not match the expected table heights")]
    Shape,
}

/// Log2 of every extended trace domain; ZK doubles each trace domain. `None` for a height
/// that is not a power of two of at least `MIN_TABLE_HEIGHT`.
fn ext_degree_bits(cfg: &Config, heights: &[usize]) -> Option<Vec<usize>> {
    let zk = cfg.is_zk();
    heights
        .iter()
        .map(|h| {
            (h.is_power_of_two() && *h >= MIN_TABLE_HEIGHT)
                .then(|| h.trailing_zeros() as usize + zk)
        })
        .collect()
}

/// Preprocessed commitment and lookup layout, derived from public data only: prover and
/// verifier each run this and get the same commitment.
pub fn setup<A>(
    cfg: &PublicConfig,
    airs: &[A],
    heights: &[usize],
) -> Result<ProverData<Config>, StarkError>
where
    A: Air<InteractionSymbolicBuilder<Val, Challenge>>,
{
    setup_with_budgets(cfg, airs, heights, &vec![0; airs.len()])
}

/// [`setup`] with a LogUp packing budget per table (0: the free budget, which keeps the
/// quotient chunk count). Also checks the multiplicity height bound `Σ weight·height < p`. Under
/// a compact config the setup keeps the preprocessed traces, which its verifier evaluates.
pub fn setup_with_budgets<A>(
    cfg: &PublicConfig,
    airs: &[A],
    heights: &[usize],
    budgets: &[usize],
) -> Result<ProverData<Config>, StarkError>
where
    A: Air<InteractionSymbolicBuilder<Val, Challenge>>,
{
    let (log_blowup, compact) = (cfg.log_blowup(), cfg.compact());
    let cfg = cfg.inner();
    if airs.len() != heights.len() || airs.len() != budgets.len() {
        return Err(StarkError::Shape);
    }
    let bits = ext_degree_bits(cfg, heights).ok_or(StarkError::Shape)?;
    // batch-stark asserts this instead of returning an error.
    for (air, &h) in airs.iter().zip(heights) {
        if BaseAir::<Val>::preprocessed_trace(air).is_some_and(|p| p.height() != h) {
            return Err(StarkError::Shape);
        }
    }
    let mut pd = ProverData::from_airs_and_degrees_with_lookup_budgets(
        cfg, airs, &bits, budgets, log_blowup,
    )
    .map_err(|e| StarkError::Setup(format!("{e:?}")))?;
    if compact {
        pd.common
            .enable_compact_openings(airs, NUM_RANDOM_CODEWORDS);
    }
    // batch-stark leaves the uniform-width check of every bus to the caller.
    check_bus_widths(&pd.common.lookups).map_err(|e| StarkError::Setup(e.to_string()))?;
    check_multiplicity_height_bound(&pd.common.lookups, heights)
        .map_err(|e| StarkError::Setup(e.to_string()))?;
    Ok(pd)
}

/// Setup that absorbs a caller-supplied 32-byte `digest` in place of the preprocessed PCS
/// commitment. `commit = true` keeps the preprocessed LDE (the quotient needs it); `commit =
/// false` skips `commit_preprocessing` altogether (no LDE, no Merkle), which is what lets a
/// verifier pay no preprocessed setup cost. Compact openings are always on in this mode, so the
/// preprocessed polynomials are never opened through the PCS; the caller must bind their
/// contents through `digest` or the public traces are unbound.
pub fn setup_with_digest<A>(
    cfg: &PublicConfig,
    airs: &[A],
    heights: &[usize],
    budgets: &[usize],
    digest: [u8; 32],
    commit: bool,
) -> Result<ProverData<Config>, StarkError>
where
    A: Air<InteractionSymbolicBuilder<Val, Challenge>>,
{
    let log_blowup = cfg.log_blowup();
    let cfg = cfg.inner();
    if airs.len() != heights.len() || airs.len() != budgets.len() {
        return Err(StarkError::Shape);
    }
    let bits = ext_degree_bits(cfg, heights).ok_or(StarkError::Shape)?;
    for (air, &h) in airs.iter().zip(heights) {
        if BaseAir::<Val>::preprocessed_trace(air).is_some_and(|p| p.height() != h) {
            return Err(StarkError::Shape);
        }
    }
    // `MerkleCap` wraps one 32-byte digest (a power-of-two-length cap) through `Hash`: the
    // PCS commitment type for this config is a Merkle cap.
    let commitment = Hash::<Val, u8, 32>::from(digest).into();
    let pd = ProverData::from_airs_and_degrees_with_digest(
        cfg,
        airs,
        &bits,
        budgets,
        log_blowup,
        NUM_RANDOM_CODEWORDS,
        commitment,
        commit,
    )
    .map_err(|e| StarkError::Setup(format!("{e:?}")))?;
    check_bus_widths(&pd.common.lookups).map_err(|e| StarkError::Setup(e.to_string()))?;
    check_multiplicity_height_bound(&pd.common.lookups, heights)
        .map_err(|e| StarkError::Setup(e.to_string()))?;
    Ok(pd)
}

/// Proves `traces` against `pd` from `setup`.
///
/// Only an OS-seeded config is accepted:
/// ```
/// use wardens_circuit::config::{Config, ProverConfig, Val};
/// use wardens_circuit::stark::{self, StarkError};
/// use wardens_circuit::tables::Table;
/// use p3_batch_stark::{BatchProof, ProverData};
/// use p3_matrix::dense::RowMajorMatrix;
///
/// fn prove(
///     pd: &ProverData<Config>,
///     tables: &[Table],
///     traces: &[RowMajorMatrix<Val>],
///     pvs: &[Vec<Val>],
/// ) -> Result<BatchProof<Config>, StarkError> {
///     stark::prove(&ProverConfig::from_os()?, pd, tables, traces, pvs)
/// }
/// ```
/// The public config, whose salts anyone can recompute, does not type-check:
/// ```compile_fail,E0308
/// use wardens_circuit::config::{Config, PublicConfig, Val};
/// use wardens_circuit::stark::{self, StarkError};
/// use wardens_circuit::tables::Table;
/// use p3_batch_stark::{BatchProof, ProverData};
/// use p3_matrix::dense::RowMajorMatrix;
///
/// fn prove(
///     pd: &ProverData<Config>,
///     tables: &[Table],
///     traces: &[RowMajorMatrix<Val>],
///     pvs: &[Vec<Val>],
/// ) -> Result<BatchProof<Config>, StarkError> {
///     stark::prove(&PublicConfig::new(), pd, tables, traces, pvs)
/// }
/// ```
pub fn prove<
    #[cfg(debug_assertions)] A: for<'a> Air<p3_air::DebugConstraintBuilder<'a, Val, Challenge>>
        + Air<InteractionSymbolicBuilder<Val, Challenge>>
        + for<'a> Air<ProverConstraintFolderWithLookups<'a, Config>>
        + Clone,
    #[cfg(not(debug_assertions))] A: Air<InteractionSymbolicBuilder<Val, Challenge>>
        + for<'a> Air<ProverConstraintFolderWithLookups<'a, Config>>
        + Clone,
>(
    cfg: &ProverConfig,
    pd: &ProverData<Config>,
    airs: &[A],
    traces: &[RowMajorMatrix<Val>],
    pvs: &[Vec<Val>],
) -> Result<BatchProof<Config>, StarkError> {
    if airs.len() != traces.len() || airs.len() != pvs.len() {
        return Err(StarkError::Shape);
    }
    let heights: Vec<usize> = traces.iter().map(Matrix::height).collect();
    ext_degree_bits(cfg.inner(), &heights).ok_or(StarkError::Shape)?;
    let traces: Vec<&RowMajorMatrix<Val>> = traces.iter().collect();
    let instances = StarkInstance::new_multiple(airs, &traces, pvs);
    prove_batch(cfg.inner(), &instances, pd).map_err(|e| StarkError::Prove(format!("{e:?}")))
}

/// Verifies against table heights fixed by the verifier, never taken from the proof.
pub fn verify<A>(
    cfg: &PublicConfig,
    common: &CommonData<Config>,
    airs: &[A],
    heights: &[usize],
    proof: &BatchProof<Config>,
    pvs: &[Vec<Val>],
) -> Result<(), StarkError>
where
    A: Air<InteractionSymbolicBuilder<Val, Challenge>>
        + for<'a> Air<VerifierConstraintFolderWithLookups<'a, Config>>,
{
    let cfg = cfg.inner();
    if airs.len() != heights.len() || airs.len() != pvs.len() {
        return Err(StarkError::Shape);
    }
    if ext_degree_bits(cfg, heights).as_ref() != Some(&proof.degree_bits) {
        return Err(StarkError::Shape);
    }
    verify_batch(cfg, airs, proof, pvs, common).map_err(|e| StarkError::Verify(format!("{e:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::config_with_codewords;
    use crate::toy::{Batch, CUBE_BUS, Consumer, Producer, Sink, Table, push_cube_pair};

    fn cube_batch() -> Batch {
        let mut batch = Batch {
            airs: vec![],
            traces: vec![],
        };
        push_cube_pair(&mut batch, 256);
        batch
    }

    fn proof_bytes(cfg: &ProverConfig, pd: &ProverData<Config>, batch: &Batch) -> Vec<u8> {
        let pvs = vec![vec![]; batch.airs.len()];
        let proof = prove(cfg, pd, &batch.airs, &batch.traces, &pvs).unwrap();
        postcard::to_allocvec(&proof).unwrap()
    }

    #[test]
    fn two_os_proofs_differ() {
        let batch = cube_batch();
        let pd = setup(&PublicConfig::new(), &batch.airs, &batch.heights()).unwrap();
        let a = proof_bytes(&ProverConfig::from_os().unwrap(), &pd, &batch);
        let b = proof_bytes(&ProverConfig::from_os().unwrap(), &pd, &batch);
        assert_ne!(a, b);
    }

    #[test]
    fn seeded_proofs_reproduce() {
        let batch = cube_batch();
        let pd = setup(&PublicConfig::new(), &batch.airs, &batch.heights()).unwrap();
        let a = proof_bytes(&ProverConfig::seeded(7), &pd, &batch);
        let b = proof_bytes(&ProverConfig::seeded(7), &pd, &batch);
        assert_eq!(a, b);
    }

    #[test]
    fn verifier_rejects_wrong_heights() {
        let batch = cube_batch();
        let heights = batch.heights();
        let pd = setup(&PublicConfig::new(), &batch.airs, &heights).unwrap();
        let pvs = vec![vec![]; 2];
        let cfg = ProverConfig::from_os().unwrap();
        let proof = prove(&cfg, &pd, &batch.airs, &batch.traces, &pvs).unwrap();
        // A verifier expecting a taller consumer builds its own AIRs and setup for that height.
        let other = [256, 512];
        let airs = [
            batch.airs[0].clone(),
            Table::Consumer(Consumer { height: 512 }),
        ];
        let vd = setup(&PublicConfig::new(), &airs, &other).unwrap();
        let res = verify(
            &PublicConfig::new(),
            &vd.common,
            &airs,
            &other,
            &proof,
            &pvs,
        );
        assert!(matches!(res, Err(StarkError::Shape)));
    }

    #[test]
    fn setup_refuses_bad_heights_and_lengths() {
        let airs = [Table::Consumer(Consumer { height: 128 })];
        for heights in [&[64][..], &[192], &[], &[256, 256]] {
            let res = setup(&PublicConfig::new(), &airs, heights);
            assert!(matches!(res, Err(StarkError::Shape)), "{heights:?}");
        }
    }

    #[test]
    fn setup_refuses_preprocessed_height_mismatch() {
        let airs = [Table::Producer(Producer { height: 256 })];
        let res = setup(&PublicConfig::new(), &airs, &[128]);
        assert!(matches!(res, Err(StarkError::Shape)));
    }

    #[test]
    fn setup_refuses_mixed_bus_widths() {
        let airs = [
            Table::Producer(Producer { height: 128 }),
            Table::Sink(Sink {
                bus: CUBE_BUS,
                width: 3,
                height: 128,
                used: 128,
            }),
        ];
        let res = setup(&PublicConfig::new(), &airs, &[128, 128]);
        assert!(matches!(res, Err(StarkError::Setup(ref e)) if e.contains("width")));
    }

    #[test]
    fn prove_refuses_mismatched_inputs() {
        let batch = cube_batch();
        let pd = setup(&PublicConfig::new(), &batch.airs, &batch.heights()).unwrap();
        let cfg = ProverConfig::seeded(1);
        let res = prove(&cfg, &pd, &batch.airs, &batch.traces, &[vec![]]);
        assert!(matches!(res, Err(StarkError::Shape)));
        let res = prove(
            &cfg,
            &pd,
            &batch.airs[..1],
            &batch.traces,
            &[vec![], vec![]],
        );
        assert!(matches!(res, Err(StarkError::Shape)));
    }

    #[test]
    fn prove_refuses_fewer_codewords_than_the_extension_degree() {
        let batch = cube_batch();
        let pd = setup(&PublicConfig::new(), &batch.airs, &batch.heights()).unwrap();
        let pvs = vec![vec![]; 2];
        let res = prove(
            &config_with_codewords(1),
            &pd,
            &batch.airs,
            &batch.traces,
            &pvs,
        );
        assert!(matches!(res, Err(StarkError::Prove(ref e)) if e.contains("RandomCodewords")));
    }
}
