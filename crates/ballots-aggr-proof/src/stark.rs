//! Batch-STARK glue over the table set: `setup` derives the lookup layout and preprocessed
//! commitment from public data, `prove` and `verify` run p3's batch prover and verifier with
//! table heights fixed by the shard's shape, never read from a proof.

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
use p3_uni_stark::StarkGenericConfig;

use crate::config::{Challenge, Config, MIN_TABLE_HEIGHT, Profile, Val};

#[derive(Debug, thiserror::Error)]
pub enum StarkError {
    #[error("setup failed: {0}")]
    Setup(String),
    #[error("proving failed: {0}")]
    Prove(String),
    #[error("verification failed: {0}")]
    Verify(String),
    #[error("proof or batch shape does not match the expected table heights")]
    Shape,
}

/// Log2 of every extended trace domain. `None` for a height that is not a power of two of at
/// least `MIN_TABLE_HEIGHT`.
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

/// Preprocessed commitment and lookup layout from public data only: prover and verifier each
/// run this and get the same commitment.
pub fn setup<A>(
    cfg: &Config,
    profile: Profile,
    airs: &[A],
    heights: &[usize],
) -> Result<ProverData<Config>, StarkError>
where
    A: Air<InteractionSymbolicBuilder<Val, Challenge>>,
{
    if airs.len() != heights.len() {
        return Err(StarkError::Shape);
    }
    let bits = ext_degree_bits(cfg, heights).ok_or(StarkError::Shape)?;
    for (air, &h) in airs.iter().zip(heights) {
        if BaseAir::<Val>::preprocessed_trace(air).is_some_and(|p| p.height() != h) {
            return Err(StarkError::Shape);
        }
    }
    let budgets = vec![0; airs.len()];
    let pd = ProverData::from_airs_and_degrees_with_lookup_budgets(
        cfg,
        airs,
        &bits,
        &budgets,
        profile.log_blowup,
    )
    .map_err(|e| StarkError::Setup(format!("{e:?}")))?;
    check_bus_widths(&pd.common.lookups).map_err(|e| StarkError::Setup(e.to_string()))?;
    check_multiplicity_height_bound(&pd.common.lookups, heights)
        .map_err(|e| StarkError::Setup(e.to_string()))?;
    Ok(pd)
}

/// Proves `traces` against `pd` from `setup`.
pub fn prove<
    #[cfg(debug_assertions)] A: for<'a> Air<p3_air::DebugConstraintBuilder<'a, Val, Challenge>>
        + Air<InteractionSymbolicBuilder<Val, Challenge>>
        + for<'a> Air<ProverConstraintFolderWithLookups<'a, Config>>
        + Clone,
    #[cfg(not(debug_assertions))] A: Air<InteractionSymbolicBuilder<Val, Challenge>>
        + for<'a> Air<ProverConstraintFolderWithLookups<'a, Config>>
        + Clone,
>(
    cfg: &Config,
    pd: &ProverData<Config>,
    airs: &[A],
    traces: &[RowMajorMatrix<Val>],
    pvs: &[Vec<Val>],
) -> Result<BatchProof<Config>, StarkError> {
    if airs.len() != traces.len() || airs.len() != pvs.len() {
        return Err(StarkError::Shape);
    }
    let heights: Vec<usize> = traces.iter().map(Matrix::height).collect();
    ext_degree_bits(cfg, &heights).ok_or(StarkError::Shape)?;
    let traces: Vec<&RowMajorMatrix<Val>> = traces.iter().collect();
    let instances = StarkInstance::new_multiple(airs, &traces, pvs);
    prove_batch(cfg, &instances, pd).map_err(|e| StarkError::Prove(format!("{e:?}")))
}

/// Verifies against table heights fixed by the verifier.
pub fn verify<A>(
    cfg: &Config,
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
    if airs.len() != heights.len() || airs.len() != pvs.len() {
        return Err(StarkError::Shape);
    }
    if ext_degree_bits(cfg, heights).as_ref() != Some(&proof.degree_bits) {
        return Err(StarkError::Shape);
    }
    verify_batch(cfg, airs, proof, pvs, common).map_err(|e| StarkError::Verify(format!("{e:?}")))
}
