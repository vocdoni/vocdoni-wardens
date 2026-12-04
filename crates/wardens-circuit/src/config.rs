//! Zero-knowledge STARK configuration: Goldilocks with its quadratic extension, hiding FRI and
//! salted Merkle trees, BLAKE3 for both the Merkle tree and Fiat-Shamir. No Poseidon anywhere.

use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::Goldilocks;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand::rngs::StdRng;
use zeroize::Zeroizing;

pub type Val = Goldilocks;
pub type Challenge = BinomialExtensionField<Val, 2>;
pub type Dft = Radix2DitParallel<Val>;
pub type FieldHash = SerializingHasher<Blake3>;
pub type Compress = CompressionFunctionFromHasher<Blake3, 2, 32>;
/// Leaves are salted with `SALT_ELEMS` Goldilocks elements (128 bits).
pub type Mmcs = MerkleTreeHidingMmcs<Val, u8, FieldHash, Compress, StdRng, 2, 32, SALT_ELEMS>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, Mmcs>;
pub type Challenger = SerializingChallenger64<Val, HashChallenger<u8, Blake3, 32>>;
pub type Pcs = HidingFriPcs<Val, Dft, Mmcs, ChallengeMmcs, StdRng>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;

pub const LOG_BLOWUP: usize = 3;
pub const NUM_QUERIES: usize = 34;
pub const POW_BITS: usize = 0;
/// p3-fri 0.8.0 rejects fewer than `Challenge::DIMENSION` random codewords.
pub const NUM_RANDOM_CODEWORDS: usize = 2;
pub const SALT_ELEMS: usize = 2;
/// The hiding budget needs `height >= 2 * (NUM_QUERIES + 2 * opening points)` per table.
pub const MIN_TABLE_HEIGHT: usize = 128;

/// Seed of the public setup config. Preprocessed traces are public and the verifier must
/// rebuild their commitment, so its salts come from this fixed value, never from the OS.
const PUBLIC_SETUP_SEED: [u8; 32] = *b"vocdoni-wardens-stark v1 setup\0\0";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("OS randomness unavailable: {0}")]
    Entropy(getrandom::Error),
}

pub const fn fri_parameters<M>(mmcs: M) -> FriParameters<M> {
    FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: NUM_QUERIES,
        batch_proof_of_work_bits: POW_BITS,
        commit_proof_of_work_bits: POW_BITS,
        query_proof_of_work_bits: POW_BITS,
        mmcs,
    }
}

fn config_from_seeds(mmcs_seed: [u8; 32], pcs_seed: [u8; 32], codewords: usize) -> Config {
    let mmcs = Mmcs::new(
        FieldHash::new(Blake3),
        Compress::new(Blake3),
        0,
        StdRng::from_seed(mmcs_seed),
    );
    let fri = fri_parameters(ChallengeMmcs::new(mmcs.clone()));
    let pcs = Pcs::new(
        Dft::default(),
        mmcs,
        fri,
        codewords,
        StdRng::from_seed(pcs_seed),
    );
    Config::new(pcs, Challenger::from_hasher(vec![], Blake3))
}

/// The only config `stark::prove` accepts: Merkle salts and random codewords come from OS
/// randomness (`crypto.getRandomValues` in the browser), fresh for every proof.
pub struct ProverConfig(Config);

/// Config for committing the public preprocessed traces and for verifying. Its seeds are public,
/// so proving with it would break zero knowledge; the type keeps it out of `stark::prove`.
pub struct PublicConfig(Config);

impl ProverConfig {
    /// Draws two independent seeds, one for the Merkle salts and one for the PCS codewords.
    pub fn from_os() -> Result<Self, ConfigError> {
        let mut seeds = Zeroizing::new([[0u8; 32]; 2]);
        for seed in seeds.iter_mut() {
            getrandom::fill(seed).map_err(ConfigError::Entropy)?;
        }
        Ok(Self(config_from_seeds(
            seeds[0],
            seeds[1],
            NUM_RANDOM_CODEWORDS,
        )))
    }

    /// Deterministic prover config, for reproducible tests only.
    #[cfg(test)]
    pub(crate) fn seeded(seed: u64) -> Self {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&seed.to_le_bytes());
        let mut t = s;
        t[31] = 1;
        Self(config_from_seeds(s, t, NUM_RANDOM_CODEWORDS))
    }

    pub(crate) const fn inner(&self) -> &Config {
        &self.0
    }
}

impl PublicConfig {
    pub fn new() -> Self {
        Self(config_from_seeds(
            PUBLIC_SETUP_SEED,
            PUBLIC_SETUP_SEED,
            NUM_RANDOM_CODEWORDS,
        ))
    }

    pub(crate) const fn inner(&self) -> &Config {
        &self.0
    }
}

impl Default for PublicConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Seeded prover config with `n` random codewords, to show that hiding below the extension
/// degree is refused.
#[cfg(test)]
pub(crate) fn config_with_codewords(n: usize) -> ProverConfig {
    ProverConfig(config_from_seeds([3; 32], [4; 32], n))
}

#[cfg(test)]
mod tests {
    use p3_air::BaseAir;
    use p3_air::symbolic::AirLayout;
    use p3_blake3_air::Blake3Air;
    use p3_field::PrimeCharacteristicRing;
    use p3_field::coset::TwoAdicMultiplicativeCoset;
    use p3_lookup::InteractionSymbolicBuilder;
    use p3_matrix::Matrix;
    use p3_uni_stark::{ConjecturedSecurity, OpeningShape, StarkSecurityParams};

    use super::*;
    use crate::bench::BenchShape;

    /// Conjectured soundness of the target-shaped batch, charged conservatively: one FRI opening
    /// batches every table's columns, the constraints of all tables are summed, LogUp adds three
    /// constraints per interaction, and every table is assumed to use the full quotient budget.
    #[test]
    fn conjectured_security_at_least_100_bits() {
        let batch = BenchShape::target().build();
        let hiding = OpeningShape::hiding(NUM_RANDOM_CODEWORDS);
        let (mut constraints, mut batched, mut log_height) = (0, 0, 0);
        for (air, trace) in batch.airs.iter().zip(&batch.traces) {
            let layout = AirLayout::from_air::<Val>(air);
            let b = InteractionSymbolicBuilder::<Val, Challenge>::from_air(air, layout);
            let interactions = b.global_interactions().len();
            constraints += b.base_constraints().len() + 3 * interactions;
            batched += p3_batch_stark::num_batched_openings(
                BaseAir::<Val>::width(air),
                !BaseAir::<Val>::main_next_row_columns(air).is_empty(),
                BaseAir::<Val>::preprocessed_width(air),
                false,
                1 << LOG_BLOWUP,
                interactions,
                2,
                hiding,
            );
            log_height = log_height.max(trace.height().trailing_zeros() as usize);
        }
        let fri = fri_parameters(());
        let mut params = StarkSecurityParams::from_air::<Val, Challenge, _>(
            fri.security_regime(),
            &Blake3Air {},
            AirLayout::from_air::<Val>(&Blake3Air {}),
            TwoAdicMultiplicativeCoset::new(Val::ONE, log_height).unwrap(),
            128,
            128,
            2,
            hiding,
            fri.grinding_sites(),
        );
        params.num_constraints = constraints;
        params.num_batched_functions = batched;
        // ZK doubles the trace domain.
        let bits = ConjecturedSecurity::compute_from_params(&params, log_height + 1).security_bits;
        assert!(bits >= 100, "conjectured security {bits} < 100 bits");
    }
}
