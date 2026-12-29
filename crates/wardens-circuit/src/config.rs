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
use wardens_protocol::tags::hash::STARK_HEDGE;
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

/// FRI parameters other than the batch PoW (SPEC.md "STARK security", FRI profile). Neither a
/// proof nor a policy can pick the verifier's parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FriProfile {
    pub name: &'static str,
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
    pub commit_pow_bits: usize,
    /// Each Merkle commitment is a cap of `2^cap_height` digests.
    pub cap_height: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
}

/// The ballot proof's profile: blowup 64, 4-to-1 folding to 128 coefficients, commit-phase
/// grinding and caps of 16 digests. Queries and grinding are the cheapest passing
/// `security_bound_holds_on_supported_shapes` (proven >= `MIN_PROVEN_LDR_BITS` under DKT26 and
/// BCHKS25, at its proof's and at its statements' `m`).
pub const P64X4Q29: FriProfile = FriProfile {
    name: "P64x4q29",
    log_blowup: 6,
    num_queries: 29,
    query_pow_bits: 22,
    commit_pow_bits: 12,
    cap_height: 4,
    log_final_poly_len: 7,
    max_log_arity: 2,
};

/// The ballot profile of `0xB6` elections, verification only.
pub const P64X4: FriProfile = FriProfile {
    name: "P64x4",
    log_blowup: 6,
    num_queries: 31,
    query_pow_bits: 20,
    commit_pow_bits: 8,
    cap_height: 5,
    log_final_poly_len: 4,
    max_log_arity: 2,
};

/// The ballot profile of `0xB5` elections, verification only.
pub const P16X4: FriProfile = FriProfile {
    name: "P16x4",
    log_blowup: 4,
    num_queries: 46,
    query_pow_bits: 16,
    commit_pow_bits: 0,
    cap_height: 0,
    log_final_poly_len: 4,
    max_log_arity: 2,
};

/// The profile of the `*_with_batch_pow` configs, with binary folding; `wardens-complaint`'s
/// earlier profile is it at 45 queries.
pub const P16: FriProfile = FriProfile {
    name: "P16",
    log_blowup: 4,
    num_queries: 22,
    query_pow_bits: 16,
    commit_pow_bits: 0,
    cap_height: 0,
    log_final_poly_len: 0,
    max_log_arity: 1,
};

pub const BALLOT_PROFILE: FriProfile = P64X4Q29;

/// A ballot proof version with the FRI profile and batch PoW it fixes; the statement's layout
/// is `wardens_ballot::layout`'s for the same suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BallotProfile {
    pub version: u8,
    pub fri: FriProfile,
    pub batch_pow_bits: usize,
    /// One quotient matrix per table and no preprocessed opening
    /// (`CommonData::enable_compact_openings`).
    pub compact: bool,
}

/// The ballot proofs this build makes.
pub const BALLOT: BallotProfile = BallotProfile {
    version: crate::wire::PROOF_VERSION,
    fri: BALLOT_PROFILE,
    batch_pow_bits: BALLOT_BATCH_POW_BITS,
    compact: true,
};
/// The ballot proofs of earlier elections, in `LEGACY_PROOF_VERSIONS` order: verified, never
/// made.
pub const LEGACY_BALLOTS: [BallotProfile; 2] = [
    BallotProfile {
        version: crate::wire::LEGACY_PROOF_VERSIONS[0],
        fri: P16X4,
        batch_pow_bits: 16,
        compact: false,
    },
    BallotProfile {
        version: crate::wire::LEGACY_PROOF_VERSIONS[1],
        fri: P64X4,
        batch_pow_bits: 19,
        compact: false,
    },
];

/// The profile of ballot proof `version`; `None` for any other byte.
pub const fn ballot_profile(version: u8) -> Option<BallotProfile> {
    if version == BALLOT.version {
        return Some(BALLOT);
    }
    let mut k = 0;
    while k < LEGACY_BALLOTS.len() {
        if LEGACY_BALLOTS[k].version == version {
            return Some(LEGACY_BALLOTS[k]);
        }
        k += 1;
    }
    None
}
/// Name, blowup and query count of P16, the profile of the `*_with_batch_pow` configs.
pub const PROFILE: &str = P16.name;
pub const LOG_BLOWUP: usize = P16.log_blowup;
pub const NUM_QUERIES: usize = P16.num_queries;
/// The ballot proof's batch PoW: it lifts the batched-openings term, which binds the proven
/// bound and no query can raise.
pub const BALLOT_BATCH_POW_BITS: usize = 23;
/// The ballot proof's proven list-decoding floor (SPEC.md "STARK security").
#[cfg(test)]
pub(crate) const MIN_PROVEN_LDR_BITS: f64 = 100.0;

// p3-challenger asserts `bits < usize::BITS`, which is 32 in the browser (wasm32).
const _: () = {
    let mut k = 0;
    while k <= LEGACY_BALLOTS.len() {
        let b = if k == 0 {
            BALLOT
        } else {
            LEGACY_BALLOTS[k - 1]
        };
        assert!(b.fri.query_pow_bits < 32 && b.fri.commit_pow_bits < 32 && b.batch_pow_bits < 32);
        k += 1;
    }
    assert!(P16.query_pow_bits < 32);
};

/// p3-fri 0.8.0 rejects fewer than `Challenge::DIMENSION` random codewords.
pub const NUM_RANDOM_CODEWORDS: usize = 2;
pub const SALT_ELEMS: usize = 2;
/// Per table the hiding budget needs `height >= 2 * (queries + 2 * opening points)`. On the
/// combined codeword FRI reveals the final polynomial (`2^log_final_poly_len` values, 128 at
/// `0xB7`) and `queries * sum(arity - 1)` more, against the random codeword's `2 * tallest`
/// unknowns (`ring_has_all_four_tables` checks both).
pub const MIN_TABLE_HEIGHT: usize = 128;

/// Seed of the public setup config. Preprocessed traces are public and the verifier must
/// rebuild their commitment, so its salts come from this fixed value, never from the OS.
const PUBLIC_SETUP_SEED: [u8; 32] = *b"vocdoni-wardens-stark v1 setup\0\0";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("OS randomness unavailable: {0}")]
    Entropy(getrandom::Error),
}

/// `BLAKE3(os || mix || domain)` under the `stark-hedge` tag, with 32 fresh OS bytes.
pub(crate) fn hedge(mix: &[u8; 32], domain: u8) -> Result<[u8; 32], ConfigError> {
    let mut os = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *os).map_err(ConfigError::Entropy)?;
    Ok(wardens_crypto::h_secret(
        STARK_HEDGE,
        &[&*os, mix, &[domain]],
    ))
}

/// The ballot proof's FRI parameters.
pub const fn fri_parameters<M>(mmcs: M) -> FriParameters<M> {
    fri_parameters_of(BALLOT_PROFILE, mmcs, BALLOT_BATCH_POW_BITS)
}

/// The FRI parameters of ballot proofs of `p`.
pub const fn ballot_fri_parameters<M>(p: BallotProfile, mmcs: M) -> FriParameters<M> {
    fri_parameters_of(p.fri, mmcs, p.batch_pow_bits)
}

/// P16's FRI parameters with another batch PoW, for statements taller than the ballot's (the
/// batch-combination term loses a bit per doubling of the trace).
pub const fn fri_parameters_with<M>(mmcs: M, batch_pow_bits: usize) -> FriParameters<M> {
    fri_parameters_of(P16, mmcs, batch_pow_bits)
}

pub const fn fri_parameters_of<M>(
    p: FriProfile,
    mmcs: M,
    batch_pow_bits: usize,
) -> FriParameters<M> {
    FriParameters {
        log_blowup: p.log_blowup,
        log_final_poly_len: p.log_final_poly_len,
        max_log_arity: p.max_log_arity,
        num_queries: p.num_queries,
        batch_proof_of_work_bits: batch_pow_bits,
        commit_proof_of_work_bits: p.commit_pow_bits,
        query_proof_of_work_bits: p.query_pow_bits,
        mmcs,
    }
}

fn config_from_seeds(
    profile: FriProfile,
    mmcs_seed: [u8; 32],
    pcs_seed: [u8; 32],
    codewords: usize,
    batch_pow_bits: usize,
) -> Config {
    let mmcs = Mmcs::new(
        FieldHash::new(Blake3),
        Compress::new(Blake3),
        profile.cap_height,
        StdRng::from_seed(mmcs_seed),
    );
    let fri = fri_parameters_of(profile, ChallengeMmcs::new(mmcs.clone()), batch_pow_bits);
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
pub struct ProverConfig {
    cfg: Config,
    seeds: Zeroizing<[[u8; 32]; 2]>,
    profile: FriProfile,
    batch_pow: usize,
    codewords: usize,
}

/// Config for committing the public preprocessed traces and for verifying. Its seeds are public,
/// so proving with it would break zero knowledge; the type keeps it out of `stark::prove`.
pub struct PublicConfig(Config, FriProfile, bool);

/// Two independent seeds, one for the Merkle salts and one for the PCS codewords, from OS
/// randomness or, with `mix`, hedged: BLAKE3 of fresh OS bytes and `mix`.
fn prover_seeds(mix: Option<&[u8; 32]>) -> Result<Zeroizing<[[u8; 32]; 2]>, ConfigError> {
    let mut seeds = Zeroizing::new([[0u8; 32]; 2]);
    for (i, seed) in (0u8..).zip(seeds.iter_mut()) {
        match mix {
            Some(mix) => *seed = hedge(mix, i)?,
            None => getrandom::fill(seed).map_err(ConfigError::Entropy)?,
        }
    }
    Ok(seeds)
}

impl ProverConfig {
    fn build(
        profile: FriProfile,
        batch_pow: usize,
        codewords: usize,
        seeds: Zeroizing<[[u8; 32]; 2]>,
    ) -> Self {
        let cfg = config_from_seeds(profile, seeds[0], seeds[1], codewords, batch_pow);
        Self {
            cfg,
            seeds,
            profile,
            batch_pow,
            codewords,
        }
    }

    fn new(
        profile: FriProfile,
        batch_pow: usize,
        mix: Option<&[u8; 32]>,
    ) -> Result<Self, ConfigError> {
        let seeds = prover_seeds(mix)?;
        Ok(Self::build(profile, batch_pow, NUM_RANDOM_CODEWORDS, seeds))
    }

    /// This config with each seed replaced by `BLAKE3(seed || mix || domain)` under the
    /// `stark-hedge` tag: the salts then need both the caller's seeds and `mix` to predict.
    pub(crate) fn hedged_by(&self, mix: &[u8; 32]) -> Self {
        let mut seeds = Zeroizing::new([[0u8; 32]; 2]);
        for (i, (s, old)) in (0u8..).zip(seeds.iter_mut().zip(self.seeds.iter())) {
            *s = wardens_crypto::h_secret(STARK_HEDGE, &[old, mix, &[i]]);
        }
        Self::build(self.profile, self.batch_pow, self.codewords, seeds)
    }

    /// The ballot profile, seeded from OS randomness. No prover config has the legacy one.
    pub fn from_os() -> Result<Self, ConfigError> {
        Self::new(BALLOT_PROFILE, BALLOT_BATCH_POW_BITS, None)
    }

    /// `from_os` with each seed hedged with `mix`, so a broken OS RNG alone cannot give two
    /// statements over a long-lived secret the same salts.
    pub fn hedged(mix: &[u8; 32]) -> Result<Self, ConfigError> {
        Self::new(BALLOT_PROFILE, BALLOT_BATCH_POW_BITS, Some(mix))
    }

    /// P16 with batch PoW `B`; the verifier must use `PublicConfig::with_batch_pow::<B>`.
    pub fn from_os_with_batch_pow<const B: usize>() -> Result<Self, ConfigError> {
        const { assert!(B < 32) };
        Self::new(P16, B, None)
    }

    /// `from_os_with_batch_pow` with each seed hedged with `mix`.
    pub fn hedged_with_batch_pow<const B: usize>(mix: &[u8; 32]) -> Result<Self, ConfigError> {
        const { assert!(B < 32) };
        Self::new(P16, B, Some(mix))
    }

    /// `hedged` under `profile` and batch PoW `batch_pow` (`wardens-complaint`, which asserts its
    /// PoW bits below 32); the verifier must use `PublicConfig::with_fri` with the same two.
    pub fn hedged_with_fri(
        profile: FriProfile,
        batch_pow: usize,
        mix: &[u8; 32],
    ) -> Result<Self, ConfigError> {
        Self::new(profile, batch_pow, Some(mix))
    }

    /// Deterministic prover config, for reproducible tests only.
    #[cfg(test)]
    pub(crate) fn seeded(seed: u64) -> Self {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&seed.to_le_bytes());
        let mut t = s;
        t[31] = 1;
        Self::build(
            BALLOT_PROFILE,
            BALLOT_BATCH_POW_BITS,
            NUM_RANDOM_CODEWORDS,
            Zeroizing::new([s, t]),
        )
    }

    pub(crate) const fn inner(&self) -> &Config {
        &self.cfg
    }
}

impl PublicConfig {
    fn of(profile: FriProfile, batch_pow: usize, compact: bool) -> Self {
        let cfg = config_from_seeds(
            profile,
            PUBLIC_SETUP_SEED,
            PUBLIC_SETUP_SEED,
            NUM_RANDOM_CODEWORDS,
            batch_pow,
        );
        Self(cfg, profile, compact)
    }

    /// The ballot profile's public config.
    pub fn new() -> Self {
        Self::ballot(BALLOT)
    }

    /// The public config of ballot proofs of `p`.
    pub fn ballot(p: BallotProfile) -> Self {
        Self::of(p.fri, p.batch_pow_bits, p.compact)
    }

    /// The public config of a statement proved with `ProverConfig::from_os_with_batch_pow::<B>`.
    pub fn with_batch_pow<const B: usize>() -> Self {
        const { assert!(B < 32) };
        Self::of(P16, B, false)
    }

    /// The public config of a statement proved with `ProverConfig::hedged_with_fri`.
    pub fn with_fri(profile: FriProfile, batch_pow: usize) -> Self {
        Self::of(profile, batch_pow, false)
    }

    pub(crate) const fn inner(&self) -> &Config {
        &self.0
    }

    /// The profile's log blowup, which bounds every table's quotient chunk count.
    pub const fn log_blowup(&self) -> usize {
        self.1.log_blowup
    }

    pub const fn profile(&self) -> FriProfile {
        self.1
    }

    /// Whether its setups take compact openings (`CommonData::enable_compact_openings`).
    pub const fn compact(&self) -> bool {
        self.2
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
    ProverConfig::build(
        BALLOT_PROFILE,
        BALLOT_BATCH_POW_BITS,
        n,
        Zeroizing::new([[3; 32], [4; 32]]),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use p3_batch_stark::BatchProof;
    use p3_challenger::{CanObserve, GrindingChallenger};
    use p3_field::{PrimeCharacteristicRing, PrimeField64};
    use p3_security::fri::FriRegime;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_ballot::layout::{layout, layout_b7};
    use wardens_ballot::mode::{BallotMode, MAX_UNIQUE_FIELDS};
    use wardens_ballot::params::{
        LEGACY_PROOF_SUITES, PROOF_SUITE, PolicyError, StarkElectionParams, rules_digest_for,
    };
    use wardens_ballot::testing::{fixture, fixture_with_census};
    use wardens_crypto::lattice::Matrix;

    use super::*;
    use crate::circuit::{ElectionCircuit, VerifyError};
    use crate::security::{Instance, Mca, bounds, measured_instance_at, proven};
    use crate::stark::StarkError;
    use crate::statement::{CircuitError, Statement};
    use crate::wire::{decode_proof, encode_proof};

    /// Shapes (ν, θ, n, max_weight, L): the bound grows worse with the largest height, the summed
    /// widths, the constraint and interaction counts and the quotient degree, all monotone in ν,
    /// θ, L and n. These reach every T_ntt and T_prod height step (ν = 7, 8, 9, 14, 15), the
    /// widest T_prod (θ = 16, L = 24) and the widest T_ballots with `mode` (n = 32 unique, n = 64);
    /// `wide_shapes` adds the policy-sized ones.
    const SHAPES: [(u8, u8, u8, u64, u8); 20] = [
        (1, 1, 1, 1 << 30, 1),
        (5, 3, 2, 1 << 30, 2),
        (7, 7, 6, 1 << 30, 6),
        (8, 8, 6, 1 << 30, 6),
        (9, 9, 6, 1 << 30, 6),
        (14, 14, 6, 1 << 30, 6),
        (15, 15, 6, 1 << 30, 6),
        (16, 16, 1, 1 << 30, 1),
        (16, 16, 6, 1 << 30, 6),
        (16, 16, 8, 1 << 20, 4),
        (5, 3, 16, 1 << 30, 16),
        (5, 3, 24, 1 << 30, 24),
        (16, 16, 16, 1 << 30, 16),
        (16, 16, 24, 1 << 30, 24),
        (5, 3, 32, 1 << 20, 16),
        (16, 16, 32, 1 << 20, 16),
        (5, 3, 64, 1, 10),
        (16, 16, 64, 1, 10),
        (5, 3, 64, 1 << 10, 22),
        (16, 16, 64, 1 << 10, 22),
    ];

    /// Policy-sized widest shapes at ν = θ = 16: 20-bit values with two decompositions, a 62-bit
    /// cost range, 64 fields, e = 1 and 2, a weighted 24-lane statement and the unique and
    /// approval extremes. Here the T_ballot is about 3.5 times wider than with `mode`.
    /// (mode, max_weight, census, lanes)
    fn wide_shapes() -> Vec<(BallotMode, u64, u32, u8)> {
        let wide = |num_fields: u8, max_value: u64, unique_values: bool, e: u8, weighted: bool| {
            BallotMode {
                num_fields,
                min_value: 0,
                max_value,
                unique_values,
                cost_exponent: e,
                max_value_sum: (1 << 62) - 1,
                min_value_sum: 0,
                cost_from_weight: false,
                weighted,
            }
        };
        let v20 = (1 << 20) - 2;
        vec![
            (wide(64, v20, false, 1, false), 1, 1, 22),
            (wide(48, v20, false, 1, false), 1, 4, 24),
            (wide(32, v20, true, 1, false), 1, 4, 16),
            (wide(64, v20, false, 2, false), 1, 1, 22),
            (wide(48, v20, false, 2, true), 1, 4, 24),
            (wide(64, 1, false, 1, false), 1, 1, 2),
            (wide(32, 31, true, 1, false), 1, 4, 4),
        ]
    }

    /// At census 4, 38-bit slots (63 · 2^30) leave one slot per lane, so `L = n`; 28-bit slots
    /// (63 · 2^20) leave two. Up to 32 fields take `unique_values`, its largest shape.
    fn mode(num_fields: u8) -> BallotMode {
        BallotMode {
            num_fields,
            min_value: 0,
            max_value: 63,
            unique_values: num_fields <= MAX_UNIQUE_FIELDS,
            cost_exponent: 3,
            max_value_sum: 1 << 30,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        }
    }

    /// `policy` with its params' `ballot_rules` under `suite`.
    fn under(policy: &StarkElectionParams, suite: [u8; 2]) -> StarkElectionParams {
        let mut w = policy.wardens.clone();
        w.ballot_rules = rules_digest_for(suite, &policy.mode, policy.max_weight, policy.packing());
        StarkElectionParams::new(w, policy.mode, policy.max_weight).unwrap()
    }

    /// The profiles `security_bound_holds_on_supported_shapes` checks, each on its own suite's
    /// statement; the last is the current profile on `0xB7` with the chunk width its rule did
    /// not pick.
    fn suite_profiles() -> [(BallotProfile, [u8; 2], bool); 4] {
        [
            (BALLOT, PROOF_SUITE, false),
            (LEGACY_BALLOTS[1], LEGACY_PROOF_SUITES[2], false),
            (LEGACY_BALLOTS[0], LEGACY_PROOF_SUITES[0], false),
            (BALLOT, PROOF_SUITE, true),
        ]
    }

    /// The measured instance of each [`suite_profiles`] statement's setup at its profile's
    /// blowup: degree and quotient chunks from the AIRs and the lookups the setup packed.
    fn instance(nu: u8, theta: u8, n: u8, max_weight: u64, lanes: u8) -> [Instance; 4] {
        instance_of(nu, theta, mode(n), max_weight, 4, lanes)
    }

    fn instance_of(
        nu: u8,
        theta: u8,
        mode: BallotMode,
        max_weight: u64,
        census: u32,
        lanes: u8,
    ) -> [Instance; 4] {
        let f = fixture_with_census(nu, theta, mode, max_weight, census as usize, census, 1);
        assert_eq!(f.policy.packing().lanes, lanes);
        suite_profiles().map(|(p, suite, other_chunk)| {
            let policy = under(&f.policy, suite);
            let mut l = layout(&policy).unwrap();
            if other_chunk {
                l = layout_b7(7 - l.chunk_log);
            }
            let st = Statement::with_layout(&policy, f.matrix.clone(), l).unwrap();
            assert_eq!(st.tables.len(), 4, "the batch has four tables");
            let public = PublicConfig::ballot(p);
            let pd = crate::stark::setup_with_budgets(
                &public,
                &st.tables,
                &st.heights,
                &crate::circuit::budgets(&st.tables),
            )
            .unwrap();
            let lb = p.fri.log_blowup;
            let i = measured_instance_at(&st.tables, &st.heights, &pd.common.lookups, lb);
            assert!(i.air.num_quotient_chunks <= 1 << lb);
            i
        })
    }

    /// Shapes beyond the supported ones are refused before any statement exists: ν = 17, a
    /// packing of 25 lanes and 33 unique fields.
    #[test]
    fn unsupported_shapes_are_refused() {
        let f = fixture(5, 3, mode(6), 1 << 30, 4, 1);
        let matrix = Arc::new(Matrix::for_election(&f.policy.wardens.election_id).unwrap());
        let mut p = f.policy.clone();
        p.wardens.nu = 17;
        let res = Statement::new(&p, matrix.clone());
        assert!(
            matches!(res, Err(CircuitError::Policy(PolicyError::Nu))),
            "{res:?}"
        );
        let mut many = mode(25);
        many.unique_values = false;
        let res = StarkElectionParams::new(f.policy.wardens.clone(), many, 1 << 30);
        assert_eq!(res.err(), Some(PolicyError::Lanes));
        let mut unique = mode(MAX_UNIQUE_FIELDS + 1);
        unique.unique_values = true;
        let res = StarkElectionParams::new(f.policy.wardens.clone(), unique, 1);
        assert_eq!(res.err(), Some(PolicyError::UniqueFields));
    }

    /// In `Mca` order, so `MCAS[mca as usize] == mca`.
    const MCAS: [Mca; 3] = [Mca::Dkt26, Mca::Bchks25, Mca::Bchks25Literal];

    fn passes(conj: f64, ldr: f64) -> bool {
        conj >= 100.0 && ldr >= MIN_PROVEN_LDR_BITS
    }

    /// Conjectured >= 100 bits and the proven floor on the real tables, LogUp term included, at
    /// all 27 shapes; one query fewer fails at some shape. The ballot profile clears the floor
    /// under all three MCA accountings at both `0xB7` chunk widths, as `0xB6`'s P64x4 does; the
    /// `0xB5` P16x4 (verification only) under DKT26.
    #[test]
    fn security_bound_holds_on_supported_shapes() {
        let mut cases: Vec<(String, [Instance; 4])> = SHAPES
            .iter()
            .map(|&(nu, theta, n, w, l)| {
                (format!("{nu}/{theta}/n{n}"), instance(nu, theta, n, w, l))
            })
            .collect();
        for (k, (m, w, census, lanes)) in wide_shapes().into_iter().enumerate() {
            let label = format!("wide{k}/n{}/e{}", m.num_fields, m.cost_exponent);
            cases.push((label, instance_of(16, 16, m, w, census, lanes)));
        }
        assert_eq!(cases.len(), 27);
        let required = [&MCAS[..], &MCAS[..], &[Mca::Dkt26][..], &MCAS[..]];
        for (k, ((p, _, other_chunk), required)) in
            suite_profiles().into_iter().zip(required).enumerate()
        {
            let (profile, fri) = (p.fri, ballot_fri_parameters(p, ()));
            let name = if other_chunk {
                "P64x4q29 (other chunk width)"
            } else {
                profile.name
            };
            let (regime, grinding) = (fri.security_regime(), fri.grinding_sites());
            let fewer = FriRegime {
                num_queries: profile.num_queries - 1,
                ..regime
            };
            let mut fewer_fails = false;
            let (mut min_conj, mut worst) = (f64::MAX, [(f64::MAX, f64::MAX); 3]);
            for (label, i) in &cases {
                let i = &i[k];
                let (conj, ldr, conj_by, _, logup) = bounds(&regime, &grinding, i);
                let acc = MCAS.map(|mca| proven(&regime, &grinding, i, mca));
                assert!(
                    (acc[0].weakest - ldr).abs() < 1e-9,
                    "{name} {label}: DKT26 {} differs from p3-security {ldr}",
                    acc[0].weakest
                );
                eprintln!(
                    "{name} {label}: conj {conj:.2} (binding {conj_by}), proven DKT26 {:.2} \
                     (m {}, {}; summed {:.2}), BCHKS25 {:.2} (m {}, {}; summed {:.2}), literal \
                     {:.2} (m {}, {}; summed {:.2}), logup {logup:.2}; {} constraints, {} \
                     batched, 2^{} rows",
                    acc[0].weakest,
                    acc[0].m,
                    acc[0].binding,
                    acc[0].summed,
                    acc[1].weakest,
                    acc[1].m,
                    acc[1].binding,
                    acc[1].summed,
                    acc[2].weakest,
                    acc[2].m,
                    acc[2].binding,
                    acc[2].summed,
                    i.air.num_constraints,
                    i.shape.num_batched_functions,
                    i.shape.log_trace_length - 1,
                );
                assert!(conj >= 100.0, "{name} {label}: conjectured {conj}");
                assert!(
                    i.shape.log_trace_length <= 10,
                    "{label}: a table above 512 rows"
                );
                for (w, a) in worst.iter_mut().zip(&acc) {
                    *w = (w.0.min(a.weakest), w.1.min(a.summed));
                }
                for &mca in required {
                    let p = acc[mca as usize].weakest;
                    assert!(
                        p >= MIN_PROVEN_LDR_BITS,
                        "{name} {label}: proven {p} < {MIN_PROVEN_LDR_BITS} under {mca:?}"
                    );
                }
                min_conj = min_conj.min(conj);
                let (conj, ..) = bounds(&fewer, &grinding, i);
                fewer_fails |= (required.iter())
                    .any(|&mca| !passes(conj, proven(&fewer, &grinding, i, mca).weakest));
            }
            eprintln!(
                "{name}: worst conjectured {min_conj:.2}; worst proven DKT26 {:.2} (summed {:.2}), \
                 BCHKS25 {:.2} (summed {:.2}), literal {:.2} (summed {:.2})",
                worst[0].0, worst[0].1, worst[1].0, worst[1].1, worst[2].0, worst[2].1
            );
            assert!(
                fewer_fails,
                "{name}: {} queries also pass",
                profile.num_queries - 1
            );
        }
    }

    /// The ballot profile P64x4q29, the legacy P64x4 and P16x4 and P16 (the `*_with_batch_pow`
    /// configs) are pinned, with each config's cap height.
    #[test]
    fn profile_constants_match_fri_parameters() {
        let shape = |fri: &FriParameters<()>| {
            (
                fri.log_blowup,
                fri.num_queries,
                fri.query_proof_of_work_bits,
                fri.batch_proof_of_work_bits,
                fri.commit_proof_of_work_bits,
                fri.log_final_poly_len,
                fri.max_log_arity,
            )
        };
        let fri = fri_parameters(());
        assert_eq!(
            (BALLOT_PROFILE.name, shape(&fri), MIN_PROVEN_LDR_BITS),
            ("P64x4q29", (6, 29, 22, 23, 12, 7, 2), 100.0)
        );
        let legacy =
            LEGACY_BALLOTS.map(|p| (p.version, p.fri.name, shape(&ballot_fri_parameters(p, ()))));
        assert_eq!(
            legacy,
            [
                (0xB5, "P16x4", (4, 46, 16, 16, 0, 4, 2)),
                (0xB6, "P64x4", (6, 31, 20, 19, 8, 4, 2))
            ]
        );
        assert_eq!(
            (PROFILE, shape(&fri_parameters_with((), 2))),
            ("P16", (4, 22, 16, 2, 0, 0, 1))
        );
        let caps = [
            PublicConfig::new(),
            PublicConfig::ballot(LEGACY_BALLOTS[0]),
            PublicConfig::ballot(LEGACY_BALLOTS[1]),
            PublicConfig::with_batch_pow::<2>(),
        ]
        .map(|c| (c.log_blowup(), c.profile().cap_height));
        assert_eq!(caps, [(6, 4), (4, 0), (6, 5), (LOG_BLOWUP, 0)]);
        assert_eq!(
            fri.grinding_sites().batch_combination,
            BALLOT_BATCH_POW_BITS,
            "the batch PoW reaches the security composite"
        );
        assert_eq!(
            fri.security_regime().commit_pow_bits,
            12,
            "the commit PoW reaches the FRI regime"
        );
    }

    /// The browser grinds with this challenger: a witness above 2^32 is checked as a full
    /// Goldilocks element on a 32-bit `usize`, and other witnesses or transcripts are refused.
    #[test]
    fn pow_witness_above_2_32_is_checked_in_full() {
        const BITS: usize = 16;
        let mut ch = Challenger::from_hasher(vec![], Blake3);
        ch.observe(Val::from_u64(7));
        let passes = |c: &Challenger, w: u64| c.clone().check_witness(BITS, Val::from_u64(w));
        let w = ((1u64 << 32)..).find(|&w| passes(&ch, w)).unwrap();
        assert!(
            !passes(&ch, w & u64::from(u32::MAX)),
            "the low 32 bits alone"
        );
        assert!(!passes(&ch, w ^ 1));
        let mut other = ch.clone();
        other.observe(Val::ONE);
        assert!(!passes(&other, w), "the witness of another transcript");
        let ground = ch.clone().grind(BITS);
        assert!(passes(&ch, ground.as_canonical_u64()));
    }

    /// A proof whose FRI query, batch or commit PoW witness is replaced by another value (above
    /// 2^32) is refused; at a zero difficulty only the zero witness is accepted.
    #[test]
    fn tampered_pow_witness_is_refused() {
        let m = BallotMode {
            num_fields: 4,
            max_value: 3,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 12,
            ..mode(4)
        };
        let f = fixture(3, 2, m, 10, 4, 23);
        let (_, pkg, w) = f.ballot(0, &[3, 0, 2, 1], 3, &mut StdRng::seed_from_u64(8));
        let c = ElectionCircuit::new(f.policy.clone()).unwrap();
        let cfg = ProverConfig::from_os().unwrap();
        let bytes = c.prove(&cfg, &pkg, &w, 3).unwrap();
        c.verify(&pkg, 3, &bytes).unwrap();
        let shift = Val::from_u64(1 << 32);
        let tampers: [fn(&mut BatchProof<Config>, Val); 3] = [
            |p, d| p.opening_proof.1.query_pow_witness += d,
            |p, d| p.opening_proof.1.batch_pow_witness += d,
            |p, d| p.opening_proof.1.commit_pow_witnesses[0] += d,
        ];
        for tamper in tampers {
            let mut p = decode_proof(&bytes).unwrap();
            tamper(&mut p, shift);
            match c.verify(&pkg, 3, &encode_proof(&p).unwrap()) {
                Err(VerifyError::Stark(StarkError::Verify(e))) => {
                    assert!(e.contains("PowWitness"), "{e}")
                }
                other => panic!("not refused by the PoW check: {other:?}"),
            }
        }
    }
}
