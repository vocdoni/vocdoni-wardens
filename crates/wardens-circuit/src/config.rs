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

pub use profile::*;

/// FRI profile P16 (default) or P8 (feature `fri-p8`). A build has one, so neither a proof nor
/// a policy can pick the verifier's parameters; prover and verifier builds must agree.
///
/// P16 is the default because it has more security margin: about 101-102 conjectured and 60
/// proven bits against P8's 100.3 and 51, with a third smaller proof (1.5 MB vs 2.2 MB). Its cost
/// is about twice the proving time and memory (~1 GB of WASM memory from 6 wardens up). Build
/// with `--features fri-p8` where browser speed or memory matters more (low-end phones): P8 still
/// meets the 100-bit conjectured target.
#[cfg(feature = "fri-p8")]
mod profile {
    pub const PROFILE: &str = "P8";
    pub const LOG_BLOWUP: usize = 3;
    pub const NUM_QUERIES: usize = 34;
    pub const QUERY_POW_BITS: usize = 0;
    pub const BATCH_POW_BITS: usize = 0;
    pub const COMMIT_POW_BITS: usize = 0;
    #[cfg(test)]
    pub const MIN_PROVEN_LDR_BITS: f64 = 50.0;
}

#[cfg(not(feature = "fri-p8"))]
mod profile {
    pub const PROFILE: &str = "P16";
    pub const LOG_BLOWUP: usize = 4;
    /// The smallest count passing `security_bound_holds_on_supported_shapes`.
    pub const NUM_QUERIES: usize = 22;
    pub const QUERY_POW_BITS: usize = 16;
    /// Lifts the batched-openings term, which binds at blowup 4 and no query can raise.
    pub const BATCH_POW_BITS: usize = 2;
    pub const COMMIT_POW_BITS: usize = 0;
    #[cfg(test)]
    pub const MIN_PROVEN_LDR_BITS: f64 = 59.0;
}

// p3-challenger asserts `bits < usize::BITS`, which is 32 in the browser (wasm32).
const _: () = assert!(QUERY_POW_BITS < 32 && BATCH_POW_BITS < 32 && COMMIT_POW_BITS < 32);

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

/// `BLAKE3(os || mix || domain)` under the `stark-hedge` tag, with 32 fresh OS bytes.
pub(crate) fn hedge(mix: &[u8; 32], domain: u8) -> Result<[u8; 32], ConfigError> {
    let mut os = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *os).map_err(ConfigError::Entropy)?;
    Ok(wardens_crypto::h_secret(
        "stark-hedge",
        &[&*os, mix, &[domain]],
    ))
}

/// A statement's FRI query count and proof-of-work bits at every grinding site. The ballot proof
/// uses `BALLOT`; a chunked statement raises its sites so the chunks compose (selection README
/// §Soundness). Prover and verifier must use the same profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub queries: usize,
    pub batch_pow: usize,
    pub query_pow: usize,
    pub commit_pow: usize,
    /// Before the LogUp challenges.
    pub lookup_pow: usize,
    /// Before the DEEP out-of-domain point.
    pub ood_pow: usize,
}

impl Profile {
    pub const BALLOT: Self = Self {
        queries: NUM_QUERIES,
        batch_pow: BATCH_POW_BITS,
        query_pow: QUERY_POW_BITS,
        commit_pow: COMMIT_POW_BITS,
        lookup_pow: 0,
        ood_pow: 0,
    };

    pub const fn with_batch_pow(batch_pow: usize) -> Self {
        Self {
            batch_pow,
            ..Self::BALLOT
        }
    }

    /// `self`; panics, at compile time in a `const`, if a site has 32 bits or more (p3-challenger
    /// asserts `bits < usize::BITS`, 32 on wasm32).
    pub const fn checked(self) -> Self {
        assert!(
            self.batch_pow < 32
                && self.query_pow < 32
                && self.commit_pow < 32
                && self.lookup_pow < 32
                && self.ood_pow < 32
        );
        self
    }

    pub const fn fri<M>(&self, mmcs: M) -> FriParameters<M> {
        FriParameters {
            log_blowup: LOG_BLOWUP,
            log_final_poly_len: 0,
            max_log_arity: 1,
            num_queries: self.queries,
            batch_proof_of_work_bits: self.batch_pow,
            commit_proof_of_work_bits: self.commit_pow,
            query_proof_of_work_bits: self.query_pow,
            mmcs,
        }
    }
}

pub const fn fri_parameters<M>(mmcs: M) -> FriParameters<M> {
    fri_parameters_with(mmcs, BATCH_POW_BITS)
}

/// The profile's FRI parameters with another batch PoW, for statements taller than the ballot's
/// (the batch-combination term loses a bit per doubling of the trace).
pub const fn fri_parameters_with<M>(mmcs: M, batch_pow_bits: usize) -> FriParameters<M> {
    Profile::with_batch_pow(batch_pow_bits).fri(mmcs)
}

fn config_from_seeds(
    mmcs_seed: [u8; 32],
    pcs_seed: [u8; 32],
    codewords: usize,
    profile: &Profile,
) -> Config {
    let mmcs = Mmcs::new(
        FieldHash::new(Blake3),
        Compress::new(Blake3),
        0,
        StdRng::from_seed(mmcs_seed),
    );
    let fri = profile.checked().fri(ChallengeMmcs::new(mmcs.clone()));
    let pcs = Pcs::new(
        Dft::default(),
        mmcs,
        fri,
        codewords,
        StdRng::from_seed(pcs_seed),
    );
    Config::new(pcs, Challenger::from_hasher(vec![], Blake3))
        .with_lookup_proof_of_work_bits(profile.lookup_pow)
        .with_ood_proof_of_work_bits(profile.ood_pow)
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
        Self::from_os_with_batch_pow::<BATCH_POW_BITS>()
    }

    /// `from_os` with batch PoW `B`; the verifier must use `PublicConfig::with_batch_pow::<B>`.
    pub fn from_os_with_batch_pow<const B: usize>() -> Result<Self, ConfigError> {
        const { assert!(B < 32) };
        Self::from_os_with(&Profile::with_batch_pow(B))
    }

    /// `from_os` under `profile`; the verifier must use `PublicConfig::with(profile)`.
    pub fn from_os_with(profile: &Profile) -> Result<Self, ConfigError> {
        let mut seeds = Zeroizing::new([[0u8; 32]; 2]);
        for seed in seeds.iter_mut() {
            getrandom::fill(seed).map_err(ConfigError::Entropy)?;
        }
        Ok(Self(config_from_seeds(
            seeds[0],
            seeds[1],
            NUM_RANDOM_CODEWORDS,
            profile,
        )))
    }

    /// `from_os_with_batch_pow` with each seed hedged: BLAKE3 of fresh OS bytes and `mix`, so a
    /// broken OS RNG alone cannot give two statements over a long-lived secret the same salts.
    pub fn hedged_with_batch_pow<const B: usize>(mix: &[u8; 32]) -> Result<Self, ConfigError> {
        const { assert!(B < 32) };
        Self::hedged_with(&Profile::with_batch_pow(B), mix)
    }

    /// `hedged_with_batch_pow` under `profile`.
    pub fn hedged_with(profile: &Profile, mix: &[u8; 32]) -> Result<Self, ConfigError> {
        let mut seeds = Zeroizing::new([[0u8; 32]; 2]);
        for (i, seed) in (0u8..).zip(seeds.iter_mut()) {
            *seed = hedge(mix, i)?;
        }
        Ok(Self(config_from_seeds(
            seeds[0],
            seeds[1],
            NUM_RANDOM_CODEWORDS,
            profile,
        )))
    }

    /// Deterministic prover config, for reproducible tests only.
    #[cfg(test)]
    pub(crate) fn seeded(seed: u64) -> Self {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&seed.to_le_bytes());
        let mut t = s;
        t[31] = 1;
        Self(config_from_seeds(
            s,
            t,
            NUM_RANDOM_CODEWORDS,
            &Profile::BALLOT,
        ))
    }

    pub(crate) const fn inner(&self) -> &Config {
        &self.0
    }
}

impl PublicConfig {
    pub fn new() -> Self {
        Self::with_batch_pow::<BATCH_POW_BITS>()
    }

    /// The public config of a statement proved with `ProverConfig::from_os_with_batch_pow::<B>`.
    pub fn with_batch_pow<const B: usize>() -> Self {
        const { assert!(B < 32) };
        Self::with(&Profile::with_batch_pow(B))
    }

    /// The public config of a statement proved under `profile`.
    pub fn with(profile: &Profile) -> Self {
        Self(config_from_seeds(
            PUBLIC_SETUP_SEED,
            PUBLIC_SETUP_SEED,
            NUM_RANDOM_CODEWORDS,
            profile,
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
    ProverConfig(config_from_seeds([3; 32], [4; 32], n, &Profile::BALLOT))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ballot::cspvk::CspVk;
    use ballot::mode::BallotMode;
    use ballot::testing::fixture;
    use p3_batch_stark::BatchProof;
    use p3_challenger::{CanObserve, GrindingChallenger};
    use p3_field::{PrimeCharacteristicRing, PrimeField64};
    use p3_security::fri::FriRegime;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::circuit::{ElectionCircuit, VerifyError};
    use crate::security::{Instance, bounds};
    use crate::stark::StarkError;
    use crate::statement::Statement;
    use crate::wire::{decode_proof, encode_proof};

    /// F2's (ν, θ, n, max_weight, L): the bound depends only on the largest height and on log2
    /// of the summed widths, and these reach both Keccak heights (ν = 9, 10), the widest T_tmss
    /// (L = 6) and the widest T_ballot (n = 8).
    const SHAPES: [(u8, u8, u8, u64, u8); 8] = [
        (1, 1, 1, 1 << 30, 1),
        (5, 3, 2, 1 << 30, 2),
        (5, 5, 6, 1 << 30, 6),
        (9, 9, 6, 1 << 30, 6),
        (10, 10, 6, 1 << 30, 6),
        (16, 16, 1, 1 << 30, 1),
        (16, 16, 6, 1 << 30, 6),
        (16, 16, 8, 1 << 20, 4),
    ];

    /// At census 4, 36-bit slots (15 · 2^30) leave one slot per lane, so `L = n`; 26-bit slots
    /// (15 · 2^20) leave two.
    fn mode(num_fields: u8) -> BallotMode {
        BallotMode {
            num_fields,
            min_value: 0,
            max_value: 15,
            unique_values: true,
            cost_exponent: 3,
            max_value_sum: 1 << 30,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        }
    }

    fn instance(nu: u8, theta: u8, n: u8, max_weight: u64, lanes: u8) -> Instance {
        let f = fixture(nu, theta, mode(n), max_weight, 4, 1);
        assert_eq!(f.policy.packing().lanes, lanes);
        let vk = Arc::new(CspVk::new(&f.policy.csp_pk).unwrap());
        let st = Statement::new(&f.policy, &vk).unwrap();
        assert_eq!(st.tables.len(), 6, "the L0 batch has six tables");
        crate::security::instance(&st.tables, &st.heights)
    }

    fn passes(conj: f64, ldr: f64) -> bool {
        conj >= 100.0 && ldr >= MIN_PROVEN_LDR_BITS
    }

    /// F2: conjectured >= 100 bits and the profile's proven list-decoding floor on the real L0
    /// tables, LogUp fingerprint term included; one query fewer fails at some shape.
    #[test]
    fn security_bound_holds_on_supported_shapes() {
        let fri = fri_parameters(());
        let (regime, grinding) = (fri.security_regime(), fri.grinding_sites());
        let fewer = FriRegime {
            num_queries: NUM_QUERIES - 1,
            ..regime
        };
        let mut fewer_fails = false;
        for (nu, theta, n, max_weight, lanes) in SHAPES {
            let i = instance(nu, theta, n, max_weight, lanes);
            let (conj, ldr, conj_by, ldr_by, logup) = bounds(&regime, &grinding, &i);
            eprintln!(
                "{PROFILE} nu={nu} theta={theta} n={n} L={lanes}: conj {conj:.2} (binding {conj_by}), \
                 proven ldr {ldr:.2} (binding {ldr_by}), logup {logup:.2}; {} constraints, \
                 {} batched, 2^{} rows, {} interactions of width <= {}",
                i.air.num_constraints,
                i.shape.num_batched_functions,
                i.shape.log_trace_length - 1,
                i.logup.num_interactions,
                i.logup.max_message_width,
            );
            assert!(
                conj >= 100.0,
                "{PROFILE} {nu}/{theta}/n{n}: conjectured {conj}"
            );
            assert!(
                ldr >= MIN_PROVEN_LDR_BITS,
                "{PROFILE} {nu}/{theta}/n{n}: proven {ldr} < {MIN_PROVEN_LDR_BITS}"
            );
            let (conj, ldr, ..) = bounds(&fewer, &grinding, &i);
            fewer_fails |= !passes(conj, ldr);
        }
        assert!(
            fewer_fails,
            "{PROFILE}: {} queries also pass",
            NUM_QUERIES - 1
        );
    }

    #[test]
    fn profile_constants_match_fri_parameters() {
        let fri = fri_parameters(());
        let got = (
            fri.log_blowup,
            fri.num_queries,
            fri.query_proof_of_work_bits,
            fri.batch_proof_of_work_bits,
            fri.commit_proof_of_work_bits,
            fri.log_final_poly_len,
            fri.max_log_arity,
        );
        let want = if cfg!(feature = "fri-p8") {
            ("P8", (3, 34, 0, 0, 0, 0, 1), 50.0)
        } else {
            ("P16", (4, 22, 16, 2, 0, 0, 1), 59.0)
        };
        assert_eq!((PROFILE, got, MIN_PROVEN_LDR_BITS), want);
        assert_eq!(
            fri.grinding_sites().batch_combination,
            BATCH_POW_BITS,
            "the batch PoW reaches the security composite"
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

    /// A proof whose FRI query or batch PoW witness is replaced by another value (above 2^32)
    /// is refused; at a zero difficulty only the zero witness is accepted.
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
        let bytes = c.prove(&cfg, &pkg, &w, &f.credential(0, 3)).unwrap();
        c.verify(&pkg, &bytes).unwrap();
        let shift = Val::from_u64(1 << 32);
        let tampers: [fn(&mut BatchProof<Config>, Val); 2] = [
            |p, d| p.opening_proof.1.query_pow_witness += d,
            |p, d| p.opening_proof.1.batch_pow_witness += d,
        ];
        for tamper in tampers {
            let mut p = decode_proof(&bytes).unwrap();
            tamper(&mut p, shift);
            match c.verify(&pkg, &encode_proof(&p).unwrap()) {
                Err(VerifyError::Stark(StarkError::Verify(e))) => {
                    assert!(e.contains("PowWitness"), "{e}")
                }
                other => panic!("not refused by the PoW check: {other:?}"),
            }
        }
    }
}
