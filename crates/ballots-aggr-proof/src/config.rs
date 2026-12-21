//! STARK configuration of the shard proof: Goldilocks with its quadratic extension, p3's
//! two-adic FRI without hiding (the proof has no secret: it verifies public proofs of public
//! statements), Blake3 Merkle trees and Fiat-Shamir. No Poseidon anywhere.

use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;

pub type Val = Goldilocks;
pub type Challenge = BinomialExtensionField<Val, 2>;
pub type Dft = Radix2DitParallel<Val>;
pub type FieldHash = SerializingHasher<Blake3>;
pub type Compress = CompressionFunctionFromHasher<Blake3, 2, 32>;
pub type Mmcs = MerkleTreeMmcs<Val, u8, FieldHash, Compress, 2, 32>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, Mmcs>;
pub type Challenger = SerializingChallenger64<Val, HashChallenger<u8, Blake3, 32>>;
pub type Pcs = TwoAdicFriPcs<Val, Dft, Mmcs, ChallengeMmcs>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;

/// FRI parameters of the shard proof (STATEMENT.md "Profile"). The shard is what an auditor
/// checks instead of the ballot proofs, so it keeps the ballot STARK's `P16x4` dial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
    pub batch_pow_bits: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
}

pub const P16X4: Profile = Profile {
    name: "P16x4",
    log_blowup: 4,
    num_queries: 46,
    query_pow_bits: 16,
    batch_pow_bits: 16,
    log_final_poly_len: 4,
    max_log_arity: 2,
};

/// Every table is at least this tall: FRI folds down to `2^log_final_poly_len` coefficients.
pub const MIN_TABLE_HEIGHT: usize = 64;

// p3-challenger asserts `bits < usize::BITS`, which is 32 on wasm32.
const _: () = assert!(P16X4.query_pow_bits < 32 && P16X4.batch_pow_bits < 32);

pub const fn fri_parameters<M>(p: Profile, mmcs: M) -> FriParameters<M> {
    FriParameters {
        log_blowup: p.log_blowup,
        log_final_poly_len: p.log_final_poly_len,
        max_log_arity: p.max_log_arity,
        num_queries: p.num_queries,
        batch_proof_of_work_bits: p.batch_pow_bits,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: p.query_pow_bits,
        mmcs,
    }
}

/// The config of `profile`. Prover and verifier build the same one: nothing in it is secret.
pub fn config(profile: Profile) -> Config {
    let mmcs = Mmcs::new(FieldHash::new(Blake3), Compress::new(Blake3), 0);
    let fri = fri_parameters(profile, ChallengeMmcs::new(mmcs.clone()));
    let pcs = Pcs::new(Dft::default(), mmcs, fri);
    Config::new(pcs, Challenger::from_hasher(vec![], Blake3))
}
