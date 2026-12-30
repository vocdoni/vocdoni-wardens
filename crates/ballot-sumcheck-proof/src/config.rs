//! Type aliases shared by every PCS backend, and the profiles of the crate's STATEMENT.md.
//!
//! Every backend hashes with Blake3 through the same `MerkleTreeHidingMmcs` (two Goldilocks
//! salts per leaf) and draws challenges from the same `SerializingChallenger64` as the STARK.
//! The FRI backend is p3's `TwoAdicFriPcs` minus the `HidingFriPcs` wrapper: the univariate
//! sumcheck identity reads opened values of the original Möbius polynomial, not of a
//! randomized copy (STATEMENT.md "PCS backends").

use p3_blake3::Blake3;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_fri::TwoAdicFriPcs;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use rand::rngs::StdRng;

use crate::field::{F, K};

pub type Val = F;
pub type Challenge = K;
pub type Dft = Radix2DitParallel<Val>;
pub type FieldHash = SerializingHasher<Blake3>;
pub type Compress = CompressionFunctionFromHasher<Blake3, 2, 32>;
/// Two Goldilocks elements per salt: 128 bits of leaf entropy, as the STARK (§Masks).
pub const SALT_ELEMS: usize = 2;
/// Out-of-domain samples WHIR draws per committed layer: two keep the out-of-domain term
/// above 100 bits at every layer rate under the classical Johnson list size (STATEMENT.md
/// "Profiles").
pub const OOD_SAMPLES: usize = 2;
pub type Mmcs = MerkleTreeHidingMmcs<Val, u8, FieldHash, Compress, StdRng, 2, 32, SALT_ELEMS>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, Mmcs>;
pub type Challenger = SerializingChallenger64<Val, HashChallenger<u8, Blake3, 32>>;
pub type Pcs = TwoAdicFriPcs<Val, Dft, Mmcs, ChallengeMmcs>;
/// Merkle commitment every backend puts on the wire (STATEMENT.md "Proof format").
pub type Commitment = <Mmcs as p3_commit::Mmcs<Val>>::Commitment;

/// The polynomial commitment backends (STATEMENT.md "PCS backends"); the high nibble of a
/// profile's version byte names one (`0x4` FRI, `0x5` Basefold, `0x6` Ligero, `0x7` WHIR),
/// so a proof of one backend is never fed to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Fri,
    Basefold,
    Ligero,
    Whir,
}

impl Backend {
    pub const fn name(self) -> &'static str {
        match self {
            Backend::Fri => "fri",
            Backend::Basefold => "basefold",
            Backend::Ligero => "ligero",
            Backend::Whir => "whir",
        }
    }
}

/// One PCS profile. `version` is the first byte of the proof wire format; the verifier refuses
/// any other. Each backend reads the fields in its own terms (STATEMENT.md "Profiles").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    pub backend: Backend,
    pub version: u8,
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
    pub log_first_fold: usize,
    /// WHIR only: queries of rounds `1, 2, …`, the last entry serving every later round;
    /// round 0 draws `num_queries`. Empty for the other backends.
    pub query_schedule: &'static [usize],
    /// WHIR only: grinding bits before each folding challenge of rounds `0, 1, …`, the last
    /// entry serving every later round; empty means no fold grinding.
    pub fold_pow_bits: &'static [usize],
    /// WHIR only: grinding bits before every batching challenge (`β`, `γ_0` and each `γ_i`).
    pub batch_pow_bits: usize,
}

impl Profile {
    /// `"<backend>-<name>"`, the label the comparison harness prints.
    pub fn label(&self) -> String {
        format!("{}-{}", self.backend.name(), self.name.to_ascii_lowercase())
    }

    /// Upper bound on the positions of one committed column an opening reveals in the clear
    /// (`Layout` sizes `PADW` from it, STATEMENT.md "Zero knowledge"): the query siblings
    /// for FRI and Basefold, plus the out-of-domain samples for WHIR; Ligero reveals none.
    pub fn w_reveals(&self) -> usize {
        match self.backend {
            Backend::Fri => self.num_queries << self.max_log_arity,
            Backend::Basefold => self.num_queries << self.log_first_fold,
            Backend::Whir => (self.num_queries << self.log_first_fold) + OOD_SAMPLES,
            Backend::Ligero => 0,
        }
    }
}

/// Default profile: the FRI parameters of the STARK's earlier `P16x4` profile, so both proofs
/// compare at identical FRI (STATEMENT.md "Profiles").
pub const B16: Profile = FRI_B16;
/// Low-memory FRI profile: smaller blowup, query count set by the `security` test for
/// `MIN_PROVEN_LDR_BITS` (STATEMENT.md "Profiles").
pub const B4: Profile = FRI_B4;

pub const FRI_B16: Profile = Profile {
    name: "B16",
    backend: Backend::Fri,
    version: 0x49,
    log_blowup: 4,
    num_queries: 46,
    query_pow_bits: 16,
    log_final_poly_len: 4,
    max_log_arity: 2,
    log_first_fold: 2,
    query_schedule: &[],
    fold_pow_bits: &[],
    batch_pow_bits: 0,
};

pub const FRI_B4: Profile = Profile {
    name: "B4",
    backend: Backend::Fri,
    version: 0x4A,
    log_blowup: 2,
    num_queries: 93,
    query_pow_bits: 16,
    log_final_poly_len: 4,
    max_log_arity: 2,
    log_first_fold: 2,
    query_schedule: &[],
    fold_pow_bits: &[],
    batch_pow_bits: 0,
};

/// Basefold at the FRI profiles' rate, query count and PoW: the same proximity dial, folded
/// two variables per committed step as p3's arity-4 FRI.
pub const BASEFOLD_B16: Profile = Profile {
    name: "B16",
    backend: Backend::Basefold,
    version: 0x59,
    ..FRI_B16
};

pub const BASEFOLD_B4: Profile = Profile {
    name: "B4",
    backend: Backend::Basefold,
    version: 0x5A,
    ..FRI_B4
};

/// Ligero at the same code parameters and PoW, opening `num_queries` columns; its rate is
/// `(ℓ + t)/(ℓ·2^log_blowup)`, a little below `2^−log_blowup` (STATEMENT.md "Profiles").
pub const LIGERO_B16: Profile = Profile {
    name: "B16",
    backend: Backend::Ligero,
    version: 0x69,
    ..FRI_B16
};

pub const LIGERO_B4: Profile = Profile {
    name: "B4",
    backend: Backend::Ligero,
    version: 0x6A,
    ..FRI_B4
};

/// WHIR at the same initial rate, first-round query count and query PoW, no fold or batch
/// grinding; `k_0 = 2` keeps the input-codeword openings as wide as FRI's, later rounds fold
/// four variables at a time and draw `⌈t_0·log_blowup / log2(1/ρ_i)⌉` queries.
pub const WHIR_B16: Profile = Profile {
    name: "B16",
    backend: Backend::Whir,
    version: 0x7B,
    max_log_arity: 4,
    query_schedule: &[37, 23, 17],
    ..FRI_B16
};

pub const WHIR_B4: Profile = Profile {
    name: "B4",
    backend: Backend::Whir,
    version: 0x7C,
    max_log_arity: 4,
    query_schedule: &[62, 31, 21],
    ..FRI_B4
};

/// WHIR at 100 proven bits in both readings of `security.rs` at `N ∈ {2^15, 2^17}`
/// (STATEMENT.md "Profiles"), the smallest proof of `security::whir_profile_search` with
/// every grind at or under 20 bits: log blowup 6, `k_0 = 4`, `k = 4`, final poly 32.
pub const WHIR_W6: Profile = Profile {
    name: "W6",
    backend: Backend::Whir,
    version: 0x7D,
    log_blowup: 6,
    num_queries: 29,
    query_pow_bits: 20,
    log_final_poly_len: 5,
    max_log_arity: 4,
    log_first_fold: 4,
    query_schedule: &[19, 14],
    fold_pow_bits: &[14, 16, 18],
    batch_pow_bits: 16,
};

/// WHIR at 100 proven bits with half W6's codeword memory: log blowup 5, `k_0 = 3`,
/// `k = 4`, final poly 32.
pub const WHIR_W5: Profile = Profile {
    name: "W5",
    backend: Backend::Whir,
    version: 0x7E,
    log_blowup: 5,
    num_queries: 36,
    query_pow_bits: 20,
    log_final_poly_len: 5,
    max_log_arity: 4,
    log_first_fold: 3,
    query_schedule: &[25, 17, 13],
    fold_pow_bits: &[12, 13, 15, 17],
    batch_pow_bits: 14,
};

/// Every profile, in benchmark order.
pub const ALL_PROFILES: [Profile; 10] = [
    FRI_B16,
    FRI_B4,
    BASEFOLD_B16,
    BASEFOLD_B4,
    LIGERO_B16,
    LIGERO_B4,
    WHIR_B16,
    WHIR_B4,
    WHIR_W6,
    WHIR_W5,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_bytes_are_distinct_and_name_the_backend() {
        let mut seen = std::collections::BTreeSet::new();
        for p in ALL_PROFILES {
            assert!(
                seen.insert(p.version),
                "{} reuses 0x{:02x}",
                p.label(),
                p.version
            );
            let nibble = match p.backend {
                Backend::Fri => 0x4,
                Backend::Basefold => 0x5,
                Backend::Ligero => 0x6,
                Backend::Whir => 0x7,
            };
            assert_eq!(p.version >> 4, nibble, "{}", p.label());
            // Never a byte the ballot STARK uses or reserves (wardens_circuit::wire).
            assert!(
                !(0x01..=0x06).contains(&p.version)
                    && !(0x12..=0x16).contains(&p.version)
                    && ![0x63, 0x64, 0xA5, 0xB4, 0xB5, 0xC4, 0xC5].contains(&p.version),
                "{} clashes with a ballot-proof version byte",
                p.label()
            );
        }
    }
}
