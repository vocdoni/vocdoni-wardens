//! Type aliases shared by every PCS backend, and the profiles of the crate's STATEMENT.md.
//!
//! Every backend hashes with Blake3 through the same `MerkleTreeHidingMmcs` (two Goldilocks
//! salts per leaf) and draws challenges from the same `SerializingChallenger64` as the STARK.
//! The FRI backend is p3's `TwoAdicFriPcs` minus the `HidingFriPcs` wrapper: the univariate
//! sumcheck identity reads opened values of the original Möbius polynomial, not of a
//! randomized copy (STATEMENT.md "PCS backends", "Why not HidingFriPcs").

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
pub type Mmcs = MerkleTreeHidingMmcs<Val, u8, FieldHash, Compress, StdRng, 2, 32, SALT_ELEMS>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, Mmcs>;
pub type Challenger = SerializingChallenger64<Val, HashChallenger<u8, Blake3, 32>>;
pub type Pcs = TwoAdicFriPcs<Val, Dft, Mmcs, ChallengeMmcs>;
/// Merkle commitment every backend puts on the wire (STATEMENT.md "Proof format").
pub type Commitment = <Mmcs as p3_commit::Mmcs<Val>>::Commitment;

/// The polynomial commitment backends (STATEMENT.md "PCS backends"). The high nibble of a
/// profile's version byte names the backend (`0x4` FRI, `0x5` Basefold, `0x6` Ligero, `0x7`
/// WHIR) so proofs of one are never fed to another, and the low nibble is the profile with
/// its high bit set for the current wire revision (`9` B16, `A` B4); the range avoids every
/// byte the ballot STARK or the complaint proof uses or reserves (SPEC.md "Version
/// constants").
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
/// any other. The fields are read per backend (STATEMENT.md "Profiles"):
///
/// | field | FRI | Basefold | Ligero | WHIR |
/// |---|---|---|---|---|
/// | `log_blowup` | rate | rate | rate | initial rate |
/// | `num_queries` | queries | queries | opened columns | first-round queries |
/// | `query_pow_bits` | query PoW | query PoW | column PoW | per-round query PoW |
/// | `log_final_poly_len` | final poly | final poly | — | final poly |
/// | `max_log_arity` | fold arity | `k` per committed fold | — | `k` per round |
/// | `log_first_fold` | — | `k_0` before the first committed fold | — | `k_0` of round 0 |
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
}

impl Profile {
    /// `"<backend>-<name>"`, the label the comparison harness prints.
    pub fn label(&self) -> String {
        format!("{}-{}", self.backend.name(), self.name.to_ascii_lowercase())
    }

    /// Upper bound on the positions of one committed column that an opening reveals in the
    /// clear; `Layout` sizes `PADW` so the pad covers them plus the two opened points
    /// (STATEMENT.md "Zero knowledge"). FRI and Basefold open `2^arity` siblings per query on
    /// the input codeword; WHIR adds one out-of-domain sample; Ligero's rows carry their own
    /// random padding, so its opened columns reveal nothing of `w`.
    pub fn w_reveals(&self) -> usize {
        match self.backend {
            Backend::Fri => self.num_queries << self.max_log_arity,
            Backend::Basefold => self.num_queries << self.log_first_fold,
            Backend::Whir => (self.num_queries << self.log_first_fold) + 1,
            Backend::Ligero => 0,
        }
    }
}

/// Default profile: the STARK's own FRI parameters, so both proofs compare at identical FRI
/// (STATEMENT.md "Profiles").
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

/// WHIR at the same initial rate, first-round query count and PoW; `k_0 = 2` keeps the
/// input-codeword openings as wide as FRI's, later rounds fold four variables at a time.
pub const WHIR_B16: Profile = Profile {
    name: "B16",
    backend: Backend::Whir,
    version: 0x79,
    max_log_arity: 4,
    ..FRI_B16
};

pub const WHIR_B4: Profile = Profile {
    name: "B4",
    backend: Backend::Whir,
    version: 0x7A,
    max_log_arity: 4,
    ..FRI_B4
};

/// Every profile, in benchmark order.
pub const ALL_PROFILES: [Profile; 8] = [
    FRI_B16,
    FRI_B4,
    BASEFOLD_B16,
    BASEFOLD_B4,
    LIGERO_B16,
    LIGERO_B4,
    WHIR_B16,
    WHIR_B4,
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
