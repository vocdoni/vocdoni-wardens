//! Domain-separated Blake3 hashing, the ballot context and the per-warden SHAKE256 seed of a
//! lattice opening (spec D3, package v5).
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::{Zeroize, Zeroizing};

use crate::kem::SharedKey;

/// Prefix of every derive-key context and every signing tag.
pub const DOMAIN_PREFIX: &str = "vocdoni-wardens v1 ";
/// Tag of [`ballot_ctx`].
pub const BALLOT_CTX_TAG: &str = "ballot-ctx";
/// SHAKE header kind of [`lattice_seed`]; no other wardens SHAKE input uses it.
pub const SHAKE_KIND_SEED: u8 = 0x06;

pub type Digest = [u8; 32];

/// "v", format 2, [`SHAKE_KIND_SEED`], warden index: starts the input of [`lattice_seed`].
pub const fn seed_header(index: u8) -> [u8; 4] {
    [0x76, 0x02, SHAKE_KIND_SEED, index]
}

/// `seed_i = SHAKE256(seed_header(i) ‖ K_i ‖ ctx)[0..32]`, the seed of warden `i`'s opening;
/// hasher and reader zeroize on drop.
pub fn lattice_seed(key: &SharedKey, ctx: &Digest, index: u8) -> Zeroizing<[u8; 32]> {
    let mut xof = Shake256::default();
    xof.update(&seed_header(index));
    xof.update(key.as_bytes());
    xof.update(ctx);
    let mut seed = Zeroizing::new([0u8; 32]);
    xof.finalize_xof().read(seed.as_mut());
    seed
}

/// `H(tag, m)`: Blake3 derive-key mode with context `"vocdoni-wardens v1 " + tag`,
/// absorbing the concatenation of `parts`, 32-byte output.
pub fn h(tag: &str, parts: &[&[u8]]) -> Digest {
    let context = format!("{DOMAIN_PREFIX}{tag}");
    let mut hasher = blake3::Hasher::new_derive_key(&context);
    for p in parts {
        hasher.update(p);
    }
    *hasher.finalize().as_bytes()
}

/// [`h`] for inputs that hold secrets (`K_i`, shares, `rho_i`): same output, and the hasher
/// state that absorbed them (chunk buffer, chaining values) is zeroized after finalize.
pub fn h_secret(tag: &str, parts: &[&[u8]]) -> Digest {
    let context = format!("{DOMAIN_PREFIX}{tag}");
    let mut hasher = blake3::Hasher::new_derive_key(&context);
    for p in parts {
        hasher.update(p);
    }
    let out = *hasher.finalize().as_bytes();
    hasher.zeroize();
    out
}

/// `h("ballot-ctx", eid || voter_id || nonce)`: binds a ballot's opening seeds to its election, voter and nonce.
pub fn ballot_ctx(election_id: &[u8; 32], voter_id: &[u8; 32], nonce: &[u8; 32]) -> Digest {
    h(BALLOT_CTX_TAG, &[election_id, voter_id, nonce])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h_secret_matches_h() {
        let long = vec![0xA5u8; 3000];
        for parts in [
            &[][..],
            &[&b"x"[..]][..],
            &[&b"ab"[..], &long[..], &[7u8; 64][..]][..],
        ] {
            assert_eq!(h_secret("seed-commit", parts), h("seed-commit", parts));
        }
    }
}
