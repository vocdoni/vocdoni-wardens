//! Domain-separated Blake3 hashing and the per-warden mask stream (spec D3).
use zeroize::{Zeroize, Zeroizing};

use crate::field::Fp;
use crate::kem::SharedKey;

/// Prefix of every derive-key context and every signing tag.
pub const DOMAIN_PREFIX: &str = "vocdoni-wardens v1 ";
/// Label absorbed first by the keyed mask XOF.
pub const MASK_LABEL: &[u8] = b"vocdoni-wardens v1 mask";

pub type Digest = [u8; 32];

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

/// Mask elements for warden `index` (1-based): keyed Blake3 over
/// `MASK_LABEL || election_id || voter_id || nonce || index`, read as an XOF; field f uses
/// bytes [16(f-1), 16f) as u128 LE reduced mod p.
pub fn mask_stream(
    key: &SharedKey,
    election_id: &[u8; 32],
    voter_id: &[u8; 32],
    nonce: &[u8; 32],
    index: u8,
    num_fields: usize,
) -> Zeroizing<Vec<Fp>> {
    let mut hasher = blake3::Hasher::new_keyed(key.as_bytes());
    hasher.update(MASK_LABEL);
    hasher.update(election_id);
    hasher.update(voter_id);
    hasher.update(nonce);
    hasher.update(&[index]);
    let mut xof = hasher.finalize_xof();
    hasher.zeroize();
    let mut out = Zeroizing::new(Vec::with_capacity(num_fields));
    let mut buf = Zeroizing::new([0u8; 16]);
    for _ in 0..num_fields {
        xof.fill(buf.as_mut());
        out.push(Fp::from_u128_reduced(u128::from_le_bytes(*buf)));
    }
    xof.zeroize();
    out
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
