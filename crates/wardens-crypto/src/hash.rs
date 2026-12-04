//! Domain-separated Blake3 hashing, the ballot context and the SHAKE256 mask stream and
//! share-commitment input (spec D3).
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::{Zeroize, Zeroizing};

use crate::field::Fp;
use crate::kem::SharedKey;

/// Prefix of every derive-key context and every signing tag.
pub const DOMAIN_PREFIX: &str = "vocdoni-wardens v1 ";
/// Tag of [`ballot_ctx`].
pub const BALLOT_CTX_TAG: &str = "ballot-ctx";
/// SHAKE header kind of the mask stream.
pub const SHAKE_KIND_MASK: u8 = 0x02;
/// SHAKE header kind of the share commitment.
pub const SHAKE_KIND_COMMIT: u8 = 0x03;

pub type Digest = [u8; 32];

/// `H(kind, index)`: "v", format version 1, kind, warden index; starts every wardens SHAKE input.
pub const fn shake_header(kind: u8, index: u8) -> [u8; 4] {
    [0x76, 0x01, kind, index]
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

/// `h("ballot-ctx", eid || voter_id || nonce)`: binds a ballot's masks and commitments (not proved).
pub fn ballot_ctx(election_id: &[u8; 32], voter_id: &[u8; 32], nonce: &[u8; 32]) -> Digest {
    h(BALLOT_CTX_TAG, &[election_id, voter_id, nonce])
}

/// SHAKE256(H(kind, index) || key || ctx || tail) into `out`; hasher and reader zeroize on drop.
pub fn shake_keyed(
    kind: u8,
    index: u8,
    key: &SharedKey,
    ctx: &Digest,
    tail: &[u8],
    out: &mut [u8],
) {
    let mut xof = Shake256::default();
    xof.update(&shake_header(kind, index));
    xof.update(key.as_bytes());
    xof.update(ctx);
    xof.update(tail);
    xof.finalize_xof().read(out);
}

/// Mask elements for warden `index` (1-based): field f is bytes [16f, 16f+16) of the
/// [`SHAKE_KIND_MASK`] stream as u128 LE reduced mod p.
pub fn mask_stream(
    key: &SharedKey,
    ctx: &Digest,
    index: u8,
    num_fields: usize,
) -> Zeroizing<Vec<Fp>> {
    let mut buf = Zeroizing::new(vec![0u8; 16 * num_fields]);
    shake_keyed(SHAKE_KIND_MASK, index, key, ctx, &[], &mut buf);
    let mut out = Zeroizing::new(Vec::with_capacity(num_fields));
    let (chunks, _) = buf.as_chunks::<16>();
    for c in chunks {
        out.push(Fp::from_u128_reduced(u128::from_le_bytes(*c)));
    }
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
