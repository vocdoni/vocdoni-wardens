//! Domain-separated Blake3 hashing, the ballot context and the per-warden SHAKE256 stream that
//! gives the masks and the commitment (spec D3, package v3).
use shake::{ExtendableOutput, Shake256, Shake256Reader, Update, XofReader};
use zeroize::{Zeroize, Zeroizing};

use crate::field::Fp;
use crate::kem::SharedKey;

/// Prefix of every derive-key context and every signing tag.
pub const DOMAIN_PREFIX: &str = "vocdoni-wardens v1 ";
/// Tag of [`ballot_ctx`].
pub const BALLOT_CTX_TAG: &str = "ballot-ctx";
/// SHAKE header kind of the per-warden stream [`warden_stream`].
pub const SHAKE_KIND_STREAM: u8 = 0x04;
/// SHAKE header kind of [`lattice_seed`]; no other wardens SHAKE input uses it.
pub const SHAKE_KIND_SEED: u8 = 0x06;

/// SHAKE256 rate: the stream is read one block of this size at a time.
const SHAKE_BLOCK: usize = 136;
/// 16-byte chunks of block 0 that hold `h_i`.
const H_CHUNKS: usize = 2;

pub type Digest = [u8; 32];

/// `H(index)`: "v", format 2, [`SHAKE_KIND_STREAM`], warden index; starts every wardens SHAKE input.
pub const fn shake_header(index: u8) -> [u8; 4] {
    [0x76, 0x02, SHAKE_KIND_STREAM, index]
}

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

/// `h("ballot-ctx", eid || voter_id || nonce)`: binds a ballot's masks and commitments (not proved).
pub fn ballot_ctx(election_id: &[u8; 32], voter_id: &[u8; 32], nonce: &[u8; 32]) -> Digest {
    h(BALLOT_CTX_TAG, &[election_id, voter_id, nonce])
}

/// Reader of `X_i = SHAKE256(H(index) || key || ctx)`; hasher and reader zeroize on drop.
pub fn shake_keyed(index: u8, key: &SharedKey, ctx: &Digest) -> Shake256Reader {
    let mut xof = Shake256::default();
    xof.update(&shake_header(index));
    xof.update(key.as_bytes());
    xof.update(ctx);
    xof.finalize_xof()
}

/// `(h_i, masks)` for warden `index` (1-based) from one [`shake_keyed`] stream, read block by
/// block. Each 136-byte block is split into 16-byte chunks and its last 8 bytes are discarded:
/// `h_i` is chunks 0-1 of block 0, mask field f the next chunk as u128 LE reduced mod p.
pub fn warden_stream(
    key: &SharedKey,
    ctx: &Digest,
    index: u8,
    num_fields: usize,
) -> (Digest, Zeroizing<Vec<Fp>>) {
    let mut reader = shake_keyed(index, key, ctx);
    let mut block = Zeroizing::new([0u8; SHAKE_BLOCK]);
    let mut h = [0u8; 32];
    let mut masks = Zeroizing::new(Vec::with_capacity(num_fields));
    let mut skip = H_CHUNKS;
    reader.read(block.as_mut());
    for (d, s) in h.iter_mut().zip(block.iter()) {
        *d = *s;
    }
    loop {
        let (chunks, _discarded) = block.as_chunks::<16>();
        for c in chunks.iter().skip(skip) {
            if masks.len() == num_fields {
                break;
            }
            masks.push(Fp::from_u128_reduced(u128::from_le_bytes(*c)));
        }
        if masks.len() == num_fields {
            return (h, masks);
        }
        reader.read(block.as_mut());
        skip = 0;
    }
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
