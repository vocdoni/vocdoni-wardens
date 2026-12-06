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
/// SHAKE header kind of [`handle`] (hidden revotes spec, "Identifiers and formats").
pub const SHAKE_KIND_HANDLE: u8 = 0x07;
/// SHAKE header kind of [`voter_id_from_secret`].
pub const SHAKE_KIND_VOTER_ID: u8 = 0x08;
/// SHAKE header kind of [`flag_tag`].
pub const SHAKE_KIND_FLAG_TAG: u8 = 0x0B;
/// SHAKE header kind of [`flag_key`].
pub const SHAKE_KIND_FLAG_KEY: u8 = 0x0D;
/// SHAKE header kind of [`flag_pad`].
pub const SHAKE_KIND_FLAG_PAD: u8 = 0x0A;
/// SHAKE header kind of [`zero_handle`].
pub const SHAKE_KIND_ZERO_HANDLE: u8 = 0x0C;

/// SHAKE256 rate: the stream is read one block of this size at a time.
const SHAKE_BLOCK: usize = 136;
/// 16-byte chunks of block 0 that hold `h_i`.
const H_CHUNKS: usize = 2;

pub type Digest = [u8; 32];

/// `H(index)`: "v", format 2, [`SHAKE_KIND_STREAM`], warden index; starts every wardens SHAKE input.
pub const fn shake_header(index: u8) -> [u8; 4] {
    [0x76, 0x02, SHAKE_KIND_STREAM, index]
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

/// `h("ballot-ctx", eid || handle || nonce)`: binds a ballot's masks and commitments (not proved).
/// `handle` is the package's identity field (package v4).
pub fn ballot_ctx(election_id: &[u8; 32], handle: &[u8; 32], nonce: &[u8; 32]) -> Digest {
    h(BALLOT_CTX_TAG, &[election_id, handle, nonce])
}

/// `SHAKE256(76 02 kind index || parts)[0..32]`; the hasher zeroizes on drop.
fn shake32(kind: u8, index: u8, parts: &[&[u8]]) -> Digest {
    let mut xof = Shake256::default();
    xof.update(&[0x76, 0x02, kind, index]);
    for p in parts {
        xof.update(p);
    }
    let mut out = [0u8; 32];
    xof.finalize_xof().read(&mut out);
    out
}

/// `voter_id = SHAKE256(76 02 08 00 || sk_v)[0..32]`: the census id of an enrolment secret.
pub fn voter_id_from_secret(sk_v: &[u8; 32]) -> Digest {
    shake32(SHAKE_KIND_VOTER_ID, 0, &[sk_v])
}

/// `t = SHAKE256(76 02 07 00 || eid || voter_id || rho)[0..32]`: the hiding handle a package v4
/// carries instead of the voter id; `rho` is 32 fresh random bytes per submission.
pub fn handle(election_id: &[u8; 32], voter_id: &[u8; 32], rho: &[u8; 32]) -> Digest {
    shake32(SHAKE_KIND_HANDLE, 0, &[election_id, voter_id, rho])
}

/// `Kf_i = SHAKE256(76 02 0D i || ss_i || eid)[0..32]`, `ss_i` the shared secret of the hub's
/// ML-KEM encapsulation to warden `index` (a KEM cannot carry a chosen key).
pub fn flag_key(index: u8, shared: &SharedKey, election_id: &[u8; 32]) -> Zeroizing<Digest> {
    Zeroizing::new(shake32(
        SHAKE_KIND_FLAG_KEY,
        index,
        &[shared.as_bytes(), election_id],
    ))
}

/// RH3: `pad_i(k)`, chunk `k mod 8` (16 bytes, u128 LE mod p) of `SHAKE256(76 02 0A i || Kf_i ||
/// (k div 8) as u64 LE)[0..128]`; `k` counts logged ballot entries from 0.
pub fn flag_pad(index: u8, flag_key: &[u8; 32], k: u64) -> Fp {
    let mut xof = Shake256::default();
    xof.update(&[0x76, 0x02, SHAKE_KIND_FLAG_PAD, index]);
    xof.update(flag_key);
    xof.update(&(k / 8).to_le_bytes());
    let mut block = Zeroizing::new([0u8; 128]);
    xof.finalize_xof().read(block.as_mut());
    let (chunks, _) = block.as_chunks::<16>();
    let c = chunks
        .get(usize::try_from(k % 8).unwrap_or(0))
        .copied()
        .unwrap_or([0; 16]);
    Fp::from_u128_reduced(u128::from_le_bytes(c))
}

/// RM4: `t_d = SHAKE256(76 02 0C 00 || eid || d)[0..32]`, the handle of dealer `d`'s zero package.
pub fn zero_handle(election_id: &[u8; 32], dealer: u8) -> Digest {
    shake32(SHAKE_KIND_ZERO_HANDLE, 0, &[election_id, &[dealer]])
}

/// `hf_i = SHAKE256(76 02 0B i || Kf_i)[0..32]`: the public tag of warden `index`'s flag key.
pub fn flag_tag(index: u8, flag_key: &[u8; 32]) -> Digest {
    shake32(SHAKE_KIND_FLAG_TAG, index, &[flag_key])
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
