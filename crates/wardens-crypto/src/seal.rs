//! At-rest sealing of hub secrets (openings, dummy secrets, flag keys) under a per-election key:
//! encrypt-then-MAC with BLAKE3, a keyed XOF as the keystream and a keyed hash as the tag, both
//! keys derived from the election key. A local storage format, not a protocol object.
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::CryptoError;

pub const SEAL_NONCE_LEN: usize = 24;
pub const SEAL_TAG_LEN: usize = 32;

fn keys(key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    (
        Zeroizing::new(blake3::derive_key("vocdoni-wardens v1 at-rest-stream", key)),
        Zeroizing::new(blake3::derive_key("vocdoni-wardens v1 at-rest-mac", key)),
    )
}

fn xor_stream(enc: &[u8; 32], nonce: &[u8], data: &mut [u8]) {
    let mut reader = blake3::Hasher::new_keyed(enc).update(nonce).finalize_xof();
    let mut block = Zeroizing::new([0u8; 64]);
    for chunk in data.chunks_mut(64) {
        reader.fill(block.as_mut());
        for (d, k) in chunk.iter_mut().zip(block.iter()) {
            *d ^= k;
        }
    }
}

fn tag(mac: &[u8; 32], aad: &[u8], nonce: &[u8], ct: &[u8]) -> [u8; SEAL_TAG_LEN] {
    let mut h = blake3::Hasher::new_keyed(mac);
    h.update(&(aad.len() as u64).to_le_bytes())
        .update(aad)
        .update(nonce)
        .update(ct);
    *h.finalize().as_bytes()
}

/// `nonce || ciphertext || tag`; `aad` (the row it belongs to) is authenticated, not stored.
pub fn seal<R: CryptoRng + ?Sized>(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Vec<u8> {
    let (enc, mac) = keys(key);
    let mut nonce = [0u8; SEAL_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let mut ct = plaintext.to_vec();
    xor_stream(&enc, &nonce, &mut ct);
    let t = tag(&mac, aad, &nonce, &ct);
    let mut out = Vec::with_capacity(SEAL_NONCE_LEN + ct.len() + SEAL_TAG_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&t);
    out
}

/// Inverse of [`seal`]; a wrong key, `aad` or any changed byte is refused (constant-time tag).
pub fn unseal(
    key: &[u8; 32],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let n = sealed
        .len()
        .checked_sub(SEAL_NONCE_LEN + SEAL_TAG_LEN)
        .ok_or(CryptoError::Sealed)?;
    let (nonce, rest) = sealed.split_at(SEAL_NONCE_LEN);
    let (ct, t) = rest.split_at(n);
    let (enc, mac) = keys(key);
    if !bool::from(tag(&mac, aad, nonce, ct).ct_eq(t)) {
        return Err(CryptoError::Sealed);
    }
    let mut pt = Zeroizing::new(ct.to_vec());
    xor_stream(&enc, nonce, &mut pt);
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_round_trips_and_refuses_any_change() {
        let mut rng = crate::os_rng();
        let key = [7u8; 32];
        let msg = vec![0xAB; 150];
        let s = seal(&key, b"row 1", &msg, &mut rng);
        assert_eq!(s.len(), 150 + SEAL_NONCE_LEN + SEAL_TAG_LEN);
        assert_eq!(&unseal(&key, b"row 1", &s).unwrap()[..], &msg[..]);
        assert!(
            !s.windows(8).any(|w| w == [0xAB; 8]),
            "no plaintext in the sealed bytes"
        );
        assert!(unseal(&[8; 32], b"row 1", &s).is_err());
        assert!(unseal(&key, b"row 2", &s).is_err());
        for i in [0, SEAL_NONCE_LEN, s.len() - 1] {
            let mut t = s.clone();
            t[i] ^= 1;
            assert!(unseal(&key, b"row 1", &t).is_err(), "byte {i}");
        }
        assert!(unseal(&key, b"row 1", &s[..10]).is_err());
        assert_ne!(seal(&key, b"row 1", &msg, &mut rng), s, "fresh nonce");
    }
}
