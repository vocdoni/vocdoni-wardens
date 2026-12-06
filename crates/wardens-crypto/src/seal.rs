//! At-rest sealing of hub secrets (openings, dummy secrets, flag keys) under a per-election key:
//! XChaCha20-Poly1305 (RustCrypto `chacha20poly1305`) with a random 192-bit nonce per seal and
//! the row the secret belongs to as associated data. A local storage format, not a protocol
//! object.
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::error::CryptoError;

pub const SEAL_NONCE_LEN: usize = 24;
pub const SEAL_TAG_LEN: usize = 16;

/// `nonce || ciphertext || tag`; `aad` (the row it belongs to) is authenticated, not stored.
pub fn seal<R: CryptoRng + ?Sized>(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Vec<u8> {
    let mut nonce = [0u8; SEAL_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    // Encryption fails only past the cipher's length limit (256 GiB), far above any row.
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .unwrap_or_default();
    let mut out = Vec::with_capacity(SEAL_NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

/// Inverse of [`seal`]; a wrong key, `aad` or any changed byte is refused.
pub fn unseal(
    key: &[u8; 32],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (nonce, ct) = sealed
        .split_first_chunk::<SEAL_NONCE_LEN>()
        .ok_or(CryptoError::Sealed)?;
    if ct.len() < SEAL_TAG_LEN {
        return Err(CryptoError::Sealed);
    }
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    cipher
        .decrypt(&XNonce::from(*nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Sealed)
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
        assert!(unseal(&key, b"row 1", &s[..SEAL_NONCE_LEN + 15]).is_err());
        let t = seal(&key, b"row 1", &msg, &mut rng);
        assert_ne!(t[..SEAL_NONCE_LEN], s[..SEAL_NONCE_LEN], "fresh nonce");
    }
}
