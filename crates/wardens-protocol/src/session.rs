//! Warden <-> hub session authentication (D9): fresh 32-byte challenge, `session` signature.
use rand_core::CryptoRng;
use wardens_crypto::{CryptoError, WardenPublicKey, WardenSigningKey};

use crate::WardenId;
use crate::encoding::Writer;
use crate::params::{TrustedWardens, warden_id};
use crate::tags::sig as st;

/// Body of tag `session`: `challenge(32) || warden_id`.
pub fn session_body(challenge: &[u8; 32], warden_id: &WardenId) -> Vec<u8> {
    let mut w = Writer::with_capacity(64);
    w.raw(challenge).raw(warden_id);
    w.finish()
}

/// Warden side: `(slh_pk, sig)` for the hub's challenge.
pub fn answer_challenge<R: CryptoRng + ?Sized>(
    challenge: &[u8; 32],
    sk: &WardenSigningKey,
    rng: &mut R,
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let pk = sk.public_key();
    let sig = sk.sign(st::SESSION, &session_body(challenge, &warden_id(&pk)), rng)?;
    Ok((pk.as_bytes().to_vec(), sig))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    #[error("malformed public key")]
    BadKey,
    #[error("warden is not registered")]
    Unregistered,
    #[error("bad session signature")]
    BadSignature,
}

/// Hub side: accept only registered keys with a valid signature over this connection's challenge.
pub fn verify_session(
    challenge: &[u8; 32],
    slh_pk: &[u8],
    sig: &[u8],
    registry: &TrustedWardens,
) -> Result<WardenId, SessionError> {
    let pk = WardenPublicKey::from_bytes(slh_pk).map_err(|_| SessionError::BadKey)?;
    let id = warden_id(&pk);
    if registry.get(&id) != Some(&pk) {
        return Err(SessionError::Unregistered);
    }
    pk.verify(st::SESSION, &session_body(challenge, &id), sig)
        .map_err(|_| SessionError::BadSignature)?;
    Ok(id)
}
