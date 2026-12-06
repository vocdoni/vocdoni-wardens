//! Typed errors of the crypto layer. Decoders return these and never panic.
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("{what}: expected {expected} bytes, got {got}")]
    InvalidLength {
        what: &'static str,
        expected: usize,
        got: usize,
    },
    #[error("field element is not canonical (>= p)")]
    NonCanonicalField,
    #[error("ML-KEM encapsulation key failed the FIPS 203 check")]
    InvalidEncapsKey,
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,
    #[error("signature verification failed")]
    BadSignature,
    #[error("signing failed")]
    SigningFailed,
    #[error("sealed data does not open under this key")]
    Sealed,
    #[error("threshold must satisfy 1 <= theta <= nu")]
    InvalidThreshold,
    #[error("interpolation needs at least one point")]
    NoPoints,
    #[error("evaluation index 0 is reserved for the secret")]
    ZeroIndex,
    #[error("duplicate evaluation index {0}")]
    DuplicateIndex(u8),
}
