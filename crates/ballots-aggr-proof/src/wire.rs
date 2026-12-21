//! Shard proof bytes: `version || postcard(BatchProof)`, decoded strictly (size cap, the
//! current version byte only, re-encode equality), never panicking on untrusted bytes.

use p3_batch_stark::BatchProof;

use crate::config::Config;

/// The first byte of every shard proof.
pub const SHARD_PROOF_VERSION: u8 = 0x01;
/// Refused before decoding: a shard proof is a few hundred kilobytes to a few megabytes.
pub const MAX_SHARD_PROOF_BYTES: usize = 32 << 20;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WireError {
    #[error("proof above {MAX_SHARD_PROOF_BYTES} bytes")]
    TooLarge,
    #[error("empty proof")]
    Empty,
    #[error("unknown proof version byte")]
    Version,
    #[error("proof body does not decode")]
    Decode,
    #[error("proof body is not canonical")]
    NonCanonical,
    #[error("proof body does not encode")]
    Encode,
}

pub fn encode(proof: &BatchProof<Config>) -> Result<Vec<u8>, WireError> {
    let mut out = vec![SHARD_PROOF_VERSION];
    let body = postcard::to_allocvec(proof).map_err(|_| WireError::Encode)?;
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode(bytes: &[u8]) -> Result<BatchProof<Config>, WireError> {
    if bytes.len() > MAX_SHARD_PROOF_BYTES {
        return Err(WireError::TooLarge);
    }
    let (version, body) = bytes.split_first().ok_or(WireError::Empty)?;
    if *version != SHARD_PROOF_VERSION {
        return Err(WireError::Version);
    }
    let proof: BatchProof<Config> = postcard::from_bytes(body).map_err(|_| WireError::Decode)?;
    let again = postcard::to_allocvec(&proof).map_err(|_| WireError::Encode)?;
    if again != body {
        return Err(WireError::NonCanonical);
    }
    Ok(proof)
}
