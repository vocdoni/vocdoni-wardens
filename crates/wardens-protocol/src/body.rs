//! Ballot bodies (SPEC.md "Admission rules"): the postcard encoding of the envelope in its public
//! form without its proof, then the proof bytes, addressed by `H("body", bytes)`. A reader checks
//! the length and the address of what it received before it decodes anything.
use thiserror::Error;
use wardens_crypto::{Digest, USER_PK_LEN, USER_SIG_LEN, h};

use crate::error::DecodeError;
use crate::package::{BallotEnvelope, PackageLayout};
use crate::params::{ElectionParams, Eligibility};
use crate::tags::hash as ht;
use crate::wire::{MAX_PROOF_BYTES, decode_prefix, encode};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BodyError {
    #[error("body over the election's largest")]
    TooLong,
    #[error("body of {got} bytes, announced {want}")]
    Length { got: usize, want: u32 },
    #[error("body does not hash to its address")]
    Hash,
    #[error("body envelope: {0}")]
    Decode(DecodeError),
}

/// The body of an envelope whose `package` is already the public form (the caller converts a
/// submitted one first). An empty proof reads back as none.
pub fn body_bytes(env: &BallotEnvelope) -> Result<Vec<u8>, DecodeError> {
    let proof = env.validity_proof.as_deref().unwrap_or_default();
    let mut out = encode(&BallotEnvelope {
        version: env.version,
        package: env.package.clone(),
        voter_pk: env.voter_pk.clone(),
        voter_sig: env.voter_sig.clone(),
        validity_proof: None,
        csp_sig: env.csp_sig.clone(),
    })?;
    out.extend_from_slice(proof);
    Ok(out)
}

pub fn body_hash(bytes: &[u8]) -> Digest {
    h(ht::BODY, &[bytes])
}

/// Checks `bytes` against `max`, then the announced length, then `hash`, and only then decodes
/// the envelope prefix strictly; the rest is the proof. Never panics.
pub fn open_body(
    bytes: &[u8],
    hash: &Digest,
    len: Option<u32>,
    max: usize,
) -> Result<BallotEnvelope, BodyError> {
    if bytes.len() > max {
        return Err(BodyError::TooLong);
    }
    if let Some(want) = len
        && usize::try_from(want).ok() != Some(bytes.len())
    {
        return Err(BodyError::Length {
            got: bytes.len(),
            want,
        });
    }
    if body_hash(bytes) != *hash {
        return Err(BodyError::Hash);
    }
    let (mut env, proof) = decode_prefix::<BallotEnvelope>(bytes).map_err(BodyError::Decode)?;
    if env.validity_proof.is_some() {
        return Err(BodyError::Decode(DecodeError::InvalidValue(
            "a proof inside the body's envelope",
        )));
    }
    env.validity_proof = (!proof.is_empty()).then(|| proof.to_vec());
    Ok(env)
}

/// The largest body of an election: `MAX_PROOF_BYTES` and the encoding of its largest public
/// envelope (voter key and signature, and the credential signature in CSP mode).
pub fn max_body_len(params: &ElectionParams) -> usize {
    let bytes = |n: usize| varint_len(n) + n;
    let csp = match params.eligibility {
        Eligibility::Census { .. } => 1,
        Eligibility::Csp { .. } => 1 + bytes(USER_SIG_LEN),
    };
    let package = PackageLayout::new(params).public_len();
    // version, package, voter key, voter signature, the `None` proof tag, csp_sig
    1 + bytes(package) + bytes(USER_PK_LEN) + bytes(USER_SIG_LEN) + 1 + csp + MAX_PROOF_BYTES
}

/// Bytes of postcard's varint of `n`.
fn varint_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}
