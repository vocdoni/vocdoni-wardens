//! Chunked transfer of large WebSocket messages (SPEC.md "Limits"). A message whose encoding
//! exceeds `CHUNK_BYTES` is sent as ordered chunks under its own frame id; the receiver keeps one
//! open transfer per session, bounded by `MAX_TRANSFER_BYTES`, and checks the digest at the end.
use serde::de::DeserializeOwned;
use thiserror::Error;
use wardens_crypto::{Digest, h};

use crate::error::DecodeError;
use crate::tags::hash as ht;
use crate::wire::{CHUNK_BYTES, Chunk, MAX_TRANSFER_BYTES, decode};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransferError {
    #[error("chunked message of {0} bytes is outside (CHUNK_BYTES, MAX_TRANSFER_BYTES]")]
    Size(u64),
    #[error("chunk is out of order, empty or past the declared length")]
    Order,
    #[error("chunk of another message while one is still open")]
    Interleaved,
    #[error("chunk header differs from the first chunk's")]
    Header,
    #[error("reassembled message does not match its digest")]
    Digest,
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),
}

/// `H("transfer", message)`.
pub fn transfer_digest(message: &[u8]) -> Digest {
    h(ht::TRANSFER, &[message])
}

/// [`transfer_digest`] of `head || tail`.
pub fn transfer_digest_parts(head: &[u8], tail: &[u8]) -> Digest {
    h(ht::TRANSFER, &[head, tail])
}

/// True if `message` must be sent in chunks.
pub fn needs_chunks(message: &[u8]) -> bool {
    message.len() > CHUNK_BYTES
}

/// The chunks of `message` in order; `digest` is its [`transfer_digest`]. The caller checks
/// [`needs_chunks`] and the [`MAX_TRANSFER_BYTES`] cap first.
pub fn chunks(message: &[u8], digest: Digest) -> impl Iterator<Item = Chunk> + '_ {
    let total = message.len() as u64;
    message.chunks(CHUNK_BYTES).scan(0u64, move |offset, data| {
        let c = Chunk {
            total,
            digest,
            offset: *offset,
            data: data.to_vec(),
        };
        *offset += data.len() as u64;
        Some(c)
    })
}

/// [`chunks`] of the message `head || tail`, without joining the two: a custody offer's shared
/// envelopes and one warden's own ciphertexts (SPEC.md "Custody").
pub fn chunks_of_parts<'a>(
    head: &'a [u8],
    tail: &'a [u8],
    digest: Digest,
) -> impl Iterator<Item = Chunk> + 'a {
    let total = head.len() + tail.len();
    (0..total.div_ceil(CHUNK_BYTES)).map(move |k| {
        let (start, end) = (k * CHUNK_BYTES, ((k + 1) * CHUNK_BYTES).min(total));
        let mut data = Vec::with_capacity(end - start);
        if start < head.len() {
            data.extend_from_slice(head.get(start..end.min(head.len())).unwrap_or_default());
        }
        if end > head.len() {
            let from = start.saturating_sub(head.len());
            data.extend_from_slice(tail.get(from..end - head.len()).unwrap_or_default());
        }
        Chunk {
            total: total as u64,
            digest,
            offset: start as u64,
            data,
        }
    })
}

struct Open {
    id: u64,
    total: u64,
    digest: Digest,
    buf: Vec<u8>,
}

/// One session's receiving side: at most one open transfer, whose chunks arrive in order.
pub struct Reassembler {
    open: Option<Open>,
    limit: u64,
}

impl Default for Reassembler {
    fn default() -> Self {
        Reassembler::with_limit(MAX_TRANSFER_BYTES)
    }
}

impl Reassembler {
    /// A reassembler refusing messages over `limit` bytes (at most `MAX_TRANSFER_BYTES`).
    pub fn with_limit(limit: usize) -> Reassembler {
        Reassembler {
            open: None,
            limit: limit.min(MAX_TRANSFER_BYTES) as u64,
        }
    }

    /// True while a transfer is open: the next chunk must continue it.
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Adds a chunk received under frame `id`; returns the whole message and its declared digest
    /// once complete (check both with [`finish`]). Any error is a protocol violation: the caller
    /// drops the session.
    pub fn push(&mut self, id: u64, c: Chunk) -> Result<Option<(Vec<u8>, Digest)>, TransferError> {
        if c.total <= CHUNK_BYTES as u64 || c.total > self.limit {
            return Err(TransferError::Size(c.total));
        }
        let open = match &mut self.open {
            None if c.offset == 0 => self.open.insert(Open {
                id,
                total: c.total,
                digest: c.digest,
                // Grown as data arrives: `total` is the sender's claim.
                buf: Vec::new(),
            }),
            None => return Err(TransferError::Order),
            Some(o) if o.id != id => return Err(TransferError::Interleaved),
            Some(o) if (o.total, o.digest) != (c.total, c.digest) => {
                return Err(TransferError::Header);
            }
            Some(o) => o,
        };
        let end = c.offset.checked_add(c.data.len() as u64);
        if c.data.is_empty()
            || c.offset != open.buf.len() as u64
            || end.is_none_or(|e| e > open.total)
        {
            return Err(TransferError::Order);
        }
        open.buf.extend_from_slice(&c.data);
        if open.buf.len() as u64 == open.total {
            return Ok(self.open.take().map(|o| (o.buf, o.digest)));
        }
        Ok(None)
    }
}

/// Digest check, then strict decode of a reassembled message (run it off the async executor).
pub fn finish<T: DeserializeOwned + serde::Serialize>(
    message: &[u8],
    digest: &Digest,
) -> Result<T, TransferError> {
    if transfer_digest(message) != *digest {
        return Err(TransferError::Digest);
    }
    Ok(decode(message)?)
}
