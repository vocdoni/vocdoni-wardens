//! Canonical little-endian encoding helpers (D3). The reader checks every declared length
//! against a caller-supplied limit before taking bytes, and never panics.
use wardens_crypto::Fp;

use crate::error::DecodeError;

#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer { buf: Vec::new() }
    }

    pub fn with_capacity(n: usize) -> Writer {
        Writer {
            buf: Vec::with_capacity(n),
        }
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn fp(&mut self, v: Fp) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    /// Raw bytes, no prefix (fixed-size items).
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }

    /// A u32 length or count prefix. Every encoded item is bounded far below 2^32 by the
    /// D2/D6 limits, which callers validate first; the saturation is unreachable in practice.
    pub fn len_prefix(&mut self, n: usize) -> &mut Self {
        self.u32(u32::try_from(n).unwrap_or(u32::MAX))
    }

    /// `u32 length || bytes`.
    pub fn var_bytes(&mut self, b: &[u8]) -> &mut Self {
        self.len_prefix(b.len());
        self.raw(b)
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len()
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.buf.len() {
            return Err(DecodeError::Truncated);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let b = self.take(N)?;
        b.try_into().map_err(|_| DecodeError::Truncated)
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(u8::from_le_bytes(self.array::<1>()?))
    }

    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.array::<4>()?))
    }

    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.array::<8>()?))
    }

    pub fn fp(&mut self) -> Result<Fp, DecodeError> {
        Fp::from_le_bytes(self.array::<8>()?).map_err(|_| DecodeError::NonCanonicalField)
    }

    /// Reads a u32 prefix and rejects it if above `max`, before touching the payload.
    pub fn len_prefix(&mut self, max: usize) -> Result<usize, DecodeError> {
        let n = self.u32()?;
        let n = usize::try_from(n).map_err(|_| DecodeError::LengthTooLarge {
            len: u64::from(n),
            max: max as u64,
        })?;
        if n > max {
            return Err(DecodeError::LengthTooLarge {
                len: n as u64,
                max: max as u64,
            });
        }
        Ok(n)
    }

    pub fn var_bytes(&mut self, max: usize) -> Result<&'a [u8], DecodeError> {
        let n = self.len_prefix(max)?;
        self.take(n)
    }

    pub fn finish(self) -> Result<(), DecodeError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}
