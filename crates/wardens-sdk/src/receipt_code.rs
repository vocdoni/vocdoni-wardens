//! The verification code (SPEC.md "Verification code"): `base64url_nopad(0x01 || election_id ||
//! pkg_digest || params_digest)`, 97 bytes in 130 characters, short enough for a link fragment.
use wardens_protocol::params::ElectionParams;
use wardens_protocol::{Digest, ElectionId};

use crate::client::HubClient;
use crate::error::SdkError;

pub const RECEIPT_CODE_VERSION: u8 = 0x01;
pub const RECEIPT_CODE_BYTES: usize = 97;
pub const RECEIPT_CODE_CHARS: usize = 130;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptCode {
    pub election_id: ElectionId,
    pub pkg_digest: Digest,
    pub params_digest: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptCodeError {
    #[error("a verification code is 130 characters")]
    Length,
    #[error("a verification code uses the unpadded base64url alphabet only")]
    Alphabet,
    #[error("a verification code ends with zero bits")]
    TrailingBits,
    #[error("unknown verification code version {0}")]
    Version(u8),
}

impl ReceiptCode {
    /// The code of the ballot `pkg_digest` in the election of `params`.
    pub fn new(params: &ElectionParams, pkg_digest: &Digest) -> ReceiptCode {
        ReceiptCode {
            election_id: params.election_id,
            pkg_digest: *pkg_digest,
            params_digest: params.digest(),
        }
    }

    pub fn to_bytes(&self) -> [u8; RECEIPT_CODE_BYTES] {
        let mut b = [0u8; RECEIPT_CODE_BYTES];
        let parts = [
            &[RECEIPT_CODE_VERSION][..],
            &self.election_id,
            &self.pkg_digest,
            &self.params_digest,
        ];
        let mut at = 0;
        for p in parts {
            if let Some(dst) = b.get_mut(at..at + p.len()) {
                dst.copy_from_slice(p);
            }
            at += p.len();
        }
        b
    }

    pub fn encode(&self) -> String {
        let bytes = self.to_bytes();
        let mut out = String::with_capacity(RECEIPT_CODE_CHARS);
        let (mut acc, mut bits) = (0u32, 0u32);
        for b in bytes {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                out.push(char::from(sextet((acc >> bits) & 63)));
            }
        }
        if bits > 0 {
            out.push(char::from(sextet((acc << (6 - bits)) & 63)));
        }
        out
    }

    /// Strict: surrounding ASCII whitespace is trimmed; then exactly 130 characters of the
    /// URL-safe alphabet without padding, zero trailing bits and version 0x01.
    pub fn decode(code: &str) -> Result<ReceiptCode, ReceiptCodeError> {
        let s = code.trim_ascii().as_bytes();
        if s.len() != RECEIPT_CODE_CHARS {
            return Err(ReceiptCodeError::Length);
        }
        let mut bytes = Vec::with_capacity(RECEIPT_CODE_BYTES);
        let (mut acc, mut bits) = (0u32, 0u32);
        for &c in s {
            let v = ALPHABET
                .iter()
                .position(|&a| a == c)
                .ok_or(ReceiptCodeError::Alphabet)? as u32;
            acc = ((acc << 6) | v) & 0xFFFF;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                bytes.push(((acc >> bits) & 0xFF) as u8);
            }
        }
        // 130 · 6 = 776 + 4: the last character's low 4 bits are padding.
        if acc & ((1 << bits) - 1) != 0 {
            return Err(ReceiptCodeError::TrailingBits);
        }
        let take = |r: std::ops::Range<usize>| -> [u8; 32] {
            let mut d = [0u8; 32];
            if let Some(src) = bytes.get(r) {
                d.copy_from_slice(src);
            }
            d
        };
        match bytes.first() {
            Some(&RECEIPT_CODE_VERSION) if bytes.len() == RECEIPT_CODE_BYTES => Ok(ReceiptCode {
                election_id: take(1..33),
                pkg_digest: take(33..65),
                params_digest: take(65..97),
            }),
            Some(&v) => Err(ReceiptCodeError::Version(v)),
            None => Err(ReceiptCodeError::Length),
        }
    }
}

fn sextet(v: u32) -> u8 {
    ALPHABET.get(v as usize).copied().unwrap_or(b'A')
}

/// The election's params as the hub serves them, once their digest is the code's; a code of
/// other params is `ReceiptCodeParams`, which says nothing about the hub's data (the code is
/// unsigned). The caller then runs the receipt check pinned to these params.
pub async fn resolve_receipt_code(
    client: &HubClient,
    code: &ReceiptCode,
) -> Result<ElectionParams, SdkError> {
    let info = client.election(&code.election_id).await?;
    if info.params.election_id != code.election_id || info.params.digest() != code.params_digest {
        return Err(SdkError::ReceiptCodeParams);
    }
    Ok(info.params)
}
