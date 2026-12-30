//! A recorded hub transcript: the GET responses a check read, by path, so the same check can run
//! again offline ([`crate::HubClient::replay`]) on exactly those bytes.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use wardens_protocol::wire::{decode, encode};

use crate::error::SdkError;

pub const TRANSCRIPT_VERSION: u8 = 1;

/// Postcard: the version byte, then a map from the request path (`/v1/...`) to the response's
/// HTTP status and body. A path read twice keeps its last response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transcript {
    pub version: u8,
    pub responses: BTreeMap<String, (u16, Vec<u8>)>,
}

impl Transcript {
    pub fn new() -> Self {
        Transcript {
            version: TRANSCRIPT_VERSION,
            responses: BTreeMap::new(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, SdkError> {
        Ok(encode(self)?)
    }

    /// Strict: canonical postcard (sorted, distinct paths), no trailing bytes, this version.
    pub fn decode(bytes: &[u8]) -> Result<Self, SdkError> {
        let t: Transcript = decode(bytes)?;
        if t.version != TRANSCRIPT_VERSION {
            return Err(SdkError::InvalidInput("unknown transcript version"));
        }
        Ok(t)
    }
}
