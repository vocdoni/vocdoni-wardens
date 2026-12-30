//! The local trust anchor: a trusted warden list (README format) parsed once and kept in the
//! instance as a handle that later exports take by reference.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use wardens_protocol::params::{TrustedWardens, parse_warden_list};

use crate::errors::{Error, Kind, json};

/// A parsed, non-empty trusted list and the SHA-256 of its exact text.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
#[derive(Clone, Debug)]
pub struct TrustedSet {
    trusted: TrustedWardens,
    sha256: String,
}

#[derive(Serialize)]
struct Description<'a> {
    count: usize,
    sha256: &'a str,
}

/// Parses `text`; a malformed line or a repeated key is `trustAnchor` `malformed`, a list with no
/// warden `trustAnchor` `empty`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn trusted_parse(text: &str) -> Result<TrustedSet, Error> {
    let malformed = |e: String| Error::new(Kind::TrustAnchor, "malformed", e);
    let list = parse_warden_list(text).map_err(|e| malformed(e.to_string()))?;
    if list.is_empty() {
        return Err(Error::new(Kind::TrustAnchor, "empty", "no warden listed"));
    }
    let trusted = TrustedWardens::from_public_keys(list.into_iter().map(|(pk, _)| pk))
        .map_err(|e| malformed(e.to_string()))?;
    Ok(TrustedSet {
        trusted,
        sha256: hex::encode(Sha256::digest(text.as_bytes())),
    })
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl TrustedSet {
    /// `{ count, sha256 }`: the distinct wardens and the lowercase hex SHA-256 of the text.
    pub fn describe(&self) -> Result<String, Error> {
        json(&Description {
            count: self.trusted.len(),
            sha256: &self.sha256,
        })
    }
}

impl TrustedSet {
    pub fn trusted(&self) -> &TrustedWardens {
        &self.trusted
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}
