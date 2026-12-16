//! Local trust anchor: the warden list file (SPEC.md "Registry and trusted list").
use std::path::Path;

use wardens_protocol::params::{TrustedWardens, parse_warden_list};

use crate::error::SdkError;

/// Loads `TrustedWardens` from a warden list file (`<slh_pk hex> <name>` per line).
pub fn load_trusted_wardens(path: &Path) -> Result<TrustedWardens, SdkError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| SdkError::TrustedFile(format!("{}: {e}", path.display())))?;
    parse_trusted_wardens(&text)
}

/// `TrustedWardens` from a warden list's text, as [`load_trusted_wardens`] reads it.
pub fn parse_trusted_wardens(text: &str) -> Result<TrustedWardens, SdkError> {
    let list = parse_warden_list(text)?;
    Ok(TrustedWardens::from_public_keys(
        list.into_iter().map(|(pk, _)| pk),
    )?)
}
