//! The error value of every export: a plain object `{ kind, reason, detail?, min? }` (SDK spec
//! §8). `kind` names the TypeScript error class, `reason` its fixed reason; `detail` is text this
//! crate wrote, never a secret; `min` is a u64 as a decimal string.
use serde::Serialize;

/// The TypeScript error class an error maps to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    /// `InvalidInputError`: bad hex, JSON, seed, params or receipt from the caller.
    InvalidInput,
    /// `TrustAnchorError`: `malformed` or `empty` trusted list.
    TrustAnchor,
    /// `SignerError`: `bad_request`, `bad_public_key`, `bad_signature`, `not_extractable`,
    /// `destroyed`.
    Signer,
    /// `HubDecodeError`: hub bytes that do not decode strictly.
    HubDecode,
    /// `VerificationError`: hub data that fails a check against a signature or the trust anchor.
    Verification,
    /// `BallotError`: `cast_at_bound`, with `min` when a recast asked for it.
    Ballot,
    /// `BallotRuleError`: votes or weight outside the election's ballot rules; names the rule.
    BallotRule,
    /// `ElectionNotReadyError`: `key_set`, the election has no key set yet.
    ElectionNotReady,
    /// Cannot happen: a DTO that does not serialize.
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Error {
    pub kind: Kind,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<String>,
}

impl Error {
    pub fn new(kind: Kind, reason: &str, detail: impl Into<String>) -> Self {
        Error {
            kind,
            reason: reason.to_string(),
            detail: Some(detail.into()),
            min: None,
        }
    }

    pub fn invalid(reason: &str, detail: impl Into<String>) -> Self {
        Error::new(Kind::InvalidInput, reason, detail)
    }

    pub fn signer(reason: &str, detail: impl Into<String>) -> Self {
        Error::new(Kind::Signer, reason, detail)
    }

    pub fn decode(detail: impl std::fmt::Display) -> Self {
        Error::new(Kind::HubDecode, "decode", detail.to_string())
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self)
            .unwrap_or_else(|_| r#"{"kind":"internal","reason":"json"}"#.to_string())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} {}", self.kind, self.reason)?;
        match &self.detail {
            Some(d) => write!(f, ": {d}"),
            None => Ok(()),
        }
    }
}

/// A DTO as a JSON string; its types always serialize.
pub(crate) fn json<T: Serialize>(v: &T) -> Result<String, Error> {
    serde_json::to_string(v).map_err(|e| Error::new(Kind::Internal, "json", e.to_string()))
}

#[cfg(target_arch = "wasm32")]
impl From<Error> for wasm_bindgen::JsValue {
    fn from(e: Error) -> Self {
        js_sys::JSON::parse(&e.to_json()).unwrap_or(wasm_bindgen::JsValue::NULL)
    }
}
