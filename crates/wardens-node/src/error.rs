//! Node errors. `StoreError` and `SecretError` fold into `NodeError`.
use wardens_protocol::wire::ErrorCode;

use crate::secrets::SecretError;
use crate::store::StoreError;

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("secrets: {0}")]
    Secret(#[from] SecretError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto: {0}")]
    Crypto(#[from] wardens_protocol::crypto::CryptoError),
    #[error("decode: {0}")]
    Decode(#[from] wardens_protocol::error::DecodeError),
    /// The hub answered with a status, size or body the warden cannot use.
    #[error("hub http: {0}")]
    Http(String),
    /// No answer: connect, send or read failed, or the session is gone (SPEC.md
    /// "Reconciliation": logged once per outage).
    #[error("hub unreachable: {0}")]
    Unreachable(String),
    #[error("hub answered {code:?}: {detail}")]
    Hub { code: ErrorCode, detail: String },
    #[error("catch-up verification failed: {0}")]
    Verify(String),
    #[error("{detail}")]
    Refused { code: ErrorCode, detail: String },
    #[error("node stopped")]
    Stopped,
    #[error("background task failed: {0}")]
    Join(String),
    #[error("config: {0}")]
    Config(String),
}

impl NodeError {
    pub fn refused(code: ErrorCode, detail: impl Into<String>) -> NodeError {
        NodeError::Refused {
            code,
            detail: detail.into(),
        }
    }

    /// The code reported to the hub in a `WardenToHub::Error`.
    pub fn code(&self) -> ErrorCode {
        match self {
            NodeError::Refused { code, .. } => *code,
            NodeError::Verify(_) => ErrorCode::Conflict,
            NodeError::Store(StoreError::Halted(_)) => ErrorCode::ConflictingTallyInput,
            NodeError::Store(StoreError::ManifestNotBound(_) | StoreError::Destroyed(_)) => {
                ErrorCode::InvalidState
            }
            NodeError::Store(StoreError::CommittedBatch(_) | StoreError::NotNext(_)) => {
                ErrorCode::Conflict
            }
            NodeError::Store(StoreError::Duplicate { .. } | StoreError::VoterCap { .. }) => {
                ErrorCode::BatchRejected
            }
            NodeError::Store(StoreError::ValidatedFull { .. } | StoreError::LowDisk(_)) => {
                ErrorCode::Busy
            }
            _ => ErrorCode::Internal,
        }
    }
}
