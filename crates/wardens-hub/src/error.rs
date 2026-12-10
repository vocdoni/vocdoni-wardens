//! Hub errors and the mapping to wire `ApiError`s.
use wardens_protocol::wire::{AdmissionError, ApiError, ErrorCode};

use crate::store::HubStoreError;

#[derive(Debug, thiserror::Error)]
pub enum HubError {
    #[error("store: {0}")]
    Store(#[from] HubStoreError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("registry: {0}")]
    Registry(String),
    #[error("config: {0}")]
    Config(String),
    #[error("hub is stopped")]
    Stopped,
    #[error("background task failed: {0}")]
    Join(String),
}

/// `ApiError` without batch errors.
pub fn api_error(code: ErrorCode, detail: impl Into<String>) -> ApiError {
    ApiError {
        code,
        detail: detail.into(),
        batch_errors: Vec::new(),
    }
}

/// `BatchRejected` with its per-envelope errors.
pub fn batch_rejected(errors: Vec<(u32, AdmissionError)>) -> ApiError {
    ApiError {
        code: ErrorCode::BatchRejected,
        detail: format!("{} envelope(s) rejected", errors.len()),
        batch_errors: errors,
    }
}

impl From<&HubError> for ApiError {
    fn from(e: &HubError) -> ApiError {
        match e {
            HubError::Store(HubStoreError::NotFound) => {
                api_error(ErrorCode::NotFound, "election not found")
            }
            HubError::Store(HubStoreError::InvalidState(s)) => {
                api_error(ErrorCode::InvalidState, format!("invalid state {s:?}"))
            }
            HubError::Store(HubStoreError::Exists) => {
                api_error(ErrorCode::ElectionExists, "election already exists")
            }
            HubError::Store(HubStoreError::Conflict(why)) => api_error(ErrorCode::Conflict, *why),
            HubError::Store(HubStoreError::LiveCap(why)) => {
                api_error(ErrorCode::InvalidState, why.clone())
            }
            HubError::Stopped => api_error(ErrorCode::Unavailable, "hub is stopping"),
            other => api_error(ErrorCode::Internal, other.to_string()),
        }
    }
}
