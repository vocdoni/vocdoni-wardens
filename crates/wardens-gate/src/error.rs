//! The gate's refusals: `{ "error": <code>, "message", "retryAfter"? }` with the status the code
//! names. A refusal never carries a request body, a seed or a link.
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct GateError {
    pub code: &'static str,
    pub status: u16,
    pub message: String,
    pub retry_after: Option<u64>,
}

impl GateError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> GateError {
        GateError {
            code,
            status,
            message: message.into(),
            retry_after: None,
        }
    }

    pub fn bad(code: &'static str, message: impl Into<String>) -> GateError {
        GateError::new(400, code, message)
    }

    pub fn limit(code: &'static str, message: impl Into<String>, retry_after: u64) -> GateError {
        GateError {
            retry_after: Some(retry_after.max(1)),
            ..GateError::new(429, code, message)
        }
    }

    /// A store failure refuses the request: no limit is applied without its counter.
    pub fn store(e: impl std::fmt::Display) -> GateError {
        tracing::warn!(error = %e, "gate store failed");
        GateError::new(503, "store_unavailable", "the gate's store failed")
    }

    pub fn hub(e: impl std::fmt::Display) -> GateError {
        tracing::warn!(error = %e, "hub unreachable");
        GateError::new(503, "hub_unavailable", "the hub did not answer")
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Body<'a> {
    error: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
}

impl IntoResponse for GateError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = Body {
            error: self.code,
            message: &self.message,
            retry_after: self.retry_after,
        };
        let mut resp = (status, axum::Json(body)).into_response();
        if let Some(secs) = self.retry_after {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        resp
    }
}
