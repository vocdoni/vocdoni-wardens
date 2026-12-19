//! Explorer errors: every response under `/explorer/v1` that is not a 200 is
//! `{"error": "<message>", "code": <number>}`, with the status the code's first three digits name.
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;

/// Error codes; a code is never reused for another meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    BadParameter = 4000,
    UnknownParameter = 4001,
    MalformedHex = 4002,
    ElectionNotFound = 4040,
    BatchNotFound = 4041,
    PageNotFound = 4043,
    RouteNotFound = 4044,
    WardenNotFound = 4045,
    MetadataNotFound = 4046,
    /// A shard's result before its group's `end` (SPEC.md "Election groups").
    ResultEmbargoed = 4047,
    GroupNotFound = 4048,
    MethodNotAllowed = 4050,
    Internal = 5000,
    /// Admission refused: retryable.
    Busy = 5030,
    /// The query itself exceeds the work budget, so a retry would fail the same way.
    OverBudget = 5031,
}

impl Code {
    pub fn number(self) -> u16 {
        self as u16
    }

    pub fn status(self) -> StatusCode {
        StatusCode::from_u16(self.number() / 10).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

/// The JSON body of every explorer error.
#[derive(Serialize, ToSchema)]
pub struct ErrorBody {
    /// What went wrong, for people; clients match on `code`.
    #[schema(example = "page 7 is past the last page, 2")]
    pub error: String,
    /// 4000 bad parameter, 4001 unknown parameter, 4002 malformed hex, 4040 election not found,
    /// 4041 batch not found, 4043 page not found, 4044 route not found, 4047 result embargoed
    /// until the group's end, 4048 group not found, 4050 method not allowed, 5000 internal, 5030
    /// busy (retry after `Retry-After` seconds), 5031 over the work budget (not retryable).
    #[schema(
        example = 4043,
        minimum = 4000,
        maximum = 5999,
        value_type = u16
    )]
    pub code: u16,
}

#[derive(Debug)]
pub struct ExplorerError {
    pub code: Code,
    pub message: String,
}

impl ExplorerError {
    pub fn new(code: Code, message: impl Into<String>) -> ExplorerError {
        ExplorerError {
            code,
            message: message.into(),
        }
    }

    pub fn bad(message: impl Into<String>) -> ExplorerError {
        ExplorerError::new(Code::BadParameter, message)
    }

    pub fn busy(message: impl Into<String>) -> ExplorerError {
        ExplorerError::new(Code::Busy, message)
    }

    /// An internal failure: logged with its detail, answered without it.
    pub fn internal(detail: impl std::fmt::Display) -> ExplorerError {
        tracing::warn!(error = %detail, "explorer read failed");
        ExplorerError::new(Code::Internal, "internal error")
    }

    pub fn election_not_found() -> ExplorerError {
        ExplorerError::new(Code::ElectionNotFound, "election not found")
    }
}

/// A query over the work budget was interrupted by the progress handler: not broken, but the
/// same query would be interrupted again, so it is not answered as busy.
impl From<rusqlite::Error> for ExplorerError {
    fn from(e: rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::OperationInterrupted) => {
                ExplorerError::new(Code::OverBudget, "query over the explorer's work budget")
            }
            _ => ExplorerError::internal(e),
        }
    }
}

impl From<crate::store::HubStoreError> for ExplorerError {
    fn from(e: crate::store::HubStoreError) -> Self {
        match e {
            crate::store::HubStoreError::Sqlite(e) => e.into(),
            e => ExplorerError::internal(e),
        }
    }
}

impl From<wardens_protocol::error::DecodeError> for ExplorerError {
    fn from(e: wardens_protocol::error::DecodeError) -> Self {
        ExplorerError::internal(e)
    }
}

impl IntoResponse for ExplorerError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            error: self.message,
            code: self.code.number(),
        };
        let mut resp = (self.code.status(), axum::Json(body)).into_response();
        if self.code == Code::Busy {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        resp
    }
}
