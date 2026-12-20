//! `GET /v1/elections/{id}/bodies/{body_hash}` (SPEC.md "Admission rules"): a ballot body by
//! its address, from the body store alone. No listing.
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use wardens_protocol::wire::{self, ErrorCode, parse_hex32};

use super::{ApiResult, blocking, err, parse_id};
use crate::AppState;
use crate::bodies::BodyRead;

/// 200 with the bytes, 410 once the proof is purged, 404 for no such body.
pub(super) async fn get_body(
    State(app): State<AppState>,
    Path((id, hash)): Path<(String, String)>,
) -> ApiResult {
    let eid = parse_id(&id)?;
    let hash = parse_hex32(&hash)
        .map_err(|_| err(ErrorCode::BadRequest, "body hash must be 64 hex digits"))?;
    let bodies = app.bodies.clone();
    let read = blocking(move || bodies.read(&eid, &hash))
        .await?
        .map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
    match read {
        BodyRead::Present(bytes) => Ok((
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static(wire::CONTENT_TYPE),
            )],
            bytes,
        )
            .into_response()),
        BodyRead::Purged => Ok(StatusCode::GONE.into_response()),
        BodyRead::Missing => Err(err(ErrorCode::NotFound, "no such body")),
    }
}
