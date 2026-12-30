//! Strict decoders of single `/v1` responses for the TypeScript transport, as JSON DTOs. What
//! they return is the hub's word, unauthenticated; `receipt_check` is the strict receipt parse.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

use serde::{Deserialize, Serialize};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::Consistency;
use wardens_protocol::wire::{
    AdmissionError, ApiError, ElectionInfo, PackageStatus, QueueBlock, ResultResponse,
    SubmitOutcome, SubmitResponse, WardensResponse, decode,
};

use crate::errors::{Error, json};
use crate::meta::variant_name;

/// Hub-supplied text kept on an error object, in characters (SDK spec §8).
pub const MAX_DETAIL_CHARS: usize = 512;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApiErrorDto {
    code: String,
    /// Untrusted hub text, cut at [`MAX_DETAIL_CHARS`].
    detail: String,
    batch_errors: Vec<BatchErrorDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BatchErrorDto {
    position: u32,
    error: String,
    /// `CastAtBehind`: unix seconds, a decimal string; an untrusted hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    min: Option<String>,
}

/// An `ApiError` body: `{ code, detail, batchErrors: [{ position, error, min? }] }`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn decode_api_error(bytes: &[u8]) -> Result<String, Error> {
    let e: ApiError = decode(bytes).map_err(Error::decode)?;
    json(&ApiErrorDto {
        code: name(&e.code)?,
        detail: e.detail.chars().take(MAX_DETAIL_CHARS).collect(),
        batch_errors: (e.batch_errors.iter())
            .map(|(position, err)| {
                Ok(BatchErrorDto {
                    position: *position,
                    error: name(err)?,
                    min: match err {
                        AdmissionError::CastAtBehind { min } => Some(min.to_string()),
                        _ => None,
                    },
                })
            })
            .collect::<Result<_, Error>>()?,
    })
}

fn name<T: Serialize>(v: &T) -> Result<String, Error> {
    variant_name(v).ok_or_else(|| Error::decode("unnamed variant"))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WardenDto {
    warden_id: String,
    slh_pk: String,
    display_name: String,
    connected: bool,
}

#[derive(Serialize)]
struct WardensDto {
    wardens: Vec<WardenDto>,
}

/// `GET /v1/wardens`: `{ wardens: [{ wardenId, slhPk, displayName, connected }] }`, as served.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn decode_wardens(bytes: &[u8]) -> Result<String, Error> {
    let r: WardensResponse = decode(bytes).map_err(Error::decode)?;
    json(&WardensDto {
        wardens: (r.wardens.into_iter())
            .map(|w| WardenDto {
                warden_id: hex::encode(w.warden_id),
                slh_pk: hex::encode(w.slh_pk),
                display_name: w.display_name,
                connected: w.connected,
            })
            .collect(),
    })
}

/// `failed` with its reason apart, as `ElectionFailedError` carries it.
pub(crate) fn state_and_failure(s: ElectionState) -> (&'static str, Option<&'static str>) {
    match s {
        ElectionState::Failed(r) => (
            "failed",
            Some(match r {
                FailReason::CeremonyTimeout => "ceremony_timeout",
                FailReason::TallyTimeout => "tally_timeout",
                FailReason::Inconsistent => "inconsistent",
            }),
        ),
        s => (s.as_db_str(), None),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ElectionStateDto {
    election_id: String,
    state: &'static str,
    failure: Option<&'static str>,
    batch_count: u32,
    has_key_set: bool,
}

/// `GET /v1/elections/{id}`, unauthenticated: `{ electionId, state, failure, batchCount,
/// hasKeySet }`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn decode_election_state(bytes: &[u8]) -> Result<String, Error> {
    let i: ElectionInfo = decode(bytes).map_err(Error::decode)?;
    let (state, failure) = state_and_failure(i.state);
    json(&ElectionStateDto {
        election_id: hex::encode(i.params.election_id),
        state,
        failure,
        batch_count: i.batch_count,
        has_key_set: i.key_set.is_some(),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultDto {
    state: &'static str,
    failure: Option<&'static str>,
    /// Decimal strings.
    tally: Option<Vec<String>>,
    consistency: Option<&'static str>,
    partial_indices: Vec<u8>,
    abstain_indices: Vec<u8>,
}

/// `GET /v1/elections/{id}/result`, unauthenticated: `{ state, failure, tally, consistency,
/// partialIndices, abstainIndices }`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn decode_result(bytes: &[u8]) -> Result<String, Error> {
    let r: ResultResponse = decode(bytes).map_err(Error::decode)?;
    let (state, failure) = state_and_failure(r.state);
    json(&ResultDto {
        state,
        failure,
        tally: (r.result.as_ref()).map(|x| x.tally.iter().map(u64::to_string).collect()),
        consistency: r.result.as_ref().map(|x| match x.consistency {
            Consistency::Consistent => "consistent",
            Consistency::NoCrossCheck => "noCrossCheck",
        }),
        partial_indices: r.partials.iter().map(|p| p.index).collect(),
        abstain_indices: r.abstains.iter().map(|a| a.index).collect(),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PackageStatusDto {
    fate: &'static str,
    batch_no: Option<u32>,
    position: Option<u32>,
    nacked_by: Option<Vec<u8>>,
    rejected_by: Option<u8>,
    queued: Option<QueuedDto>,
    refused: Option<RefusedDto>,
}

/// Hub hints, untrusted; numbers above 2^53 - 1 are cut to it so JavaScript reads them exactly.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct QueuedDto {
    seq: u64,
    ahead: u64,
    since_ms: u64,
    retry_after_ms: u64,
    blocked: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RefusedDto {
    error: String,
    /// `CastAtBehind`: unix seconds, a decimal string.
    #[serde(skip_serializing_if = "Option::is_none")]
    min: Option<String>,
    at_ms: u64,
}

const MAX_SAFE: u64 = (1 << 53) - 1;

/// `GET /v1/elections/{id}/packages/{digest}`: `{ fate, batchNo, position, nackedBy,
/// rejectedBy, queued, refused }`. A rejection's proof is not returned.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn decode_package_status(bytes: &[u8]) -> Result<String, Error> {
    let s: PackageStatus = decode(bytes).map_err(Error::decode)?;
    let mut d = PackageStatusDto {
        fate: "unknown",
        batch_no: None,
        position: None,
        nacked_by: None,
        rejected_by: None,
        queued: None,
        refused: None,
    };
    match s {
        PackageStatus::Unknown => {}
        PackageStatus::Logged { batch_no, position } => {
            (d.fate, d.batch_no, d.position) = ("logged", Some(batch_no), Some(position));
        }
        PackageStatus::Quarantined { nacked_by } => {
            (d.fate, d.nacked_by) = ("quarantined", Some(nacked_by));
        }
        PackageStatus::Rejected { index, .. } => {
            (d.fate, d.rejected_by) = ("rejected", Some(index));
        }
        PackageStatus::Queued {
            seq,
            ahead,
            since_ms,
            retry_after_ms,
            blocked,
        } => {
            d.fate = "queued";
            d.queued = Some(QueuedDto {
                seq: seq.min(MAX_SAFE),
                ahead: ahead.min(MAX_SAFE),
                since_ms: since_ms.min(MAX_SAFE),
                retry_after_ms: retry_after_ms.min(MAX_SAFE),
                blocked: blocked.map(|b| match b {
                    QueueBlock::HeldCaps => "heldCaps",
                    QueueBlock::Committee => "committee",
                }),
            });
        }
        PackageStatus::Refused { error, at_ms } => {
            d.fate = "refused";
            d.refused = Some(RefusedDto {
                error: name(&error)?,
                min: match error {
                    AdmissionError::CastAtBehind { min } => Some(min.to_string()),
                    _ => None,
                },
                at_ms: at_ms.min(MAX_SAFE),
            });
        }
    }
    json(&d)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OutcomeDto {
    outcome: &'static str,
    seq: Option<u64>,
    batch_no: Option<u32>,
    position: Option<u32>,
    error: Option<String>,
    /// `CastAtBehind`: unix seconds, a decimal string.
    #[serde(skip_serializing_if = "Option::is_none")]
    min: Option<String>,
}

#[derive(Serialize)]
struct SubmitDto {
    outcomes: Vec<OutcomeDto>,
}

/// A 202 of `POST /v1/elections/{id}/batches`, the hub's word: `{ outcomes: [{ outcome, seq,
/// batchNo, position, error, min? }] }`, one per envelope in request order.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn decode_submit_response(bytes: &[u8]) -> Result<String, Error> {
    let r: SubmitResponse = decode(bytes).map_err(Error::decode)?;
    let dto = |outcome| OutcomeDto {
        outcome,
        seq: None,
        batch_no: None,
        position: None,
        error: None,
        min: None,
    };
    let outcomes = (r.outcomes.into_iter())
        .map(|o| {
            Ok(match o {
                SubmitOutcome::Queued { seq } => OutcomeDto {
                    seq: Some(seq.min(MAX_SAFE)),
                    ..dto("queued")
                },
                SubmitOutcome::AlreadyQueued { seq } => OutcomeDto {
                    seq: Some(seq.min(MAX_SAFE)),
                    ..dto("alreadyQueued")
                },
                SubmitOutcome::AlreadyLogged { batch_no, position } => OutcomeDto {
                    batch_no: Some(batch_no),
                    position: Some(position),
                    ..dto("alreadyLogged")
                },
                SubmitOutcome::Refused { error } => OutcomeDto {
                    error: Some(name(&error)?),
                    min: match error {
                        AdmissionError::CastAtBehind { min } => Some(min.to_string()),
                        _ => None,
                    },
                    ..dto("refused")
                },
            })
        })
        .collect::<Result<_, Error>>()?;
    json(&SubmitDto { outcomes })
}

/// A voter's receipt file (SDK spec §2): exactly these keys.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReceiptDto {
    election_id: String,
    pkg_digest: String,
    params_hex: String,
}

/// Strict `parseReceipt`: the three keys only, lowercase hex without `0x`, 32-byte ids, and
/// canonical params of `electionId`. Returns the receipt as JSON; `invalidInput` `receipt`
/// otherwise.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn receipt_check(receipt_json: &str) -> Result<String, Error> {
    let bad = |d: String| Error::invalid("receipt", d);
    let r: ReceiptDto = serde_json::from_str(receipt_json).map_err(|e| bad(e.to_string()))?;
    let id = lower_hex(&r.election_id, Some(32)).ok_or_else(|| bad("electionId".into()))?;
    lower_hex(&r.pkg_digest, Some(32)).ok_or_else(|| bad("pkgDigest".into()))?;
    let params = lower_hex(&r.params_hex, None).ok_or_else(|| bad("paramsHex".into()))?;
    let p = ElectionParams::decode_canonical(&params).map_err(|e| bad(format!("params: {e}")))?;
    if p.election_id.as_slice() != id.as_slice() {
        return Err(bad("params of another election".into()));
    }
    json(&r)
}

/// Lowercase hex without a prefix, of `len` bytes when given.
fn lower_hex(s: &str, len: Option<usize>) -> Option<Vec<u8>> {
    if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let bytes = hex::decode(s).ok()?;
    len.is_none_or(|n| bytes.len() == n).then_some(bytes)
}
