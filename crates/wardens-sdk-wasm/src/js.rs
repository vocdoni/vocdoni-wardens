//! The verifier's JS surface: reports as plain objects (`JSON.parse` of [`Report::to_json`]),
//! progress as `{phase, batchesDone, batchesTotal, proofsChecked}`; and the TypeScript types of
//! every export's JSON. A panic traps the instance: the caller reports `incomplete`, discards it.
use js_sys::{Function, JSON};
use wardens_sdk::Progress;
use wasm_bindgen::prelude::*;

use crate::errors::{Error, Kind};
use crate::report::{Report, progress_json};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** The error value every export throws (a trap is a `RuntimeError` instead). */
export interface WasmErrorObject {
  kind:
    | "invalidInput" | "trustAnchor" | "signer" | "hubDecode" | "verification" | "ballot" | "ballotRule"
    | "electionNotReady" | "internal";
  reason: string;
  detail?: string;
  /** A u64 as a decimal string. */
  min?: string;
}
/** `JSON.parse(versions())`. */
export interface VersionsJson {
  protocolVersion: number;
  paramsVersion: number;
  packageVersion: number;
  envelopeVersion: number;
  policyVersion: number;
  proofSuite: string;
  clockSkew: number;
  caps: {
    maxBodyBytes: number; maxBatchPackages: number; maxBatchBytes: number; maxProofBytes: number;
    maxComplaintProofBytes: number; maxPolicyBytes: number; maxNu: number; maxFields: number;
    maxCensus: number; maxCensusWeight: string; maxElectionDuration: number;
    maxTallyDeadline: number; userPkLen: number; userSigLen: number; credentialLen: number;
  };
  routes: Record<
    "health" | "elections" | "election" | "census" | "batches" | "batch" | "batchPackages"
    | "batchDigests" | "queue" | "close" | "log" | "manifest" | "exclusions" | "result" | "freeze" | "sums" | "counted"
    | "complaint" | "ready" | "readyStatus" | "package" | "extend" | "policy" | "wardens",
    string
  >;
  errorCodes: string[];
  admissionErrors: string[];
}
/** `JSON.parse(trustedSet.describe())`. */
export interface TrustedSetJson { count: number; sha256: string }
export type SignPurpose =
  "create-election" | "close-election" | "extend-tally-deadline" | "csp-credential" | "ballot";
/** The `request_json` argument of `sign_request_check` and `SecretKey.sign_request`. */
export interface SignRequestJson { purpose: SignPurpose; electionId: string; tag: string }
/** `JSON.parse(sign_request_check(...))`; u64 values are decimal strings. */
export interface SignRequestInfoJson {
  purpose: SignPurpose;
  electionId: string;
  issuedAt?: string;
  tallyDeadline?: string;
  voterId?: string;
  weight?: string;
  castAt?: string;
  pkgDigest?: string;
}
/** `JSON.parse(decode_api_error(bytes))`; `detail` is untrusted hub text, at most 512 chars. */
export interface ApiErrorJson {
  code: string;
  detail: string;
  batchErrors: { position: number; error: string; min?: string }[];
}
/** `JSON.parse(decode_wardens(bytes))`, as the hub serves it. */
export interface WardensJson {
  wardens: { wardenId: string; slhPk: string; displayName: string; connected: boolean }[];
}
export type StateJson = "key_ceremony" | "ready" | "closing" | "tallying" | "finished" | "failed";
export type FailureJson = "ceremony_timeout" | "tally_timeout" | "inconsistent";
/** `JSON.parse(decode_election_state(bytes))`, unauthenticated. */
export interface ElectionStateJson {
  electionId: string;
  state: StateJson;
  failure: FailureJson | null;
  batchCount: number;
  hasKeySet: boolean;
}
/** `JSON.parse(decode_result(bytes))`, unauthenticated; the tally as decimal strings. */
export interface ResultJson {
  state: StateJson;
  failure: FailureJson | null;
  tally: string[] | null;
  consistency: "consistent" | "noCrossCheck" | null;
  partialIndices: number[];
  abstainIndices: number[];
}
/** `JSON.parse(decode_package_status(bytes))`. */
export interface PackageStatusJson {
  fate: "unknown" | "logged" | "quarantined" | "rejected" | "queued" | "refused";
  batchNo: number | null;
  position: number | null;
  nackedBy: number[] | null;
  rejectedBy: number | null;
  queued: {
    seq: number; ahead: number; sinceMs: number; retryAfterMs: number;
    blocked: "heldCaps" | "committee" | null;
  } | null;
  /** `min`: `CastAtBehind` only, a decimal string. */
  refused: { error: string; min?: string; atMs: number } | null;
}
/** `JSON.parse(decode_submit_response(bytes))`, unauthenticated: one outcome per envelope. */
export interface SubmitResponseJson {
  outcomes: {
    outcome: "queued" | "alreadyQueued" | "alreadyLogged" | "refused";
    seq: number | null;
    batchNo: number | null;
    position: number | null;
    error: string | null;
    /** `CastAtBehind` only, a decimal string. */
    min?: string;
  }[];
}
/** `JSON.parse(receipt_check(json))`. */
export interface ReceiptJson { electionId: string; pkgDigest: string; paramsHex: string }
export type Verdict = "verified" | "refuted" | "incomplete" | "notClosed" | "cancelled";
export type CheckKind = "full" | "fullWithProofs" | "light";
export type TrustSource = "user" | "config" | "hub";
export interface ReceiptReport {
  pkgDigest: string;
  logged: boolean | null;
  batchNo: number | null;
  position: number | null;
  voterId: string | null;
  finalForVoter: boolean | null;
  excluded: boolean | null;
  counted: boolean;
  pinned: boolean;
  countedIndex: number | null;
  countedTotal: number | null;
}
export interface Report {
  verdict: Verdict;
  hubUrl: string | null;
  electionId: string;
  paramsDigest: string | null;
  manifestHead: string | null;
  state: "finished" | "failed_inconsistent" | null;
  tally: string[] | null;
  consistency: "consistent" | "noCrossCheck" | null;
  excludedCount: number | null;
  partials: number | null;
  countedCount: number | null;
  checkKind: CheckKind;
  ballotProofsChecked: boolean;
  /** The freeze binds the counted bodies; `false` for a freeze from before protocol 14. */
  bodiesBoundByFreeze: boolean | null;
  /** What the verdict does not cover, e.g. "ballot proofs not checked". */
  warnings: string[];
  receipt: ReceiptReport | null;
  trustSource: TrustSource | null;
  trustListSha256: string | null;
  bytesReceived: number;
  error: string | null;
  errorCode:
    | "receipt_params_mismatch" | "no_ballot_policy" | "body_missing" | "substituted"
    | "complaint_missing" | null;
}
export interface Progress {
  /** In `proofs`, `batchesDone` and `batchesTotal` count counted bodies. */
  phase: "batches" | "revisit" | "proofs";
  batchesDone: number;
  batchesTotal: number;
  proofsChecked: number;
}
"#;

fn to_js(r: &Report) -> Result<JsValue, Error> {
    JSON::parse(&r.to_json()).map_err(|_| Error::new(Kind::Internal, "json", "report"))
}

#[allow(clippy::too_many_arguments)]
#[wasm_bindgen(unchecked_return_type = "Report")]
pub async fn verify_election(
    hub_url: String,
    election_id_hex: String,
    trusted_list_text: String,
    trust_source: String,
    check_ballot_proofs: bool,
    receipt_hex: Option<String>,
    expected_params_hex: Option<String>,
    #[wasm_bindgen(unchecked_param_type = "((p: Progress) => void) | undefined")]
    on_progress: Option<Function>,
) -> Result<JsValue, Error> {
    let progress = |p: Progress| {
        if let (Some(f), Ok(v)) = (&on_progress, JSON::parse(&progress_json(&p))) {
            let _ = f.call1(&JsValue::NULL, &v);
        }
    };
    let r = crate::verify::verify_election(
        &hub_url,
        &election_id_hex,
        &trusted_list_text,
        &trust_source,
        check_ballot_proofs,
        receipt_hex.as_deref(),
        expected_params_hex.as_deref(),
        Some(&progress),
    )
    .await;
    to_js(&r)
}

#[wasm_bindgen(unchecked_return_type = "Report")]
pub async fn check_receipt(
    hub_url: String,
    election_id_hex: String,
    pkg_digest_hex: String,
    trusted_list_text: String,
    trust_source: String,
    expected_params_hex: String,
) -> Result<JsValue, Error> {
    let r = crate::verify::check_receipt(
        &hub_url,
        &election_id_hex,
        &pkg_digest_hex,
        &trusted_list_text,
        &trust_source,
        &expected_params_hex,
    )
    .await;
    to_js(&r)
}

#[wasm_bindgen(unchecked_return_type = "Report")]
pub async fn verify_election_bytes(
    transcript: Vec<u8>,
    election_id_hex: String,
    trusted_list_text: String,
    trust_source: String,
    check_ballot_proofs: bool,
    receipt_hex: Option<String>,
    expected_params_hex: Option<String>,
) -> Result<JsValue, Error> {
    let r = crate::verify::verify_election_bytes(
        &transcript,
        &election_id_hex,
        &trusted_list_text,
        &trust_source,
        check_ballot_proofs,
        receipt_hex.as_deref(),
        expected_params_hex.as_deref(),
    )
    .await;
    to_js(&r)
}

/// `wardens_sdk::group::verify_group` from `hub_url`'s group objects, as `GroupReportJson`.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen(unchecked_return_type = "GroupReportJson")]
pub async fn verify_group(
    hub_url: String,
    group_id_hex: String,
    manifest_digest_hex: String,
    trusted_list_text: String,
    check_ballot_proofs: bool,
    parallel: u32,
    observations_json: Option<String>,
    loopback_http: bool,
    allowed_hubs_json: Option<String>,
) -> Result<JsValue, Error> {
    let allowed: Option<Vec<String>> = match allowed_hubs_json.as_deref().map(serde_json::from_str)
    {
        None => None,
        Some(Ok(l)) => Some(l),
        Some(Err(e)) => return Err(Error::invalid("allowedHubs", e.to_string())),
    };
    let r = crate::group::verify_group(
        &hub_url,
        &group_id_hex,
        &manifest_digest_hex,
        &trusted_list_text,
        check_ballot_proofs,
        usize::try_from(parallel).unwrap_or(1),
        observations_json.as_deref(),
        loopback_http,
        allowed,
    )
    .await;
    JSON::parse(&r.to_json()).map_err(|_| Error::new(Kind::Internal, "json", "group report"))
}
