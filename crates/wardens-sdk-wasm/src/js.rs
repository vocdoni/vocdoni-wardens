//! The JS surface: reports as plain objects (`JSON.parse` of [`Report::to_json`]), progress as
//! `{phase, batchesDone, batchesTotal, proofsChecked}`. A panic traps the instance: the caller
//! reports `incomplete` and discards it.
use js_sys::{Function, JSON};
use wardens_sdk::Progress;
use wasm_bindgen::prelude::*;

use crate::report::{Report, progress_json};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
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
  checkKind: CheckKind;
  ballotProofsChecked: boolean;
  receipt: ReceiptReport | null;
  trustSource: TrustSource | null;
  trustListSha256: string;
  bytesReceived: number;
  error: string | null;
}
export interface Progress {
  phase: "batches" | "revisit";
  batchesDone: number;
  batchesTotal: number;
  proofsChecked: number;
}
"#;

fn to_js(r: &Report) -> JsValue {
    JSON::parse(&r.to_json()).unwrap_or(JsValue::NULL)
}

#[wasm_bindgen(unchecked_return_type = "Report")]
pub async fn verify_election(
    hub_url: String,
    election_id_hex: String,
    trusted_list_text: String,
    trust_source: String,
    check_ballot_proofs: bool,
    receipt_hex: Option<String>,
    #[wasm_bindgen(unchecked_param_type = "((p: Progress) => void) | undefined")]
    on_progress: Option<Function>,
) -> JsValue {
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
) -> JsValue {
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
) -> JsValue {
    let r = crate::verify::verify_election_bytes(
        &transcript,
        &election_id_hex,
        &trusted_list_text,
        &trust_source,
        check_ballot_proofs,
        receipt_hex.as_deref(),
    )
    .await;
    to_js(&r)
}
