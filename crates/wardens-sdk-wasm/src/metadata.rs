//! Election descriptions, ballots by question and verification codes (SPEC.md "Election
//! metadata", "Verification code"): the `wardens_sdk::{metadata, receipt_code, gate}` functions
//! for the TypeScript SDK. Bytes cross as hex inside JSON, u64 values as decimal strings.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use wardens_protocol::crypto::os_rng;
use wardens_protocol::params::{ElectionParams, compute_election_id};
use wardens_protocol::wire::{ElectionInfo, decode};
use wardens_sdk::ReceiptCode;
use wardens_sdk::gate::{Invitation, MAX_INVITATIONS, invitations_signing};
use wardens_sdk::metadata::{
    Layout, MetadataDraft, MetadataError, QuestionTally, build_metadata, decode_tally,
    encode_answers, metadata_nonce, parse_metadata, validate_metadata,
};

use crate::errors::{Error, Kind, json};
use crate::keys::Purpose;
use crate::verify::parse_hex32;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** `JSON.parse(metadata_build(...))`: the document's bytes, its nonce and its layout. */
export interface BuiltMetadataJson { bytes: string; nonce: string; layout: LayoutJson }
export interface QuestionLayoutJson {
  kind: "single" | "multiple" | "ranked";
  first: number;
  fields: number;
  blank: boolean;
  min: number;
  max: number;
}
export interface LayoutJson { numFields: number; maxValue: number; questions: QuestionLayoutJson[] }
/** `JSON.parse(metadata_open(...))`: a document bound to the election id, and its layout. */
export interface OpenMetadataJson { metadata: unknown; layout: LayoutJson }
/** `JSON.parse(tally_decode(...))`, one entry per question. */
export interface QuestionTallyJson {
  kind: "single" | "multiple" | "ranked";
  options: { value: string; share: number | null }[];
  blank: boolean;
  consistent: boolean;
}
/** `JSON.parse(receipt_code_decode(...))`. */
export interface ReceiptCodeJson { electionId: string; pkgDigest: string; paramsDigest: string }
/** `JSON.parse(receipt_code_resolve(...))`: a receipt pinned to the params the code names. */
export interface ResolvedReceiptJson { electionId: string; pkgDigest: string; paramsHex: string }
"#;

fn meta_err(e: MetadataError) -> Error {
    Error::invalid("metadata", e.to_string())
}

fn params_of(bytes: &[u8]) -> Result<ElectionParams, Error> {
    ElectionParams::decode_canonical(bytes).map_err(|e| Error::invalid("params", e.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BuiltJson<'a> {
    bytes: String,
    nonce: String,
    layout: &'a Layout,
}

/// The document of `draft_json` (`MetadataDraft`: no `v`, no `salt`) with a fresh salt from the
/// OS CSPRNG; pass `nonce` as the election's `organizerNonce`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn metadata_build(draft_json: &str) -> Result<String, Error> {
    metadata_build_with(draft_json, &mut os_rng())
}

/// [`metadata_build`] with the caller's RNG; native tests only.
pub fn metadata_build_with<R: CryptoRng + ?Sized>(
    draft_json: &str,
    rng: &mut R,
) -> Result<String, Error> {
    let draft: MetadataDraft =
        serde_json::from_str(draft_json).map_err(|e| Error::invalid("metadata", e.to_string()))?;
    let built = build_metadata(draft, rng).map_err(meta_err)?;
    json(&BuiltJson {
        bytes: hex::encode(&built.bytes),
        nonce: hex::encode(built.nonce),
        layout: &built.layout,
    })
}

#[derive(Serialize)]
struct OpenJson<'a> {
    metadata: serde_json::Value,
    layout: &'a Layout,
}

/// `doc` as the description of election `election_id_hex` with canonical `params` as served: their
/// id derives from the organizer key and nonce, so `doc` is the one document the id names; then
/// `validate_metadata`. Any failure means the election has no description to show.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn metadata_open(doc: &[u8], params: &[u8], election_id_hex: &str) -> Result<String, Error> {
    let id = parse_hex32(election_id_hex)
        .ok_or_else(|| Error::invalid("election_id", "32-byte hex expected"))?;
    let p = params_of(params)?;
    if p.election_id != id || compute_election_id(&p.organizer_pk, &p.organizer_nonce) != id {
        return Err(Error::new(
            Kind::Verification,
            "metadata_mismatch",
            "the params are not those of this election id",
        ));
    }
    let (_, layout) = validate_metadata(doc, &p)
        .map_err(|e| Error::new(Kind::Verification, "metadata_mismatch", e.to_string()))?;
    let metadata = serde_json::from_slice(doc).map_err(|e| Error::decode(e.to_string()))?;
    json(&OpenJson {
        metadata,
        layout: &layout,
    })
}

/// The layout of a document by its own rules, without params (an organizer's editor).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn metadata_layout(doc: &[u8]) -> Result<String, Error> {
    let (_, layout) = parse_metadata(doc).map_err(meta_err)?;
    json(&layout)
}

/// `H("election-metadata", doc)`, lowercase hex.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn metadata_nonce_hex(doc: &[u8]) -> String {
    hex::encode(metadata_nonce(doc))
}

/// The field values of `answers_json` (one list of option indices per question) under `doc`'s
/// rules; `ballotRule` names the question and rule a refused answer breaks.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn ballot_encode(doc: &[u8], answers_json: &str) -> Result<Vec<u64>, Error> {
    let (_, layout) = parse_metadata(doc).map_err(meta_err)?;
    let answers: Vec<Vec<u32>> =
        serde_json::from_str(answers_json).map_err(|e| Error::invalid("answers", e.to_string()))?;
    encode_answers(&layout, &answers)
        .map_err(|e| Error::new(Kind::BallotRule, "answers", e.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OptionJson {
    value: String,
    share: Option<f64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct QuestionJson {
    kind: wardens_sdk::metadata::QuestionType,
    options: Vec<OptionJson>,
    blank: bool,
    consistent: bool,
}

impl From<QuestionTally> for QuestionJson {
    fn from(q: QuestionTally) -> Self {
        QuestionJson {
            kind: q.kind,
            options: (q.options.into_iter())
                .map(|o| OptionJson {
                    value: o.value.to_string(),
                    share: o.share,
                })
                .collect(),
            blank: q.blank,
            consistent: q.consistent,
        }
    }
}

/// The stock tally of `params` read by question for `counted` ballots, once `doc` validates
/// against `params` (SPEC.md "Election metadata": shares and sum checks).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn tally_decode(
    doc: &[u8],
    params: &[u8],
    tally: Vec<u64>,
    counted: u64,
) -> Result<String, Error> {
    let p = params_of(params)?;
    let (_, layout) = validate_metadata(doc, &p)
        .map_err(|e| Error::new(Kind::Verification, "metadata_mismatch", e.to_string()))?;
    let read = decode_tally(&layout, &p, &tally, counted).map_err(meta_err)?;
    json(&read.into_iter().map(QuestionJson::from).collect::<Vec<_>>())
}

/// `H("params", canonical(params))`, lowercase hex, of canonical params.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn params_digest(params: &[u8]) -> Result<String, Error> {
    Ok(hex::encode(params_of(params)?.digest()))
}

/// The verification code of ballot `pkg_digest_hex` in the election of canonical `params`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn receipt_code_encode(pkg_digest_hex: &str, params: &[u8]) -> Result<String, Error> {
    let digest = parse_hex32(pkg_digest_hex)
        .ok_or_else(|| Error::invalid("receipt", "pkgDigest: 32-byte hex expected"))?;
    Ok(ReceiptCode::new(&params_of(params)?, &digest).encode())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CodeJson {
    election_id: String,
    pkg_digest: String,
    params_digest: String,
}

fn decode_code(code: &str) -> Result<ReceiptCode, Error> {
    ReceiptCode::decode(code).map_err(|e| Error::invalid("receipt_code", e.to_string()))
}

/// The parts of a verification code, strictly decoded.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn receipt_code_decode(code: &str) -> Result<String, Error> {
    let c = decode_code(code)?;
    json(&CodeJson {
        election_id: hex::encode(c.election_id),
        pkg_digest: hex::encode(c.pkg_digest),
        params_digest: hex::encode(c.params_digest),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResolvedJson {
    election_id: String,
    pkg_digest: String,
    params_hex: String,
}

/// A code resolved against `GET /v1/elections/{id}`'s body: the receipt `{electionId,
/// pkgDigest, paramsHex}` once the served params' digest is the code's; otherwise
/// `verification` `receipt_params_mismatch` (the code is unsigned: never a refutation).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn receipt_code_resolve(code: &str, election_info: &[u8]) -> Result<String, Error> {
    let c = decode_code(code)?;
    let info: ElectionInfo = decode(election_info).map_err(Error::decode)?;
    if info.params.election_id != c.election_id || info.params.digest() != c.params_digest {
        return Err(Error::new(
            Kind::Verification,
            "receipt_params_mismatch",
            crate::report::RECEIPT_NOT_OF_ELECTION,
        ));
    }
    json(&ResolvedJson {
        election_id: hex::encode(c.election_id),
        pkg_digest: hex::encode(c.pkg_digest),
        params_hex: hex::encode(info.params.canonical()),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitationJson {
    email: String,
    seed: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SigningJson {
    purpose: Purpose,
    election_id: String,
    tag: &'static str,
    body: String,
    message: String,
}

/// The organizer's signing request for a gate invitation list (`[{email, seed}]`, seeds 32-byte
/// hex, at most 50), for the signer contract's `gate-invitations` purpose.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn gate_invitations_signing(
    election_id_hex: &str,
    invitations_json: &str,
) -> Result<String, Error> {
    let id = parse_hex32(election_id_hex)
        .ok_or_else(|| Error::invalid("election_id", "32-byte hex expected"))?;
    let list: Vec<InvitationJson> = serde_json::from_str(invitations_json)
        .map_err(|e| Error::invalid("invitations", e.to_string()))?;
    if list.is_empty() || list.len() > MAX_INVITATIONS {
        return Err(Error::invalid("invitations", "1 to 50 invitations"));
    }
    let invitations = (list.into_iter())
        .map(|i| {
            let seed = parse_hex32(&i.seed)
                .ok_or_else(|| Error::invalid("invitations", "seed: 32-byte hex expected"))?;
            Ok(Invitation {
                email: i.email,
                seed,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let s = invitations_signing(&id, &invitations);
    json(&SigningJson {
        purpose: Purpose::GateInvitations,
        election_id: hex::encode(id),
        tag: s.tag,
        message: hex::encode(wardens_protocol::crypto::signing_message(s.tag, &s.body)),
        body: hex::encode(&s.body),
    })
}
