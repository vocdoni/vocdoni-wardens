//! Election descriptions, ballots by layout and verification codes (SPEC.md "Election
//! metadata", "Verification code"): the `wardens_sdk::{metadata, receipt_code, gate}` functions
//! for the TypeScript SDK. Bytes cross as hex inside JSON, u64 values as decimal strings.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use wardens_ballot::params::{MAX_POLICY_LEN, StarkElectionParams};
use wardens_ballot::validator::policy_of;
use wardens_protocol::crypto::os_rng;
use wardens_protocol::params::{ElectionParams, compute_election_id};
use wardens_protocol::wire::{ElectionInfo, decode};
use wardens_sdk::ReceiptCode;
use wardens_sdk::gate::{Invitation, MAX_INVITATIONS, invitations_signing};
use wardens_sdk::metadata::{
    Layout, LayoutKind, LayoutTally, MetadataDraft, MetadataError, build_metadata, decode_tally,
    encode_answers, metadata_nonce, parse_metadata, validate_metadata,
};

use crate::errors::{Error, Kind, json};
use crate::keys::Purpose;
use crate::verify::parse_hex32;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** `JSON.parse(metadata_build(...))`: the document's bytes, its nonce, its layout and the
 * ballot mode the election must take (`ballot.mode` of `election_prepare`). */
export interface BuiltMetadataJson { bytes: string; nonce: string; layout: LayoutJson; mode: BallotModeJson }
export type LayoutKind = "single" | "multiple" | "ranked" | "yesno";
export interface LayoutJson {
  kind: LayoutKind;
  /** Options, or statements of a yesno layout. */
  choices: number;
  blank: boolean;
  min: number;
  max: number;
  /** Choices plus the blank option. */
  numFields: number;
  groupSize: number | null;
}
/** `JSON.parse(metadata_open(...))`: a document bound to the election and its policy. */
export interface OpenMetadataJson { metadata: unknown; layout: LayoutJson }
/** `JSON.parse(tally_decode(...))`: one entry per field, the blank option last. */
export interface LayoutTallyJson {
  kind: LayoutKind;
  options: { value: string; share: number | null; notApproved: string | null }[];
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

/// Canonical `params` and the policy `bytes` bound to them, as a reader checks before reading
/// a description: a policy of other params cannot change what the document means.
fn policy_for(params: &[u8], bytes: &[u8]) -> Result<StarkElectionParams, Error> {
    let p = params_of(params)?;
    if bytes.len() > MAX_POLICY_LEN {
        return Err(Error::new(
            Kind::Verification,
            "policy",
            "over MAX_POLICY_LEN bytes",
        ));
    }
    policy_of(&p, bytes).map_err(|e| Error::new(Kind::Verification, "policy", e.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BuiltJson<'a> {
    bytes: String,
    nonce: String,
    layout: &'a Layout,
    mode: crate::voter::ModeJson,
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
        mode: crate::voter::mode_json(&built.mode),
    })
}

#[derive(Serialize)]
struct OpenJson<'a> {
    metadata: serde_json::Value,
    layout: &'a Layout,
}

/// `doc` as the description of election `election_id_hex` under canonical `params`, whose id
/// derives from the organizer key and nonce, and the `policy` that binds them; then
/// `validate_metadata`. Any failure means the election has no description to show.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn metadata_open(
    doc: &[u8],
    params: &[u8],
    policy: &[u8],
    election_id_hex: &str,
) -> Result<String, Error> {
    let id = parse_hex32(election_id_hex)
        .ok_or_else(|| Error::invalid("election_id", "32-byte hex expected"))?;
    let s = policy_for(params, policy)?;
    let p = &s.wardens;
    if p.election_id != id || compute_election_id(&p.organizer_pk, &p.organizer_nonce) != id {
        return Err(Error::new(
            Kind::Verification,
            "metadata_mismatch",
            "the params are not those of this election id",
        ));
    }
    let (_, layout) = validate_metadata(doc, &s)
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

/// The field values of `answer_json` (the chosen option or statement indices, ranked in order,
/// the blank option at index `choices`) under `doc`'s layout; `ballotRule` names the rule a
/// refused answer breaks.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn ballot_encode(doc: &[u8], answer_json: &str) -> Result<Vec<u64>, Error> {
    let (_, layout) = parse_metadata(doc).map_err(meta_err)?;
    let answer: Vec<u32> =
        serde_json::from_str(answer_json).map_err(|e| Error::invalid("answers", e.to_string()))?;
    encode_answers(&layout, &answer)
        .map_err(|e| Error::new(Kind::BallotRule, "answers", e.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OptionJson {
    value: String,
    share: Option<f64>,
    not_approved: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LayoutTallyJson {
    kind: LayoutKind,
    options: Vec<OptionJson>,
    blank: bool,
    consistent: bool,
}

impl From<LayoutTally> for LayoutTallyJson {
    fn from(t: LayoutTally) -> Self {
        LayoutTallyJson {
            kind: t.kind,
            options: (t.options.into_iter())
                .map(|o| OptionJson {
                    value: o.value.to_string(),
                    share: o.share,
                    not_approved: o.not_approved.map(|n| n.to_string()),
                })
                .collect(),
            blank: t.blank,
            consistent: t.consistent,
        }
    }
}

/// The lane tally of `params`' election read per field for `counted` ballots, once `policy`
/// binds `params` and `doc` validates against it (SPEC.md "Election metadata": shares, sum
/// checks and a yesno layout's "did not approve").
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn tally_decode(
    doc: &[u8],
    params: &[u8],
    policy: &[u8],
    tally: Vec<u64>,
    counted: u64,
) -> Result<String, Error> {
    let s = policy_for(params, policy)?;
    let (_, layout) = validate_metadata(doc, &s)
        .map_err(|e| Error::new(Kind::Verification, "metadata_mismatch", e.to_string()))?;
    let read = decode_tally(&layout, &s, &tally, counted).map_err(meta_err)?;
    json(&LayoutTallyJson::from(read))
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
