//! Organizer exports (SDK spec §4, §9): prepare a draft, check a saved one, build the create,
//! close and extend requests from an external signature and check the hub's answers. Every step
//! is a `wardens_sdk::flow` call, so the bytes are the native `Organizer`'s.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::wardens_shape;
use wardens_ballot::params::{MAX_POLICY_LEN, StarkElectionParams, ballot_rules};
use wardens_protocol::credential::CspPublicKey;
use wardens_protocol::crypto::{UserPublicKey, os_rng};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, MAX_CENSUS, compute_election_id,
    voter_id as voter_id_of,
};
use wardens_protocol::wire::{
    CloseResponse, CreateElectionResponse, ElectionInfo, ExtendResponse, WardensResponse, decode,
    encode,
};
use wardens_protocol::{ElectionId, WardenId};
use wardens_sdk::SdkError;
use wardens_sdk::flow::{self, ElectionSpec, Signing};

use crate::decode::state_and_failure;
use crate::errors::{Error, Kind, json};
use crate::keys::Purpose;
use crate::trust::TrustedSet;
use crate::verify::parse_hex32;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** The `config_json` of `election_prepare`; u64 values are decimal strings. */
export interface ElectionConfigJson {
  nu: number;
  theta: number;
  quorumQ: number;
  /** Warden ids; absent: the hub's connected trusted wardens, ascending, first `nu`. */
  committee?: string[];
  allowThetaOne?: boolean;
  /** Default: `now`. */
  start?: string;
  end: string;
  eligibility:
    | { type: "census"; voters: ({ voterId: string; weight?: string } | { publicKey: string; weight?: string })[] }
    | { type: "csp"; cspPublicKey: string; maxVoters: number };
  ballot:
    | { type: "stock"; numFields: number; maxValue: string }
    | { type: "verified"; mode: BallotModeJson; maxWeight: string };
  /** 32-byte hex; absent: a random nonce. A described election's is its document's nonce. */
  organizerNonce?: string;
}
export interface BallotModeJson {
  numFields: number;
  minValue: string;
  maxValue: string;
  uniqueValues: boolean;
  costExponent: number;
  maxValueSum: string;
  minValueSum: string;
  costFromWeight: boolean;
  weighted: boolean;
}
/** Every `ElectionParams` field; u64 values are decimal strings, bytes lowercase hex. */
export interface ParamsJson {
  version: number;
  electionId: string;
  organizerNonce: string;
  nu: number;
  theta: number;
  quorumQ: number;
  numFields: number;
  maxValue: string;
  start: string;
  end: string;
  /** Bit 0: allow θ = 1; bit 1: verified. */
  flags: number;
  organizerPk: string;
  eligibility: { type: "census"; root: string; size: number } | { type: "csp"; cspPublicKey: string; maxVoters: number };
  ballotRules: string;
  committee: string[];
}
/** A policy file's metadata; its bytes are `PreparedOut.policy()`. */
export interface PolicyFileJson {
  electionId: string;
  fileName: string;
  sha256: string;
  rulesDigest: string;
  policyDigest: string;
}
/** `JSON.parse(prepared.describe())`, and the `expected_json` of `prepared_check`. */
export interface PreparedJson {
  electionId: string;
  paramsHex: string;
  params: ParamsJson;
  policy: PolicyFileJson | null;
}
/** A request for the signer: `body` and `message` are lowercase hex. */
export interface SigningJson {
  purpose: SignPurpose;
  electionId: string;
  tag: string;
  body: string;
  message: string;
}
/** `JSON.parse(election_open_params(...))`: params the organizer signed. */
export interface OpenParamsJson { electionId: string; paramsHex: string; params: ParamsJson }
/** `JSON.parse(election_create_response(...))`. */
export interface CreatedJson { electionId: string; state: StateJson; failure: FailureJson | null }
/** `JSON.parse(close_response(...))`. */
export interface ClosedJson { state: StateJson; failure: FailureJson | null }
/** `JSON.parse(extend_response(...))`. */
export interface ExtendedJson { tallyDeadline: string }
"#;

/// Extension of a policy file, as `wardens_verified::policy::policy_file_name` writes it.
const POLICY_EXT: &str = "policy";

/// A u64 as a decimal string: digits only, no sign and no leading zero.
#[derive(Clone, Copy, Debug)]
struct Dec(u64);

impl<'de> Deserialize<'de> for Dec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let canonical = digits && (s == "0" || !s.starts_with('0'));
        (canonical.then(|| s.parse().ok()).flatten())
            .map(Dec)
            .ok_or_else(|| D::Error::custom("a u64 as a decimal string expected"))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConfigJson {
    nu: u8,
    theta: u8,
    quorum_q: u8,
    #[serde(default)]
    committee: Option<Vec<String>>,
    #[serde(default)]
    allow_theta_one: bool,
    #[serde(default)]
    start: Option<Dec>,
    end: Dec,
    eligibility: EligibilityConfig,
    ballot: BallotConfig,
    #[serde(default)]
    organizer_nonce: Option<String>,
}

#[derive(Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum EligibilityConfig {
    Census {
        voters: Vec<VoterConfig>,
    },
    Csp {
        csp_public_key: String,
        max_voters: u32,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VoterConfig {
    #[serde(default)]
    voter_id: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    weight: Option<Dec>,
}

#[derive(Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum BallotConfig {
    Stock { num_fields: u8, max_value: Dec },
    Verified { mode: ModeConfig, max_weight: Dec },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ModeConfig {
    num_fields: u8,
    min_value: Dec,
    max_value: Dec,
    unique_values: bool,
    cost_exponent: u8,
    max_value_sum: Dec,
    min_value_sum: Dec,
    cost_from_weight: bool,
    weighted: bool,
}

impl From<ModeConfig> for BallotMode {
    fn from(m: ModeConfig) -> Self {
        BallotMode {
            num_fields: m.num_fields,
            min_value: m.min_value.0,
            max_value: m.max_value.0,
            unique_values: m.unique_values,
            cost_exponent: m.cost_exponent,
            max_value_sum: m.max_value_sum.0,
            min_value_sum: m.min_value_sum.0,
            cost_from_weight: m.cost_from_weight,
            weighted: m.weighted,
        }
    }
}

/// [`ElectionParams`] as JSON: u64 values as decimal strings, bytes as lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParamsJson {
    pub version: u8,
    pub election_id: String,
    pub organizer_nonce: String,
    pub nu: u8,
    pub theta: u8,
    pub quorum_q: u8,
    pub num_fields: u8,
    pub max_value: String,
    pub start: String,
    pub end: String,
    pub flags: u8,
    pub organizer_pk: String,
    pub eligibility: EligibilityJson,
    pub ballot_rules: String,
    pub committee: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum EligibilityJson {
    Census {
        root: String,
        size: u32,
    },
    Csp {
        csp_public_key: String,
        max_voters: u32,
    },
}

impl ParamsJson {
    pub fn of(p: &ElectionParams) -> Self {
        ParamsJson {
            version: p.version,
            election_id: hex::encode(p.election_id),
            organizer_nonce: hex::encode(p.organizer_nonce),
            nu: p.nu,
            theta: p.theta,
            quorum_q: p.quorum_q,
            num_fields: p.num_fields,
            max_value: p.max_value.to_string(),
            start: p.start.to_string(),
            end: p.end.to_string(),
            flags: p.flags,
            organizer_pk: hex::encode(&p.organizer_pk),
            eligibility: match &p.eligibility {
                Eligibility::Census { root, size } => EligibilityJson::Census {
                    root: hex::encode(root),
                    size: *size,
                },
                Eligibility::Csp { csp_pk, max_voters } => EligibilityJson::Csp {
                    csp_public_key: hex::encode(csp_pk.as_bytes()),
                    max_voters: *max_voters,
                },
            },
            ballot_rules: hex::encode(p.ballot_rules),
            committee: p.committee.iter().map(hex::encode).collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyFileJson {
    election_id: String,
    file_name: String,
    sha256: String,
    rules_digest: String,
    policy_digest: String,
}

/// The redundant fields of a `PreparedElection`, all derived from its authoritative bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PreparedJson {
    election_id: String,
    params_hex: String,
    params: ParamsJson,
    policy: Option<PolicyFileJson>,
}

/// A checked election draft: canonical params, the census sorted by voter id, and the policy
/// exactly when the election is verified.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
#[derive(Clone, Debug)]
pub struct PreparedOut {
    params: ElectionParams,
    census: Vec<CensusEntry>,
    policy: Option<StarkElectionParams>,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl PreparedOut {
    /// [`PreparedJson`]: the id, params, and the policy file's name and digests.
    pub fn describe(&self) -> Result<String, Error> {
        json(&self.json())
    }

    /// `canonical(params)`, what the organizer signs.
    pub fn params(&self) -> Vec<u8> {
        self.params.canonical()
    }

    /// The postcard `Vec<CensusEntry>` sent with the params; the empty vector in CSP mode.
    pub fn census(&self) -> Result<Vec<u8>, Error> {
        encode(&self.census).map_err(|e| Error::new(Kind::Internal, "encode", e.to_string()))
    }

    /// `StarkElectionParams::encode()`, the `<electionId>.policy` file of a verified election.
    pub fn policy(&self) -> Option<Vec<u8>> {
        self.policy.as_ref().map(StarkElectionParams::encode)
    }
}

impl PreparedOut {
    pub fn election_params(&self) -> &ElectionParams {
        &self.params
    }

    pub fn census_entries(&self) -> &[CensusEntry] {
        &self.census
    }

    pub fn stark_policy(&self) -> Option<&StarkElectionParams> {
        self.policy.as_ref()
    }

    fn json(&self) -> PreparedJson {
        let p = &self.params;
        PreparedJson {
            election_id: hex::encode(p.election_id),
            params_hex: hex::encode(p.canonical()),
            params: ParamsJson::of(p),
            policy: self.policy.as_ref().map(|s| PolicyFileJson {
                election_id: hex::encode(s.wardens.election_id),
                file_name: format!("{}.{POLICY_EXT}", hex::encode(s.wardens.election_id)),
                sha256: hex::encode(Sha256::digest(s.encode())),
                rules_digest: hex::encode(s.rules_digest()),
                policy_digest: hex::encode(s.digest()),
            }),
        }
    }
}

/// An election config parsed and checked up to the nonce: [`flow::prepare`] draws that from an
/// RNG the caller picks, then [`Draft::finish`] runs the checks of [`prepared_check`].
#[derive(Clone, Debug)]
pub struct Draft {
    pub spec: ElectionSpec,
    pub eligibility: Eligibility,
    pub wardens: Option<WardensResponse>,
    census: Vec<CensusEntry>,
    ballot: Option<(BallotMode, u64)>,
}

fn config_err(detail: impl Into<String>) -> Error {
    Error::invalid("config", detail)
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).ok()
}

fn organizer_key(pk: &[u8]) -> Result<UserPublicKey, Error> {
    UserPublicKey::from_bytes(pk)
        .map_err(|_| Error::signer("bad_public_key", "a 1952-byte ML-DSA-65 key expected"))
}

fn election_id(s: &str) -> Result<ElectionId, Error> {
    parse_hex32(s).ok_or_else(|| Error::invalid("election_id", "32-byte hex expected"))
}

fn census_err(e: impl std::fmt::Display) -> Error {
    Error::invalid("census", e.to_string())
}

fn params_err(e: impl std::fmt::Display) -> Error {
    Error::invalid("params", e.to_string())
}

fn verification(reason: &str, detail: impl Into<String>) -> Error {
    Error::new(Kind::Verification, reason, detail)
}

/// Parses `config_json` (`ElectionConfigJson`) for `organizer_pk`; `wardens_response` is the
/// `GET /v1/wardens` body the default committee is picked from.
pub fn election_draft(
    config_json: &str,
    organizer_pk: &[u8],
    wardens_response: Option<&[u8]>,
    now: u64,
) -> Result<Draft, Error> {
    organizer_key(organizer_pk)?;
    let c: ConfigJson = serde_json::from_str(config_json).map_err(|e| config_err(e.to_string()))?;
    let committee = match c.committee {
        None => None,
        Some(ids) => Some(
            (ids.iter())
                .map(|s| parse_hex32(s).ok_or_else(|| config_err("committee: 32-byte hex ids")))
                .collect::<Result<Vec<WardenId>, Error>>()?,
        ),
    };
    let wardens = match (&committee, wardens_response) {
        (None, Some(b)) => Some(decode::<WardensResponse>(b).map_err(Error::decode)?),
        _ => None,
    };
    let (eligibility, census) = match c.eligibility {
        EligibilityConfig::Census { voters } => {
            if voters.len() > MAX_CENSUS as usize {
                return Err(census_err("more voters than MAX_CENSUS"));
            }
            let entries = (voters.into_iter())
                .map(census_entry)
                .collect::<Result<Vec<_>, Error>>()?;
            let census = flow::sorted_census(entries).map_err(census_err)?;
            (
                flow::census_eligibility(&census).map_err(census_err)?,
                census,
            )
        }
        EligibilityConfig::Csp {
            csp_public_key,
            max_voters,
        } => {
            let pk = (hex_bytes(&csp_public_key).and_then(|b| CspPublicKey::from_bytes(&b).ok()))
                .ok_or_else(|| config_err("cspPublicKey: a 1952-byte key in hex expected"))?;
            let eligibility = Eligibility::Csp {
                csp_pk: pk,
                max_voters,
            };
            (eligibility, Vec::new())
        }
    };
    let voter_cap = match &eligibility {
        Eligibility::Census { size, .. } => *size,
        Eligibility::Csp { max_voters, .. } => *max_voters,
    };
    let (num_fields, max_value, rules, ballot) = match c.ballot {
        BallotConfig::Stock {
            num_fields,
            max_value,
        } => (num_fields, max_value.0, [0u8; 32], None),
        BallotConfig::Verified { mode, max_weight } => {
            let mode = BallotMode::from(mode);
            let ballot_err =
                |e: wardens_ballot::params::PolicyError| Error::invalid("ballot", e.to_string());
            let (n, max) = wardens_shape(&mode, max_weight.0, voter_cap).map_err(ballot_err)?;
            let rules = ballot_rules(&mode, max_weight.0, voter_cap).map_err(ballot_err)?;
            (n, max, rules, Some((mode, max_weight.0)))
        }
    };
    let spec = ElectionSpec {
        nu: c.nu,
        theta: c.theta,
        quorum_q: c.quorum_q,
        num_fields,
        max_value,
        start: c.start.map_or(now, |s| s.0),
        end: c.end.0,
        allow_theta_one: c.allow_theta_one,
        verified: ballot.is_some(),
        ballot_rules: rules,
        committee,
        organizer_nonce: c
            .organizer_nonce
            .map(|n| parse_hex32(&n).ok_or_else(|| config_err("organizerNonce: 32-byte hex")))
            .transpose()?,
    };
    Ok(Draft {
        spec,
        eligibility,
        wardens,
        census,
        ballot,
    })
}

fn census_entry(v: VoterConfig) -> Result<CensusEntry, Error> {
    let voter_id = match (v.voter_id, v.public_key) {
        (Some(id), None) => parse_hex32(&id).ok_or_else(|| census_err("voterId: 32-byte hex"))?,
        (None, Some(pk)) => {
            let pk = hex_bytes(&pk).ok_or_else(|| census_err("publicKey: hex expected"))?;
            voter_id_of(
                UserPublicKey::from_bytes(&pk)
                    .map_err(|_| census_err("publicKey: a 1952-byte key expected"))?
                    .as_bytes(),
            )
        }
        _ => return Err(census_err("each voter has a voterId or a publicKey")),
    };
    Ok(CensusEntry {
        voter_id,
        weight: v.weight.map_or(1, |w| w.0),
    })
}

impl Draft {
    /// The draft's [`PreparedOut`] once `params` come from [`flow::prepare`] over this draft:
    /// the policy built from them, then every check of [`prepared_check`].
    pub fn finish(
        self,
        params: ElectionParams,
        organizer_pk: &[u8],
        trusted: &TrustedSet,
        now: u64,
    ) -> Result<PreparedOut, Error> {
        let policy = match self.ballot {
            None => None,
            Some((mode, max_weight)) => Some(
                StarkElectionParams::new(params.clone(), mode, max_weight)
                    .map_err(|e| Error::invalid("ballot", e.to_string()))?,
            ),
        };
        snapshot(params, self.census, policy, organizer_pk, trusted, now)
    }
}

fn prepare_err(e: SdkError) -> Error {
    match e {
        SdkError::Params(p) => params_err(p),
        SdkError::CommitteeUnavailable { .. } => Error::invalid("committee", e.to_string()),
        SdkError::InvalidInput(d) => Error::invalid("committee", d),
        e => Error::invalid("params", e.to_string()),
    }
}

/// A new election (SDK spec §4 `prepareElection`): a fresh nonce from the OS CSPRNG, the default
/// committee from `wardens_response` unless the config names one, the params validated against
/// `trusted` at `now`, the census and, for a verified ballot, the policy.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn election_prepare(
    config_json: &str,
    organizer_pk: &[u8],
    wardens_response: Option<Vec<u8>>,
    trusted: &TrustedSet,
    now: u64,
) -> Result<PreparedOut, Error> {
    let d = election_draft(config_json, organizer_pk, wardens_response.as_deref(), now)?;
    let params = flow::prepare(
        d.spec.clone(),
        d.wardens.as_ref(),
        d.eligibility.clone(),
        organizer_pk,
        trusted.trusted(),
        now,
        &mut os_rng(),
    )
    .map_err(prepare_err)?;
    d.finish(params, organizer_pk, trusted, now)
}

/// The snapshot rules of SDK spec §4 step 0, shared by preparation and [`prepared_check`].
fn snapshot(
    params: ElectionParams,
    census: Vec<CensusEntry>,
    policy: Option<StarkElectionParams>,
    organizer_pk: &[u8],
    trusted: &TrustedSet,
    now: u64,
) -> Result<PreparedOut, Error> {
    if params.organizer_pk != organizer_pk {
        return Err(Error::invalid(
            "not_organizer",
            "the params name another organizer key",
        ));
    }
    match &policy {
        Some(_) if !params.verified() => {
            return Err(Error::invalid("policy", "an unverified election has none"));
        }
        None if params.verified() => {
            return Err(Error::invalid("policy", "a verified election needs one"));
        }
        Some(s) if s.wardens != params => {
            return Err(Error::invalid("policy", "the policy is of other params"));
        }
        _ => {}
    }
    params
        .validate(trusted.trusted(), Some(now))
        .map_err(params_err)?;
    let sorted =
        flow::check_prepared(&params, census.clone(), organizer_pk).map_err(|e| match e {
            SdkError::Params(p) => census_err(p),
            e => census_err(e),
        })?;
    if sorted != census {
        return Err(census_err("not sorted by voter id without repeats"));
    }
    let max_weight = policy.as_ref().map(|s| s.max_weight);
    (params.check_creation_census(&census, max_weight)).map_err(census_err)?;
    if let Some(s) = &policy
        && params.csp_key().is_none()
    {
        s.check_census(&census).map_err(census_err)?;
    }
    Ok(PreparedOut {
        params,
        census,
        policy,
    })
}

/// Re-derives a saved draft from its authoritative bytes (SDK spec §4 step 0). Every field of
/// `expected_json`, a `PreparedJson`, must equal the derived one: `prepared_mismatch` names the
/// first that differs.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn prepared_check(
    params: &[u8],
    census: &[u8],
    policy: Option<Vec<u8>>,
    organizer_pk: &[u8],
    trusted: &TrustedSet,
    now: u64,
    expected_json: Option<String>,
) -> Result<PreparedOut, Error> {
    let p = ElectionParams::decode_canonical(params).map_err(params_err)?;
    let census = decode::<Vec<CensusEntry>>(census).map_err(census_err)?;
    let policy = match policy {
        None => None,
        Some(b) if b.len() > MAX_POLICY_LEN => {
            return Err(Error::invalid("policy", "over MAX_POLICY_LEN bytes"));
        }
        Some(b) => Some(
            StarkElectionParams::decode(&b).map_err(|e| Error::invalid("policy", e.to_string()))?,
        ),
    };
    let out = snapshot(p, census, policy, organizer_pk, trusted, now)?;
    if let Some(expected) = expected_json {
        compare(&expected, &out.json())?;
    }
    Ok(out)
}

fn mismatch(detail: impl Into<String>) -> Error {
    Error::invalid("prepared_mismatch", detail)
}

fn compare(expected: &str, derived: &PreparedJson) -> Result<(), Error> {
    let e: PreparedJson =
        serde_json::from_str(expected).map_err(|e| mismatch(format!("expected: {e}")))?;
    if &e == derived {
        return Ok(());
    }
    let to_value = |v: &PreparedJson| serde_json::to_value(v).map_err(|e| mismatch(e.to_string()));
    let field = first_difference("", &to_value(&e)?, &to_value(derived)?);
    Err(mismatch(field.unwrap_or_default()))
}

/// The path of the first leaf where `a` and `b` differ.
fn first_difference(path: &str, a: &Value, b: &Value) -> Option<String> {
    let at = |k: &str| match path {
        "" => k.to_string(),
        p => format!("{p}.{k}"),
    };
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys = x.keys().chain(y.keys().filter(|k| !x.contains_key(*k)));
            for k in keys {
                match (x.get(k), y.get(k)) {
                    (Some(u), Some(v)) => {
                        if let Some(d) = first_difference(&at(k), u, v) {
                            return Some(d);
                        }
                    }
                    _ => return Some(at(k)),
                }
            }
            None
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => (x.iter().zip(y))
            .enumerate()
            .find_map(|(i, (u, v))| first_difference(&at(&i.to_string()), u, v)),
        _ => (a != b).then(|| path.to_string()),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenParamsJson {
    election_id: String,
    params_hex: String,
    params: ParamsJson,
}

/// The params of election `election_id` from its `GET /v1/elections/{id}` body, authenticated
/// as `organizer_pk`'s: the id derives from that key and the nonce, and the organizer's create
/// signature covers them. Needs no key set (SDK spec §4 "close and extend").
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn election_open_params(
    election_info: &[u8],
    election_id_hex: &str,
    organizer_pk: &[u8],
) -> Result<String, Error> {
    let id = election_id(election_id_hex)?;
    let info: ElectionInfo = decode(election_info).map_err(Error::decode)?;
    let p = &info.params;
    if p.election_id != id {
        return Err(verification("wrong_election", "params of another election"));
    }
    if compute_election_id(&p.organizer_pk, &p.organizer_nonce) != id {
        return Err(verification(
            "election_id",
            "the id does not derive from the organizer key and nonce",
        ));
    }
    (p.verify_create_sig(&info.organizer_sig))
        .map_err(|e| verification("organizer_signature", e.to_string()))?;
    if p.organizer_pk != organizer_pk {
        return Err(Error::invalid(
            "not_organizer",
            "the election is another organizer's",
        ));
    }
    json(&OpenParamsJson {
        election_id: hex::encode(id),
        params_hex: hex::encode(p.canonical()),
        params: ParamsJson::of(p),
    })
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

fn signing_json(purpose: Purpose, id: &ElectionId, s: &Signing) -> Result<String, Error> {
    json(&SigningJson {
        purpose,
        election_id: hex::encode(id),
        tag: s.tag,
        body: hex::encode(&s.body),
        message: hex::encode(wardens_protocol::crypto::signing_message(s.tag, &s.body)),
    })
}

fn canonical_params(params: &[u8]) -> Result<ElectionParams, Error> {
    let p = ElectionParams::decode_canonical(params).map_err(params_err)?;
    if compute_election_id(&p.organizer_pk, &p.organizer_nonce) != p.election_id {
        return Err(params_err(
            "the id does not derive from the organizer key and nonce",
        ));
    }
    Ok(p)
}

/// The `create-election` request for the signer: tag `organizer-request/create` over
/// `canonical(params)`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn election_create_signing(params: &[u8]) -> Result<String, Error> {
    let p = canonical_params(params)?;
    signing_json(
        Purpose::CreateElection,
        &p.election_id,
        &flow::create_signing(&p),
    )
}

/// The `POST /v1/elections` body once `sig` is the organizer's create signature over `params`,
/// validated again against `trusted` at `now`; `census` must be the draft's.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn election_create_request(
    params: &[u8],
    census: &[u8],
    sig: &[u8],
    trusted: &TrustedSet,
    now: u64,
) -> Result<Vec<u8>, Error> {
    let p = canonical_params(params)?;
    let entries = decode::<Vec<CensusEntry>>(census).map_err(census_err)?;
    let sorted = flow::check_prepared(&p, entries.clone(), &p.organizer_pk).map_err(census_err)?;
    if sorted != entries {
        return Err(census_err("not sorted by voter id without repeats"));
    }
    p.validate(trusted.trusted(), Some(now))
        .map_err(params_err)?;
    let req = flow::create_request(&p, sorted, sig.to_vec())
        .map_err(|e| Error::signer("bad_signature", e.to_string()))?;
    encode(&req).map_err(|e| Error::new(Kind::Internal, "encode", e.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatedJson {
    election_id: String,
    state: &'static str,
    failure: Option<&'static str>,
}

/// A `POST /v1/elections` answer, which must name the election of `params`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn election_create_response(bytes: &[u8], params: &[u8]) -> Result<String, Error> {
    let p = canonical_params(params)?;
    let r: CreateElectionResponse = decode(bytes).map_err(Error::decode)?;
    flow::check_created(&r, &p)
        .map_err(|_| verification("wrong_election", "the hub answered for another election"))?;
    let (state, failure) = state_and_failure(r.state);
    json(&CreatedJson {
        election_id: hex::encode(r.election_id),
        state,
        failure,
    })
}

/// The `close-election` request for the signer: `election_id || issued_at`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn close_signing(election_id_hex: &str, issued_at: u64) -> Result<String, Error> {
    let id = election_id(election_id_hex)?;
    signing_json(
        Purpose::CloseElection,
        &id,
        &flow::close_signing(&id, issued_at),
    )
}

/// The `POST /close` body once `sig` is `organizer_pk`'s close signature.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn close_request(
    election_id_hex: &str,
    issued_at: u64,
    sig: &[u8],
    organizer_pk: &[u8],
) -> Result<Vec<u8>, Error> {
    let id = election_id(election_id_hex)?;
    organizer_key(organizer_pk)?;
    let req = flow::close_request(&id, issued_at, sig.to_vec(), organizer_pk)
        .map_err(|e| Error::signer("bad_signature", e.to_string()))?;
    encode(&req).map_err(|e| Error::new(Kind::Internal, "encode", e.to_string()))
}

#[derive(Serialize)]
struct ClosedJson {
    state: &'static str,
    failure: Option<&'static str>,
}

/// A `POST /close` answer: the election's state.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn close_response(bytes: &[u8]) -> Result<String, Error> {
    let r: CloseResponse = decode(bytes).map_err(Error::decode)?;
    let (state, failure) = state_and_failure(r.state);
    json(&ClosedJson { state, failure })
}

/// The `extend-tally-deadline` request for the signer: `election_id || tally_deadline`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn extend_signing(election_id_hex: &str, tally_deadline: u64) -> Result<String, Error> {
    let id = election_id(election_id_hex)?;
    signing_json(
        Purpose::ExtendTallyDeadline,
        &id,
        &flow::extend_signing(&id, tally_deadline),
    )
}

/// The `POST /extend` body once `sig` is `organizer_pk`'s extend signature.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn extend_request(
    election_id_hex: &str,
    tally_deadline: u64,
    sig: &[u8],
    organizer_pk: &[u8],
) -> Result<Vec<u8>, Error> {
    let id = election_id(election_id_hex)?;
    organizer_key(organizer_pk)?;
    let req = flow::extend_request(&id, tally_deadline, sig.to_vec(), organizer_pk)
        .map_err(|e| Error::signer("bad_signature", e.to_string()))?;
    encode(&req).map_err(|e| Error::new(Kind::Internal, "encode", e.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExtendedJson {
    tally_deadline: String,
}

/// A `POST /extend` answer: the deadline the hub set, a decimal string.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn extend_response(bytes: &[u8]) -> Result<String, Error> {
    let r: ExtendResponse = decode(bytes).map_err(Error::decode)?;
    json(&ExtendedJson {
        tally_deadline: r.tally_deadline.to_string(),
    })
}
