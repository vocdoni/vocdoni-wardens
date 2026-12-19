//! Election groups for the TypeScript SDK and the CLI (SPEC.md "Election groups"): a group as a
//! hub serves it, the shard rule, the vectors' checks, and `verify_group` with its JSON report.
//! Hub bytes are hostile: a manifest counts only with the pinned digest and its signature.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

use std::time::Duration;

use serde::{Deserialize, Serialize};
use wardens_ballot::params::StarkElectionParams;
use wardens_circuit::validator::StarkValidator;
use wardens_complaint::wardens::WardensComplaintVerifier;
use wardens_protocol::group::{
    AmendCause, CoveredShard, GroupAmend, GroupManifest, RULE_HASH, ShardCode, ShardRecord,
    UrlPolicy, group_transcript, manifest_digest, shard_of,
};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::wire::{GroupObjectsResponse, decode};
use wardens_sdk::HubClient;
use wardens_sdk::group::{
    GroupOptions, GroupOutcome, GroupStatus, GroupView, Hubs, Observation, PolicyReader,
    current_attempt, open_group_objects, verify_group as sdk_verify_group,
};

use crate::errors::Error;
use crate::verify::parse_hex32;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** `JSON.parse(group_open(...))`: the pinned manifest and its amendments, checked. */
export interface GroupJson {
  groupId: string; manifestDigest: string; organizerPk: string; groupNonce: string;
  start: number; end: number; rule: "hash" | "district"; rollSize: string;
  shards: { index: number; electionId: string; censusRoot: string; size: number;
    paramsDigest: string; urls: string[] }[];
  amendments: { index: number; attempt: number; prevElectionId: string; prevState: number;
    cause: "failed" | "no_manifest" | "closed_early" | "unavailable"; electionId: string;
    paramsDigest: string; urls: string[] }[];
  /** Each shard's election now (its last rerun), `null` where its amendments fork. */
  current: ({ index: number; electionId: string; urls: string[]; attempt: number } | null)[];
}
/** `JSON.parse(group_manifest_check(...))`: what a manifest's bytes commit to. */
export interface GroupManifestCheckJson {
  groupId: string; roll: string; commonDigest: string; manifestDigest: string;
  shards: number; rollSize: string;
}
/** `JSON.parse(verify_group(...))`; `outcome` as `wardens_sdk::group::GroupOutcome`. */
export interface GroupReportJson {
  verdict: "complete" | "complete_unchecked" | "incomplete" | "error";
  error: string | null;
  trustedListSha256: string | null;
  outcome: unknown | null;
}
"#;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

fn urls(loopback_http: bool) -> UrlPolicy {
    UrlPolicy { loopback_http }
}

fn hex32_arg(name: &str, s: &str) -> Result<[u8; 32], Error> {
    parse_hex32(s).ok_or_else(|| Error::invalid(name, "must be 64 hex digits"))
}

fn json<T: Serialize>(v: &T) -> Result<String, Error> {
    serde_json::to_string(v)
        .map_err(|e| Error::new(crate::errors::Kind::Internal, "json", e.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShardJson {
    index: u16,
    election_id: String,
    census_root: String,
    size: u32,
    params_digest: String,
    urls: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AmendJson {
    index: u16,
    attempt: u16,
    prev_election_id: String,
    prev_state: u8,
    cause: &'static str,
    election_id: String,
    params_digest: String,
    urls: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CurrentJson {
    index: u16,
    election_id: String,
    urls: Vec<String>,
    attempt: u16,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupJson {
    group_id: String,
    manifest_digest: String,
    organizer_pk: String,
    group_nonce: String,
    start: u64,
    end: u64,
    rule: &'static str,
    roll_size: String,
    shards: Vec<ShardJson>,
    amendments: Vec<AmendJson>,
    current: Vec<Option<CurrentJson>>,
}

fn cause_name(c: AmendCause) -> &'static str {
    match c {
        AmendCause::Failed => "failed",
        AmendCause::NoManifest => "no_manifest",
        AmendCause::ClosedEarly => "closed_early",
        AmendCause::Unavailable => "unavailable",
    }
}

fn amend_json(a: &GroupAmend) -> AmendJson {
    AmendJson {
        index: a.index,
        attempt: a.attempt,
        prev_election_id: hex::encode(a.prev_election_id),
        prev_state: a.prev_state,
        cause: cause_name(a.cause),
        election_id: hex::encode(a.election_id),
        params_digest: hex::encode(a.params_digest),
        urls: a.urls.clone(),
    }
}

fn view_json(v: &GroupView) -> GroupJson {
    let m = &v.manifest;
    GroupJson {
        group_id: hex::encode(m.group_id),
        manifest_digest: hex::encode(v.digest),
        organizer_pk: hex::encode(&m.organizer_pk),
        group_nonce: hex::encode(m.group_nonce),
        start: m.start,
        end: m.end,
        rule: if m.rule == RULE_HASH {
            "hash"
        } else {
            "district"
        },
        roll_size: m.roll_size().to_string(),
        shards: (0u16..)
            .zip(&m.shards)
            .map(|(index, s)| ShardJson {
                index,
                election_id: hex::encode(s.election_id),
                census_root: hex::encode(s.census_root),
                size: s.size,
                params_digest: hex::encode(s.params_digest),
                urls: s.urls.clone(),
            })
            .collect(),
        amendments: v.amendments.iter().map(amend_json).collect(),
        current: (0..m.shard_count())
            .map(|i| {
                current_attempt(v, i).map(|a| CurrentJson {
                    index: i,
                    election_id: hex::encode(a.election_id),
                    urls: a.urls,
                    attempt: a.attempt,
                })
            })
            .collect(),
    }
}

/// The group `group_id_hex` with the manifest of digest `manifest_digest_hex` among `objects`
/// (the body of a hub's `GET /v1/groups/{groupId}`): signature, group id and every amendment of
/// it checked. `loopback_http` accepts `http` loopback hub URLs (development).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn group_open(
    objects: &[u8],
    group_id_hex: &str,
    manifest_digest_hex: &str,
    loopback_http: bool,
) -> Result<String, Error> {
    let gid = hex32_arg("groupId", group_id_hex)?;
    let pinned = hex32_arg("manifestDigest", manifest_digest_hex)?;
    let r: GroupObjectsResponse = decode(objects).map_err(Error::decode)?;
    let v = open_group_objects(&r.objects, &gid, &pinned, urls(loopback_http))
        .map_err(|e| Error::new(crate::errors::Kind::Verification, "group", e.to_string()))?;
    json(&view_json(&v))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ManifestCheckJson {
    group_id: String,
    roll: String,
    common_digest: String,
    manifest_digest: String,
    shards: u16,
    roll_size: String,
}

/// A manifest's canonical bytes decoded with every rule but the signature: what they commit to.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn group_manifest_check(canonical: &[u8], loopback_http: bool) -> Result<String, Error> {
    let m = GroupManifest::decode(canonical, urls(loopback_http))
        .map_err(|e| Error::invalid("manifest", e.to_string()))?;
    json(&ManifestCheckJson {
        group_id: hex::encode(m.group_id),
        roll: hex::encode(m.roll()),
        common_digest: hex::encode(m.common.digest()),
        manifest_digest: hex::encode(manifest_digest(canonical)),
        shards: m.shard_count(),
        roll_size: m.roll_size().to_string(),
    })
}

/// `shard_of` of the hash rule: the shard of `voter_id_hex` among `shards`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn group_shard_of(
    organizer_pk_hex: &str,
    group_nonce_hex: &str,
    voter_id_hex: &str,
    shards: u16,
) -> Result<u16, Error> {
    let pk =
        hex::decode(organizer_pk_hex).map_err(|e| Error::invalid("organizerPk", e.to_string()))?;
    let nonce = hex32_arg("groupNonce", group_nonce_hex)?;
    let voter = hex32_arg("voterId", voter_id_hex)?;
    if shards == 0 {
        return Err(Error::invalid("shards", "must be 1 to 1024"));
    }
    Ok(shard_of(&pk, &nonce, &voter, shards))
}

/// An amendment's canonical bytes decoded (no signature), as `GroupJson.amendments` lists them.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn group_amend_decode(canonical: &[u8], loopback_http: bool) -> Result<String, Error> {
    let a = GroupAmend::decode(canonical, urls(loopback_http))
        .map_err(|e| Error::invalid("amend", e.to_string()))?;
    json(&amend_json(&a))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttemptIn {
    election_id: String,
    state: u8,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CoveredIn {
    log_head: String,
    manifest_head: String,
    counted_digest: String,
    tally: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordIn {
    code: u8,
    attempts: Vec<AttemptIn>,
    covered: Option<CoveredIn>,
}

/// The transcript of `records_json` (`[{code, attempts: [{electionId, state}], covered:
/// {logHead, manifestHead, countedDigest, tally} | null}]`, tally values decimal strings).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn group_transcript_hex(
    manifest_digest_hex: &str,
    records_json: &str,
) -> Result<String, Error> {
    let digest = hex32_arg("manifestDigest", manifest_digest_hex)?;
    let input: Vec<RecordIn> =
        serde_json::from_str(records_json).map_err(|e| Error::invalid("records", e.to_string()))?;
    let mut records = Vec::with_capacity(input.len());
    for r in input {
        let code = match r.code {
            0 => ShardCode::Covered,
            1 => ShardCode::Failed,
            2 => ShardCode::Unfinished,
            3 => ShardCode::Unavailable,
            4 => ShardCode::ClosedEarly,
            5 => ShardCode::Invalid,
            _ => return Err(Error::invalid("records", "unknown code")),
        };
        let attempts = r
            .attempts
            .iter()
            .map(|a| Ok((hex32_arg("electionId", &a.election_id)?, a.state)))
            .collect::<Result<Vec<_>, Error>>()?;
        let covered = match r.covered {
            None => None,
            Some(c) => Some(CoveredShard {
                log_head: hex32_arg("logHead", &c.log_head)?,
                manifest_head: hex32_arg("manifestHead", &c.manifest_head)?,
                counted_digest: hex32_arg("countedDigest", &c.counted_digest)?,
                tally: c
                    .tally
                    .iter()
                    .map(|v| {
                        v.parse::<u64>()
                            .map_err(|e| Error::invalid("tally", e.to_string()))
                    })
                    .collect::<Result<Vec<_>, Error>>()?,
            }),
        };
        records.push(ShardRecord {
            code,
            attempts,
            covered,
        });
    }
    Ok(hex::encode(group_transcript(&digest, &records)))
}

/// A verified shard's policy as the group's rule bytes: `postcard(BallotMode) || u64 LE
/// max_weight`, once the policy decodes and binds exactly `params`.
pub struct StarkPolicy;

impl PolicyReader for StarkPolicy {
    fn rules(&self, policy: &[u8], params: &ElectionParams) -> Result<Vec<u8>, String> {
        let p = StarkElectionParams::decode(policy).map_err(|e| e.to_string())?;
        if p.wardens != *params {
            return Err("the policy binds other params".into());
        }
        let mut out = wardens_protocol::wire::encode(&p.mode).map_err(|e| e.to_string())?;
        out.extend_from_slice(&p.max_weight.to_le_bytes());
        Ok(out)
    }
}

/// What `verify_group` returns, as JSON: the verdict, why it could not run, the trusted list's
/// SHA-256 and the outcome.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupReport {
    pub verdict: &'static str,
    pub error: Option<String>,
    pub trusted_list_sha256: Option<String>,
    pub outcome: Option<GroupOutcome>,
}

impl GroupReport {
    fn error(e: impl ToString) -> GroupReport {
        GroupReport {
            verdict: "error",
            error: Some(e.to_string()),
            trusted_list_sha256: None,
            outcome: None,
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| r#"{"verdict":"error"}"#.into())
    }
}

/// `verify group`: the pinned manifest from `hub_url`'s `GET /v1/groups/{groupId}`, then
/// `wardens_sdk::group::verify_group` against `trusted_list_text`, ballot proofs too when asked;
/// `observations_json` is a watcher's report.
#[allow(clippy::too_many_arguments)]
pub async fn verify_group(
    hub_url: &str,
    group_id_hex: &str,
    manifest_digest_hex: &str,
    trusted_list_text: &str,
    check_ballot_proofs: bool,
    parallel: usize,
    observations_json: Option<&str>,
    loopback_http: bool,
    allowed_hubs: Option<Vec<String>>,
) -> GroupReport {
    let set = match crate::trust::trusted_parse(trusted_list_text) {
        Ok(s) => s,
        Err(e) => return GroupReport::error(format!("trusted list: {}", e.reason)),
    };
    let (gid, pinned) = match (parse_hex32(group_id_hex), parse_hex32(manifest_digest_hex)) {
        (Some(g), Some(d)) => (g, d),
        _ => return GroupReport::error("group id and manifest digest must be 64 hex digits"),
    };
    let observations: Vec<Observation> = match observations_json.map(serde_json::from_str) {
        None => Vec::new(),
        Some(Ok(o)) => o,
        Some(Err(e)) => return GroupReport::error(format!("observations: {e}")),
    };
    let client = match HubClient::new(hub_url, REQUEST_TIMEOUT) {
        Ok(c) => c,
        Err(e) => return GroupReport::error(e),
    };
    let policy = urls(loopback_http);
    let view = match wardens_sdk::group::fetch_group(&client, &gid, &pinned, policy).await {
        Ok(v) => v,
        Err(e) => return GroupReport::error(e),
    };
    let (complaints, validator) = (WardensComplaintVerifier, StarkValidator::new());
    let validator: Option<&dyn wardens_protocol::validator::BallotValidator> =
        check_ballot_proofs.then_some(&validator);
    let opts = GroupOptions {
        parallel: parallel.max(1),
        urls: policy,
        complaints: Some(&complaints),
        validator,
        policy: Some(&StarkPolicy),
        observations: &observations,
        ..GroupOptions::default()
    };
    // A browser app passes its configured hubs: no other host is contacted.
    let hubs = match allowed_hubs {
        Some(list) => Hubs::allowlist(list, REQUEST_TIMEOUT),
        None => Hubs::any(REQUEST_TIMEOUT),
    };
    match sdk_verify_group(&hubs, &view.signed, &pinned, set.trusted(), opts).await {
        Ok(o) => GroupReport {
            verdict: match o.status {
                GroupStatus::Complete { .. } => "complete",
                GroupStatus::CompleteUnchecked { .. } => "complete_unchecked",
                GroupStatus::Incomplete { .. } => "incomplete",
            },
            error: None,
            trusted_list_sha256: Some(set.sha256().to_string()),
            outcome: Some(o),
        },
        Err(e) => GroupReport::error(e),
    }
}

/// `watch group`: polls every shard until `end − 60 s` and returns what it saw as the JSON list
/// `verify_group` takes, each observation also passed to `on` as it happens.
#[cfg(not(target_arch = "wasm32"))]
pub async fn watch_group(
    hub_url: &str,
    group_id_hex: &str,
    manifest_digest_hex: &str,
    interval: Duration,
    loopback_http: bool,
    on: impl FnMut(&Observation),
) -> Result<String, String> {
    let gid = parse_hex32(group_id_hex).ok_or("group id must be 64 hex digits")?;
    let pinned = parse_hex32(manifest_digest_hex).ok_or("manifest digest must be 64 hex digits")?;
    let client = HubClient::new(hub_url, REQUEST_TIMEOUT).map_err(|e| e.to_string())?;
    let view = wardens_sdk::group::fetch_group(&client, &gid, &pinned, urls(loopback_http))
        .await
        .map_err(|e| e.to_string())?;
    let hubs = Hubs::any(REQUEST_TIMEOUT);
    let seen = wardens_sdk::group::watch_group(
        &hubs,
        &view,
        wardens_sdk::group::WatchOptions {
            interval,
            urls: urls(loopback_http),
            rounds: None,
        },
        on,
    )
    .await;
    serde_json::to_string(&seen).map_err(|e| e.to_string())
}
