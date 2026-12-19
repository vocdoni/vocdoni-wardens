//! Group vectors the TypeScript conformance suite reproduces through the wasm (S2 AC1, AC2): a
//! manifest's canonical bytes, roll, group id and digest, the shard rule, an amendment and a
//! transcript, and v4 descriptions each Rust and JS reader accepts or refuses alike.
//! `UPDATE_VECTORS=1` rewrites the committed file.
use std::path::PathBuf;

use serde_json::{Value, json};
use wardens_crypto::UserSigningKey;
use wardens_protocol::group::*;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_sdk::metadata::parse_metadata;

fn committed() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/wardens-sdk-js/test/fixtures/group-vectors.json")
}

fn manifest() -> GroupManifest {
    let shard = |i: u8, size: u32| ShardEntry {
        census_root: [i; 32],
        size,
        election_id: [0x10 + i; 32],
        params_digest: [0x20 + i; 32],
        urls: vec![format!("https://hub-{i}.example/")],
    };
    let mut m = GroupManifest {
        group_id: [0; 32],
        group_nonce: [0x11; 32],
        organizer_pk: UserSigningKey::from_seed(&[7; 32])
            .public_key()
            .as_bytes()
            .to_vec(),
        start: 1_000,
        end: 2_000,
        rule: RULE_HASH,
        common: GroupCommon {
            nu: 3,
            theta: 2,
            quorum_q: 2,
            num_fields: 2,
            max_value: 1,
            flags: wardens_protocol::params::FLAG_VERIFIED,
            committee: vec![[0xa1; 32], [0xa2; 32], [0xa3; 32]],
            policy: vec![0x50; 8],
        },
        shards: vec![shard(1, 1_000), shard(2, 1_500)],
    };
    m.group_id = m.compute_group_id();
    m
}

/// A v4 description of the fixture's ballot with `edit` applied to its JSON.
fn doc(edit: &dyn Fn(&mut Value)) -> String {
    let mut v = json!({
        "v": 4,
        "salt": "00112233445566778899aabbccddeeff",
        "title": "National vote, shard 2",
        "description": "",
        "layout": {"type": "single",
            "options": [{"title": "Yes", "description": ""}, {"title": "No", "description": ""}]},
        "access": "links",
        "group": {"id": "ab".repeat(32), "shard": 1, "shards": 2, "attempt": 0}
    });
    edit(&mut v);
    serde_json::to_string(&v).unwrap()
}

/// A transcript record as the wasm export `group_transcript` reads it.
fn record_json(r: &ShardRecord) -> Value {
    json!({
        "code": r.code as u8,
        "attempts": r.attempts.iter().map(|(id, s)| json!({
            "electionId": hex::encode(id), "state": s
        })).collect::<Vec<_>>(),
        "covered": r.covered.as_ref().map(|c| json!({
            "logHead": hex::encode(c.log_head),
            "manifestHead": hex::encode(c.manifest_head),
            "countedDigest": hex::encode(c.counted_digest),
            "tally": c.tally.iter().map(u64::to_string).collect::<Vec<_>>(),
        })),
    })
}

fn generate() -> String {
    let m = manifest();
    let canonical = m.canonical();
    let digest = manifest_digest(&canonical);
    let voters: Vec<[u8; 32]> = (0..8u8).map(|b| [b; 32]).collect();
    let amend = GroupAmend {
        group_id: m.group_id,
        manifest_digest: digest,
        index: 1,
        attempt: 1,
        prev_election_id: m.shards[1].election_id,
        prev_state: state_code(ElectionState::Failed(FailReason::TallyTimeout)),
        cause: AmendCause::Failed,
        election_id: [0x42; 32],
        params_digest: [0x43; 32],
        urls: vec!["https://hub-3.example".into()],
    };
    let records = vec![
        ShardRecord {
            code: ShardCode::Covered,
            attempts: vec![([0x11; 32], 5)],
            covered: Some(CoveredShard {
                log_head: [1; 32],
                manifest_head: [2; 32],
                counted_digest: [3; 32],
                tally: vec![4, 6],
            }),
        },
        ShardRecord {
            code: ShardCode::Failed,
            attempts: vec![([0x12; 32], 7)],
            covered: None,
        },
    ];
    let mut docs = Vec::new();
    let mut case = |name: &str, edit: &dyn Fn(&mut Value)| {
        let text = doc(edit);
        let ok = parse_metadata(text.as_bytes()).is_ok();
        docs.push(json!({"name": name, "doc": text, "ok": ok}));
    };
    case("valid", &|_| {});
    case("missing group", &|v| {
        v.as_object_mut().unwrap().remove("group");
    });
    case("group in v3", &|v| v["v"] = json!(3));
    case("version 2", &|v| v["v"] = json!(2));
    case("shard = shards", &|v| v["group"]["shard"] = json!(2));
    case("upper-case id", &|v| {
        v["group"]["id"] = json!("AB".repeat(32))
    });
    case("attempt over u16", &|v| {
        v["group"]["attempt"] = json!(65536)
    });
    case("unknown group key", &|v| v["group"]["rule"] = json!(1));
    let repeated = doc(&|_| {}).replacen("\"attempt\":0", "\"attempt\":0,\"attempt\":1", 1);
    docs.push(json!({
        "name": "repeated key",
        "doc": repeated,
        "ok": parse_metadata(repeated.as_bytes()).is_ok(),
    }));
    let v = json!({
        "manifest": {
            "organizerSeed": hex::encode([7u8; 32]),
            "groupNonce": hex::encode(m.group_nonce),
            "canonicalHex": hex::encode(&canonical),
            "commonDigest": hex::encode(m.common.digest()),
            "roll": hex::encode(m.roll()),
            "groupId": hex::encode(m.group_id),
            "manifestDigest": hex::encode(digest),
            "shardOf": voters.iter().map(|v| json!({
                "voterId": hex::encode(v), "shard": m.shard_of(v)
            })).collect::<Vec<_>>(),
        },
        "amend": { "canonicalHex": hex::encode(amend.canonical()) },
        "transcript": {
            "manifestDigest": hex::encode(digest),
            "records": records.iter().map(record_json).collect::<Vec<_>>(),
            "digest": hex::encode(group_transcript(&digest, &records)),
        },
        "metadataV4": docs,
    });
    serde_json::to_string_pretty(&v).unwrap() + "\n"
}

#[test]
fn group_vectors_regenerate_identically_and_match_the_committed_file() {
    let text = generate();
    assert_eq!(text, generate(), "two regenerations differ");
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(committed(), &text).unwrap();
    }
    let on_disk = std::fs::read_to_string(committed()).unwrap_or_default();
    assert!(
        on_disk == text,
        "group-vectors.json is stale: run with UPDATE_VECTORS=1"
    );
}

#[test]
fn the_vectors_accept_only_the_valid_description() {
    let v: Value = serde_json::from_str(&generate()).unwrap();
    let docs = v["metadataV4"].as_array().unwrap();
    let ok: Vec<&str> = docs
        .iter()
        .filter(|d| d["ok"] == json!(true))
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert_eq!(ok, ["valid"]);
}
