//! The group exports on the shared vectors (`packages/wardens-sdk-js/test/fixtures/
//! group-vectors.json`, S2 AC1-AC2): what the TypeScript conformance suite runs through the wasm,
//! run here natively on the same file.
use serde_json::Value;
use wardens_sdk_wasm::{
    group_amend_decode, group_manifest_check, group_shard_of, group_transcript_hex, metadata_layout,
};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../packages/wardens-sdk-js/test/fixtures/group-vectors.json"
    ))
    .unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn the_manifest_vector_commits_to_its_roll_id_and_digest() {
    let v = vectors();
    let m = &v["manifest"];
    let out: Value =
        serde_json::from_str(&group_manifest_check(&unhex(&m["canonicalHex"]), false).unwrap())
            .unwrap();
    for (k, want) in [
        ("groupId", "groupId"),
        ("roll", "roll"),
        ("commonDigest", "commonDigest"),
        ("manifestDigest", "manifestDigest"),
    ] {
        assert_eq!(out[k], m[want], "{k}");
    }
    assert_eq!(out["shards"], 2);
    assert_eq!(out["rollSize"], "2500");
    // A trailing byte is refused.
    let mut bytes = unhex(&m["canonicalHex"]);
    bytes.push(0);
    assert!(group_manifest_check(&bytes, false).is_err());
}

#[test]
fn the_shard_rule_vectors_hold() {
    let v = vectors();
    let m = &v["manifest"];
    let pk = hex::encode(
        wardens_crypto::UserSigningKey::from_seed(&unhex(&m["organizerSeed"]).try_into().unwrap())
            .public_key()
            .as_bytes(),
    );
    for s in m["shardOf"].as_array().unwrap() {
        let got = group_shard_of(
            &pk,
            m["groupNonce"].as_str().unwrap(),
            s["voterId"].as_str().unwrap(),
            2,
        )
        .unwrap();
        assert_eq!(u64::from(got), s["shard"].as_u64().unwrap());
    }
    assert!(group_shard_of(&pk, m["groupNonce"].as_str().unwrap(), &"00".repeat(32), 0).is_err());
}

#[test]
fn the_amendment_and_transcript_vectors_hold() {
    let v = vectors();
    let a: Value = serde_json::from_str(
        &group_amend_decode(&unhex(&v["amend"]["canonicalHex"]), false).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (a["index"].as_u64(), a["attempt"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(a["cause"], "failed");
    assert_eq!(a["prevState"], 7);
    let t = &v["transcript"];
    let got = group_transcript_hex(
        t["manifestDigest"].as_str().unwrap(),
        &t["records"].to_string(),
    )
    .unwrap();
    assert_eq!(got, t["digest"].as_str().unwrap());
}

#[test]
fn the_v4_descriptions_are_accepted_or_refused_as_the_vectors_say() {
    let v = vectors();
    for d in v["metadataV4"].as_array().unwrap() {
        let ok = metadata_layout(d["doc"].as_str().unwrap().as_bytes()).is_ok();
        assert_eq!(ok, d["ok"].as_bool().unwrap(), "{}", d["name"]);
    }
}
