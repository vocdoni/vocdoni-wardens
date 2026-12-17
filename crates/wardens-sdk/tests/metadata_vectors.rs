//! Vectors the TypeScript conformance suite reproduces through the wasm: a description's bytes,
//! nonce and election id, its layout, a ballot and a tally reading, a verification code and a
//! gate invitation body. `UPDATE_VECTORS=1` rewrites the committed file.
use std::path::PathBuf;

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use serde_json::{Value, json};
use wardens_crypto::UserSigningKey;
use wardens_protocol::params::compute_election_id;
use wardens_sdk::ReceiptCode;
use wardens_sdk::gate::{Invitation, invitations_body};
use wardens_sdk::metadata::{MetadataDraft, build_metadata, decode_tally, encode_answers};

fn committed() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/wardens-sdk-js/test/fixtures/metadata-vectors.json")
}

fn generate() -> String {
    let draft: MetadataDraft = serde_json::from_value(json!({
        "title": "Board 2027 — vote",
        "description": "Pick the board.\nTwo questions.",
        "questions": [
            {"title": "Chair", "description": "", "type": "single",
             "options": [{"title": "Ana", "description": "Ops"}, {"title": "Ben", "description": ""}],
             "blank": true},
            {"title": "Projects", "description": "", "type": "multiple",
             "options": [{"title": "A", "description": ""}, {"title": "B", "description": ""},
                         {"title": "C", "description": ""}], "min": 1, "max": 2},
            {"title": "Order", "description": "", "type": "ranked",
             "options": [{"title": "X", "description": ""}, {"title": "Y", "description": ""},
                         {"title": "Z", "description": ""}]}
        ],
        "access": "links"
    }))
    .unwrap();
    let built = build_metadata(draft, &mut ChaCha20Rng::seed_from_u64(0x5EED)).unwrap();
    let organizer_seed = [0x0A; 32];
    let pk = UserSigningKey::from_seed(&organizer_seed).public_key();
    let election_id = compute_election_id(pk.as_bytes(), &built.nonce);
    let answers = vec![vec![1], vec![0, 2], vec![2, 0, 1]];
    let votes = encode_answers(&built.layout, &answers).unwrap();
    let params_shape = wardens_protocol::params::ElectionParams {
        version: wardens_protocol::params::PARAMS_VERSION,
        election_id,
        organizer_nonce: built.nonce,
        nu: 3,
        theta: 2,
        quorum_q: 2,
        num_fields: 9,
        max_value: 2,
        start: 1,
        end: 2,
        flags: 0,
        organizer_pk: pk.as_bytes().to_vec(),
        eligibility: wardens_protocol::params::Eligibility::Census {
            root: [1; 32],
            size: 2,
        },
        ballot_rules: [0; 32],
        committee: vec![[2; 32], [3; 32], [4; 32]],
    };
    let tally = [1u64, 1, 0, 1, 1, 0, 3, 3, 0];
    let read = decode_tally(&built.layout, &params_shape, &tally, 2).unwrap();
    let code = ReceiptCode {
        election_id,
        pkg_digest: [0xD2; 32],
        params_digest: params_shape.digest(),
    };
    let invitations = vec![
        Invitation {
            email: "Ana@Example.org".into(),
            seed: [0x11; 32],
        },
        Invitation {
            email: "ben@example.org".into(),
            seed: [0x22; 32],
        },
    ];
    let v: Value = json!({
        "metadata": {
            "docUtf8": String::from_utf8(built.bytes.clone()).unwrap(),
            "docHex": hex::encode(&built.bytes),
            "nonce": hex::encode(built.nonce),
            "organizerSeed": hex::encode(organizer_seed),
            "electionId": hex::encode(election_id),
            "layout": built.layout,
            "answers": answers,
            "votes": votes,
            "tally": tally,
            "counted": 2,
            "paramsHex": hex::encode(params_shape.canonical()),
            "decoded": read,
        },
        "receiptCode": {
            "electionId": hex::encode(code.election_id),
            "pkgDigest": hex::encode(code.pkg_digest),
            "paramsDigest": hex::encode(code.params_digest),
            "code": code.encode(),
        },
        "gateInvitations": {
            "electionId": hex::encode(election_id),
            "invitations": invitations.iter().map(|i| json!({
                "email": i.email, "seed": hex::encode(i.seed)
            })).collect::<Vec<_>>(),
            "body": hex::encode(invitations_body(&election_id, &invitations)),
        },
    });
    serde_json::to_string_pretty(&v).unwrap() + "\n"
}

#[test]
fn metadata_vectors_regenerate_identically_and_match_the_committed_file() {
    let text = generate();
    assert_eq!(text, generate(), "two regenerations differ");
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(committed(), &text).unwrap();
    }
    let on_disk = std::fs::read_to_string(committed()).unwrap_or_default();
    assert!(
        on_disk == text,
        "metadata-vectors.json is stale: run with UPDATE_VECTORS=1"
    );
}
