//! Vectors the TypeScript conformance suite reproduces through the wasm: per layout a
//! description's bytes, nonce, election id, layout, mode and policy, two ballots and the lane
//! tally's reading; a verification code and a gate invitation body. `UPDATE_VECTORS=1` rewrites
//! the committed file.
use std::path::PathBuf;

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use serde_json::{Value, json};
use wardens_ballot::mode::check_ballot;
use wardens_ballot::packing::wardens_shape;
use wardens_ballot::params::{StarkElectionParams, ballot_rules};
use wardens_crypto::UserSigningKey;
use wardens_protocol::params::{FLAG_VERIFIED, compute_election_id};
use wardens_sdk::ReceiptCode;
use wardens_sdk::gate::{Invitation, invitations_body};
use wardens_sdk::metadata::{
    BuiltMetadata, MetadataDraft, build_metadata, decode_tally, encode_answers,
};

fn committed() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/wardens-sdk-js/test/fixtures/metadata-vectors.json")
}

/// The policy of an election whose description is `built`, at a voter cap of 2.
fn policy_of(
    built: &BuiltMetadata,
    organizer_pk: &[u8],
    election_id: [u8; 32],
) -> StarkElectionParams {
    let (num_fields, max_value) = wardens_shape(&built.mode, 1, 2).unwrap();
    let params = wardens_protocol::params::ElectionParams {
        version: wardens_protocol::params::PARAMS_VERSION,
        election_id,
        organizer_nonce: built.nonce,
        nu: 3,
        theta: 2,
        quorum_q: 2,
        num_fields,
        max_value,
        start: 1,
        end: 2,
        flags: FLAG_VERIFIED,
        organizer_pk: organizer_pk.to_vec(),
        eligibility: wardens_protocol::params::Eligibility::Census {
            root: [1; 32],
            size: 2,
        },
        ballot_rules: ballot_rules(&built.mode, 1, 2).unwrap(),
        committee: vec![[2; 32], [3; 32], [4; 32]],
    };
    StarkElectionParams::new(params, built.mode, 1).unwrap()
}

fn option(title: &str) -> Value {
    json!({"title": title, "description": ""})
}

/// One description per layout, each with two ballots: their answers, field values, the lane
/// tally the wardens publish and its reading.
fn generate() -> String {
    let organizer_seed = [0x0A; 32];
    let pk = UserSigningKey::from_seed(&organizer_seed).public_key();
    let cases: Vec<(Value, [Vec<u32>; 2])> = vec![
        (
            json!({"type": "single", "options": [option("Ana"), option("Ben")], "blank": true}),
            [vec![1], vec![2]],
        ),
        (
            json!({"type": "multiple", "options": [option("A"), option("B"), option("C")],
                   "min": 0, "max": 2}),
            [vec![0, 2], vec![]],
        ),
        (
            json!({"type": "ranked", "options": [option("X"), option("Y"), option("Z")]}),
            [vec![2, 0, 1], vec![0, 1, 2]],
        ),
        (
            json!({"type": "yesno", "statements": [option("Rule 1"), option("Rule 2"),
                   option("Rule 3"), option("Rule 4")]}),
            [vec![0, 3], vec![3]],
        ),
    ];
    let mut out = Vec::new();
    let mut first = None;
    for (i, (layout, answers)) in cases.into_iter().enumerate() {
        let mut draft = json!({
            "title": "Board 2027 — vote",
            "description": "Pick one.\nOr several.",
            "layout": layout,
            "access": "links"
        });
        if i == 0 {
            draft["groupSize"] = json!(1);
        }
        let draft: MetadataDraft = serde_json::from_value(draft).unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(0x5EED + i as u64);
        let built = build_metadata(draft, &mut rng).unwrap();
        let election_id = compute_election_id(pk.as_bytes(), &built.nonce);
        let policy = policy_of(&built, pk.as_bytes(), election_id);
        let votes: Vec<Vec<u64>> = answers
            .iter()
            .map(|a| encode_answers(&built.layout, a).unwrap())
            .collect();
        let packing = policy.packing();
        let mut tally = vec![0u64; usize::from(packing.lanes)];
        for v in &votes {
            check_ballot(&built.mode, v, 1, 1).unwrap();
            for (t, l) in tally
                .iter_mut()
                .zip(packing.pack(&built.mode, v, 1).unwrap())
            {
                *t += l;
            }
        }
        let read = decode_tally(&built.layout, &policy, &tally, 2).unwrap();
        first.get_or_insert((election_id, policy.wardens.digest()));
        out.push(json!({
            "docUtf8": String::from_utf8(built.bytes.clone()).unwrap(),
            "docHex": hex::encode(&built.bytes),
            "nonce": hex::encode(built.nonce),
            "organizerSeed": hex::encode(organizer_seed),
            "electionId": hex::encode(election_id),
            "layout": built.layout,
            "mode": built.mode,
            "policyHex": hex::encode(policy.encode()),
            "paramsHex": hex::encode(policy.wardens.canonical()),
            "answers": answers,
            "votes": votes,
            "tally": tally,
            "counted": 2,
            "decoded": read,
        }));
    }
    let (election_id, params_digest) = first.unwrap();
    let code = ReceiptCode {
        election_id,
        pkg_digest: [0xD2; 32],
        params_digest,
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
        "metadata": out,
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
