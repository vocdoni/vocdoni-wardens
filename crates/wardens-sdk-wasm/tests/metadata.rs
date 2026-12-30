//! The description, ballot, verification-code and gate exports natively: a built document opens
//! only for its own election and policy, a ballot and a tally read by layout, a code resolves
//! only to the params it names, and a gate invitation request signs through the signer contract.
#[path = "../../wardens-sdk/tests/common/mod.rs"]
mod common;

use std::collections::HashMap;

use common::{election, serve, static_routes};
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use serde_json::{Value, json};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::wardens_shape;
use wardens_ballot::params::{StarkElectionParams, ballot_rules};
use wardens_protocol::crypto::UserSigningKey;
use wardens_protocol::params::{ElectionParams, compute_election_id};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{ElectionInfo, encode, routes};
use wardens_sdk::gate::{Invitation, verify_invitations};
use wardens_sdk::metadata::{mode_of, parse_metadata};
use wardens_sdk_wasm::{
    Kind, ReportCode, Verdict, ballot_encode, check_receipt_code, gate_invitations_signing,
    key_from_seed, metadata_build_with, metadata_layout, metadata_nonce_hex, metadata_open,
    params_digest, receipt_code_decode, receipt_code_encode, receipt_code_resolve, tally_decode,
};

fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn draft() -> String {
    json!({
        "title": "Lunch order",
        "description": "Rank the places.",
        "layout": {"type": "ranked", "options": [
            {"title": "X", "description": ""}, {"title": "Y", "description": ""},
            {"title": "Z", "description": ""}
        ]},
        "access": "links"
    })
    .to_string()
}

/// The memory fixture's params with the nonce of `doc`, under the ballot mode `mode`.
fn policy_with(doc: &[u8], mode: BallotMode) -> StarkElectionParams {
    let mut p = election().params.clone();
    p.organizer_nonce = unhex(&metadata_nonce_hex(doc)).try_into().unwrap();
    p.election_id = compute_election_id(&p.organizer_pk, &p.organizer_nonce);
    let cap = p.voter_cap();
    (p.num_fields, p.max_value) = wardens_shape(&mode, 1, cap).unwrap();
    p.ballot_rules = ballot_rules(&mode, 1, cap).unwrap();
    StarkElectionParams::new(p, mode, 1).unwrap()
}

/// [`policy_with`] the mode `doc`'s layout implies.
fn policy_for(doc: &[u8]) -> StarkElectionParams {
    let (_, layout) = parse_metadata(doc).unwrap();
    policy_with(doc, mode_of(&layout))
}

fn built() -> (Vec<u8>, Value) {
    let out = parse(&metadata_build_with(&draft(), &mut ChaCha20Rng::seed_from_u64(9)).unwrap());
    (unhex(out["bytes"].as_str().unwrap()), out)
}

#[test]
fn a_built_document_opens_for_its_own_election_only() {
    let (doc, out) = built();
    assert_eq!(out["nonce"], metadata_nonce_hex(&doc));
    assert_eq!(out["layout"]["kind"], "ranked");
    assert_eq!(out["layout"]["numFields"], 3);
    // The mode an organizer passes as `ballot.mode`, decimal strings.
    assert_eq!(
        out["mode"],
        json!({"numFields": 3, "minValue": "0", "maxValue": "2", "uniqueValues": true,
               "costExponent": 1, "maxValueSum": "3", "minValueSum": "3",
               "costFromWeight": false, "weighted": false})
    );
    let s = policy_for(&doc);
    let (p, policy) = (&s.wardens, s.encode());
    let id = hex::encode(p.election_id);
    let open = parse(&metadata_open(&doc, &p.canonical(), &policy, &id).unwrap());
    assert_eq!(open["metadata"]["title"], "Lunch order");
    assert_eq!(open["layout"], out["layout"]);
    // Another id, params whose id does not derive from their nonce, other bytes: refused.
    let other = hex::encode([7u8; 32]);
    let e = metadata_open(&doc, &p.canonical(), &policy, &other).unwrap_err();
    assert_eq!(
        (e.kind, e.reason.as_str()),
        (Kind::Verification, "metadata_mismatch")
    );
    let mut edited = doc.clone();
    edited[20] ^= 1;
    assert!(metadata_open(&edited, &p.canonical(), &policy, &id).is_err());
    // A policy of other params, or one whose mode the layout is not, reads no description.
    let mut forged = p.clone();
    forged.organizer_nonce = [1; 32];
    let e = metadata_open(&doc, &forged.canonical(), &policy, &id).unwrap_err();
    assert_eq!((e.kind, e.reason.as_str()), (Kind::Verification, "policy"));
    let mut yesno = mode_of(&parse_metadata(&doc).unwrap().1);
    (yesno.max_value, yesno.unique_values, yesno.min_value_sum) = (1, false, 0);
    let wrong = policy_with(&doc, yesno);
    let e = metadata_open(&doc, &wrong.wardens.canonical(), &wrong.encode(), &id).unwrap_err();
    assert_eq!(e.reason, "metadata_mismatch");
    assert!(
        e.detail
            .as_deref()
            .unwrap_or_default()
            .contains("ballot mode"),
        "{e}"
    );
    // A caller-given salt is refused: the draft has no such key.
    let mut with_salt: Value = parse(&draft());
    with_salt["salt"] = json!("00".repeat(16));
    let e = metadata_build_with(&with_salt.to_string(), &mut ChaCha20Rng::seed_from_u64(1))
        .unwrap_err();
    assert_eq!(
        (e.kind, e.reason.as_str()),
        (Kind::InvalidInput, "metadata")
    );
    assert_eq!(parse(&metadata_layout(&doc).unwrap()), out["layout"]);
}

#[test]
fn ballots_and_tallies_read_by_layout() {
    let (doc, _) = built();
    let s = policy_for(&doc);
    let (p, policy) = (&s.wardens, s.encode());
    // Z, X, Y: Z gets 2 points, X 1.
    assert_eq!(ballot_encode(&doc, "[2,0,1]").unwrap(), [1, 0, 2]);
    let e = ballot_encode(&doc, "[0,1]").unwrap_err();
    assert_eq!(e.kind, Kind::BallotRule);
    assert_eq!(
        ballot_encode(&doc, "[[0]]").unwrap_err().kind,
        Kind::InvalidInput
    );
    // Two ballots, packed into the lanes the wardens publish.
    let lanes = |fields: &[u64]| s.packing().pack(&s.mode, fields, 1).unwrap();
    let tally = lanes(&[1, 2, 3]);
    let read = parse(&tally_decode(&doc, &p.canonical(), &policy, tally, 2).unwrap());
    assert_eq!(read["kind"], "ranked");
    assert_eq!(
        read["options"][0],
        json!({"value": "1", "share": null, "notApproved": null})
    );
    assert_eq!(read["consistent"], true);
    let bad = parse(&tally_decode(&doc, &p.canonical(), &policy, lanes(&[3, 3, 3]), 2).unwrap());
    assert_eq!(bad["consistent"], false);
    // A policy of other params reads nothing.
    let mut wrong = p.clone();
    wrong.end += 1;
    let e = tally_decode(&doc, &wrong.canonical(), &policy, lanes(&[0; 3]), 0).unwrap_err();
    assert_eq!(e.reason, "policy");
}

fn info_bytes(p: &ElectionParams) -> Vec<u8> {
    let e = election();
    encode(&ElectionInfo {
        params: p.clone(),
        organizer_sig: e.organizer_sig.clone(),
        state: ElectionState::Finished,
        key_set: None,
        batch_count: 0,
        log_head: None,
        close_sig: None,
    })
    .unwrap()
}

#[test]
fn a_code_round_trips_and_resolves_to_the_params_it_names() {
    let p = election().params.clone();
    let digest = hex::encode([0xD2; 32]);
    let code = receipt_code_encode(&digest, &p.canonical()).unwrap();
    assert_eq!(code.len(), 130);
    let parts = parse(&receipt_code_decode(&code).unwrap());
    assert_eq!(parts["electionId"], hex::encode(p.election_id));
    assert_eq!(
        parts["paramsDigest"],
        params_digest(&p.canonical()).unwrap()
    );
    let r = parse(&receipt_code_resolve(&code, &info_bytes(&p)).unwrap());
    assert_eq!(r["paramsHex"], hex::encode(p.canonical()));
    assert_eq!(r["pkgDigest"], digest);
    let mut other = p.clone();
    other.end += 1;
    let e = receipt_code_resolve(&code, &info_bytes(&other)).unwrap_err();
    assert_eq!(
        (e.kind, e.reason.as_str()),
        (Kind::Verification, "receipt_params_mismatch")
    );
    let e = receipt_code_decode(&code[1..]).unwrap_err();
    assert_eq!(
        (e.kind, e.reason.as_str()),
        (Kind::InvalidInput, "receipt_code")
    );
}

#[tokio::test]
async fn a_code_of_other_params_checks_as_incomplete_never_refuted() {
    let p = election().params.clone();
    let mut served = p.clone();
    served.end += 1;
    let mut m = HashMap::new();
    m.insert(
        format!("GET {}", routes::election(&p.election_id)),
        (200, info_bytes(&served)),
    );
    let url = serve(static_routes(m)).await;
    let code = receipt_code_encode(&hex::encode([1u8; 32]), &p.canonical()).unwrap();
    let r = check_receipt_code(&url, &code, "", "user").await;
    assert_eq!(r.verdict, Verdict::Incomplete);
    assert_eq!(r.error_code, Some(ReportCode::ReceiptParamsMismatch));
    assert_eq!(r.election_id, hex::encode(p.election_id));
    let r = check_receipt_code(&url, "not a code", "", "user").await;
    assert_eq!((r.verdict, r.error_code), (Verdict::Incomplete, None));
}

#[test]
fn gate_invitations_sign_through_the_signer_contract() {
    let p = election().params.clone();
    let id = hex::encode(p.election_id);
    let list = json!([
        {"email": "Ana@Example.org", "seed": "11".repeat(32)},
        {"email": "ben@example.org", "seed": "22".repeat(32)}
    ]);
    let s = parse(&gate_invitations_signing(&id, &list.to_string()).unwrap());
    assert_eq!(s["purpose"], "gate-invitations");
    assert_eq!(s["tag"], "gate/invitations");
    let organizer = [0x0A; 32];
    let key = key_from_seed(&mut organizer.clone(), false).unwrap();
    let request = json!({"purpose": s["purpose"], "electionId": id, "tag": s["tag"]}).to_string();
    let body = unhex(s["body"].as_str().unwrap());
    let message = unhex(s["message"].as_str().unwrap());
    let sig = key
        .sign_request(&request, &body, &message, None, None)
        .unwrap();
    let invitations = [
        (String::from("ana@example.org"), [0x11; 32]),
        ("ben@example.org".into(), [0x22; 32]),
    ]
    .map(|(email, seed)| Invitation { email, seed });
    let pk = UserSigningKey::from_seed(&organizer).public_key();
    assert!(verify_invitations(pk.as_bytes(), &p.election_id, &invitations, &sig).is_ok());
    // A body of another election is refused by the contract.
    let other = json!({"purpose": "gate-invitations", "electionId": hex::encode([9u8; 32]), "tag": "gate/invitations"});
    let e = key
        .sign_request(&other.to_string(), &body, &message, None, None)
        .unwrap_err();
    assert_eq!(e.reason, "bad_request");
    let e = gate_invitations_signing(&id, "[]").unwrap_err();
    assert_eq!(e.reason, "invitations");
}
