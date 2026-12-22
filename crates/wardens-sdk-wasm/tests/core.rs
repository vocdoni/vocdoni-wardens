//! The core exports natively: versions, self test, trusted list, keys and the signer contract,
//! the decoders and the receipt parse, over the SDK's memory fixture and the recorded verified
//! election.
#[path = "../../wardens-sdk/tests/common/mod.rs"]
mod common;

use common::{election, voter_sk, warden_sk};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use wardens_protocol::credential::credential_tuple;
use wardens_protocol::crypto::{UserPublicKey, UserSigningKey};
use wardens_protocol::package::{BallotEnvelope, public_form};
use wardens_protocol::params::{
    ElectionParams, close_body, compute_election_id, extend_body, voter_id as voter_id_of,
};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tags::sig as st;
use wardens_protocol::tally::{Consistency, ElectionResult};
use wardens_protocol::wire::{
    AdmissionError, ApiError, ElectionInfo, ErrorCode, PackageStatus, ResultResponse, WardenInfo,
    WardensResponse, encode, routes,
};
use wardens_sdk_wasm::{
    Error, Kind, decode_api_error, decode_election_state, decode_package_status, decode_result,
    decode_wardens, key_from_seed, key_generate, receipt_check, self_test, sign_request_check,
    signing_message, trusted_parse, verify_signature, versions, voter_id,
};

fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn verified_meta() -> Value {
    parse(include_str!("fixtures/verified.json"))
}

fn assert_err(r: Result<impl std::fmt::Debug, Error>, kind: Kind, reason: &str) -> Error {
    let e = r.unwrap_err();
    assert_eq!((e.kind, e.reason.as_str()), (kind, reason), "{e}");
    e
}

#[test]
fn versions_name_every_protocol_constant_and_error() {
    let v = parse(&versions().unwrap());
    assert_eq!(v["protocolVersion"], 14);
    assert_eq!(v["paramsVersion"], 5);
    assert_eq!(v["packageVersion"], 8);
    assert_eq!(v["envelopeVersion"], 2);
    assert_eq!(v["policyVersion"], 3);
    assert_eq!(v["proofSuite"], "b7c7");
    assert_eq!(v["clockSkew"], 300);
    assert_eq!(v["caps"]["maxCensusWeight"], "4294967295");
    assert_eq!(v["caps"]["maxPolicyBytes"], 8192);
    assert_eq!(v["caps"]["userSigLen"], 3309);
    assert_eq!(v["routes"]["wardens"], routes::WARDENS);
    assert_eq!(v["routes"]["batchPackages"], routes::BATCH_PACKAGES);
    assert_eq!(v["routes"]["batchDigests"], routes::BATCH_DIGESTS);
    assert_eq!(v["routes"]["queue"], routes::QUEUE);
    // A code added to the protocol fails here, and so the TypeScript unions are regenerated.
    assert_eq!(
        v["errorCodes"],
        json!([
            "BadRequest",
            "BodyTooLarge",
            "BatchTooLarge",
            "EmptyBatch",
            "NotFound",
            "InvalidParams",
            "BadSignature",
            "ElectionExists",
            "CensusMismatch",
            "CommitteeNotConnected",
            "InvalidState",
            "NotOpen",
            "BatchRejected",
            "Busy",
            "InsufficientCustody",
            "Conflict",
            "ConflictingTallyInput",
            "Unauthorized",
            "Internal",
            "Unavailable",
            "ProtocolVersion",
            "BodiesMissing",
            "ProverBudget"
        ])
    );
    assert_eq!(
        v["admissionErrors"],
        json!([
            "Malformed",
            "WrongElection",
            "VoterIdMismatch",
            "NotInCensus",
            "BadVoterSignature",
            "InvalidProof",
            "DuplicatePackage",
            "ReusedNonce",
            "Quarantined",
            "QuarantineFull",
            "TooManyRejected",
            "NoCredential",
            "BadCredential",
            "VoterCapReached",
            "WeightMismatch",
            "CastAtOutOfWindow",
            "CastAtBehind",
            "ElectionClosed",
            "CustodyRefused",
            "VoterQueueFull",
            "VoterRateLimited"
        ])
    );
}

#[test]
fn the_self_test_passes() {
    assert_eq!(self_test(), "ok");
}

#[test]
fn errors_are_plain_objects_of_the_spec_keys() {
    let e = Error::invalid("seed", "a 32-byte seed expected");
    assert_eq!(
        parse(&e.to_json()),
        json!({"kind": "invalidInput", "reason": "seed", "detail": "a 32-byte seed expected"})
    );
    let mut e = Error::signer("bad_request", "x");
    e.min = Some("7".into());
    let v = parse(&e.to_json());
    let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["detail", "kind", "min", "reason"]);
}

#[test]
fn a_trusted_list_is_parsed_with_the_digest_of_its_exact_text() {
    let meta = verified_meta();
    let text = meta["trusted"].as_str().unwrap();
    let set = trusted_parse(text).unwrap();
    let d = parse(&set.describe().unwrap());
    assert_eq!(d["count"], 3);
    assert_eq!(d["sha256"], hex(&Sha256::digest(text.as_bytes())));
    // A comment changes the digest, not the set.
    let commented = format!("# operator list\n{text}");
    let d2 = parse(&trusted_parse(&commented).unwrap().describe().unwrap());
    assert_eq!(d2["count"], 3);
    assert_ne!(d2["sha256"], d["sha256"]);
    assert_eq!(set.trusted().len(), 3);

    assert_err(trusted_parse(""), Kind::TrustAnchor, "empty");
    assert_err(trusted_parse("# nothing\n\n"), Kind::TrustAnchor, "empty");
    assert_err(trusted_parse("zz w0\n"), Kind::TrustAnchor, "malformed");
    let pk = hex(warden_sk(0).public_key().as_bytes());
    assert_err(
        trusted_parse(&format!("{pk} a\n{pk} b\n")),
        Kind::TrustAnchor,
        "malformed",
    );
}

#[test]
fn keys_are_generated_imported_exported_only_when_extractable_and_destroyed() {
    let mut seed = [0x10u8; 32];
    let k = key_from_seed(&mut seed, true).unwrap();
    assert_eq!(seed, [0; 32], "the caller's seed is zeroed");
    assert_eq!(k.public_key().unwrap(), voter_sk(0).public_key().as_bytes());
    assert_eq!(**k.seed().unwrap(), [0x10; 32]);

    let mut short = [9u8; 31];
    assert_err(key_from_seed(&mut short, false), Kind::InvalidInput, "seed");
    assert_eq!(short, [0; 31], "zeroed on error too");

    let mut seed = [0x10u8; 32];
    let k = key_from_seed(&mut seed, false).unwrap();
    assert_err(k.seed(), Kind::Signer, "not_extractable");

    let a = key_generate(true);
    let b = key_generate(false);
    assert_ne!(a.public_key().unwrap(), b.public_key().unwrap());
    let again = UserSigningKey::from_seed(a.seed().unwrap());
    assert_eq!(again.public_key().as_bytes(), a.public_key().unwrap());

    let mut k = key_generate(true);
    k.destroy();
    assert_err(k.public_key(), Kind::Signer, "destroyed");
    assert_err(k.seed(), Kind::Signer, "destroyed");
    let (req, body, msg) = close_request(&[1; 32], 5);
    assert_err(
        k.sign_request(&req, &body, &msg, None, None),
        Kind::Signer,
        "destroyed",
    );
}

#[test]
fn voter_ids_messages_and_signatures() {
    let pk = voter_sk(0).public_key();
    assert_eq!(
        voter_id(pk.as_bytes()).unwrap(),
        hex(&voter_id_of(pk.as_bytes()))
    );
    assert_err(voter_id(&[0; 32]), Kind::Signer, "bad_public_key");
    let m = signing_message("ballot", &[1, 2]);
    assert_eq!(
        m,
        wardens_protocol::crypto::signing_message("ballot", &[1, 2])
    );
    let sig = voter_sk(0)
        .sign("ballot", &[1, 2], &mut common::rng(1))
        .unwrap();
    verify_signature(pk.as_bytes(), "ballot", &[1, 2], &sig).unwrap();
    assert_err(
        verify_signature(pk.as_bytes(), "ballot", &[1, 3], &sig),
        Kind::Signer,
        "bad_signature",
    );
    assert_err(
        verify_signature(&[0; 3], "ballot", &[1, 2], &sig),
        Kind::Signer,
        "bad_public_key",
    );
}

fn request(purpose: &str, id: &[u8; 32], tag: &str) -> String {
    json!({"purpose": purpose, "electionId": hex(id), "tag": tag}).to_string()
}

fn close_request(id: &[u8; 32], at: u64) -> (String, Vec<u8>, Vec<u8>) {
    let body = close_body(id, at);
    let msg = signing_message(st::CLOSE_AT, &body);
    (request("close-election", id, st::CLOSE_AT), body, msg)
}

/// The params of the memory fixture re-issued for organizer key `pk`.
fn params_for(pk: &[u8]) -> ElectionParams {
    let mut p = election().params.clone();
    p.organizer_pk = pk.to_vec();
    p.election_id = compute_election_id(pk, &p.organizer_nonce);
    p
}

struct Ballot {
    params: ElectionParams,
    full: Vec<u8>,
    public: Vec<u8>,
    digest: [u8; 32],
}

/// Voter 0's package of the memory fixture (batch 0, position 0).
fn ballot() -> Ballot {
    let e = election();
    let full = e.batch_packages[0][0].clone();
    let public = public_form(&e.params, &full).unwrap();
    let digest = wardens_protocol::package::pkg_digest(&public);
    Ballot {
        params: e.params.clone(),
        full,
        public,
        digest,
    }
}

fn ballot_request(b: &Ballot) -> (String, Vec<u8>, Vec<u8>) {
    let id = b.params.election_id;
    let body = b.digest.to_vec();
    let msg = signing_message(st::BALLOT, &body);
    (request("ballot", &id, st::BALLOT), body, msg)
}

/// Every purpose signed by a local key: the check's info is derived from the body, and each
/// signature verifies under the protocol's own checks.
#[test]
fn a_local_key_signs_each_purpose_the_protocol_accepts() {
    let mut seed = [0x10u8; 32];
    let k = key_from_seed(&mut seed, false).unwrap();
    let pk = k.public_key().unwrap();
    let upk = UserPublicKey::from_bytes(&pk).unwrap();

    let p = params_for(&pk);
    let id = p.election_id;
    let body = p.canonical();
    let msg = signing_message(st::CREATE, &body);
    let req = request("create-election", &id, st::CREATE);
    let info = parse(&sign_request_check(&req, &body, &msg, None, None).unwrap());
    assert_eq!(
        info,
        json!({"purpose": "create-election", "electionId": hex(&id)})
    );
    let sig = k.sign_request(&req, &body, &msg, None, None).unwrap();
    p.verify_create_sig(&sig).unwrap();

    let (req, body, msg) = close_request(&id, 1_700_000_000);
    let info = parse(&sign_request_check(&req, &body, &msg, None, None).unwrap());
    assert_eq!(info["issuedAt"], "1700000000");
    let sig = k.sign_request(&req, &body, &msg, None, None).unwrap();
    wardens_sdk::flow::close_request(&id, 1_700_000_000, sig, &pk).unwrap();

    let body = extend_body(&id, u64::MAX);
    let msg = signing_message(st::EXTEND, &body);
    let req = request("extend-tally-deadline", &id, st::EXTEND);
    let info = parse(&sign_request_check(&req, &body, &msg, None, None).unwrap());
    assert_eq!(info["tallyDeadline"], u64::MAX.to_string());
    let sig = k.sign_request(&req, &body, &msg, None, None).unwrap();
    wardens_sdk::flow::extend_request(&id, u64::MAX, sig, &pk).unwrap();

    let vid = [3u8; 32];
    let body = credential_tuple(&id, &vid, 9).to_vec();
    let msg = signing_message(st::CSP_CREDENTIAL, &body);
    let req = request("csp-credential", &id, st::CSP_CREDENTIAL);
    let info = parse(&sign_request_check(&req, &body, &msg, None, None).unwrap());
    assert_eq!(
        (&info["voterId"], &info["weight"]),
        (&json!(hex(&vid)), &json!("9"))
    );
    let sig = k.sign_request(&req, &body, &msg, None, None).unwrap();
    upk.verify(st::CSP_CREDENTIAL, &body, &sig).unwrap();

    let b = ballot();
    let (req, body, msg) = ballot_request(&b);
    let pp = || Some(b.public.clone());
    let params = || Some(b.params.canonical());
    let info = parse(&sign_request_check(&req, &body, &msg, pp(), params()).unwrap());
    let pkg = wardens_protocol::package::parse_package(&b.params, &b.public).unwrap();
    assert_eq!(
        info,
        json!({
            "purpose": "ballot", "electionId": hex(&b.params.election_id),
            "voterId": hex(&pkg.voter_id), "weight": pkg.weight.to_string(),
            "castAt": pkg.cast_at.to_string(), "pkgDigest": hex(&b.digest),
        })
    );
    assert_eq!(pkg.voter_id, voter_id_of(&pk), "voter 0's package");
    let sig = k.sign_request(&req, &body, &msg, pp(), params()).unwrap();
    BallotEnvelope::from_parts(&b.params, b.full.clone(), pk.clone(), sig).unwrap();
}

/// One refused request: the detail it must name, and its parts. Without `msg`, the message is
/// the right one for the request's tag and body.
struct Case {
    why: &'static str,
    req: String,
    body: Vec<u8>,
    msg: Option<Vec<u8>>,
    pp: Option<Vec<u8>>,
    params: Option<Vec<u8>>,
}

impl Case {
    fn new(why: &'static str, req: String, body: &[u8]) -> Case {
        Case {
            why,
            req,
            body: body.to_vec(),
            msg: None,
            pp: None,
            params: None,
        }
    }

    fn message(mut self, m: &[u8]) -> Case {
        self.msg = Some(m.to_vec());
        self
    }

    fn ballot(mut self, pp: Option<Vec<u8>>, params: Option<Vec<u8>>) -> Case {
        (self.pp, self.params) = (pp, params);
        self
    }
}

fn signing_message_of(req: &str, body: &[u8]) -> Vec<u8> {
    let tag = parse(req)["tag"].as_str().unwrap().to_string();
    signing_message(&tag, body)
}

/// The six mismatches of the signer contract (SDK spec §2), refused by the check and by the key
/// before any signature; and a key refuses a request that binds another key.
#[test]
fn the_signer_contract_refuses_each_mismatch() {
    let mut seed = [0x10u8; 32];
    let k = key_from_seed(&mut seed, false).unwrap();
    let pk = k.public_key().unwrap();
    let id = params_for(&pk).election_id;
    let b = ballot();
    let (close_req, close, close_msg) = close_request(&id, 7);
    let (ballot_req, digest, _) = ballot_request(&b);
    let other = election().batch_packages[0][1].clone();
    let other_public = public_form(&b.params, &other).unwrap();
    let mut foreign = b.params.clone();
    foreign.election_id = [9; 32];

    let canon = || Some(b.params.canonical());
    let public = || Some(b.public.clone());
    let credential = credential_tuple(&id, &[3; 32], 0);
    let extra = json!({
        "purpose": "close-election", "electionId": hex(&id), "tag": st::CLOSE_AT, "label": "ok",
    });
    let cases = [
        // 1. The tag is not the purpose's.
        Case::new(
            "tag is not",
            request("close-election", &id, st::EXTEND),
            &close,
        )
        .message(&signing_message(st::EXTEND, &close)),
        // 2. The message is not signing_message(tag, body).
        Case::new("message is not", close_req.clone(), &close)
            .message(&signing_message(st::CLOSE_AT, &close_body(&id, 8))),
        // 3. The body does not decode for the purpose.
        Case::new("40 bytes", close_req.clone(), &close[..39])
            .message(&close_msg[..close_msg.len() - 1]),
        // 4. The body is of another election than `electionId`.
        Case::new(
            "another election",
            request("close-election", &[2; 32], st::CLOSE_AT),
            &close,
        ),
        // 5. The ballot body is not the public package's digest.
        Case::new("package's digest", ballot_req.clone(), &digest)
            .ballot(Some(other_public), canon()),
        // 6. The package is of another election than the params.
        Case::new(
            "package: ",
            request("ballot", &[9; 32], st::BALLOT),
            &digest,
        )
        .ballot(public(), Some(foreign.canonical())),
        Case::new("public package missing", ballot_req.clone(), &digest).ballot(None, canon()),
        Case::new("params missing", ballot_req.clone(), &digest).ballot(public(), None),
        Case::new(
            "unknown variant",
            close_req.replace("close-election", "close"),
            &close,
        ),
        Case::new("unknown field", extra.to_string(), &close),
        Case::new(
            "weight out of range",
            request("csp-credential", &id, st::CSP_CREDENTIAL),
            &credential,
        )
        .message(&signing_message(st::CSP_CREDENTIAL, &credential)),
    ];
    for c in cases {
        let Case {
            why,
            req,
            body,
            msg,
            pp,
            params,
        } = c;
        let msg = msg.unwrap_or_else(|| signing_message_of(&req, &body));
        let e = assert_err(
            sign_request_check(&req, &body, &msg, pp.clone(), params.clone()),
            Kind::Signer,
            "bad_request",
        );
        let detail = e.detail.unwrap();
        assert!(detail.contains(why), "{why}: {detail}");
        assert_err(
            k.sign_request(&req, &body, &msg, pp, params),
            Kind::Signer,
            "bad_request",
        );
    }

    // Valid requests for another key: the organizer's params name another key, the package is
    // another voter's.
    let other_p = params_for(voter_sk(1).public_key().as_bytes());
    let body = other_p.canonical();
    let req = request("create-election", &other_p.election_id, st::CREATE);
    let msg = signing_message(st::CREATE, &body);
    sign_request_check(&req, &body, &msg, None, None).unwrap();
    assert_err(
        k.sign_request(&req, &body, &msg, None, None),
        Kind::Signer,
        "bad_request",
    );
    let mut seed = [0x11u8; 32];
    let voter1 = key_from_seed(&mut seed, false).unwrap();
    let (req, body, msg) = ballot_request(&b);
    assert_err(
        voter1.sign_request(
            &req,
            &body,
            &msg,
            Some(b.public.clone()),
            Some(b.params.canonical()),
        ),
        Kind::Signer,
        "bad_request",
    );
    // A create body whose id is not the organizer key's and nonce's.
    let mut forged = params_for(&pk);
    forged.organizer_nonce[0] ^= 1;
    let body = forged.canonical();
    let req = request("create-election", &forged.election_id, st::CREATE);
    let msg = signing_message(st::CREATE, &body);
    assert_err(
        sign_request_check(&req, &body, &msg, None, None),
        Kind::Signer,
        "bad_request",
    );
}

#[test]
fn api_errors_decode_with_names_min_and_a_cut_detail() {
    let e = ApiError {
        code: ErrorCode::BatchRejected,
        detail: "é".repeat(600),
        batch_errors: vec![
            (0, AdmissionError::QuarantineFull),
            (3, AdmissionError::CastAtBehind { min: u64::MAX }),
        ],
    };
    let v = parse(&decode_api_error(&encode(&e).unwrap()).unwrap());
    assert_eq!(v["code"], "BatchRejected");
    assert_eq!(v["detail"].as_str().unwrap().chars().count(), 512);
    assert_eq!(
        v["batchErrors"],
        json!([
            {"position": 0, "error": "QuarantineFull"},
            {"position": 3, "error": "CastAtBehind", "min": u64::MAX.to_string()},
        ])
    );
    let mut bytes = encode(&e).unwrap();
    bytes.push(0);
    assert_err(decode_api_error(&bytes), Kind::HubDecode, "decode");
    assert_err(decode_api_error(&[0xFF]), Kind::HubDecode, "decode");
}

#[test]
fn the_wardens_election_result_and_package_responses_decode() {
    let w = WardensResponse {
        wardens: vec![WardenInfo {
            warden_id: [1; 32],
            slh_pk: vec![2; 32],
            display_name: "w".into(),
            connected: true,
        }],
    };
    assert_eq!(
        parse(&decode_wardens(&encode(&w).unwrap()).unwrap()),
        json!({"wardens": [{
            "wardenId": hex(&[1; 32]), "slhPk": hex(&[2; 32]), "displayName": "w",
            "connected": true,
        }]})
    );

    let e = election();
    let mut info = ElectionInfo {
        params: e.params.clone(),
        organizer_sig: e.organizer_sig.clone(),
        state: ElectionState::Tallying,
        key_set: Some(e.key_set.clone()),
        batch_count: 2,
        log_head: None,
        close_sig: None,
    };
    assert_eq!(
        parse(&decode_election_state(&encode(&info).unwrap()).unwrap()),
        json!({
            "electionId": hex(&e.params.election_id), "state": "tallying", "failure": null,
            "batchCount": 2, "hasKeySet": true,
        })
    );
    info.state = ElectionState::Failed(FailReason::CeremonyTimeout);
    info.key_set = None;
    let v = parse(&decode_election_state(&encode(&info).unwrap()).unwrap());
    assert_eq!(
        (&v["state"], &v["failure"], &v["hasKeySet"]),
        (&json!("failed"), &json!("ceremony_timeout"), &json!(false))
    );

    let mut r: ResultResponse = e.data.result.clone();
    r.result = Some(ElectionResult {
        election_id: e.params.election_id,
        tally: vec![u64::MAX, 1],
        consistency: Consistency::NoCrossCheck,
    });
    let v = parse(&decode_result(&encode(&r).unwrap()).unwrap());
    assert_eq!(v["tally"], json!([u64::MAX.to_string(), "1"]));
    assert_eq!(v["consistency"], "noCrossCheck");
    let want: Vec<u8> = r.partials.iter().map(|p| p.index).collect();
    assert_eq!(v["partialIndices"], json!(want));
    r.result = None;
    r.state = ElectionState::Failed(FailReason::Inconsistent);
    let v = parse(&decode_result(&encode(&r).unwrap()).unwrap());
    assert_eq!(
        (&v["state"], &v["failure"], &v["tally"]),
        (&json!("failed"), &json!("inconsistent"), &Value::Null)
    );

    let fate = |fate: &str, batch: Value, position: Value, nacked: Value, rejected: Value| {
        json!({
            "fate": fate, "batchNo": batch, "position": position, "nackedBy": nacked,
            "rejectedBy": rejected, "queued": null, "refused": null,
        })
    };
    let queue = |queued: Value, refused: Value| {
        let mut v = fate(
            if queued.is_null() {
                "refused"
            } else {
                "queued"
            },
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
        );
        (v["queued"], v["refused"]) = (queued, refused);
        v
    };
    let null = || Value::Null;
    let cases = [
        (
            PackageStatus::Unknown,
            fate("unknown", null(), null(), null(), null()),
        ),
        (
            PackageStatus::Logged {
                batch_no: 4,
                position: 2,
            },
            fate("logged", json!(4), json!(2), null(), null()),
        ),
        (
            PackageStatus::Quarantined {
                nacked_by: vec![1, 3],
            },
            fate("quarantined", null(), null(), json!([1, 3]), null()),
        ),
        (
            PackageStatus::Rejected {
                index: 2,
                proof: vec![7; 100],
            },
            fate("rejected", null(), null(), null(), json!(2)),
        ),
        (
            PackageStatus::Queued {
                seq: 7,
                ahead: u64::MAX,
                since_ms: 1_700_000_000_000,
                retry_after_ms: 1000,
                blocked: Some(wardens_protocol::wire::QueueBlock::HeldCaps),
            },
            queue(
                json!({"seq": 7, "ahead": (1u64 << 53) - 1, "sinceMs": 1_700_000_000_000u64,
                    "retryAfterMs": 1000, "blocked": "heldCaps"}),
                null(),
            ),
        ),
        (
            PackageStatus::Refused {
                error: AdmissionError::CastAtBehind { min: 42 },
                at_ms: 5,
            },
            queue(
                null(),
                json!({"error": "CastAtBehind", "min": "42", "atMs": 5}),
            ),
        ),
        (
            PackageStatus::Refused {
                error: AdmissionError::ElectionClosed,
                at_ms: 6,
            },
            queue(null(), json!({"error": "ElectionClosed", "atMs": 6})),
        ),
    ];
    for (s, want) in cases {
        assert_eq!(
            parse(&decode_package_status(&encode(&s).unwrap()).unwrap()),
            want
        );
    }
    assert_err(decode_result(&[]), Kind::HubDecode, "decode");
}

#[test]
fn a_receipt_is_parsed_strictly() {
    let meta = verified_meta();
    let (id, digest, params) = (
        meta["electionId"].as_str().unwrap(),
        meta["counted"].as_str().unwrap(),
        meta["paramsHex"].as_str().unwrap(),
    );
    let ok = json!({"electionId": id, "pkgDigest": digest, "paramsHex": params});
    assert_eq!(parse(&receipt_check(&ok.to_string()).unwrap()), ok);

    let mut other = ElectionParams::decode_canonical(&unhex(params)).unwrap();
    other.election_id = [7; 32];
    let bad = [
        json!({"electionId": id, "pkgDigest": digest}),
        json!({"electionId": id, "pkgDigest": digest, "paramsHex": params, "x": 1}),
        json!({"electionId": id.to_uppercase(), "pkgDigest": digest, "paramsHex": params}),
        json!({"electionId": format!("0x{id}"), "pkgDigest": digest, "paramsHex": params}),
        json!({"electionId": id, "pkgDigest": &digest[2..], "paramsHex": params}),
        json!({"electionId": id, "pkgDigest": digest, "paramsHex": &params[..params.len() - 2]}),
        json!({"electionId": id, "pkgDigest": digest, "paramsHex": hex(&other.canonical())}),
    ];
    for b in bad {
        assert_err(receipt_check(&b.to_string()), Kind::InvalidInput, "receipt");
    }
    assert_err(receipt_check("not json"), Kind::InvalidInput, "receipt");
}

/// The routes the verifier reads include the body route, and `maxBatchBytes` is the cap on a
/// batch's envelopes without their proofs.
#[test]
fn meta_lists_the_body_route() {
    let v = parse(&versions().unwrap());
    assert_eq!(v["routes"]["body"], routes::BODY);
    assert_eq!(v["routes"]["body"], "/v1/elections/{id}/bodies/{body_hash}");
    assert_eq!(
        v["caps"]["maxBatchBytes"],
        wardens_protocol::wire::MAX_BATCH_BYTES
    );
}

/// A full check's report: `bodiesBoundByFreeze` and the counted-only note on a passing run,
/// `incomplete` `body_missing` for a counted body the hub does not serve, `refuted`
/// `substituted` for another body listed than the frozen one, and a protocol 12 freeze's
/// bodies reported not bound.
#[tokio::test]
async fn a_report_says_how_the_bodies_were_bound() {
    use std::collections::HashMap;
    use wardens_ballot::testing::DigestBoundProof;
    use wardens_sdk::Transcript;
    use wardens_sdk_wasm::{
        BODIES_NOT_BOUND, Checkers, PROOFS_COUNTED_ONLY, ReportCode, Verdict,
        verify_election_bytes_with,
    };
    let e = election();
    let id = hex(&e.params.election_id);
    let list: String = (0..5)
        .map(|i| format!("{} w{i}\n", hex(warden_sk(i).public_key().as_bytes())))
        .collect();
    let run = |routes: HashMap<String, (u16, Vec<u8>)>| {
        let (id, list) = (id.clone(), list.clone());
        async move {
            let t = Transcript {
                responses: (routes.into_iter())
                    .map(|(k, v)| (k.trim_start_matches("GET ").to_string(), v))
                    .collect(),
                ..Transcript::new()
            };
            let v = DigestBoundProof::new();
            let checkers = Checkers {
                complaints: &e.complaints,
                validator: &v,
            };
            let bytes = t.encode().unwrap();
            verify_election_bytes_with(&bytes, &id, &list, "user", (true, None, None), checkers)
                .await
        }
    };
    let r = run(common::hub_routes(e)).await;
    assert_eq!(r.verdict, Verdict::Verified, "{:?}", r.error);
    assert_eq!(r.bodies_bound_by_freeze, Some(true));
    assert_eq!(r.warnings, vec![PROOFS_COUNTED_ONLY.to_string()]);
    let json = parse(&r.to_json());
    assert_eq!(json["bodiesBoundByFreeze"], true);

    let body = |lp: &wardens_protocol::tally::LoggedPackage| {
        let env = &e.data.batches[lp.batch_no as usize][lp.position as usize];
        let h = common::body_of(env).0;
        format!("GET {}", routes::body(&e.params.election_id, &h))
    };
    let mut missing = common::hub_routes(e);
    missing.remove(&body(&e.counted[1]));
    let r = run(missing).await;
    assert_eq!(r.verdict, Verdict::Incomplete);
    assert_eq!(r.error_code, Some(ReportCode::BodyMissing));
    assert_eq!(parse(&r.to_json())["errorCode"], "body_missing");
    assert_eq!(r.bodies_bound_by_freeze, None);

    // The leaf the counted route proves is not the listed body, whose proof verifies.
    let mut substituted = common::hub_routes(e);
    let lp = &e.counted[0];
    let key = format!("GET {}", routes::counted(&e.params.election_id, &lp.digest));
    let mut c: wardens_protocol::wire::CountedProofResponse =
        wardens_protocol::wire::decode(&substituted[&key].1).unwrap();
    let mut pairs: Vec<_> = (e.counted.iter())
        .map(|x| {
            let env = &e.data.batches[x.batch_no as usize][x.position as usize];
            (x.digest, common::body_of(env).0)
        })
        .collect();
    pairs.iter_mut().find(|(d, _)| *d == lp.digest).unwrap().1 = [0x0F; 32];
    let tree = wardens_protocol::proofs::ProofsTree::new(pairs);
    c.body = Some(wardens_protocol::wire::CountedBody {
        body_hash: [0x0F; 32],
        proofs_path: tree.path(&lp.digest).unwrap(),
    });
    substituted.insert(key, (200, encode(&c).unwrap()));
    // The certificate binds that other tree: its acks are re-signed over its root.
    let mut ev = e.evidence.clone();
    let cert = ev.certificate.as_mut().unwrap();
    cert.freeze.proofs_root = Some(tree.root());
    cert.acks = (1..=e.params.nu)
        .map(|i| {
            wardens_protocol::freeze::FreezeAck::create(
                cert.freeze.clone(),
                i,
                &e.wardens[usize::from(i - 1)],
                &mut common::rng(40 + u64::from(i)),
            )
            .unwrap()
        })
        .collect();
    ev.request.as_mut().unwrap().proofs_root = tree.root();
    let mut served = common::election_routes(&e.data, Some(&ev));
    for (k, v) in substituted {
        served.entry(k).or_insert(v);
    }
    let counted_prefix = format!("GET {}/counted/", routes::election(&e.params.election_id));
    for (k, v) in common::hub_routes(e) {
        if k.starts_with(&counted_prefix)
            && k != format!("GET {}", routes::counted(&e.params.election_id, &lp.digest))
        {
            served.insert(k, v);
        }
    }
    let r = run(served).await;
    assert_eq!(r.verdict, Verdict::Refuted, "{:?}", r.error);
    assert_eq!(r.error_code, Some(ReportCode::Substituted));
    assert_eq!(parse(&r.to_json())["errorCode"], "substituted");

    let legacy = common::legacy_evidence(&e.evidence, &e.wardens);
    let mut served = common::election_routes(&e.data, Some(&legacy));
    let policy = format!("GET {}", routes::policy(&e.params.election_id));
    served.insert(policy.clone(), common::hub_routes(e)[&policy].clone());
    let r = run(served).await;
    assert_eq!(r.verdict, Verdict::Verified, "{:?}", r.error);
    assert_eq!(r.bodies_bound_by_freeze, Some(false));
    assert!(r.warnings.contains(&BODIES_NOT_BOUND.to_string()));
}
