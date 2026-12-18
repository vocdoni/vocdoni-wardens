//! The conformance vectors (SDK spec §11): every deterministic input and output of the export
//! functions the TypeScript SDK must reproduce byte for byte. Each randomized step draws from its
//! own ChaCha20 stream keyed by the vector seed and the step's label, and each stream is used by
//! one flow call, so no stream spans two operations. Proof randomness never enters a vector.
use std::collections::BTreeMap;
use std::fmt::Display;

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use wardens_crypto::{KemSeed, UserSigningKey, WardenSigningKey};
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, LogEntryInfo, batch_digest, log_head_next,
};
use wardens_protocol::ceremony::{ElectionKeySet, WardenElectionKey};
use wardens_protocol::credential::CspPublicKey;
use wardens_protocol::crypto::signing_message;
use wardens_protocol::package::{BallotEnvelope, full_pkg_digest, pkg_digest, public_form};
use wardens_protocol::params::{ElectionParams, voter_id, warden_id};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tags::sig as st;
use wardens_protocol::tally::{Consistency, ElectionResult};
use wardens_protocol::wire::{
    AdmissionError, ApiError, BatchDigestsResponse, CloseResponse, CreateElectionResponse,
    ElectionInfo, ErrorCode, ExtendResponse, PackageStatus, QueueBlock, ResultResponse,
    SubmitOutcome, SubmitResponse, WardenInfo, WardensResponse, decode, encode,
};
use wardens_sdk::flow::{self, Signing};
use wardens_sdk_wasm::{
    TrustedSet, ballot_prepare_with, batch_certified, cast_at, close_request, close_response,
    close_signing, credential_assemble, credential_signing, decode_api_error,
    decode_election_state, decode_package_status, decode_result, decode_submit_response,
    decode_wardens, election_create_request, election_create_response, election_create_signing,
    election_draft, extend_request, extend_response, extend_signing, keyset_open, receipt_check,
    submit_request, trusted_parse, versions,
};

const SEED: &str = "wardens-sdk-vectors-v1";
const NOW: u64 = 1_800_000_000;
const MAX_WEIGHT: u64 = 4;

type Res<T> = Result<T, String>;

fn d<E: Display>(e: E) -> String {
    e.to_string()
}

fn hex(b: impl AsRef<[u8]>) -> String {
    hex::encode(b)
}

fn parse(s: &str) -> Res<Value> {
    serde_json::from_str(s).map_err(d)
}

/// The stream of one step: keyed by the seed and the step's label alone.
fn stream(label: &str) -> ChaCha20Rng {
    let mut h = Sha256::new();
    h.update(SEED.as_bytes());
    h.update([0]);
    h.update(label.as_bytes());
    ChaCha20Rng::from_seed(h.finalize().into())
}

fn user_key(tag: u8) -> UserSigningKey {
    UserSigningKey::from_seed(&[tag; 32])
}

#[derive(Clone, Copy)]
struct Shape {
    name: &'static str,
    verified: bool,
    csp: bool,
}

const SHAPES: [Shape; 4] = [
    Shape {
        name: "stock-census",
        verified: false,
        csp: false,
    },
    Shape {
        name: "stock-csp",
        verified: false,
        csp: true,
    },
    Shape {
        name: "verified-census",
        verified: true,
        csp: false,
    },
    Shape {
        name: "verified-csp",
        verified: true,
        csp: true,
    },
];

struct Ctx {
    wardens: Vec<WardenSigningKey>,
    trusted: TrustedSet,
    organizer: UserSigningKey,
    csp: UserSigningKey,
}

impl Ctx {
    fn new() -> Res<Ctx> {
        let wardens: Vec<WardenSigningKey> = (0..5)
            .map(|i| WardenSigningKey::generate(&mut stream(&format!("warden-key-{i}"))))
            .collect();
        let list: String = (wardens.iter().enumerate())
            .map(|(i, w)| format!("{} w{i}\n", hex(w.public_key().as_bytes())))
            .collect();
        Ok(Ctx {
            wardens,
            trusted: trusted_parse(&list).map_err(d)?,
            organizer: user_key(9),
            csp: user_key(8),
        })
    }

    fn list(&self) -> String {
        (self.wardens.iter().enumerate())
            .map(|(i, w)| format!("{} w{i}\n", hex(w.public_key().as_bytes())))
            .collect()
    }
}

fn weight(s: Shape, i: usize) -> u64 {
    if s.verified { 1 + i as u64 } else { 1 }
}

/// The `ElectionConfigJson` of a shape: voters 0..4 in reverse order, half by id, half by key.
fn config(c: &Ctx, s: Shape) -> Value {
    let voters: Vec<Value> = (0..4usize)
        .rev()
        .map(|i| {
            let pk = user_key(0x10 + i as u8).public_key();
            let w = weight(s, i).to_string();
            if i % 2 == 0 {
                json!({ "voterId": hex(voter_id(pk.as_bytes())), "weight": w })
            } else {
                json!({ "publicKey": hex(pk.as_bytes()), "weight": w })
            }
        })
        .collect();
    let csp_pk = CspPublicKey::from_user_key(&c.csp.public_key());
    json!({
        "nu": 3, "theta": 2, "quorumQ": 2,
        "start": NOW.to_string(), "end": (NOW + 600).to_string(),
        "eligibility": if s.csp {
            json!({ "type": "csp", "cspPublicKey": hex(csp_pk.as_bytes()), "maxVoters": 8 })
        } else {
            json!({ "type": "census", "voters": voters })
        },
        "ballot": if s.verified {
            json!({ "type": "verified", "mode": {
                "numFields": 3, "minValue": "0", "maxValue": "5", "uniqueValues": false,
                "costExponent": 1, "maxValueSum": "15", "minValueSum": "0",
                "costFromWeight": false, "weighted": true
            }, "maxWeight": MAX_WEIGHT.to_string() })
        } else {
            json!({ "type": "stock", "numFields": 2, "maxValue": "10" })
        },
        "committee": (0..3).map(|i| hex(warden_id(&c.wardens[i].public_key()))).collect::<Vec<_>>(),
    })
}

fn signed(label: &str, s: &Signing, sk: &UserSigningKey) -> Res<Vec<u8>> {
    s.sign(sk, &mut stream(label)).map_err(d)
}

/// A custody certificate of committee positions `signers` over one public package, as batch 0.
fn certify(
    c: &Ctx,
    label: &str,
    params: &ElectionParams,
    genesis: [u8; 32],
    package: &[u8],
    signers: &[u8],
) -> Res<LogEntryInfo> {
    let id = params.election_id;
    let d_b = batch_digest(&id, &[pkg_digest(package)]);
    let acks = (signers.iter())
        .map(|&i| {
            let sk = &c.wardens[usize::from(i) - 1];
            CustodyAck::create(
                id,
                0,
                genesis,
                d_b,
                1,
                i,
                sk,
                &mut stream(&format!("{label}-ack-{i}")),
            )
            .map_err(d)
        })
        .collect::<Res<Vec<_>>>()?;
    Ok(LogEntryInfo {
        batch_no: 0,
        prev_head: genesis,
        d_b,
        k: 1,
        cert: CustodyCertificate {
            election_id: id,
            batch_no: 0,
            prev_head: genesis,
            d_b,
            k: 1,
            acks,
        },
        log_head: log_head_next(&genesis, 0, &d_b),
    })
}

fn election(c: &Ctx, s: Shape) -> Res<Value> {
    let n = s.name;
    let pk = c.organizer.public_key().as_bytes().to_vec();
    let cfg = config(c, s);
    let draft = election_draft(&cfg.to_string(), &pk, None, NOW).map_err(d)?;
    let params = flow::prepare(
        draft.spec.clone(),
        draft.wardens.as_ref(),
        draft.eligibility.clone(),
        &pk,
        c.trusted.trusted(),
        NOW,
        &mut stream(&format!("prepare-{n}")),
    )
    .map_err(d)?;
    let out = draft
        .finish(params.clone(), &pk, &c.trusted, NOW)
        .map_err(d)?;
    let (id, id_hex) = (params.election_id, hex(params.election_id));
    let params_bytes = out.params();
    let census = out.census().map_err(d)?;

    // The key ceremony and the organizer's signature: the election as the hub serves it Ready.
    let create = flow::create_signing(&params);
    let create_sig = signed(&format!("create-sign-{n}"), &create, &c.organizer)?;
    let keys = (0..3u8)
        .map(|i| {
            let seed = KemSeed::generate(&mut stream(&format!("kem-seed-{n}-{i}")));
            let sk = &c.wardens[usize::from(i)];
            let mut r = stream(&format!("election-key-{n}-{i}"));
            WardenElectionKey::create(&params, i + 1, &seed, sk, &mut r).map_err(d)
        })
        .collect::<Res<Vec<_>>>()?;
    let info = ElectionInfo {
        params: params.clone(),
        organizer_sig: create_sig.clone(),
        state: ElectionState::Ready,
        key_set: Some(ElectionKeySet {
            params: params.clone(),
            keys,
        }),
        batch_count: 0,
        log_head: None,
        close_sig: None,
    };
    let info_bytes = encode(&info).map_err(d)?;
    let created = encode(&CreateElectionResponse {
        election_id: id,
        state: ElectionState::KeyCeremony,
    })
    .map_err(d)?;

    let issued_at = NOW + 700;
    let close = flow::close_signing(&id, issued_at);
    let close_sig = signed(&format!("close-sign-{n}"), &close, &c.organizer)?;
    let closed = encode(&CloseResponse {
        state: ElectionState::Closing,
    })
    .map_err(d)?;
    let deadline = NOW + 4_000;
    let extend = flow::extend_signing(&id, deadline);
    let extend_sig = signed(&format!("extend-sign-{n}"), &extend, &c.organizer)?;
    let extended = encode(&ExtendResponse {
        tally_deadline: deadline,
    })
    .map_err(d)?;

    let mut v = json!({
        "shape": n, "verified": s.verified, "csp": s.csp, "now": NOW,
        "config": cfg,
        "electionId": id_hex,
        "paramsHex": hex(&params_bytes),
        "censusHex": hex(&census),
        "policyHex": out.policy().map(hex),
        "prepared": parse(&out.describe().map_err(d)?)?,
        "infoHex": hex(&info_bytes),
        "createdHex": hex(&created),
        "created": parse(&election_create_response(&created, &params_bytes).map_err(d)?)?,
        "createSigning": parse(&election_create_signing(&params_bytes).map_err(d)?)?,
        "createSignatureHex": hex(&create_sig),
        "createRequestHex": hex(election_create_request(&params_bytes, &census, &create_sig, &c.trusted, NOW).map_err(d)?),
        "issuedAt": issued_at,
        "closeSigning": parse(&close_signing(&id_hex, issued_at).map_err(d)?)?,
        "closeSignatureHex": hex(&close_sig),
        "closeRequestHex": hex(close_request(&id_hex, issued_at, &close_sig, &pk).map_err(d)?),
        "closedHex": hex(&closed),
        "closed": parse(&close_response(&closed).map_err(d)?)?,
        "tallyDeadline": deadline,
        "extendSigning": parse(&extend_signing(&id_hex, deadline).map_err(d)?)?,
        "extendSignatureHex": hex(&extend_sig),
        "extendRequestHex": hex(extend_request(&id_hex, deadline, &extend_sig, &pk).map_err(d)?),
        "extendedHex": hex(&extended),
        "extended": parse(&extend_response(&extended).map_err(d)?)?,
        "electionState": parse(&decode_election_state(&info_bytes).map_err(d)?)?,
    });
    // Both sets of requests are what the signer receives as the signing message.
    v["createMessageHex"] = json!(hex(signing_message(create.tag, &create.body)));

    // CSP credentials: one per voter, signed by the CSP key.
    if s.csp {
        let creds = (0..4usize)
            .map(|i| {
                let pk = user_key(0x10 + i as u8).public_key();
                let vid = hex(voter_id(pk.as_bytes()));
                let w = weight(s, i);
                let sg = flow::credential_signing(&id, &voter_id(pk.as_bytes()), w);
                let sig = signed(&format!("credential-{n}-{i}"), &sg, &c.csp)?;
                let csp_pk = c.csp.public_key();
                let cred =
                    credential_assemble(&id_hex, &vid, w, &sig, csp_pk.as_bytes()).map_err(d)?;
                Ok(json!({
                    "voter": i, "voterId": vid, "weight": w.to_string(),
                    "signing": parse(&credential_signing(&id_hex, &vid, w).map_err(d)?)?,
                    "signatureHex": hex(&sig), "credentialHex": hex(&cred),
                }))
            })
            .collect::<Res<Vec<_>>>()?;
        v["credentials"] = json!(creds);
    }

    // One stock ballot of voter 1 under two streams (build, then sign), its request body and a
    // certified answer. A verified ballot's proof is random, so none is recorded.
    if !s.verified {
        let ks =
            keyset_open(&info_bytes, &id_hex, &c.trusted, true, false, None, None).map_err(d)?;
        let vsk = user_key(0x11);
        let vpk = vsk.public_key().as_bytes().to_vec();
        let at = cast_at(&ks, NOW + 7, None).map_err(d)?;
        let cred = v["credentials"][1]["credentialHex"]
            .as_str()
            .map(|h| hex::decode(h).map_err(d))
            .transpose()?;
        let votes = vec![3u64, 4];
        let pending = ballot_prepare_with(
            &ks,
            None,
            &vpk,
            votes.clone(),
            1,
            at,
            cred.as_deref(),
            &mut stream(&format!("ballot-build-{n}")),
        )
        .map_err(d)?;
        let signing = parse(&pending.signing().map_err(d)?)?;
        let body = hex::decode(signing["body"].as_str().unwrap_or_default()).map_err(d)?;
        let sig = vsk
            .sign(st::BALLOT, &body, &mut stream(&format!("ballot-sign-{n}")))
            .map_err(d)?;
        let env = pending.finish(&sig).map_err(d)?;
        let parsed: BallotEnvelope = decode(&env).map_err(d)?;
        let public = public_form(&params, &parsed.package).map_err(d)?;
        let digest = full_pkg_digest(&params, &parsed.package).map_err(d)?;
        let entry = certify(
            c,
            &format!("certify-{n}"),
            &params,
            ks.key_set().genesis,
            &public,
            &[1, 2],
        )?;
        let queued = encode(&SubmitResponse {
            outcomes: vec![SubmitOutcome::Queued { seq: 0 }],
        })
        .map_err(d)?;
        let status = encode(&PackageStatus::Logged {
            batch_no: 0,
            position: 0,
        })
        .map_err(d)?;
        let digests = encode(&BatchDigestsResponse {
            entry: entry.clone(),
            digests: vec![digest],
        })
        .map_err(d)?;
        v["ballot"] = json!({
            "voter": 1, "votes": votes.iter().map(u64::to_string).collect::<Vec<_>>(),
            "castAt": at.to_string(), "weight": "1",
            "signing": signing, "signatureHex": hex(&sig), "envelopeHex": hex(&env),
            "pkgDigestHex": hex(digest), "publicPackageHex": hex(&public),
            "requestHex": hex(submit_request(&id_hex, &env).map_err(d)?),
            "queuedHex": hex(&queued),
            "submitted": parse(&decode_submit_response(&queued).map_err(d)?)?,
            "statusHex": hex(&status),
            "digestsHex": hex(&digests),
            "certified": parse(
                &batch_certified(&ks, &digests, &hex(digest), &c.trusted).map_err(d)?
            )?,
        });
    }
    Ok(v)
}

fn shared(c: &Ctx) -> Res<Value> {
    let sig_body = b"conformance body".to_vec();
    let sig = c
        .organizer
        .sign(st::CREATE, &sig_body, &mut stream("signature-vector"))
        .map_err(d)?;
    let api_errors: Vec<Value> = [
        ErrorCode::BadRequest,
        ErrorCode::NotFound,
        ErrorCode::Busy,
        ErrorCode::InvalidState,
        ErrorCode::BatchRejected,
    ]
    .into_iter()
    .map(|code| {
        let e = ApiError {
            code,
            detail: "detail text".into(),
            batch_errors: Vec::new(),
        };
        let bytes = encode(&e).map_err(d)?;
        Ok(json!({ "hex": hex(&bytes), "decoded": parse(&decode_api_error(&bytes).map_err(d)?)? }))
    })
    .collect::<Res<_>>()?;
    let statuses: Vec<Value> = [
        PackageStatus::Unknown,
        PackageStatus::Logged { batch_no: 2, position: 5 },
        PackageStatus::Quarantined { nacked_by: vec![1, 3] },
        PackageStatus::Rejected { index: 2, proof: vec![7; 16] },
        PackageStatus::Queued {
            seq: 9,
            ahead: 3,
            since_ms: 1_700_000_000_000,
            retry_after_ms: 2000,
            blocked: Some(QueueBlock::Committee),
        },
        PackageStatus::Refused { error: AdmissionError::VoterQueueFull, at_ms: 1_700_000_000_500 },
    ]
    .iter()
    .map(|s| {
        let bytes = encode(s).map_err(d)?;
        Ok(json!({ "hex": hex(&bytes), "decoded": parse(&decode_package_status(&bytes).map_err(d)?)? }))
    })
    .collect::<Res<_>>()?;
    let result = encode(&ResultResponse {
        state: ElectionState::Finished,
        result: Some(ElectionResult {
            election_id: [4; 32],
            tally: vec![3, 1 << 40],
            consistency: Consistency::Consistent,
        }),
        partials: Vec::new(),
        abstains: Vec::new(),
    })
    .map_err(d)?;
    let failed = encode(&ResultResponse {
        state: ElectionState::Failed(FailReason::TallyTimeout),
        result: None,
        partials: Vec::new(),
        abstains: Vec::new(),
    })
    .map_err(d)?;
    let wardens = encode(&WardensResponse {
        wardens: (0..2)
            .map(|i| WardenInfo {
                warden_id: warden_id(&c.wardens[i].public_key()),
                slh_pk: c.wardens[i].public_key().as_bytes().to_vec(),
                display_name: format!("w{i}"),
                connected: i == 0,
            })
            .collect(),
    })
    .map_err(d)?;
    let receipt =
        json!({ "electionId": "00".repeat(32), "pkgDigest": "11".repeat(32), "paramsHex": "zz" });
    Ok(json!({
        "seed": SEED,
        "versions": parse(&versions().map_err(d)?)?,
        "trustedList": c.list(),
        "organizerSeedHex": hex([9u8; 32]),
        "organizerPkHex": hex(c.organizer.public_key().as_bytes()),
        "cspSeedHex": hex([8u8; 32]),
        "cspPkHex": hex(c.csp.public_key().as_bytes()),
        "voters": (0..4usize).map(|i| {
            let pk = user_key(0x10 + i as u8).public_key();
            json!({ "seedHex": hex([0x10 + i as u8; 32]), "pkHex": hex(pk.as_bytes()), "voterId": hex(voter_id(pk.as_bytes())) })
        }).collect::<Vec<_>>(),
        "signature": {
            "tag": st::CREATE, "bodyHex": hex(&sig_body), "signatureHex": hex(&sig),
            "messageHex": hex(signing_message(st::CREATE, &sig_body)),
        },
        "apiErrors": api_errors,
        "packageStatuses": statuses,
        "result": { "hex": hex(&result), "decoded": parse(&decode_result(&result).map_err(d)?)? },
        "resultFailed": { "hex": hex(&failed), "decoded": parse(&decode_result(&failed).map_err(d)?)? },
        "wardens": { "hex": hex(&wardens), "decoded": parse(&decode_wardens(&wardens).map_err(d)?)? },
        "receiptRejected": { "json": receipt.to_string(), "kind": receipt_check(&receipt.to_string()).err().map(|e| e.reason) },
    }))
}

/// Every vector file by name, as pretty JSON with a trailing newline.
pub fn generate() -> Res<BTreeMap<String, String>> {
    let c = Ctx::new()?;
    let pretty =
        |v: &Value| Ok::<_, String>(format!("{}\n", serde_json::to_string_pretty(v).map_err(d)?));
    let mut files = BTreeMap::new();
    files.insert("common.json".to_string(), pretty(&shared(&c)?)?);
    for s in SHAPES {
        files.insert(format!("{}.json", s.name), pretty(&election(&c, s)?)?);
    }
    Ok(files)
}
