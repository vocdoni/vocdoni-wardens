//! The organizer exports natively: drafts equal `flow::prepare` under one seeded ChaCha20 stream,
//! request bodies equal the native `Organizer`'s byte for byte, and a saved draft with any field
//! changed is refused.
#[path = "../../wardens-sdk/tests/common/mod.rs"]
mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Handler, rng, serve, trusted_all, voter_sk, warden_sk};
use serde_json::{Value, json};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::wardens_shape;
use wardens_ballot::params::{StarkElectionParams, ballot_rules};
use wardens_protocol::WardenId;
use wardens_protocol::credential::CspPublicKey;
use wardens_protocol::crypto::{UserSigningKey, signing_message};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, FLAG_VERIFIED, close_body, extend_body, voter_id,
    warden_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tags::sig as st;
use wardens_protocol::wire::{
    CloseElection, CloseResponse, CreateElection, CreateElectionResponse, ElectionInfo,
    ExtendResponse, ExtendTallyDeadline, WardenInfo, WardensResponse, decode, encode, routes,
};
use wardens_sdk::flow::{self, ElectionSpec};
use wardens_sdk::{HubClient, Organizer};
use wardens_sdk_wasm::{
    Error, Kind, PreparedOut, TrustedSet, close_request, close_response, close_signing,
    election_create_request, election_create_response, election_create_signing, election_draft,
    election_open_params, election_prepare, extend_request, extend_response, extend_signing,
    key_from_seed, prepared_check, sign_request_check, trusted_parse,
};

const NOW: u64 = 1_800_000_000;
const MAX_WEIGHT: u64 = 4;
const ORGANIZER_SEED: [u8; 32] = [9; 32];

fn hex(b: impl AsRef<[u8]>) -> String {
    hex::encode(b)
}

fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn assert_err(r: Result<impl std::fmt::Debug, Error>, kind: Kind, reason: &str) -> Error {
    let e = r.unwrap_err();
    assert_eq!((e.kind, e.reason.as_str()), (kind, reason), "{e}");
    e
}

fn list(ix: impl Iterator<Item = usize>) -> String {
    ix.map(|i| format!("{} w{i}\n", hex(warden_sk(i).public_key().as_bytes())))
        .collect()
}

fn trusted() -> TrustedSet {
    trusted_parse(&list(0..5)).unwrap()
}

fn organizer() -> UserSigningKey {
    UserSigningKey::from_seed(&ORGANIZER_SEED)
}

fn organizer_pk() -> Vec<u8> {
    organizer().public_key().as_bytes().to_vec()
}

fn committee() -> Vec<WardenId> {
    (0..3)
        .map(|i| warden_id(&warden_sk(i).public_key()))
        .collect()
}

fn csp_pk() -> CspPublicKey {
    CspPublicKey::from_user_key(&UserSigningKey::from_seed(&[8; 32]).public_key())
}

fn mode() -> BallotMode {
    BallotMode {
        num_fields: 3,
        min_value: 0,
        max_value: 5,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 15,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    }
}

fn mode_json() -> Value {
    json!({
        "numFields": 3, "minValue": "0", "maxValue": "5", "uniqueValues": false,
        "costExponent": 1, "maxValueSum": "15", "minValueSum": "0",
        "costFromWeight": false, "weighted": true
    })
}

#[derive(Clone, Copy, Debug)]
enum Shape {
    Census,
    Csp,
}

const SHAPES: [Shape; 2] = [Shape::Census, Shape::Csp];

impl Shape {
    fn csp(self) -> bool {
        matches!(self, Shape::Csp)
    }

    fn weight(self, i: usize) -> u64 {
        1 + i as u64
    }

    /// Voters 0..4 in reverse order, half by voter id and half by public key.
    fn config(self, start: u64, with_committee: bool) -> Value {
        let voters: Vec<Value> = (0..4)
            .rev()
            .map(|i| {
                let pk = voter_sk(i).public_key();
                let w = self.weight(i).to_string();
                if i % 2 == 0 {
                    json!({ "voterId": hex(voter_id(pk.as_bytes())), "weight": w })
                } else {
                    json!({ "publicKey": hex(pk.as_bytes()), "weight": w })
                }
            })
            .collect();
        let mut c = json!({
            "nu": 3, "theta": 2, "quorumQ": 2,
            "start": start.to_string(), "end": (start + 600).to_string(),
            "eligibility": if self.csp() {
                json!({ "type": "csp", "cspPublicKey": hex(csp_pk().as_bytes()), "maxVoters": 8 })
            } else {
                json!({ "type": "census", "voters": voters })
            },
            "ballot": { "mode": mode_json(), "maxWeight": MAX_WEIGHT.to_string() },
        });
        if with_committee {
            c["committee"] = json!(committee().iter().map(hex).collect::<Vec<_>>());
        }
        c
    }

    /// What `Organizer::create_election` / `create_csp_election` compute, with `flow::prepare`
    /// drawing from `seed`.
    fn native(self, seed: u64) -> (ElectionParams, Vec<CensusEntry>, StarkElectionParams) {
        let entries = (0..4)
            .map(|i| CensusEntry {
                voter_id: voter_id(voter_sk(i).public_key().as_bytes()),
                weight: self.weight(i),
            })
            .collect();
        let (census, eligibility) = if self.csp() {
            (
                Vec::new(),
                Eligibility::Csp {
                    csp_pk: csp_pk(),
                    max_voters: 8,
                },
            )
        } else {
            let c = flow::sorted_census(entries).unwrap();
            let e = flow::census_eligibility(&c).unwrap();
            (c, e)
        };
        let cap = if self.csp() { 8 } else { 4 };
        let spec = ElectionSpec {
            nu: 3,
            theta: 2,
            quorum_q: 2,
            mode: mode(),
            max_weight: MAX_WEIGHT,
            start: NOW,
            end: NOW + 600,
            allow_theta_one: false,
            committee: Some(committee()),
            organizer_nonce: None,
        };
        let policy = flow::prepare(
            spec,
            None,
            eligibility,
            &organizer_pk(),
            &trusted_all(),
            NOW,
            &mut rng(seed),
        )
        .unwrap();
        // The shape and rules are the mode's at the voter cap, and the flag is always set.
        let (n, m) = wardens_shape(&mode(), MAX_WEIGHT, cap).unwrap();
        let p = &policy.wardens;
        assert_eq!((p.num_fields, p.max_value), (n, m));
        assert_eq!(
            p.ballot_rules,
            ballot_rules(&mode(), MAX_WEIGHT, cap).unwrap()
        );
        assert_eq!(p.flags & FLAG_VERIFIED, FLAG_VERIFIED);
        (policy.wardens.clone(), census, policy)
    }

    /// The export's path with `flow::prepare` drawing from `seed` instead of the OS.
    fn prepared(self, seed: u64) -> PreparedOut {
        let pk = organizer_pk();
        let d = election_draft(&self.config(NOW, true).to_string(), &pk, None, NOW).unwrap();
        let t = trusted();
        let policy = flow::prepare(
            d.spec.clone(),
            d.wardens.as_ref(),
            d.eligibility.clone(),
            &pk,
            t.trusted(),
            NOW,
            &mut rng(seed),
        )
        .unwrap();
        d.finish(policy, &pk, &t, NOW).unwrap()
    }
}

fn check(out: &PreparedOut, expected: Option<String>) -> Result<PreparedOut, Error> {
    prepared_check(
        &out.params(),
        &out.census().unwrap(),
        &out.policy(),
        &organizer_pk(),
        &trusted(),
        NOW,
        expected,
    )
}

#[test]
fn a_draft_is_flow_prepare_under_the_same_stream() {
    for (seed, shape) in (1..).zip(SHAPES) {
        let out = shape.prepared(seed);
        let (params, census, policy) = shape.native(seed);
        assert_eq!(out.params(), params.canonical(), "{shape:?}");
        assert_eq!(out.census().unwrap(), encode(&census).unwrap(), "{shape:?}");
        assert_eq!(out.policy(), policy.encode(), "{shape:?}");
        // A CSP draft carries the encoded empty census.
        assert_eq!(shape.csp(), out.census().unwrap() == [0]);

        let d = parse(&out.describe().unwrap());
        assert_eq!(d["electionId"], hex(params.election_id));
        assert_eq!(d["paramsHex"], hex(params.canonical()));
        assert_eq!(d["params"]["end"], (NOW + 600).to_string());
        assert_eq!(d["params"]["committee"][2], hex(committee()[2]));
        assert_eq!(d["params"]["flags"], FLAG_VERIFIED);
        assert_eq!(d["policy"]["rulesDigest"], hex(params.ballot_rules));
        assert_eq!(d["policy"]["policyDigest"], hex(policy.digest()));
        use sha2::{Digest as _, Sha256};
        assert_eq!(d["policy"]["sha256"], hex(Sha256::digest(policy.encode())));
        // The draft passes its own snapshot check.
        let again = check(&out, Some(out.describe().unwrap())).unwrap();
        assert_eq!(again.params(), out.params());

        // The OS-drawn export differs in the nonce and id only.
        let os = election_prepare(
            &shape.config(NOW, true).to_string(),
            &organizer_pk(),
            None,
            &trusted(),
            NOW,
        )
        .unwrap();
        let (mut a, b) = (os.election_params().clone(), out.election_params());
        assert_ne!(a.election_id, b.election_id);
        a.election_id = b.election_id;
        a.organizer_nonce = b.organizer_nonce;
        assert_eq!(&a, b);
        assert_eq!(os.census().unwrap(), out.census().unwrap());
        check(&os, Some(os.describe().unwrap())).unwrap();
    }
}

fn wardens_response() -> WardensResponse {
    let info = |id: WardenId, connected| WardenInfo {
        warden_id: id,
        slh_pk: vec![0; 32],
        display_name: String::new(),
        connected,
    };
    let mut wardens: Vec<WardenInfo> = (0..5)
        .map(|i| info(warden_id(&warden_sk(i).public_key()), i != 1))
        .collect();
    // Connected but untrusted: never in the default committee.
    wardens.push(info([0; 32], true));
    WardensResponse { wardens }
}

/// `(method, path, body)` of every request, and the hub's answers.
type Seen = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

async fn fake_hub() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let log = seen.clone();
    let handler: Handler = Arc::new(move |m, p, body| {
        log.lock()
            .unwrap()
            .push((m.to_string(), p.to_string(), body.to_vec()));
        let ok = |b: Vec<u8>| (200, b);
        if m == "GET" && p == routes::WARDENS {
            return ok(encode(&wardens_response()).unwrap());
        }
        if m == "POST" && p == routes::ELECTIONS {
            let req: CreateElection = decode(body).unwrap();
            return ok(encode(&CreateElectionResponse {
                election_id: req.params.election_id,
                state: ElectionState::KeyCeremony,
            })
            .unwrap());
        }
        if m == "POST" && p.ends_with("/close") {
            return ok(encode(&CloseResponse {
                state: ElectionState::Closing,
            })
            .unwrap());
        }
        if m == "POST" && p.ends_with("/extend") {
            let req: ExtendTallyDeadline = decode(body).unwrap();
            return ok(encode(&ExtendResponse {
                tally_deadline: req.tally_deadline,
            })
            .unwrap());
        }
        (404, b"not found".to_vec())
    });
    (serve(handler).await, seen)
}

fn last(seen: &Seen) -> (String, Vec<u8>) {
    let (_, p, b) = seen.lock().unwrap().last().cloned().unwrap();
    (p, b)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn requests_are_the_native_organizers_bytes() {
    let (url, seen) = fake_hub().await;
    let org = Organizer::new(
        organizer(),
        HubClient::new(&url, Duration::from_secs(10)).unwrap(),
    );
    let pk = organizer_pk();
    let t = trusted();
    for (seed, shape) in (10..).zip(SHAPES) {
        let out = shape.prepared(seed);
        let p = out.election_params();
        let id = hex(p.election_id);
        org.submit(out.stark_policy(), out.census_entries().to_vec())
            .await
            .unwrap();
        let (path, body) = last(&seen);
        assert_eq!(path, routes::ELECTIONS);
        let req: CreateElection = decode(&body).unwrap();
        assert_eq!(req.policy, out.policy());
        let mine = election_create_request(
            &out.params(),
            &out.census().unwrap(),
            &out.policy(),
            &req.organizer_sig,
            &t,
            NOW,
        )
        .unwrap();
        assert_eq!(mine, body, "{shape:?}");
        let answer = encode(&CreateElectionResponse {
            election_id: p.election_id,
            state: ElectionState::KeyCeremony,
        })
        .unwrap();
        assert_eq!(
            parse(&election_create_response(&answer, &out.params()).unwrap()),
            json!({ "electionId": id, "state": "key_ceremony", "failure": null })
        );

        assert_eq!(
            org.close(&p.election_id).await.unwrap(),
            ElectionState::Closing
        );
        let (path, body) = last(&seen);
        assert_eq!(path, routes::close(&p.election_id));
        let req: CloseElection = decode(&body).unwrap();
        let mine = close_request(&id, req.close.issued_at, &req.close.sig, &pk).unwrap();
        assert_eq!(mine, body);
        let answer = encode(&CloseResponse {
            state: ElectionState::Closing,
        })
        .unwrap();
        assert_eq!(
            parse(&close_response(&answer).unwrap()),
            json!({ "state": "closing", "failure": null })
        );

        let deadline = NOW + 7_200;
        assert_eq!(
            org.extend_tally_deadline(&p.election_id, deadline)
                .await
                .unwrap(),
            deadline
        );
        let (path, body) = last(&seen);
        assert_eq!(path, routes::extend(&p.election_id));
        let req: ExtendTallyDeadline = decode(&body).unwrap();
        let mine = extend_request(&id, deadline, &req.organizer_sig, &pk).unwrap();
        assert_eq!(mine, body);
        let answer = encode(&ExtendResponse {
            tally_deadline: deadline,
        })
        .unwrap();
        assert_eq!(
            parse(&extend_response(&answer).unwrap()),
            json!({ "tallyDeadline": deadline.to_string() })
        );
    }

    // Without a committee both pick the hub's connected trusted wardens, ascending, first nu.
    let start = unix_now();
    let config = Shape::Census.config(start, false).to_string();
    let wardens = encode(&wardens_response()).unwrap();
    let out = election_prepare(&config, &pk, Some(wardens), &t, start).unwrap();
    let d = election_draft(&config, &pk, None, start).unwrap();
    let native = org
        .prepare(d.spec, d.eligibility, &trusted_all())
        .await
        .unwrap();
    let mut want: Vec<WardenId> = [0, 2, 3]
        .map(|i| warden_id(&warden_sk(i).public_key()))
        .to_vec();
    want.sort_unstable();
    assert_eq!(out.election_params().committee, want);
    assert_eq!(native.wardens.committee, want);
}

#[test]
fn requests_signed_from_one_stream_or_a_key_handle_are_the_flow_requests() {
    let pk = organizer_pk();
    let t = trusted();
    let sk = organizer();
    let mut handle = ORGANIZER_SEED;
    let key = key_from_seed(&mut handle, false).unwrap();
    for (seed, shape) in (20..).zip(SHAPES) {
        let out = shape.prepared(seed);
        let p = out.election_params();
        let id = hex(p.election_id);

        // Create: the signer request rebuilt by flow, then the body under a seeded signature.
        let s = parse(&election_create_signing(&out.params()).unwrap());
        let body = flow::create_signing(p).body;
        assert_eq!(s["purpose"], "create-election");
        assert_eq!(s["tag"], st::CREATE);
        assert_eq!(s["electionId"], id);
        assert_eq!(s["body"], hex(&body));
        assert_eq!(s["message"], hex(signing_message(st::CREATE, &body)));
        let sig = flow::create_signing(p).sign(&sk, &mut rng(seed)).unwrap();
        let policy = out.stark_policy();
        let entries = out.census_entries().to_vec();
        let want =
            encode(&flow::create_request(policy, entries.clone(), sig.clone()).unwrap()).unwrap();
        let census = out.census().unwrap();
        let policy_bytes = out.policy();
        assert_eq!(
            election_create_request(&out.params(), &census, &policy_bytes, &sig, &t, NOW).unwrap(),
            want
        );
        let request = |s: &Value| {
            json!({ "purpose": s["purpose"], "electionId": s["electionId"], "tag": s["tag"] })
                .to_string()
        };
        let unhex = |v: &Value| hex::decode(v.as_str().unwrap()).unwrap();
        sign_request_check(
            &request(&s),
            &unhex(&s["body"]),
            &unhex(&s["message"]),
            None,
            None,
        )
        .unwrap();
        let sig = key
            .sign_request(
                &request(&s),
                &unhex(&s["body"]),
                &unhex(&s["message"]),
                None,
                None,
            )
            .unwrap();
        let built =
            election_create_request(&out.params(), &census, &policy_bytes, &sig, &t, NOW).unwrap();
        assert_eq!(
            built,
            encode(&flow::create_request(policy, entries, sig).unwrap()).unwrap()
        );

        // Close and extend.
        let s = parse(&close_signing(&id, NOW + 60).unwrap());
        assert_eq!(s["purpose"], "close-election");
        assert_eq!(s["body"], hex(close_body(&p.election_id, NOW + 60)));
        let sig = flow::close_signing(&p.election_id, NOW + 60)
            .sign(&sk, &mut rng(seed))
            .unwrap();
        assert_eq!(
            close_request(&id, NOW + 60, &sig, &pk).unwrap(),
            encode(&flow::close_request(&p.election_id, NOW + 60, sig, &pk).unwrap()).unwrap()
        );
        let sig = key
            .sign_request(
                &request(&s),
                &unhex(&s["body"]),
                &unhex(&s["message"]),
                None,
                None,
            )
            .unwrap();
        close_request(&id, NOW + 60, &sig, &pk).unwrap();

        let s = parse(&extend_signing(&id, NOW + 9_000).unwrap());
        assert_eq!(s["purpose"], "extend-tally-deadline");
        assert_eq!(s["body"], hex(extend_body(&p.election_id, NOW + 9_000)));
        let sig = flow::extend_signing(&p.election_id, NOW + 9_000)
            .sign(&sk, &mut rng(seed))
            .unwrap();
        assert_eq!(
            extend_request(&id, NOW + 9_000, &sig, &pk).unwrap(),
            encode(&flow::extend_request(&p.election_id, NOW + 9_000, sig, &pk).unwrap()).unwrap()
        );
        let sig = key
            .sign_request(
                &request(&s),
                &unhex(&s["body"]),
                &unhex(&s["message"]),
                None,
                None,
            )
            .unwrap();
        extend_request(&id, NOW + 9_000, &sig, &pk).unwrap();
    }
}

#[test]
fn request_builders_refuse_what_the_hub_would() {
    let pk = organizer_pk();
    let t = trusted();
    let out = Shape::Census.prepared(30);
    let p = out.election_params();
    let id = hex(p.election_id);
    let census = out.census().unwrap();
    let policy = out.policy();
    let sig = flow::create_signing(p)
        .sign(&organizer(), &mut rng(1))
        .unwrap();
    let other = UserSigningKey::from_seed(&[3; 32]);
    let foreign = flow::create_signing(p).sign(&other, &mut rng(1)).unwrap();
    let create = |census: &[u8], policy: &[u8], sig: &[u8], t: &TrustedSet, now| {
        election_create_request(&out.params(), census, policy, sig, t, now)
    };
    assert_err(
        create(&census, &policy, &foreign, &t, NOW),
        Kind::Signer,
        "bad_signature",
    );
    // A census other than the draft's, or out of order.
    let mut entries = out.census_entries().to_vec();
    entries.reverse();
    assert_err(
        create(&encode(&entries).unwrap(), &policy, &sig, &t, NOW),
        Kind::InvalidInput,
        "census",
    );
    entries.pop();
    entries.reverse();
    assert_err(
        create(&encode(&entries).unwrap(), &policy, &sig, &t, NOW),
        Kind::InvalidInput,
        "census",
    );
    // No policy, one of other params, one over the cap: the hub would refuse each.
    let theirs = Shape::Census.prepared(31).policy();
    for bad in [Vec::new(), theirs, vec![0; 8193]] {
        assert_err(
            create(&census, &bad, &sig, &t, NOW),
            Kind::InvalidInput,
            "policy",
        );
    }
    // Expired, and a committee outside the trusted list.
    assert_err(
        create(&census, &policy, &sig, &t, NOW + 600),
        Kind::InvalidInput,
        "params",
    );
    let few = trusted_parse(&list(1..5)).unwrap();
    assert_err(
        create(&census, &policy, &sig, &few, NOW),
        Kind::InvalidInput,
        "params",
    );
    assert_err(
        election_create_signing(&out.params()[1..]),
        Kind::InvalidInput,
        "params",
    );

    let answer = |eid| {
        encode(&CreateElectionResponse {
            election_id: eid,
            state: ElectionState::KeyCeremony,
        })
        .unwrap()
    };
    assert_err(
        election_create_response(&answer([7; 32]), &out.params()),
        Kind::Verification,
        "wrong_election",
    );
    assert_err(
        election_create_response(&answer(p.election_id)[1..], &out.params()),
        Kind::HubDecode,
        "decode",
    );

    let close_sig = flow::close_signing(&p.election_id, NOW)
        .sign(&organizer(), &mut rng(2))
        .unwrap();
    assert_err(
        close_request(&id, NOW + 1, &close_sig, &pk),
        Kind::Signer,
        "bad_signature",
    );
    assert_err(
        close_request(&id, NOW, &close_sig, other.public_key().as_bytes()),
        Kind::Signer,
        "bad_signature",
    );
    assert_err(
        close_request(&id, NOW, &close_sig, &pk[1..]),
        Kind::Signer,
        "bad_public_key",
    );
    assert_err(
        close_request("zz", NOW, &close_sig, &pk),
        Kind::InvalidInput,
        "election_id",
    );
    // A close signature is not an extend signature.
    assert_err(
        extend_request(&id, NOW, &close_sig, &pk),
        Kind::Signer,
        "bad_signature",
    );
    assert_err(close_response(&[9, 9]), Kind::HubDecode, "decode");
    assert_err(extend_response(&[]), Kind::HubDecode, "decode");
    assert_err(
        close_signing(&id[2..], NOW),
        Kind::InvalidInput,
        "election_id",
    );
}

#[test]
fn open_params_need_the_organizers_signature_and_key() {
    let pk = organizer_pk();
    let out = Shape::Census.prepared(40);
    let p = out.election_params().clone();
    let id = hex(p.election_id);
    let sig = flow::create_signing(&p)
        .sign(&organizer(), &mut rng(4))
        .unwrap();
    let info = |params: ElectionParams, organizer_sig: Vec<u8>| {
        encode(&ElectionInfo {
            params,
            organizer_sig,
            state: ElectionState::KeyCeremony,
            key_set: None,
            batch_count: 0,
            log_head: None,
            close_sig: None,
        })
        .unwrap()
    };
    let d = parse(&election_open_params(&info(p.clone(), sig.clone()), &id, &pk).unwrap());
    assert_eq!(d["electionId"], id);
    assert_eq!(d["paramsHex"], hex(p.canonical()));
    assert_eq!(d["params"], parse(&out.describe().unwrap())["params"]);

    let mut bad = sig.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_err(
        election_open_params(&info(p.clone(), bad), &id, &pk),
        Kind::Verification,
        "organizer_signature",
    );
    let mut theta = p.clone();
    theta.theta = 3;
    assert_err(
        election_open_params(&info(theta, sig.clone()), &id, &pk),
        Kind::Verification,
        "organizer_signature",
    );
    let mut nonce = p.clone();
    nonce.organizer_nonce[0] ^= 1;
    assert_err(
        election_open_params(&info(nonce, sig.clone()), &id, &pk),
        Kind::Verification,
        "election_id",
    );
    assert_err(
        election_open_params(&info(p.clone(), sig.clone()), &hex([5; 32]), &pk),
        Kind::Verification,
        "wrong_election",
    );
    let other = UserSigningKey::from_seed(&[3; 32]);
    assert_err(
        election_open_params(
            &info(p.clone(), sig.clone()),
            &id,
            other.public_key().as_bytes(),
        ),
        Kind::InvalidInput,
        "not_organizer",
    );
    // A body cut short does not decode.
    let body = info(p, sig);
    assert_err(
        election_open_params(&body[..body.len() - 1], &id, &pk),
        Kind::HubDecode,
        "decode",
    );
}

/// Paths of every leaf of `v`, objects by key and arrays by index.
fn leaves(path: &str, v: &Value, out: &mut Vec<String>) {
    let at = |k: &str| match path {
        "" => k.to_string(),
        p => format!("{p}.{k}"),
    };
    match v {
        Value::Object(m) => m.iter().for_each(|(k, x)| leaves(&at(k), x, out)),
        Value::Array(a) => {
            (a.iter().enumerate()).for_each(|(i, x)| leaves(&at(&i.to_string()), x, out))
        }
        _ => out.push(path.to_string()),
    }
}

fn leaf<'a>(v: &'a mut Value, path: &str) -> &'a mut Value {
    path.split('.').fold(v, |v, k| match v {
        Value::Array(a) => &mut a[k.parse::<usize>().unwrap()],
        v => &mut v[k],
    })
}

/// Another value of the same JSON type.
fn mutate(v: &mut Value) {
    *v = match v.take() {
        Value::String(s) => {
            let mut b = s.into_bytes();
            let last = b.last_mut().unwrap();
            *last = if *last == b'1' { b'2' } else { b'1' };
            Value::String(String::from_utf8(b).unwrap())
        }
        Value::Number(n) => json!(n.as_u64().unwrap() + 1),
        Value::Bool(b) => json!(!b),
        Value::Null => json!({ "electionId": "00" }),
        other => panic!("not a leaf: {other}"),
    }
}

#[test]
fn every_redundant_field_of_a_saved_draft_is_checked() {
    for (seed, shape) in (50..).zip(SHAPES) {
        let out = shape.prepared(seed);
        let expected = parse(&out.describe().unwrap());
        let mut paths = Vec::new();
        leaves("", &expected, &mut paths);
        assert!(paths.len() >= 20, "{paths:?}");
        for path in paths {
            let mut m = expected.clone();
            mutate(leaf(&mut m, &path));
            let e = assert_err(
                check(&out, Some(m.to_string())),
                Kind::InvalidInput,
                "prepared_mismatch",
            );
            // A value of the right type is named; an unknown eligibility type fails to parse.
            if path != "params.eligibility.type" {
                assert_eq!(e.detail.as_deref(), Some(path.as_str()), "{shape:?}");
            }
        }
        // A missing key, an extra key, a shorter committee.
        let shapes: [fn(&mut Value); 4] = [
            |m: &mut Value| drop(m.as_object_mut().unwrap().remove("paramsHex")),
            |m: &mut Value| m["extra"] = json!(1),
            |m: &mut Value| drop(m["params"]["committee"].as_array_mut().unwrap().pop()),
            |m: &mut Value| m["params"]["start"] = json!(NOW),
        ];
        for f in shapes {
            let mut m = expected.clone();
            f(&mut m);
            assert_err(
                check(&out, Some(m.to_string())),
                Kind::InvalidInput,
                "prepared_mismatch",
            );
        }
        // Another shape's description of the same seed.
        let other = SHAPES[(shape as usize + 1) % 2].prepared(seed);
        assert_err(
            check(&out, Some(other.describe().unwrap())),
            Kind::InvalidInput,
            "prepared_mismatch",
        );
    }
}

#[test]
fn every_changed_byte_of_a_saved_draft_is_refused() {
    let pk = organizer_pk();
    let t = trusted();
    for (seed, shape) in (60..).zip(SHAPES) {
        let out = shape.prepared(seed);
        let expected = Some(out.describe().unwrap());
        let (params, census, policy) = (out.params(), out.census().unwrap(), out.policy());
        let run = |params: &[u8], census: &[u8], policy: &[u8]| {
            prepared_check(params, census, policy, &pk, &t, NOW, expected.clone())
        };
        for i in 0..params.len() {
            let mut b = params.clone();
            b[i] ^= 0x01;
            assert!(
                run(&b, &census, &policy).is_err(),
                "{shape:?} params byte {i}"
            );
        }
        for i in 0..census.len() {
            let mut b = census.clone();
            b[i] ^= 0x01;
            assert!(
                run(&params, &b, &policy).is_err(),
                "{shape:?} census byte {i}"
            );
        }
        for i in 0..policy.len() {
            let mut b = policy.clone();
            b[i] ^= 0x01;
            assert!(
                run(&params, &census, &b).is_err(),
                "{shape:?} policy byte {i}"
            );
        }
        assert_err(run(&params, &census, &[]), Kind::InvalidInput, "policy");
        // A valid policy of another election, of this shape and of the other.
        for theirs in [
            shape.prepared(seed + 100),
            SHAPES[(shape as usize + 1) % 2].prepared(seed),
        ] {
            assert_err(
                prepared_check(&params, &census, &theirs.policy(), &pk, &t, NOW, None),
                Kind::InvalidInput,
                "policy",
            );
        }
        // Another organizer, an expired draft, a committee the list no longer trusts.
        let other = UserSigningKey::from_seed(&[3; 32]);
        assert_err(
            prepared_check(
                &params,
                &census,
                &policy,
                other.public_key().as_bytes(),
                &t,
                NOW,
                None,
            ),
            Kind::InvalidInput,
            "not_organizer",
        );
        assert_err(
            prepared_check(&params, &census, &policy, &pk, &t, NOW + 600, None),
            Kind::InvalidInput,
            "params",
        );
        let few = trusted_parse(&list(1..5)).unwrap();
        assert_err(
            prepared_check(&params, &census, &policy, &pk, &few, NOW, None),
            Kind::InvalidInput,
            "params",
        );
        // CSP drafts take the encoded empty census only; census drafts their own, in order.
        let mut entries = shape.native(seed).1;
        if shape.csp() {
            entries.push(CensusEntry::unit([1; 32]));
        } else {
            entries.swap(0, 1);
        }
        assert_err(
            run(&params, &encode(&entries).unwrap(), &policy),
            Kind::InvalidInput,
            "census",
        );
    }
}

#[test]
fn a_config_is_parsed_strictly() {
    let pk = organizer_pk();
    let t = trusted();
    let prep = |c: &Value, wardens: Option<Vec<u8>>| {
        election_prepare(&c.to_string(), &pk, wardens, &t, NOW)
    };
    let base = Shape::Census.config(NOW, true);
    prep(&base, None).unwrap();
    // `start` defaults to `now`.
    let mut c = base.clone();
    c.as_object_mut().unwrap().remove("start");
    assert_eq!(prep(&c, None).unwrap().election_params().start, NOW);

    let config_errors: [fn(&mut Value); 11] = [
        |c| c["unknown"] = json!(1),
        |c| c["end"] = json!(NOW + 600),
        |c| c["end"] = json!(format!("0{}", NOW + 600)),
        |c| c["end"] = json!("+1800000600"),
        |c| c["end"] = json!("18446744073709551616"),
        |c| c["nu"] = json!(256),
        |c| c["ballot"]["mode"]["extra"] = json!(true),
        |c| c["eligibility"]["type"] = json!("open"),
        // Every election is verified: no ballot type, no stock ballot, no missing mode.
        |c| c["ballot"]["type"] = json!("verified"),
        |c| c["ballot"] = json!({ "type": "stock", "numFields": 2, "maxValue": "10" }),
        |c| drop(c["ballot"].as_object_mut().unwrap().remove("mode")),
    ];
    for f in config_errors {
        let mut c = base.clone();
        f(&mut c);
        assert_err(prep(&c, None), Kind::InvalidInput, "config");
    }
    let census_errors: [fn(&mut Value); 4] = [
        |c| c["eligibility"]["voters"][0]["publicKey"] = json!("00"),
        |c| c["eligibility"]["voters"][1] = json!({ "weight": "1" }),
        // Both a voter id and a key.
        |c| {
            c["eligibility"]["voters"][1]["publicKey"] =
                json!(hex(voter_sk(2).public_key().as_bytes()))
        },
        // The same voter with two weights.
        |c| {
            let mut v = c["eligibility"]["voters"][0].clone();
            v["weight"] = json!("2");
            c["eligibility"]["voters"].as_array_mut().unwrap().push(v);
        },
    ];
    for f in census_errors {
        let mut c = base.clone();
        f(&mut c);
        assert_err(prep(&c, None), Kind::InvalidInput, "census");
    }
    // A weight above maxWeight.
    let mut c = base.clone();
    c["eligibility"]["voters"][0]["weight"] = json!("9");
    assert_err(prep(&c, None), Kind::InvalidInput, "census");
    // With the cost from the weight, a weight below the cheapest ballot could cast none.
    let mut c = base.clone();
    c["ballot"]["mode"]["weighted"] = json!(false);
    c["ballot"]["mode"]["costFromWeight"] = json!(true);
    c["ballot"]["mode"]["minValueSum"] = json!("3");
    assert_err(prep(&c, None), Kind::InvalidInput, "census");
    c["eligibility"]["voters"] = json!([{ "voterId": hex([1; 32]), "weight": "3" }]);
    prep(&c, None).unwrap();
    // Rules no ballot proof can carry, params the wardens refuse.
    let mut c = base.clone();
    c["ballot"]["mode"]["costExponent"] = json!(4);
    assert_err(prep(&c, None), Kind::InvalidInput, "ballot");
    // A packing over 24 lanes is refused before any nonce is drawn.
    let mut c = base.clone();
    c["ballot"]["mode"]["numFields"] = json!(25);
    c["ballot"]["mode"]["maxValue"] = json!("1");
    c["ballot"]["mode"]["maxValueSum"] = json!("25");
    c["ballot"]["maxWeight"] = json!((1u64 << 31).to_string());
    let e = assert_err(prep(&c, None), Kind::InvalidInput, "ballot");
    assert!(
        e.detail.as_deref().unwrap_or_default().contains("24 lanes"),
        "{e}"
    );
    let mut c = base.clone();
    c["theta"] = json!(1);
    assert_err(prep(&c, None), Kind::InvalidInput, "params");
    assert_err(
        election_prepare(&base.to_string(), &pk, None, &t, NOW + 600),
        Kind::InvalidInput,
        "params",
    );
    // No committee: the hub's list is needed, and must hold nu connected trusted wardens.
    let bare = Shape::Census.config(NOW, false);
    assert_err(prep(&bare, None), Kind::InvalidInput, "committee");
    let mut few = wardens_response();
    few.wardens.truncate(3);
    assert_err(
        prep(&bare, Some(encode(&few).unwrap())),
        Kind::InvalidInput,
        "committee",
    );
    assert_err(prep(&bare, Some(vec![1, 2, 3])), Kind::HubDecode, "decode");
    assert_err(
        election_prepare(&base.to_string(), &pk[1..], None, &t, NOW),
        Kind::Signer,
        "bad_public_key",
    );
}
