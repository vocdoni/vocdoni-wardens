//! The voter and CSP exports natively: census and CSP ballots equal the native voter's bytes
//! (but their random proofs) under one seeded ChaCha20 stream, every ballot passes admission with
//! the `StarkValidator`, and every tampered input is refused by the export that opens it, before
//! any ballot is built. Where no proof is checked, test ballots carry the fake one.
#[path = "../../wardens-sdk/tests/common/mod.rs"]
mod common;

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use common::{Handler, rng, serve, voter_sk, warden_sk};
use serde_json::{Value, json};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::wardens_shape;
use wardens_ballot::params::{MAX_POLICY_LEN, StarkElectionParams, ballot_rules};
use wardens_ballot::testing::fake_ballot;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_circuit::validator::StarkValidator;
use wardens_circuit::voter::build_unsigned;
use wardens_complaint::wardens::WardensComplaintProver;
use wardens_protocol::admission::check_envelope;
use wardens_protocol::batch::{
    CustodyAck, CustodyCertificate, LogEntryInfo, batch_digest, log_head_next,
};
use wardens_protocol::ceremony::{ElectionKeySet, WardenElectionKey};
use wardens_protocol::complaint::prove_complaint;
use wardens_protocol::credential::{Credential, CspPublicKey};
use wardens_protocol::crypto::lattice::Matrix;
use wardens_protocol::crypto::{KemSeed, UserSigningKey, signing_message};
use wardens_protocol::package::{
    BallotEnvelope, PackageForm, PackageLayout, build_package, full_pkg_digest, parse_full_package,
    public_form,
};
use wardens_protocol::params::{
    Census, CensusEntry, ElectionParams, Eligibility, FLAG_VERIFIED, PARAMS_VERSION, census_root,
    compute_election_id, sign_create, voter_id, warden_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tags::sig as st;
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::{
    AdmissionError, ApiError, BatchDigestsResponse, CensusResponse, ElectionInfo, ErrorCode,
    SubmitBatch, SubmitOutcome, SubmitResponse, decode, encode, routes,
};
use wardens_sdk::flow;
use wardens_sdk::{HubClient, Voter};
use wardens_sdk_wasm::{
    Error, KeySet, Kind, Policy, TrustedSet, ballot_prepare, ballot_prepare_with, batch_certified,
    cast_at, cast_at_behind, census_weight, credential_assemble, credential_open,
    credential_signing, credential_verify, decode_submit_response, envelope_describe,
    key_from_seed, keyset_open, policy_open, policy_view, submit_request, trusted_parse,
    verify_rejection,
};

const START: u64 = 1_000;
const END: u64 = 2_000;
const SKEW: u64 = 300;
const MAX_WEIGHT: u64 = 4;

fn hex(b: impl AsRef<[u8]>) -> String {
    hex::encode(b)
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn assert_err(r: Result<impl std::fmt::Debug, Error>, kind: Kind, reason: &str) -> Error {
    let e = r.unwrap_err();
    assert_eq!((e.kind, e.reason.as_str()), (kind, reason), "{e}");
    e
}

fn list(ix: impl IntoIterator<Item = usize>) -> String {
    (ix.into_iter())
        .map(|i| format!("{} w{i}\n", hex(warden_sk(i).public_key().as_bytes())))
        .collect()
}

fn trusted() -> TrustedSet {
    trusted_parse(&list(0..5)).unwrap()
}

fn mode() -> BallotMode {
    BallotMode {
        num_fields: 3,
        min_value: 0,
        max_value: 5,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 12,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Census,
    Csp,
}

impl Shape {
    fn csp(self) -> bool {
        matches!(self, Shape::Csp)
    }
}

/// One election per shape: committee wardens 0..3 of the trusted 0..5, voters 0..4 with weight
/// `1 + i`, a key set from a real ceremony, the organizer's signature and the ballot policy.
struct Fixture {
    info: ElectionInfo,
    census: Vec<CensusEntry>,
    csp: UserSigningKey,
    seeds: Vec<KemSeed>,
    policy: Vec<u8>,
}

impl Fixture {
    fn params(&self) -> &ElectionParams {
        &self.info.params
    }

    fn id(&self) -> String {
        hex(self.params().election_id)
    }

    fn info(&self) -> Vec<u8> {
        encode(&self.info).unwrap()
    }

    fn open(&self) -> KeySet {
        keyset_open(
            &self.info(),
            &self.id(),
            &trusted(),
            true,
            false,
            None,
            None,
        )
        .unwrap()
    }

    fn census(&self) -> Option<Census> {
        (!self.csp_mode()).then(|| Census::new(self.census.iter().copied()))
    }

    fn csp_mode(&self) -> bool {
        self.params().csp_key().is_some()
    }

    fn policy(&self, ks: &KeySet) -> Policy {
        policy_open(&self.policy, ks).unwrap()
    }

    /// Voter `i`'s weight: its census entry's, or its credential's in CSP mode.
    fn weight(&self, i: usize) -> u64 {
        1 + i as u64
    }

    /// Voter `i`'s signed ballot of `votes` with the fake proof, for checks that read no proof.
    fn fake(&self, ks: &KeySet, i: usize, votes: &[u64], seed: u64) -> Vec<u8> {
        let policy = StarkElectionParams::decode(&self.policy).unwrap();
        let w = self.weight(i);
        let lanes = policy.packing().pack(&policy.mode, votes, w).unwrap();
        let matrix = Matrix::for_election(&self.params().election_id).unwrap();
        let sk = voter_sk(i);
        let mut env = fake_ballot(
            ks.key_set(),
            &matrix,
            &sk,
            &lanes,
            w,
            START + 7,
            &mut rng(seed),
        )
        .unwrap();
        if self.csp_mode() {
            let c = Credential::from_bytes(&self.credential(i, w)).unwrap();
            env.csp_sig = Some(c.signature);
        }
        encode(&env).unwrap()
    }

    /// A credential of `weight` for voter `i`, signed by this election's CSP key.
    fn credential(&self, i: usize, weight: u64) -> Vec<u8> {
        let vid = voter_id(voter_sk(i).public_key().as_bytes());
        let s = flow::credential_signing(&self.params().election_id, &vid, weight);
        Credential {
            eid: self.params().election_id,
            voter_id: vid,
            weight,
            signature: s.sign(&self.csp, &mut rng(40 + i as u64)).unwrap(),
        }
        .to_bytes()
    }
}

fn build(shape: Shape) -> Fixture {
    let mut r = rng(100 + shape as u64);
    let organizer = UserSigningKey::from_seed(&[9; 32]);
    let csp = UserSigningKey::from_seed(&[8; 32]);
    let mut census: Vec<CensusEntry> = (0..4)
        .map(|i| CensusEntry {
            voter_id: voter_id(voter_sk(i).public_key().as_bytes()),
            weight: 1 + i as u64,
        })
        .collect();
    census.sort_unstable();
    let (eligibility, cap) = if shape.csp() {
        let csp_pk = CspPublicKey::from_user_key(&csp.public_key());
        let max_voters = 10;
        (Eligibility::Csp { csp_pk, max_voters }, max_voters)
    } else {
        let root = census_root(&census).unwrap();
        (Eligibility::Census { root, size: 4 }, 4)
    };
    let (num_fields, max_value) = wardens_shape(&mode(), MAX_WEIGHT, cap).unwrap();
    let rules = ballot_rules(&mode(), MAX_WEIGHT, cap).unwrap();
    let pk = organizer.public_key().as_bytes().to_vec();
    let nonce = [shape as u8 + 1; 32];
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&pk, &nonce),
        organizer_nonce: nonce,
        nu: 3,
        theta: 2,
        quorum_q: 2,
        num_fields,
        max_value,
        start: START,
        end: END,
        flags: FLAG_VERIFIED,
        organizer_pk: pk,
        eligibility,
        ballot_rules: rules,
        committee: (0..3)
            .map(|i| warden_id(&warden_sk(i).public_key()))
            .collect(),
    };
    let seeds: Vec<KemSeed> = (0..3).map(|_| KemSeed::generate(&mut r)).collect();
    let keys = (0..3u8)
        .map(|i| {
            let (seed, sk) = (&seeds[usize::from(i)], warden_sk(usize::from(i)));
            WardenElectionKey::create(&params, i + 1, seed, &sk, &mut r).unwrap()
        })
        .collect();
    let policy = StarkElectionParams::new(params.clone(), mode(), MAX_WEIGHT).unwrap();
    if !shape.csp() {
        params.check_census(&census).unwrap();
    }
    let info = ElectionInfo {
        organizer_sig: sign_create(&params, &organizer, &mut r).unwrap(),
        key_set: Some(ElectionKeySet {
            params: params.clone(),
            keys,
        }),
        params,
        state: ElectionState::Ready,
        batch_count: 0,
        log_head: None,
        close_sig: None,
    };
    Fixture {
        info,
        census: if shape.csp() { Vec::new() } else { census },
        csp,
        seeds,
        policy: policy.encode(),
    }
}

/// Built once per shape: SLH-DSA signing is slow.
fn fx(shape: Shape) -> &'static Fixture {
    static F: [OnceLock<Fixture>; 2] = [const { OnceLock::new() }; 2];
    F[shape as usize].get_or_init(|| build(shape))
}

/// Proven ballots of the export's path are the native voter's under one stream: the package
/// (`build_unsigned`) and the signature (`Voter::sign_with`); only the proof, whose randomness is
/// the OS's, differs, and both verify.
#[test]
fn ballots_are_the_native_voters_bytes_under_one_stream() {
    for shape in [Shape::Census, Shape::Csp] {
        let f = fx(shape);
        let ks = f.open();
        let policy = f.policy(&ks);
        let (params, keys) = (f.params(), ks.key_set());
        let id = params.election_id;
        let sk = voter_sk(1);
        let pk = sk.public_key().as_bytes().to_vec();
        let vid = voter_id(&pk);
        let weight = f.weight(1);
        let cred = shape.csp().then(|| f.credential(1, weight));
        let at = cast_at(&ks, START + 7, None).unwrap();
        assert_eq!(at, flow::cast_at(params, START + 7));
        let votes = [3u64, 4, 0];

        let mut r = rng(5);
        let p = ballot_prepare_with(
            &ks,
            &policy,
            &pk,
            votes.to_vec(),
            weight,
            at,
            cred.as_deref(),
            &mut r,
        )
        .unwrap();
        let s = parse(&p.signing().unwrap());
        let sig = sk.sign(st::BALLOT, &unhex(&s["body"]), &mut r).unwrap();
        let got = p.finish(&sig).unwrap();
        let mine: BallotEnvelope = decode(&got).unwrap();

        // `build_unsigned` and `Voter::sign_with` on the same stream.
        let mut r = rng(5);
        let circuit = ElectionCircuit::new(policy.policy().clone()).unwrap();
        let b = build_unsigned(&circuit, keys, &vid, &votes, weight, at, &mut r).unwrap();
        let pending = flow::PendingBallot {
            package: b.package,
            validity_proof: Some(b.proof),
            csp_sig: cred
                .as_deref()
                .map(|c| Credential::from_bytes(c).unwrap().signature),
        };
        let env = Voter::new(voter_sk(1))
            .sign_with(params, pending, &mut r)
            .unwrap();
        let strip = |e: &BallotEnvelope| BallotEnvelope {
            validity_proof: None,
            ..e.clone()
        };
        assert_eq!(strip(&mine), strip(&env), "{shape:?}");

        // The protocol's own calls give the same package and signature.
        let mut r = rng(5);
        let s2 = policy.policy();
        let lanes = s2.packing().pack(&s2.mode, &votes, weight).unwrap();
        let matrix = Matrix::for_election(&id).unwrap();
        let package = build_package(keys, &matrix, &vid, weight, at, &lanes, &mut r).unwrap();
        let signed = BallotEnvelope::sign(params, package, &sk, &mut r).unwrap();
        assert_eq!(
            (&env.package, &env.voter_sig),
            (&signed.package, &signed.voter_sig)
        );

        // The request body, the receipt, the description and admission with both proofs.
        let body = submit_request(&hex(id), &got).unwrap();
        assert_eq!(
            body,
            encode(&flow::batch_request(id, vec![mine.clone()])).unwrap()
        );
        let digest = wardens_sdk::receipt(params, &env).unwrap();
        assert_eq!(p.pkg_digest().unwrap(), hex(digest));
        assert_eq!(
            p.public_package().unwrap(),
            public_form(params, &env.package).unwrap()
        );
        assert_eq!(p.params().unwrap(), params.canonical());
        assert_eq!(s["paramsHex"], hex(params.canonical()));
        assert_eq!(s["message"], hex(signing_message(st::BALLOT, &digest)));
        assert_eq!(
            (s["castAt"].as_str(), s["weight"].as_str()),
            (Some("1007"), Some("2"))
        );
        let proof_bytes = mine.validity_proof.as_ref().unwrap().len();
        let d = parse(&envelope_describe(&got, &ks).unwrap());
        assert_eq!(
            d,
            json!({
                "electionId": hex(id), "paramsHex": hex(params.canonical()),
                "pkgDigest": hex(digest), "voterId": hex(vid), "castAt": "1007", "weight": "2",
                "proofBytes": proof_bytes, "credential": shape.csp()
            })
        );
        let validator = StarkValidator::new();
        validator.register(s2.clone()).unwrap();
        for e in [&mine, &env] {
            check_envelope(
                params,
                f.census().as_ref(),
                &validator,
                e,
                PackageForm::Full,
            )
            .unwrap();
        }
    }
}

/// `cast_ballot` posts exactly what `submit_request` builds of the envelope.
#[tokio::test]
async fn the_request_body_is_what_the_native_voter_posts() {
    let f = fx(Shape::Census);
    let ks = f.open();
    let id = f.params().election_id;
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let s2 = seen.clone();
    let refusal = ApiError {
        code: ErrorCode::BadRequest,
        detail: String::new(),
        batch_errors: Vec::new(),
    };
    let route = format!("POST {}", routes::batches(&id));
    let handler: Handler = Arc::new(move |m, p, body| {
        if format!("{m} {p}") == route {
            s2.lock().unwrap().push(body.to_vec());
        }
        (400, encode(&refusal).unwrap())
    });
    let url = serve(handler).await;
    let client = HubClient::new(&url, Duration::from_secs(5)).unwrap();
    let env: BallotEnvelope = decode(&f.fake(&ks, 2, &[1, 2, 0], 31)).unwrap();
    let cast = wardens_sdk::cast_ballot(&client, ks.key_set(), |_| Ok(env.clone())).await;
    assert!(cast.is_err());
    let posted = seen.lock().unwrap().clone();
    assert_eq!(posted.len(), 1);
    let req: SubmitBatch = decode(&posted[0]).unwrap();
    let env = encode(&req.envelopes[0]).unwrap();
    assert_eq!(submit_request(&f.id(), &env).unwrap(), posted[0]);
    envelope_describe(&env, &ks).unwrap();
}

#[test]
fn ballots_pass_admission_with_the_stark_validator() {
    for shape in [Shape::Census, Shape::Csp] {
        let f = fx(shape);
        let ks = f.open();
        let params = f.params();
        let policy = f.policy(&ks);
        let sk = voter_sk(2);
        let pk = sk.public_key().as_bytes().to_vec();
        let vid = voter_id(&pk);
        let (weight, cred) = if shape.csp() {
            let c = f.credential(2, 3);
            (credential_open(&c, &ks, &pk).unwrap(), Some(c))
        } else {
            let census = encode(&CensusResponse {
                census: f.census.clone(),
            })
            .unwrap();
            (census_weight(&census, &ks, &hex(vid)).unwrap(), None)
        };
        assert_eq!(weight, 3);
        let at = cast_at(&ks, START + 10, None).unwrap();
        let p = ballot_prepare(&ks, &policy, &pk, vec![1, 2, 3], weight, at, cred).unwrap();

        // A key handle signs it: the signer contract checks the public package and params.
        let s = parse(&p.signing().unwrap());
        let key = key_from_seed(&mut [0x12; 32], false).unwrap();
        let req = json!({ "purpose": "ballot", "electionId": s["electionId"], "tag": s["tag"] });
        let sig = (key.sign_request(
            &req.to_string(),
            &unhex(&s["body"]),
            &unhex(&s["message"]),
            Some(p.public_package().unwrap()),
            Some(p.params().unwrap()),
        ))
        .unwrap();
        let bytes = p.finish(&sig).unwrap();
        let env: BallotEnvelope = decode(&bytes).unwrap();
        let proof_len = env.validity_proof.as_ref().unwrap().len();
        assert_eq!(s["proofBytes"], proof_len);

        let validator = StarkValidator::new();
        let registered = StarkElectionParams::decode(&f.policy).unwrap();
        validator.register(registered).unwrap();
        validator.serves(params).unwrap();
        let census = f.census();
        check_envelope(params, census.as_ref(), &validator, &env, PackageForm::Full).unwrap();
        let mut forged = env.clone();
        forged.validity_proof.as_mut().unwrap()[200] ^= 1;
        let refused = check_envelope(
            params,
            census.as_ref(),
            &validator,
            &forged,
            PackageForm::Full,
        );
        assert!(matches!(refused, Err(AdmissionError::InvalidProof)));

        let d = parse(&envelope_describe(&bytes, &ks).unwrap());
        assert_eq!(
            (d["weight"].as_str(), d["proofBytes"].as_u64()),
            (Some("3"), Some(proof_len as u64))
        );
        assert_eq!(d["credential"], shape.csp());
        // An envelope without its proof is not this election's ballot.
        let mut bare = env.clone();
        bare.validity_proof = None;
        assert_err(
            envelope_describe(&encode(&bare).unwrap(), &ks),
            Kind::InvalidInput,
            "envelope",
        );
        let pd = parse(&policy.describe().unwrap());
        assert_eq!(pd["maxWeight"], "4");
        assert_eq!(pd["mode"]["numFields"], 3);
    }
}

#[test]
fn a_policy_is_described_and_decodes_a_lane_tally_without_a_key_set() {
    let f = fx(Shape::Census);
    let bytes = f.policy.clone();
    let stark = StarkElectionParams::decode(&bytes).unwrap();
    let opened = policy_open(&bytes, &f.open()).unwrap();
    let d = parse(&policy_view(&bytes, None).unwrap());
    assert_eq!(d["fieldTally"], serde_json::Value::Null);
    assert_eq!(d["paramsDigest"], hex(f.params().digest()));
    assert_eq!(d["mode"]["numFields"], 3);
    // Everything else is what the bound policy says of itself.
    let mut same = d.clone();
    same.as_object_mut().unwrap().remove("fieldTally");
    assert_eq!(same, parse(&opened.describe().unwrap()));

    let lanes = (stark.packing()).pack(&stark.mode, &[1, 2, 3], 1).unwrap();
    let d = parse(&policy_view(&bytes, Some(lanes.clone())).unwrap());
    assert_eq!(d["fieldTally"], json!(["1", "2", "3"]));
    assert_eq!(opened.decode_tally(lanes.clone()).unwrap(), vec![1, 2, 3]);
    // A lane tally of another shape is refused, never truncated; so are other bytes.
    let mut long = lanes;
    long.push(0);
    assert_err(policy_view(&bytes, Some(long)), Kind::InvalidInput, "tally");
    let mut b = bytes.clone();
    b[bytes.len() - 1] ^= 1;
    assert_err(policy_view(&b, None), Kind::Verification, "policy");
    assert_err(
        policy_view(&vec![0; MAX_POLICY_LEN + 1], None),
        Kind::Verification,
        "policy",
    );
}

#[test]
fn a_tampered_key_set_or_organizer_signature_is_refused() {
    let f = fx(Shape::Census);
    let t = trusted();
    let open = |info: &ElectionInfo, t: &TrustedSet| {
        keyset_open(&encode(info).unwrap(), &f.id(), t, true, false, None, None)
    };
    open(&f.info, &t).unwrap();

    let mut i = f.info.clone();
    i.key_set = None;
    assert_err(open(&i, &t), Kind::ElectionNotReady, "key_set");
    let mut i = f.info.clone();
    i.key_set.as_mut().unwrap().keys[1].sig[10] ^= 1;
    assert_err(open(&i, &t), Kind::Verification, "key_set");
    let mut i = f.info.clone();
    i.organizer_sig[7] ^= 1;
    assert_err(open(&i, &t), Kind::Verification, "key_set");
    let mut i = f.info.clone();
    i.key_set.as_mut().unwrap().params.end += 1;
    assert_err(open(&i, &t), Kind::Verification, "key_set");
    // Warden 1 is in the committee but not in this list.
    let partial = trusted_parse(&list([0, 2, 3, 4])).unwrap();
    assert_err(open(&f.info, &partial), Kind::Verification, "key_set");
    assert_err(
        keyset_open(b"\x00", &f.id(), &t, true, false, None, None),
        Kind::HubDecode,
        "decode",
    );
    let other = fx(Shape::Csp);
    assert_err(
        keyset_open(&f.info(), &other.id(), &t, true, false, None, None),
        Kind::Verification,
        "key_set",
    );

    // Pins: the params a receipt carries and the organizer key the caller expects.
    let canonical = f.params().canonical();
    keyset_open(&f.info(), &f.id(), &t, true, false, Some(canonical), None).unwrap();
    let mut moved = f.params().clone();
    moved.end += 1;
    assert_err(
        keyset_open(
            &f.info(),
            &f.id(),
            &t,
            true,
            false,
            Some(moved.canonical()),
            None,
        ),
        Kind::Verification,
        "params_mismatch",
    );
    assert_err(
        keyset_open(
            &f.info(),
            &f.id(),
            &t,
            true,
            false,
            Some(other.params().canonical()),
            None,
        ),
        Kind::InvalidInput,
        "params",
    );
    let organizer = f.params().organizer_pk.clone();
    keyset_open(&f.info(), &f.id(), &t, true, false, None, Some(organizer)).unwrap();
    let stranger = voter_sk(0).public_key().as_bytes().to_vec();
    assert_err(
        keyset_open(&f.info(), &f.id(), &t, true, false, None, Some(stranger)),
        Kind::Verification,
        "organizer_mismatch",
    );
}

#[test]
fn a_tampered_policy_census_or_credential_is_refused() {
    let vc = fx(Shape::Census);
    let ks = vc.open();
    let bytes = vc.policy.clone();
    // A policy that does not decode strictly, or is another election's, binds nothing.
    for at in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        let mut b = bytes.clone();
        b[at] ^= 1;
        let e = policy_open(&b, &ks).unwrap_err();
        assert_eq!(e.kind, Kind::Verification, "{e}");
    }
    let mut long = bytes.clone();
    long.push(0);
    assert_err(policy_open(&long, &ks), Kind::Verification, "policy");
    assert_err(
        policy_open(&vec![0; MAX_POLICY_LEN + 1], &ks),
        Kind::Verification,
        "policy",
    );
    let vcsp = fx(Shape::Csp);
    assert_err(
        policy_open(&vcsp.policy, &ks),
        Kind::Verification,
        "policy_mismatch",
    );

    // The census must match the signed root and size.
    let sc = |census: Vec<CensusEntry>| encode(&CensusResponse { census }).unwrap();
    let vid = |i: usize| hex(voter_id(voter_sk(i).public_key().as_bytes()));
    assert_eq!(
        census_weight(&sc(vc.census.clone()), &ks, &vid(3)).unwrap(),
        4
    );
    let mut heavier = vc.census.clone();
    heavier[0].weight += 1;
    assert_err(
        census_weight(&sc(heavier), &ks, &vid(3)),
        Kind::Verification,
        "census",
    );
    let mut longer = vc.census.clone();
    longer.push(CensusEntry::unit([0xEE; 32]));
    assert_err(
        census_weight(&sc(longer), &ks, &vid(3)),
        Kind::Verification,
        "census",
    );
    assert_err(
        census_weight(&sc(vc.census.clone()), &ks, &hex([0xEE; 32])),
        Kind::InvalidInput,
        "not_in_census",
    );
    assert_err(
        census_weight(b"\x07", &ks, &vid(3)),
        Kind::HubDecode,
        "decode",
    );
    assert_err(
        census_weight(&sc(Vec::new()), &vcsp.open(), &vid(3)),
        Kind::InvalidInput,
        "not_census",
    );

    // A credential must be this CSP key's, for this election and this voter.
    let ksc = vcsp.open();
    let pk = |i: usize| voter_sk(i).public_key().as_bytes().to_vec();
    assert_eq!(
        credential_open(&vcsp.credential(1, 2), &ksc, &pk(1)).unwrap(),
        2
    );
    assert_err(
        credential_open(&vcsp.credential(1, 2), &ksc, &pk(0)),
        Kind::InvalidInput,
        "credential",
    );
    let mut forged = vcsp.credential(1, 2);
    forged[100] ^= 1;
    assert_err(
        credential_open(&forged, &ksc, &pk(1)),
        Kind::InvalidInput,
        "credential",
    );
    let mut reweighted = vcsp.credential(1, 2);
    reweighted[64] = 3;
    assert_err(
        credential_open(&reweighted, &ksc, &pk(1)),
        Kind::InvalidInput,
        "credential",
    );
    // The same CSP key's credential for another election.
    let vid1 = voter_id(&pk(1));
    let elsewhere = Credential {
        eid: [7; 32],
        voter_id: vid1,
        weight: 2,
        signature: flow::credential_signing(&[7; 32], &vid1, 2)
            .sign(&vcsp.csp, &mut rng(41))
            .unwrap(),
    }
    .to_bytes();
    assert_err(
        credential_open(&elsewhere, &ksc, &pk(1)),
        Kind::InvalidInput,
        "credential",
    );
    assert_err(
        credential_open(&vcsp.credential(1, 2)[1..], &ksc, &pk(1)),
        Kind::InvalidInput,
        "credential",
    );
    // Any weight the CSP signed is the voter's; a census election takes no credential.
    assert_eq!(
        credential_open(&vcsp.credential(1, 1), &ksc, &pk(1)).unwrap(),
        1
    );
    assert_err(
        credential_open(&vcsp.credential(1, 2), &ks, &pk(1)),
        Kind::InvalidInput,
        "not_csp",
    );
    assert_err(
        credential_open(&vcsp.credential(1, 2), &ksc, &[1; 3]),
        Kind::Signer,
        "bad_public_key",
    );
}

#[test]
fn ballot_inputs_are_refused_before_anything_is_built() {
    let pk = voter_sk(1).public_key().as_bytes().to_vec();
    let vc = fx(Shape::Census);
    let kv = vc.open();
    let policy = vc.policy(&kv);
    let vcsp = fx(Shape::Csp);
    let kvc = vcsp.open();
    let pc = vcsp.policy(&kvc);
    let pv = |ks: &KeySet, p: &Policy, votes: Vec<u64>, w: u64, at: u64, c: Option<Vec<u8>>| {
        ballot_prepare(ks, p, &pk, votes, w, at, c)
    };
    let ok = vec![1, 2, 3];
    assert_err(
        pv(&kv, &policy, vec![1, 2], 3, START, None),
        Kind::BallotRule,
        "vote_count",
    );
    assert_err(
        pv(&kv, &policy, vec![1, 2, 6], 3, START, None),
        Kind::BallotRule,
        "vote_range",
    );
    assert_err(
        pv(&kv, &policy, vec![5, 5, 5], 3, START, None),
        Kind::BallotRule,
        "cost_above_limit",
    );
    assert_err(
        pv(&kv, &policy, ok.clone(), 5, START, None),
        Kind::BallotRule,
        "weight",
    );
    assert_err(
        pv(&kv, &policy, ok.clone(), 0, START, None),
        Kind::BallotRule,
        "weight",
    );
    assert_err(
        pv(&kv, &policy, ok.clone(), 2, START - 1, None),
        Kind::Ballot,
        "cast_at_bound",
    );
    assert_err(
        pv(&kv, &policy, ok.clone(), 2, END + SKEW + 1, None),
        Kind::Ballot,
        "cast_at_bound",
    );
    pv(&kv, &policy, ok.clone(), 2, END + SKEW, None).unwrap();
    // Another election's policy, a credential in a census election, none or another voter's in
    // a CSP one, and a weight other than the credential's.
    assert_err(
        pv(&kvc, &policy, ok.clone(), 3, START, None),
        Kind::InvalidInput,
        "policy",
    );
    let c = vcsp.credential(1, 2);
    assert_err(
        pv(&kv, &policy, ok.clone(), 2, START, Some(c.clone())),
        Kind::InvalidInput,
        "credential",
    );
    assert_err(
        pv(&kvc, &pc, ok.clone(), 2, START, None),
        Kind::InvalidInput,
        "credential",
    );
    assert_err(
        pv(&kvc, &pc, ok.clone(), 2, START, Some(vcsp.credential(0, 2))),
        Kind::InvalidInput,
        "credential",
    );
    assert_err(
        pv(&kvc, &pc, ok.clone(), 3, START, Some(c.clone())),
        Kind::InvalidInput,
        "weight",
    );
    pv(&kvc, &pc, ok.clone(), 2, START, Some(c)).unwrap();
    assert_err(
        ballot_prepare(&kv, &policy, &[1; 3], ok, 2, START, None),
        Kind::Signer,
        "bad_public_key",
    );
}

#[test]
fn a_recast_is_bounded_by_the_end_and_the_clock() {
    let ks = fx(Shape::Census).open();
    let params = fx(Shape::Census).params();
    for (now, want) in [(0, START), (START + 5, START + 5), (END + 9, END)] {
        assert_eq!(cast_at(&ks, now, None).unwrap(), want);
    }
    assert_eq!(cast_at(&ks, 1_500, Some(1_600)).unwrap(), 1_600);
    assert_eq!(cast_at(&ks, 1_500, Some(1_400)).unwrap(), 1_500);
    assert_eq!(cast_at(&ks, 1_500, Some(1_500 + SKEW)).unwrap(), 1_800);
    let e = assert_err(
        cast_at(&ks, 1_500, Some(1_801)),
        Kind::Ballot,
        "cast_at_bound",
    );
    assert_eq!(e.min.as_deref(), Some("1801"));
    assert!(e.to_json().contains(r#""min":"1801""#), "{}", e.to_json());
    // Past the end the clock allows more, the window does not.
    assert_eq!(cast_at(&ks, 2_500, Some(END + SKEW)).unwrap(), END + SKEW);
    let e = assert_err(
        cast_at(&ks, 2_500, Some(END + SKEW + 1)),
        Kind::Ballot,
        "cast_at_bound",
    );
    assert_eq!(e.min, Some((END + SKEW + 1).to_string()));
    // The native recast has no bound: this is what the export refuses to sign.
    assert_eq!(
        flow::recast_at(params, 2_500, END + SKEW + 1),
        END + SKEW + 1
    );
    assert_err(
        cast_at(&ks, u64::MAX, Some(u64::MAX)),
        Kind::Ballot,
        "cast_at_bound",
    );
    assert_err(
        cast_at(&ks, START, Some(u64::MAX)),
        Kind::Ballot,
        "cast_at_bound",
    );

    let at_behind = |min| {
        encode(&ApiError {
            code: ErrorCode::BatchRejected,
            detail: "x".into(),
            batch_errors: vec![(0, AdmissionError::CastAtBehind { min })],
        })
        .unwrap()
    };
    assert_eq!(cast_at_behind(&at_behind(1_234)).unwrap(), Some(1_234));
    let other = ApiError {
        code: ErrorCode::BatchRejected,
        detail: String::new(),
        batch_errors: vec![(0, AdmissionError::DuplicatePackage)],
    };
    assert_eq!(cast_at_behind(&encode(&other).unwrap()).unwrap(), None);
    assert_err(cast_at_behind(b"\xFF"), Kind::HubDecode, "decode");
}

/// A certificate of `signers` (committee indices) over the public `packages` as batch `n` after
/// `head`, with its log entry.
fn certify(
    params: &ElectionParams,
    head: [u8; 32],
    n: u32,
    packages: &[Vec<u8>],
    signers: &[u8],
) -> LogEntryInfo {
    let id = params.election_id;
    let digests: Vec<_> = packages
        .iter()
        .map(|p| wardens_protocol::package::pkg_digest(p))
        .collect();
    let d_b = batch_digest(&id, &digests);
    let k = packages.len() as u32;
    let mut r = rng(77);
    let acks = (signers.iter())
        .map(|&i| {
            CustodyAck::create(
                id,
                n,
                head,
                d_b,
                k,
                i,
                &warden_sk(usize::from(i) - 1),
                &mut r,
            )
            .unwrap()
        })
        .collect();
    LogEntryInfo {
        batch_no: n,
        prev_head: head,
        d_b,
        k,
        cert: CustodyCertificate {
            election_id: id,
            batch_no: n,
            prev_head: head,
            d_b,
            k,
            acks,
        },
        log_head: log_head_next(&head, n, &d_b),
    }
}

#[test]
fn submit_outcomes_decode_and_batch_digests_are_certified_against_the_trusted_list() {
    let f = fx(Shape::Census);
    let ks = f.open();
    let params = f.params();
    let t = trusted();
    let genesis = ks.key_set().genesis;
    let a = f.fake(&ks, 0, &[1, 2, 0], 11);
    let b = f.fake(&ks, 1, &[3, 4, 0], 12);
    let pkg = |e: &[u8]| decode::<BallotEnvelope>(e).unwrap().package;
    let public = |e: &[u8]| public_form(params, &pkg(e)).unwrap();
    let digest = |e: &[u8]| full_pkg_digest(params, &pkg(e)).unwrap();

    // A 202: one outcome per envelope, the hub's word.
    let answer = SubmitResponse {
        outcomes: vec![
            SubmitOutcome::Queued { seq: 7 },
            SubmitOutcome::AlreadyQueued { seq: u64::MAX },
            SubmitOutcome::AlreadyLogged {
                batch_no: 2,
                position: 5,
            },
            SubmitOutcome::Refused {
                error: AdmissionError::CastAtBehind { min: 99 },
            },
            SubmitOutcome::Refused {
                error: AdmissionError::VoterQueueFull,
            },
        ],
    };
    let none = json!({ "seq": null, "batchNo": null, "position": null, "error": null });
    let with = |o: &str, extra: serde_json::Value| {
        let mut v = none.clone();
        v["outcome"] = json!(o);
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    assert_eq!(
        parse(&decode_submit_response(&encode(&answer).unwrap()).unwrap()),
        json!({ "outcomes": [
            with("queued", json!({ "seq": 7 })),
            with("alreadyQueued", json!({ "seq": 9007199254740991u64 })),
            with("alreadyLogged", json!({ "batchNo": 2, "position": 5 })),
            with("refused", json!({ "error": "CastAtBehind", "min": "99" })),
            with("refused", json!({ "error": "VoterQueueFull" })),
        ] })
    );
    assert_err(decode_submit_response(b"\x01"), Kind::HubDecode, "decode");

    // `GET /batches/0/digests`: the digest's position under a verified certificate.
    let entry = certify(params, genesis, 0, &[public(&a), public(&b)], &[1, 2, 3]);
    let served = |entry: &LogEntryInfo, envs: [&[u8]; 2]| {
        encode(&BatchDigestsResponse {
            entry: entry.clone(),
            digests: envs.iter().map(|e| digest(e)).collect(),
            body_hashes: vec![[0; 32]; envs.len()],
        })
        .unwrap()
    };
    let got =
        parse(&batch_certified(&ks, &served(&entry, [&a, &b]), &hex(digest(&b)), &t).unwrap());
    assert_eq!(
        got,
        json!({ "batchNo": 0, "position": 1, "logHead": hex(entry.log_head), "signers": [1, 2, 3] })
    );
    let certified =
        |bytes: &[u8], d: [u8; 32], t: &TrustedSet| batch_certified(&ks, bytes, &hex(d), t);
    let c = f.fake(&ks, 2, &[5, 6, 0], 13);
    assert_err(
        certified(&served(&entry, [&a, &b]), digest(&c), &t),
        Kind::Verification,
        "not_in_batch",
    );
    // Digests the certificate does not cover, swapped, short, a signer outside the list.
    for bad in [[&a[..], &c[..]], [&b[..], &a[..]]] {
        assert_err(
            certified(&served(&entry, bad), digest(&a), &t),
            Kind::Verification,
            "certificate",
        );
    }
    let short = encode(&BatchDigestsResponse {
        entry: entry.clone(),
        digests: vec![digest(&a)],
        body_hashes: vec![[0; 32]],
    })
    .unwrap();
    assert_err(
        certified(&short, digest(&a), &t),
        Kind::Verification,
        "certificate",
    );
    let without_1 = trusted_parse(&list([1, 2, 3, 4])).unwrap();
    assert_err(
        certified(&served(&entry, [&a, &b]), digest(&a), &without_1),
        Kind::Verification,
        "certificate",
    );
    // An entry that is not its certificate's, or a head that does not follow from it.
    let mut e2 = entry.clone();
    e2.log_head[3] ^= 1;
    assert_err(
        certified(&served(&e2, [&a, &b]), digest(&a), &t),
        Kind::Verification,
        "certificate",
    );
    let mut e2 = entry.clone();
    e2.batch_no = 1;
    assert_err(
        certified(&served(&e2, [&a, &b]), digest(&a), &t),
        Kind::Verification,
        "certificate",
    );
    let mut e2 = entry.clone();
    e2.cert.acks.truncate(1);
    assert_err(
        certified(&served(&e2, [&a, &b]), digest(&a), &t),
        Kind::Verification,
        "certificate",
    );
    let other = fx(Shape::Csp).open();
    assert_err(
        batch_certified(&other, &served(&entry, [&a, &b]), &hex(digest(&a)), &t),
        Kind::Verification,
        "certificate",
    );
    assert_err(
        certified(b"\x01", digest(&a), &t),
        Kind::HubDecode,
        "decode",
    );
}

#[test]
fn a_rejection_is_its_wardens_complaint() {
    let f = fx(Shape::Census);
    let ks = f.open();
    let (params, keys) = (f.params(), ks.key_set());
    let matrix = Matrix::for_election(&params.election_id).unwrap();
    let vid = voter_id(voter_sk(3).public_key().as_bytes());
    let mut r = rng(21);
    let lanes = vec![1; usize::from(params.num_fields)];
    let mut package = build_package(keys, &matrix, &vid, 1, START, &lanes, &mut r).unwrap();
    let ct = PackageLayout::new(params).ct_range(3).unwrap();
    package[ct.start] ^= 1;
    let env = BallotEnvelope::sign(params, package, &voter_sk(3), &mut r).unwrap();
    let full = parse_full_package(params, &env.package).unwrap();
    let ek = keys.eks[2].to_bytes();
    let proof = prove_complaint(
        &WardensComplaintProver,
        params,
        &matrix,
        3,
        &f.seeds[2],
        &ek,
        &full.package,
        &full.cts[2],
    )
    .unwrap();
    let bytes = encode(&env).unwrap();
    let got = parse(&verify_rejection(&ks, &bytes, 3, &proof, None).unwrap());
    assert_eq!(
        got,
        json!({ "pkgDigest": hex(full.digest()), "rejectedBy": 3 })
    );
    assert_err(
        verify_rejection(&ks, &bytes, 2, &proof, None),
        Kind::Verification,
        "rejection",
    );
    let honest = f.fake(&ks, 0, &[1, 2, 0], 22);
    assert_err(
        verify_rejection(&ks, &honest, 3, &proof, None),
        Kind::Verification,
        "rejection",
    );
    assert_err(
        verify_rejection(&ks, b"\x00", 3, &proof, None),
        Kind::InvalidInput,
        "envelope",
    );
    // Relabelled `0xC5`: no verdict without the policy; with the election's (current suite)
    // policy, refused; a policy of other params is bad input.
    let mut c5 = proof.clone();
    // The blob is `tag || ct || seed? || proof`.
    let seeded = proof[0] == wardens_protocol::complaint::BLOB_SEED;
    let at = 1 + wardens_crypto::CT_LEN + if seeded { 32 } else { 0 };
    assert_eq!(c5[at], 0xC6);
    c5[at] = 0xC5;
    assert_err(
        verify_rejection(&ks, &bytes, 3, &c5, None),
        Kind::Verification,
        "incomplete",
    );
    assert_err(
        verify_rejection(&ks, &bytes, 3, &c5, Some(f.policy.clone())),
        Kind::Verification,
        "rejection",
    );
    let got = parse(&verify_rejection(&ks, &bytes, 3, &proof, Some(f.policy.clone())).unwrap());
    assert_eq!(got["rejectedBy"], 3);
    assert_err(
        verify_rejection(&ks, &bytes, 3, &proof, Some(vec![0xFF; 8])),
        Kind::InvalidInput,
        "policy",
    );
}

#[test]
fn credentials_are_the_csp_keys_bytes() {
    let f = fx(Shape::Csp);
    let (eid, csp) = (f.params().election_id, &f.csp);
    let csp_pk = csp.public_key().as_bytes().to_vec();
    let vid = voter_id(voter_sk(1).public_key().as_bytes());
    let s = parse(&credential_signing(&hex(eid), &hex(vid), 3).unwrap());
    let want = flow::credential_signing(&eid, &vid, 3);
    assert_eq!(
        s,
        json!({ "purpose": "csp-credential", "electionId": hex(eid), "tag": st::CSP_CREDENTIAL,
                "body": hex(&want.body), "message": hex(signing_message(want.tag, &want.body)) })
    );
    let sig = csp
        .sign(st::CSP_CREDENTIAL, &want.body, &mut rng(9))
        .unwrap();
    let bytes = credential_assemble(&hex(eid), &hex(vid), 3, &sig, &csp_pk).unwrap();
    let native = Credential {
        eid,
        voter_id: vid,
        weight: 3,
        signature: want.sign(csp, &mut rng(9)).unwrap(),
    };
    assert_eq!(bytes, native.to_bytes());
    assert_eq!(
        credential_verify(&bytes, &csp_pk, &hex(eid), &hex(vid)).unwrap(),
        3
    );

    let other = voter_sk(0).public_key().as_bytes().to_vec();
    let w = |r| credential_verify(&bytes, r, &hex(eid), &hex(vid));
    assert_err(w(&other), Kind::InvalidInput, "credential");
    assert_err(
        credential_verify(&bytes, &csp_pk, &hex([1; 32]), &hex(vid)),
        Kind::InvalidInput,
        "credential",
    );
    assert_err(
        credential_verify(&bytes, &csp_pk, &hex(eid), &hex([1; 32])),
        Kind::InvalidInput,
        "credential",
    );
    assert_err(
        credential_assemble(&hex(eid), &hex(vid), 4, &sig, &csp_pk),
        Kind::Signer,
        "bad_signature",
    );
    assert_err(
        credential_assemble(&hex(eid), &hex(vid), 3, &sig, &other),
        Kind::Signer,
        "bad_signature",
    );
    assert_err(
        credential_assemble(&hex(eid), &hex(vid), 3, &sig, &[0; 5]),
        Kind::Signer,
        "bad_public_key",
    );
    assert_err(
        credential_signing(&hex(eid), &hex(vid), 0),
        Kind::InvalidInput,
        "weight",
    );
    assert_err(
        credential_signing("zz", &hex(vid), 1),
        Kind::InvalidInput,
        "election_id",
    );

    // A key handle signs the request through the signer contract; the voter's export opens it.
    let key = key_from_seed(&mut [8; 32], false).unwrap();
    let req =
        json!({ "purpose": "csp-credential", "electionId": hex(eid), "tag": st::CSP_CREDENTIAL });
    let one = parse(&credential_signing(&hex(eid), &hex(vid), 1).unwrap());
    let sig = (key.sign_request(
        &req.to_string(),
        &unhex(&one["body"]),
        &unhex(&one["message"]),
        None,
        None,
    ))
    .unwrap();
    let c = credential_assemble(&hex(eid), &hex(vid), 1, &sig, &csp_pk).unwrap();
    let pk = voter_sk(1).public_key().as_bytes().to_vec();
    assert_eq!(credential_open(&c, &f.open(), &pk).unwrap(), 1);
}

#[test]
fn a_pending_ballot_is_freed_explicitly_and_needs_its_voters_signature() {
    let f = fx(Shape::Census);
    let ks = f.open();
    let pk = voter_sk(1).public_key().as_bytes().to_vec();
    let policy = f.policy(&ks);
    let mut p = ballot_prepare(&ks, &policy, &pk, vec![1, 2, 0], 2, START, None).unwrap();
    let s = parse(&p.signing().unwrap());
    let body = unhex(&s["body"]);
    let other = voter_sk(0).sign(st::BALLOT, &body, &mut rng(1)).unwrap();
    assert_err(p.finish(&other), Kind::Signer, "bad_signature");
    assert_err(p.finish(&[0; 10]), Kind::Signer, "bad_signature");
    let sig = voter_sk(1).sign(st::BALLOT, &body, &mut rng(1)).unwrap();
    let env = p.finish(&sig).unwrap();
    assert_eq!(p.finish(&sig).unwrap(), env, "the handle stays usable");
    p.destroy();
    assert_err(p.signing(), Kind::InvalidInput, "destroyed");
    assert_err(p.finish(&sig), Kind::InvalidInput, "destroyed");
    assert_err(p.pkg_digest(), Kind::InvalidInput, "destroyed");
    assert_err(p.public_package(), Kind::InvalidInput, "destroyed");
    assert_err(p.params(), Kind::InvalidInput, "destroyed");
    assert!(format!("{p:?}").contains("redacted"));
}

#[cfg(feature = "test-hooks")]
#[test]
fn the_hook_lists_every_delivery_ciphertext() {
    let f = fx(Shape::Census);
    let ks = f.open();
    let env = f.fake(&ks, 0, &[1, 2, 0], 31);
    let got = wardens_sdk_wasm::envelope_ciphertexts(&env, &ks).unwrap();
    let full =
        parse_full_package(f.params(), &decode::<BallotEnvelope>(&env).unwrap().package).unwrap();
    let want: Vec<String> = full.cts.iter().map(|c| hex(c.as_bytes())).collect();
    assert_eq!(got, want);
    let public = hex(full.package.to_bytes());
    assert!(got.iter().all(|ct| !public.contains(ct.as_str())));
}

/// The export names of a wasm module (section 7), read with a minimal LEB128 parser.
fn wasm_exports(wasm: &[u8]) -> Vec<String> {
    fn leb(b: &[u8], at: &mut usize) -> usize {
        let (mut v, mut shift) = (0usize, 0);
        loop {
            let byte = b[*at];
            *at += 1;
            v |= usize::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return v;
            }
            shift += 7;
        }
    }
    let mut at = 8;
    while at < wasm.len() {
        let id = wasm[at];
        at += 1;
        let size = leb(wasm, &mut at);
        let end = at + size;
        if id == 7 {
            let mut names = Vec::new();
            let mut p = at;
            for _ in 0..leb(wasm, &mut p) {
                let n = leb(wasm, &mut p);
                names.push(String::from_utf8(wasm[p..p + n].to_vec()).unwrap());
                p += n + 1;
                leb(wasm, &mut p);
            }
            return names;
        }
        at = end;
    }
    Vec::new()
}

/// AC2: only a `test-hooks` build exports `envelope_ciphertexts`. Builds the crate for wasm32
/// twice under this test's target dir, so it needs the wasm32 target.
#[test]
#[ignore = "builds the crate for wasm32 twice; run with --ignored"]
fn only_the_test_hooks_build_exports_the_ciphertext_hook() {
    let dir = format!("{}/hooks-wasm", env!("CARGO_TARGET_TMPDIR"));
    let exports = |features: &[&str]| {
        let status = std::process::Command::new(env!("CARGO"))
            .args([
                "build",
                "-p",
                "wardens-sdk-wasm",
                "--lib",
                "--target",
                "wasm32-unknown-unknown",
            ])
            .args(features)
            .env("CARGO_TARGET_DIR", &dir)
            .status()
            .unwrap();
        assert!(status.success());
        let wasm = std::fs::read(format!(
            "{dir}/wasm32-unknown-unknown/debug/wardens_sdk_wasm.wasm"
        ))
        .unwrap();
        wasm_exports(&wasm)
    };
    let shipped = exports(&[]);
    // Before wasm-bindgen runs, an export's name carries a hash suffix.
    let has = |names: &[String], f: &str| names.iter().any(|n| n.starts_with(&format!("{f}_")));
    assert!(has(&shipped, "ballot_prepare"), "{shipped:?}");
    assert!(!shipped.iter().any(|n| n.contains("envelope_ciphertexts")));
    let hooked = exports(&["--features", "test-hooks"]);
    assert!(has(&hooked, "envelope_ciphertexts"), "{hooked:?}");
}
