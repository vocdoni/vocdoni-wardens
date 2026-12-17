//! AC6: the exports' Rust functions over recorded transcripts. The stock election is the SDK's
//! in-memory fixture served as a transcript; the verified one was recorded from a real hub and
//! wardens (`crates/wardens-e2e-verified/tests/record_fixture.rs`), without its ballot proofs.
#[path = "../../wardens-sdk/tests/common/mod.rs"]
mod common;

use std::collections::HashMap;
use std::sync::OnceLock;

use common::{Election, election, election_routes, forge_partial, shifted_sums, warden_sk};
use wardens_ballot::params::{MAX_POLICY_LEN, StarkElectionParams};
use wardens_complaint::wardens::WardensComplaintVerifier;
use wardens_crypto::Fp;
use wardens_protocol::package::full_pkg_digest;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    ApiError, ErrorCode, ExclusionsResponse, FreezeResponse, ResultResponse, decode, encode, routes,
};
use wardens_sdk::client::MAX_POLICY_BYTES;
use wardens_sdk::{HubClient, Transcript, verify_election, verify_verified_election};
use wardens_sdk_wasm::{
    CheckKind, Report, TrustSource, Verdict, check_receipt_bytes, verify_election_bytes,
};

/// `common::election_routes` as a transcript: `"GET /path"` keys become paths.
fn transcript_of(routes: HashMap<String, (u16, Vec<u8>)>) -> Transcript {
    let mut t = Transcript::new();
    for (k, v) in routes {
        let path = k.strip_prefix("GET ").expect("a GET route");
        t.responses.insert(path.to_string(), v);
    }
    t
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The README trusted list of the stock fixture's wardens `ix`.
fn stock_list(ix: impl Iterator<Item = usize>) -> String {
    ix.map(|i| format!("{} w{i}\n", hex32(warden_sk(i).public_key().as_bytes())))
        .collect()
}

fn stock() -> (&'static Election, Transcript, String) {
    let e = election();
    (
        e,
        transcript_of(election_routes(&e.data, None)),
        stock_list(0..5),
    )
}

struct Verified {
    transcript: Transcript,
    id: String,
    params_hex: String,
    tally: Vec<String>,
    counted: String,
    superseded: String,
    trusted: String,
}

fn verified() -> &'static Verified {
    static V: OnceLock<Verified> = OnceLock::new();
    V.get_or_init(|| {
        let bytes = include_bytes!("fixtures/verified.transcript");
        let meta: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/verified.json")).unwrap();
        let s = |k: &str| meta[k].as_str().unwrap().to_string();
        Verified {
            transcript: Transcript::decode(bytes).unwrap(),
            id: s("electionId"),
            params_hex: s("paramsHex"),
            tally: (meta["tally"].as_array().unwrap().iter())
                .map(|v| v.as_str().unwrap().to_string())
                .collect(),
            counted: s("counted"),
            superseded: s("superseded"),
            trusted: s("trusted"),
        }
    })
}

fn id_bytes(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (o, i) in out.iter_mut().zip((0..64).step_by(2)) {
        *o = u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
    }
    out
}

async fn run(
    t: &Transcript,
    id: &str,
    trusted: &str,
    proofs: bool,
    receipt: Option<&str>,
) -> Report {
    verify_election_bytes(&t.encode().unwrap(), id, trusted, "user", proofs, receipt).await
}

fn not_found() -> (u16, Vec<u8>) {
    let e = ApiError {
        code: ErrorCode::NotFound,
        detail: String::new(),
        batch_errors: Vec::new(),
    };
    (404, encode(&e).unwrap())
}

#[tokio::test]
async fn a_stock_transcript_verifies_with_the_sdk_tally() {
    let (e, t, list) = stock();
    let id = hex32(&e.params.election_id);
    let sdk = verify_election(
        &HubClient::replay(t.clone()),
        &e.params.election_id,
        &e.trusted,
    )
    .await
    .unwrap();
    for proofs in [false, true] {
        let r = run(&t, &id, &list, proofs, None).await;
        assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
        let want: Vec<String> = sdk.tally.iter().map(u64::to_string).collect();
        assert_eq!(r.tally.as_deref(), Some(want.as_slice()));
        assert_eq!(sdk.tally, e.expected_tally);
        assert_eq!(r.state.as_deref(), Some("finished"));
        // A stock election has no ballot proofs: asking for them changes nothing.
        assert_eq!(
            (r.check_kind, r.ballot_proofs_checked),
            (CheckKind::Full, false)
        );
        assert_eq!(r.params_digest, Some(hex32(&e.params.digest())));
        assert_eq!(r.manifest_head, Some(hex32(&e.data.manifest.manifest_head)));
        assert_eq!(r.excluded_count, Some(1));
        assert_eq!(r.partials, Some(sdk.partials as u64));
        assert_eq!(r.trust_source, Some(TrustSource::User));
        assert_eq!(r.hub_url, None);
        assert!(r.bytes_received > 0 && r.error.is_none());
    }
}

/// Batch 0: voter 0 (counted), voter 1 (superseded by batch 1), voter 2 (excluded).
#[tokio::test]
async fn a_stock_report_gives_each_receipt_its_fate() {
    let (e, t, list) = stock();
    let id = hex32(&e.params.election_id);
    let at =
        |b: usize, p: usize| hex32(&full_pkg_digest(&e.params, &e.batch_packages[b][p]).unwrap());
    let cases = [
        (at(0, 0), true, true, false, true),
        (at(0, 1), true, false, false, false),
        (at(0, 2), true, true, true, false),
        (at(1, 0), true, true, false, true),
    ];
    for (receipt, logged, last, excluded, counted) in cases {
        let r = run(&t, &id, &list, false, Some(&receipt)).await;
        assert_eq!(r.verdict, Verdict::Verified);
        let got = r.receipt.unwrap();
        assert_eq!(got.pkg_digest, receipt);
        assert_eq!(
            (got.logged, got.final_for_voter, got.excluded, got.counted),
            (Some(logged), Some(last), Some(excluded), counted),
            "{receipt}"
        );
    }
    let r = run(&t, &id, &list, false, Some(&"5a".repeat(32))).await;
    let got = r.receipt.unwrap();
    assert_eq!(
        (got.logged, got.counted, got.batch_no),
        (Some(false), false, None)
    );
}

#[tokio::test]
async fn a_verified_transcript_verifies_with_the_sdk_tally() {
    let v = verified();
    let eid = id_bytes(&v.id);
    let trusted = wardens_sdk::parse_trusted_wardens(&v.trusted).unwrap();
    let replay = HubClient::replay(v.transcript.clone());
    let sdk = verify_verified_election(&replay, &eid, &trusted, &WardensComplaintVerifier, None)
        .await
        .unwrap();
    let want: Vec<String> = sdk.tally.iter().map(u64::to_string).collect();
    assert_eq!(want, v.tally);
    let r = run(&v.transcript, &v.id, &v.trusted, false, Some(&v.counted)).await;
    assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
    assert_eq!(r.tally, Some(v.tally.clone()));
    assert_eq!(
        (r.check_kind, r.ballot_proofs_checked),
        (CheckKind::Full, false)
    );
    assert!(r.receipt.unwrap().counted);
    let r = run(&v.transcript, &v.id, &v.trusted, false, Some(&v.superseded)).await;
    let got = r.receipt.unwrap();
    assert_eq!((got.final_for_voter, got.counted), (Some(false), false));
}

/// One partial altered: re-signed by its warden in the stock election (the aggregate no longer
/// opens), a sum changed under the old signature in the verified one.
#[tokio::test]
async fn one_altered_partial_is_refuted() {
    let (e, _, list) = stock();
    let mut d = e.data.clone();
    let p = &e.data.result.partials[1];
    d.result.partials[1] = forge_partial(
        p,
        &shifted_sums(p, 0, Fp::ONE),
        &p.randomness,
        &e.wardens[1],
    );
    let t = transcript_of(election_routes(&d, None));
    let r = run(&t, &hex32(&e.params.election_id), &list, false, None).await;
    assert_eq!(r.verdict, Verdict::Refuted, "{r:?}");
    assert!(r.error.unwrap().contains("aggregate of index 2"));
    assert_eq!(r.tally, None);

    let v = verified();
    let mut t = v.transcript.clone();
    let path = routes::result(&id_bytes(&v.id));
    let (status, body) = t.responses[&path].clone();
    let mut res: ResultResponse = decode(&body).unwrap();
    res.partials[0].sums[0] ^= 1;
    t.responses.insert(path, (status, encode(&res).unwrap()));
    let r = run(&t, &v.id, &v.trusted, false, None).await;
    assert_eq!(r.verdict, Verdict::Refuted, "{r:?}");
}

/// Ballot proofs asked of a verified election whose hub serves no policy: no verdict, never a
/// silent skip. Without proofs the policy is not read.
#[tokio::test]
async fn a_missing_policy_with_proofs_asked_is_incomplete() {
    let v = verified();
    let mut t = v.transcript.clone();
    let policy = routes::policy(&id_bytes(&v.id));
    for missing in [None, Some(not_found())] {
        match missing {
            None => t.responses.remove(&policy),
            Some(nf) => t.responses.insert(policy.clone(), nf),
        };
        let r = run(&t, &v.id, &v.trusted, true, None).await;
        assert_eq!(r.verdict, Verdict::Incomplete, "{r:?}");
        assert_eq!(
            (r.check_kind, r.ballot_proofs_checked),
            (CheckKind::FullWithProofs, false)
        );
        assert!(r.error.unwrap().contains("no ballot policy"));
        let r = run(&t, &v.id, &v.trusted, false, None).await;
        assert_eq!(r.verdict, Verdict::Verified);
    }
}

/// The policy is bound to the authenticated params before any proof: another election's params
/// are refuted; unusable bytes give no verdict.
#[tokio::test]
async fn the_policy_must_bind_the_params() {
    let v = verified();
    let path = routes::policy(&id_bytes(&v.id));
    let honest = StarkElectionParams::decode(&v.transcript.responses[&path].1).unwrap();
    let mut wardens = honest.wardens.clone();
    wardens.end += 1;
    let other = StarkElectionParams::new(wardens, honest.mode, honest.max_weight).unwrap();
    let cases = [
        (other.encode(), Verdict::Refuted, "params differ"),
        (vec![0xFF; 64], Verdict::Incomplete, "policy"),
        (
            vec![0; MAX_POLICY_LEN + 1],
            Verdict::Incomplete,
            "larger than",
        ),
    ];
    for (bytes, want, why) in cases {
        let mut t = v.transcript.clone();
        t.responses.insert(path.clone(), (200, bytes));
        let r = run(&t, &v.id, &v.trusted, true, None).await;
        assert_eq!(r.verdict, want, "{r:?}");
        assert!(r.error.as_deref().unwrap().contains(why), "{r:?}");
    }
    // Kill test: the honest policy binds, so the check goes on to the ballot proofs, which this
    // transcript does not hold.
    let r = run(&v.transcript, &v.id, &v.trusted, true, None).await;
    assert_eq!(r.verdict, Verdict::Incomplete, "{r:?}");
    assert!(r.error.unwrap().contains("not in transcript"));
}

#[tokio::test]
async fn an_election_without_a_manifest_is_not_closed() {
    let (e, mut t, list) = stock();
    t.responses
        .insert(routes::manifest(&e.params.election_id), not_found());
    let r = run(&t, &hex32(&e.params.election_id), &list, false, None).await;
    assert_eq!(r.verdict, Verdict::NotClosed, "{r:?}");
}

/// `t`'s response at `path`, decoded, changed by `f` and served again.
fn edit<T: serde::de::DeserializeOwned + serde::Serialize>(
    t: &mut Transcript,
    path: String,
    f: impl FnOnce(&mut T),
) {
    let (status, body) = t.responses[&path].clone();
    let mut v: T = decode(&body).unwrap();
    f(&mut v);
    t.responses.insert(path, (status, encode(&v).unwrap()));
}

/// Preflight F1: a closing election has no exclusion set yet; that is not a refutation.
#[tokio::test]
async fn a_closing_election_without_an_exclusion_set_is_not_closed() {
    let (e, mut t, list) = stock();
    let eid = e.params.election_id;
    edit(
        &mut t,
        routes::exclusions(&eid),
        |x: &mut ExclusionsResponse| x.set = None,
    );
    edit(&mut t, routes::result(&eid), |x: &mut ResultResponse| {
        x.state = ElectionState::Closing
    });
    let r = run(&t, &hex32(&eid), &list, false, None).await;
    assert_eq!(r.verdict, Verdict::NotClosed, "{r:?}");
    assert!(r.error.unwrap().contains("no exclusion set"));
}

/// Preflight F1: a verified election without its freeze evidence is `notClosed` while the hub
/// says it is tallying and `incomplete` once it says finished; never `refuted`.
#[tokio::test]
async fn a_verified_election_without_its_freeze_is_never_refuted() {
    let v = verified();
    let eid = id_bytes(&v.id);
    use ElectionState::{Finished, Tallying};
    use Verdict::{Incomplete, NotClosed};
    let cases = [
        (true, Tallying, NotClosed, "freeze request"),
        (true, Finished, Incomplete, "freeze request"),
        (false, Tallying, NotClosed, "freeze certificate"),
        (false, Finished, Incomplete, "freeze certificate"),
    ];
    for (no_request, state, want, why) in cases {
        let mut t = v.transcript.clone();
        edit(&mut t, routes::freeze(&eid), |x: &mut FreezeResponse| {
            x.certificate = None;
            if no_request {
                x.summary = None;
            }
        });
        edit(&mut t, routes::result(&eid), |x: &mut ResultResponse| {
            x.state = state
        });
        let r = run(&t, &v.id, &v.trusted, false, None).await;
        assert_eq!(r.verdict, want, "{state:?}: {r:?}");
        assert!(r.error.as_deref().unwrap().contains(why), "{r:?}");
    }
}

/// The trusted list decides: one that misses the committee refutes the key set; a malformed or
/// empty one, a bad id or trust source stop the run before any request.
#[tokio::test]
async fn the_trust_anchor_and_inputs_are_checked_first() {
    let (e, t, list) = stock();
    let id = hex32(&e.params.election_id);
    let r = run(&t, &id, &stock_list(3..5), false, None).await;
    assert_eq!(r.verdict, Verdict::Refuted, "{r:?}");
    let bytes = t.encode().unwrap();
    let bad = [
        (id.as_str(), "", "user"),
        (id.as_str(), "not hex\n", "user"),
        ("abcd", list.as_str(), "user"),
        (id.as_str(), list.as_str(), "operator"),
    ];
    for (id, list, source) in bad {
        let r = verify_election_bytes(&bytes, id, list, source, false, None).await;
        assert_eq!(
            (r.verdict, r.bytes_received),
            (Verdict::Incomplete, 0),
            "{r:?}"
        );
    }
    let r = verify_election_bytes(&bytes, &id, &list, "hub", false, None).await;
    assert_eq!(r.trust_source, Some(TrustSource::Hub));
    assert_eq!(r.verdict, Verdict::Verified);
    let r = verify_election_bytes(b"\x02", &id, &list, "user", false, None).await;
    assert_eq!(r.verdict, Verdict::Incomplete);
}

/// The light check pins the voter's params: counted, not counted, params of another election,
/// params the hub does not serve.
#[tokio::test]
async fn the_light_check_pins_the_receipt_params() {
    let v = verified();
    let bytes = v.transcript.encode().unwrap();
    let r = light(&bytes, &v.counted, &v.params_hex).await;
    assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
    assert_eq!(r.check_kind, CheckKind::Light);
    assert_eq!(r.tally, Some(v.tally.clone()));
    let got = r.receipt.unwrap();
    assert_eq!(
        (got.counted, got.counted_total, got.logged),
        (true, Some(3), None)
    );
    let r = light(&bytes, &v.superseded, &v.params_hex).await;
    assert_eq!(
        (r.verdict, r.receipt.unwrap().counted),
        (Verdict::Verified, false)
    );

    let p = wardens_protocol::params::ElectionParams::decode_canonical(&hex_bytes(&v.params_hex))
        .unwrap();
    let mut later = p.clone();
    later.end += 1;
    let r = light(&bytes, &v.counted, &bytes_hex(&later.canonical())).await;
    assert_eq!(r.verdict, Verdict::Refuted, "{r:?}");
    let mut other = p;
    other.election_id = [7; 32];
    let r = light(&bytes, &v.counted, &bytes_hex(&other.canonical())).await;
    assert_eq!(
        (r.verdict, r.bytes_received),
        (Verdict::Incomplete, 0),
        "{r:?}"
    );
}

async fn light(transcript: &[u8], receipt: &str, params: &str) -> Report {
    let v = verified();
    check_receipt_bytes(transcript, &v.id, receipt, &v.trusted, "config", params).await
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn bytes_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The report's JSON keys, which the explorer and the e2e read.
#[tokio::test]
async fn the_report_json_has_the_spec_keys() {
    let (e, t, list) = stock();
    let r = run(
        &t,
        &hex32(&e.params.election_id),
        &list,
        false,
        Some(&"00".repeat(32)),
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
    let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "ballotProofsChecked",
            "bytesReceived",
            "checkKind",
            "consistency",
            "electionId",
            "error",
            "excludedCount",
            "hubUrl",
            "manifestHead",
            "paramsDigest",
            "partials",
            "receipt",
            "state",
            "tally",
            "trustListSha256",
            "trustSource",
            "verdict"
        ]
    );
    assert_eq!(v["verdict"], "verified");
    assert_eq!(v["checkKind"], "full");
    assert!(v["tally"][0].is_string());
    let receipt: Vec<_> = v["receipt"].as_object().unwrap().keys().cloned().collect();
    assert_eq!(receipt.len(), 10);
}

#[test]
fn the_sdk_policy_cap_is_the_policy_decoders() {
    assert_eq!(MAX_POLICY_BYTES, MAX_POLICY_LEN);
}
