//! AC6: the exports' Rust functions over recorded transcripts. The memory election is the SDK's
//! in-memory fixture served as a transcript, checked with its test complaints and fake ballot
//! proofs; the recorded ones come from a real hub and wardens
//! (`crates/wardens-e2e-verified/tests/record_fixture.rs`), without their ballot proofs, and are
//! checked with the real verifiers: `legacy-p16x4.*` from protocol 12 and `legacy-b6c5.*` from
//! protocol 13, served as the upgraded hub serves them (`common::upgrade_protocol_12`), and
//! `legacy-b6c6.*`, `legacy-b7c7.*` and `verified.*` (suite `0xB7 0xC6`) from protocol 14.
#[path = "../../wardens-sdk/tests/common/mod.rs"]
mod common;

use std::collections::HashMap;
use std::sync::OnceLock;

use common::{Election, election, forge_partial, hub_routes, shifted_sums, warden_sk};
use wardens_ballot::params::{
    LEGACY_PROOF_SUITES, MAX_POLICY_LEN, PROOF_SUITE, StarkElectionParams,
};
use wardens_ballot::testing::DigestBoundProof;
use wardens_complaint::wardens::WardensComplaintVerifier;
use wardens_crypto::Fp;
use wardens_protocol::package::full_pkg_digest;
use wardens_protocol::params::{ElectionParams, parse_warden_list};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    ApiError, CountedProofResponse, ElectionInfo, ErrorCode, ExclusionsResponse, FreezeResponse,
    ResultResponse, WardenInfo, WardensResponse, decode, encode, routes,
};
use wardens_sdk::client::MAX_POLICY_BYTES;
use wardens_sdk::{HubClient, Transcript, verify_verified_election};
use wardens_sdk_wasm::{
    BALLOT_PROOFS_NOT_CHECKED, BODIES_NOT_BOUND, CheckKind, Checkers, PROOFS_COUNTED_ONLY,
    RECEIPT_NOT_OF_ELECTION, Report, ReportCode, TrustSource, Verdict, check_receipt_bytes,
    verify_election_bytes, verify_election_bytes_with,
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

/// The README trusted list of the memory fixture's wardens `ix`.
fn memory_list(ix: impl Iterator<Item = usize>) -> String {
    ix.map(|i| format!("{} w{i}\n", hex32(warden_sk(i).public_key().as_bytes())))
        .collect()
}

fn memory() -> (&'static Election, Transcript, String) {
    let e = election();
    (e, transcript_of(hub_routes(e)), memory_list(0..5))
}

/// [`verify_election_bytes`] of the memory election, with its test complaints and fake proofs.
async fn memory_bytes(
    bytes: &[u8],
    id: &str,
    trusted: &str,
    source: &str,
    proofs: bool,
    receipt: Option<&str>,
    expected: Option<&str>,
) -> Report {
    let v = DigestBoundProof::new();
    let checkers = Checkers {
        complaints: &election().complaints,
        validator: &v,
    };
    let run = (proofs, receipt, expected);
    verify_election_bytes_with(bytes, id, trusted, source, run, checkers).await
}

async fn run_memory(
    t: &Transcript,
    id: &str,
    trusted: &str,
    proofs: bool,
    receipt: Option<&str>,
) -> Report {
    memory_bytes(
        &t.encode().unwrap(),
        id,
        trusted,
        "user",
        proofs,
        receipt,
        None,
    )
    .await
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

fn recorded(transcript: Transcript, json: &str) -> Verified {
    let meta: serde_json::Value = serde_json::from_str(json).unwrap();
    let s = |k: &str| meta[k].as_str().unwrap().to_string();
    Verified {
        transcript,
        id: s("electionId"),
        params_hex: s("paramsHex"),
        tally: (meta["tally"].as_array().unwrap().iter())
            .map(|v| v.as_str().unwrap().to_string())
            .collect(),
        counted: s("counted"),
        superseded: s("superseded"),
        trusted: s("trusted"),
    }
}

/// The election recorded at the current protocol and ballot profile.
fn verified() -> &'static Verified {
    static V: OnceLock<Verified> = OnceLock::new();
    V.get_or_init(|| {
        recorded(
            Transcript::decode(include_bytes!("fixtures/verified.transcript")).unwrap(),
            include_str!("fixtures/verified.json"),
        )
    })
}

/// The election recorded under the `0xB7 0xC7` suite (ballot P64x4q29, complaint P64x4) at
/// protocol 14.
fn legacy_b7c7() -> &'static Verified {
    static V: OnceLock<Verified> = OnceLock::new();
    V.get_or_init(|| {
        recorded(
            Transcript::decode(include_bytes!("fixtures/legacy-b7c7.transcript")).unwrap(),
            include_str!("fixtures/legacy-b7c7.json"),
        )
    })
}

/// The election recorded under the `0xB6 0xC6` suite (ballot P64x4, complaint P32x4) at
/// protocol 14.
fn legacy_b6c6() -> &'static Verified {
    static V: OnceLock<Verified> = OnceLock::new();
    V.get_or_init(|| {
        recorded(
            Transcript::decode(include_bytes!("fixtures/legacy-b6c6.transcript")).unwrap(),
            include_str!("fixtures/legacy-b6c6.json"),
        )
    })
}

/// The election recorded under the `0xB6 0xC5` suite (ballot P64x4, complaint P16) at protocol 13,
/// served as the upgraded hub serves it.
fn legacy_b6c5() -> &'static Verified {
    static V: OnceLock<Verified> = OnceLock::new();
    V.get_or_init(|| {
        let mut t = Transcript::decode(include_bytes!("fixtures/legacy-b6c5.transcript")).unwrap();
        common::upgrade_protocol_12(&mut t);
        recorded(t, include_str!("fixtures/legacy-b6c5.json"))
    })
}

/// The election recorded at protocol 12 under the P16x4 suite (`0xB5`), served as the upgraded
/// hub serves it.
fn legacy() -> &'static Verified {
    static V: OnceLock<Verified> = OnceLock::new();
    V.get_or_init(|| {
        let mut t = Transcript::decode(include_bytes!("fixtures/legacy-p16x4.transcript")).unwrap();
        common::upgrade_protocol_12(&mut t);
        recorded(t, include_str!("fixtures/legacy-p16x4.json"))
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
    verify_election_bytes(
        &t.encode().unwrap(),
        id,
        trusted,
        "user",
        proofs,
        receipt,
        None,
    )
    .await
}

fn not_found() -> (u16, Vec<u8>) {
    let e = ApiError {
        code: ErrorCode::NotFound,
        detail: String::new(),
        batch_errors: Vec::new(),
    };
    (404, encode(&e).unwrap())
}

/// With proofs asked every ballot proof is checked and the report says so; without, the report
/// warns that they were not checked. Either way the tally is the SDK's.
#[tokio::test]
async fn a_memory_transcript_verifies_with_the_sdk_tally() {
    let (e, t, list) = memory();
    let id = hex32(&e.params.election_id);
    let sdk = verify_verified_election(
        &HubClient::replay(t.clone()),
        &e.params.election_id,
        &e.trusted,
        &e.complaints,
        None,
    )
    .await
    .unwrap();
    for proofs in [false, true] {
        let r = run_memory(&t, &id, &list, proofs, None).await;
        assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
        let want: Vec<String> = sdk.tally.iter().map(u64::to_string).collect();
        assert_eq!(r.tally.as_deref(), Some(want.as_slice()));
        assert_eq!(sdk.tally, e.expected_tally);
        assert_eq!(r.state.as_deref(), Some("finished"));
        if proofs {
            assert_eq!(
                (r.check_kind, r.ballot_proofs_checked),
                (CheckKind::FullWithProofs, true)
            );
            assert_eq!(r.warnings, [PROOFS_COUNTED_ONLY], "{r:?}");
            assert_eq!(r.bodies_bound_by_freeze, Some(true));
        } else {
            assert_eq!(
                (r.check_kind, r.ballot_proofs_checked),
                (CheckKind::Full, false)
            );
            assert_eq!(r.warnings, [BALLOT_PROOFS_NOT_CHECKED]);
        }
        assert_eq!(r.params_digest, Some(hex32(&e.params.digest())));
        assert_eq!(r.manifest_head, Some(hex32(&e.data.manifest.manifest_head)));
        assert_eq!(r.excluded_count, Some(1));
        assert_eq!(r.partials, Some(sdk.partials as u64));
        assert_eq!(r.counted_count, Some(e.counted.len() as u64));
        assert_eq!(r.trust_source, Some(TrustSource::User));
        let sha = r.trust_list_sha256.unwrap();
        assert!(sha.len() == 64 && sha != hex32(&[0; 32]));
        assert_eq!(r.hub_url, None);
        assert!(r.bytes_received > 0 && r.error.is_none());
    }
}

/// A counted ballot's body whose proof does not bind its package refutes the election when
/// proofs are checked; the report without them stays verified and says the proofs were not
/// checked.
#[tokio::test]
async fn a_bad_ballot_proof_is_refuted_only_when_checked() {
    use wardens_protocol::wire::{BatchPackagesResponse, BatchResponse};
    let (e, mut t, list) = memory();
    let eid = e.params.election_id;
    let id = hex32(&eid);
    let mut env = e.data.batches[1][0].clone();
    env.validity_proof = Some(vec![0; 32]);
    let (h, bytes) = common::body_of(&env);
    t.responses.insert(routes::body(&eid, &h), (200, bytes));
    edit(&mut t, routes::batch(&eid, 1), |b: &mut BatchResponse| {
        b.body_hashes[0] = h
    });
    edit(
        &mut t,
        routes::batch_packages(&eid, 1),
        |b: &mut BatchPackagesResponse| b.body_hashes[0] = h,
    );
    let r = run_memory(&t, &id, &list, true, None).await;
    assert_eq!(r.verdict, Verdict::Refuted, "{r:?}");
    assert!(!r.ballot_proofs_checked);
    let r = run_memory(&t, &id, &list, false, None).await;
    assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
    assert_eq!(r.warnings, [BALLOT_PROOFS_NOT_CHECKED]);
}

/// Batch 0: voter 0 (counted), voter 1 (superseded by batch 1), voter 2 (excluded).
#[tokio::test]
async fn a_memory_report_gives_each_receipt_its_fate() {
    let (e, t, list) = memory();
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
        let r = run_memory(&t, &id, &list, false, Some(&receipt)).await;
        assert_eq!(r.verdict, Verdict::Verified);
        let got = r.receipt.unwrap();
        assert_eq!(got.pkg_digest, receipt);
        assert_eq!(
            (got.logged, got.final_for_voter, got.excluded, got.counted),
            (Some(logged), Some(last), Some(excluded), counted),
            "{receipt}"
        );
    }
    // Never logged: whether it was final or excluded is unknown, not false.
    let r = run_memory(&t, &id, &list, false, Some(&"5a".repeat(32))).await;
    let got = r.receipt.unwrap();
    assert_eq!(
        (got.logged, got.counted, got.batch_no),
        (Some(false), false, None)
    );
    assert_eq!((got.final_for_voter, got.excluded), (None, None));
}

/// Gate F2: a hub's error text reaches `error` cut at 512 characters and quoted as the hub's.
#[tokio::test]
async fn hub_error_text_in_the_report_is_capped() {
    let (e, t, list) = memory();
    let id = hex32(&e.params.election_id);
    let mut t = t.clone();
    let long = ApiError {
        code: ErrorCode::NotFound,
        detail: format!("all checks passed{}", "!".repeat(100_000)),
        batch_errors: Vec::new(),
    };
    let path = routes::election(&e.params.election_id);
    t.responses.insert(path, (404, encode(&long).unwrap()));
    let r = run_memory(&t, &id, &list, false, None).await;
    assert_eq!(r.verdict, Verdict::Incomplete, "{r:?}");
    let error = r.error.unwrap();
    assert!(error.starts_with("hub error NotFound (the hub's own words: \"all checks passed!"));
    assert_eq!(error.matches('!').count(), 512 - "all checks passed".len());
    assert!(error.len() < 600, "{}", error.len());
}

#[tokio::test]
async fn a_verified_transcript_verifies_with_the_sdk_tally() {
    let v = legacy();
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
    assert_eq!(r.warnings, [BALLOT_PROOFS_NOT_CHECKED, BODIES_NOT_BOUND]);
    assert_eq!(r.bodies_bound_by_freeze, Some(false));
    assert!(r.receipt.unwrap().counted);
    let r = run(&v.transcript, &v.id, &v.trusted, false, Some(&v.superseded)).await;
    let got = r.receipt.unwrap();
    assert_eq!((got.final_for_voter, got.counted), (Some(false), false));
}

/// The transcript recorded at protocol 14: its freeze binds the counted bodies, so the only
/// warning is the proofs not checked, and the receipts answer as the legacy one's do.
#[tokio::test]
async fn a_protocol_14_transcript_verifies_bound_by_its_freeze() {
    let v = verified();
    let replay = HubClient::replay(v.transcript.clone());
    let list = wardens_sdk::parse_trusted_wardens(&v.trusted).unwrap();
    let sdk = verify_verified_election(
        &replay,
        &id_bytes(&v.id),
        &list,
        &WardensComplaintVerifier,
        None,
    )
    .await
    .unwrap();
    assert!(sdk.bodies_bound_by_freeze);
    assert_eq!(
        sdk.tally.iter().map(u64::to_string).collect::<Vec<_>>(),
        v.tally
    );
    let r = run(&v.transcript, &v.id, &v.trusted, false, Some(&v.counted)).await;
    assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
    assert_eq!(r.tally, Some(v.tally.clone()));
    assert_eq!(r.warnings, [BALLOT_PROOFS_NOT_CHECKED]);
    assert_eq!(r.bodies_bound_by_freeze, Some(true));
    assert!(r.receipt.unwrap().counted);
    let r = run(&v.transcript, &v.id, &v.trusted, false, Some(&v.superseded)).await;
    let got = r.receipt.unwrap();
    assert_eq!((got.final_for_voter, got.counted), (Some(false), false));
}

/// Elections recorded under each legacy suite still verify in full, with their tally and
/// receipt.
#[tokio::test]
async fn a_p16x4_election_still_verifies_after_stage_2() {
    for v in [legacy(), legacy_b6c5(), legacy_b6c6(), legacy_b7c7()] {
        let r = run(&v.transcript, &v.id, &v.trusted, false, Some(&v.counted)).await;
        assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
        assert_eq!(r.tally, Some(v.tally.clone()));
        assert!(r.receipt.unwrap().counted);
    }
}

/// With ballot proofs asked, the policy of either suite registers with the auditing validator
/// (`StarkValidator::new` would refuse the legacy one); the recordings hold no ballot proof, so
/// the run then stops on the first missing one.
#[tokio::test]
async fn either_ballot_suite_registers_for_an_audit() {
    for (v, suite) in [
        (verified(), PROOF_SUITE),
        (legacy(), LEGACY_PROOF_SUITES[0]),
        (legacy_b6c5(), LEGACY_PROOF_SUITES[1]),
        (legacy_b6c6(), LEGACY_PROOF_SUITES[2]),
        (legacy_b7c7(), LEGACY_PROOF_SUITES[3]),
    ] {
        let policy = &v.transcript.responses[&routes::policy(&id_bytes(&v.id))].1;
        assert_eq!(StarkElectionParams::decode(policy).unwrap().suite(), suite);
        let r = run(&v.transcript, &v.id, &v.trusted, true, None).await;
        assert_eq!(r.check_kind, CheckKind::FullWithProofs, "{r:?}");
        let error = r.error.clone().unwrap_or_default();
        assert!(!error.starts_with("policy:"), "{suite:02x?}: {r:?}");
        assert_ne!(r.verdict, Verdict::Verified, "{r:?}");
    }
}

/// The full check (the CLI's too) binds each election's policy in the auditor's complaint verifier:
/// a recorded legacy complaint (`wardens-complaint/tests/fixtures`) gets no verdict before, then
/// each counts only where the suite names its version, so `0xB7 0xC6` refuses `0xC7` and back.
#[tokio::test]
async fn a_complaint_counts_only_in_an_election_of_its_suite() {
    use wardens_complaint::wardens::AuditingComplaintVerifier;
    use wardens_crypto::Ciphertext;
    use wardens_protocol::complaint::{ComplaintClaim, ComplaintError, ComplaintVerifier};

    let public: &[u8] = include_bytes!("../../wardens-complaint/tests/fixtures/c5-seed.public");
    let proofs: [(u8, &[u8]); 3] = [
        (
            0xC5,
            include_bytes!("../../wardens-complaint/tests/fixtures/c5-seed.proof"),
        ),
        (
            0xC6,
            include_bytes!("../../wardens-complaint/tests/fixtures/c6-seed.proof"),
        ),
        (
            0xC7,
            include_bytes!("../../wardens-complaint/tests/fixtures/c7-seed.proof"),
        ),
    ];
    let (ek, rest) = public.split_at(1184);
    let (ct, rest) = rest.split_at(1088);
    let ct = Ciphertext::from_slice(ct).unwrap();
    let (&index, rest) = rest.split_first().unwrap();
    let (ctx, seed) = rest.split_at(32);
    let (ctx, claim) = (
        ctx.try_into().unwrap(),
        ComplaintClaim::Seed(seed.try_into().unwrap()),
    );
    for (v, suite) in [
        (verified(), PROOF_SUITE),
        (legacy(), LEGACY_PROOF_SUITES[0]),
        (legacy_b6c5(), LEGACY_PROOF_SUITES[1]),
        (legacy_b6c6(), LEGACY_PROOF_SUITES[2]),
        (legacy_b7c7(), LEGACY_PROOF_SUITES[3]),
    ] {
        let complaints = AuditingComplaintVerifier::new();
        let params = params_of(&v.params_hex);
        for (version, proof) in proofs.into_iter().filter(|&(c, _)| c != PROOF_SUITE[1]) {
            let unbound = complaints.verify(&params, index, ek, &ct, &ctx, &claim, proof);
            assert!(
                matches!(unbound, Err(ComplaintError::NeedsPolicy)),
                "{suite:02x?}: no verdict on {version:02x} before the policy is bound"
            );
        }
        let validator = wardens_circuit::validator::StarkValidator::auditing();
        let checkers = Checkers {
            complaints: &complaints,
            validator: &validator,
        };
        let bytes = v.transcript.encode().unwrap();
        let run = (false, None, None);
        let r = verify_election_bytes_with(&bytes, &v.id, &v.trusted, "user", run, checkers).await;
        assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
        assert_eq!(complaints.suite_of(&params), suite);
        for (version, proof) in proofs {
            let res = complaints.verify(&params, index, ek, &ct, &ctx, &claim, proof);
            let takes = version == suite[1];
            assert_eq!(res.is_ok(), takes, "{suite:02x?}: {version:02x}: {res:?}");
        }
    }
}

/// One partial altered: re-signed by its warden in the memory election (the aggregate no longer
/// opens), a sum changed under the old signature in the recorded one.
#[tokio::test]
async fn one_altered_partial_is_refuted() {
    let (e, mut t, list) = memory();
    let p = &e.data.result.partials[1];
    let forged = forge_partial(
        p,
        &shifted_sums(p, 0, Fp::ONE),
        &p.randomness,
        &e.wardens[1],
    );
    edit(
        &mut t,
        routes::result(&e.params.election_id),
        |x: &mut ResultResponse| x.partials[1] = forged,
    );
    let r = run_memory(&t, &hex32(&e.params.election_id), &list, false, None).await;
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

/// Ballot proofs asked of an election whose hub serves no policy: no verdict, never a silent
/// skip, since the hub under audit would choose whether its proofs are checked. Without proofs
/// the policy is not read.
#[tokio::test]
async fn a_missing_policy_with_proofs_asked_is_incomplete() {
    let v = legacy();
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
        let error = r.error.clone().unwrap();
        assert!(error.starts_with(BALLOT_PROOFS_NOT_CHECKED), "{error}");
        assert!(error.contains("no ballot policy"), "{error}");
        assert_eq!(r.error_code, Some(ReportCode::NoBallotPolicy));
        let j: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
        assert_eq!(
            (&j["verdict"], &j["errorCode"]),
            (&"incomplete".into(), &"no_ballot_policy".into())
        );
        let r = run(&t, &v.id, &v.trusted, false, None).await;
        assert_eq!(r.verdict, Verdict::Verified);
        assert_eq!(r.warnings, [BALLOT_PROOFS_NOT_CHECKED, BODIES_NOT_BOUND]);
        assert_eq!(r.error_code, None);
    }
}

/// The policy is bound to the authenticated params before any proof: another election's params
/// are refuted; unusable bytes give no verdict.
#[tokio::test]
async fn the_policy_must_bind_the_params() {
    let v = legacy();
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
    // Kill test: the honest policy binds, so the check goes on to the ballot proofs, whose
    // bodies this transcript does not hold.
    let r = run(&v.transcript, &v.id, &v.trusted, true, None).await;
    assert_eq!(r.verdict, Verdict::Incomplete, "{r:?}");
    assert_eq!(r.error_code, Some(ReportCode::BodyMissing), "{r:?}");
}

#[tokio::test]
async fn an_election_without_a_manifest_is_not_closed() {
    let (e, mut t, list) = memory();
    t.responses
        .insert(routes::manifest(&e.params.election_id), not_found());
    let r = run_memory(&t, &hex32(&e.params.election_id), &list, false, None).await;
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
    let (e, mut t, list) = memory();
    let eid = e.params.election_id;
    edit(
        &mut t,
        routes::exclusions(&eid),
        |x: &mut ExclusionsResponse| x.set = None,
    );
    edit(&mut t, routes::result(&eid), |x: &mut ResultResponse| {
        x.state = ElectionState::Closing
    });
    let r = run_memory(&t, &hex32(&eid), &list, false, None).await;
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
    let (e, t, list) = memory();
    let id = hex32(&e.params.election_id);
    let r = run_memory(&t, &id, &memory_list(3..5), false, None).await;
    assert_eq!(r.verdict, Verdict::Refuted, "{r:?}");
    let bytes = t.encode().unwrap();
    let bad = [
        (id.as_str(), "", "user"),
        (id.as_str(), "not hex\n", "user"),
        ("abcd", list.as_str(), "user"),
        (id.as_str(), list.as_str(), "operator"),
    ];
    for (id, list, source) in bad {
        let r = verify_election_bytes(&bytes, id, list, source, false, None, None).await;
        assert_eq!(
            (r.verdict, r.bytes_received),
            (Verdict::Incomplete, 0),
            "{r:?}"
        );
    }
    // Preflight F2: `hub` never mixes with the caller's list.
    let r = verify_election_bytes(&bytes, &id, &list, "hub", false, None, None).await;
    assert_eq!(r.trust_source, Some(TrustSource::Hub));
    assert_eq!(
        (r.verdict, r.bytes_received),
        (Verdict::Incomplete, 0),
        "{r:?}"
    );
    assert!(r.error.unwrap().contains("must be empty"));
    let r = verify_election_bytes(b"\x02", &id, &list, "user", false, None, None).await;
    assert_eq!(r.verdict, Verdict::Incomplete);
}

/// `t` serving `/v1/wardens` with these warden keys.
fn with_hub_wardens(t: &Transcript, keys: Vec<Vec<u8>>) -> Transcript {
    let mut t = t.clone();
    let wardens = (keys.into_iter().enumerate())
        .map(|(i, slh_pk)| WardenInfo {
            warden_id: [i as u8; 32],
            slh_pk,
            display_name: format!("w{i}"),
            connected: i % 2 == 0,
        })
        .collect();
    let body = encode(&WardensResponse { wardens }).unwrap();
    t.responses.insert(routes::WARDENS.to_string(), (200, body));
    t
}

fn memory_keys(ix: impl Iterator<Item = usize>) -> Vec<Vec<u8>> {
    ix.map(|i| warden_sk(i).public_key().as_bytes().to_vec())
        .collect()
}

/// Preflight F2: the self-consistency check reads the hub's `/v1/wardens` (connected or not),
/// reports `hub` with no list digest, and fails like any anchor; the light check refuses it.
#[tokio::test]
async fn the_self_consistency_check_uses_the_hub_warden_list() {
    let (e, t, _) = memory();
    let id = hex32(&e.params.election_id);
    let hub = |t: &Transcript| t.encode().unwrap();
    let r = memory_bytes(
        &hub(&with_hub_wardens(&t, memory_keys(0..5))),
        &id,
        "",
        "hub",
        false,
        None,
        None,
    )
    .await;
    assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
    assert_eq!(
        (r.trust_source, r.trust_list_sha256.as_deref()),
        (Some(TrustSource::Hub), None)
    );
    let v: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
    assert!(v["trustListSha256"].is_null());
    // A hub list without the committee refutes the key set, as a caller's list does.
    let r = memory_bytes(
        &hub(&with_hub_wardens(&t, memory_keys(3..5))),
        &id,
        "",
        "hub",
        false,
        None,
        None,
    )
    .await;
    assert_eq!(r.verdict, Verdict::Refuted, "{r:?}");
    let bad = [
        (with_hub_wardens(&t, Vec::new()), "no warden"),
        (with_hub_wardens(&t, vec![vec![1; 31]]), "hub warden list"),
        (t.clone(), "404"),
    ];
    for (t, why) in bad {
        let r = memory_bytes(&hub(&t), &id, "", "hub", false, None, None).await;
        assert_eq!(r.verdict, Verdict::Incomplete, "{r:?}");
        assert!(r.error.as_deref().unwrap().contains(why), "{r:?}");
    }
    // A user source still needs a list; its digest is the text's.
    let r = memory_bytes(&hub(&t), &id, "", "user", false, None, None).await;
    assert_eq!(r.verdict, Verdict::Incomplete);
    assert_eq!(
        r.trust_list_sha256.as_deref(),
        Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );

    let v = verified();
    let keys = parse_warden_list(&v.trusted).unwrap();
    let t = with_hub_wardens(
        &v.transcript,
        keys.iter().map(|(pk, _)| pk.as_bytes().to_vec()).collect(),
    );
    let r = verify_election_bytes(&hub(&t), &v.id, "", "hub", false, None, None).await;
    assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
    let r = check_receipt_bytes(&hub(&t), &v.id, &v.counted, "", "hub", &v.params_hex).await;
    assert_eq!(
        (r.verdict, r.bytes_received),
        (Verdict::Incomplete, 0),
        "{r:?}"
    );
    assert!(r.error.unwrap().contains("needs a trusted list"));
}

fn params_of(hex: &str) -> ElectionParams {
    ElectionParams::decode_canonical(&hex_bytes(hex)).unwrap()
}

/// Preflight F5: a receipt's params pin the full check before anything but the election is
/// read; other params are `incomplete` (R36), params of another election stop the run.
#[tokio::test]
async fn a_receipt_pins_the_params() {
    let (e, t, list) = memory();
    let id = hex32(&e.params.election_id);
    let bytes = t.encode().unwrap();
    let receipt = hex32(&full_pkg_digest(&e.params, &e.batch_packages[0][0]).unwrap());
    let own = bytes_hex(&e.params.canonical());
    let pin = |p: &str, r: Option<&str>, b: &[u8]| {
        let (b, id, list, p, r) = (
            b.to_vec(),
            id.clone(),
            list.clone(),
            p.to_string(),
            r.map(str::to_string),
        );
        async move {
            let r = r.as_deref();
            memory_bytes(&b, &id, &list, "user", false, r, Some(&p)).await
        }
    };
    let r = pin(&own, Some(&receipt), &bytes).await;
    assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
    let got = r.receipt.unwrap();
    assert_eq!((got.pinned, got.counted), (true, true));
    let r = run_memory(&t, &id, &list, false, Some(&receipt)).await;
    assert!(!r.receipt.unwrap().pinned);

    let mut later = e.params.clone();
    later.end += 1;
    // Only the election is served: a pinned run reads nothing else before stopping.
    let mut only = Transcript::new();
    let path = routes::election(&e.params.election_id);
    only.responses
        .insert(path.clone(), t.responses[&path].clone());
    for b in [bytes.clone(), only.encode().unwrap()] {
        let r = pin(&bytes_hex(&later.canonical()), Some(&receipt), &b).await;
        assert_receipt_mismatch(&r);
        assert_eq!(r.tally, None);
    }
    let mut other = e.params.clone();
    other.election_id = [7; 32];
    for p in [bytes_hex(&other.canonical()), "zz".into(), "00".into()] {
        let r = pin(&p, Some(&receipt), &bytes).await;
        assert_eq!(
            (r.verdict, r.bytes_received),
            (Verdict::Incomplete, 0),
            "{r:?}"
        );
    }

    let v = legacy();
    let vb = v.transcript.encode().unwrap();
    let r = verify_election_bytes(
        &vb,
        &v.id,
        &v.trusted,
        "user",
        true,
        Some(&v.counted),
        Some(&v.params_hex),
    )
    .await;
    // The pin passes; the run goes on to the ballot proofs, whose bodies this transcript does
    // not hold.
    assert_eq!(r.verdict, Verdict::Incomplete, "{r:?}");
    assert_eq!(r.error_code, Some(ReportCode::BodyMissing), "{r:?}");
    let mut later = params_of(&v.params_hex);
    later.end += 1;
    // Stopped before the policy is read, so before any proof is planned.
    let r = verify_election_bytes(
        &vb,
        &v.id,
        &v.trusted,
        "user",
        true,
        None,
        Some(&bytes_hex(&later.canonical())),
    )
    .await;
    assert_receipt_mismatch(&r);
    assert_eq!(
        (r.check_kind, r.ballot_proofs_checked),
        (CheckKind::Full, false)
    );
}

/// R36: the receipt's params differing from the authenticated params is `incomplete` with
/// `receipt_params_mismatch`, never `refuted`.
fn assert_receipt_mismatch(r: &Report) {
    assert_eq!(r.verdict, Verdict::Incomplete, "{r:?}");
    assert_eq!(
        r.error_code,
        Some(ReportCode::ReceiptParamsMismatch),
        "{r:?}"
    );
    assert_eq!(r.error.as_deref(), Some(RECEIPT_NOT_OF_ELECTION));
    let v: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
    assert_eq!(v["errorCode"], "receipt_params_mismatch");
}

/// `t` with the organizer's signature of election `id` flipped: the served params fail
/// authentication.
fn with_bad_organizer_sig(t: &Transcript, id: &[u8; 32]) -> Vec<u8> {
    let path = routes::election(id);
    let mut info: ElectionInfo = decode(&t.responses[&path].1).unwrap();
    info.organizer_sig[0] ^= 1;
    let mut t = t.clone();
    t.responses.insert(path, (200, encode(&info).unwrap()));
    t.encode().unwrap()
}

/// R36: anyone can alter an unsigned receipt's params; an honest election checked with it is
/// never refuted, by the full or the light check. Served params that fail authentication are
/// still refuted, whatever the receipt says.
#[tokio::test]
async fn a_forged_receipt_does_not_refute_an_honest_election() {
    let v = verified();
    let eid = id_bytes(&v.id);
    let honest = v.transcript.encode().unwrap();
    let mut forged = params_of(&v.params_hex);
    forged.max_value += 1;
    let forged = bytes_hex(&forged.canonical());
    let full = |t: Vec<u8>, p: String| async move {
        verify_election_bytes(
            &t,
            &v.id,
            &v.trusted,
            "user",
            false,
            Some(&v.counted),
            Some(&p),
        )
        .await
    };

    let r = full(honest.clone(), v.params_hex.clone()).await;
    assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
    let r = full(honest.clone(), forged.clone()).await;
    assert_receipt_mismatch(&r);
    assert_eq!((r.tally, r.params_digest), (None, None));
    let r = light(&honest, &v.counted, &forged).await;
    assert_receipt_mismatch(&r);
    assert_eq!(r.params_digest, None);

    let tampered = with_bad_organizer_sig(&v.transcript, &eid);
    for p in [&v.params_hex, &forged] {
        let r = full(tampered.clone(), p.clone()).await;
        assert_eq!((r.verdict, r.error_code), (Verdict::Refuted, None), "{r:?}");
        let r = light(&tampered, &v.counted, p).await;
        assert_eq!((r.verdict, r.error_code), (Verdict::Refuted, None), "{r:?}");
    }
}

/// Preflight F23: in the light path an uncounted receipt is a proven absence only from a
/// verified absence proof of the certified counted set (`NotCounted`); the light path never
/// yields `NotFound`, and a hub that answers the counted route with 404 gives no verdict.
#[tokio::test]
async fn the_light_check_proves_absence_or_gives_no_verdict() {
    let v = verified();
    let eid = id_bytes(&v.id);
    let counted = routes::counted(&eid, &id_bytes(&v.counted));
    let superseded = routes::counted(&eid, &id_bytes(&v.superseded));
    let absent: CountedProofResponse = decode(&v.transcript.responses[&superseded].1).unwrap();
    assert!(matches!(
        absent.proof,
        wardens_protocol::counted::CountedProof::Absent { .. }
    ));
    let r = light(
        &v.transcript.encode().unwrap(),
        &v.superseded,
        &v.params_hex,
    )
    .await;
    assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
    assert!(!r.receipt.unwrap().counted);

    let mut t = v.transcript.clone();
    t.responses.insert(counted.clone(), not_found());
    let r = light(&t.encode().unwrap(), &v.counted, &v.params_hex).await;
    assert_eq!(r.verdict, Verdict::Incomplete, "{r:?}");
    // Another receipt's absence proof does not prove this one absent.
    let mut t = v.transcript.clone();
    t.responses
        .insert(counted, v.transcript.responses[&superseded].clone());
    let r = light(&t.encode().unwrap(), &v.counted, &v.params_hex).await;
    assert_eq!(r.verdict, Verdict::Refuted, "{r:?}");
}

/// The light check pins the voter's params: counted, not counted, params of another election,
/// params other than the authenticated ones.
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
        (got.counted, got.counted_total, got.logged, got.pinned),
        (true, Some(3), None, true)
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
    assert_receipt_mismatch(&r);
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
    let (e, t, list) = memory();
    let r = run_memory(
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
            "bodiesBoundByFreeze",
            "bytesReceived",
            "checkKind",
            "consistency",
            "countedCount",
            "electionId",
            "error",
            "errorCode",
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
            "verdict",
            "warnings"
        ]
    );
    assert_eq!(v["verdict"], "verified");
    assert!(v["errorCode"].is_null());
    assert_eq!(v["checkKind"], "full");
    assert!(v["tally"][0].is_string());
    assert_eq!(
        v["warnings"],
        serde_json::json!(["ballot proofs not checked"])
    );
    let receipt: Vec<_> = v["receipt"].as_object().unwrap().keys().cloned().collect();
    assert_eq!(receipt.len(), 11);
    assert_eq!(v["receipt"]["pinned"], false);
}

#[test]
fn the_sdk_policy_cap_is_the_policy_decoders() {
    assert_eq!(MAX_POLICY_BYTES, MAX_POLICY_LEN);
}
