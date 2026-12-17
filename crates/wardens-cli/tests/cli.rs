//! The binary against a local hub: the stock election in memory, and the verified election
//! recorded from a real hub (`wardens-sdk-wasm/tests/fixtures`), served route by route.
#[path = "../../wardens-sdk/tests/common/mod.rs"]
mod common;

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use common::{election, election_routes, serve, static_routes, warden_sk};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::wire::{ElectionInfo, decode, encode, routes};
use wardens_sdk::Transcript;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Runs the binary off the async runtime's threads; returns (exit code, stdout JSON).
async fn cli(args: Vec<String>) -> (i32, serde_json::Value) {
    tokio::task::spawn_blocking(move || {
        let out = Command::new(env!("CARGO_BIN_EXE_wardens-cli"))
            .args(args)
            .output()
            .unwrap();
        let json = serde_json::from_slice(&out.stdout).unwrap();
        (out.status.code().unwrap(), json)
    })
    .await
    .unwrap()
}

fn write(dir: &Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p.display().to_string()
}

fn s(x: &str) -> String {
    x.to_string()
}

struct Fixture {
    hub: String,
    id: String,
    trusted: String,
    counted: String,
    superseded: String,
    params_hex: String,
    tally: Vec<String>,
}

async fn verified() -> Fixture {
    verified_with(|_, _| {}).await
}

/// The recorded verified election, its transcript altered by `edit` (given the election
/// route) before it is served.
async fn verified_with(edit: impl FnOnce(&mut Transcript, String)) -> Fixture {
    let mut t = Transcript::decode(include_bytes!(
        "../../wardens-sdk-wasm/tests/fixtures/verified.transcript"
    ))
    .unwrap();
    let meta: serde_json::Value = serde_json::from_str(include_str!(
        "../../wardens-sdk-wasm/tests/fixtures/verified.json"
    ))
    .unwrap();
    let get = |k: &str| meta[k].as_str().unwrap().to_string();
    let id: [u8; 32] = unhex(&get("electionId")).try_into().unwrap();
    edit(&mut t, routes::election(&id));
    let routes: HashMap<String, (u16, Vec<u8>)> = t
        .responses
        .into_iter()
        .map(|(p, v)| (format!("GET {p}"), v))
        .collect();
    Fixture {
        hub: serve(static_routes(routes)).await,
        id: get("electionId"),
        trusted: get("trusted"),
        counted: get("counted"),
        superseded: get("superseded"),
        params_hex: get("paramsHex"),
        tally: meta["tally"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect(),
    }
}

#[tokio::test]
async fn a_stock_election_verifies_with_exit_zero() {
    let e = election();
    let hub = serve(static_routes(election_routes(&e.data, None))).await;
    let dir = tempdir("stock");
    let list: String = (0..5)
        .map(|i| format!("{} w{i}\n", hex(warden_sk(i).public_key().as_bytes())))
        .collect();
    let trusted = write(&dir, "trusted.txt", &list);
    let id = hex(&e.params.election_id);
    let (code, r) = cli(vec![
        s("verify"),
        s("election"),
        s("--hub"),
        hub.clone(),
        s("--trusted"),
        trusted.clone(),
        s("--election"),
        id.clone(),
    ])
    .await;
    assert_eq!((code, r["verdict"].as_str()), (0, Some("verified")), "{r}");
    assert_eq!(r["state"], "finished");
    assert_eq!(r["trustSource"], "user");
    let want: Vec<String> = e.expected_tally.iter().map(u64::to_string).collect();
    assert_eq!(r["tally"], serde_json::json!(want));

    // Too few trusted wardens for the committee: not verified.
    let other = write(
        &dir,
        "other.txt",
        &format!("{} x\n", hex(warden_sk(4).public_key().as_bytes())),
    );
    let (code, r) = cli(vec![
        s("verify"),
        s("election"),
        s("--hub"),
        hub,
        s("--trusted"),
        other,
        s("--election"),
        id,
    ])
    .await;
    assert_ne!(code, 0, "{r}");
    assert_ne!(r["verdict"], "verified");
}

#[tokio::test]
async fn a_verified_election_and_its_receipt_verify() {
    let f = verified().await;
    let dir = tempdir("verified");
    let trusted = write(&dir, "trusted.txt", &f.trusted);
    let (code, r) = cli(vec![
        s("verify"),
        s("election"),
        s("--hub"),
        f.hub.clone(),
        s("--trusted"),
        trusted.clone(),
        s("--election"),
        f.id.clone(),
    ])
    .await;
    assert_eq!((code, r["verdict"].as_str()), (0, Some("verified")), "{r}");
    assert_eq!(r["tally"], serde_json::json!(f.tally));

    let receipt = serde_json::json!({
        "electionId": f.id, "pkgDigest": f.counted, "paramsHex": f.params_hex,
    });
    let receipt = write(&dir, "receipt.json", &receipt.to_string());
    let (code, r) = cli(vec![
        s("verify"),
        s("receipt"),
        s("--hub"),
        f.hub.clone(),
        s("--trusted"),
        trusted.clone(),
        s("--receipt"),
        receipt,
    ])
    .await;
    assert_eq!((code, r["verdict"].as_str()), (0, Some("verified")), "{r}");
    assert_eq!(r["checkKind"], "light");
    assert_eq!(r["receipt"]["counted"], true);

    // Proven not counted (superseded): the election verified, but the receipt is no success.
    let gone = receipt_file(&dir, "superseded.json", &f, &f.superseded, &f.params_hex);
    let (code, r) = verify_receipt(&f.hub, &trusted, gone).await;
    assert_eq!((code, r["verdict"].as_str()), (3, Some("verified")), "{r}");
    assert_eq!(r["receipt"]["counted"], false);

    // Params of another end time are not the authenticated ones; the receipt is unsigned, so
    // this is no verdict on the hub (R36): incomplete, exit 2.
    let mut p = params_of(&f.params_hex);
    p.end += 1;
    let bad = receipt_file(&dir, "bad.json", &f, &f.counted, &hex(&p.canonical()));
    let (code, r) = verify_receipt(&f.hub, &trusted, bad).await;
    assert_eq!(
        (code, r["verdict"].as_str()),
        (2, Some("incomplete")),
        "{r}"
    );
    assert_eq!(r["errorCode"], "receipt_params_mismatch");
}

/// The code stands for the receipt: counted exit 0, superseded exit 3, a code of other params
/// incomplete with `receipt_params_mismatch`, exit 2.
#[tokio::test]
async fn a_verification_code_checks_as_its_receipt() {
    let f = verified().await;
    let dir = tempdir("code");
    let trusted = write(&dir, "trusted.txt", &f.trusted);
    let params = params_of(&f.params_hex);
    let code_of = |p: &ElectionParams, digest: &str| {
        wardens_sdk::ReceiptCode::new(p, &unhex(digest).try_into().unwrap()).encode()
    };
    let by_code = |code: String| {
        cli(vec![
            s("verify"),
            s("receipt"),
            s("--hub"),
            f.hub.clone(),
            s("--trusted"),
            trusted.clone(),
            s("--code"),
            code,
        ])
    };
    let (code, r) = by_code(code_of(&params, &f.counted)).await;
    assert_eq!((code, r["verdict"].as_str()), (0, Some("verified")), "{r}");
    assert_eq!(
        (r["checkKind"].as_str(), &r["receipt"]["counted"]),
        (Some("light"), &serde_json::json!(true))
    );
    let (code, r) = by_code(code_of(&params, &f.superseded)).await;
    assert_eq!(
        (code, r["receipt"]["counted"].as_bool()),
        (3, Some(false)),
        "{r}"
    );
    let mut other = params.clone();
    other.end += 1;
    let (code, r) = by_code(code_of(&other, &f.counted)).await;
    assert_eq!(
        (code, r["verdict"].as_str()),
        (2, Some("incomplete")),
        "{r}"
    );
    assert_eq!(r["errorCode"], "receipt_params_mismatch");
    let (code, r) = by_code(s("not-a-code")).await;
    assert_eq!(
        (code, r["verdict"].as_str()),
        (2, Some("incomplete")),
        "{r}"
    );
}

/// Served params that fail authentication refute the election: exit 1.
#[tokio::test]
async fn a_hub_serving_unauthenticated_params_is_refuted_with_exit_one() {
    let f = verified_with(|t, path| {
        let mut info: ElectionInfo = decode(&t.responses[&path].1).unwrap();
        info.organizer_sig[0] ^= 1;
        t.responses.insert(path, (200, encode(&info).unwrap()));
    })
    .await;
    let dir = tempdir("refuted");
    let trusted = write(&dir, "trusted.txt", &f.trusted);
    let receipt = receipt_file(&dir, "receipt.json", &f, &f.counted, &f.params_hex);
    let (code, r) = verify_receipt(&f.hub, &trusted, receipt).await;
    assert_eq!((code, r["verdict"].as_str()), (1, Some("refuted")), "{r}");
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn params_of(h: &str) -> ElectionParams {
    ElectionParams::decode_canonical(&unhex(h)).unwrap()
}

fn receipt_file(dir: &Path, name: &str, f: &Fixture, digest: &str, params_hex: &str) -> String {
    let receipt = serde_json::json!({
        "electionId": f.id, "pkgDigest": digest, "paramsHex": params_hex,
    });
    write(dir, name, &receipt.to_string())
}

async fn verify_receipt(hub: &str, trusted: &str, receipt: String) -> (i32, serde_json::Value) {
    cli(vec![
        s("verify"),
        s("receipt"),
        s("--hub"),
        s(hub),
        s("--trusted"),
        s(trusted),
        s("--receipt"),
        receipt,
    ])
    .await
}

#[tokio::test]
async fn unreadable_input_is_incomplete_with_exit_two() {
    let (code, r) = cli(vec![
        s("verify"),
        s("election"),
        s("--hub"),
        s("http://127.0.0.1:9"),
        s("--trusted"),
        s("/nonexistent/trusted.txt"),
        s("--election"),
        "00".repeat(32),
    ])
    .await;
    assert_eq!(
        (code, r["verdict"].as_str()),
        (2, Some("incomplete")),
        "{r}"
    );
}

fn tempdir(tag: &str) -> std::path::PathBuf {
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cli-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
