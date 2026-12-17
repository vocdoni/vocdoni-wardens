//! The binary against a local hub: the stock election in memory, and the verified election
//! recorded from a real hub (`wardens-sdk-wasm/tests/fixtures`), served route by route.
#[path = "../../wardens-sdk/tests/common/mod.rs"]
mod common;

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use common::{election, election_routes, serve, static_routes, warden_sk};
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
    params_hex: String,
    tally: Vec<String>,
}

async fn verified() -> Fixture {
    let t = Transcript::decode(include_bytes!(
        "../../wardens-sdk-wasm/tests/fixtures/verified.transcript"
    ))
    .unwrap();
    let meta: serde_json::Value = serde_json::from_str(include_str!(
        "../../wardens-sdk-wasm/tests/fixtures/verified.json"
    ))
    .unwrap();
    let get = |k: &str| meta[k].as_str().unwrap().to_string();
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

    // Params of another end time are not the served ones: refuted, exit 1.
    let mut p = wardens_protocol::params::ElectionParams::decode_canonical(
        &(0..f.params_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&f.params_hex[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>(),
    )
    .unwrap();
    p.end += 1;
    let bad = serde_json::json!({
        "electionId": f.id, "pkgDigest": f.counted, "paramsHex": hex(&p.canonical()),
    });
    let bad = write(&dir, "bad.json", &bad.to_string());
    let (code, r) = cli(vec![
        s("verify"),
        s("receipt"),
        s("--hub"),
        f.hub,
        s("--trusted"),
        trusted,
        s("--receipt"),
        bad,
    ])
    .await;
    assert_eq!((code, r["verdict"].as_str()), (1, Some("refuted")), "{r}");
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
