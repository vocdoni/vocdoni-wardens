//! The JSON explorer API (SPEC.md "Explorer API"): every answer is checked against the served
//! OpenAPI document, which is the committed one; strict input, pagination edges, u64 strings,
//! ballot flags by protocol rank, no ciphertext in any answer, CORS and bounded admission.
mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use common::explorer::{Explorer, PREFIX};
use common::*;
use serde_json::Value;
use wardens_crypto::{Ciphertext, Digest};
use wardens_protocol::ceremony::{VerifiedKeySet, key_set_digest};
use wardens_protocol::complaint::{
    ComplaintClaim, ComplaintError, ComplaintVerifier, complaint_digest, encode_complaint,
};
use wardens_protocol::package::{BallotEnvelope, Package, PackageLayout, parse_package};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::validator::ValidityError;
use wardens_protocol::wire::{
    CloseResponse, ExclusionsResponse, HubToWarden, LogResponse, ManifestResponse, decode, hex32,
    routes,
};

/// Every explorer route, as the OpenAPI document lists it.
const ROUTES: [&str; 13] = [
    "/info",
    "/elections",
    "/elections/{electionId}",
    "/elections/{electionId}/batches",
    "/elections/{electionId}/batches/{batchNo}",
    "/elections/{electionId}/batches/{batchNo}/ballots",
    "/elections/{electionId}/ballots/{pkgDigest}",
    "/elections/{electionId}/result",
    "/elections/{electionId}/exclusions",
    "/elections/{electionId}/complaints",
    "/wardens",
    "/search",
    "/openapi.json",
];

/// The routes of an election's description, activity, a single warden, the ingest metrics and
/// a group (`tests/groups.rs`).
const MORE_ROUTES: [&str; 5] = [
    "/elections/{electionId}/metadata",
    "/elections/{electionId}/activity",
    "/wardens/{wardenId}",
    "/metrics",
    "/groups/{groupId}",
];

/// Two fields of `0..=10` packed into one lane for 3 voters: the lane maximum is
/// `10·(2^60 − 1)/31`, above 2^53, which an f64 would round (SPEC.md "Explorer API").
fn packed_mode() -> wardens_ballot::mode::BallotMode {
    wardens_ballot::mode::BallotMode {
        num_fields: 2,
        min_value: 0,
        max_value: 10,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 20,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A census election (older, of [`packed_mode`], one batch of two ballots) and a CSP election.
struct Net {
    c: Cluster,
    ex: Explorer,
    census: Org,
    vks: VerifiedKeySet,
    csp: Org,
    logged: [wardens_protocol::Digest; 2],
}

async fn net(name: &str) -> Net {
    let c = Cluster::start(name, 3, |_| {}).await;
    let mut census = Org::new(301, &ElectionSpec::new(3, 2, 2, 2, 3));
    census.with_mode(packed_mode(), 1);
    assert!(census.params.max_value > 1 << 53);
    let vks = c.ready(&mut census).await;
    let mut csp = Org::new_csp(302, &ElectionSpec::new(3, 2, 2, 1, 2), 10);
    c.ready(&mut csp).await;
    // One packed lane: both fields of each ballot in one value.
    let b = [census.ballot(&vks, 0, &[1]), census.ballot(&vks, 1, &[33])];
    let logged = [census.digest(&b[0]), census.digest(&b[1])];
    c.http
        .submit_logged(&census.params, &census.batch(b.to_vec()))
        .await;
    let ex = Explorer::new(c.addr()).await;
    Net {
        c,
        ex,
        census,
        vks,
        csp,
        logged,
    }
}

fn ids(page: &Value, key: &str) -> Vec<String> {
    page[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["electionId"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hub_its_elections_and_wardens_read_as_documented() {
    let n = net("explorer_read").await;
    let (ex, census, csp) = (&n.ex, hex32(&n.census.eid()), hex32(&n.csp.eid()));

    let info = ex.ok("/info", "/info").await;
    assert_eq!(info["protocolVersion"], 14);
    assert_eq!(info["envelopeVersion"], 2);
    assert_eq!(info["hubSchemaVersion"], 23);
    assert_eq!(
        (info["wardens"].clone(), info["wardensConnected"].clone()),
        (3.into(), 3.into())
    );
    assert_eq!(info["elections"]["ready"], 2);
    assert_eq!(info["elections"]["failed"], 0);

    // Newest first; the u64 vector survives as a string.
    let all = ex.ok("/elections", "/elections").await;
    assert_eq!(ids(&all, "elections"), vec![csp.clone(), census.clone()]);
    let e = &all["elections"][1];
    assert_eq!(e["maxValue"], n.census.params.max_value.to_string());
    assert!(
        String::from_utf8_lossy(&serde_json::to_vec(&all).unwrap())
            .contains(&format!("\"{}\"", n.census.params.max_value))
    );
    assert_eq!(
        (
            e["batchCount"].clone(),
            e["ballotCount"].clone(),
            e["voterCount"].clone()
        ),
        (1.into(), 2.into(), 2.into())
    );
    assert_eq!(
        (e["eligibility"].as_str(), e["state"].as_str()),
        (Some("census"), Some("ready"))
    );
    assert_eq!(all["elections"][0]["eligibility"], "csp");
    assert_eq!(all["elections"][0]["batchCount"], 0);
    assert_eq!(e["organizerPk"], hex(&n.census.params.organizer_pk));
    assert_eq!(e["start"].as_str().unwrap().len(), 20);

    // Filters and pagination edges.
    let ready = ex.ok("/elections", "/elections?state=ready&limit=1").await;
    assert_eq!(ids(&ready, "elections"), vec![csp.clone()]);
    let p = &ready["pagination"];
    assert_eq!(
        (p["totalItems"].as_u64(), p["lastPage"].as_u64()),
        (Some(2), Some(1))
    );
    assert_eq!(
        (p["previousPage"].is_null(), p["nextPage"].as_u64()),
        (true, Some(1))
    );
    let second = ex
        .ok("/elections", "/elections?state=ready&limit=1&page=1")
        .await;
    assert_eq!(ids(&second, "elections"), vec![census.clone()]);
    let p = &second["pagination"];
    assert_eq!(
        (p["previousPage"].as_u64(), p["nextPage"].is_null()),
        (Some(0), true)
    );
    assert_eq!(
        ex.err("/elections", "/elections?limit=1&page=2", 404).await,
        4043
    );
    let none = ex.ok("/elections", "/elections?state=failed").await;
    assert_eq!(none["elections"], Value::Array(vec![]));
    let p = &none["pagination"];
    assert_eq!(
        (p["totalItems"].as_u64(), p["lastPage"].as_u64()),
        (Some(0), Some(0))
    );
    assert_eq!(
        ex.err("/elections", "/elections?state=failed&page=1", 404)
            .await,
        4043
    );
    let org = hex(&n.census.params.organizer_pk);
    for q in [org.clone(), format!("0x{}", org.to_uppercase())] {
        let mine = ex
            .ok("/elections", &format!("/elections?organizer={q}"))
            .await;
        assert_eq!(ids(&mine, "elections"), vec![census.clone()]);
    }

    // The detail of the census election.
    let info = n.c.http.info(&n.census.eid()).await;
    let route = "/elections/{electionId}";
    let d = ex.ok(route, &format!("/elections/{census}")).await;
    for k in [
        "electionId",
        "maxValue",
        "batchCount",
        "ballotCount",
        "voterCount",
        "state",
    ] {
        assert_eq!(d[k], e[k], "{k}");
    }
    assert_eq!(
        d["params"]["maxValue"],
        n.census.params.max_value.to_string()
    );
    assert_eq!(d["params"]["eligibility"]["type"], "census");
    assert_eq!(d["params"]["eligibility"]["size"], 3);
    assert_eq!(d["paramsHex"], hex(&n.census.params.canonical()));
    assert_eq!(d["params"]["committee"].as_array().unwrap().len(), 3);
    let committee = d["committee"].as_array().unwrap();
    assert_eq!(committee[0]["index"], 1);
    assert_eq!(committee[2]["displayName"], "warden-2");
    let keys = &info.key_set.as_ref().unwrap().keys;
    let ksd = key_set_digest(&n.census.params.digest(), keys);
    assert_eq!(d["keySetDigest"], hex32(&ksd));
    assert_eq!(d["logHead"], hex32(&info.log_head.unwrap()));
    assert!(d["manifestHead"].is_null() && d["failure"].is_null() && d["excludedCount"].is_null());
    assert_eq!(
        (d["quarantinedCount"].as_u64(), d["complaintCount"].as_u64()),
        (Some(0), Some(0))
    );
    // Ids take either case and an optional 0x.
    let upper = ex
        .ok(route, &format!("/elections/0X{}", census.to_uppercase()))
        .await;
    assert_eq!(upper["electionId"], census);
    let d = ex.ok(route, &format!("/elections/{csp}")).await;
    assert_eq!(d["params"]["eligibility"]["type"], "csp");
    assert_eq!(d["params"]["eligibility"]["maxVoters"], 10);
    assert_eq!(
        d["logHead"],
        hex32(&n.c.http.info(&n.csp.eid()).await.log_head.unwrap())
    );

    // Wardens, paged.
    let w = ex.ok("/wardens", "/wardens").await;
    assert_eq!(w["wardens"].as_array().unwrap().len(), 3);
    assert!(
        w["wardens"]
            .as_array()
            .unwrap()
            .iter()
            .all(|w| w["connected"] == true)
    );
    // Each warden is on both committees, connected since its session opened, seen now.
    for w in w["wardens"].as_array().unwrap() {
        assert_eq!(w["electionCount"], 2);
        let (since, seen) = (w["connectedSince"].as_u64(), w["lastSeen"].as_u64());
        assert!(since.is_some_and(|s| s <= seen.unwrap()), "{w}");
        let id = w["wardenId"].as_str().unwrap();
        let one = ex.ok(MORE_ROUTES[2], &format!("/wardens/{id}")).await;
        assert_eq!(
            (one["electionCount"].clone(), one["connectedSince"].clone()),
            (w["electionCount"].clone(), w["connectedSince"].clone())
        );
        let theirs = ex
            .ok("/elections", &format!("/elections?warden={id}"))
            .await;
        assert_eq!(theirs["pagination"]["totalItems"], 2);
    }
    let nobody = ex
        .ok(
            "/elections",
            &format!("/elections?warden={}", "ab".repeat(32)),
        )
        .await;
    assert_eq!(nobody["pagination"]["totalItems"], 0);
    assert_eq!(
        ex.err(
            MORE_ROUTES[2],
            &format!("/wardens/{}", "ab".repeat(32)),
            404
        )
        .await,
        4045
    );
    assert_eq!(ex.err(MORE_ROUTES[2], "/wardens/xyz", 400).await, 4002);

    // No description: no title, and the metadata route says so.
    assert!(all["elections"][0]["title"].is_null());
    assert_eq!(
        ex.err(
            MORE_ROUTES[0],
            &format!("/elections/{census}/metadata"),
            404
        )
        .await,
        4046
    );
    // Ready elections: created then ready, in order.
    let d = ex
        .ok("/elections/{electionId}", &format!("/elections/{csp}"))
        .await;
    let steps: Vec<&str> = d["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["step"].as_str().unwrap())
        .collect();
    assert_eq!(steps, ["created", "ready"]);
    assert!(d["timeline"][0]["at"].as_u64() <= d["timeline"][1]["at"].as_u64());
    // An election without ballots: every bucket empty.
    let act = ex
        .ok(
            MORE_ROUTES[1],
            &format!("/elections/{csp}/activity?buckets=5"),
        )
        .await;
    assert_eq!(act["counts"], serde_json::json!([0, 0, 0, 0, 0]));
    assert_eq!(act["from"], n.csp.params.start);

    let last = ex.ok("/wardens", "/wardens?limit=2&page=1").await;
    assert_eq!(last["wardens"].as_array().unwrap().len(), 1);
    assert_eq!(
        ex.err("/wardens", "/wardens?limit=2&page=2", 404).await,
        4043
    );

    // Search: an election, a known package, an unknown one, an unknown election.
    let hits = |v: Value| v["hits"].as_array().unwrap().clone();
    let h = hits(ex.ok("/search", &format!("/search?q={census}")).await);
    assert_eq!((h.len(), h[0]["type"].as_str()), (1, Some("election")));
    let logged = hex32(&n.logged[0]);
    let h = hits(
        ex.ok("/search", &format!("/search?q={census}%2F{logged}"))
            .await,
    );
    assert_eq!(h.len(), 2);
    assert_eq!(
        (h[1]["type"].as_str(), h[1]["pkgDigest"].as_str()),
        (Some("ballot"), Some(logged.as_str()))
    );
    let h = hits(
        ex.ok(
            "/search",
            &format!("/search?q={census}/{}", "ab".repeat(32)),
        )
        .await,
    );
    assert_eq!(h.len(), 1);
    assert!(h[0].get("pkgDigest").is_none());
    let h = hits(
        ex.ok("/search", &format!("/search?q={}", "cd".repeat(32)))
            .await,
    );
    assert!(h.is_empty());
    let _ = &n.vks;
    n.c.kill().await;
}

/// AC1: the strict-input table, unknown routes, ids and methods, each with its code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_input_and_unknown_routes_answer_with_their_codes() {
    let n = net("explorer_strict").await;
    let ex = &n.ex;
    let census = hex32(&n.census.eid());
    let unknown = "ef".repeat(32);
    let detail = "/elections/{electionId}";
    for (route, path, status, code) in [
        ("/elections", "/elections?page=-1".to_string(), 400, 4000),
        ("/elections", "/elections?page=+1".into(), 400, 4000),
        ("/elections", "/elections?page=%201".into(), 400, 4000),
        ("/elections", "/elections?page=1%20".into(), 400, 4000),
        ("/elections", "/elections?page=1e2".into(), 400, 4000),
        ("/elections", "/elections?page=1.0".into(), 400, 4000),
        ("/elections", "/elections?page=4294967296".into(), 400, 4000),
        ("/elections", "/elections?limit=0".into(), 400, 4000),
        ("/elections", "/elections?limit=101".into(), 400, 4000),
        ("/elections", "/elections?page=".into(), 400, 4000),
        ("/elections", "/elections?page".into(), 400, 4000),
        ("/elections", "/elections?page=0&page=0".into(), 400, 4000),
        ("/elections", "/elections?page=0&&limit=1".into(), 400, 4000),
        ("/elections", "/elections?page=%zz".into(), 400, 4000),
        (
            "/elections",
            "/elections?state=failed_inconsistent".into(),
            400,
            4000,
        ),
        ("/elections", "/elections?sort=asc".into(), 400, 4001),
        ("/elections", "/elections?organizer=zz".into(), 400, 4002),
        (
            "/elections",
            format!("/elections?organizer={census}"),
            400,
            4002,
        ),
        ("/elections", "/elections?page=4294967295".into(), 404, 4043),
        (detail, "/elections/xyz".into(), 400, 4002),
        (detail, format!("/elections/{}g", &census[1..]), 400, 4002),
        (detail, format!("/elections/{census}00"), 400, 4002),
        (detail, format!("/elections/{census}?page=0"), 400, 4001),
        (detail, format!("/elections/{unknown}"), 404, 4040),
        ("/info", "/info?x=1".into(), 400, 4001),
        ("/elections", "/elections?warden=xyz".into(), 400, 4002),
        (
            "/elections/{electionId}/activity",
            format!("/elections/{census}/activity?buckets=0"),
            400,
            4000,
        ),
        (
            "/elections/{electionId}/activity",
            format!("/elections/{census}/activity?buckets=97"),
            400,
            4000,
        ),
        (
            "/elections/{electionId}/activity",
            format!("/elections/{unknown}/activity"),
            404,
            4040,
        ),
        (
            "/elections/{electionId}/activity",
            format!("/elections/{census}/activity?from=0"),
            400,
            4001,
        ),
        ("/wardens", "/wardens?limit=-5".into(), 400, 4000),
        ("/search", "/search".into(), 400, 4000),
        ("/search", "/search?q=".into(), 400, 4000),
        ("/search", "/search?q=abc".into(), 400, 4002),
        ("/search", format!("/search?q={census}/xyz"), 400, 4002),
        (
            "/search",
            format!("/search?q={census}&q={census}"),
            400,
            4000,
        ),
    ] {
        let got = ex.err(route, &path, status).await;
        assert_eq!(got, code, "{path}");
    }
    for path in ["/nope", "/elections/x/y/z/w", "", "/"] {
        let a = ex.raw(path).await;
        assert_eq!((a.status, a.code()), (404, 4044), "{path:?}");
        assert!(a.body["error"].is_string());
    }
    let post = reqwest::Client::new()
        .post(format!("http://{}{PREFIX}/info", n.c.addr()))
        .send()
        .await
        .unwrap();
    assert_eq!(post.status().as_u16(), 405);
    let body: Value = serde_json::from_slice(&post.bytes().await.unwrap()).unwrap();
    assert_eq!(body["code"], 4050);
    n.c.kill().await;
}

/// SPEC.md "CORS": the explorer's answers, its JSON 404 included, carry the headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explorer_answers_carry_cors_headers() {
    let mut cfg = hub_config(&tmpdir("explorer_cors"), 1);
    cfg.cors_origins = vec!["http://explorer.test".into()];
    let h = start_hub(cfg).await;
    for (path, status) in [
        ("/info".to_string(), 200),
        (format!("/elections/{}", "ab".repeat(32)), 404),
        ("/nope".into(), 404),
    ] {
        let r = reqwest::Client::new()
            .get(format!("http://{}{PREFIX}{path}", h.addr))
            .header("origin", "http://explorer.test")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), status, "{path}");
        assert_eq!(
            r.headers()["access-control-allow-origin"],
            "http://explorer.test"
        );
    }
    h.kill().await;
}

/// AC1: two explorer queries run, sixteen wait at most two seconds, the next one is refused at
/// once; every refusal is 503 code 5030 with `Retry-After: 1`.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_explorer_admission_is_busy() {
    use std::time::Duration;
    let mut cfg = hub_config(&tmpdir("explorer_busy"), 1);
    cfg.explorer_query_delay = Some(Duration::from_secs(4));
    let h = start_hub(cfg).await;
    let ex = std::sync::Arc::new(Explorer::new(h.addr).await);
    let mut held = Vec::new();
    for _ in 0..18 {
        let ex = ex.clone();
        held.push(tokio::spawn(async move { ex.get("/info", "/info").await }));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let t = tokio::time::Instant::now();
    let a = ex.get("/info", "/info").await;
    assert_eq!((a.status, a.code()), (503, 5030));
    assert!(t.elapsed() < Duration::from_secs(1), "refused at once");
    let mut statuses = Vec::new();
    for h in held {
        statuses.push(h.await.unwrap().status);
    }
    statuses.sort_unstable();
    assert_eq!(statuses[..2], [200, 200]);
    assert!(statuses[2..].iter().all(|s| *s == 503), "{statuses:?}");
    // Free again once the held queries are done.
    assert_eq!(ex.get("/info", "/info").await.status, 200);
    h.kill().await;
}

/// AC2: the served document is the committed `apps/explorer/openapi.json` (`UPDATE_OPENAPI=1`
/// rewrites it) and lists exactly the explorer routes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_served_document_is_the_committed_one() {
    let h = start_hub(hub_config(&tmpdir("explorer_openapi"), 1)).await;
    let r = reqwest::get(format!("http://{}{PREFIX}/openapi.json", h.addr))
        .await
        .unwrap();
    assert_eq!(r.headers()["content-type"], "application/json");
    let served = r.text().await.unwrap();
    assert_eq!(served, wardens_hub::explorer::openapi_document());
    let file =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/explorer/openapi.json");
    if std::env::var_os("UPDATE_OPENAPI").is_some() {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, &served).unwrap();
    }
    let committed = std::fs::read_to_string(&file).unwrap_or_default();
    assert!(
        committed == served,
        "apps/explorer/openapi.json differs from the served document: run \
         UPDATE_OPENAPI=1 cargo test -p wardens-hub --test explorer the_served_document"
    );
    let doc: Value = serde_json::from_str(&served).unwrap();
    assert_eq!(doc["openapi"], "3.1.0");
    let listed: BTreeSet<String> = doc["paths"].as_object().unwrap().keys().cloned().collect();
    let want: BTreeSet<String> = (ROUTES.iter().chain(&MORE_ROUTES))
        .map(|r| format!("{PREFIX}{r}"))
        .collect();
    assert_eq!(listed, want);
    for (path, item) in doc["paths"].as_object().unwrap() {
        assert_eq!(
            item.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["get"],
            "{path}"
        );
    }
    // The checker the other tests rely on refuses what the document does not allow.
    let ex = Explorer::new(h.addr).await;
    let schema = |name: &str| serde_json::json!({ "$ref": format!("#/components/schemas/{name}") });
    let page = serde_json::json!({
        "totalItems": 0, "currentPage": 0, "lastPage": 0, "previousPage": null, "nextPage": null,
    });
    assert!(ex.check(&schema("Pagination"), &page, "$").is_ok());
    let mut extra = page.clone();
    extra["extra"] = 1.into();
    assert!(ex.check(&schema("Pagination"), &extra, "$").is_err());
    let mut missing = page.clone();
    missing.as_object_mut().unwrap().remove("nextPage");
    assert!(ex.check(&schema("Pagination"), &missing, "$").is_err());
    for bad in [
        serde_json::json!(76_861_433_640_456_465u64),
        "007".into(),
        "-1".into(),
        "1e3".into(),
    ] {
        assert!(ex.check(&schema("Decimal"), &bad, "$").is_err(), "{bad}");
    }
    assert!(
        ex.check(&schema("Hex32"), &"AB".repeat(32).into(), "$")
            .is_err()
    );
    assert!(
        ex.check(&schema("Time"), &"2026-12-16T10:00:00.000Z".into(), "$")
            .is_err()
    );
    let status = schema("BallotStatus");
    assert!(
        ex.check(&status, &serde_json::json!({"status": "unknown"}), "$")
            .is_ok()
    );
    assert!(
        ex.check(&status, &serde_json::json!({"status": "logged"}), "$")
            .is_err()
    );
    assert!(
        ex.check(&status, &serde_json::json!({"status": "gone"}), "$")
            .is_err()
    );
    h.kill().await;
}

/// An election the previous release finished (`fixtures/hub-v22.db`, migrated on open) reads
/// with its earlier proof suite, and its freeze with no proofs root.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_legacy_election_reads_its_suite_and_a_freeze_without_proofs_root() {
    let dir = tmpdir("explorer_legacy");
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    std::fs::copy(fixtures.join("hub-v22.db"), dir.join("hub.db")).unwrap();
    let side: Value =
        serde_json::from_str(&std::fs::read_to_string(fixtures.join("hub-v22.json")).unwrap())
            .unwrap();
    let e = format!("/elections/{}", side["election_id"].as_str().unwrap());
    let h = start_hub(hub_config(&dir, 3)).await;
    let ex = Explorer::new(h.addr).await;
    let detail = ex.ok(ROUTES[2], &e).await;
    assert_eq!(detail["state"], "finished");
    let suite = wardens_ballot::params::LEGACY_PROOF_SUITES
        .map(|[b, c]| format!("{b:02x}{c:02x}"))
        .into_iter()
        .find(|s| detail["proofSuite"]["suite"] == s.as_str())
        .expect("a legacy suite");
    assert_eq!(
        detail["proofSuite"],
        serde_json::json!({"suite": suite, "legacy": true})
    );
    let r = ex.ok(ROUTES[7], &format!("{e}/result")).await;
    assert_eq!(r["freeze"]["certified"], true);
    assert!(r["freeze"]["proofsRoot"].is_null());
    h.kill().await;
}

/// The `cast_at` of an envelope's package.
fn cast_at(e: &BallotEnvelope) -> u64 {
    wardens_protocol::package::header_cast_at(&e.package).unwrap()
}

/// A finished election (voter 0 votes twice, voter 2 excluded by warden 1's complaint) reads as
/// its log and counted
/// set; then an older package of voter 0 is written after its final one, as a late re-admission
/// would leave it, and only it reads superseded (SPEC.md "Ballot order").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_election_reads_as_its_log_and_counted_set() {
    let c = Cluster::start("explorer_finished", 3, |cfg| {
        cfg.complaint_verifier = Arc::new(AnyComplaint);
    })
    .await;
    let mut org = Org::new(311, &ElectionSpec::new(3, 2, 2, 2, 3));
    let vks = c.ready(&mut org).await;
    let start = vks.params.start;
    let b0 = [
        org.ballot_at(&vks, 0, &[1, 2], start),
        org.ballot(&vks, 1, &[0, 1]),
    ];
    let b1 = [
        org.ballot_at(&vks, 0, &[2, 0], start + 1),
        org.ballot(&vks, 2, &[1, 1]),
    ];
    c.http
        .submit_logged(&org.params, &org.batch(b0.to_vec()))
        .await;
    c.http
        .submit_logged(&org.params, &org.batch(b1.to_vec()))
        .await;
    let bad = org.digest(&b1[1]);
    let blob = encode_complaint(&ComplaintClaim::Malformed, &org.ct(&b1[1], 1), &[7]);
    let entry = wardens_protocol::complaint::ReadyEntry {
        digest: bad,
        proof_digest: complaint_digest(&blob),
    };
    c.wardens[0].set_behavior(|b| b.ready_entries = vec![entry]);
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    // Warden 1's Ready lists it; its complaint completes the Ready.
    let up = upload(org.eid(), 1, bad, blob);
    assert_eq!(
        c.wardens[0].send_initiated(up).await,
        Some(wardens_protocol::wire::HubToWarden::Ok)
    );
    c.http
        .wait_state(&org.eid(), sc(Duration::from_secs(60)), |s| {
            s == ElectionState::Finished
        })
        .await;
    let ex = Explorer::new(c.addr()).await;
    let id = hex32(&org.eid());
    let e = format!("/elections/{id}");

    // The log, as /v1 serves it.
    let log: LogResponse = c.http.get_ok(&routes::log(&org.eid())).await;
    let page = ex.ok(ROUTES[3], &format!("{e}/batches")).await;
    let batches = page["batches"].as_array().unwrap();
    assert_eq!(batches.len(), 2);
    for (b, entry) in batches.iter().zip(&log.entries) {
        assert_eq!(b["batchNo"], entry.batch_no);
        assert_eq!(b["prevHead"], hex32(&entry.prev_head));
        assert_eq!(b["dB"], hex32(&entry.d_b));
        assert_eq!(b["k"], entry.k);
        assert_eq!(b["logHead"], hex32(&entry.log_head));
        assert_eq!(b["signerCount"], entry.cert.acks.len());
    }
    let one = ex.ok(ROUTES[4], &format!("{e}/batches/1")).await;
    let signers: Vec<u64> = log.entries[1]
        .cert
        .acks
        .iter()
        .map(|a| u64::from(a.index))
        .collect();
    assert_eq!(one["signerIndices"], serde_json::json!(signers));
    assert_eq!(one["logHead"], batches[1]["logHead"]);
    let p = ex
        .ok(ROUTES[3], &format!("{e}/batches?limit=1&page=1"))
        .await;
    assert_eq!(p["batches"][0]["batchNo"], 1);
    assert_eq!(
        ex.err(ROUTES[3], &format!("{e}/batches?limit=1&page=2"), 404)
            .await,
        4043
    );
    assert_eq!(
        ex.err(ROUTES[4], &format!("{e}/batches/2"), 404).await,
        4041
    );
    assert_eq!(
        ex.err(ROUTES[5], &format!("{e}/batches/2/ballots"), 404)
            .await,
        4041
    );
    for n in ["x", "-1", "%2B1", "4294967296"] {
        assert_eq!(
            ex.err(ROUTES[4], &format!("{e}/batches/{n}"), 400).await,
            4000,
            "{n}"
        );
    }
    let missing = format!("/elections/{}", "ef".repeat(32));
    assert_eq!(
        ex.err(ROUTES[3], &format!("{missing}/batches"), 404).await,
        4040
    );
    assert_eq!(
        ex.err(ROUTES[4], &format!("{missing}/batches/0"), 404)
            .await,
        4040
    );

    // Ballots: voter 0's first ballot is superseded, voter 2's excluded; the rest counted.
    let flags = |v: &Value| {
        (
            v["superseded"].as_bool().unwrap(),
            v["excluded"].as_bool(),
            v["counted"].as_bool(),
        )
    };
    let p0 = ex.ok(ROUTES[5], &format!("{e}/batches/0/ballots")).await;
    let p1 = ex.ok(ROUTES[5], &format!("{e}/batches/1/ballots")).await;
    let (r0, r1) = (
        p0["ballots"].as_array().unwrap(),
        p1["ballots"].as_array().unwrap(),
    );
    assert_eq!(flags(&r0[0]), (true, Some(false), Some(false)));
    assert_eq!(flags(&r0[1]), (false, Some(false), Some(true)));
    assert_eq!(flags(&r1[0]), (false, Some(false), Some(true)));
    assert_eq!(flags(&r1[1]), (false, Some(true), Some(false)));
    assert_eq!(r0[0]["pkgDigest"], hex32(&org.digest(&b0[0])));
    assert_eq!(r1[1]["castAt"].as_str().unwrap().len(), 20);
    let layout = PackageLayout::new(&org.params);
    assert_eq!(r0[1]["sizeBytes"], layout.public_len());
    let p = ex
        .ok(ROUTES[5], &format!("{e}/batches/0/ballots?limit=1&page=1"))
        .await;
    assert_eq!(p["ballots"][0]["position"], 1);
    assert_eq!(p["pagination"]["totalItems"], 2);
    assert_eq!(
        ex.err(
            ROUTES[5],
            &format!("{e}/batches/0/ballots?limit=1&page=2"),
            404
        )
        .await,
        4043
    );

    // One ballot in full: the public header and the cd_i of each warden.
    let d = org.digest(&b0[0]);
    let b = ex
        .ok(ROUTES[6], &format!("{e}/ballots/{}", hex32(&d)))
        .await;
    let public = org.public(&b0[0]);
    let pkg: Package = parse_package(&org.params, &public.package).unwrap();
    assert_eq!(b["status"], "logged");
    assert_eq!(
        (b["batchNo"].as_u64(), b["position"].as_u64()),
        (Some(0), Some(0))
    );
    assert_eq!(b["voterId"], hex32(&pkg.voter_id));
    assert_eq!(b["nonce"], hex32(&pkg.nonce));
    assert_eq!(b["weight"], "1");
    assert_eq!(b["version"], 8);
    assert_eq!(b["sizeBytes"], public.package.len());
    let cds: Vec<String> = pkg.cds.iter().map(hex32).collect();
    assert_eq!(b["cds"], serde_json::json!(cds));
    assert_eq!(flags(&b), (true, Some(false), Some(false)));
    // After the hub's purge too (SPEC.md "Retention"), a package never logged reads `unknown`.
    let pruned = wait_for(Duration::from_secs(20), || {
        let (ex, e) = (&ex, &e);
        async move { (ex.ok(ROUTES[2], e).await["pruned"] == true).then_some(()) }
    })
    .await;
    assert!(pruned.is_some(), "the finished election is purged");
    let unknown = ex
        .ok(ROUTES[6], &format!("{e}/ballots/{}", "12".repeat(32)))
        .await;
    assert_eq!(unknown, serde_json::json!({"status": "unknown"}));
    assert_eq!(
        ex.err(ROUTES[6], &format!("{e}/ballots/12"), 400).await,
        4002
    );
    assert_eq!(
        ex.err(
            ROUTES[6],
            &format!("{missing}/ballots/{}", "12".repeat(32)),
            404
        )
        .await,
        4040
    );

    // The result, exclusions and (none) complaints.
    let r = ex.ok(ROUTES[7], &format!("{e}/result")).await;
    assert_eq!(r["state"], "finished");
    assert_eq!(r["tally"], serde_json::json!(["2", "1"]));
    assert!(matches!(
        r["consistency"].as_str(),
        Some("consistent" | "no_cross_check")
    ));
    let partials = r["partials"].as_array().unwrap();
    assert!(partials.len() >= 2);
    assert!(
        partials
            .iter()
            .all(|p| p["sums"].as_array().unwrap().len() == 2)
    );
    let x: ExclusionsResponse = c.http.get_ok(&routes::exclusions(&org.eid())).await;
    let set = x.set.unwrap();
    assert_eq!(r["excludedCount"], 1);
    assert_eq!(r["exclusionDigest"], hex32(&set.exclusion_digest));
    assert!(!r["freeze"].is_null() && r["failure"].is_null());
    // The freeze reads with the proofs root the `/v1` freeze serves.
    let f: wardens_protocol::wire::FreezeResponse =
        c.http.get_ok(&routes::freeze(&org.eid())).await;
    let root = f
        .summary
        .unwrap()
        .proofs_root
        .expect("a protocol 14 freeze");
    assert_eq!(r["freeze"]["proofsRoot"], hex32(&root));
    assert_eq!(r["abstains"], serde_json::json!([]));
    let x = ex.ok(ROUTES[8], &format!("{e}/exclusions")).await;
    assert_eq!(
        x["exclusions"],
        serde_json::json!([{"pkgDigest": hex32(&bad)}])
    );
    assert_eq!(
        ex.err(ROUTES[8], &format!("{e}/exclusions?page=1"), 404)
            .await,
        4043
    );
    // Warden 1's complaint against voter 2's package, which its Ready lists.
    let cp = ex.ok(ROUTES[9], &format!("{e}/complaints")).await;
    assert_eq!(cp["pagination"]["totalItems"], 1);
    let m: ManifestResponse = c.http.get_ok(&routes::manifest(&org.eid())).await;
    let detail = ex.ok(ROUTES[2], &e).await;
    assert_eq!(detail["manifestHead"], hex32(&m.manifest.manifest_head));
    assert_eq!(
        detail["proofSuite"],
        serde_json::json!({"suite": "b7c6", "legacy": false})
    );
    assert_eq!(
        (detail["excludedCount"].as_u64(), detail["state"].as_str()),
        (Some(1), Some("finished"))
    );
    assert_eq!(
        (
            detail["ballotCount"].as_u64(),
            detail["voterCount"].as_u64()
        ),
        (Some(4), Some(3))
    );
    // Three voters, one of them excluded: two ballots counted.
    assert_eq!(r["countedCount"], 2);
    let steps: Vec<&str> = detail["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["step"].as_str().unwrap())
        .collect();
    assert_eq!(
        steps,
        ["created", "ready", "closing", "tallying", "finished"]
    );
    let at: Vec<u64> = (detail["timeline"].as_array().unwrap().iter())
        .map(|s| s["at"].as_u64().unwrap())
        .collect();
    assert!(at.windows(2).all(|w| w[0] <= w[1]), "{at:?}");
    // Activity: all four packages, the first cast at `start` in bucket 0; bucket edges follow
    // `from + i·bucketSeconds`.
    for buckets in [1u64, 7, 96] {
        let act = ex
            .ok(MORE_ROUTES[1], &format!("{e}/activity?buckets={buckets}"))
            .await;
        let counts: Vec<u64> = (act["counts"].as_array().unwrap().iter())
            .map(|v| v.as_u64().unwrap())
            .collect();
        assert_eq!(counts.len() as u64, buckets);
        assert_eq!(counts.iter().sum::<u64>(), 4, "{act}");
        assert!(counts[0] >= 1);
        let (from, to, bs) = (
            act["from"].as_u64().unwrap(),
            act["to"].as_u64().unwrap(),
            act["bucketSeconds"].as_u64().unwrap(),
        );
        assert_eq!(from, start);
        assert_eq!(bs, (to - from + 1).div_ceil(buckets));
        let one = |t: u64| ((t - from) / bs) as usize;
        assert!(counts[one(start + 1)] >= 1);
    }
    let default = ex.ok(MORE_ROUTES[1], &format!("{e}/activity")).await;
    assert_eq!(default["counts"].as_array().unwrap().len(), 48);

    // An older package of voter 0 logged after its final one, written as a late re-admission
    // would leave it: rank, not log order, decides.
    let db = rusqlite::Connection::open(c.dir.join("hub.db")).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    let eid = org.eid();
    db.execute(
        "INSERT INTO log_entries (election_id, batch_no, prev_head, d_b, k, cert, log_head, committed_at)
         SELECT election_id, 2, log_head, d_b, 1, cert, log_head, committed_at FROM log_entries
         WHERE election_id = ?1 AND batch_no = 1",
        rusqlite::params![eid.as_slice()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO log_packages (election_id, batch_no, position, pkg_digest, voter_id, nonce,
             cast_at, bytes, body_id, head, pkg_len)
         SELECT election_id, 2, 0, ?2, voter_id, ?3, cast_at - 100, bytes, body_id, head, pkg_len
         FROM log_packages WHERE election_id = ?1 AND batch_no = 1 AND position = 0",
        rusqlite::params![
            eid.as_slice(),
            [0x77u8; 32].as_slice(),
            [0x78u8; 32].as_slice()
        ],
    )
    .unwrap();
    assert_eq!(cast_at(&b1[0]), start + 1);
    let late = ex.ok(ROUTES[5], &format!("{e}/batches/2/ballots")).await;
    assert_eq!(flags(&late["ballots"][0]), (true, Some(false), Some(false)));
    let p1 = ex.ok(ROUTES[5], &format!("{e}/batches/1/ballots")).await;
    assert_eq!(flags(&p1["ballots"][0]), (false, Some(false), Some(true)));
    let late = ex
        .ok(ROUTES[6], &format!("{e}/ballots/{}", "77".repeat(32)))
        .await;
    assert_eq!(late["superseded"], true);
    // Equal cast times: the later log position ranks higher.
    db.execute(
        "UPDATE log_packages SET cast_at = cast_at + 100 WHERE election_id = ?1 AND batch_no = 2",
        rusqlite::params![eid.as_slice()],
    )
    .unwrap();
    let late = ex.ok(ROUTES[5], &format!("{e}/batches/2/ballots")).await;
    assert_eq!(late["ballots"][0]["superseded"], false);
    let p1 = ex.ok(ROUTES[5], &format!("{e}/batches/1/ballots")).await;
    assert_eq!(p1["ballots"][0]["superseded"], true);
    drop(db);
    c.kill().await;
}

/// The description, activity and warden routes of a live election with logged ballots hold
/// none of its ciphertexts, which the hub stores meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_description_activity_and_warden_routes_hold_no_ciphertext() {
    let c = Cluster::start("explorer_private_more", 3, |_| {}).await;
    let mut org = Org::new(331, &ElectionSpec::new(3, 2, 2, 1, 2));
    let doc = br#"{"title":"private"}"#;
    org.params.organizer_nonce = wardens_protocol::metadata::metadata_nonce(doc);
    org.params.election_id = wardens_protocol::params::compute_election_id(
        &org.params.organizer_pk,
        &org.params.organizer_nonce,
    );
    let vks = c.ready(&mut org).await;
    assert_eq!(
        c.http
            .post(&routes::metadata(&org.eid()), doc.to_vec())
            .await
            .0,
        200
    );
    let b = vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[0])];
    c.http
        .submit_logged(&org.params, &org.batch(b.clone()))
        .await;
    let ex = Explorer::new(c.addr()).await;
    let e = format!("/elections/{}", hex32(&org.eid()));
    let mut bodies = vec![ex.raw(&format!("{e}/metadata")).await];
    for (route, path) in [
        (MORE_ROUTES[1], format!("{e}/activity")),
        (MORE_ROUTES[2], format!("/wardens/{}", hex32(&wid(0)))),
    ] {
        bodies.push(ex.get(route, &path).await);
    }
    assert!(bodies.iter().all(|a| a.status == 200));
    let db = rusqlite::Connection::open(c.dir.join("hub.db")).unwrap();
    let stored: i64 = db
        .query_row(
            "SELECT count(*) FROM cts WHERE election_id = ?1",
            [org.eid().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, 6, "the ciphertexts are live");
    for a in &bodies {
        let text = String::from_utf8_lossy(&a.raw);
        for ct in b.iter().flat_map(|x| (1..=3u8).map(|i| org.ct(x, i))) {
            let ct = ct.as_bytes().to_vec();
            let lower: String = ct.iter().map(|x| format!("{x:02x}")).collect();
            assert!(!text.contains(&lower) && !text.contains(&lower.to_uppercase()));
            assert!(!a.raw.windows(ct.len()).any(|w| w == ct.as_slice()));
        }
    }
    c.kill().await;
}

/// A query over the work budget answers 5031 and is not retried (SPEC.md "Explorer API").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_activity_read_over_the_work_budget_answers_5031() {
    let c = Cluster::start("explorer_activity_budget", 3, |cfg| {
        cfg.explorer_work_budget = 1;
    })
    .await;
    let mut org = Org::new(321, &ElectionSpec::new(3, 2, 2, 2, 2));
    let vks = c.ready(&mut org).await;
    // Many logged rows, written directly: the bucket query has to read them all.
    let db = rusqlite::Connection::open(c.dir.join("hub.db")).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    let eid = org.eid();
    db.execute(
        "INSERT INTO log_entries (election_id, batch_no, prev_head, d_b, k, cert, log_head, committed_at)
         VALUES (?1, 0, x'00', x'00', 1, x'00', x'00', 0)",
        rusqlite::params![eid.as_slice()],
    )
    .unwrap();
    for i in 0u32..5_000 {
        let mut d = [0u8; 32];
        d[..4].copy_from_slice(&i.to_le_bytes());
        db.execute(
            "INSERT INTO log_packages (election_id, batch_no, position, pkg_digest, voter_id, nonce, cast_at, bytes)
             VALUES (?1, 0, ?2, ?3, ?3, ?3, ?4, x'00')",
            rusqlite::params![eid.as_slice(), i, d.as_slice(), vks.params.start as i64],
        )
        .unwrap();
    }
    drop(db);
    let ex = Explorer::new(c.addr()).await;
    let id = hex32(&eid);
    // `raw`: `get` expects the `Retry-After` of a 5030.
    let a = ex.raw(&format!("/elections/{id}/activity")).await;
    assert_eq!((a.status, a.code()), (503, 5031));
    assert!(a.retry_after.is_none());
    // Kill counterpart: the same read under the default budget answers.
    let dir = c.dir.clone();
    c.kill().await;
    let mut cfg = hub_config(&dir, 3);
    cfg.explorer_work_budget = wardens_hub::explorer::DEFAULT_WORK_BUDGET;
    let h = start_hub(cfg).await;
    let ex = Explorer::new(h.addr).await;
    let act = ex
        .ok(
            MORE_ROUTES[1],
            &format!("/elections/{id}/activity?buckets=1"),
        )
        .await;
    assert_eq!(act["counts"], serde_json::json!([5000]));
    h.kill().await;
}

/// Accepts every ballot proof.
struct AnyProof;

impl ProofCheck for AnyProof {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        _: u64,
        _: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        Ok(())
    }
}

/// Accepts every complaint proof.
struct AnyComplaint;

impl ComplaintVerifier for AnyComplaint {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &Ciphertext,
        _: &Digest,
        _: &ComplaintClaim,
        _: &[u8],
    ) -> Result<(), ComplaintError> {
        Ok(())
    }
}

/// AC3: a live verified election with logged, quarantined, rejected, queued and refused
/// packages and stored complaints: no explorer answer holds any of their ciphertexts, hex in
/// either case or raw, while the hub still stores them. Complaints of quarantine-only packages
/// are not listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_explorer_answer_holds_a_ciphertext() {
    let c = Cluster::start("explorer_private", 4, |cfg| {
        cfg.validator = with_policies(AnyProof);
        cfg.complaint_verifier = Arc::new(AnyComplaint);
        // Room for the two held packages and, later, one more: the next is refused.
        cfg.max_quarantine = 2;
        cfg.timeouts.ack_timeout = sc(Duration::from_secs(30));
        cfg.timeouts.nack_grace = sc(Duration::from_secs(20));
    })
    .await;
    for w in &c.wardens {
        w.set_behavior(|b| b.ready = false);
    }
    let mut org = Org::new(321, &ElectionSpec::new(4, 2, 3, 1, 8));
    let vks = c.ready(&mut org).await;
    let mut ballot = |v: usize| {
        let mut e = org.ballot(&vks, v, &[1]);
        e.validity_proof = Some(vec![1]);
        e
    };
    let b: Vec<BallotEnvelope> = (0..4).map(&mut ballot).collect();
    let later: Vec<BallotEnvelope> = (4..7).map(&mut ballot).collect();
    c.http
        .submit_logged(&org.params, &org.batch(b[..2].to_vec()))
        .await;
    let held: Vec<Digest> = b[2..].iter().map(|e| org.digest(e)).collect();
    for w in &c.wardens[..2] {
        let held = held.clone();
        w.set_behavior(|x| x.nack = held);
    }
    let r = c
        .http
        .submit_settled(&org.params, &org.batch(b[2..].to_vec()))
        .await;
    assert!(
        r.statuses
            .iter()
            .all(|s| matches!(s, wardens_protocol::wire::PackageStatus::Quarantined { .. })),
        "both held: {:?}",
        r.statuses
    );
    for w in &c.wardens[..2] {
        w.set_behavior(|x| x.nack = Vec::new());
    }
    // Warden 1 rejects package 3 and complains about logged package 0.
    let blob =
        |e: &BallotEnvelope| encode_complaint(&ComplaintClaim::Malformed, &org.ct(e, 1), &[7]);
    for e in [&b[3], &b[0]] {
        let up = upload(org.eid(), 1, org.digest(e), blob(e));
        assert_eq!(c.wardens[0].send_initiated(up).await, Some(HubToWarden::Ok));
    }
    let status = |e: &BallotEnvelope| {
        let path = routes::package(&org.eid(), &org.digest(e));
        let http = c.http.clone();
        async move { decode::<wardens_protocol::wire::PackageStatus>(&http.get(&path).await.1) }
    };
    assert!(matches!(
        status(&b[3]).await,
        Ok(wardens_protocol::wire::PackageStatus::Rejected { .. })
    ));

    let ex = Explorer::new(c.addr()).await;
    let id = hex32(&org.eid());
    let e = format!("/elections/{id}");
    let d: Vec<String> = b.iter().map(|x| hex32(&org.digest(x))).collect();
    let mut answers: Vec<(&str, String)> = vec![
        (ROUTES[0], "/info".into()),
        (ROUTES[1], "/elections".into()),
        (ROUTES[2], e.clone()),
        (ROUTES[3], format!("{e}/batches")),
        (ROUTES[4], format!("{e}/batches/0")),
        (ROUTES[5], format!("{e}/batches/0/ballots")),
        (ROUTES[7], format!("{e}/result")),
        (ROUTES[8], format!("{e}/exclusions")),
        (ROUTES[9], format!("{e}/complaints")),
        (ROUTES[10], "/wardens".into()),
        (ROUTES[11], format!("/search?q={id}")),
    ];
    for x in &d {
        answers.push((ROUTES[6], format!("{e}/ballots/{x}")));
        answers.push((ROUTES[11], format!("/search?q={id}/{x}")));
    }
    let mut bodies = Vec::new();
    for (route, path) in &answers {
        let a = ex.get(route, path).await;
        assert_eq!(a.status, 200, "{path}: {}", a.body);
        bodies.push((path.clone(), a.raw, a.body));
    }
    let doc = ex.raw("/openapi.json").await;
    bodies.push(("/openapi.json".into(), doc.raw, doc.body));
    // The body route too: a stored body is the envelope and its proof, never a ciphertext.
    for (i, x) in b.iter().enumerate() {
        let hash = wardens_protocol::body::body_hash(
            &wardens_protocol::body::body_bytes(&org.public(x)).unwrap(),
        );
        let (status, raw) = c.http.get(&routes::body(&org.eid(), &hash)).await;
        assert!(status == 200 || status == 404, "body {i}: {status}");
        if i < 2 {
            assert_eq!(status, 200, "a logged body is served");
        }
        bodies.push((format!("body route {i}"), raw, Value::Null));
    }
    let covered: BTreeSet<&str> = answers
        .iter()
        .map(|(r, _)| *r)
        .chain([ROUTES[12]])
        .collect();
    assert_eq!(
        covered,
        ROUTES.iter().copied().collect(),
        "every route is scanned"
    );

    // The ciphertexts are live in the hub's store while none is served.
    let db = rusqlite::Connection::open(c.dir.join("hub.db")).unwrap();
    let stored: i64 = db
        .query_row(
            "SELECT count(*) FROM cts WHERE election_id = ?1",
            [org.eid().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(stored >= 8, "{stored} ciphertexts stored");
    let cts: Vec<Vec<u8>> = b
        .iter()
        .flat_map(|x| (1..=4u8).map(|i| org.ct(x, i).as_bytes().to_vec()))
        .collect();
    for (path, raw, _) in &bodies {
        let text = String::from_utf8_lossy(raw);
        for ct in &cts {
            let lower: String = ct.iter().map(|x| format!("{x:02x}")).collect();
            assert!(
                !text.contains(&lower) && !text.contains(&lower.to_uppercase()),
                "{path}"
            );
            assert!(!raw.windows(ct.len()).any(|w| w == ct.as_slice()), "{path}");
        }
    }

    // What the statuses and lists show.
    let get = |path: &str| bodies.iter().find(|(p, _, _)| p == path).unwrap().2.clone();
    assert_eq!(get(&format!("{e}/ballots/{}", d[0]))["status"], "logged");
    assert_eq!(
        get(&format!("{e}/ballots/{}", d[2]))["status"],
        "quarantined"
    );
    let rejected = get(&format!("{e}/ballots/{}", d[3]));
    assert_eq!(rejected["status"], "rejected");
    assert_eq!(rejected["rejectedBy"], 1);
    assert_eq!(
        rejected["complaintProofDigest"],
        hex32(&complaint_digest(&blob(&b[3])))
    );
    let complaints = get(&format!("{e}/complaints"));
    assert_eq!(
        complaints["complaints"],
        serde_json::json!([{
            "index": 1,
            "pkgDigest": d[0],
            "proofDigest": hex32(&complaint_digest(&blob(&b[0]))),
            "kind": "malformed",
            "packageStatus": "logged",
        }])
    );
    let detail = get(&e);
    assert_eq!(
        (
            detail["quarantinedCount"].as_u64(),
            detail["complaintCount"].as_u64()
        ),
        (Some(1), Some(1))
    );
    for x in &d[2..] {
        let hits = get(&format!("/search?q={id}/{x}"))["hits"].clone();
        assert_eq!(
            hits[1]["type"], "ballot",
            "a held or rejected receipt is found"
        );
    }
    let result = get(&format!("{e}/result"));
    assert!(result["tally"].is_null() && result["excludedCount"].is_null());

    // SPEC.md "Ingest queue": one package refused out of the queue (the quarantine has room for
    // one more held package, the second NACKed one is refused) and one queued (every warden is
    // silent on it), its ciphertexts live in `cts`.
    let ds: Vec<Digest> = later.iter().map(|x| org.digest(x)).collect();
    for w in &c.wardens[..2] {
        let nack = ds[1..].to_vec();
        w.set_behavior(|x| x.nack = nack);
    }
    let r = c
        .http
        .submit_settled(&org.params, &org.batch(later[1..].to_vec()))
        .await;
    // Which NACKed package takes the last quarantine slot depends on the order the NACKs arrive.
    use wardens_protocol::wire::{AdmissionError, PackageStatus};
    let full = |s: &PackageStatus| {
        matches!(
            s,
            PackageStatus::Refused {
                error: AdmissionError::QuarantineFull,
                ..
            }
        )
    };
    let at = |f: &dyn Fn(&PackageStatus) -> bool| r.statuses.iter().position(f).map(|i| i + 1);
    let (Some(ri), Some(hi)) = (
        at(&full),
        at(&|s| matches!(s, PackageStatus::Quarantined { .. })),
    ) else {
        panic!("{:?}", r.statuses)
    };
    for w in &c.wardens {
        let silent = vec![ds[0]];
        w.set_behavior(|x| x.silent_for = silent);
    }
    c.http.submit(&org.batch(later[..1].to_vec())).await;
    let ex = Explorer::new(c.addr()).await;
    let mut seen = Vec::new();
    for (i, x) in ds.iter().enumerate() {
        let path = format!("{e}/ballots/{}", hex32(x));
        let a = ex.get(ROUTES[6], &path).await;
        assert_eq!(a.status, 200, "{path}: {}", a.body);
        seen.push((i, a.body["status"].clone()));
        let text = String::from_utf8_lossy(&a.raw).into_owned();
        let d = ex.get(ROUTES[2], &e).await;
        let detail_text = String::from_utf8_lossy(&d.raw).into_owned();
        for v in &later {
            for ct in (1..=4u8).map(|i| org.ct(v, i).as_bytes().to_vec()) {
                let lower: String = ct.iter().map(|x| format!("{x:02x}")).collect();
                for t in [&text, &detail_text] {
                    assert!(!t.contains(&lower) && !t.contains(&lower.to_uppercase()));
                }
                assert!(!a.raw.windows(ct.len()).any(|w| w == ct.as_slice()));
                assert!(!d.raw.windows(ct.len()).any(|w| w == ct.as_slice()));
            }
        }
    }
    let mut want = vec![
        (0, serde_json::json!("queued")),
        (hi, serde_json::json!("quarantined")),
        (ri, serde_json::json!("refused")),
    ];
    want.sort_by_key(|w| w.0);
    assert_eq!(seen, want);
    let queued = ex
        .get(ROUTES[6], &format!("{e}/ballots/{}", hex32(&ds[0])))
        .await;
    assert!(queued.body["position"].is_u64() && queued.body["since"].is_string());
    let refused = ex
        .get(ROUTES[6], &format!("{e}/ballots/{}", hex32(&ds[ri])))
        .await;
    assert_eq!(refused.body["reason"], "QuarantineFull");
    let detail = ex.get(ROUTES[2], &e).await.body;
    assert_eq!(detail["queuedCount"].as_u64(), Some(1));
    assert!(detail["oldestQueuedAgeMs"].is_u64());
    let live: i64 = db
        .query_row(
            "SELECT count(*) FROM cts WHERE election_id = ?1 AND pkg_digest = ?2",
            rusqlite::params![org.eid().as_slice(), ds[0].as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(live, 4, "the queued package's ciphertexts are live");
    c.kill().await;
}

/// SPEC.md "Sizing under load": `GET /metrics` reports a logged batch's phases in order, and each
/// member's offer push (bytes, time queued and writing) and its ack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_report_batch_phases_and_member_pushes() {
    let c = Cluster::start("explorer_metrics", 3, |_| {}).await;
    let mut org = Org::new(301, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let ballot = org.ballot(&vks, 0, &[1]);
    c.http
        .submit_logged(&org.params, &org.batch(vec![ballot]))
        .await;
    let ex = Explorer::new(c.addr()).await;
    let m = wait_for(Duration::from_secs(10), || {
        let ex = &ex;
        async move {
            let m = ex.ok(MORE_ROUTES[3], "/metrics").await;
            (m["batches"].as_array().unwrap().len() == 1).then_some(m)
        }
    })
    .await
    .expect("the batch is in the metrics");
    let b = &m["batches"][0];
    assert_eq!(b["electionId"], hex(&org.eid()));
    assert_eq!((b["batchNo"].as_u64(), b["k"].as_u64()), (Some(0), Some(1)));
    let at = |k: &str| b[k].as_u64().unwrap();
    let phases = [
        at("formedMs"),
        at("offeredMs"),
        at("firstAckMs"),
        at("quorumMs"),
        at("committedMs"),
    ];
    assert!(phases.windows(2).all(|w| w[0] <= w[1]), "{phases:?}");
    let members = m["members"].as_array().unwrap();
    assert_eq!(members.len(), 3);
    for (i, t) in members.iter().enumerate() {
        assert_eq!(t["pushes"], 1, "{t}");
        assert!(t["bytes"].as_u64().unwrap() > 0, "{t}");
        let p = &m["pushes"][i][0];
        assert_eq!((p["batchNo"].as_u64(), &p["bytes"]), (Some(0), &t["bytes"]));
    }
    let acks: u64 = members.iter().map(|t| t["acks"].as_u64().unwrap()).sum();
    assert_eq!(acks, at("acks"));
    // SPEC.md "Ingest queue", Storage: the writer's holds and the one body stored.
    let w = &m["writer"];
    assert_eq!(w["commitHold"]["count"], 1, "{w}");
    assert!(w["enqueueHold"]["count"].as_u64().unwrap() >= 1, "{w}");
    assert_eq!(
        (w["bodyRows"].as_u64(), w["bodyCorruptTotal"].as_u64()),
        (Some(1), Some(0))
    );
    assert!(w["bodyBytes"].as_u64().unwrap() > 0, "{w}");
    assert_eq!(w["walForcedCheckpoints"], 0, "{w}");
    assert!(w["walCheckpoints"].is_u64(), "{w}");
    assert_eq!(w["walRestarts"], 0, "{w}");
    c.kill().await;
}

/// Gate G2: an idle hub runs no checkpoint job: below its bounds the task finds nothing due. A
/// start owes one truncation, and a new file's first vacuum pass, which gives back pages, another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_hub_runs_no_checkpoint_job() {
    let c = Cluster::start("explorer_idle_wal", 3, |_| {}).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let ex = Explorer::new(c.addr()).await;
    let m = ex.ok(MORE_ROUTES[3], "/metrics").await;
    let w = &m["writer"];
    assert!(w["walCheckpoints"].as_u64().unwrap() <= 2, "{w}");
    assert_eq!(
        (
            &w["walTruncateOwedMs"],
            &w["walRestarts"],
            &w["walForcedCheckpoints"]
        ),
        (&0.into(), &0.into(), &0.into()),
        "{w}"
    );
    c.kill().await;
}
