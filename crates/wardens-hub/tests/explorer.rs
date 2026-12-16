//! The JSON explorer API (SPEC.md "Explorer API"): every answer is checked against the served
//! OpenAPI document; strict input, pagination edges, the u64 vector past 2^53, CORS on its
//! errors and bounded admission.
mod common;

use common::explorer::{Explorer, PREFIX};
use common::*;
use serde_json::Value;
use wardens_protocol::ceremony::{VerifiedKeySet, key_set_digest};
use wardens_protocol::wire::{BatchCommittedResponse, hex32, routes};

/// A legitimate packed lane maximum that an f64 rounds to ...464 (SPEC.md "Explorer API").
const MAX_VALUE: u64 = 76_861_433_640_456_465;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A census election (older, `MAX_VALUE`, one batch of two ballots) and a CSP election.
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
    census.params.max_value = MAX_VALUE;
    let vks = c.ready(&mut census).await;
    let mut csp = Org::new_csp(302, &ElectionSpec::new(3, 2, 2, 1, 2), 10);
    c.ready(&mut csp).await;
    let b = [
        census.ballot(&vks, 0, &[1, 2]),
        census.ballot(&vks, 1, &[0, 1]),
    ];
    let logged = [census.digest(&b[0]), census.digest(&b[1])];
    let _: BatchCommittedResponse = c
        .http
        .post_ok(&routes::batches(&census.eid()), &census.batch(b.to_vec()))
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
    assert_eq!(info["protocolVersion"], 10);
    assert_eq!(info["envelopeVersion"], 2);
    assert_eq!(info["hubSchemaVersion"], 16);
    assert_eq!(info["verified"], false);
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
    assert_eq!(e["maxValue"], MAX_VALUE.to_string());
    assert!(
        String::from_utf8_lossy(&serde_json::to_vec(&all).unwrap())
            .contains("\"76861433640456465\"")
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
    assert_eq!(d["params"]["maxValue"], MAX_VALUE.to_string());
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
