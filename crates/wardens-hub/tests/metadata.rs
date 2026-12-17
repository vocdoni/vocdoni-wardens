//! `POST` and `GET /v1/elections/{id}/metadata` (SPEC.md "Election metadata"): only the bytes
//! whose hash is the organizer nonce are stored, once; the checks run cheapest first; the
//! explorer serves the same bytes and the list shows the title.
mod common;

use common::*;
use serde_json::Value;
use wardens_protocol::metadata::{MAX_METADATA_BYTES, metadata_nonce};
use wardens_protocol::params::compute_election_id;
use wardens_protocol::wire::{ApiError, ErrorCode, decode, hex32, routes};

const ORIGIN: &str = "http://app.test";

/// `org` with the nonce of `doc`, so `doc` is its description.
fn describe(org: &mut Org, doc: &[u8]) {
    org.params.organizer_nonce = metadata_nonce(doc);
    org.params.election_id =
        compute_election_id(&org.params.organizer_pk, &org.params.organizer_nonce);
}

/// `(status, ApiError if any, allow-origin)` of a JSON POST from `ORIGIN`.
async fn post(
    addr: std::net::SocketAddr,
    path: &str,
    body: Vec<u8>,
) -> (u16, Option<ApiError>, Option<String>) {
    let r = reqwest::Client::new()
        .post(format!("http://{addr}{path}"))
        .header("origin", ORIGIN)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    let acao = r
        .headers()
        .get("access-control-allow-origin")
        .map(|v| v.to_str().unwrap().to_string());
    let b = r.bytes().await.unwrap();
    (
        status,
        decode::<ApiError>(&b).ok().filter(|_| status != 200),
        acao,
    )
}

async fn json(r: reqwest::Response) -> Value {
    serde_json::from_slice(&r.bytes().await.unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_description_is_stored_once_for_its_nonce_and_checked_cheap_first() {
    let c = Cluster::start("metadata_post", 3, |cfg| {
        cfg.cors_write_origins = vec![ORIGIN.into()];
    })
    .await;
    let a = c.addr();
    let doc = br#"{"v":1,"title":"Board 2027","questions":[]}"#.to_vec();
    let mut org = Org::new(401, &ElectionSpec::new(3, 2, 2, 2, 2));
    describe(&mut org, &doc);
    c.ready(&mut org).await;
    let path = routes::metadata(&org.eid());
    let code = |r: &(u16, Option<ApiError>, Option<String>)| {
        (
            r.0,
            r.1.as_ref()
                .map(|e| (e.code, e.detail.split(':').next().unwrap().to_string())),
        )
    };

    // Id syntax, then the election, then the size, then the hash, then the JSON object.
    let r = post(a, "/v1/elections/xyz/metadata", doc.clone()).await;
    assert_eq!(r.0, 400);
    let big = vec![b' '; MAX_METADATA_BYTES + 1];
    let r = post(a, &routes::metadata(&[0xEE; 32]), big.clone()).await;
    assert_eq!(
        code(&r).1.unwrap().0,
        ErrorCode::NotFound,
        "lookup before size"
    );
    let r = post(a, &path, big).await;
    assert_eq!((r.0, r.1.unwrap().code), (413, ErrorCode::BodyTooLarge));
    let r = post(a, &path, b"not json".to_vec()).await;
    assert_eq!(
        code(&r),
        (409, Some((ErrorCode::Conflict, "metadata_mismatch".into()))),
        "hash before JSON"
    );
    for (seed, body) in [(402, b"[1]".to_vec()), (403, b"\xff{}".to_vec())] {
        let mut other = Org::new(seed, &ElectionSpec::new(3, 2, 2, 2, 2));
        describe(&mut other, &body);
        c.ready(&mut other).await;
        let r = post(a, &routes::metadata(&other.eid()), body).await;
        assert_eq!((r.0, r.1.unwrap().code), (400, ErrorCode::BadRequest));
    }

    // Nothing stored yet; then stored, and the same bytes again succeed.
    assert_eq!(c.http.get(&path).await.0, 404);
    let r = post(a, &path, doc.clone()).await;
    assert_eq!(r.0, 200);
    assert_eq!(r.2.as_deref(), Some(ORIGIN), "write CORS");
    assert_eq!(post(a, &path, doc.clone()).await.0, 200);
    let got = reqwest::get(format!("http://{a}{path}")).await.unwrap();
    assert_eq!(got.headers()["content-type"], "application/json");
    assert_eq!(got.bytes().await.unwrap().to_vec(), doc);

    // The explorer serves the same bytes; the list shows the title, unchecked.
    let ex = format!("http://{a}/explorer/v1/elections");
    let id = hex32(&org.eid());
    let served = reqwest::get(format!("{ex}/{id}/metadata")).await.unwrap();
    assert_eq!(served.status().as_u16(), 200);
    assert_eq!(served.bytes().await.unwrap().to_vec(), doc);
    let missing = reqwest::get(format!("{ex}/{}/metadata", hex32(&[0xEE; 32])))
        .await
        .unwrap();
    assert_eq!(json(missing).await["code"], 4040);
    let list = json(reqwest::get(format!("{ex}?limit=100")).await.unwrap()).await;
    let title = |eid: &[u8; 32]| {
        list["elections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["electionId"] == hex32(eid))
            .unwrap()["title"]
            .clone()
    };
    assert_eq!(title(&org.eid()), "Board 2027");
    c.kill().await;
}

/// The list title is the document's only if it is plain text of at most 120 characters.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_title_that_is_not_plain_text_lists_as_null() {
    let c = Cluster::start("metadata_title", 3, |_| {}).await;
    let docs = [
        (411, r#"{"title":"a\u202eb"}"#.to_string(), Value::Null),
        (
            412,
            format!(r#"{{"title":"{}"}}"#, "x".repeat(121)),
            Value::Null,
        ),
        (413, r#"{"title":7}"#.to_string(), Value::Null),
        (
            414,
            format!(r#"{{"title":"{}"}}"#, "é".repeat(120)),
            "é".repeat(120).into(),
        ),
    ];
    let mut ids = Vec::new();
    for (seed, doc, _) in &docs {
        let mut org = Org::new(*seed, &ElectionSpec::new(3, 2, 2, 2, 2));
        describe(&mut org, doc.as_bytes());
        c.ready(&mut org).await;
        let (s, _) = c
            .http
            .post(&routes::metadata(&org.eid()), doc.clone().into_bytes())
            .await;
        assert_eq!(s, 200, "{doc}");
        ids.push(org.eid());
    }
    for ((_, doc, want), eid) in docs.iter().zip(&ids) {
        let url = format!("http://{}/explorer/v1/elections/{}", c.addr(), hex32(eid));
        let d = json(reqwest::get(url).await.unwrap()).await;
        assert_eq!(&d["title"], want, "{doc}");
    }
    c.kill().await;
}
