//! CORS (SPEC.md "CORS"): the read routes carry the headers for the configured origins, their
//! errors and preflights included; the POSTs, the WebSocket upgrade and a hub without
//! `cors_origins` carry none. The policy route answers 404 without a policy source.
mod common;

use std::sync::Arc;

use common::*;
use reqwest::Method;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use wardens_hub::HubConfig;
use wardens_protocol::wire::{ApiError, ErrorCode, decode, routes};

const ORIGIN: &str = "http://explorer.test";

async fn hub(name: &str, tweak: impl FnOnce(&mut HubConfig)) -> wardens_hub::HubHandle {
    let mut cfg = hub_config(&tmpdir(name), 1);
    tweak(&mut cfg);
    start_hub(cfg).await
}

/// `(status, access-control-allow-origin)` of `method path` sent with `Origin: origin`.
async fn cors_of(
    addr: std::net::SocketAddr,
    method: Method,
    path: &str,
    origin: &str,
    extra: &[(&str, &str)],
) -> (u16, Option<String>, reqwest::header::HeaderMap) {
    let mut req = reqwest::Client::new()
        .request(method, format!("http://{addr}{path}"))
        .header("origin", origin);
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    let r = req.send().await.unwrap();
    let acao = r
        .headers()
        .get("access-control-allow-origin")
        .map(|v| v.to_str().unwrap().to_string());
    (r.status().as_u16(), acao, r.headers().clone())
}

/// The response headers of a WebSocket upgrade of the session route sent with an `Origin`.
async fn upgrade_headers(addr: std::net::SocketAddr) -> reqwest::header::HeaderMap {
    let mut req = format!("ws://{addr}{}", routes::SESSION)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert("origin", ORIGIN.parse().unwrap());
    let (_ws, resp) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mut out = reqwest::header::HeaderMap::new();
    for (k, v) in resp.headers() {
        out.insert(
            reqwest::header::HeaderName::from_bytes(k.as_str().as_bytes()).unwrap(),
            reqwest::header::HeaderValue::from_bytes(v.as_bytes()).unwrap(),
        );
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_routes_carry_cors_headers_for_the_configured_origin_only() {
    let h = hub("cors_on", |c| c.cors_origins = vec![ORIGIN.into()]).await;
    let a = h.addr;
    let unknown = routes::election(&[7; 32]);

    let (s, acao, headers) = cors_of(a, Method::GET, routes::WARDENS, ORIGIN, &[]).await;
    assert_eq!((s, acao.as_deref()), (200, Some(ORIGIN)));
    let exposed = headers["access-control-expose-headers"].to_str().unwrap();
    assert!(exposed.contains("retry-after"), "{exposed}");
    assert!(headers.get("access-control-allow-credentials").is_none());
    for path in [unknown.as_str(), "/v1/nope", routes::HEALTH] {
        let (s, acao, _) = cors_of(a, Method::GET, path, ORIGIN, &[]).await;
        assert_eq!(acao.as_deref(), Some(ORIGIN), "GET {path} ({s})");
    }
    let (s, acao, _) = cors_of(a, Method::GET, &unknown, ORIGIN, &[]).await;
    assert_eq!((s, acao.as_deref()), (404, Some(ORIGIN)));

    let preflight = [("access-control-request-method", "GET")];
    let (s, acao, headers) = cors_of(a, Method::OPTIONS, &unknown, ORIGIN, &preflight).await;
    assert_eq!((s, acao.as_deref()), (200, Some(ORIGIN)));
    assert_eq!(headers["access-control-max-age"], "600");
    let methods = headers["access-control-allow-methods"].to_str().unwrap();
    assert!(
        methods.contains("GET") && !methods.contains("POST"),
        "{methods}"
    );

    // Another origin gets nothing.
    let (s, acao, _) = cors_of(a, Method::GET, routes::WARDENS, "http://evil.test", &[]).await;
    assert_eq!((s, acao), (200, None));

    // The write router: a POST response and the WebSocket upgrade carry no CORS header.
    for path in [routes::ELECTIONS.to_string(), routes::batches(&[7; 32])] {
        let (s, acao, _) = cors_of(a, Method::POST, &path, ORIGIN, &[]).await;
        assert!(s >= 400, "POST {path}: {s}");
        assert_eq!(acao, None, "POST {path}");
    }
    let headers = upgrade_headers(a).await;
    assert!(headers.get("access-control-allow-origin").is_none());
    h.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn any_origin_and_no_flag() {
    let h = hub("cors_any", |c| c.cors_origins = vec!["*".into()]).await;
    let (_, acao, _) = cors_of(h.addr, Method::GET, routes::WARDENS, ORIGIN, &[]).await;
    assert_eq!(acao.as_deref(), Some("*"));
    h.kill().await;

    let h = hub("cors_off", |_| {}).await;
    let preflight = [("access-control-request-method", "GET")];
    for (method, extra) in [(Method::GET, &[][..]), (Method::OPTIONS, &preflight[..])] {
        let (_, acao, headers) = cors_of(h.addr, method, routes::WARDENS, ORIGIN, extra).await;
        assert_eq!(acao, None);
        assert!(headers.get("access-control-allow-methods").is_none());
    }
    h.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_origin_list_refuses_to_start() {
    for origins in [
        vec!["*", ORIGIN],
        vec!["http://explorer.test/"],
        vec!["explorer.test"],
    ] {
        let mut cfg = hub_config(&tmpdir("cors_bad"), 1);
        cfg.cors_origins = origins.iter().map(|o| o.to_string()).collect();
        let e = wardens_hub::run(cfg).await.err().expect("refused");
        assert!(e.to_string().contains("cors origin"), "{e}");
    }
    let mut cfg = hub_config(&tmpdir("cors_bad"), 1);
    cfg.heavy_reads = 0;
    assert!(wardens_hub::run(cfg).await.is_err());
}

/// The policy route serves the source's bytes, 404 without a source or a policy, 400 on a bad
/// id, 500 over the size cap; it is a read route, under CORS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_policy_route_serves_its_source_only() {
    let stock = hub("policy_stock", |_| {}).await;
    let http = Http::new(stock.addr);
    let (s, b) = http.get(&routes::policy(&[1; 32])).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (404, ErrorCode::NotFound)
    );
    let (s, _) = http.get("/v1/elections/xyz/policy").await;
    assert_eq!(s, 400);
    stock.kill().await;

    let h = hub("policy_source", |c| {
        c.cors_origins = vec![ORIGIN.into()];
        c.policy_source = Some(Arc::new(|id: &[u8; 32]| match id[0] {
            1 => Some(vec![0xAB; 100]),
            2 => Some(vec![0; wardens_hub::api::MAX_POLICY_BYTES + 1]),
            _ => None,
        }));
    })
    .await;
    let http = Http::new(h.addr);
    let (s, acao, headers) =
        cors_of(h.addr, Method::GET, &routes::policy(&[1; 32]), ORIGIN, &[]).await;
    assert_eq!((s, acao.as_deref()), (200, Some(ORIGIN)));
    assert_eq!(headers["content-type"], "application/octet-stream");
    assert_eq!(
        http.get(&routes::policy(&[1; 32])).await,
        (200, vec![0xAB; 100])
    );
    let (s, b) = http.get(&routes::policy(&[3; 32])).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (404, ErrorCode::NotFound)
    );
    let (s, b) = http.get(&routes::policy(&[2; 32])).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (500, ErrorCode::Internal)
    );
    h.kill().await;
}
