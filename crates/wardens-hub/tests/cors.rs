//! CORS (SPEC.md "CORS"): the read routes carry the headers for the configured origins, their
//! errors and preflights included; the POSTs, the WebSocket upgrade and a hub without
//! `cors_origins` carry none. The policy route answers 404 without a policy source.
mod common;

use std::time::Duration;

use common::*;
use reqwest::Method;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use wardens_hub::HubConfig;
use wardens_protocol::wire::{
    ApiError, ErrorCode, MAX_BODY_BYTES, PROTOCOL_HEADER, PROTOCOL_VERSION, decode, encode, routes,
};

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

/// SPEC.md "CORS", body ranges: a preflight that asks for `Range` on a GET is allowed, and a
/// ranged answer exposes `Content-Range` and `Accept-Ranges` to the page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_routes_allow_range_and_expose_its_headers() {
    let h = hub("cors_range", |c| c.cors_origins = vec![ORIGIN.into()]).await;
    let path = routes::body(&[7; 32], &[8; 32]);
    let preflight = [
        ("access-control-request-method", "GET"),
        ("access-control-request-headers", "range"),
    ];
    let (s, acao, headers) = cors_of(h.addr, Method::OPTIONS, &path, ORIGIN, &preflight).await;
    assert_eq!((s, acao.as_deref()), (200, Some(ORIGIN)));
    let allow = headers["access-control-allow-headers"].to_str().unwrap();
    assert!(allow.to_ascii_lowercase().contains("range"), "{allow}");
    let range = [("range", "bytes=10-")];
    let (_, acao, headers) = cors_of(h.addr, Method::GET, &path, ORIGIN, &range).await;
    assert_eq!(acao.as_deref(), Some(ORIGIN));
    let exposed = headers["access-control-expose-headers"]
        .to_str()
        .unwrap()
        .to_ascii_lowercase();
    for name in ["retry-after", "content-range", "accept-ranges"] {
        assert!(exposed.contains(name), "{name} in {exposed}");
    }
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

/// The policy route serves the policy an election was created with, 404 for an unknown
/// election, 400 on a bad id; it is a read route, under CORS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_policy_route_serves_the_stored_policy() {
    let c = Cluster::start("policy_route", 3, |cfg| {
        cfg.cors_origins = vec![ORIGIN.into()];
    })
    .await;
    let mut org = Org::new(81, &ElectionSpec::new(3, 2, 2, 2, 3));
    c.ready(&mut org).await;
    let (s, acao, headers) = cors_of(
        c.addr(),
        Method::GET,
        &routes::policy(&org.eid()),
        ORIGIN,
        &[],
    )
    .await;
    assert_eq!((s, acao.as_deref()), (200, Some(ORIGIN)));
    assert_eq!(headers["content-type"], "application/octet-stream");
    assert_eq!(
        c.http.get(&routes::policy(&org.eid())).await,
        (200, org.policy.encode())
    );
    let (s, b) = c.http.get(&routes::policy(&[3; 32])).await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (404, ErrorCode::NotFound)
    );
    let (s, _) = c.http.get("/v1/elections/xyz/policy").await;
    assert_eq!(s, 400);
    c.kill().await;
}

/// `(status, headers)` of a POST of `body` to `path` sent with `Origin: ORIGIN`.
async fn post_with_origin(
    addr: std::net::SocketAddr,
    path: &str,
    body: Vec<u8>,
) -> (u16, reqwest::header::HeaderMap) {
    post_with_origin_as(addr, path, body, true).await
}

/// [`post_with_origin`], with or without the protocol header a browser SDK sends.
async fn post_with_origin_as(
    addr: std::net::SocketAddr,
    path: &str,
    body: Vec<u8>,
    protocol: bool,
) -> (u16, reqwest::header::HeaderMap) {
    let mut req = reqwest::Client::new()
        .post(format!("http://{addr}{path}"))
        .header("origin", ORIGIN)
        .header("content-type", "application/octet-stream");
    if protocol {
        req = req.header(PROTOCOL_HEADER, PROTOCOL_VERSION.to_string());
    }
    let r = req.body(body).send().await.unwrap();
    (r.status().as_u16(), r.headers().clone())
}

/// `(status, lowercased response head)` of a POST declaring a body over the cap, none of it sent:
/// the hub refuses on the declared length and closes, so a real upload would break its pipe.
async fn oversized_post(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let len = MAX_BODY_BYTES + 1;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: {ORIGIN}\r\nwardens-protocol: {PROTOCOL_VERSION}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .expect("answered")
        .unwrap();
    let head = String::from_utf8_lossy(&out).to_lowercase();
    (head[9..12].parse().unwrap(), head)
}

/// The write router (R15): the POSTs carry the write headers on 202, handler errors (400, 503),
/// a body-limit refusal (413) and preflights, which allow the protocol header; the WebSocket
/// upgrade and the GETs never get them, and the read origins do not open the POSTs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_routes_carry_cors_headers_for_the_write_origin_only() {
    use tokio::io::AsyncWriteExt;
    let c = Cluster::start("cors_write", 3, |cfg| {
        cfg.cors_write_origins = vec![ORIGIN.into()];
        cfg.body_budget = MAX_BODY_BYTES;
        cfg.admission_wait = Duration::from_millis(500);
    })
    .await;
    let a = c.addr();
    let mut org = Org::new(61, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let path = routes::batches(&org.eid());
    let allowed = |h: &reqwest::header::HeaderMap| {
        assert_eq!(h["access-control-allow-origin"], ORIGIN);
        assert!(
            h["access-control-expose-headers"]
                .to_str()
                .unwrap()
                .contains("retry-after")
        );
        assert!(h.get("access-control-allow-credentials").is_none());
    };

    let first = org.ballot(&vks, 0, &[1]);
    let (s, h) = post_with_origin(a, &path, encode(&org.batch(vec![first])).unwrap()).await;
    assert_eq!(s, 202);
    allowed(&h);

    let bad = org.ballot(&vks, 1, &[1]);
    let (s, h) = post_with_origin_as(a, &path, encode(&org.batch(vec![bad])).unwrap(), false).await;
    assert_eq!(s, 400);
    allowed(&h);

    let (s, head) = oversized_post(a, &path).await;
    assert_eq!(s, 413);
    assert!(
        head.contains(&format!("access-control-allow-origin: {ORIGIN}")),
        "{head}"
    );

    // A stalled upload past its id and count holds the whole body budget, so the next batch
    // is Busy.
    let mut head = tokio::net::TcpStream::connect(a).await.unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {a}\r\nwardens-protocol: {PROTOCOL_VERSION}\r\nContent-Length: {MAX_BODY_BYTES}\r\nConnection: close\r\n\r\n"
    );
    head.write_all(req.as_bytes()).await.unwrap();
    head.write_all(&[org.eid().as_slice(), &[1]].concat())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ballot = org.ballot(&vks, 2, &[1]);
    let (s, h) = post_with_origin(a, &path, encode(&org.batch(vec![ballot])).unwrap()).await;
    assert_eq!(s, 503);
    allowed(&h);
    drop(head);

    let preflight = [
        ("access-control-request-method", "POST"),
        (
            "access-control-request-headers",
            "content-type,wardens-protocol",
        ),
    ];
    for p in [routes::ELECTIONS.to_string(), path.clone()] {
        let (s, acao, h) = cors_of(a, Method::OPTIONS, &p, ORIGIN, &preflight).await;
        assert_eq!((s, acao.as_deref()), (200, Some(ORIGIN)), "{p}");
        assert_eq!(h["access-control-max-age"], "600");
        let methods = h["access-control-allow-methods"].to_str().unwrap();
        assert!(
            methods.contains("POST") && !methods.contains("GET"),
            "{methods}"
        );
        let allow = h["access-control-allow-headers"].to_str().unwrap();
        assert!(
            allow.contains("content-type") && allow.contains("wardens-protocol"),
            "{allow}"
        );
    }
    // Another origin gets nothing; the read side stays closed (no read origins) and so does the session.
    let (_, acao, _) = cors_of(a, Method::POST, &path, "http://evil.test", &[]).await;
    assert_eq!(acao, None);
    let (_, acao, _) = cors_of(a, Method::GET, routes::WARDENS, ORIGIN, &[]).await;
    assert_eq!(acao, None);
    let (_, acao, _) = cors_of(a, Method::OPTIONS, routes::SESSION, ORIGIN, &preflight).await;
    assert_eq!(acao, None);
    assert!(
        upgrade_headers(a)
            .await
            .get("access-control-allow-origin")
            .is_none()
    );
    c.kill().await;
}

/// Without `cors_write_origins` no POST response carries a CORS header, a read origin included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_routes_without_the_flag_carry_no_cors_headers() {
    let c = Cluster::start("cors_write_off", 3, |cfg| {
        cfg.cors_origins = vec![ORIGIN.into()]
    })
    .await;
    let a = c.addr();
    let mut org = Org::new(62, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let path = routes::batches(&org.eid());
    let first = org.ballot(&vks, 0, &[1]);
    let ok = encode(&org.batch(vec![first])).unwrap();
    let second = org.ballot(&vks, 1, &[1]);
    let bad = encode(&org.batch(vec![second])).unwrap();
    for (want, body, protocol) in [(202, ok, true), (400, bad, false)] {
        let (s, h) = post_with_origin_as(a, &path, body, protocol).await;
        assert_eq!(s, want);
        assert!(
            !h.keys().any(|k| k.as_str().starts_with("access-control-")),
            "{h:?}"
        );
    }
    let (s, head) = oversized_post(a, &path).await;
    assert_eq!(s, 413);
    assert!(!head.contains("access-control-"), "{head}");
    let preflight = [("access-control-request-method", "POST")];
    let (_, acao, h) = cors_of(a, Method::OPTIONS, &path, ORIGIN, &preflight).await;
    assert_eq!(acao, None);
    assert!(h.get("access-control-allow-methods").is_none());
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_write_origin_list_refuses_to_start() {
    for origins in [
        vec!["*", ORIGIN],
        vec!["http://explorer.test/"],
        vec!["explorer.test"],
    ] {
        let mut cfg = hub_config(&tmpdir("cors_write_bad"), 1);
        cfg.cors_write_origins = origins.iter().map(|o| o.to_string()).collect();
        let e = wardens_hub::run(cfg).await.err().expect("refused");
        assert!(e.to_string().contains("cors origin"), "{e}");
    }
}

/// The metadata path is a read GET and a write POST: its preflight is the write router's, its
/// GET stays the read router's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metadata_preflight_uses_the_write_cors() {
    const READ: &str = "https://read.example";
    const WRITE: &str = "https://write.example";
    let h = hub("cors_metadata", |c| {
        c.cors_origins = vec![READ.into()];
        c.cors_write_origins = vec![WRITE.into()];
    })
    .await;
    let a = h.addr;
    let path = routes::metadata(&[7; 32]);
    let preflight = [
        ("access-control-request-method", "POST"),
        ("access-control-request-headers", "content-type"),
    ];

    let (s, acao, headers) = cors_of(a, Method::OPTIONS, &path, WRITE, &preflight).await;
    assert!(s < 300, "{s}");
    assert_eq!(acao.as_deref(), Some(WRITE));
    let methods = headers["access-control-allow-methods"].to_str().unwrap();
    assert!(
        methods.contains("POST") && !methods.contains("GET"),
        "{methods}"
    );
    let allowed = headers["access-control-allow-headers"].to_str().unwrap();
    assert!(allowed.contains("content-type"), "{allowed}");

    let (_, acao, _) = cors_of(a, Method::OPTIONS, &path, READ, &preflight).await;
    assert_eq!(acao, None);

    let (_, acao, _) = cors_of(a, Method::GET, &path, READ, &[]).await;
    assert_eq!(acao.as_deref(), Some(READ));

    // A plain POST path keeps its preflight.
    let (s, acao, _) = cors_of(a, Method::OPTIONS, routes::ELECTIONS, WRITE, &preflight).await;
    assert!(s < 300, "{s}");
    assert_eq!(acao.as_deref(), Some(WRITE));
    h.kill().await;
}

/// The `access-control-allow-origin` each route and origin gets, as one list: reads, POSTs,
/// their preflights and the session route, from the read origin `r` and the write origin `w`.
#[cfg(feature = "test-hooks")]
async fn cors_map(addr: std::net::SocketAddr, r: &str, w: &str) -> Vec<(String, Option<String>)> {
    let eid = [7u8; 32];
    let preflight = [("access-control-request-method", "POST")];
    let mut out = Vec::new();
    for origin in [r, w] {
        for (method, path, extra) in [
            (Method::GET, routes::HEALTH.to_string(), &[][..]),
            (Method::GET, routes::election(&eid), &[][..]),
            (Method::GET, routes::metadata(&eid), &[][..]),
            (Method::POST, routes::ELECTIONS.to_string(), &[][..]),
            (Method::POST, routes::batches(&eid), &[][..]),
            (
                Method::OPTIONS,
                routes::ELECTIONS.to_string(),
                &preflight[..],
            ),
            (Method::OPTIONS, routes::metadata(&eid), &preflight[..]),
            (Method::GET, routes::SESSION.to_string(), &[][..]),
        ] {
            let (_, acao, _) = cors_of(addr, method.clone(), &path, origin, extra).await;
            out.push((format!("{method} {path} from {origin}"), acao));
        }
    }
    out
}

/// SPEC.md "CORS": while a hub migrates, every route keeps the read or write policy it has once
/// ready (the session route none), with write-only and with distinct origins.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_starting_hub_keeps_each_routes_cors_policy() {
    let (r, w) = ("http://reader.test", "http://writer.test");
    for (name, reads) in [
        ("cors_start_write_only", vec![]),
        ("cors_start_split", vec![r.into()]),
    ] {
        let dir = tmpdir(name);
        drop(wardens_hub::store::open(&dir.join("hub.db")).unwrap());
        back_to_21(&dir.join("hub.db"));
        wardens_hub::store::downgrade_to_20(&dir.join("hub.db")).unwrap();
        wardens_hub::store::downgrade_to_19(
            &dir.join("hub.db"),
            wardens_hub::store::MOVE_CHUNK_BYTES,
        )
        .unwrap();
        let mut cfg = hub_config(&dir, 1);
        cfg.cors_origins = reads;
        cfg.cors_write_origins = vec![w.into()];
        cfg.migration_delay = Some(Duration::from_secs(5));
        let starting = wardens_hub::start(cfg).await.unwrap();
        let addr = starting.addr;
        let migrating = || starting.progress().status == wardens_hub::startup::Phase::Migrating;
        wait_for(Duration::from_secs(5), || async {
            migrating().then_some(())
        })
        .await
        .expect("no migration");
        let during = cors_map(addr, r, w).await;
        assert!(migrating(), "the map was not read during the migration");
        let hub = starting.ready().await.unwrap();
        let ready = cors_map(addr, r, w).await;
        assert_eq!(during, ready, "{name}");
        hub.kill().await;
    }
}
