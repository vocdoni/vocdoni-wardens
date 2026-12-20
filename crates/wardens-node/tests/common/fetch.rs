//! Fetcher helpers (task N2): a body mirror on 127.0.0.1 (a minimal HTTP/1.1 responder that
//! records what it is asked) and a node that reads it before the fake hub.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wardens_node::config::Url;
use wardens_protocol::Digest;
use wardens_protocol::wire::{ErrorCode, FETCH_TOKEN_HEADER, parse_hex32};

use super::fake_hub::FakeHub;
use super::{Harness, open_node};

/// How the mirror answers one request.
#[derive(Clone)]
pub enum Serve {
    /// 200 with these bytes and their `Content-Length`.
    Bytes(Vec<u8>),
    /// 200 with this `Content-Length`, then these bytes.
    Length(u64, Vec<u8>),
    /// 200 without `Content-Length`, zeros until this many bytes or the reader leaves.
    Endless(u64),
    /// 200 with the `Content-Length` of these bytes, the first `.1` of them, then nothing.
    Stall(Vec<u8>, usize),
    /// Reads the request and never answers.
    Silent,
    Status(u16),
    /// 302 to this URL.
    Redirect(String),
}

/// What the mirror saw.
#[derive(Default)]
pub struct MirrorLog {
    /// Each request's path and `wardens-fetch` header, in order.
    pub requests: Vec<(String, Option<String>)>,
    pub open: usize,
    pub max_open: usize,
    open_by: HashMap<String, usize>,
    /// Most connections open at once per election (hex id in the path).
    pub max_by_election: HashMap<String, usize>,
    /// Body bytes written, all requests.
    pub written: u64,
}

type Route = Arc<dyn Fn(&str) -> Serve + Send + Sync>;

#[derive(Clone)]
pub struct Mirror {
    pub url: Url,
    pub log: Arc<Mutex<MirrorLog>>,
    route: Arc<Mutex<Route>>,
}

impl Mirror {
    pub async fn start(route: impl Fn(&str) -> Serve + Send + Sync + 'static) -> Mirror {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let m = Mirror {
            url,
            log: Arc::default(),
            route: Arc::new(Mutex::new(Arc::new(route))),
        };
        let server = m.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(server.clone().answer(tcp));
            }
        });
        m
    }

    /// A mirror serving the fake hub's bodies as they are.
    pub async fn of(hub: &FakeHub) -> Mirror {
        let hub = hub.clone();
        Mirror::start(move |path| match body_in(&hub, path) {
            Some(b) => Serve::Bytes(b),
            None => Serve::Status(404),
        })
        .await
    }

    pub fn set_route(&self, route: impl Fn(&str) -> Serve + Send + Sync + 'static) {
        *self.route.lock().unwrap() = Arc::new(route);
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut MirrorLog) -> T) -> T {
        f(&mut self.log.lock().unwrap())
    }

    pub fn requests(&self) -> usize {
        self.with(|l| l.requests.len())
    }

    /// Waits until `f` holds of the log, at most `within`.
    pub async fn wait(&self, within: Duration, f: impl Fn(&MirrorLog) -> bool) -> bool {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if self.with(|l| f(l)) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.with(|l| f(l))
    }

    async fn answer(self, mut tcp: TcpStream) {
        let mut req = Vec::new();
        let mut buf = [0u8; 2048];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            match tcp.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let text = String::from_utf8_lossy(&req).to_string();
        let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
        let token = text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(FETCH_TOKEN_HEADER)
                .then(|| v.trim().to_string())
        });
        let election = path.split('/').nth(3).unwrap_or_default().to_string();
        self.with(|l| {
            l.requests.push((path.clone(), token));
            l.open += 1;
            l.max_open = l.max_open.max(l.open);
            let n = l.open_by.entry(election.clone()).or_default();
            *n += 1;
            let n = *n;
            let max = l.max_by_election.entry(election.clone()).or_default();
            *max = (*max).max(n);
        });
        let serve = (self.route.lock().unwrap().clone())(&path);
        self.serve(&mut tcp, serve).await;
        self.with(|l| {
            l.open -= 1;
            *l.open_by.get_mut(&election).unwrap() -= 1;
        });
    }

    async fn serve(&self, tcp: &mut TcpStream, serve: Serve) {
        let head = |status: &str, extra: String| {
            format!("HTTP/1.1 {status}\r\n{extra}connection: close\r\n\r\n").into_bytes()
        };
        let ok = |n: u64| head("200 OK", format!("content-length: {n}\r\n"));
        match serve {
            Serve::Bytes(b) => {
                let _ = tcp.write_all(&ok(b.len() as u64)).await;
                self.write(tcp, &b).await;
            }
            Serve::Length(n, b) => {
                let _ = tcp.write_all(&ok(n)).await;
                self.write(tcp, &b).await;
            }
            Serve::Endless(total) => {
                let _ = tcp.write_all(&head("200 OK", String::new())).await;
                let chunk = vec![0u8; 64 * 1024];
                let mut sent = 0;
                while sent < total && self.write(tcp, &chunk).await {
                    sent += chunk.len() as u64;
                }
            }
            Serve::Stall(b, sent) => {
                let _ = tcp.write_all(&ok(b.len() as u64)).await;
                self.write(tcp, &b[..sent]).await;
                until_closed(tcp).await;
            }
            Serve::Silent => until_closed(tcp).await,
            Serve::Status(s) => {
                let _ =
                    (tcp.write_all(&head(&format!("{s} X"), "content-length: 0\r\n".into()))).await;
            }
            Serve::Redirect(to) => {
                let extra = format!("location: {to}\r\ncontent-length: 0\r\n");
                let _ = tcp.write_all(&head("302 Found", extra)).await;
            }
        }
        let _ = tcp.shutdown().await;
    }

    /// Writes `b`, counting it; false once the reader left.
    async fn write(&self, tcp: &mut TcpStream, b: &[u8]) -> bool {
        let ok = tcp.write_all(b).await.is_ok();
        if ok {
            self.with(|l| l.written += b.len() as u64);
        }
        ok
    }
}

/// Holds the connection until the client closes it (at most 10 minutes).
async fn until_closed(tcp: &mut TcpStream) {
    let mut buf = [0u8; 256];
    let read = async {
        while let Ok(n) = tcp.read(&mut buf).await {
            if n == 0 {
                return;
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(600), read).await;
}

/// The body address a body route path names.
pub fn hash_in(path: &str) -> Option<Digest> {
    parse_hex32(path.rsplit('/').next()?).ok()
}

/// The fake hub's body for a body route path.
pub fn body_in(hub: &FakeHub, path: &str) -> Option<Vec<u8>> {
    let h = hash_in(path)?;
    hub.with(|s| s.bodies.get(&h).cloned())
}

/// Reopens the harness's node on its data directory, reading `mirrors` before the hub.
pub fn mirrored(h: &mut Harness, mirrors: &[&Mirror]) {
    let urls = mirrors.iter().map(|m| m.url.clone()).collect();
    h.node = open_node(&h.dir, &h.hub, &h.e).with_body_mirrors(urls);
}

/// Every digest the node reported in `EnvelopesChecked` so far: verified, and failed with codes.
pub fn reported(hub: &FakeHub) -> (Vec<Digest>, Vec<(Digest, ErrorCode)>) {
    hub.checked()
        .into_iter()
        .fold((vec![], vec![]), |(mut v, mut f), (x, y)| {
            v.extend(x);
            f.extend(y);
            (v, f)
        })
}

/// Waits until `n` digests are reported in all, at most `within`.
pub async fn reported_n(
    hub: &FakeHub,
    n: usize,
    within: Duration,
) -> (Vec<Digest>, Vec<(Digest, ErrorCode)>) {
    let deadline = Instant::now() + within;
    loop {
        let (v, f) = reported(hub);
        if v.len() + f.len() >= n || Instant::now() >= deadline {
            return (v, f);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The hub's body reads of `hash`.
pub fn hub_reads(hub: &FakeHub, hash: &Digest) -> usize {
    hub.with(|s| s.body_calls.iter().filter(|(h, _)| h == hash).count())
}
