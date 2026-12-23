//! Helpers of `tests/body_route.rs`: a `BodyStore` double, a body GET with an optional fetch
//! token and the metrics a hub shows.
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;
use wardens_hub::bodies::{BodyRead, BodyStore};
use wardens_protocol::wire::{FETCH_TOKEN_HEADER, hex32, routes};
use wardens_protocol::{Digest, ElectionId};

/// A store of fixed answers. A read of `blocked` waits until [`Double::release`], so a test
/// holds seats; `entered` counts the reads that started.
#[derive(Default)]
pub struct Double {
    pub bodies: Mutex<HashMap<Digest, BodyRead>>,
    pub unlogged: Mutex<HashSet<Digest>>,
    pub blocked: Mutex<HashSet<Digest>>,
    pub entered: AtomicUsize,
    pub reads: AtomicUsize,
    released: AtomicBool,
}

impl Double {
    pub fn put(&self, hash: Digest, read: BodyRead) {
        self.bodies.lock().unwrap().insert(hash, read);
    }

    pub fn block(&self, hash: Digest) {
        self.blocked.lock().unwrap().insert(hash);
    }

    pub fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
    }

    pub fn entered(&self) -> usize {
        self.entered.load(Ordering::SeqCst)
    }
}

impl BodyStore for Double {
    fn read(&self, _: &ElectionId, hash: &Digest) -> std::io::Result<BodyRead> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.blocked.lock().unwrap().contains(hash) {
            self.entered.fetch_add(1, Ordering::SeqCst);
            // Bounded, so a test that fails before its release does not hang the runtime.
            let give_up = std::time::Instant::now() + Duration::from_secs(60);
            while !self.released.load(Ordering::SeqCst) && std::time::Instant::now() < give_up {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        Ok(self
            .bodies
            .lock()
            .unwrap()
            .get(hash)
            .cloned()
            .unwrap_or(BodyRead::Missing))
    }

    fn read_envelope(
        &self,
        _: &ElectionId,
        _: &Digest,
        _: u64,
    ) -> std::io::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn intact(&self, _: &ElectionId, _: &Digest, _: u64) -> std::io::Result<bool> {
        Ok(false)
    }

    fn unlogged(&self, _: &ElectionId, hash: &Digest) -> bool {
        self.unlogged.lock().unwrap().contains(hash)
    }
}

/// One answer of the body route.
#[derive(Debug)]
pub struct Got {
    pub status: u16,
    pub cache_control: Option<String>,
    pub content_length: Option<String>,
    pub content_type: Option<String>,
    pub retry_after: Option<String>,
    pub content_range: Option<String>,
    pub accept_ranges: Option<String>,
    pub bytes: Vec<u8>,
}

/// `GET` of a body, with the fetch token of a member's session when given.
pub async fn get_body(
    addr: SocketAddr,
    eid: &ElectionId,
    hash: &Digest,
    token: Option<[u8; 32]>,
) -> Got {
    get_path(addr, &routes::body(eid, hash), token).await
}

pub async fn get_path(addr: SocketAddr, path: &str, token: Option<[u8; 32]>) -> Got {
    get_with(addr, path, token, &[]).await
}

/// [`get_body`] with `Range: {range}`.
pub async fn get_range(
    addr: SocketAddr,
    eid: &ElectionId,
    hash: &Digest,
    token: Option<[u8; 32]>,
    range: &str,
) -> Got {
    get_with(addr, &routes::body(eid, hash), token, &[("range", range)]).await
}

/// [`get_path`] with the `extra` request headers.
pub async fn get_with(
    addr: SocketAddr,
    path: &str,
    token: Option<[u8; 32]>,
    extra: &[(&str, &str)],
) -> Got {
    let mut req = reqwest::Client::new().get(format!("http://{addr}{path}"));
    if let Some(t) = token {
        req = req.header(FETCH_TOKEN_HEADER, hex32(&t));
    }
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    let r = req.send().await.unwrap();
    let h = |n: &str| r.headers().get(n).map(|v| v.to_str().unwrap().to_string());
    Got {
        status: r.status().as_u16(),
        cache_control: h("cache-control"),
        content_length: h("content-length"),
        content_type: h("content-type"),
        retry_after: h("retry-after"),
        content_range: h("content-range"),
        accept_ranges: h("accept-ranges"),
        bytes: r.bytes().await.unwrap().to_vec(),
    }
}

/// `bodies` of `GET /explorer/v1/metrics`.
pub async fn body_metrics(addr: SocketAddr) -> Value {
    let raw = reqwest::get(format!("http://{addr}/explorer/v1/metrics"))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    serde_json::from_slice::<Value>(&raw).unwrap()["bodies"].clone()
}

/// The first `egressBytes` of the member `index` in the metrics.
pub async fn member_egress(addr: SocketAddr, index: usize) -> u64 {
    let raw = reqwest::get(format!("http://{addr}/explorer/v1/metrics"))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&raw).unwrap();
    let id = hex32(&super::wid(index));
    v["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["wardenId"] == id.as_str())
        .map_or(0, |m| m["egressBytes"].as_u64().unwrap_or(0))
}
