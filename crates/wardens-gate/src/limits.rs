//! Per-client admission: who the client is (its IP, an IPv6 /64 as one) and a token bucket on
//! every route. The durable counters are the store's.
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::Instant;

use axum::http::HeaderMap;

use crate::error::GateError;

/// The client's key: the socket peer, or with `header` the last value of that header, which only
/// a proxy that sets it may be trusted for. IPv6 clients rotate inside a /64, so it is the key.
pub fn client_key(
    peer: SocketAddr,
    headers: &HeaderMap,
    header: Option<&str>,
) -> Result<String, GateError> {
    let ip = match header {
        None => peer.ip(),
        Some(name) => headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .next_back()
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
            .ok_or_else(|| GateError::bad("bad_request", "no client address from the proxy"))?,
    };
    Ok(match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    })
}

/// A token bucket per client: `burst` requests, refilled at `per_minute`.
pub struct Buckets {
    burst: f64,
    per_sec: f64,
    map: Mutex<HashMap<String, (f64, Instant)>>,
}

/// Idle clients are forgotten once this many are tracked.
const MAX_TRACKED: usize = 100_000;

impl Buckets {
    pub fn new(burst: u32, per_minute: u32) -> Buckets {
        Buckets {
            burst: f64::from(burst.max(1)),
            per_sec: f64::from(per_minute.max(1)) / 60.0,
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token of `key`, or refuses with the seconds until one is back.
    pub fn take(&self, key: &str) -> Result<(), GateError> {
        let now = Instant::now();
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() >= MAX_TRACKED {
            let full = self.burst / self.per_sec;
            map.retain(|_, (_, at)| now.duration_since(*at).as_secs_f64() < full);
        }
        let (tokens, at) = map.entry(key.to_string()).or_insert((self.burst, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * self.per_sec).min(self.burst);
        *at = now;
        if *tokens < 1.0 {
            let wait = ((1.0 - *tokens) / self.per_sec).ceil() as u64;
            return Err(GateError::limit("rate_limited", "too many requests", wait));
        }
        *tokens -= 1.0;
        Ok(())
    }
}
