//! Warden configuration. Outside tests it is built with [`WardenConfig::with_defaults`] followed
//! by field assignments, never with a struct literal (preflight F6).
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use wardens_ballot::validator::PolicyValidator;
use wardens_protocol::complaint::{ComplaintProver, ComplaintVerifier};
use wardens_protocol::params::TrustedWardens;
use wardens_protocol::wire::routes;

use crate::error::NodeError;

pub use reqwest::Url;

/// All node timeouts (config values; e2e tests set them explicitly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeTimeouts {
    /// First reconnect delay (100 ms).
    pub backoff_min: Duration,
    /// Reconnect delay cap (5 s); exponential with +-20% jitter.
    pub backoff_max: Duration,
    /// D7.0 reconciliation poll (30 s); runs with or without a session.
    pub reconcile_interval: Duration,
    /// HTTP request timeout and WebSocket handshake timeout (30 s).
    pub http_timeout: Duration,
    /// Verified elections: how often a warden still proving at the close tells the hub (10 s).
    /// Keep it well below the hub's `report_timeout`, after which a quiet warden is skipped.
    pub progress_interval: Duration,
    /// First retry delay of a failed complaint proof, doubled per failure up to 5 min (5 s).
    pub complaint_retry: Duration,
    /// Longest wait for the `BatchCommitted` push of a batch held pending here before the log
    /// entry is fetched (60 s: twice the hub's default `ack_timeout`).
    pub commit_wait: Duration,
}

impl Default for NodeTimeouts {
    fn default() -> Self {
        NodeTimeouts {
            backoff_min: Duration::from_millis(100),
            backoff_max: Duration::from_secs(5),
            reconcile_interval: Duration::from_secs(30),
            http_timeout: Duration::from_secs(30),
            progress_interval: Duration::from_secs(10),
            complaint_retry: Duration::from_secs(5),
            commit_wait: Duration::from_secs(60),
        }
    }
}

/// Memory one complaint proof needs in flight, with margin (1.12 to 1.18 GB peak measured at
/// P32x4, its blowup-32 LDEs). A warden proves only the current profile: a live election of a
/// legacy suite, whose `0xC7` proofs would need twice this, stops the start (SPEC.md §13.2).
pub const COMPLAINT_PROOF_MEMORY: u64 = 1_342_177_280; // 1.25 GiB

/// Slots of the proving budget for `cores` cores and `mem_available` bytes free: one per core
/// while each gets [`COMPLAINT_PROOF_MEMORY`]; with the memory unknown, at most 4. Always at
/// least 1. A complaint proof takes one slot.
pub fn proving_slots_for(cores: usize, mem_available: Option<u64>) -> usize {
    let by_memory = match mem_available {
        Some(bytes) => usize::try_from(bytes / COMPLAINT_PROOF_MEMORY).unwrap_or(usize::MAX),
        None => 4,
    };
    cores.min(by_memory).max(1)
}

/// Memory the rest of the warden keeps outside the proving slots (stores, sessions, hashing).
pub const WARDEN_MEMORY_HEADROOM: u64 = 2 << 30;

/// [`proving_slots_for`] of this machine: its parallelism and the memory it may still use
/// (container limit aware) less [`WARDEN_MEMORY_HEADROOM`].
pub fn default_proving_slots() -> usize {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let free = available_memory().map(|(bytes, _)| bytes.saturating_sub(WARDEN_MEMORY_HEADROOM));
    proving_slots_for(cores, free)
}

/// Bytes this process may still allocate and where the figure comes from: the lesser of the
/// host's `MemAvailable` (which a container sees unscaled) and its cgroup's limit less usage.
pub fn available_memory() -> Option<(u64, &'static str)> {
    let host = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|i| parse_mem_available(&i));
    match (host, cgroup_free()) {
        (Some(h), Some((c, src))) if c < h => Some((c, src)),
        (Some(h), _) => Some((h, "meminfo")),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

/// Limit less usage of the memory cgroup of this process (v2, then v1), `None` when unlimited.
fn cgroup_free() -> Option<(u64, &'static str)> {
    let proc_cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let read = |dir: &str, limit: &str, usage: &str| -> Option<u64> {
        let limit = parse_cgroup_limit(&std::fs::read_to_string(format!("{dir}/{limit}")).ok()?)?;
        let used = parse_cgroup_limit(&std::fs::read_to_string(format!("{dir}/{usage}")).ok()?)?;
        Some(limit.saturating_sub(used))
    };
    let root = "/sys/fs/cgroup";
    let mut v2 = vec![root.to_string()];
    if let Some(p) = parse_cgroup_path(&proc_cgroup, "") {
        v2.push(format!("{root}{p}"));
    }
    let mut v1 = vec![format!("{root}/memory")];
    if let Some(p) = parse_cgroup_path(&proc_cgroup, "memory") {
        v1.push(format!("{root}/memory{p}"));
    }
    v2.iter()
        .find_map(|d| read(d, "memory.max", "memory.current"))
        .map(|b| (b, "cgroup v2"))
        .or_else(|| {
            v1.iter()
                .find_map(|d| read(d, "memory.limit_in_bytes", "memory.usage_in_bytes"))
                .map(|b| (b, "cgroup v1"))
        })
}

/// A cgroup file's byte count; `None` for `max` and the near-`i64::MAX` v1 "unlimited" values.
fn parse_cgroup_limit(text: &str) -> Option<u64> {
    let n: u64 = text.trim().parse().ok()?;
    (n < 1 << 60).then_some(n)
}

/// Path of this process in `/proc/self/cgroup` for the controller `ctl` ("" is the v2 entry).
fn parse_cgroup_path(proc_cgroup: &str, ctl: &str) -> Option<String> {
    proc_cgroup.lines().find_map(|l| {
        let mut f = l.splitn(3, ':');
        let (_, c, path) = (f.next()?, f.next()?, f.next()?);
        let hit = if ctl.is_empty() {
            c.is_empty()
        } else {
            c.split(',').any(|x| x == ctl)
        };
        (hit && path != "/").then(|| path.to_string())
    })
}

fn parse_mem_available(info: &str) -> Option<u64> {
    let line = info.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let mut fields = line.split_whitespace().skip(1);
    let kib: u64 = fields.next()?.parse().ok()?;
    match fields.next() {
        Some("kB") => kib.checked_mul(1024),
        _ => None,
    }
}

/// What a warden checks and proves with (SPEC.md "Verified mode"): the daemons inject the ballot
/// STARK's validator and the complaint prover and verifier, tests the fakes.
#[derive(Clone)]
pub struct Proofs {
    /// Checks every ballot proof; each election's policy is registered at its key ceremony.
    pub validator: Arc<dyn PolicyValidator>,
    pub complaint_prover: Arc<dyn ComplaintProver>,
    pub complaint_verifier: Arc<dyn ComplaintVerifier>,
}

#[derive(Clone)]
pub struct WardenConfig {
    /// Hub base URL, e.g. `http://127.0.0.1:8700`; the session URL is derived from it.
    pub hub_url: String,
    pub data_dir: PathBuf,
    /// From local config, never from the hub (D2 trust anchor).
    pub trusted: TrustedWardens,
    pub timeouts: NodeTimeouts,
    pub proofs: Proofs,
    /// Slots of the one proving budget of all elections (default: [`default_proving_slots`]); an
    /// explicit value wins.
    pub proving_slots: usize,
    /// `--body-mirror`: caches of the hub's body route, tried in order before the hub (SPEC.md
    /// "Custody"); each `https` unless its host is loopback ([`WardenConfig::validate`]).
    pub body_mirrors: Vec<Url>,
    #[cfg(feature = "test-hooks")]
    pub hooks: crate::hooks::NodeHooks,
}

impl WardenConfig {
    pub fn with_defaults(
        hub_url: String,
        data_dir: PathBuf,
        trusted: TrustedWardens,
        proofs: Proofs,
    ) -> Self {
        WardenConfig {
            hub_url,
            data_dir,
            trusted,
            timeouts: NodeTimeouts::default(),
            proofs,
            proving_slots: default_proving_slots(),
            body_mirrors: Vec::new(),
            #[cfg(feature = "test-hooks")]
            hooks: crate::hooks::NodeHooks::default(),
        }
    }

    /// Refuses what [`crate::run`] must not start with: a body mirror that is neither `https`
    /// nor on a loopback host (the fetch token would travel in the clear).
    pub fn validate(&self) -> Result<(), NodeError> {
        for m in &self.body_mirrors {
            let host = m.host_str().unwrap_or_default();
            let ip = host.trim_start_matches('[').trim_end_matches(']');
            let loopback = host.eq_ignore_ascii_case("localhost")
                || ip
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if m.scheme() != "https" && !(m.scheme() == "http" && loopback) {
                return Err(NodeError::Config(format!(
                    "body mirror {m}: must be https unless its host is loopback"
                )));
            }
        }
        Ok(())
    }

    /// `ws://<host>/v1/wardens/session` (or `wss://` for an `https://` hub).
    pub fn ws_url(&self) -> Result<String, NodeError> {
        let base = self.hub_url.trim_end_matches('/');
        let rest = if let Some(r) = base.strip_prefix("http://") {
            format!("ws://{r}")
        } else if let Some(r) = base.strip_prefix("https://") {
            format!("wss://{r}")
        } else {
            return Err(NodeError::Config(format!(
                "hub url must start with http:// or https://: {base}"
            )));
        };
        Ok(format!("{rest}{}", routes::SESSION))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    #[test]
    fn proving_slots_are_capped_by_cores_and_memory() {
        // One thread per 1.25 GiB, never more than the cores, never fewer than one.
        assert_eq!(proving_slots_for(32, Some(64 * GIB)), 32);
        assert_eq!(proving_slots_for(64, Some(64 * GIB)), 51);
        assert_eq!(proving_slots_for(32, Some(8 * GIB)), 6);
        assert_eq!(proving_slots_for(8, Some(GIB)), 1);
        assert_eq!(proving_slots_for(8, Some(0)), 1);
        assert_eq!(proving_slots_for(2, Some(64 * GIB)), 2);
        assert_eq!(
            proving_slots_for(16, Some(5 * COMPLAINT_PROOF_MEMORY - 1)),
            4
        );
        // Memory unknown: at most 4.
        assert_eq!(proving_slots_for(32, None), 4);
        assert_eq!(proving_slots_for(2, None), 2);
        assert_eq!(proving_slots_for(0, None), 1);
        assert!(default_proving_slots() >= 1);
    }

    #[test]
    fn mem_available_is_read_from_meminfo() {
        let info = "MemTotal:       65536000 kB\nMemFree:  100 kB\nMemAvailable:   8388608 kB\n";
        assert_eq!(parse_mem_available(info), Some(8 * GIB));
        assert_eq!(parse_mem_available("MemTotal: 1 kB\n"), None);
        assert_eq!(parse_mem_available("MemAvailable: x kB\n"), None);
        assert_eq!(parse_mem_available("MemAvailable: 5 MB\n"), None);
    }

    #[test]
    fn cgroup_values_and_paths_are_parsed() {
        assert_eq!(parse_cgroup_limit("24000000000\n"), Some(24_000_000_000));
        assert_eq!(parse_cgroup_limit("max\n"), None);
        assert_eq!(parse_cgroup_limit("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_limit(""), None);
        let v2 = "0::/system.slice/warden.service\n";
        assert_eq!(
            parse_cgroup_path(v2, "").as_deref(),
            Some("/system.slice/warden.service")
        );
        assert_eq!(parse_cgroup_path("0::/\n", ""), None);
        let v1 = "4:cpu,cpuacct:/a\n3:memory:/docker/abc\n";
        assert_eq!(
            parse_cgroup_path(v1, "memory").as_deref(),
            Some("/docker/abc")
        );
        assert_eq!(parse_cgroup_path(v1, ""), None);
        assert_eq!(parse_cgroup_path("", "memory"), None);
    }

    #[test]
    fn container_limit_lowers_the_slots() {
        // 24 cores, 24 GB limit, 0.7 GB used: fewer slots than cores once headroom is kept.
        let free = 24_000_000_000u64 - 700_000_000;
        let slots = proving_slots_for(24, Some(free - WARDEN_MEMORY_HEADROOM));
        assert_eq!(slots, 15);
        assert!(slots as u64 * COMPLAINT_PROOF_MEMORY < 24_000_000_000);
    }
}
