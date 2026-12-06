//! Warden configuration. Outside tests it is built with [`WardenConfig::with_defaults`] followed
//! by field assignments, never with a struct literal (preflight F6).
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use wardens_protocol::complaint::{ComplaintProver, ComplaintVerifier};
use wardens_protocol::params::TrustedWardens;
use wardens_protocol::tally_proof::TallyProver;
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::routes;

use crate::error::NodeError;

/// All node timeouts (config values; e2e tests set them explicitly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeTimeouts {
    /// First reconnect delay (100 ms).
    pub backoff_min: Duration,
    /// Reconnect delay cap (5 s); exponential with +-20% jitter.
    pub backoff_max: Duration,
    /// D7.0 reconciliation poll (30 s); runs with or without a session.
    pub reconcile_interval: Duration,
    /// D8: destroy the seed this long after `params.end` when the hub is unreachable (24 h).
    pub unreachable_destroy_after: Duration,
    /// HTTP request timeout and WebSocket handshake timeout (30 s).
    pub http_timeout: Duration,
    /// Verified elections: how often a warden still proving at the close tells the hub (10 s).
    /// Keep it well below the hub's `report_timeout`, after which a quiet warden is skipped.
    pub progress_interval: Duration,
    /// First retry delay of a failed complaint proof, doubled per failure up to 5 min (5 s).
    pub complaint_retry: Duration,
}

impl Default for NodeTimeouts {
    fn default() -> Self {
        NodeTimeouts {
            backoff_min: Duration::from_millis(100),
            backoff_max: Duration::from_secs(5),
            reconcile_interval: Duration::from_secs(30),
            unreachable_destroy_after: Duration::from_secs(24 * 3600),
            http_timeout: Duration::from_secs(30),
            progress_interval: Duration::from_secs(10),
            complaint_retry: Duration::from_secs(5),
        }
    }
}

/// Memory one complaint proof needs in flight, with margin (0.57 GB measured at P16).
pub const COMPLAINT_PROOF_MEMORY: u64 = 644_245_094; // 0.6 GiB

/// Complaint threads for `cores` cores and `mem_available` bytes free: one per core while each
/// gets [`COMPLAINT_PROOF_MEMORY`]; with the memory unknown, at most 4. Always at least 1.
pub fn complaint_threads_for(cores: usize, mem_available: Option<u64>) -> usize {
    let by_memory = match mem_available {
        Some(bytes) => usize::try_from(bytes / COMPLAINT_PROOF_MEMORY).unwrap_or(usize::MAX),
        None => 4,
    };
    cores.min(by_memory).max(1)
}

/// [`complaint_threads_for`] of this machine: its parallelism and `MemAvailable` (Linux).
pub fn default_complaint_threads() -> usize {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    complaint_threads_for(cores, mem_available())
}

/// `MemAvailable` of `/proc/meminfo` in bytes; `None` where it cannot be read.
fn mem_available() -> Option<u64> {
    let info = std::fs::read_to_string("/proc/meminfo").ok()?;
    parse_mem_available(&info)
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

#[derive(Clone)]
pub struct WardenConfig {
    /// Hub base URL, e.g. `http://127.0.0.1:8700`; the session URL is derived from it.
    pub hub_url: String,
    pub data_dir: PathBuf,
    /// From local config, never from the hub (D2 trust anchor).
    pub trusted: TrustedWardens,
    pub timeouts: NodeTimeouts,
    /// Ballot proof checker for verified elections; `None` refuses every verified batch.
    pub validator: Option<Arc<dyn BallotValidator>>,
    /// Tally prover for verified elections; `None` publishes no sum or abstain in them.
    pub tally_prover: Option<Arc<dyn TallyProver>>,
    /// Complaint prover for verified elections; `None` sends no Ready while a final package
    /// does not open.
    pub complaint_prover: Option<Arc<dyn ComplaintProver>>,
    /// Complaint checker for verified elections; `None` acks no freeze holding a complaint.
    pub complaint_verifier: Option<Arc<dyn ComplaintVerifier>>,
    /// Complaints proved at once (default: [`default_complaint_threads`]); an explicit value wins.
    pub complaint_threads: usize,
    /// Verified elections: deals this warden's zero package; `None` deals none (no Ready).
    pub zero_prover: Option<Arc<dyn wardens_protocol::zero::ZeroProver>>,
    /// Verified elections: checks every zero package; `None` sends no Ready and acks no freeze.
    pub zero_verifier: Option<Arc<dyn wardens_protocol::zero::ZeroVerifier>>,
    /// Verified elections: checks the hub's selection proof; `None` acks no freeze.
    pub selection_verifier: Option<Arc<dyn wardens_protocol::selection::SelectionVerifier>>,
    #[cfg(feature = "test-hooks")]
    pub hooks: crate::hooks::NodeHooks,
}

impl WardenConfig {
    pub fn with_defaults(hub_url: String, data_dir: PathBuf, trusted: TrustedWardens) -> Self {
        WardenConfig {
            hub_url,
            data_dir,
            trusted,
            timeouts: NodeTimeouts::default(),
            validator: None,
            tally_prover: None,
            complaint_prover: None,
            complaint_verifier: None,
            complaint_threads: default_complaint_threads(),
            zero_prover: None,
            zero_verifier: None,
            selection_verifier: None,
            #[cfg(feature = "test-hooks")]
            hooks: crate::hooks::NodeHooks::default(),
        }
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
    fn complaint_threads_are_capped_by_cores_and_memory() {
        // One thread per 0.6 GiB, never more than the cores, never fewer than one.
        assert_eq!(complaint_threads_for(32, Some(64 * GIB)), 32);
        assert_eq!(complaint_threads_for(32, Some(8 * GIB)), 13);
        assert_eq!(complaint_threads_for(8, Some(GIB)), 1);
        assert_eq!(complaint_threads_for(8, Some(0)), 1);
        assert_eq!(complaint_threads_for(2, Some(64 * GIB)), 2);
        assert_eq!(
            complaint_threads_for(16, Some(5 * COMPLAINT_PROOF_MEMORY - 1)),
            4
        );
        // Memory unknown: at most 4.
        assert_eq!(complaint_threads_for(32, None), 4);
        assert_eq!(complaint_threads_for(2, None), 2);
        assert_eq!(complaint_threads_for(0, None), 1);
        assert!(default_complaint_threads() >= 1);
    }

    #[test]
    fn mem_available_is_read_from_meminfo() {
        let info = "MemTotal:       65536000 kB\nMemFree:  100 kB\nMemAvailable:   8388608 kB\n";
        assert_eq!(parse_mem_available(info), Some(8 * GIB));
        assert_eq!(parse_mem_available("MemTotal: 1 kB\n"), None);
        assert_eq!(parse_mem_available("MemAvailable: x kB\n"), None);
        assert_eq!(parse_mem_available("MemAvailable: 5 MB\n"), None);
    }
}
