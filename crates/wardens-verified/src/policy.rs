//! Election policies from a directory: one `<election id hex>.policy` file per election, holding
//! `StarkElectionParams::encode()`. A file that does not decode, names another election or
//! conflicts with a registered policy registers nothing, so that election refuses every ballot.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use ballot::params::StarkElectionParams;
use circuit::validator::StarkValidator;
use wardens_protocol::ElectionId;

/// Extension of a policy file.
pub const POLICY_EXT: &str = "policy";

/// Policy files above this size are not read (`StarkElectionParams::decode` caps them lower).
const MAX_FILE_BYTES: u64 = 1 << 20;

/// `<election id hex>.policy`.
pub fn policy_file_name(eid: &ElectionId) -> String {
    format!("{}.{POLICY_EXT}", hex::encode(eid))
}

/// Writes `policy` into `dir` under [`policy_file_name`], through a temporary file and a rename
/// so a scan never reads it half written.
pub fn write_policy(dir: &Path, policy: &StarkElectionParams) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(policy_file_name(&policy.wardens.election_id));
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, policy.encode()).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("renaming to {}", path.display()))?;
    Ok(path)
}

/// Reads and decodes one policy file and checks that its name is its election id.
pub fn read_policy(path: &Path) -> anyhow::Result<StarkElectionParams> {
    decode_policy(path, &read_capped(path)?)
}

fn read_capped(path: &Path) -> anyhow::Result<Vec<u8>> {
    let len = std::fs::metadata(path)?.len();
    anyhow::ensure!(len <= MAX_FILE_BYTES, "file of {len} bytes");
    Ok(std::fs::read(path)?)
}

fn decode_policy(path: &Path, bytes: &[u8]) -> anyhow::Result<StarkElectionParams> {
    let policy = StarkElectionParams::decode(bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    let want = policy_file_name(&policy.wardens.election_id);
    anyhow::ensure!(
        path.file_name().and_then(|n| n.to_str()) == Some(want.as_str()),
        "the policy is for election {}, the file name says otherwise",
        hex::encode(policy.wardens.election_id)
    );
    Ok(policy)
}

/// What one scan did.
#[derive(Debug, Default)]
pub struct ScanReport {
    pub registered: Vec<ElectionId>,
    pub failed: Vec<(PathBuf, String)>,
}

/// A policy directory feeding one [`StarkValidator`]. A file is decoded and registered again
/// only when its content changes.
pub struct PolicyDir {
    dir: PathBuf,
    validator: Arc<StarkValidator>,
    seen: Mutex<HashMap<PathBuf, blake3::Hash>>,
}

impl PolicyDir {
    /// Creates `dir` if it is missing.
    pub fn open(dir: PathBuf, validator: Arc<StarkValidator>) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        Ok(PolicyDir {
            dir,
            validator,
            seen: Mutex::new(HashMap::new()),
        })
    }

    /// Registers every new or changed policy file. Building a circuit is CPU-bound: call it off
    /// the async runtime.
    pub fn scan(&self) -> anyhow::Result<ScanReport> {
        let mut report = ScanReport::default();
        let entries = std::fs::read_dir(&self.dir)
            .with_context(|| format!("reading {}", self.dir.display()))?;
        for entry in entries {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some(POLICY_EXT) {
                continue;
            }
            let bytes = match read_capped(&path) {
                Ok(b) => b,
                Err(e) => {
                    report.failed.push((path, format!("{e:#}")));
                    continue;
                }
            };
            let stamp = blake3::hash(&bytes);
            {
                let seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
                if seen.get(&path) == Some(&stamp) {
                    continue;
                }
            }
            let outcome = decode_policy(&path, &bytes).and_then(|p| {
                let eid = p.wardens.election_id;
                self.validator
                    .register(p)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                Ok(eid)
            });
            match outcome {
                Ok(eid) => report.registered.push(eid),
                Err(e) => report.failed.push((path.clone(), format!("{e:#}"))),
            }
            let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
            seen.insert(path, stamp);
        }
        Ok(report)
    }

    /// [`PolicyDir::scan`] on a blocking thread, with each outcome logged.
    pub async fn scan_and_log(self: &Arc<Self>) {
        let me = self.clone();
        match tokio::task::spawn_blocking(move || me.scan()).await {
            Ok(Ok(report)) => {
                for eid in &report.registered {
                    tracing::info!(election = %hex::encode(eid), "policy registered");
                }
                for (path, why) in &report.failed {
                    tracing::error!(file = %path.display(), %why, "policy refused");
                }
            }
            Ok(Err(e)) => tracing::error!(error = %format!("{e:#}"), "policy scan failed"),
            Err(e) => tracing::error!(error = %e, "policy scan panicked"),
        }
    }

    /// Rescans every `every` until the task is aborted.
    pub fn watch(self: Arc<Self>, every: Duration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                self.scan_and_log().await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use ballot::mode::BallotMode;
    use ballot::params::Level;
    use ballot::testing::fixture;
    use csp::CspSigningKey;

    use super::*;

    fn mode() -> BallotMode {
        BallotMode {
            num_fields: 2,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 6,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: false,
        }
    }

    fn policy(seed: u64) -> StarkElectionParams {
        fixture(3, 2, mode(), 1, 2, seed).policy.clone()
    }

    fn dir(name: &str) -> (PathBuf, Arc<StarkValidator>, PolicyDir) {
        let d = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let v = Arc::new(StarkValidator::new());
        let p = PolicyDir::open(d.clone(), v.clone()).expect("open");
        (d, v, p)
    }

    #[test]
    fn registers_a_policy_once_and_ignores_other_files() {
        let (d, v, pd) = dir("policy-once");
        let p = policy(11);
        let eid = p.wardens.election_id;
        let path = write_policy(&d, &p).expect("write");
        std::fs::write(d.join("notes.txt"), b"not a policy").expect("write");
        let r = pd.scan().expect("scan");
        assert_eq!((r.registered, r.failed.len()), (vec![eid], 0));
        assert!(v.get(&eid).is_some());
        assert_eq!(read_policy(&path).expect("read"), p);
        let r = pd.scan().expect("rescan");
        assert!(r.registered.is_empty() && r.failed.is_empty(), "{r:?}");
    }

    #[test]
    fn refuses_misnamed_garbage_and_conflicting_policies() {
        let (d, v, pd) = dir("policy-refused");
        let (p, q) = (policy(12), policy(13));
        // p's bytes under q's name: nothing registered for either election.
        std::fs::write(d.join(policy_file_name(&q.wardens.election_id)), p.encode()).expect("w");
        std::fs::write(d.join(format!("{}.policy", "ab".repeat(32))), b"garbage").expect("w");
        let r = pd.scan().expect("scan");
        assert!(r.registered.is_empty());
        assert_eq!(r.failed.len(), 2, "{r:?}");
        assert!(v.get(&p.wardens.election_id).is_none());
        assert!(v.get(&q.wardens.election_id).is_none());

        // Another policy for a registered election (another CSP key) is refused, and the first
        // one stays.
        let (d, v, pd) = dir("policy-conflict");
        write_policy(&d, &p).expect("write");
        assert_eq!(pd.scan().expect("scan").registered.len(), 1);
        let other_csp = CspSigningKey::from_seed(&[7; 32]).public_key();
        let p2 = StarkElectionParams::new(
            p.wardens.clone(),
            other_csp,
            p.mode,
            p.max_weight,
            Level::L0,
        )
        .expect("policy");
        write_policy(&d, &p2).expect("overwrite");
        let r = pd.scan().expect("rescan");
        assert!(r.registered.is_empty());
        assert_eq!(r.failed.len(), 1, "{r:?}");
        let registered = v.get(&p.wardens.election_id).expect("registered");
        assert_eq!(registered.params(), &p);
    }
}
