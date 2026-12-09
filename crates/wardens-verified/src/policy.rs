//! Election policies from a directory: one `<election id hex>.policy` file per election, holding
//! `StarkElectionParams::encode()`. A file is unsigned: its params' `ballot_rules` must be the
//! digest of its rules, and the `StarkValidator` refuses any election whose organizer-signed
//! params differ. A file that fails any check, an unverified election's included, registers
//! nothing, so that election refuses every ballot.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, anyhow, ensure};
use wardens_ballot::params::{MAX_POLICY_LEN, StarkElectionParams};
use wardens_circuit::validator::StarkValidator;
use wardens_protocol::ElectionId;
use wardens_protocol::params::compute_election_id;

/// Extension of a policy file.
pub const POLICY_EXT: &str = "policy";

/// `<election id hex>.policy`.
pub fn policy_file_name(eid: &ElectionId) -> String {
    format!("{}.{POLICY_EXT}", hex::encode(eid))
}

/// Writes `policy.encode()` into `dir` under [`policy_file_name`], through a temporary file and a
/// rename so a scan never reads it half written.
pub fn write_policy(dir: &Path, policy: &StarkElectionParams) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(policy_file_name(&policy.wardens.election_id));
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, policy.encode()).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("renaming to {}", path.display()))?;
    Ok(path)
}

/// Checks policy bytes: strict decoding (`ballot_rules` the rules' digest), a verified election,
/// an id derived from `organizer_pk` and `organizer_nonce`.
/// `StarkValidator` compares the policy with the election's signed params on every ballot.
pub fn open_policy(bytes: &[u8]) -> anyhow::Result<StarkElectionParams> {
    ensure!(
        bytes.len() <= MAX_POLICY_LEN,
        "file of {} bytes",
        bytes.len()
    );
    let policy = StarkElectionParams::decode(bytes).map_err(|e| anyhow!("policy: {e}"))?;
    let w = &policy.wardens;
    ensure!(
        w.verified(),
        "the election is not verified (FLAG_VERIFIED unset): these binaries serve verified elections only"
    );
    ensure!(
        compute_election_id(&w.organizer_pk, &w.organizer_nonce) == w.election_id,
        "election id does not derive from the organizer key and nonce"
    );
    Ok(policy)
}

/// At most `MAX_POLICY_LEN + 1` bytes of `path`, so an oversized file is not read whole.
fn read_capped(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let cap = u64::try_from(MAX_POLICY_LEN + 1).unwrap_or(u64::MAX);
    std::fs::File::open(path)?
        .take(cap)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn open_file(path: &Path, bytes: &[u8]) -> anyhow::Result<StarkElectionParams> {
    let policy = open_policy(bytes)?;
    let want = policy_file_name(&policy.wardens.election_id);
    ensure!(
        path.file_name().and_then(|n| n.to_str()) == Some(want.as_str()),
        "the policy is for election {}, the file name says otherwise",
        hex::encode(policy.wardens.election_id)
    );
    Ok(policy)
}

/// Reads and checks one policy file ([`open_policy`]) and that its name is its election id.
pub fn read_policy(path: &Path) -> anyhow::Result<StarkElectionParams> {
    open_file(path, &read_capped(path)?)
}

/// What one scan did.
#[derive(Debug, Default)]
pub struct ScanReport {
    pub registered: Vec<ElectionId>,
    pub failed: Vec<(PathBuf, String)>,
}

/// A policy directory feeding one [`StarkValidator`]. A file is checked and reported again only
/// when its content (or, for an unreadable file, its read error) changes.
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
            // An unreadable file has no content: its stamp is the error, retried every scan.
            let read = read_capped(&path);
            let stamp = match &read {
                Ok(bytes) => blake3::hash(bytes),
                Err(e) => blake3::hash(format!("unreadable: {e}").as_bytes()),
            };
            {
                let seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
                if seen.get(&path) == Some(&stamp) {
                    continue;
                }
            }
            let outcome = read
                .map_err(|e| anyhow!("reading: {e}"))
                .and_then(|bytes| open_file(&path, &bytes))
                .and_then(|p| {
                    let eid = p.wardens.election_id;
                    self.validator.register(p).map_err(|e| anyhow!("{e}"))?;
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
    use wardens_ballot::mode::BallotMode;
    use wardens_ballot::params::ballot_rules;
    use wardens_ballot::testing::{Fixture, fixture};
    use wardens_protocol::params::FLAG_VERIFIED;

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

    fn election(seed: u64) -> Arc<Fixture> {
        fixture(3, 2, mode(), 1, 2, seed)
    }

    /// The fixture's policy with `FLAG_VERIFIED`, which these binaries require.
    fn verified(f: &Fixture) -> StarkElectionParams {
        let mut w = f.policy.wardens.clone();
        w.flags |= FLAG_VERIFIED;
        StarkElectionParams::new(w, f.policy.mode, f.policy.max_weight).expect("policy")
    }

    /// `p` with another `min_value_sum` and the params' rules to match: same election id and
    /// packing, another policy.
    fn other_mode(p: &StarkElectionParams) -> StarkElectionParams {
        let mode = BallotMode {
            min_value_sum: p.mode.min_value_sum + 1,
            ..p.mode
        };
        let mut w = p.wardens.clone();
        w.ballot_rules = ballot_rules(&mode, p.max_weight, w.voter_cap()).expect("rules");
        StarkElectionParams::new(w, mode, p.max_weight).expect("policy")
    }

    fn dir(name: &str) -> (PathBuf, Arc<StarkValidator>, PolicyDir) {
        let d = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let v = Arc::new(StarkValidator::new());
        let p = PolicyDir::open(d.clone(), v.clone()).expect("open");
        (d, v, p)
    }

    /// The one refusal of a scan; panics unless exactly one file failed and none registered.
    #[track_caller]
    fn refused(pd: &PolicyDir) -> String {
        let r = pd.scan().expect("scan");
        assert!(r.registered.is_empty(), "{r:?}");
        assert_eq!(r.failed.len(), 1, "{r:?}");
        r.failed[0].1.clone()
    }

    /// A CSP-mode policy (SPEC.md "Census and CSP modes"): its packing follows `max_voters`, it
    /// fits the policy size cap, it registers, its validator bounds weights, and the operator's
    /// report names the mode, the cap and a hash of the CSP key.
    #[test]
    fn a_csp_policy_registers_and_describes_its_key() {
        use wardens_ballot::packing::wardens_shape;
        use wardens_ballot::params::MAX_POLICY_LEN;
        use wardens_crypto::UserSigningKey;
        use wardens_protocol::credential::CspPublicKey;
        use wardens_protocol::params::Eligibility;
        use wardens_protocol::validator::BallotValidator;

        let (d, v, pd) = dir("policy-csp");
        let base = verified(&election(13));
        let csp_pk = CspPublicKey::from_user_key(&UserSigningKey::from_seed(&[4; 32]).public_key());
        let mut w = base.wardens.clone();
        w.eligibility = Eligibility::Csp {
            csp_pk: csp_pk.clone(),
            max_voters: 1_000_000,
        };
        (w.num_fields, w.max_value) =
            wardens_shape(&base.mode, base.max_weight, 1_000_000).expect("shape");
        w.ballot_rules = ballot_rules(&base.mode, base.max_weight, 1_000_000).expect("rules");
        let p = StarkElectionParams::new(w, base.mode, base.max_weight).expect("policy");
        assert_ne!(p.packing(), base.packing());
        assert!(p.encode().len() <= MAX_POLICY_LEN, "{}", p.encode().len());
        let path = write_policy(&d, &p).expect("write");
        let r = pd.scan().expect("scan");
        assert_eq!(r.registered, vec![p.wardens.election_id]);
        assert_eq!(v.max_weight(&p.wardens), Some(p.max_weight));
        assert_eq!(v.max_weight(&base.wardens), None);
        let report = crate::warden::describe_policy(&path).expect("describe");
        let key = blake3::hash(csp_pk.as_bytes()).to_hex();
        assert!(
            report.contains(&format!("eligibility    csp, key blake3 {key}")),
            "{report}"
        );
        assert!(report.contains("voter cap      1000000"), "{report}");
    }

    #[test]
    fn registers_a_policy_once_and_ignores_other_files() {
        let (d, v, pd) = dir("policy-once");
        let p = verified(&election(11));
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
    fn refuses_rules_other_than_the_params_and_a_foreign_election_id() {
        let (f, g) = (election(12), election(13));
        let p = &verified(&f);
        let eid = p.wardens.election_id;
        let name = policy_file_name(&eid);

        // A valid policy of an unverified election.
        let (d, v, pd) = dir("policy-unverified");
        std::fs::write(d.join(&name), f.policy.encode()).expect("w");
        assert!(refused(&pd).contains("not verified"));
        assert!(v.get(&eid).is_none());

        // Another mode under the same params: their ballot_rules no longer match.
        let (d, v, pd) = dir("policy-rules");
        let mut tampered = p.clone();
        tampered.mode.min_value_sum += 1;
        std::fs::write(d.join(&name), tampered.encode()).expect("w");
        assert!(refused(&pd).contains("ballot_rules"));
        assert!(v.get(&eid).is_none());

        // g's params under f's election id, which does not derive from g's organizer key.
        let (d, v, pd) = dir("policy-foreign-id");
        let mut w = verified(&g).wardens;
        w.election_id = eid;
        let q = StarkElectionParams::new(w, g.policy.mode, g.policy.max_weight).expect("policy");
        std::fs::write(d.join(&name), q.encode()).expect("w");
        assert!(refused(&pd).contains("does not derive"));
        assert!(v.get(&eid).is_none());

        // A valid policy under another election's name, and garbage.
        let (d, v, pd) = dir("policy-misnamed");
        let other = d.join(policy_file_name(&g.policy.wardens.election_id));
        std::fs::write(other, p.encode()).expect("w");
        assert!(refused(&pd).contains("file name"));
        std::fs::write(d.join(format!("{}.policy", "ab".repeat(32))), b"garbage").expect("w");
        assert!(refused(&pd).contains("malformed"));
        assert!(v.get(&eid).is_none());
    }

    #[test]
    fn keeps_the_first_of_two_policies_for_one_election() {
        let (d, v, pd) = dir("policy-conflict");
        let p = verified(&election(14));
        write_policy(&d, &p).expect("write");
        assert_eq!(pd.scan().expect("scan").registered.len(), 1);
        write_policy(&d, &other_mode(&p)).expect("overwrite");
        refused(&pd);
        let registered = v.get(&p.wardens.election_id).expect("registered");
        assert_eq!(registered.params(), &p);
    }

    #[test]
    fn reports_a_refused_oversized_or_unreadable_file_once_per_content() {
        let (d, _, pd) = dir("policy-log-once");
        let bad = d.join(format!("{}.policy", "cd".repeat(32)));
        std::fs::write(&bad, b"garbage").expect("w");
        refused(&pd);
        assert!(pd.scan().expect("rescan").failed.is_empty());
        std::fs::write(&bad, vec![1u8; MAX_POLICY_LEN + 10]).expect("w");
        assert!(refused(&pd).contains("file of"));
        assert!(pd.scan().expect("rescan").failed.is_empty());
        // A directory with the extension cannot be read as a file.
        std::fs::remove_file(&bad).expect("rm");
        std::fs::create_dir(&bad).expect("mkdir");
        assert!(refused(&pd).contains("reading"));
        assert!(pd.scan().expect("rescan").failed.is_empty());
    }
}
