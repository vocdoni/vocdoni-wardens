//! Signed election policies from a directory: one `<election id hex>.policy` file per election,
//! holding a policy envelope signed by the election's organizer key. A file that fails any check
//! registers nothing, so that election refuses every ballot.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, anyhow, ensure};
use ballot::params::{MAX_POLICY_LEN, StarkElectionParams};
use circuit::validator::StarkValidator;
use wardens_crypto::sig::USER_SIG_LEN;
use wardens_crypto::{UserPublicKey, UserSigningKey, os_rng};
use wardens_protocol::ElectionId;
use wardens_protocol::params::compute_election_id;
use zeroize::Zeroizing;

/// Extension of a policy file.
pub const POLICY_EXT: &str = "policy";

/// Signature tag: the organizer signs `"vocdoni-wardens v1 stark-policy" || 0x00 || policy`.
pub const POLICY_SIG_TAG: &str = "stark-policy";

/// First byte of an envelope: `0x01 || u32 LE len || policy || ML-DSA-65 signature`.
pub const ENVELOPE_VERSION: u8 = 1;

/// Files above this size are refused unread past the cap (an envelope is at most 11,506 bytes).
const MAX_FILE_BYTES: usize = 1 << 16;

/// `<election id hex>.policy`.
pub fn policy_file_name(eid: &ElectionId) -> String {
    format!("{}.{POLICY_EXT}", hex::encode(eid))
}

fn envelope(policy: &[u8], sig: &[u8]) -> anyhow::Result<Vec<u8>> {
    let len = u32::try_from(policy.len())?;
    let mut out = Vec::with_capacity(5 + policy.len() + sig.len());
    out.push(ENVELOPE_VERSION);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(policy);
    out.extend_from_slice(sig);
    Ok(out)
}

/// The envelope of `policy` signed by `organizer`, which must be the key behind the embedded
/// params' `organizer_pk`.
pub fn sign_policy(
    policy: &StarkElectionParams,
    organizer: &UserSigningKey,
) -> anyhow::Result<Vec<u8>> {
    ensure!(
        organizer.public_key().as_bytes() == policy.wardens.organizer_pk.as_slice(),
        "the key is not the organizer key of election {}",
        hex::encode(policy.wardens.election_id)
    );
    let body = policy.encode();
    let sig = (organizer.sign(POLICY_SIG_TAG, &body, &mut os_rng()))
        .map_err(|e| anyhow!("signing: {e}"))?;
    envelope(&body, &sig)
}

/// Writes the signed envelope of `policy` into `dir` under [`policy_file_name`], through a
/// temporary file and a rename so a scan never reads it half written.
pub fn write_policy(
    dir: &Path,
    policy: &StarkElectionParams,
    organizer: &UserSigningKey,
) -> anyhow::Result<PathBuf> {
    let bytes = sign_policy(policy, organizer)?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(policy_file_name(&policy.wardens.election_id));
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("renaming to {}", path.display()))?;
    Ok(path)
}

/// An organizer key file: the 32-byte ML-DSA-65 seed as 64 hex digits.
pub fn read_organizer_key(path: &Path) -> anyhow::Result<UserSigningKey> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
    );
    let seed = Zeroizing::new(hex::decode(text.trim()).context("organizer key: not hex")?);
    let seed: &[u8; 32] = (seed.as_slice().try_into())
        .map_err(|_| anyhow!("organizer key: {} bytes, want a 32-byte seed", seed.len()))?;
    Ok(UserSigningKey::from_seed(seed))
}

/// Parses an envelope and checks it: the policy decodes strictly, its election id derives from
/// its `organizer_pk` and `organizer_nonce`, and the signature verifies under that key. Equality
/// with the election's signed params is checked by `StarkValidator` on every ballot.
pub fn open_envelope(bytes: &[u8]) -> anyhow::Result<StarkElectionParams> {
    ensure!(
        bytes.len() <= MAX_FILE_BYTES,
        "file of {} bytes",
        bytes.len()
    );
    let (&version, rest) = bytes.split_first().ok_or_else(|| anyhow!("empty file"))?;
    ensure!(version == ENVELOPE_VERSION, "envelope version {version}");
    let (len, rest) = rest
        .split_first_chunk::<4>()
        .ok_or_else(|| anyhow!("truncated envelope"))?;
    let len = usize::try_from(u32::from_le_bytes(*len))?;
    ensure!(len <= MAX_POLICY_LEN, "policy of {len} bytes");
    ensure!(
        len.checked_add(USER_SIG_LEN) == Some(rest.len()),
        "envelope length does not match"
    );
    let (body, sig) = rest.split_at(len);
    let policy = StarkElectionParams::decode(body).map_err(|e| anyhow!("policy: {e}"))?;
    let w = &policy.wardens;
    ensure!(
        compute_election_id(&w.organizer_pk, &w.organizer_nonce) == w.election_id,
        "election id does not derive from the organizer key and nonce"
    );
    let pk =
        UserPublicKey::from_bytes(&w.organizer_pk).map_err(|e| anyhow!("organizer key: {e}"))?;
    (pk.verify(POLICY_SIG_TAG, body, sig)).map_err(|e| anyhow!("organizer signature: {e}"))?;
    Ok(policy)
}

/// At most `MAX_FILE_BYTES + 1` bytes of `path`, so an oversized file is not read whole.
fn read_capped(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let cap = u64::try_from(MAX_FILE_BYTES + 1).unwrap_or(u64::MAX);
    std::fs::File::open(path)?
        .take(cap)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn open_file(path: &Path, bytes: &[u8]) -> anyhow::Result<StarkElectionParams> {
    let policy = open_envelope(bytes)?;
    let want = policy_file_name(&policy.wardens.election_id);
    ensure!(
        path.file_name().and_then(|n| n.to_str()) == Some(want.as_str()),
        "the policy is for election {}, the file name says otherwise",
        hex::encode(policy.wardens.election_id)
    );
    Ok(policy)
}

/// Reads and checks one policy file ([`open_envelope`]) and that its name is its election id.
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
    use ballot::mode::BallotMode;
    use ballot::params::Level;
    use ballot::testing::{Fixture, fixture};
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

    fn election(seed: u64) -> Arc<Fixture> {
        fixture(3, 2, mode(), 1, 2, seed)
    }

    /// `p` with another CSP key: same election, another policy.
    fn other_csp(p: &StarkElectionParams) -> StarkElectionParams {
        let csp = CspSigningKey::from_seed(&[7; 32]).public_key();
        StarkElectionParams::new(p.wardens.clone(), csp, p.mode, p.max_weight, Level::L0)
            .expect("policy")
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

    #[test]
    fn registers_a_signed_policy_once_and_ignores_other_files() {
        let (d, v, pd) = dir("policy-once");
        let f = election(11);
        let eid = f.policy.wardens.election_id;
        let path = write_policy(&d, &f.policy, &f.organizer).expect("write");
        std::fs::write(d.join("notes.txt"), b"not a policy").expect("write");
        let r = pd.scan().expect("scan");
        assert_eq!((r.registered, r.failed.len()), (vec![eid], 0));
        assert!(v.get(&eid).is_some());
        assert_eq!(read_policy(&path).expect("read"), f.policy);
        let r = pd.scan().expect("rescan");
        assert!(r.registered.is_empty() && r.failed.is_empty(), "{r:?}");
    }

    #[test]
    fn refuses_a_wrong_signer_a_tampered_body_and_a_params_mismatch() {
        let (f, g) = (election(12), election(13));
        let p = &f.policy;
        let eid = p.wardens.election_id;
        let name = policy_file_name(&eid);
        assert!(
            sign_policy(p, &g.organizer).is_err(),
            "signing checks the key"
        );

        // Wrong signer: g's organizer signs f's policy.
        let (d, v, pd) = dir("policy-signer");
        let body = p.encode();
        let sig = g
            .organizer
            .sign(POLICY_SIG_TAG, &body, &mut os_rng())
            .expect("sign");
        std::fs::write(d.join(&name), envelope(&body, &sig).expect("env")).expect("w");
        assert!(refused(&pd).contains("organizer signature"));
        assert!(v.get(&eid).is_none());

        // Tampered body: the CSP key swapped under the organizer's signature of the original.
        let (d, v, pd) = dir("policy-tampered");
        let sig = f
            .organizer
            .sign(POLICY_SIG_TAG, &body, &mut os_rng())
            .expect("sign");
        let forged = envelope(&other_csp(p).encode(), &sig).expect("env");
        std::fs::write(d.join(&name), forged).expect("w");
        assert!(refused(&pd).contains("organizer signature"));
        assert!(v.get(&eid).is_none());

        // Params mismatch: g's organizer validly signs a policy claiming f's election id under
        // its own key, which that id does not derive from.
        let (d, v, pd) = dir("policy-mismatch");
        let mut w = g.policy.wardens.clone();
        w.election_id = eid;
        let q = StarkElectionParams::new(w, g.policy.csp_pk.clone(), p.mode, 1, Level::L0)
            .expect("policy");
        let body = q.encode();
        let sig = g
            .organizer
            .sign(POLICY_SIG_TAG, &body, &mut os_rng())
            .expect("sign");
        std::fs::write(d.join(&name), envelope(&body, &sig).expect("env")).expect("w");
        assert!(refused(&pd).contains("does not derive"));
        assert!(v.get(&eid).is_none());

        // A valid envelope under another election's name, and garbage.
        let (d, v, pd) = dir("policy-misnamed");
        let other = d.join(policy_file_name(&g.policy.wardens.election_id));
        std::fs::write(other, sign_policy(p, &f.organizer).expect("sign")).expect("w");
        assert!(refused(&pd).contains("file name"));
        std::fs::write(d.join(format!("{}.policy", "ab".repeat(32))), b"garbage").expect("w");
        assert!(refused(&pd).contains("envelope version"));
        assert!(v.get(&eid).is_none());
    }

    #[test]
    fn keeps_the_first_of_two_signed_policies_for_one_election() {
        let (d, v, pd) = dir("policy-conflict");
        let f = election(14);
        write_policy(&d, &f.policy, &f.organizer).expect("write");
        assert_eq!(pd.scan().expect("scan").registered.len(), 1);
        write_policy(&d, &other_csp(&f.policy), &f.organizer).expect("overwrite");
        refused(&pd);
        let registered = v.get(&f.policy.wardens.election_id).expect("registered");
        assert_eq!(registered.params(), &f.policy);
    }

    #[test]
    fn reports_a_refused_oversized_or_unreadable_file_once_per_content() {
        let (d, _, pd) = dir("policy-log-once");
        let bad = d.join(format!("{}.policy", "cd".repeat(32)));
        std::fs::write(&bad, b"garbage").expect("w");
        refused(&pd);
        assert!(pd.scan().expect("rescan").failed.is_empty());
        std::fs::write(&bad, vec![1u8; MAX_FILE_BYTES + 10]).expect("w");
        assert!(refused(&pd).contains("file of"));
        assert!(pd.scan().expect("rescan").failed.is_empty());
        // A directory with the extension cannot be read as a file.
        std::fs::remove_file(&bad).expect("rm");
        std::fs::create_dir(&bad).expect("mkdir");
        assert!(refused(&pd).contains("reading"));
        assert!(pd.scan().expect("rescan").failed.is_empty());
    }
}
