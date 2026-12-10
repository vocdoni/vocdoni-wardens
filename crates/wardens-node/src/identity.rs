//! Warden identity key: `<data_dir>/identity.key`, 64 bytes, mode 0600, in a 0700 data dir.
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use wardens_crypto::{WARDEN_SK_LEN, WardenSigningKey, os_rng};
use zeroize::Zeroizing;

use crate::error::NodeError;

pub const IDENTITY_FILE: &str = "identity.key";

pub fn identity_path(data_dir: &Path) -> PathBuf {
    data_dir.join(IDENTITY_FILE)
}

/// Creates the data dir (and any missing parent) with mode 0700, and sets the data dir itself
/// to 0700 if it already existed: it holds the identity key and the seeds.
pub fn create_data_dir(data_dir: &Path) -> io::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)?;
    fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700))
}

/// The process status file read for the effective uid.
const PROC_STATUS: &str = "/proc/self/status";

/// The effective uid, from `status` (`/proc/self/status`), else as the owner of a file this
/// process creates in `data_dir` (a new file belongs to the effective uid). `None` when neither
/// works.
fn effective_uid(status: &Path, data_dir: &Path) -> Option<u32> {
    proc_uid(status).or_else(|| probe_uid(data_dir))
}

fn proc_uid(status: &Path) -> Option<u32> {
    let status = fs::read_to_string(status).ok()?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// The owner of a fresh file in `dir`, removed again.
fn probe_uid(dir: &Path) -> Option<u32> {
    let mut nonce = [0u8; 8];
    rand::Rng::fill_bytes(&mut os_rng(), &mut nonce);
    let path = dir.join(format!(".uid-probe-{}", u64::from_le_bytes(nonce)));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .ok()?;
    let uid = file.metadata().map(|m| m.uid());
    drop(file);
    let _ = fs::remove_file(&path);
    uid.ok()
}

/// Refuses a key file that another user could have written or can read: it must be a regular
/// file of the effective user with mode 0600. Without an effective uid (`owner`) every key is
/// refused: a directory's owner says nothing about who runs the process.
fn check_key_file(meta: &fs::Metadata, owner: Option<u32>, path: &Path) -> Result<(), NodeError> {
    let Some(owner) = owner else {
        return Err(NodeError::Config(format!(
            "cannot establish the effective uid; refusing {} as the identity key",
            path.display()
        )));
    };
    let why = if !meta.file_type().is_file() {
        Some("is not a regular file".to_string())
    } else if meta.uid() != owner {
        Some(format!("is owned by uid {}, not {owner}", meta.uid()))
    } else if meta.mode() & 0o7777 != 0o600 {
        Some(format!("has mode {:o}, not 600", meta.mode() & 0o7777))
    } else {
        None
    };
    match why {
        Some(why) => Err(NodeError::Config(format!(
            "{} {why}; refusing to use it as the identity key",
            path.display()
        ))),
        None => Ok(()),
    }
}

/// Loads the identity key, or creates it (fresh from the OS CSPRNG, written 0600 and fsynced
/// with its directory) if the file does not exist. Owner, type and mode are checked on the
/// opened file, so a swapped path cannot pass the check.
pub fn load_or_create(data_dir: &Path) -> Result<WardenSigningKey, NodeError> {
    load_or_create_with(data_dir, Path::new(PROC_STATUS))
}

/// [`load_or_create`] reading the effective uid from `status` instead of `/proc/self/status`
/// (test hook: a missing file forces the fallback).
#[cfg(feature = "test-hooks")]
pub fn load_or_create_from(data_dir: &Path, status: &Path) -> Result<WardenSigningKey, NodeError> {
    load_or_create_with(data_dir, status)
}

fn load_or_create_with(data_dir: &Path, status: &Path) -> Result<WardenSigningKey, NodeError> {
    let path = identity_path(data_dir);
    match File::open(&path) {
        Ok(mut f) => {
            let meta = f.metadata()?;
            check_key_file(&meta, effective_uid(status, data_dir), &path)?;
            if meta.len() != WARDEN_SK_LEN as u64 {
                return Err(NodeError::Config(format!(
                    "{} must hold exactly {WARDEN_SK_LEN} bytes",
                    path.display()
                )));
            }
            let mut buf = Zeroizing::new([0u8; WARDEN_SK_LEN]);
            f.read_exact(buf.as_mut())?;
            Ok(WardenSigningKey::from_bytes(buf.as_ref())?)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            create_data_dir(data_dir)?;
            let sk = WardenSigningKey::generate(&mut os_rng());
            let bytes = sk.to_bytes();
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            File::open(data_dir)?.sync_all()?;
            Ok(sk)
        }
        Err(e) => Err(e.into()),
    }
}
