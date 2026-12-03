//! Warden identity key: `<data_dir>/identity.key`, 64 bytes, mode 0600.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use wardens_crypto::{WARDEN_SK_LEN, WardenSigningKey, os_rng};
use zeroize::Zeroizing;

use crate::error::NodeError;

pub const IDENTITY_FILE: &str = "identity.key";

pub fn identity_path(data_dir: &Path) -> PathBuf {
    data_dir.join(IDENTITY_FILE)
}

/// Loads the identity key, or creates it (fresh from the OS CSPRNG, written 0600 and fsynced
/// with its directory) if the file does not exist.
pub fn load_or_create(data_dir: &Path) -> Result<WardenSigningKey, NodeError> {
    let path = identity_path(data_dir);
    match File::open(&path) {
        Ok(mut f) => {
            if f.metadata()?.len() != WARDEN_SK_LEN as u64 {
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
            fs::create_dir_all(data_dir)?;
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
