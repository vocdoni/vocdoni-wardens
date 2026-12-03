//! D8 secret lifecycle: the per-election seed file is the only persisted election secret.
//! `<data_dir>/secrets/<election_id_hex>.seed`, mode 0600, fsynced (file and directory) before
//! `WardenElectionKey` is sent; overwritten with zeros, fsynced, unlinked on destruction.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use wardens_crypto::{KemSeed, SEED_LEN};
use wardens_protocol::ElectionId;
use wardens_protocol::wire::{hex32, parse_hex32};
use zeroize::Zeroizing;

const SEED_EXT: &str = "seed";
const TMP_EXT: &str = "seed.tmp";

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("seed file for this election already exists")]
    AlreadyExists,
    #[error("seed file has the wrong length")]
    Corrupt,
}

pub struct SecretStore {
    dir: PathBuf,
}

fn fsync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Overwrites the whole file with zeros and fsyncs it (logical erasure, D8 documented limit).
fn zero_file(path: &Path) -> io::Result<()> {
    let len = fs::metadata(path)?.len();
    let mut f = OpenOptions::new().write(true).open(path)?;
    let zeros = vec![0u8; usize::try_from(len).unwrap_or(SEED_LEN).max(SEED_LEN)];
    f.write_all(&zeros)?;
    f.sync_all()
}

impl SecretStore {
    /// Creates `<data_dir>/secrets` (mode 0700) and removes stale temporary seed files.
    pub fn open(data_dir: &Path) -> Result<SecretStore, SecretError> {
        let dir = data_dir.join("secrets");
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let store = SecretStore { dir };
        store.remove_stale_tmp()?;
        Ok(store)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, eid: &ElectionId) -> PathBuf {
        self.dir.join(format!("{}.{SEED_EXT}", hex32(eid)))
    }

    fn tmp_path(&self, eid: &ElectionId) -> PathBuf {
        self.dir.join(format!("{}.{TMP_EXT}", hex32(eid)))
    }

    pub fn exists(&self, eid: &ElectionId) -> bool {
        self.path(eid).exists()
    }

    /// Durably writes `rho_i`: tmp file (0600) -> write -> fsync -> rename -> fsync dir.
    pub fn write_seed(&self, eid: &ElectionId, seed: &KemSeed) -> Result<(), SecretError> {
        let path = self.path(eid);
        if path.exists() {
            return Err(SecretError::AlreadyExists);
        }
        let tmp = self.tmp_path(eid);
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(seed.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        fsync_dir(&self.dir)?;
        Ok(())
    }

    /// Reads `rho_i` into zeroizing memory; `None` if absent (never created or destroyed).
    pub fn read_seed(&self, eid: &ElectionId) -> Result<Option<KemSeed>, SecretError> {
        let mut f = match File::open(self.path(eid)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if f.metadata()?.len() != SEED_LEN as u64 {
            return Err(SecretError::Corrupt);
        }
        let mut buf = Zeroizing::new([0u8; SEED_LEN]);
        f.read_exact(buf.as_mut())?;
        Ok(Some(KemSeed::from_bytes(&buf)))
    }

    /// D8 destruction: zero-overwrite, fsync, unlink, fsync dir. Idempotent; returns whether a
    /// file was removed. Also removes a leftover temporary file for this election.
    pub fn destroy(&self, eid: &ElectionId) -> Result<bool, SecretError> {
        let mut removed = false;
        for path in [self.tmp_path(eid), self.path(eid)] {
            match zero_file(&path) {
                Ok(()) => {
                    fs::remove_file(&path)?;
                    removed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        if removed {
            fsync_dir(&self.dir)?;
        }
        Ok(removed)
    }

    /// Election ids that still have a seed file (start-up retry of destruction).
    pub fn list(&self) -> Result<Vec<ElectionId>, SecretError> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let name = name.to_string_lossy();
            if let Some(hex) = name.strip_suffix(&format!(".{SEED_EXT}"))
                && let Ok(id) = parse_hex32(hex)
            {
                out.push(id);
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    fn remove_stale_tmp(&self) -> Result<(), SecretError> {
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path.to_string_lossy().ends_with(&format!(".{TMP_EXT}")) {
                zero_file(&path)?;
                fs::remove_file(&path)?;
                fsync_dir(&self.dir)?;
            }
        }
        Ok(())
    }
}
