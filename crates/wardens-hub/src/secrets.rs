//! R4: the per-election key the hub seals openings, dummy secrets and flag keys under at rest.
//! `<data_dir>/secrets/<election_id_hex>.key`, mode 0600, fsynced (file and directory) before
//! anything is sealed under it; overwritten with zeros, fsynced and unlinked when the election
//! is Finished or Failed, so its sealed rows (deleted too) can never be opened again.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use wardens_crypto::{Digest, seal, unseal};
use wardens_protocol::package::HandleOpening;
use wardens_protocol::wire::{DummyMaterial, decode, encode, hex32};
use wardens_protocol::{ElectionId, VoterId};
use zeroize::Zeroizing;

pub type ElectionKey = Zeroizing<[u8; 32]>;

pub struct KeyStore {
    dir: PathBuf,
}

fn fsync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

impl KeyStore {
    /// Creates `<data_dir>/secrets` (mode 0700).
    pub fn open(data_dir: &Path) -> io::Result<KeyStore> {
        let dir = data_dir.join("secrets");
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(KeyStore { dir })
    }

    pub fn path(&self, eid: &ElectionId) -> PathBuf {
        self.dir.join(format!("{}.key", hex32(eid)))
    }

    /// The election's key, created (exclusively, durably) on first use.
    pub fn get_or_create(&self, eid: &ElectionId) -> io::Result<ElectionKey> {
        if let Some(k) = self.load(eid)? {
            return Ok(k);
        }
        let key: ElectionKey = Zeroizing::new(wardens_crypto::random_bytes::<32>());
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path(eid))?;
        f.write_all(key.as_ref())?;
        f.sync_all()?;
        fsync_dir(&self.dir)?;
        Ok(key)
    }

    /// The election's key; `None` once destroyed (or never created).
    pub fn load(&self, eid: &ElectionId) -> io::Result<Option<ElectionKey>> {
        let mut f = match File::open(self.path(eid)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut key: ElectionKey = Zeroizing::new([0u8; 32]);
        f.read_exact(key.as_mut())?;
        Ok(Some(key))
    }

    /// The elections with a key file.
    pub fn list(&self) -> io::Result<Vec<ElectionId>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let id = name.to_str().and_then(|n| n.strip_suffix(".key"));
            if let Some(eid) = id.and_then(|n| wardens_protocol::wire::parse_hex32(n).ok()) {
                out.push(eid);
            }
        }
        Ok(out)
    }

    /// Zero-overwrite, fsync, unlink, fsync dir. Idempotent.
    pub fn destroy(&self, eid: &ElectionId) -> io::Result<()> {
        let path = self.path(eid);
        match OpenOptions::new().write(true).open(&path) {
            Ok(mut f) => {
                f.write_all(&[0u8; 32])?;
                f.sync_all()?;
                drop(f);
                fs::remove_file(&path)?;
                fsync_dir(&self.dir)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn aad(kind: &[u8], eid: &ElectionId, row: &[u8]) -> Vec<u8> {
    [kind, eid.as_slice(), row].concat()
}

/// A package's opening and intake sequence number, `voter_id || rho || seq LE`, sealed to its row.
pub fn seal_opening(
    key: &ElectionKey,
    eid: &ElectionId,
    digest: &Digest,
    o: &HandleOpening,
    seq: u64,
) -> Option<Vec<u8>> {
    let pt = Zeroizing::new([&o.voter_id[..], &o.rho[..], &seq.to_le_bytes()].concat());
    seal(
        key,
        &aad(b"opening", eid, digest),
        &pt,
        &mut wardens_crypto::os_rng(),
    )
    .ok()
}

pub fn unseal_opening(
    key: &ElectionKey,
    eid: &ElectionId,
    digest: &Digest,
    sealed: &[u8],
) -> Option<(HandleOpening, u64)> {
    let pt = unseal(key, &aad(b"opening", eid, digest), sealed).ok()?;
    let (v, rest) = pt.split_first_chunk::<32>()?;
    let (rho, rest) = rest.split_first_chunk::<32>()?;
    let seq: [u8; 8] = rest.try_into().ok()?;
    Some((
        HandleOpening {
            voter_id: *v,
            rho: *rho,
        },
        u64::from_le_bytes(seq),
    ))
}

pub fn seal_dummy(key: &ElectionKey, eid: &ElectionId, m: &DummyMaterial) -> Option<Vec<u8>> {
    let pt = Zeroizing::new(encode(m).ok()?);
    let id = m.voter_id();
    seal(
        key,
        &aad(b"dummy", eid, &id),
        &pt,
        &mut wardens_crypto::os_rng(),
    )
    .ok()
}

pub fn unseal_dummy(
    key: &ElectionKey,
    eid: &ElectionId,
    voter_id: &VoterId,
    sealed: &[u8],
) -> Option<DummyMaterial> {
    let pt = unseal(key, &aad(b"dummy", eid, voter_id), sealed).ok()?;
    let m: DummyMaterial = decode(&pt).ok()?;
    (m.voter_id() == *voter_id).then_some(m)
}

pub fn seal_flag_key(
    key: &ElectionKey,
    eid: &ElectionId,
    index: u8,
    kf: &Digest,
) -> Option<Vec<u8>> {
    seal(
        key,
        &aad(b"flag-key", eid, &[index]),
        kf,
        &mut wardens_crypto::os_rng(),
    )
    .ok()
}

pub fn unseal_flag_key(
    key: &ElectionKey,
    eid: &ElectionId,
    index: u8,
    sealed: &[u8],
) -> Option<Zeroizing<Digest>> {
    let pt = unseal(key, &aad(b"flag-key", eid, &[index]), sealed).ok()?;
    Some(Zeroizing::new(pt.as_slice().try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_rows_open_only_in_their_row() {
        let (key, eid) = (Zeroizing::new([3u8; 32]), [9u8; 32]);
        let o = HandleOpening {
            voter_id: [1; 32],
            rho: [2; 32],
        };
        let s = seal_opening(&key, &eid, &[5; 32], &o, 77).unwrap();
        assert_eq!(
            unseal_opening(&key, &eid, &[5; 32], &s),
            Some((o.clone(), 77))
        );
        assert_eq!(unseal_opening(&key, &eid, &[6; 32], &s), None);
        assert_eq!(unseal_opening(&key, &[8; 32], &[5; 32], &s), None);
        let s = seal_flag_key(&key, &eid, 2, &[4; 32]).unwrap();
        assert_eq!(
            unseal_flag_key(&key, &eid, 2, &s).as_deref(),
            Some(&[4u8; 32])
        );
        assert!(unseal_flag_key(&key, &eid, 3, &s).is_none());
        let m = DummyMaterial {
            sk: [7; 32],
            credential: vec![1, 2, 3],
        };
        let s = seal_dummy(&key, &eid, &m).unwrap();
        assert_eq!(unseal_dummy(&key, &eid, &m.voter_id(), &s), Some(m));
        assert_eq!(unseal_dummy(&key, &eid, &[0; 32], &s), None);
    }
}
