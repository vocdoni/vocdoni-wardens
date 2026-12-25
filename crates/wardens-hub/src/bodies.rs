//! Ballot bodies by address (SPEC.md "Ingest queue", Storage): every reader of body bytes goes
//! through [`BodyStore`], keyed by `(election_id, body_hash)`. [`FileBodies`] keeps one
//! write-once file per body under `<data-dir>/bodies/`; only the enqueue task and the hub's writer
//! create an address, and only the writer unlinks one.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use wardens_protocol::wire::hex32;
use wardens_protocol::{Digest, ElectionId};

use crate::HubConfig;
use crate::error::HubError;
use crate::store::{self, Db};

/// What a body read finds at an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyRead {
    /// The whole body: envelope, then proof.
    Present(Vec<u8>),
    /// Its proof was purged; only the envelope is kept.
    Purged,
    Missing,
}

/// One byte range of a body, as a `Range: bytes=` header names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteRange {
    /// `a-b`, both inclusive, `a <= b`.
    FromTo(u64, u64),
    /// `a-`: from `a` to the end.
    From(u64),
    /// `-n`: the last `n` bytes.
    Suffix(u64),
}

impl ByteRange {
    /// The first and last (inclusive) byte of the range in a body of `len` bytes, `None` when
    /// none of its bytes is there (RFC 9110 "Range": unsatisfiable).
    pub fn resolve(self, len: u64) -> Option<(u64, u64)> {
        let end = len.checked_sub(1)?;
        match self {
            ByteRange::FromTo(a, b) => (a <= end).then(|| (a, b.min(end))),
            ByteRange::From(a) => (a <= end).then_some((a, end)),
            ByteRange::Suffix(0) => None,
            ByteRange::Suffix(n) => Some((len - n.min(len), end)),
        }
    }
}

/// What a ranged body read finds at an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RangeRead {
    /// Bytes `first..first + bytes.len()` of a body of `len` bytes.
    Slice {
        bytes: Vec<u8>,
        first: u64,
        len: u64,
    },
    /// The range misses the body of `len` bytes.
    Unsatisfiable {
        len: u64,
    },
    Purged,
    Missing,
}

impl RangeRead {
    /// `range` of a whole body read.
    pub fn of(read: BodyRead, range: ByteRange) -> RangeRead {
        match read {
            BodyRead::Present(mut bytes) => {
                let len = bytes.len() as u64;
                match range.resolve(len) {
                    Some((first, last)) => {
                        bytes.truncate(last as usize + 1);
                        bytes.drain(..first as usize);
                        RangeRead::Slice { bytes, first, len }
                    }
                    None => RangeRead::Unsatisfiable { len },
                }
            }
            BodyRead::Purged => RangeRead::Purged,
            BodyRead::Missing => RangeRead::Missing,
        }
    }
}

/// The hub's ballot bodies. Reads never touch the hub's writer.
pub trait BodyStore: Send + Sync + 'static {
    fn read(&self, eid: &ElectionId, hash: &Digest) -> std::io::Result<BodyRead>;
    /// `range` of the body; this default reads it whole, [`FileBodies`] seeks to the slice.
    fn read_range(
        &self,
        eid: &ElectionId,
        hash: &Digest,
        range: ByteRange,
    ) -> std::io::Result<RangeRead> {
        Ok(RangeRead::of(self.read(eid, hash)?, range))
    }
    /// The envelope of a body, its first `env_len` bytes, also after a proof purge; `None`
    /// when neither is stored.
    fn read_envelope(
        &self,
        eid: &ElectionId,
        hash: &Digest,
        env_len: u64,
    ) -> std::io::Result<Option<Vec<u8>>>;
    /// True if the body is stored, `len` bytes long and hashes to `hash`.
    fn intact(&self, eid: &ElectionId, hash: &Digest, len: u64) -> std::io::Result<bool>;
    /// True while the body's package is queued or held, not logged.
    fn unlogged(&self, eid: &ElectionId, hash: &Digest) -> bool;
}

/// The hub's body store: `bodies_override` under `test-hooks`, else the [`FileBodies`] of the
/// data directory. Either way the files are attached to the writer and swept
/// ([`startup_sweep`]) before the hub serves, and their full check starts in the background.
pub fn open_store(config: &HubConfig, db: &Db) -> Result<Arc<dyn BodyStore>, HubError> {
    #[allow(unused_mut)]
    let mut files = FileBodies::open(&config.db_path());
    #[cfg(feature = "test-hooks")]
    {
        files.crash_at = config.hooks.crash_at;
    }
    let files = Arc::new(files);
    db.attach_files(files.clone())?;
    db.write_now(|c| startup_sweep(c, &files))?;
    background_check(
        config.db_path(),
        files.clone(),
        db.dead_flag(),
        config.body_check_rate,
        config.body_check_period,
    );
    #[cfg(feature = "test-hooks")]
    if let Some(b) = &config.bodies_override {
        return Ok(b.clone());
    }
    Ok(files)
}

/// A body written and fsynced under its election's `tmp/`, waiting for the writer to give it
/// its address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staged {
    pub eid: ElectionId,
    pub hash: Digest,
    pub len: u64,
    pub env_len: u64,
    pub tmp: PathBuf,
    /// The ballot's ciphertexts, masked; `None` if the writer must mask them.
    pub cts: Option<store::MaskedCts>,
}

/// Staged bodies a request hands to the writer: whatever is still here when it drops (the
/// request gone before the writer took them) is unlinked.
#[derive(Debug, Default)]
pub struct StagedJob(pub Vec<Staged>);

impl Drop for StagedJob {
    fn drop(&mut self) {
        for s in self.0.drain(..) {
            let _ = std::fs::remove_file(&s.tmp);
        }
    }
}

/// The staged bodies of one enqueue group, linked at their addresses before the writer takes the
/// group. Until [`LinkedGroup::finish`] its temporary files stay, also when it is dropped: they
/// name the addresses the start-up sweep must then clear.
pub struct LinkedGroup {
    pub jobs: Vec<StagedJob>,
    addresses: Vec<(ElectionId, Digest)>,
    /// Every address was linked and its directory fsynced.
    durable: bool,
    /// Directories of the addresses [`LinkedGroup::clear`] unlinked, not fsynced yet.
    unlinked: BTreeSet<PathBuf>,
    /// An address could not be cleared: the temporary files stay for the sweep.
    failed: bool,
}

impl LinkedGroup {
    /// `jobs` not linked: the writer links each row it inserts.
    pub fn unlinked(jobs: Vec<StagedJob>) -> LinkedGroup {
        LinkedGroup {
            jobs,
            addresses: Vec::new(),
            durable: false,
            unlinked: BTreeSet::new(),
            failed: false,
        }
    }

    pub fn durable(&self) -> bool {
        self.durable
    }

    /// On the writer, after the group's transactions: unlinks each address with no row to keep it
    /// ([`clear_address`]). Every address leaves the group in progress, also one that failed, so
    /// the body check reports its file.
    pub fn clear(&mut self, conn: &rusqlite::Connection, files: &FileBodies) {
        for (eid, hash) in &self.addresses {
            match clear_address(conn, files, eid, hash) {
                Ok(dir) => self.unlinked.extend(dir),
                Err(e) => {
                    self.failed = true;
                    tracing::warn!(error = %e, "body of a refused row not unlinked: the next start does it");
                }
            }
        }
        let mut linking = files.linking();
        for a in &self.addresses {
            linking.remove(a);
        }
    }

    /// Off the writer, after [`LinkedGroup::clear`]: fsyncs the directories it unlinked in, then
    /// removes the temporary files, which until then name those addresses for the sweep.
    pub fn finish(self, files: &FileBodies) {
        self.finish_with(files, sync_dirs);
    }

    fn finish_with(
        mut self,
        files: &FileBodies,
        sync: impl Fn(&BTreeSet<PathBuf>) -> std::io::Result<()>,
    ) {
        let _io = files.link_io.lock().unwrap_or_else(|p| p.into_inner());
        if self.failed || files.stopped() {
            return;
        }
        match sync(&self.unlinked) {
            Ok(()) => self.addresses.clear(),
            Err(e) => {
                tracing::warn!(error = %e, "unlinked bodies not fsynced: their temporary files stay")
            }
        }
        // Before the lock goes: nothing is unlinked after [`FileBodies::quiesce`].
        drop(self);
    }
}

impl Drop for LinkedGroup {
    fn drop(&mut self) {
        if !self.addresses.is_empty() {
            for job in &mut self.jobs {
                job.0.clear();
            }
        }
    }
}

/// On the writer: unlinks the body file at an address unless a row holds it with its proof (there
/// is no row, or its proof was purged). Returns the directory to fsync.
fn clear_address(
    conn: &rusqlite::Connection,
    files: &FileBodies,
    eid: &ElectionId,
    hash: &Digest,
) -> Result<Option<PathBuf>, store::HubStoreError> {
    if matches!(store::body_at(conn, eid, hash)?, Some((_, false))) {
        return Ok(None);
    }
    let dir = files.unlink(eid, hash, false).map_err(io)?;
    files.remove_unlogged(eid, hash);
    Ok(dir.is_dir().then_some(dir))
}

fn io(e: std::io::Error) -> store::HubStoreError {
    store::HubStoreError::Bodies(e.to_string())
}

/// One file per body: `<root>/<eid hex>/<aa>/<hash hex>`, `<hash hex>.env` once its proof is
/// purged, and `<root>/<eid hex>/tmp/` for files not yet at their address.
pub struct FileBodies {
    root: PathBuf,
    unlogged: Mutex<HashMap<ElectionId, HashSet<Digest>>>,
    /// Addresses of the enqueue group being linked and stored: unlogged, with a row or not.
    linking: Mutex<HashSet<(ElectionId, Digest)>>,
    /// Held while a group is linked, so [`FileBodies::quiesce`] can wait for it.
    link_io: Mutex<()>,
    /// Elections whose fan-out directories this process made durable ([`FileBodies::fan_out`]).
    fanned_out: Mutex<HashSet<ElectionId>>,
    /// The writer's dead flag: no file is linked or unlinked once it is set.
    dead: OnceLock<Arc<AtomicBool>>,
    /// The terminal purge's counted set and scan position (`store::purge_step`).
    pub(crate) purge_keep: Mutex<Option<store::PurgeKeep>>,
    #[cfg(feature = "test-hooks")]
    pub crash_at: Option<crate::hooks::HubCrashPoint>,
}

impl FileBodies {
    /// The bodies of the hub file at `db_path`, in `bodies/` beside it.
    pub fn open(db_path: &Path) -> FileBodies {
        let dir = db_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        FileBodies {
            root: dir.join("bodies"),
            unlogged: Mutex::default(),
            linking: Mutex::default(),
            link_io: Mutex::default(),
            fanned_out: Mutex::default(),
            dead: OnceLock::new(),
            purge_keep: Mutex::default(),
            #[cfg(feature = "test-hooks")]
            crash_at: None,
        }
    }

    /// The bodies of the file `conn` has open.
    pub fn of(conn: &rusqlite::Connection) -> FileBodies {
        FileBodies::open(Path::new(conn.path().unwrap_or_default()))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn set_dead(&self, flag: Arc<AtomicBool>) {
        let _ = self.dead.set(flag);
    }

    /// True once the writer is dead: a simulated crash leaves every file as it is.
    pub fn stopped(&self) -> bool {
        self.dead.get().is_some_and(|d| d.load(Ordering::SeqCst))
    }

    /// Fires `point` if the test armed it: the writer is dead from here on.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn crash_point(&self, point: crate::hooks::HubCrashPoint) -> bool {
        if self.crash_at != Some(point) {
            return false;
        }
        tracing::warn!(?point, "test hook: simulated crash");
        if let Some(d) = self.dead.get() {
            d.store(true, Ordering::SeqCst);
        }
        true
    }

    fn election_dir(&self, eid: &ElectionId) -> PathBuf {
        self.root.join(hex32(eid))
    }

    fn tmp_dir(&self, eid: &ElectionId) -> PathBuf {
        self.election_dir(eid).join("tmp")
    }

    /// The file of body `hash`.
    pub fn address(&self, eid: &ElectionId, hash: &Digest) -> PathBuf {
        let hex = hex32(hash);
        self.election_dir(eid).join(&hex[..2]).join(hex)
    }

    /// The envelope file a proof purge leaves.
    pub fn env_path(&self, eid: &ElectionId, hash: &Digest) -> PathBuf {
        let mut p = self.address(eid, hash).into_os_string();
        p.push(".env");
        PathBuf::from(p)
    }

    /// Writes `bytes` to a new file under the election's `tmp/`, named after `name`, and fsyncs
    /// it.
    fn write_tmp(&self, eid: &ElectionId, name: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
        let dir = self.tmp_dir(eid);
        ensure_dir(&dir)?;
        let mut r = [0u8; 8];
        rand::Rng::fill_bytes(&mut wardens_crypto::os_rng(), &mut r);
        let path = dir.join(format!("{name}.{}", hex_bytes(&r)));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(path)
    }

    /// Creates the election's 256 `<aa>` directories under one fsync, once per process, so the
    /// writer never creates one under its transaction. The lock is held until they are durable:
    /// a body staged meanwhile could otherwise be linked in a directory a crash loses.
    fn fan_out(
        &self,
        eid: &ElectionId,
        sync: impl Fn(&Path) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let mut done = self.fanned_out.lock().unwrap_or_else(|p| p.into_inner());
        if done.contains(eid) {
            return Ok(());
        }
        let dir = self.election_dir(eid);
        ensure_dir(&dir)?;
        for aa in 0..=u8::MAX {
            match std::fs::create_dir(dir.join(hex_bytes(&[aa]))) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                r => r?,
            }
        }
        sync(&dir)?;
        done.insert(*eid);
        Ok(())
    }

    /// Writes body `bytes` (`env_len` of them the envelope) to `tmp/<hash hex>.<random>`.
    pub fn stage(&self, eid: &ElectionId, bytes: &[u8], env_len: u64) -> std::io::Result<Staged> {
        self.fan_out(eid, sync_dir)?;
        self.stage_alone(eid, bytes, env_len)
    }

    /// [`FileBodies::stage`] without the fan-out: for a single body under the writer's
    /// transaction, whose [`FileBodies::link`] creates its one directory.
    fn stage_alone(&self, eid: &ElectionId, bytes: &[u8], env_len: u64) -> std::io::Result<Staged> {
        let hash = wardens_protocol::body::body_hash(bytes);
        let tmp = self.write_tmp(eid, &hex32(&hash), bytes)?;
        Ok(Staged {
            eid: *eid,
            hash,
            len: bytes.len() as u64,
            env_len,
            tmp,
            cts: None,
        })
    }

    /// [`FileBodies::stage`] of an envelope in its public form, its proof set.
    pub fn stage_envelope(
        &self,
        eid: &ElectionId,
        env: &wardens_protocol::package::BallotEnvelope,
    ) -> Result<Staged, store::HubStoreError> {
        let (bytes, env_len) = encoded(env)?;
        self.stage(eid, &bytes, env_len).map_err(io)
    }

    /// [`FileBodies::stage_envelope`] without the fan-out (`stage_alone`).
    pub(crate) fn stage_envelope_alone(
        &self,
        eid: &ElectionId,
        env: &wardens_protocol::package::BallotEnvelope,
    ) -> Result<Staged, store::HubStoreError> {
        let (bytes, env_len) = encoded(env)?;
        self.stage_alone(eid, &bytes, env_len).map_err(io)
    }

    /// Links and fsyncs a group's bodies at their addresses, off the writer. After an error the
    /// group is not durable and the writer links what it inserts.
    pub fn link_group(&self, jobs: Vec<StagedJob>) -> LinkedGroup {
        self.link_group_with(jobs, sync_dirs)
    }

    fn link_group_with(
        &self,
        jobs: Vec<StagedJob>,
        sync: impl Fn(&BTreeSet<PathBuf>) -> std::io::Result<()>,
    ) -> LinkedGroup {
        let _io = self.link_io.lock().unwrap_or_else(|p| p.into_inner());
        let mut group = LinkedGroup::unlinked(jobs);
        if self.stopped() {
            return group;
        }
        let one: HashMap<(ElectionId, Digest), &Staged> = (group.jobs.iter())
            .flat_map(|j| &j.0)
            .map(|s| ((s.eid, s.hash), s))
            .collect();
        group.addresses = one.keys().copied().collect();
        // Unlogged before a file appears there: the body route reads the file, then the set.
        self.linking().extend(&group.addresses);
        let link = || {
            let mut dirs = BTreeSet::new();
            for s in one.values() {
                dirs.insert(self.link(s)?);
            }
            sync(&dirs)
        };
        match link() {
            Ok(()) => group.durable = true,
            Err(e) => tracing::warn!(error = %e, "bodies not linked before the writer"),
        }
        group
    }

    fn linking(&self) -> std::sync::MutexGuard<'_, HashSet<(ElectionId, Digest)>> {
        self.linking.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// True while the enqueue group in progress has a body at this address.
    pub(crate) fn is_linking(&self, eid: &ElectionId, hash: &Digest) -> bool {
        self.linking().contains(&(*eid, *hash))
    }

    /// Waits for a group being linked; none is linked after it once the hub is dead.
    pub(crate) fn quiesce(&self) {
        drop(self.link_io.lock().unwrap_or_else(|p| p.into_inner()));
    }

    /// Hard-links a staged file to its address, replacing at once a file already there: its row
    /// may be live and read meanwhile. Returns the directory to fsync.
    pub fn link(&self, s: &Staged) -> std::io::Result<PathBuf> {
        let addr = self.address(&s.eid, &s.hash);
        let dir = addr.parent().map(Path::to_path_buf).unwrap_or_default();
        ensure_dir(&dir)?;
        match std::fs::hard_link(&s.tmp, &addr) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let mut again = s.tmp.clone().into_os_string();
                again.push("+");
                std::fs::hard_link(&s.tmp, &again)?;
                let r = std::fs::rename(&again, &addr);
                // Two links of one file: the rename did nothing and left this name.
                remove_if_there(Path::new(&again))?;
                r?;
            }
            r => r?,
        }
        Ok(dir)
    }

    /// Unlinks the file at `hash`'s address and, with `env`, its envelope file. Missing files
    /// are no error. Returns the directory to fsync.
    pub fn unlink(&self, eid: &ElectionId, hash: &Digest, env: bool) -> std::io::Result<PathBuf> {
        let addr = self.address(eid, hash);
        remove_if_there(&addr)?;
        if env {
            remove_if_there(&self.env_path(eid, hash))?;
        }
        Ok(addr.parent().map(Path::to_path_buf).unwrap_or_default())
    }

    /// Writes the envelope file of a body from the first `env_len` bytes of its file (temporary
    /// file, fsync, rename); returns the directory to fsync, `None` when the body file is gone.
    pub fn write_env(
        &self,
        eid: &ElectionId,
        hash: &Digest,
        env_len: u64,
    ) -> std::io::Result<Option<PathBuf>> {
        let Some(env) = self.prefix(&self.address(eid, hash), env_len)? else {
            return Ok(None);
        };
        let tmp = self.write_tmp(eid, &format!("{}.env", hex32(hash)), &env)?;
        let to = self.env_path(eid, hash);
        std::fs::rename(&tmp, &to)?;
        Ok(to.parent().map(Path::to_path_buf))
    }

    /// The first `n` bytes of `path`, `None` if it does not exist or is shorter.
    fn prefix(&self, path: &Path, n: u64) -> std::io::Result<Option<Vec<u8>>> {
        let f = match std::fs::File::open(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            r => r?,
        };
        let mut out = Vec::with_capacity(usize::try_from(n).unwrap_or(0));
        f.take(n).read_to_end(&mut out)?;
        Ok((out.len() as u64 == n).then_some(out))
    }

    /// Adds a body to the unlogged set (before its file is linked).
    pub fn add_unlogged(&self, eid: &ElectionId, hash: &Digest) {
        self.set().entry(*eid).or_default().insert(*hash);
    }

    /// Takes a body out of the unlogged set (after the commit that logs or deletes its row).
    pub fn remove_unlogged(&self, eid: &ElectionId, hash: &Digest) {
        let mut set = self.set();
        if let Some(s) = set.get_mut(eid) {
            s.remove(hash);
            if s.is_empty() {
                set.remove(eid);
            }
        }
    }

    /// Replaces the unlogged set (start-up).
    pub fn set_unlogged(&self, bodies: impl IntoIterator<Item = (ElectionId, Digest)>) {
        let mut set = self.set();
        set.clear();
        for (e, h) in bodies {
            set.entry(e).or_default().insert(h);
        }
    }

    fn set(&self) -> std::sync::MutexGuard<'_, HashMap<ElectionId, HashSet<Digest>>> {
        self.unlogged.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Every file under an election's `tmp/`: its election, path and the address it names (a
    /// purge's envelope file names none).
    pub fn tmp_files(&self) -> std::io::Result<Vec<(ElectionId, PathBuf, Option<Digest>)>> {
        let mut out = Vec::new();
        for (eid, dir) in self.elections()? {
            let tmp = dir.join("tmp");
            let entries = match std::fs::read_dir(&tmp) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                r => r?,
            };
            for e in entries {
                let path = e?.path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let mut parts = name.split('.');
                let hash = match (parts.next(), parts.next(), parts.next()) {
                    (Some(h), Some(_), None) => wardens_protocol::wire::parse_hex32(h).ok(),
                    _ => None,
                };
                out.push((eid, path, hash));
            }
        }
        Ok(out)
    }

    /// The elections that have a directory, with it.
    fn elections(&self) -> std::io::Result<Vec<(ElectionId, PathBuf)>> {
        let entries = match std::fs::read_dir(&self.root) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            r => r?,
        };
        let mut out = Vec::new();
        for e in entries {
            let path = e?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if let Ok(eid) = wardens_protocol::wire::parse_hex32(name) {
                out.push((eid, path));
            }
        }
        Ok(out)
    }

    /// The elections that have a body directory.
    pub fn election_ids(&self) -> std::io::Result<Vec<ElectionId>> {
        Ok(self.elections()?.into_iter().map(|(e, _)| e).collect())
    }

    /// Every body and envelope file of `eid` (all elections with `None`): `(election, hash,
    /// is_env, size)`; a file of any other name is listed with no hash.
    pub fn files(&self, eid: Option<&ElectionId>) -> std::io::Result<Vec<FileEntry>> {
        let mut out = Vec::new();
        for (e, dir) in self.elections()? {
            if eid.is_some_and(|want| *want != e) {
                continue;
            }
            for sub in std::fs::read_dir(&dir)? {
                let sub = sub?.path();
                if sub.file_name().is_some_and(|n| n == "tmp") || !sub.is_dir() {
                    continue;
                }
                for f in std::fs::read_dir(&sub)? {
                    let f = f?;
                    let path = f.path();
                    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    let (stem, env) = match name.strip_suffix(".env") {
                        Some(s) => (s, true),
                        None => (name, false),
                    };
                    out.push(FileEntry {
                        eid: e,
                        hash: wardens_protocol::wire::parse_hex32(stem).ok(),
                        env,
                        size: f.metadata()?.len(),
                        path,
                    });
                }
            }
        }
        Ok(out)
    }
}

/// One file of the body directory ([`FileBodies::files`]).
#[derive(Clone, Debug)]
pub struct FileEntry {
    pub eid: ElectionId,
    pub hash: Option<Digest>,
    pub env: bool,
    pub size: u64,
    pub path: PathBuf,
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn remove_if_there(p: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// `env`'s body bytes and how many of them are the envelope.
fn encoded(
    env: &wardens_protocol::package::BallotEnvelope,
) -> Result<(Vec<u8>, u64), store::HubStoreError> {
    let bytes = wardens_protocol::body::body_bytes(env)?;
    let env_len = bytes.len() - env.validity_proof.as_ref().map_or(0, Vec::len);
    Ok((bytes, env_len as u64))
}

/// Creates `dir` and its missing parents, fsyncing the parent of each one it creates.
pub(crate) fn ensure_dir(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        ensure_dir(parent)?;
    }
    match std::fs::create_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        r => r?,
    }
    if let Some(parent) = dir.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

/// fsyncs a directory, so the names created or removed in it are durable.
pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// Threads [`sync_dirs`] fsyncs on at most; more were no faster on a network volume. The writer's
/// jobs, the enqueue task and the purge call it, so three calls run at a time at most.
const SYNC_THREADS: usize = 16;

/// fsyncs each directory once, many at a time: each fsync waits for a device cache flush, and
/// concurrent ones share a flush where sequential ones each queue behind the disk's writes.
pub fn sync_dirs(dirs: &BTreeSet<PathBuf>) -> std::io::Result<()> {
    sync_each(dirs, sync_dir)
}

fn sync_each(
    dirs: &BTreeSet<PathBuf>,
    sync_one: impl Fn(&Path) -> std::io::Result<()> + Sync,
) -> std::io::Result<()> {
    let dirs: Vec<&PathBuf> = dirs.iter().collect();
    let threads = dirs.len().min(SYNC_THREADS);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let sync = || -> std::io::Result<()> {
        while let Some(d) = dirs.get(next.fetch_add(1, Ordering::Relaxed)) {
            sync_one(d)?;
        }
        Ok(())
    };
    std::thread::scope(|s| {
        // A thread the system refuses is no error: the others take its directories.
        let others: Vec<_> = (1..threads)
            .map_while(|_| std::thread::Builder::new().spawn_scoped(s, sync).ok())
            .collect();
        if others.len() + 1 < threads {
            tracing::warn!(
                threads = others.len() + 1,
                wanted = threads,
                "threads refused: directory fsyncs share fewer flushes"
            );
        }
        let mut r = sync();
        for t in others {
            let joined = t.join().unwrap_or_else(|p| std::panic::resume_unwind(p));
            r = r.and(joined);
        }
        r
    })
}

impl BodyStore for FileBodies {
    fn read(&self, eid: &ElectionId, hash: &Digest) -> std::io::Result<BodyRead> {
        match std::fs::read(self.address(eid, hash)) {
            Ok(b) => Ok(BodyRead::Present(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(if self.env_path(eid, hash).exists() {
                    BodyRead::Purged
                } else {
                    BodyRead::Missing
                })
            }
            Err(e) => Err(e),
        }
    }

    fn read_range(
        &self,
        eid: &ElectionId,
        hash: &Digest,
        range: ByteRange,
    ) -> std::io::Result<RangeRead> {
        let mut f = match std::fs::File::open(self.address(eid, hash)) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(if self.env_path(eid, hash).exists() {
                    RangeRead::Purged
                } else {
                    RangeRead::Missing
                });
            }
            Err(e) => return Err(e),
        };
        let len = f.metadata()?.len();
        let Some((first, last)) = range.resolve(len) else {
            return Ok(RangeRead::Unsatisfiable { len });
        };
        let n = last - first + 1;
        f.seek(SeekFrom::Start(first))?;
        let mut bytes = Vec::with_capacity(usize::try_from(n).unwrap_or(0));
        f.take(n).read_to_end(&mut bytes)?;
        // Body files are write-once, so a short read is a fault, never a shorter body.
        if bytes.len() as u64 != n {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(RangeRead::Slice { bytes, first, len })
    }

    fn read_envelope(
        &self,
        eid: &ElectionId,
        hash: &Digest,
        env_len: u64,
    ) -> std::io::Result<Option<Vec<u8>>> {
        if let Some(b) = self.prefix(&self.address(eid, hash), env_len)? {
            return Ok(Some(b));
        }
        match std::fs::read(self.env_path(eid, hash)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn intact(&self, eid: &ElectionId, hash: &Digest, len: u64) -> std::io::Result<bool> {
        Ok(match self.read(eid, hash)? {
            BodyRead::Present(b) => {
                b.len() as u64 == len && wardens_protocol::body::body_hash(&b) == *hash
            }
            BodyRead::Purged | BodyRead::Missing => false,
        })
    }

    fn unlogged(&self, eid: &ElectionId, hash: &Digest) -> bool {
        // `linking` first: a group's row enters the set before its address leaves `linking`.
        self.is_linking(eid, hash) || self.set().get(eid).is_some_and(|s| s.contains(hash))
    }
}

/// Clears the address each temporary file names, fsyncs those unlinks, then removes the files.
fn sweep_tmp(
    conn: &rusqlite::Connection,
    files: &FileBodies,
    sync: impl Fn(&BTreeSet<PathBuf>) -> std::io::Result<()>,
) -> Result<(), store::HubStoreError> {
    let left = files.tmp_files().map_err(io)?;
    let mut dirs = BTreeSet::new();
    for (eid, _, hash) in &left {
        if let Some(hash) = hash {
            dirs.extend(clear_address(conn, files, eid, hash)?);
        }
    }
    sync(&dirs).map_err(io)?;
    for (_, tmp, _) in &left {
        std::fs::remove_file(tmp).map_err(io)?;
    }
    Ok(())
}

/// The start-up step before the hub serves (SPEC.md "Ingest queue", Storage): sweeps `tmp/`,
/// drains `body_unlinks`, refuses queued and held rows whose file is missing or short, and
/// rebuilds the unlogged set.
pub fn startup_sweep(
    conn: &mut rusqlite::Connection,
    files: &FileBodies,
) -> Result<(), store::HubStoreError> {
    sweep_tmp(conn, files, sync_dirs)?;
    store::drain_unlinks(conn, files)?;
    store::refuse_missing_bodies(conn, files, crate::now_ms())?;
    files.set_unlogged(store::unlogged_bodies(conn)?);
    Ok(())
}

/// The full comparison of the body directory and the table, after start and then every
/// `period` (0: at start only), off the serving path and paced at `rate` bytes a second: every
/// problem is logged at `error` and counted in `body_corrupt_total`.
fn background_check(
    db_path: PathBuf,
    files: Arc<FileBodies>,
    dead: Arc<AtomicBool>,
    rate: u64,
    period: std::time::Duration,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    // The wait between passes is async, so a dropped runtime never waits a period for it.
    handle.spawn(async move {
        loop {
            let (path, f, d) = (db_path.clone(), files.clone(), dead.clone());
            let pass = tokio::task::spawn_blocking(move || match store::open_reader(&path) {
                Ok(conn) => check_once(&conn, &f, rate, &|| d.load(Ordering::SeqCst)),
                Err(e) => tracing::warn!(error = %e, "body check not started"),
            });
            let _ = pass.await;
            if period.is_zero() || dead.load(Ordering::SeqCst) {
                return;
            }
            tokio::time::sleep(period).await;
        }
    });
}

fn check_once(conn: &rusqlite::Connection, files: &FileBodies, rate: u64, stop: &dyn Fn() -> bool) {
    let started = std::time::Instant::now();
    match store::check_paced(conn, files, rate, stop) {
        Ok(found) => {
            let problems: Vec<&String> = found.iter().flat_map(|(_, p)| p).collect();
            for p in &problems {
                store::BODY_CORRUPT.fetch_add(1, Ordering::Relaxed);
                tracing::error!(problem = %p, "ballot body check");
            }
            tracing::info!(
                elections = found.len(),
                problems = problems.len(),
                secs = started.elapsed().as_secs(),
                "ballot body check done"
            );
        }
        Err(e) => tracing::warn!(error = %e, "body check failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs(n: usize) -> BTreeSet<PathBuf> {
        (0..n).map(|i| PathBuf::from(format!("{i:04}"))).collect()
    }

    /// As many directories as there are threads are fsynced at once, so they can share one flush:
    /// each call returns only once all of them are waiting, or fails.
    #[test]
    fn a_groups_directories_are_fsynced_together() {
        let (waiting, all) = (Mutex::new(0), std::sync::Condvar::new());
        sync_each(&dirs(SYNC_THREADS), |_| {
            let mut n = waiting.lock().unwrap();
            *n += 1;
            all.notify_all();
            let (_n, t) = all
                .wait_timeout_while(n, std::time::Duration::from_secs(20), |n| *n < SYNC_THREADS)
                .unwrap();
            match t.timed_out() {
                true => Err(std::io::ErrorKind::TimedOut.into()),
                false => Ok(()),
            }
        })
        .unwrap();
    }

    /// The fan-out is remembered only once its fsync succeeded, and another thread staging the
    /// election meanwhile waits for that fsync.
    #[test]
    fn a_fan_out_counts_only_once_durable() {
        use std::sync::atomic::AtomicUsize;
        let root = std::env::temp_dir().join(format!("fan_out_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (files, eid) = (FileBodies::open(&root.join("hub.db")), [7u8; 32]);
        let failed = files.fan_out(&eid, |_| Err(std::io::ErrorKind::Other.into()));
        assert!(failed.is_err());

        let (synced, syncs) = (AtomicBool::new(false), AtomicUsize::new(0));
        let (started, go) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            let (files, synced, syncs) = (&files, &synced, &syncs);
            s.spawn(move || {
                files.fan_out(&eid, |dir| {
                    assert!(dir.join("ff").is_dir(), "fsynced before it is complete");
                    syncs.fetch_add(1, Ordering::SeqCst);
                    started.send(()).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    synced.store(true, Ordering::SeqCst);
                    Ok(())
                })
            });
            go.recv().unwrap();
            files
                .fan_out(&eid, |_| {
                    syncs.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .unwrap();
            assert!(synced.load(Ordering::SeqCst), "returned before the fsync");
        });
        assert_eq!(
            syncs.load(Ordering::SeqCst),
            1,
            "a durable fan-out is not repeated"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A group whose directory fsync failed is not durable, so the writer links and fsyncs each row
    /// it inserts; at the fsync every body is at its address and counts as unlogged.
    #[test]
    fn a_group_whose_fsync_failed_is_not_durable() {
        let root = std::env::temp_dir().join(format!("link_group_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (files, eid) = (FileBodies::open(&root.join("hub.db")), [7u8; 32]);
        for ok in [false, true] {
            let staged = files.stage(&eid, b"body", 4).unwrap();
            let hash = staged.hash;
            let group = files.link_group_with(vec![StagedJob(vec![staged])], |dirs| {
                assert!(files.address(&eid, &hash).is_file());
                assert!(files.unlogged(&eid, &hash));
                assert_eq!(dirs.len(), 1);
                ok.then_some(()).ok_or(std::io::ErrorKind::Other.into())
            });
            assert_eq!(group.durable(), ok);
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The temporary files outlive the unlink of a refused body until that is fsynced, after the
    /// group and in the start-up sweep: a power loss before then leaves the sweep their names.
    #[test]
    fn a_refused_bodys_unlink_is_fsynced_before_its_temporary_file_goes() {
        let root = std::env::temp_dir().join(format!("refused_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let conn = store::open(&root.join("hub.db")).unwrap();
        let (files, eid) = (FileBodies::of(&conn), [7u8; 32]);
        let left = || files.tmp_files().unwrap().len();
        let refused = |ok: bool| {
            let staged = files.stage(&eid, b"body", 4).unwrap();
            let address = files.address(&eid, &staged.hash);
            let mut group = files.link_group(vec![StagedJob(vec![staged])]);
            assert!(address.is_file());
            group.clear(&conn, &files);
            assert_eq!(left(), 1, "the writer leaves it");
            let sync = |dirs: &BTreeSet<PathBuf>| {
                assert_eq!((dirs.len(), left()), (1, 1));
                assert!(dirs.contains(address.parent().unwrap()) && !address.exists());
                ok.then_some(()).ok_or(std::io::ErrorKind::Other.into())
            };
            group.finish_with(&files, sync);
        };
        refused(true);
        assert_eq!(left(), 0);
        refused(false);
        assert_eq!(left(), 1, "not fsynced: kept for the sweep");
        for ok in [false, true] {
            let swept = sweep_tmp(&conn, &files, |dirs| {
                assert_eq!((dirs.len(), left()), (1, 1));
                ok.then_some(()).ok_or(std::io::ErrorKind::Other.into())
            });
            assert_eq!((swept.is_ok(), left()), (ok, usize::from(!ok)));
        }
        drop(conn);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Each directory is fsynced once, also past the thread cap, and one failure fails the call:
    /// the enqueue transaction then rolls back.
    #[test]
    fn a_failed_directory_fsync_fails_the_group() {
        let seen = Mutex::new(Vec::new());
        let n = SYNC_THREADS + 40;
        sync_each(&dirs(n), |d| {
            seen.lock().unwrap().push(d.to_path_buf());
            Ok(())
        })
        .unwrap();
        let mut seen = seen.into_inner().unwrap();
        seen.sort();
        assert_eq!(seen, dirs(n).into_iter().collect::<Vec<_>>());
        let r = sync_each(&dirs(n), |d| match d == Path::new("0007") {
            true => Err(std::io::ErrorKind::Other.into()),
            false => Ok(()),
        });
        assert!(r.is_err());
    }
}
