//! Helpers of `tests/readiness.rs`: four scripted wardens (q = 3) on one election, the pushes a
//! warden received with their arrival times, and a body store double that damages chosen bodies.
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::time::Instant;
use wardens_hub::HubConfig;
use wardens_hub::bodies::{BodyRead, BodyStore};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::wire::{HubToWarden, PackageStatus};
use wardens_protocol::{Digest, ElectionId};

use super::fake_warden::FakeWarden;
use super::{Cluster, ElectionSpec, Org, sc};

pub struct Setup {
    pub c: Cluster,
    pub org: Org,
    pub vks: VerifiedKeySet,
}

impl Setup {
    /// Four wardens, q = 3, `voters` voters; `tweak` sets the hub's config.
    pub async fn new(name: &str, voters: usize, tweak: impl FnOnce(&mut HubConfig)) -> Setup {
        let c = Cluster::start(name, 4, tweak).await;
        let mut org = Org::new(23, &ElectionSpec::new(4, 2, 3, 1, voters));
        let vks = c.ready(&mut org).await;
        Setup { c, org, vks }
    }

    pub fn eid(&self) -> ElectionId {
        self.org.eid()
    }

    /// One ballot of each voter in `voters`.
    pub fn ballots(&mut self, voters: std::ops::Range<usize>) -> Vec<BallotEnvelope> {
        voters
            .map(|v| self.org.ballot(&self.vks, v, &[1]))
            .collect()
    }

    pub fn d(&self, e: &BallotEnvelope) -> Digest {
        self.org.digest(e)
    }

    /// The address the hub stores `e` under.
    pub fn body_hash(&self, e: &BallotEnvelope) -> Digest {
        let body = wardens_protocol::body::body_bytes(&self.org.public(e)).unwrap();
        wardens_protocol::body::body_hash(&body)
    }

    /// Submits `envs` in one request; their digests, in order.
    pub async fn submit(&self, envs: &[BallotEnvelope]) -> Vec<Digest> {
        self.c.http.submit(&self.org.batch(envs.to_vec())).await;
        envs.iter().map(|e| self.d(e)).collect()
    }

    pub async fn status(&self, d: &Digest) -> PackageStatus {
        self.c.http.status(&self.eid(), d).await
    }

    /// The status of each of `ds` once none is queued any more.
    pub async fn settle(&self, ds: &[Digest]) -> Vec<PackageStatus> {
        self.c
            .http
            .settle(&self.eid(), ds, sc(Duration::from_secs(60)))
            .await
    }

    /// Every warden stops reporting announced bodies; the test reports for them.
    pub fn quiet(&self) {
        for w in &self.c.wardens {
            w.set_behavior(|b| b.check_announced = false);
        }
    }

    /// Waits until warden `w` was announced every digest of `ds`.
    pub async fn announced_to(&self, w: usize, ds: &[Digest]) -> bool {
        let eid = self.eid();
        let w = &self.c.wardens[w];
        super::wait_for(sc(Duration::from_secs(20)), || async {
            let got: HashSet<Digest> = (w.announced().into_iter())
                .filter(|a| a.0 == eid)
                .flat_map(|a| a.2.into_iter().map(|i| i.0))
                .collect();
            ds.iter().all(|d| got.contains(d)).then_some(())
        })
        .await
        .is_some()
    }
}

/// The digests of an announcement or an offer.
pub fn digests_of(m: &HubToWarden) -> Vec<Digest> {
    match m {
        HubToWarden::EnvelopesAvailable { items, .. } => items.iter().map(|i| i.0).collect(),
        HubToWarden::CustodyOffer { digests, .. } => digests.clone(),
        _ => Vec::new(),
    }
}

pub fn is_offer(m: &HubToWarden) -> bool {
    matches!(m, HubToWarden::CustodyOffer { .. })
}

pub fn is_announcement(m: &HubToWarden) -> bool {
    matches!(m, HubToWarden::EnvelopesAvailable { .. })
}

/// The pushes of `w` matching `pred` with their arrival times, until `stop` holds of those
/// collected or `span` passed.
pub async fn collect(
    w: &mut FakeWarden,
    span: Duration,
    pred: impl Fn(&HubToWarden) -> bool,
    stop: impl Fn(&[(Instant, HubToWarden)]) -> bool,
) -> Vec<(Instant, HubToWarden)> {
    let end = Instant::now() + span;
    let mut out = Vec::new();
    while !stop(&out) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match w.wait_push(left, &pred).await {
            Some(m) => out.push((Instant::now(), m)),
            None => break,
        }
    }
    out
}

/// A body store over the hub's own: the bodies in `damaged` (by address) are served with a
/// flipped byte and are not intact; the hub's own reads of those in `unreadable` fail with an
/// I/O error, and the next envelope read of each in `flaky` once; `intact` calls are counted.
pub struct Damaging {
    config: HubConfig,
    inner: OnceLock<Arc<dyn BodyStore>>,
    pub damaged: Mutex<HashSet<Digest>>,
    pub unreadable: Mutex<HashSet<Digest>>,
    pub flaky: Mutex<HashSet<Digest>>,
    pub intact_calls: AtomicU64,
}

impl Damaging {
    /// For a hub of `config` (its `bodies_override` is not used for the inner store).
    pub fn new(config: &HubConfig) -> Arc<Damaging> {
        #[allow(unused_mut)]
        let mut config = config.clone();
        #[cfg(feature = "test-hooks")]
        {
            config.bodies_override = None;
        }
        Arc::new(Damaging {
            config,
            inner: OnceLock::new(),
            damaged: Mutex::default(),
            unreadable: Mutex::default(),
            flaky: Mutex::default(),
            intact_calls: AtomicU64::new(0),
        })
    }

    /// The hub's own store, opened at the first read (the hub creates its file first).
    fn inner(&self) -> &Arc<dyn BodyStore> {
        self.inner.get_or_init(|| {
            let conn = rusqlite::Connection::open(self.config.db_path()).unwrap();
            let db = wardens_hub::store::Db::new(conn, Arc::default());
            wardens_hub::bodies::open_store(&self.config, &db).unwrap()
        })
    }

    fn is_damaged(&self, hash: &Digest) -> bool {
        self.damaged.lock().unwrap().contains(hash)
    }

    fn is_unreadable(&self, hash: &Digest) -> bool {
        self.unreadable.lock().unwrap().contains(hash)
    }

    pub fn intact_calls(&self) -> u64 {
        self.intact_calls.load(Ordering::SeqCst)
    }
}

impl BodyStore for Damaging {
    fn read(&self, eid: &ElectionId, hash: &Digest) -> std::io::Result<BodyRead> {
        match self.inner().read(eid, hash)? {
            BodyRead::Present(mut b) if self.is_damaged(hash) => {
                if let Some(last) = b.last_mut() {
                    *last ^= 1;
                }
                Ok(BodyRead::Present(b))
            }
            r => Ok(r),
        }
    }

    fn read_envelope(
        &self,
        eid: &ElectionId,
        hash: &Digest,
        env_len: u64,
    ) -> std::io::Result<Option<Vec<u8>>> {
        if self.is_unreadable(hash) || self.flaky.lock().unwrap().remove(hash) {
            return Err(std::io::Error::other("test: unreadable"));
        }
        self.inner().read_envelope(eid, hash, env_len)
    }

    fn intact(&self, eid: &ElectionId, hash: &Digest, len: u64) -> std::io::Result<bool> {
        self.intact_calls.fetch_add(1, Ordering::SeqCst);
        if self.is_unreadable(hash) {
            return Err(std::io::Error::other("test: unreadable"));
        }
        if self.is_damaged(hash) {
            return Ok(false);
        }
        self.inner().intact(eid, hash, len)
    }

    fn unlogged(&self, eid: &ElectionId, hash: &Digest) -> bool {
        self.inner().unlogged(eid, hash)
    }
}
