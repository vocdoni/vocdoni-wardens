//! `EnvelopesAvailable` at a warden (SPEC.md "Limits"): taken only for an election held here and
//! not ended, at most [`MAX_PUSHES_PER_SEC`] a second per election from the session, and its items
//! already in the verified set are reported, not fetched again.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::mpsc;
use wardens_protocol::wire::{MAX_ANNOUNCE_ITEMS, MAX_PUSHES_PER_SEC};
use wardens_protocol::{Digest, ElectionId};

use crate::bodies::Item;
use crate::store::{self, ElectionRow};
use crate::{Core, locked};

/// Announcements a session keeps waiting for the announce task; more are dropped.
const QUEUED: usize = 16;
/// A bucket's refill per second and its burst (hub pushes reach the warden with jitter).
const RATE: f64 = MAX_PUSHES_PER_SEC as f64;
const BURST: f64 = 2.0 * RATE;

/// One `EnvelopesAvailable`, as the session read it.
pub(crate) struct Announced {
    pub(crate) eid: ElectionId,
    pub(crate) first_seq: u64,
    pub(crate) items: Vec<(Digest, Digest, u32, u64)>,
}

/// A token bucket of [`RATE`] a second up to [`BURST`].
#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(now: Instant) -> Bucket {
        Bucket {
            tokens: BURST,
            at: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let refill = now.saturating_duration_since(self.at).as_secs_f64() * RATE;
        self.tokens = (self.tokens + refill).min(BURST);
        self.at = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

/// The elections held here and not ended, each with its session bucket, and one bucket for the
/// look-ups of the others. Only these get report and set state (`record.rs`).
pub(crate) struct Gate {
    live: Mutex<HashMap<ElectionId, Bucket>>,
    lookups: Mutex<Bucket>,
    queue: Mutex<Option<mpsc::Sender<Announced>>>,
    /// Store reads of elections not known live (test hook).
    #[cfg(feature = "test-hooks")]
    pub(crate) reads: std::sync::atomic::AtomicU64,
}

impl Default for Gate {
    fn default() -> Gate {
        Gate {
            live: Mutex::default(),
            lookups: Mutex::new(Bucket::full(Instant::now())),
            queue: Mutex::default(),
            #[cfg(feature = "test-hooks")]
            reads: Default::default(),
        }
    }
}

/// Whether a stored election still takes bodies.
fn takes_bodies(row: &ElectionRow) -> bool {
    !row.secrets_destroyed && !row.hub_state.is_terminal()
}

impl Gate {
    pub(crate) fn is_live(&self, eid: &ElectionId) -> bool {
        locked(&self.live).contains_key(eid)
    }

    /// Marks `eid` held and not ended.
    pub(crate) fn hold(&self, eid: ElectionId) {
        locked(&self.live)
            .entry(eid)
            .or_insert_with(|| Bucket::full(Instant::now()));
    }

    /// Call first when an election ends, before its other state is dropped.
    pub(crate) fn forget(&self, eid: &ElectionId) {
        locked(&self.live).remove(eid);
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn len(&self) -> usize {
        locked(&self.live).len()
    }

    /// A session's announcement: queued for the announce task unless over its election's bucket
    /// (or, for an election not known live, the look-ups' bucket) or the queue is full.
    fn admit(&self, now: Instant, eid: &ElectionId) -> bool {
        match locked(&self.live).get_mut(eid) {
            Some(b) => b.take(now),
            None => locked(&self.lookups).take(now),
        }
    }
}

/// Live and held: from the cache, else one store read (an election not held leaves nothing).
async fn live(core: &Arc<Core>, eid: ElectionId) -> bool {
    if core.gate.is_live(&eid) {
        return true;
    }
    #[cfg(feature = "test-hooks")]
    core.gate
        .reads
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let row = core.db(move |c| store::election(c, &eid)).await;
    if !row.is_ok_and(|r| r.is_some_and(|r| takes_bodies(&r))) {
        return false;
    }
    core.gate.hold(eid);
    true
}

/// Handles one announcement: the window to the sink, the items held in the verified set with
/// the same body reported at once, the others to the fetcher.
pub(crate) async fn handle(core: &Arc<Core>, a: Announced) {
    if !live(core, a.eid).await {
        tracing::debug!(election = %wardens_protocol::wire::hex32(&a.eid), "announcement of an election not held here or ended: dropped");
        return;
    }
    let (Some(fetcher), Some(sink)) = (core.fetcher.get(), core.sink.get()) else {
        return;
    };
    let items: Vec<Item> = (a.items.into_iter())
        .take(MAX_ANNOUNCE_ITEMS)
        .map(|(pkg_digest, body_hash, len, seq)| Item {
            pkg_digest,
            body_hash,
            len,
            seq: Some(seq),
        })
        .collect();
    let want: Vec<(Digest, Digest)> = items.iter().map(|i| (i.pkg_digest, i.body_hash)).collect();
    let eid = a.eid;
    let held = (core
        .db(move |c| store::verified_bodies(c, &eid, &want))
        .await)
        .unwrap_or_else(|_| vec![false; items.len()]);
    let (have, fetch): (Vec<_>, Vec<_>) = (items.into_iter().zip(held)).partition(|(_, h)| *h);
    sink.window(eid, a.first_seq);
    if !have.is_empty() {
        sink.held(eid, have.into_iter().map(|(i, _)| i).collect());
    }
    if !fetch.is_empty() {
        fetcher.announce(eid, fetch.into_iter().map(|(i, _)| i).collect());
    }
}

/// Queues a session's announcement for the announce task, started on first use; dropped over
/// its bucket or a full queue.
pub(crate) fn from_session(core: &Arc<Core>, a: Announced) {
    if !core.gate.admit(Instant::now(), &a.eid) {
        tracing::debug!(election = %wardens_protocol::wire::hex32(&a.eid), "announcement over its rate: dropped");
        return;
    }
    let mut q = locked(&core.gate.queue);
    let tx = q.get_or_insert_with(|| {
        let (tx, mut rx) = mpsc::channel::<Announced>(QUEUED);
        let weak = Arc::downgrade(core);
        tokio::spawn(async move {
            while let Some(a) = rx.recv().await {
                let Some(core) = weak.upgrade().filter(|c| !c.is_dead()) else {
                    return;
                };
                handle(&core, a).await;
            }
        });
        tx
    });
    if tx.try_send(a).is_err() {
        tracing::debug!("announcement queue full: dropped");
    }
}
