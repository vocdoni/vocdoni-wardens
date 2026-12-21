//! Body fetcher (SPEC.md "Warden: fetch, verify, record" and "Limits"): each `--body-mirror` in
//! order, then the hub; offered items before announced ones, at most [`PER_ELECTION`] fetches per
//! election and [`PER_WARDEN`] in all. Bodies are checked on the blocking pool and the results go
//! to the sink.
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tokio::task::JoinSet;
use wardens_protocol::body::{body_hash, max_body_len};
use wardens_protocol::wire::{ANNOUNCE_WINDOW, MAX_BATCH_PACKAGES, routes};
use wardens_protocol::{Digest, ElectionId};

use crate::bodies::{ANY_LEN, BodyFetcher, BodySink, Failed, Item, Verified, check_body};
use crate::config::Url;
use crate::error::NodeError;
use crate::hub_api::{
    BodyAnswer, BodyError, HUB_STALLED, HUB_WRONG_LENGTH, HubApi, body_client, get_body,
};
use crate::metrics::{FetchFailure, FetchSource};
use crate::store::{self, ElectionRow, MIN_FREE_BYTES};
use crate::{Core, blocking, locked};

/// Fetches running at once for one election.
pub(crate) const PER_ELECTION: usize = 16;
/// Fetches running at once on this warden: at most 64 bodies of `max_body_len` in memory.
pub(crate) const PER_WARDEN: usize = 64;
/// First skip of a mirror that served a wrong body; each fault while not skipped doubles it.
pub(crate) const SKIP_FIRST: Duration = Duration::from_secs(60);
pub(crate) const SKIP_MAX: Duration = Duration::from_secs(600);
/// Longest an announced item's result waits for the fetches still running, so the bodies of one
/// announcement are recorded and reported together (the hub batches the rows reported ready).
const FLUSH_EVERY: Duration = Duration::from_millis(500);
/// Longest wait on a busy hub, once per item, before the item is reported `Unavailable`.
const MAX_BUSY_WAIT: Duration = Duration::from_secs(5);
/// How often the dispatcher looks whether the node still lives.
const TICK: Duration = Duration::from_secs(1);

/// One election's items: offered (urgent) and announced ones, and its fetches running.
#[derive(Default)]
struct Lane {
    urgent: VecDeque<Item>,
    prefetch: VecDeque<Item>,
    /// Digests of `prefetch` still to fetch; an entry of `prefetch` not in it was taken by an
    /// offer and is skipped (`stale` of them).
    queued: HashSet<Digest>,
    stale: usize,
    running: usize,
    /// Announced items not fetched yet, queued or running: at most `ANNOUNCE_WINDOW`.
    held: u64,
}

impl Lane {
    /// Drops the skipped entries once they are half of `prefetch`.
    fn compact(&mut self) {
        if self.stale > 0 && self.stale * 2 >= self.prefetch.len() {
            let queued = &self.queued;
            self.prefetch.retain(|i| queued.contains(&i.pkg_digest));
            self.stale = 0;
        }
    }
}

/// What waits and what runs; elections take turns.
#[derive(Default)]
struct Sched {
    lanes: HashMap<ElectionId, Lane>,
    order: VecDeque<ElectionId>,
    total: usize,
}

impl Sched {
    fn lane(&mut self, eid: ElectionId) -> &mut Lane {
        if !self.lanes.contains_key(&eid) {
            self.order.push_back(eid);
        }
        self.lanes.entry(eid).or_default()
    }

    /// Queues an announced item, once per digest; false over the window.
    fn prefetch(&mut self, eid: ElectionId, item: Item) -> bool {
        let lane = self.lane(eid);
        if lane.queued.contains(&item.pkg_digest) {
            return true;
        }
        if lane.held >= ANNOUNCE_WINDOW {
            return false;
        }
        lane.held += 1;
        lane.queued.insert(item.pkg_digest);
        lane.prefetch.push_back(item);
        true
    }

    /// Sets an offer's items, at most `MAX_BATCH_PACKAGES`, as the election's offered ones,
    /// taking them out of the announced ones.
    fn urgent(&mut self, eid: ElectionId, items: Vec<Item>) {
        let lane = self.lane(eid);
        let mut seen = HashSet::new();
        lane.urgent = (items.into_iter())
            .filter(|i| seen.insert(i.pkg_digest))
            .take(MAX_BATCH_PACKAGES as usize)
            .collect();
        for item in &lane.urgent {
            if lane.queued.remove(&item.pkg_digest) {
                lane.held -= 1;
                lane.stale += 1;
            }
        }
        lane.compact();
    }

    /// The next item to fetch within the bounds: every urgent one before any announced one,
    /// announced ones only with `prefetch_ok`. The flag is true for an urgent item.
    fn next(&mut self, prefetch_ok: bool) -> Option<(ElectionId, Item, bool)> {
        if self.total >= PER_WARDEN {
            return None;
        }
        for urgent in [true, false] {
            if !urgent && !prefetch_ok {
                break;
            }
            for _ in 0..self.order.len() {
                let eid = self.order.pop_front()?;
                self.order.push_back(eid);
                let lane = self.lanes.get_mut(&eid)?;
                if lane.running >= PER_ELECTION {
                    continue;
                }
                let item = if urgent {
                    lane.urgent.pop_front()
                } else {
                    lane.next_announced()
                };
                if let Some(item) = item {
                    lane.running += 1;
                    self.total += 1;
                    return Some((eid, item, urgent));
                }
            }
        }
        None
    }

    /// A fetch `next` gave out ended.
    fn done(&mut self, eid: ElectionId, urgent: bool) {
        self.total -= 1;
        if let Some(lane) = self.lanes.get_mut(&eid) {
            lane.running -= 1;
            if !urgent {
                lane.held -= 1;
            }
        }
        self.tidy(eid);
    }

    /// Takes every queued announced item out (the disk floor).
    fn drain_prefetch(&mut self) -> Vec<(ElectionId, Item)> {
        let mut out = Vec::new();
        for (eid, lane) in &mut self.lanes {
            while let Some(item) = lane.next_announced() {
                lane.held -= 1;
                out.push((*eid, item));
            }
        }
        out
    }

    fn forget(&mut self, eid: &ElectionId) {
        if let Some(lane) = self.lanes.get_mut(eid) {
            lane.held -= lane.queued.len() as u64;
            lane.prefetch.clear();
            lane.queued.clear();
            lane.stale = 0;
            lane.urgent.clear();
        }
        self.tidy(*eid);
    }

    fn tidy(&mut self, eid: ElectionId) {
        let idle = (self.lanes.get(&eid)).is_some_and(|l| {
            l.running == 0 && l.held == 0 && l.urgent.is_empty() && l.queued.is_empty()
        });
        if idle {
            self.lanes.remove(&eid);
            self.order.retain(|e| *e != eid);
        }
    }
}

impl Lane {
    /// The oldest announced item not taken by an offer.
    fn next_announced(&mut self) -> Option<Item> {
        while let Some(item) = self.prefetch.pop_front() {
            if self.queued.remove(&item.pkg_digest) {
                return Some(item);
            }
            self.stale = self.stale.saturating_sub(1);
        }
        None
    }
}

/// A mirror's skip after wrong bodies: 60 s, doubling to 10 min while it keeps failing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Skip {
    until: Option<Instant>,
    next: Duration,
}

impl Default for Skip {
    fn default() -> Self {
        Skip {
            until: None,
            next: SKIP_FIRST,
        }
    }
}

impl Skip {
    pub(crate) fn skipped(&self, now: Instant) -> bool {
        self.until.is_some_and(|u| now < u)
    }

    /// A fault seen while already skipped (fetches started before the skip) does not double it.
    pub(crate) fn fault(&mut self, now: Instant) {
        if self.skipped(now) {
            return;
        }
        self.until = Some(now + self.next);
        self.next = (self.next * 2).min(SKIP_MAX);
    }

    pub(crate) fn good(&mut self) {
        *self = Skip::default();
    }
}

/// Where bodies come from: the mirrors, each with its skip, then the hub.
struct Sources<A> {
    mirrors: Vec<(Url, Mutex<Skip>)>,
    client: Option<reqwest::Client>,
    hub: A,
}

struct Fetcher<A> {
    sched: Mutex<Sched>,
    wake: Notify,
    sink: Arc<dyn BodySink>,
    sources: Arc<Sources<A>>,
    /// Election rows read for the checks; dropped with `forget`.
    rows: Mutex<HashMap<ElectionId, Arc<ElectionRow>>>,
    /// The data directory, for the disk floor.
    data_dir: Option<PathBuf>,
}

impl<A: HubApi + 'static> BodyFetcher for Fetcher<A> {
    fn announce(&self, eid: ElectionId, items: Vec<Item>) {
        let disk = self.disk_ok();
        let max = locked(&self.rows)
            .get(&eid)
            .map(|r| max_body_len(&r.params));
        let mut over = Vec::new();
        {
            let mut s = locked(&self.sched);
            for item in items {
                let too_long = max.is_some_and(|m| item.len as usize > m);
                if !disk || too_long || !s.prefetch(eid, item) {
                    over.push((item, Failed::Unavailable));
                }
            }
        }
        if !over.is_empty() {
            self.sink.failed(eid, over);
        }
        self.wake.notify_one();
    }

    fn urgent(&self, eid: ElectionId, items: Vec<Item>) {
        locked(&self.sched).urgent(eid, items);
        self.wake.notify_one();
    }

    fn forget(&self, eid: &ElectionId) {
        locked(&self.sched).forget(eid);
        locked(&self.rows).remove(eid);
    }

    #[cfg(feature = "test-hooks")]
    fn elections(&self) -> usize {
        let lanes: HashSet<ElectionId> = locked(&self.sched).lanes.keys().copied().collect();
        let rows = locked(&self.rows);
        lanes.len() + rows.keys().filter(|e| !lanes.contains(*e)).count()
    }
}

impl<A> Fetcher<A> {
    /// False under [`MIN_FREE_BYTES`] free on the data directory: no pre-fetch.
    fn disk_ok(&self) -> bool {
        #[cfg(feature = "test-hooks")]
        if let Some(free) = crate::hooks::free_bytes_override() {
            return free >= MIN_FREE_BYTES;
        }
        let Some(dir) = &self.data_dir else {
            return true;
        };
        rustix::fs::statvfs(dir)
            .map(|s| s.f_bavail.saturating_mul(s.f_frsize) >= MIN_FREE_BYTES)
            .unwrap_or(true)
    }
}

/// A body checked against its item: not the announced bytes, or the result of [`check_body`].
enum Checked {
    Wrong(FetchFailure),
    Done(Result<Verified, Failed>),
}

/// Length and address first (a wrong body is the source's fault), then [`check_body`].
async fn check(core: &Weak<Core>, row: &Arc<ElectionRow>, item: Item, bytes: Vec<u8>) -> Checked {
    let Some(core) = core.upgrade() else {
        return Checked::Done(Err(Failed::Unavailable));
    };
    let row = row.clone();
    blocking(move || {
        if item.len != ANY_LEN && bytes.len() != item.len as usize {
            return Ok(Checked::Wrong(FetchFailure::Length));
        }
        if body_hash(&bytes) != item.body_hash {
            return Ok(Checked::Wrong(FetchFailure::Address));
        }
        Ok(Checked::Done(check_body(
            &core,
            &row,
            &item,
            &bytes,
            crate::now_secs(),
        )))
    })
    .await
    .unwrap_or(Checked::Done(Err(Failed::Unavailable)))
}

/// Counts one read of `source`: fetched, or failed for `reason`.
fn metric(core: &Weak<Core>, source: FetchSource, failed: Option<FetchFailure>) {
    if let Some(core) = core.upgrade() {
        match failed {
            None => core.metrics.body_fetched(source),
            Some(reason) => core.metrics.body_fetch_failed(source, reason),
        }
    }
}

/// The `reason` label of an answer without bytes.
fn no_body(answer: &BodyAnswer) -> FetchFailure {
    match answer {
        BodyAnswer::Busy { .. } => FetchFailure::Busy,
        _ => FetchFailure::Missing,
    }
}

/// Reads and checks one body: each mirror not skipped, then the hub. A mirror's 404 or error
/// moves on; only the hub's 404 or 410 drops the item. A wrong body from the hub is read once
/// more, then the item is `Unavailable`.
async fn fetch_one<A: HubApi>(
    core: Weak<Core>,
    src: Arc<Sources<A>>,
    row: Arc<ElectionRow>,
    item: Item,
    token: [u8; 32],
) -> Result<Verified, Failed> {
    use FetchSource::{Hub, Mirror};
    let max = max_body_len(&row.params);
    let exact = (item.len != ANY_LEN).then_some(item.len as usize);
    if exact.is_some_and(|n| n > max) {
        return Err(Failed::Unavailable);
    }
    let cap = exact.unwrap_or(max);
    let eid = row.election_id;
    let path = routes::body(&eid, &item.body_hash);
    for (url, skip) in &src.mirrors {
        let Some(client) = &src.client else { break };
        if locked(skip).skipped(Instant::now()) {
            continue;
        }
        let at = format!("{}{path}", url.as_str().trim_end_matches('/'));
        let fault = match get_body(client, &at, &token, cap, exact).await {
            Ok(BodyAnswer::Bytes(b)) => match check(&core, &row, item, b).await {
                Checked::Done(r) => {
                    metric(&core, Mirror, None);
                    locked(skip).good();
                    return r;
                }
                Checked::Wrong(why) => why,
            },
            // A stall costs every item `BODY_STALL`: skipped like a wrong body.
            Err(BodyError::Wrong(_)) => FetchFailure::Length,
            Err(BodyError::Stalled) => FetchFailure::Stalled,
            Ok(answer) => {
                metric(&core, Mirror, Some(no_body(&answer)));
                tracing::debug!(mirror = %url, ?answer, "body mirror: no body");
                continue;
            }
            Err(BodyError::Failed(e)) => {
                metric(&core, Mirror, Some(FetchFailure::Error));
                tracing::debug!(mirror = %url, error = %e, "body mirror: read failed");
                continue;
            }
        };
        metric(&core, Mirror, Some(fault));
        locked(skip).fault(Instant::now());
        tracing::warn!(mirror = %url, reason = fault.label(), "body mirror skipped");
    }
    let (mut tries, mut waited) = (0, false);
    while tries < 2 {
        let fault = match src
            .hub
            .body(&eid, &item.body_hash, cap, exact, &token)
            .await
        {
            Ok(BodyAnswer::Bytes(b)) => match check(&core, &row, item, b).await {
                Checked::Done(r) => {
                    metric(&core, Hub, None);
                    return r;
                }
                Checked::Wrong(why) => why,
            },
            Ok(BodyAnswer::Busy { retry_after }) if !waited => {
                waited = true;
                metric(&core, Hub, Some(FetchFailure::Busy));
                tokio::time::sleep(retry_after.min(MAX_BUSY_WAIT)).await;
                continue;
            }
            Ok(answer) => {
                metric(&core, Hub, Some(no_body(&answer)));
                tracing::debug!(?answer, "hub: no body");
                return Err(Failed::Unavailable);
            }
            Err(e) => hub_fault(&e),
        };
        tries += 1;
        metric(&core, Hub, Some(fault));
    }
    Err(Failed::Unavailable)
}

/// The `reason` label of a failed hub read ([`HubApi::body`] folds [`BodyError`] into these).
fn hub_fault(e: &NodeError) -> FetchFailure {
    match e {
        NodeError::Http(m) if m.starts_with(HUB_WRONG_LENGTH) => FetchFailure::Length,
        NodeError::Unreachable(m) if m == HUB_STALLED => FetchFailure::Stalled,
        _ => FetchFailure::Error,
    }
}

/// A fetch job's result: checked here now, or held in the verified set already.
enum Fetched {
    Verified(Verified),
    Held,
}

/// Checked results not yet handed to the sink.
#[derive(Default)]
struct Results {
    verified: HashMap<ElectionId, Vec<Verified>>,
    held: HashMap<ElectionId, Vec<Item>>,
    failed: HashMap<ElectionId, Vec<(Item, Failed)>>,
    /// An offered item's result waits for no flush.
    urgent: bool,
}

impl Results {
    fn push(&mut self, eid: ElectionId, item: Item, r: Result<Fetched, Failed>) {
        match r {
            Ok(Fetched::Verified(v)) => self.verified.entry(eid).or_default().push(v),
            Ok(Fetched::Held) => self.held.entry(eid).or_default().push(item),
            Err(why) => self.failed.entry(eid).or_default().push((item, why)),
        }
    }

    /// Hands the results to the sink in queue order, so the hub's oldest rows are reported first.
    fn flush(&mut self, sink: &dyn BodySink) {
        for (eid, mut v) in self.verified.drain() {
            v.sort_by_key(|x| x.item.seq);
            sink.verified(eid, v);
        }
        for (eid, mut h) in self.held.drain() {
            h.sort_by_key(|x| x.seq);
            sink.held(eid, h);
        }
        for (eid, f) in self.failed.drain() {
            sink.failed(eid, f);
        }
        self.urgent = false;
    }

    fn is_empty(&self) -> bool {
        self.verified.is_empty() && self.held.is_empty() && self.failed.is_empty()
    }
}

type Job = (ElectionId, Item, bool);

/// Hands out fetches within the bounds and collects their results until the node is gone; the
/// fetches running then are dropped with it.
async fn run<A: HubApi + 'static>(core: Weak<Core>, fetcher: Weak<Fetcher<A>>) {
    let mut tasks: JoinSet<Result<Fetched, Failed>> = JoinSet::new();
    let mut jobs: HashMap<tokio::task::Id, Job> = HashMap::new();
    let mut results = Results::default();
    // When the oldest result not handed to the sink arrived.
    let mut since: Option<tokio::time::Instant> = None;
    loop {
        let (Some(c), Some(f)) = (core.upgrade(), fetcher.upgrade()) else {
            return;
        };
        if c.is_dead() {
            return;
        }
        let prefetch_ok = f.disk_ok();
        if !prefetch_ok {
            for (eid, item) in locked(&f.sched).drain_prefetch() {
                results.push(eid, item, Err(Failed::Unavailable));
                since.get_or_insert_with(tokio::time::Instant::now);
            }
        }
        loop {
            let next = locked(&f.sched).next(prefetch_ok);
            let Some((eid, item, urgent)) = next else {
                break;
            };
            let Some(row) = election_row(&c, &f, eid).await else {
                locked(&f.sched).done(eid, urgent);
                results.push(eid, item, Err(Failed::Unavailable));
                since.get_or_insert_with(tokio::time::Instant::now);
                results.urgent |= urgent;
                continue;
            };
            let (src, token, weak) = (f.sources.clone(), c.fetch_token(), core.clone());
            let job = async move {
                if !urgent && held(&weak, eid, item).await {
                    return Ok(Fetched::Held);
                }
                fetch_one(weak, src, row, item, token)
                    .await
                    .map(Fetched::Verified)
            };
            jobs.insert(tasks.spawn(job).id(), (eid, item, urgent));
        }
        let due = since.map(|t| t + FLUSH_EVERY);
        let now = tokio::time::Instant::now();
        if !results.is_empty()
            && (results.urgent || tasks.is_empty() || due.is_some_and(|d| now >= d))
        {
            results.flush(&*f.sink);
            since = None;
        }
        let due = since.map(|t| t + FLUSH_EVERY);
        let flush_at = async move {
            match due {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        drop(c);
        tokio::select! {
            _ = f.wake.notified() => {}
            Some(done) = tasks.join_next_with_id() => {
                let (id, r) = match done {
                    Ok((id, r)) => (id, r),
                    Err(e) => (e.id(), Err(Failed::Unavailable)),
                };
                if let Some((eid, item, urgent)) = jobs.remove(&id) {
                    locked(&f.sched).done(eid, urgent);
                    results.push(eid, item, r);
                    results.urgent |= urgent;
                    since.get_or_insert_with(tokio::time::Instant::now);
                }
            }
            _ = flush_at => {}
            _ = tokio::time::sleep(TICK) => {}
        }
    }
}

/// Whether the verified set holds an announced item with its body (a re-announcement after a
/// reconnect): reported, not read again.
async fn held(core: &Weak<Core>, eid: ElectionId, item: Item) -> bool {
    let Some(core) = core.upgrade() else {
        return false;
    };
    let want = [(item.pkg_digest, item.body_hash)];
    (core
        .db(move |c| store::verified_bodies(c, &eid, &want))
        .await)
        .is_ok_and(|h| h.first() == Some(&true))
}

/// The election's row, read once; `None` for an election this warden does not hold.
async fn election_row<A>(
    core: &Arc<Core>,
    f: &Fetcher<A>,
    eid: ElectionId,
) -> Option<Arc<ElectionRow>> {
    if let Some(r) = locked(&f.rows).get(&eid) {
        return Some(r.clone());
    }
    let row = Arc::new(core.db(move |c| store::election(c, &eid)).await.ok()??);
    locked(&f.rows).insert(eid, row.clone());
    Some(row)
}

/// The fetcher `lib.rs` installs: `mirrors` in order, then `hub`.
pub(crate) fn start<A: HubApi + 'static>(
    core: &Arc<Core>,
    mirrors: &[Url],
    hub: A,
    sink: Arc<dyn BodySink>,
) -> Arc<dyn BodyFetcher> {
    let client = if mirrors.is_empty() {
        None
    } else {
        body_client()
            .inspect_err(|e| tracing::error!(error = %e, "no body mirror client: hub only"))
            .ok()
    };
    let data_dir = core
        .with_db(|c| {
            Ok(c.path()
                .and_then(|p| std::path::Path::new(p).parent().map(Into::into)))
        })
        .ok()
        .flatten();
    let f = Arc::new(Fetcher {
        sched: Mutex::default(),
        wake: Notify::new(),
        sink,
        sources: Arc::new(Sources {
            mirrors: (mirrors.iter())
                .map(|m| (m.clone(), Mutex::default()))
                .collect(),
            client,
            hub,
        }),
        rows: Mutex::default(),
        data_dir,
    });
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(run(Arc::downgrade(core), Arc::downgrade(&f)));
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(n: u8) -> Item {
        Item {
            pkg_digest: [n; 32],
            body_hash: [n; 32],
            len: 100,
            seq: Some(0),
        }
    }

    /// SPEC.md "Limits": fetches for an offer run before any pre-fetch, whichever came first.
    #[test]
    fn urgent_items_go_before_prefetches() {
        let mut s = Sched::default();
        let (a, b) = ([1; 32], [2; 32]);
        assert!(s.prefetch(a, item(1)));
        assert!(s.prefetch(b, item(2)));
        s.urgent(b, vec![item(3)]);
        s.urgent(a, vec![item(4)]);
        let order: Vec<u8> = std::iter::from_fn(|| s.next(true))
            .map(|(_, i, _)| i.pkg_digest[0])
            .collect();
        assert_eq!(order.len(), 4);
        assert!(
            order[..2].contains(&3) && order[..2].contains(&4),
            "{order:?}"
        );
        assert!(
            order[2..].contains(&1) && order[2..].contains(&2),
            "{order:?}"
        );
        // An offered item leaves the announced queue and its window slot.
        let mut s = Sched::default();
        assert!(s.prefetch(a, item(1)));
        s.urgent(a, vec![item(1)]);
        assert_eq!(s.lanes[&a].held, 0);
        assert_eq!(s.next(true).map(|(_, i, u)| (i, u)), Some((item(1), true)));
        assert_eq!(s.next(true), None);
    }

    /// SPEC.md "Limits": at most 16 fetches per election and 64 per warden.
    #[test]
    fn at_most_16_per_election_and_64_per_warden() {
        let mut s = Sched::default();
        for e in 0..5u8 {
            for n in 0..20u8 {
                assert!(s.prefetch([e; 32], item(n)));
            }
        }
        let mut per = HashMap::<ElectionId, usize>::new();
        while let Some((eid, _, _)) = s.next(true) {
            *per.entry(eid).or_default() += 1;
        }
        assert_eq!(per.values().sum::<usize>(), PER_WARDEN);
        assert!(per.values().all(|n| *n <= PER_ELECTION), "{per:?}");
        s.done([0; 32], false);
        assert!(s.next(true).is_some(), "a slot freed is taken again");
        assert_eq!(s.next(true), None);

        let mut s = Sched::default();
        s.urgent([9; 32], (0..20u8).map(item).collect());
        assert_eq!(std::iter::from_fn(|| s.next(true)).count(), PER_ELECTION);
    }

    /// SPEC.md "Limits": under the disk floor announced items wait; offered ones go on.
    #[test]
    fn no_prefetch_under_the_floor_but_urgent_goes_on() {
        let mut s = Sched::default();
        assert!(s.prefetch([1; 32], item(1)));
        s.urgent([1; 32], vec![item(2)]);
        assert_eq!(s.next(false).map(|(_, i, _)| i), Some(item(2)));
        assert_eq!(s.next(false), None);
        assert_eq!(s.drain_prefetch(), vec![([1; 32], item(1))]);
        assert_eq!(s.lanes[&[1; 32]].held, 0);
    }

    /// SPEC.md "Limits": an item over the window is refused, and a finished one frees its slot.
    #[test]
    fn the_window_counts_queued_and_running_announced_items() {
        let mut s = Sched::default();
        let e = [1; 32];
        for i in 0..ANNOUNCE_WINDOW as u32 {
            assert!(s.prefetch(e, item_at(i)));
        }
        assert!(!s.prefetch(e, item(2)));
        let (_, _, urgent) = s.next(true).unwrap();
        assert!(
            !s.prefetch(e, item(2)),
            "a running fetch still holds its slot"
        );
        s.done(e, urgent);
        assert!(s.prefetch(e, item(2)));
    }

    fn item_at(n: u32) -> Item {
        let mut d = [0x77; 32];
        d[..4].copy_from_slice(&n.to_be_bytes());
        Item {
            pkg_digest: d,
            body_hash: d,
            len: 100,
            seq: Some(u64::from(n)),
        }
    }

    /// SPEC.md "Limits": an offer's items replace the election's earlier offered ones, at most
    /// `MAX_BATCH_PACKAGES` of them.
    #[test]
    fn an_offer_replaces_the_offered_items_up_to_a_batch() {
        let mut s = Sched::default();
        let e = [3; 32];
        let n = MAX_BATCH_PACKAGES;
        s.urgent(e, (0..n + 10).map(item_at).collect());
        assert_eq!(s.lanes[&e].urgent.len(), MAX_BATCH_PACKAGES as usize);
        s.urgent(e, vec![item_at(n + 20), item_at(n + 20)]);
        assert_eq!(
            s.lanes[&e].urgent,
            [item_at(n + 20)],
            "the next offer replaces it"
        );
    }

    /// SPEC.md "Limits": an announced digest is queued once; one an offer takes leaves the
    /// announced queue and its window slot, and is not fetched again from it.
    #[test]
    fn offered_items_leave_the_announced_queue_by_digest() {
        let mut s = Sched::default();
        let e = [4; 32];
        let w = ANNOUNCE_WINDOW as u32;
        for i in 0..w {
            assert!(s.prefetch(e, item_at(i)));
        }
        assert!(s.prefetch(e, item_at(0)), "a digest queued already");
        assert!(!s.prefetch(e, item_at(w)), "the window is full");
        let k = MAX_BATCH_PACKAGES;
        s.urgent(e, (0..k).map(item_at).collect());
        assert_eq!(s.lanes[&e].held, u64::from(w - k));
        assert!(s.prefetch(e, item_at(w)));
        let mut got = Vec::new();
        while let Some((_, i, urgent)) = s.next(true) {
            got.push((i, urgent));
            s.done(e, urgent);
        }
        let announced: Vec<Item> = (got.iter()).filter(|g| !g.1).map(|g| g.0).collect();
        assert_eq!(announced, (k..=w).map(item_at).collect::<Vec<_>>());
        assert_eq!(got.len(), w as usize + 1);
        assert!(s.lanes.is_empty(), "an idle lane is dropped");
        // Taken entries go once they are half of the queue.
        for i in 0..4 {
            assert!(s.prefetch(e, item_at(i)));
        }
        s.urgent(e, (0..3).map(item_at).collect());
        assert_eq!(s.lanes[&e].prefetch, [item_at(3)]);
    }

    /// SPEC.md "Limits": a mirror that served a wrong body is skipped 60 s, doubling to 10 min;
    /// a fault seen while skipped does not double it, a good body resets it.
    #[test]
    fn mirror_skip_doubles_to_10_minutes() {
        let t0 = Instant::now();
        let mut k = Skip::default();
        assert!(!k.skipped(t0));
        let mut at = t0;
        for want in [60, 120, 240, 480, 600, 600] {
            k.fault(at);
            k.fault(at + Duration::from_secs(1));
            assert!(k.skipped(at + Duration::from_secs(want - 1)), "{want}");
            assert!(!k.skipped(at + Duration::from_secs(want)), "{want}");
            at += Duration::from_secs(want);
        }
        k.good();
        k.fault(at);
        assert!(!k.skipped(at + SKIP_FIRST));
    }
}
