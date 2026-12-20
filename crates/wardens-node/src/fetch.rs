//! Interim body fetcher: the hub only, one body at a time, offered items before announced ones.
//! Each body is checked ([`check_body`]) on the blocking pool and the results go to the sink in
//! groups, at most one `verified` and one `failed` call per [`FLUSH_EVERY`].
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::Notify;
use wardens_protocol::ElectionId;
use wardens_protocol::body::max_body_len;
use wardens_protocol::wire::ANNOUNCE_WINDOW;

use crate::bodies::{BodyFetcher, BodySink, Failed, Item, Verified, check_body};
use crate::config::Url;
use crate::hub_api::{BodyAnswer, HubApi};
use crate::store::{self, ElectionRow};
use crate::{Core, blocking, locked};

/// Two sink calls per flush keep `EnvelopesChecked` within `MAX_PUSHES_PER_SEC`.
const FLUSH_EVERY: Duration = Duration::from_millis(500);
/// Longest wait on a busy hub before the item is reported `Unavailable`.
const MAX_BUSY_WAIT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Queue {
    urgent: VecDeque<(ElectionId, Item)>,
    announced: VecDeque<(ElectionId, Item)>,
    /// Unfetched announced items per election, at most `ANNOUNCE_WINDOW`.
    held: HashMap<ElectionId, u64>,
}

struct HubFetcher {
    queue: Mutex<Queue>,
    wake: Notify,
    sink: Arc<dyn BodySink>,
}

impl BodyFetcher for HubFetcher {
    fn announce(&self, eid: ElectionId, _first_seq: u64, items: Vec<Item>) {
        let mut over = Vec::new();
        {
            let mut q = locked(&self.queue);
            for item in items {
                let held = q.held.entry(eid).or_default();
                if *held >= ANNOUNCE_WINDOW {
                    over.push((item, Failed::Unavailable));
                    continue;
                }
                *held += 1;
                q.announced.push_back((eid, item));
            }
        }
        if !over.is_empty() {
            self.sink.failed(eid, over);
        }
        self.wake.notify_one();
    }

    fn urgent(&self, eid: ElectionId, items: Vec<Item>) {
        locked(&self.queue)
            .urgent
            .extend(items.into_iter().map(|i| (eid, i)));
        self.wake.notify_one();
    }

    fn forget(&self, eid: &ElectionId) {
        let mut q = locked(&self.queue);
        q.urgent.retain(|(e, _)| e != eid);
        q.announced.retain(|(e, _)| e != eid);
        q.held.remove(eid);
    }
}

impl HubFetcher {
    fn next(&self) -> Option<(ElectionId, Item)> {
        let mut q = locked(&self.queue);
        if let Some(job) = q.urgent.pop_front() {
            return Some(job);
        }
        let (eid, item) = q.announced.pop_front()?;
        if let Some(n) = q.held.get_mut(&eid) {
            *n = n.saturating_sub(1);
        }
        Some((eid, item))
    }
}

/// Reads `item`'s body from the hub: a wrong body is read once more, a busy hub waited for once.
async fn fetch_one<A: HubApi>(
    core: &Arc<Core>,
    hub: &A,
    row: &ElectionRow,
    item: Item,
) -> Result<Verified, Failed> {
    let max = max_body_len(&row.params);
    let mut busy_waited = false;
    for _ in 0..2 {
        let token = core.fetch_token();
        let bytes = match hub
            .body(&row.election_id, &item.body_hash, max, &token)
            .await
        {
            Ok(BodyAnswer::Bytes(b)) => b,
            Ok(BodyAnswer::Busy { retry_after }) if !busy_waited => {
                core.metrics.body_fetch_failed();
                busy_waited = true;
                tokio::time::sleep(retry_after.min(MAX_BUSY_WAIT)).await;
                continue;
            }
            // A 404 or 410 drops the item at once.
            Ok(_) => {
                core.metrics.body_fetch_failed();
                return Err(Failed::Unavailable);
            }
            Err(_) => {
                core.metrics.body_fetch_failed();
                continue;
            }
        };
        core.metrics.body_fetched();
        let (c, r) = (core.clone(), row.clone());
        let checked = blocking(move || Ok(check_body(&c, &r, &item, &bytes, crate::now_secs())))
            .await
            .unwrap_or(Err(Failed::Unavailable));
        match checked {
            Err(Failed::Unavailable) => continue,
            other => return other,
        }
    }
    Err(Failed::Unavailable)
}

async fn run<A: HubApi>(core: Weak<Core>, fetcher: Weak<HubFetcher>, hub: A) {
    let mut rows: HashMap<ElectionId, Option<ElectionRow>> = HashMap::new();
    let mut verified: HashMap<ElectionId, Vec<Verified>> = HashMap::new();
    let mut failed: HashMap<ElectionId, Vec<(Item, Failed)>> = HashMap::new();
    let mut last_flush = tokio::time::Instant::now();
    loop {
        let (Some(core), Some(f)) = (core.upgrade(), fetcher.upgrade()) else {
            return;
        };
        if core.is_dead() {
            return;
        }
        let due = last_flush + FLUSH_EVERY;
        if tokio::time::Instant::now() >= due {
            for (eid, v) in verified.drain() {
                f.sink.verified(eid, v);
            }
            for (eid, x) in failed.drain() {
                f.sink.failed(eid, x);
            }
            last_flush = tokio::time::Instant::now();
        }
        let Some((eid, item)) = f.next() else {
            let pending = !verified.is_empty() || !failed.is_empty();
            let wait = async {
                if pending {
                    tokio::time::sleep_until(due).await
                } else {
                    std::future::pending().await
                }
            };
            let wake = f.wake.notified();
            drop(core);
            tokio::select! {
                _ = wake => {}
                _ = wait => {}
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            continue;
        };
        let row = match rows.get(&eid) {
            Some(r) => r.clone(),
            None => {
                let r = core
                    .db(move |c| store::election(c, &eid))
                    .await
                    .ok()
                    .flatten();
                rows.insert(eid, r.clone());
                r
            }
        };
        let Some(row) = row else {
            continue;
        };
        match fetch_one(&core, &hub, &row, item).await {
            Ok(v) => verified.entry(eid).or_default().push(v),
            Err(why) => failed.entry(eid).or_default().push((item, why)),
        }
    }
}

/// The fetcher `lib.rs` installs. Mirrors are not read yet: every body comes from the hub.
pub(crate) fn start<A: HubApi + 'static>(
    core: &Arc<Core>,
    _mirrors: &[Url],
    hub: A,
    sink: Arc<dyn BodySink>,
) -> Arc<dyn BodyFetcher> {
    let f = Arc::new(HubFetcher {
        queue: Mutex::default(),
        wake: Notify::new(),
        sink,
    });
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(run(Arc::downgrade(core), Arc::downgrade(&f), hub));
    }
    f
}
