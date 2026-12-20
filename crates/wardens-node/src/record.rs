//! Interim body sink: reports checked bodies to the hub in `EnvelopesChecked` and keeps each
//! election's latest announcement window in memory; nothing is written to the store yet.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use wardens_protocol::wire::{MAX_CHECKED_ITEMS, WardenToHub};
use wardens_protocol::{Digest, ElectionId};

use crate::bodies::{BodySink, Failed, Item, Verified};
use crate::{Core, locked};

/// Sends a warden-initiated frame on the live session (`HubApi::notify`).
pub(crate) type Notify = Arc<dyn Fn(WardenToHub) + Send + Sync>;

struct MemorySink {
    notify: Notify,
    windows: Mutex<HashMap<ElectionId, u64>>,
}

impl MemorySink {
    /// One `EnvelopesChecked` per [`MAX_CHECKED_ITEMS`] digests, verified first.
    fn report(&self, eid: ElectionId, verified: Vec<Digest>, failed: Vec<(Item, Failed)>) {
        let mut verified = verified.into_iter().peekable();
        let mut failed = failed
            .into_iter()
            .map(|(i, f)| (i.pkg_digest, f.code()))
            .peekable();
        while verified.peek().is_some() || failed.peek().is_some() {
            let v: Vec<Digest> = verified.by_ref().take(MAX_CHECKED_ITEMS).collect();
            let f = failed.by_ref().take(MAX_CHECKED_ITEMS - v.len()).collect();
            (self.notify)(WardenToHub::EnvelopesChecked {
                election_id: eid,
                verified: v,
                failed: f,
            });
        }
    }
}

impl BodySink for MemorySink {
    fn verified(&self, eid: ElectionId, v: Vec<Verified>) {
        self.report(
            eid,
            v.iter().map(|v| v.item.pkg_digest).collect(),
            Vec::new(),
        );
    }

    fn failed(&self, eid: ElectionId, f: Vec<(Item, Failed)>) {
        self.report(eid, Vec::new(), f);
    }

    fn window(&self, eid: ElectionId, first_seq: u64) {
        locked(&self.windows).insert(eid, first_seq);
    }
}

/// The sink `lib.rs` installs; `notify` sends on the session.
pub(crate) fn start(_core: &Arc<Core>, notify: Notify) -> Arc<dyn BodySink> {
    Arc::new(MemorySink {
        notify,
        windows: Mutex::default(),
    })
}
