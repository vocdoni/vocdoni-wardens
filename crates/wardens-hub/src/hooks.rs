//! Test-only hooks (feature `test-hooks`): simulated crash points. Never in default builds.

/// Where the hub simulates a crash. When the point fires the hub sets its dead flag (every
/// session, worker and the scheduler stop, no further DB write) and `HubHandle::crashed`
/// resolves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HubCrashPoint {
    /// AC-E8: right after a `CustodyOffer` was pushed (batch in flight).
    AfterCustodyOffer,
    /// AC-E19: right after `TallyStart` was pushed (`Closing`).
    AfterTallyStart,
    /// AC-E13(c): right after the first `ExclusionSet` push.
    AfterFirstExclusionPush,
    /// AC-E19: after `ExclusionSet` was pushed to every connected member (`Tallying`).
    AfterExclusionSetPush,
}

#[derive(Clone, Default, Debug)]
pub struct HubHooks {
    pub crash_at: Option<HubCrashPoint>,
    /// Verified elections end the epoch as soon as a submission is queued, so a test can
    /// sequence batches; the clock still ends epochs too.
    pub epoch_per_submission: bool,
}

/// A dishonest hub's freeze in a verified election (test-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreezeAttack {
    /// The lower half of the committee gets a freeze built without the Ready of the highest
    /// index, the upper half one without the Ready of index 1.
    Split,
    /// Every warden gets the stored `X` with a counted set that, for a voter whose last
    /// package is excluded, counts the voter's last package outside `X` instead.
    Resurrect,
}

/// The freeze request `attack` sends to committee index `index` instead of `req`.
pub(crate) fn attack_freeze(
    attack: FreezeAttack,
    params: &wardens_protocol::params::ElectionParams,
    index: u8,
    mut req: wardens_protocol::freeze::FreezeRequest,
    log: &[wardens_protocol::tally::LoggedPackage],
) -> wardens_protocol::freeze::FreezeRequest {
    use std::collections::BTreeMap;
    use wardens_protocol::freeze::counted_set_digest;
    use wardens_protocol::tally::{ExclusionSet, select_counted};
    let eid = params.election_id;
    match attack {
        FreezeAttack::Split => {
            let drop = if index <= params.nu / 2 { params.nu } else { 1 };
            req.readys.retain(|r| r.index != drop);
            req.set = ExclusionSet::from_digests(
                eid,
                req.manifest.manifest_head,
                req.readys.iter().flat_map(|r| r.digests().copied()),
            );
            let counted = select_counted(log, &req.set.as_set());
            req.counted_set_digest = counted_set_digest(&eid, &counted);
        }
        FreezeAttack::Resurrect => {
            let x = req.set.as_set();
            let mut last = BTreeMap::new();
            for p in log.iter().filter(|p| !x.contains(&p.digest)) {
                last.insert(p.voter_id, *p);
            }
            let mut counted: Vec<_> = last.into_values().collect();
            counted.sort_by_key(|p| (p.batch_no, p.position));
            req.counted_set_digest = counted_set_digest(&eid, &counted);
        }
    }
    req
}
