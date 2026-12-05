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
}

/// A dishonest hub's freeze in a verified election (test-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreezeAttack {
    /// Committee index 1 gets a freeze built without the report of index 2; the others get the
    /// stored one.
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
        FreezeAttack::Split if index == 1 => {
            req.reports.retain(|r| r.index != 2);
            req.set = ExclusionSet::from_reports_min(
                eid,
                req.manifest.manifest_head,
                &req.reports,
                params.exclusion_min_reports(),
            );
            let counted = select_counted(log, &req.set.as_set());
            req.counted_set_digest = counted_set_digest(&eid, &counted);
        }
        FreezeAttack::Split => {}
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
