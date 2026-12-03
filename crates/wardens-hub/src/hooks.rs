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
