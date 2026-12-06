//! Test-only hooks (feature `test-hooks`; never compiled in default builds).
use std::sync::Arc;

use wardens_protocol::ElectionId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeCrashPoint {
    /// After the tally output is committed and before it is sent (AC-E13(b)).
    AfterOutputCommit,
    /// After the offered packages are stored and before the ack is signed (AC-E8).
    AfterPackagesStored,
}

/// Receives `(election_id, rho_i)` once the seed file is durable (test-only).
pub type SeedHook = Arc<dyn Fn(ElectionId, [u8; 64]) + Send + Sync>;

#[derive(Clone, Default)]
pub struct NodeHooks {
    /// Called with rho_i right after the seed file is durably written (AC-E9 byte search).
    pub on_seed_written: Option<SeedHook>,
    /// Adds 1 to field 0 of the partial sums before signing (AC-E21).
    pub tamper_partial: bool,
    pub crash_at: Option<NodeCrashPoint>,
    /// Ignores every KeyCeremonyRequest: no seed, no reply (AC-E15).
    pub ignore_ceremony: bool,
    /// A lying warden: its Ready also lists the first final package, which opens.
    pub list_openable: bool,
    /// A withholding warden: checks every freeze request but never acks one.
    pub withhold_freeze_ack: bool,
    /// Acks verified offers without opening the packages (as if it had been offline at their
    /// admission and caught up later).
    pub skip_custody_open: bool,
    /// A lying warden: NACKs the first package of its first verified offer, which opens.
    pub nack_openable: bool,
    /// With `nack_openable`: lie once about this package instead, whenever it is offered (hub
    /// epochs shuffle the offer order).
    pub lie_about: Arc<std::sync::Mutex<Option<wardens_protocol::Digest>>>,
}
