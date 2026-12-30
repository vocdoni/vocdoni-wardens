//! Test-only hooks (feature `test-hooks`; never compiled in default builds).
use std::sync::Arc;
use std::time::Duration;

use wardens_protocol::ElectionId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeCrashPoint {
    /// After the tally output is committed and before it is sent (AC-E13(b)).
    AfterOutputCommit,
    /// After the offered packages and their ack are stored and before the ack is sent (AC-E8).
    AfterPackagesStored,
    /// After the custody ack is signed and before the packages and the ack are stored.
    AfterAckSigned,
    /// After a group of verified bodies is recorded and before it is reported.
    AfterBodiesRecorded,
}

/// Receives `(election_id, rho_i)` once the seed file is durable (test-only).
pub type SeedHook = Arc<dyn Fn(ElectionId, [u8; 64]) + Send + Sync>;

/// Called with the election id after the tally reader read a chunk, before it is handed on.
pub type ChunkHook = Arc<dyn Fn(ElectionId) + Send + Sync>;

/// Called with a vacuum step's page limit while the step holds the database.
pub type VacuumStepHook = Arc<dyn Fn(i64) + Send + Sync>;

#[derive(Clone, Default)]
pub struct NodeHooks {
    /// Called with rho_i right after the seed file is durably written (AC-E9 byte search).
    pub on_seed_written: Option<SeedHook>,
    /// Adds 1 to `S[0]` of the aggregate opening before signing (AC-E21).
    pub tamper_partial: bool,
    /// Adds 1 to `R[0]` of the aggregate opening before signing.
    pub tamper_partial_r: bool,
    pub crash_at: Option<NodeCrashPoint>,
    /// Ignores every KeyCeremonyRequest: no seed, no reply (AC-E15).
    pub ignore_ceremony: bool,
    /// A lying warden: its Ready also lists the first final package, which opens, and its
    /// complaints skip the refusal of a seed that opens.
    pub list_openable: bool,
    /// A withholding warden: checks every freeze request but never acks one.
    pub withhold_freeze_ack: bool,
    /// Acks verified offers without opening the packages (as if it had been offline at their
    /// admission and caught up later).
    pub skip_custody_open: bool,
    /// A lying warden: NACKs the first package of its first verified offer, which opens, and
    /// its complaints skip the refusal of a seed that opens.
    pub nack_openable: bool,
    /// Background opens of this election wait this long before they start.
    pub open_delay: Option<(ElectionId, Duration)>,
    /// Runs after each chunk the tally reader prefetched (`reopen_chunk_read`).
    pub reopen_chunk_read: Option<ChunkHook>,
    /// Kill-test switch: skips the count, length and `cd_i` checks of the own ciphertexts an
    /// offer or a catch-up reply carries, and opens, or acks a freeze over, a stored one as if
    /// it were bound.
    pub skip_ct_check: bool,
    /// No purge runs, so a test reads what a destroyed election held (SPEC.md "Retention").
    pub hold_purge: bool,
    /// Runs inside each `incremental_vacuum` step, holding the database, with its page limit.
    pub slow_vacuum_step: Option<VacuumStepHook>,
}

thread_local! {
    static BODY_WRITES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static FREE_BYTES: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Package bodies this thread's store calls wrote (SPEC.md "Custody": each once per election).
pub fn body_writes() -> u64 {
    BODY_WRITES.with(|c| c.get())
}

pub(crate) fn count_body_writes(n: usize) {
    BODY_WRITES.with(|c| c.set(c.get() + n as u64));
}

/// Makes this thread's store calls read `free` bytes free on the data directory.
pub fn set_free_bytes(free: Option<u64>) {
    FREE_BYTES.with(|c| c.set(free));
}

pub(crate) fn free_bytes_override() -> Option<u64> {
    FREE_BYTES.with(|c| c.get())
}
