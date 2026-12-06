//! Hub configuration (admin config only; wardens are never self-registered, D2).
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use wardens_crypto::WardenPublicKey;
use wardens_protocol::complaint::ComplaintVerifier;
use wardens_protocol::tally_proof::TallyVerifier;
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::{DEFAULT_MAX_BATCH, DEFAULT_MAX_QUEUED_BATCHES};

/// Default of [`HubConfig::batch_queue_wait`]: well inside the SDK's 60 s retry budget.
pub const DEFAULT_BATCH_QUEUE_WAIT: Duration = Duration::from_secs(5);

/// Default of [`HubConfig::transfer_budget`]: three of the largest warden messages, as one
/// session holds at most a third.
pub const DEFAULT_TRANSFER_BUDGET: usize = 3 * crate::sessions::MAX_WARDEN_TRANSFER;

/// One registry entry: a warden identity key and a display name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredWarden {
    pub slh_pk: WardenPublicKey,
    pub display_name: String,
}

/// Every timeout of the D7.0 state machine and the session layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HubTimeouts {
    /// Custody acks for one batch (D6.6).
    pub ack_timeout: Duration,
    /// `KeyCeremony` -> `Failed{CeremonyTimeout}`.
    pub ceremony_timeout: Duration,
    /// `Closing` -> freeze with >= theta reports (verified: a freeze quorum of Ready messages).
    /// Every close with a committee member down waits this long, so it is kept short (default
    /// 30 s); it must still exceed the report time of the slowest healthy warden, which in a
    /// verified election includes proving its complaints (README "Sizing").
    pub report_timeout: Duration,
    /// Verified elections: from the close, the latest freeze with a quorum of Ready messages
    /// while connected wardens still report proving progress (README "Sizing"). Keep it well
    /// below `tally_deadline`, which must also cover the acks and the tally proofs.
    pub ready_deadline: Duration,
    /// `Closing`/`Tallying` -> `Failed{TallyTimeout}`, measured from entering `Closing`.
    pub tally_deadline: Duration,
    /// Wait after the theta-th valid partial before computing the result.
    pub partial_grace: Duration,
    /// Scheduler period.
    pub tick: Duration,
    /// Deadline for the warden's `SessionAuth`.
    pub auth_timeout: Duration,
    /// A chunked message whose next chunk does not arrive within this is dropped with its
    /// session.
    pub transfer_idle: Duration,
    /// A chunked message not complete within this from its first chunk is dropped too.
    pub transfer_deadline: Duration,
    /// Verified elections: a package held in quarantine without a valid complaint for this
    /// long is offered again (README "Admission-time complaints").
    pub quarantine_timeout: Duration,
    /// Verified elections: after a custody quorum, the batch commits once every connected member
    /// whose NACK still counts has answered, or after this (default 10 s): a slow honest NACK is
    /// not missed, at the price of this delay per batch while one connected warden stays silent.
    pub nack_grace: Duration,
    /// Verified close: a disconnected warden counts as down only this long after it was last
    /// heard.
    pub reconnect_grace: Duration,
    /// Verified close: progress keeps a warden waited for only if `remaining` went down within
    /// this.
    pub progress_stall: Duration,
    /// The latest tally deadline an organizer extension may set, from the close.
    pub max_tally_deadline: Duration,
    /// Verified elections: from the freeze, the latest the hub's selection proof may be ready
    /// (RM8). The close side that proves the selection reads it; admission does not.
    pub selection_deadline: Duration,
}

impl Default for HubTimeouts {
    fn default() -> Self {
        HubTimeouts {
            ack_timeout: Duration::from_secs(30),
            ceremony_timeout: Duration::from_secs(60),
            report_timeout: Duration::from_secs(30),
            ready_deadline: Duration::from_secs(1800),
            tally_deadline: Duration::from_secs(3600),
            partial_grace: Duration::from_secs(10),
            tick: Duration::from_secs(1),
            auth_timeout: Duration::from_secs(10),
            transfer_idle: Duration::from_secs(60),
            transfer_deadline: Duration::from_secs(900),
            quarantine_timeout: Duration::from_secs(120),
            nack_grace: Duration::from_secs(10),
            reconnect_grace: Duration::from_secs(30),
            progress_stall: Duration::from_secs(60),
            max_tally_deadline: Duration::from_secs(24 * 3600),
            selection_deadline: Duration::from_secs(1800),
        }
    }
}

/// Hub configuration. Outside tests it is built with [`HubConfig::with_defaults`] followed by
/// field assignments, never with a struct literal (the `hooks` field exists only under
/// `test-hooks`).
#[derive(Clone)]
pub struct HubConfig {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    pub wardens: Vec<RegisteredWarden>,
    pub max_batch: u32,
    /// Batches per election queued or in admission before a submission has to wait (default 16).
    pub max_queued_batches: usize,
    /// Longest wait for a slot in a full batch queue before `Busy` (default 5 s, zero: no wait).
    pub batch_queue_wait: Duration,
    /// Submissions per election waiting for a queue slot; the next one gets `Busy` at once
    /// (default 16). Each waiter holds its request body.
    pub max_batch_waiters: usize,
    pub timeouts: HubTimeouts,
    /// Bytes all sessions together may hold in open chunked transfers (default 1,539 MiB); one
    /// session holds at most a third, and a transfer that does not fit is answered `Busy`.
    pub transfer_budget: usize,
    /// Verified elections: packages held in quarantine at once per election (default 10,000);
    /// beyond it a NACKed package is refused to its submitter (`QuarantineFull`).
    pub max_quarantine: usize,
    /// Verified elections: held packages one warden's NACKs may keep without its complaint
    /// (default 1,000); beyond it its NACK holds nothing, and the package is parked only if the
    /// offer can no longer reach q.
    pub max_held_per_warden: usize,
    /// Verified elections: unreversed strikes (packages it NACKed, re-admitted and logged without
    /// its valid complaint; default 8) at which a warden's NACKs are ignored.
    pub max_unproven_nacks: u32,
    /// Verified elections: first offers in a row a connected warden may leave unanswered before
    /// it is no longer waited for, until it answers an offer within `nack_grace` (default 3).
    pub silent_batches: u32,
    /// Ballot validator; `None` is `NoProofValidator`, and verified elections are then refused.
    pub validator: Option<Arc<dyn BallotValidator>>,
    /// Checks the tally proof of every partial of a verified election; without one, verified
    /// elections are refused.
    pub tally_verifier: Option<Arc<dyn TallyVerifier>>,
    /// Checks the complaint proofs of every Ready of a verified election; without one, verified
    /// elections are refused.
    pub complaint_verifier: Option<Arc<dyn ComplaintVerifier>>,
    /// Proves the dummy ballots of verified elections; without one, verified elections are
    /// refused.
    pub dummy_prover: Option<Arc<dyn crate::dummy::DummyProver>>,
    /// Proves the selection of verified elections at the close (RC2); without one, verified
    /// elections are refused.
    pub selection_prover: Option<Arc<dyn wardens_protocol::selection::SelectionProver>>,
    /// Checks the prover's output before anything is stored (the hub never publishes a
    /// selection it did not verify); without one, verified elections are refused.
    pub selection_verifier: Option<Arc<dyn wardens_protocol::selection::SelectionVerifier>>,
    /// Checks every zero package of a verified election's key ceremony (RC1); without one,
    /// verified elections are refused.
    pub zero_verifier: Option<Arc<dyn wardens_protocol::zero::ZeroVerifier>>,
    #[cfg(feature = "test-hooks")]
    pub hooks: crate::hooks::HubHooks,
    /// Test hook: startup pause after the listener is bound and before persisted elections
    /// are resumed, so a test can connect a warden in that window. Kept out of `HubHooks`,
    /// which callers build as a struct literal.
    #[cfg(feature = "test-hooks")]
    pub recovery_delay: Option<Duration>,
    /// Test hook: a dishonest hub that flips one bit of the first package's `e` in every
    /// custody offer (after admission, with `D_b` recomputed). Kept out of `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub alter_offered_e: bool,
    /// Test hook: a dishonest hub's freeze request in verified elections. Kept out of
    /// `HubHooks` as above.
    #[cfg(feature = "test-hooks")]
    pub freeze_attack: Option<crate::hooks::FreezeAttack>,
    /// Test hook: a dishonest hub that appends the first package of batch 0 (and its proof) to
    /// every later custody offer, replaying a voter's earlier ballot. Kept out of `HubHooks`.
    #[cfg(feature = "test-hooks")]
    pub replay_logged: bool,
}

impl fmt::Debug for HubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("HubConfig");
        d.field("listen", &self.listen)
            .field("data_dir", &self.data_dir)
            .field("wardens", &self.wardens)
            .field("max_batch", &self.max_batch)
            .field("max_queued_batches", &self.max_queued_batches)
            .field("batch_queue_wait", &self.batch_queue_wait)
            .field("max_batch_waiters", &self.max_batch_waiters)
            .field("timeouts", &self.timeouts)
            .field("transfer_budget", &self.transfer_budget)
            .field("max_quarantine", &self.max_quarantine)
            .field("max_held_per_warden", &self.max_held_per_warden)
            .field("max_unproven_nacks", &self.max_unproven_nacks)
            .field("silent_batches", &self.silent_batches)
            .field("validator", &self.validator.as_ref().map(|_| "<validator>"))
            .field(
                "tally_verifier",
                &self.tally_verifier.as_ref().map(|_| "<tally verifier>"),
            )
            .field(
                "complaint_verifier",
                &self
                    .complaint_verifier
                    .as_ref()
                    .map(|_| "<complaint verifier>"),
            )
            .field(
                "dummy_prover",
                &self.dummy_prover.as_ref().map(|_| "<dummy prover>"),
            )
            .field(
                "selection_prover",
                &self.selection_prover.as_ref().map(|_| "<selection prover>"),
            )
            .field(
                "selection_verifier",
                &self
                    .selection_verifier
                    .as_ref()
                    .map(|_| "<selection verifier>"),
            )
            .field(
                "zero_verifier",
                &self.zero_verifier.as_ref().map(|_| "<zero verifier>"),
            );
        #[cfg(feature = "test-hooks")]
        d.field("hooks", &self.hooks)
            .field("recovery_delay", &self.recovery_delay)
            .field("alter_offered_e", &self.alter_offered_e)
            .field("freeze_attack", &self.freeze_attack)
            .field("replay_logged", &self.replay_logged);
        d.finish()
    }
}

impl HubConfig {
    pub fn with_defaults(
        listen: SocketAddr,
        data_dir: PathBuf,
        wardens: Vec<RegisteredWarden>,
    ) -> Self {
        HubConfig {
            listen,
            data_dir,
            wardens,
            max_batch: DEFAULT_MAX_BATCH,
            max_queued_batches: DEFAULT_MAX_QUEUED_BATCHES,
            batch_queue_wait: DEFAULT_BATCH_QUEUE_WAIT,
            max_batch_waiters: DEFAULT_MAX_QUEUED_BATCHES,
            timeouts: HubTimeouts::default(),
            transfer_budget: DEFAULT_TRANSFER_BUDGET,
            max_quarantine: 10_000,
            max_held_per_warden: 1_000,
            max_unproven_nacks: 8,
            silent_batches: 3,
            validator: None,
            tally_verifier: None,
            complaint_verifier: None,
            dummy_prover: None,
            selection_prover: None,
            selection_verifier: None,
            zero_verifier: None,
            #[cfg(feature = "test-hooks")]
            hooks: crate::hooks::HubHooks::default(),
            #[cfg(feature = "test-hooks")]
            recovery_delay: None,
            #[cfg(feature = "test-hooks")]
            alter_offered_e: false,
            #[cfg(feature = "test-hooks")]
            freeze_attack: None,
            #[cfg(feature = "test-hooks")]
            replay_logged: false,
        }
    }

    /// The sqlite file inside `data_dir`.
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("hub.db")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let t = HubTimeouts::default();
        assert_eq!(t.report_timeout, Duration::from_secs(30));
        assert_eq!(t.ack_timeout, Duration::from_secs(30));
        let c = HubConfig::with_defaults(
            "127.0.0.1:0".parse().unwrap(),
            PathBuf::from("unused"),
            Vec::new(),
        );
        assert_eq!(c.max_queued_batches, 16);
        assert_eq!(c.max_batch_waiters, 16);
        assert_eq!(c.batch_queue_wait, Duration::from_secs(5));
        assert_eq!(c.timeouts, t);
    }
}
