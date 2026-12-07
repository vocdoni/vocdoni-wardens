//! Election state machine states (D7.0).
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailReason {
    CeremonyTimeout,
    TallyTimeout,
    Inconsistent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElectionState {
    KeyCeremony,
    Ready,
    Closing,
    Tallying,
    Finished,
    Failed(FailReason),
}

impl ElectionState {
    pub fn is_terminal(self) -> bool {
        matches!(self, ElectionState::Finished | ElectionState::Failed(_))
    }

    /// Stable text form used in sqlite (`state` column).
    pub fn as_db_str(self) -> &'static str {
        match self {
            ElectionState::KeyCeremony => "key_ceremony",
            ElectionState::Ready => "ready",
            ElectionState::Closing => "closing",
            ElectionState::Tallying => "tallying",
            ElectionState::Finished => "finished",
            ElectionState::Failed(FailReason::CeremonyTimeout) => "failed_ceremony_timeout",
            ElectionState::Failed(FailReason::TallyTimeout) => "failed_tally_timeout",
            ElectionState::Failed(FailReason::Inconsistent) => "failed_inconsistent",
        }
    }

    pub fn from_db_str(s: &str) -> Option<ElectionState> {
        Some(match s {
            "key_ceremony" => ElectionState::KeyCeremony,
            "ready" => ElectionState::Ready,
            "closing" => ElectionState::Closing,
            "tallying" => ElectionState::Tallying,
            "finished" => ElectionState::Finished,
            "failed_ceremony_timeout" => ElectionState::Failed(FailReason::CeremonyTimeout),
            "failed_tally_timeout" => ElectionState::Failed(FailReason::TallyTimeout),
            "failed_inconsistent" => ElectionState::Failed(FailReason::Inconsistent),
            _ => return None,
        })
    }
}
