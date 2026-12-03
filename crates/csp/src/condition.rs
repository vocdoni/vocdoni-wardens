//! Conditions: how a requester is authenticated for one election and given a weight.
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Election identifier (same meaning as in wardens-protocol).
pub type ElectionId = [u8; 32];
/// Voter identifier (same meaning as in wardens-protocol).
pub type VoterId = [u8; 32];

/// Largest valid weight, `2^32 - 1`: one range-checked 32-bit limb in a later STARK.
pub const MAX_WEIGHT: u64 = u32::MAX as u64;

/// A stable, non-secret identity (1..=320 bytes, checked by the issuer).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Identity(Vec<u8>);

impl Identity {
    /// Wraps the bytes without validating them; validation lives in the issuer.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Identity {
        Identity(bytes.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// What a condition decides for an authenticated requester.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub identity: Identity,
    pub weight: u64,
}

/// Authenticates the requester for one election and decides the weight.
/// An implementation must return `NotEligible` for an eid it does not serve.
/// Uniqueness is per identity bytes: conditions serving the same election must return the same
/// identity for the same person.
pub trait Condition {
    type Proof;
    fn check(&self, eid: &ElectionId, proof: &Self::Proof) -> Result<Grant, Denied>;
}

/// Why a condition refused. Never carries a proof, code or password.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Denied {
    #[error("not eligible")]
    NotEligible,
    #[error("bad proof")]
    BadProof,
    #[error("expired")]
    Expired,
    #[error("too many attempts")]
    TooManyAttempts,
    #[error("rate limited, retry after {retry_after:?}")]
    RateLimited { retry_after: Duration },
    #[error("{0}")]
    Other(String),
}

/// A monotonic clock with an arbitrary origin.
pub trait Clock: Send + Sync {
    fn now(&self) -> Duration;
}

/// `std::time::Instant` based clock; the origin is the first call in the process.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed()
    }
}

/// A clock that only moves when told to. For tests and simulations.
#[derive(Clone, Debug, Default)]
pub struct ManualClock(Arc<Mutex<Duration>>);

impl ManualClock {
    pub fn new() -> ManualClock {
        ManualClock::default()
    }

    /// Moves every clone of this clock forward.
    pub fn advance(&self, by: Duration) {
        let mut now = self.0.lock().unwrap_or_else(|p| p.into_inner());
        *now = now.saturating_add(by);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Duration {
        *self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_is_shared_between_clones() {
        let a = ManualClock::new();
        let b = a.clone();
        assert_eq!(b.now(), Duration::ZERO);
        a.advance(Duration::from_secs(5));
        assert_eq!(b.now(), Duration::from_secs(5));
    }

    #[test]
    fn system_clock_is_monotonic() {
        let c = SystemClock;
        let t = c.now();
        assert!(c.now() >= t);
    }
}
