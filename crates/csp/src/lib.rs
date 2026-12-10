//! Post-quantum credential service provider (CSP) library.
//!
//! A credential (`wardens_protocol::credential`) binds `(eid, voter_id, weight)` with an ML-DSA-65
//! signature that any verifier holding the CSP public key can check offline. Issuance is gated by
//! a pluggable [`Condition`].
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod allowlist;
pub mod condition;
pub mod credential;
pub mod email;
pub mod issuer;
pub mod password;

pub use allowlist::{Allowlist, CsvError};
pub use condition::{Clock, Condition, Denied, Grant, Identity, ManualClock, SystemClock};
pub use credential::CspSigningKey;
pub use email::{CapturingSender, EmailOtp, EmailSender, OtpConfig};
pub use issuer::{Bound, IssuanceStore, IssueError, Issuer, MemoryStore, StoreError};
pub use password::{PasswordProof, Passwords, PasswordsError};
