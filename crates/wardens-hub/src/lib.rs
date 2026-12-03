//! Wardens hub (spec D5-D9): registry, HTTP API, warden WebSocket sessions, sqlite batch log,
//! the D7.0 election state machine, custody quorum, publish-once persistence and results.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod admission;
pub mod config;
pub mod custody;
pub mod error;
#[cfg(feature = "test-hooks")]
pub mod hooks;
pub mod registry;
pub mod store;
pub mod tally;

pub use config::{HubConfig, HubTimeouts, RegisteredWarden};
pub use error::HubError;
