//! Warden node of the masked Shamir wardens PoC (spec D5.3, D6.5-D6.8, D7.2-D7.8, D8).
#![forbid(unsafe_code)]

pub mod error;
pub mod secrets;
pub mod store;

pub use error::NodeError;
