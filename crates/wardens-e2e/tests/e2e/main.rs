//! End-to-end tests AC-E1..AC-E22: a real `wardens-hub` and real warden nodes over localhost
//! sockets, driven through the SDK. One test binary, so the warden keys are generated once.
//!
//! Run: `cargo test -p wardens-e2e -- --test-threads=4`. Set `RUST_LOG` to see hub and warden logs.
#![forbid(unsafe_code)]
mod harness;

mod admission;
mod ballot_order;
mod bodies;
mod close;
mod copy_attack;
mod csp;
mod custody;
mod eligibility;
mod groups;
mod happy;
mod inconsistent;
mod limits;
mod multi;
mod offline;
mod private_cts;
mod publish_once;
mod restart;
mod sdk_refusal;
mod secrets;
mod session;
mod sitout;
mod verified;
mod verified_tally;
