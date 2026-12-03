//! End-to-end tests AC-E1..AC-E22: a real `wardens-hub` and real warden nodes over localhost
//! sockets, driven through the SDK. One test binary, so the warden keys are generated once.
//!
//! Run: `cargo test -p wardens-e2e -- --test-threads=4`. Set `RUST_LOG` to see hub and warden logs.
#[allow(dead_code, unused_imports)]
mod harness;

mod close;
mod happy;
mod offline;
mod publish_once;
mod restart;
mod secrets;
mod sitout;
