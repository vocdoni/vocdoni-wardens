//! The policy route of the verified hub (SPEC.md "Policy route"): it serves the policy the
//! validator registered, never the directory, so a file replaced on disk afterwards changes
//! nothing; an id without a registered policy is 404.

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Parser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::params::{MAX_POLICY_LEN, StarkElectionParams, ballot_rules};
use wardens_ballot::testing::fixture;
use wardens_crypto::{WardenSigningKey, os_rng};
use wardens_protocol::params::FLAG_VERIFIED;
use wardens_protocol::wire::routes;
use wardens_verified::hub::{HubArgs, start};
use wardens_verified::policy::write_policy;

fn mode() -> BallotMode {
    BallotMode {
        num_fields: 2,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 6,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    }
}

/// A verified policy of a fixture election.
fn policy(seed: u64) -> StarkElectionParams {
    let f = fixture(3, 2, mode(), 1, 2, seed);
    let mut w = f.policy.wardens.clone();
    w.flags |= FLAG_VERIFIED;
    StarkElectionParams::new(w, f.policy.mode, f.policy.max_weight).expect("policy")
}

/// `p` with another `min_value_sum` and matching rules: the same election, another policy.
fn other_mode(p: &StarkElectionParams) -> StarkElectionParams {
    let mode = BallotMode {
        min_value_sum: p.mode.min_value_sum + 1,
        ..p.mode
    };
    let mut w = p.wardens.clone();
    w.ballot_rules = ballot_rules(&mode, p.max_weight, w.voter_cap()).expect("rules");
    StarkElectionParams::new(w, mode, p.max_weight).expect("policy")
}

fn workdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("workdir");
    d
}

fn s(p: &Path) -> String {
    p.to_str().expect("utf-8 path").to_owned()
}

/// `(status, body)` of a plain HTTP/1.1 GET.
async fn get(addr: std::net::SocketAddr, path: &str) -> (u16, Vec<u8>) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let head = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("head");
    let status = std::str::from_utf8(&raw[9..12]).expect("status");
    (status.parse().expect("status"), raw[end + 4..].to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_policy_route_serves_the_registered_policy_not_the_file() {
    assert_eq!(wardens_hub::api::MAX_POLICY_BYTES, MAX_POLICY_LEN);
    let work = workdir("policy-route");
    let sk = WardenSigningKey::generate(&mut os_rng());
    let registry = work.join("registry.txt");
    let line = format!("{} warden-1\n", hex::encode(sk.public_key().as_bytes()));
    std::fs::write(&registry, line).expect("registry");
    let dir = work.join("policies");
    let p = policy(31);
    let eid = p.wardens.election_id;
    write_policy(&dir, &p).expect("write");
    let args = HubArgs::try_parse_from([
        "wardens-hub-verified",
        "--listen",
        "127.0.0.1:0",
        "--data-dir",
        &s(&work.join("hub")),
        "--registry",
        &s(&registry),
        "--policy-dir",
        &s(&dir),
        "--policy-rescan-secs",
        "1",
        "--allow-any-organizer",
    ])
    .expect("args");
    let hub = start(&args).await.expect("hub");
    let addr = hub.addr();

    assert_eq!(get(addr, &routes::policy(&eid)).await, (200, p.encode()));
    // Another policy for the same election replaces the file; the validator keeps the first.
    let other = other_mode(&p);
    assert_ne!(other.encode(), p.encode());
    write_policy(&dir, &other).expect("overwrite");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(get(addr, &routes::policy(&eid)).await, (200, p.encode()));
    // A file nobody registered is not served either.
    let unregistered = policy(32);
    std::fs::write(
        dir.join(format!(
            "{}.tmp",
            hex::encode(unregistered.wardens.election_id)
        )),
        unregistered.encode(),
    )
    .expect("stray file");
    let (status, _) = get(addr, &routes::policy(&unregistered.wardens.election_id)).await;
    assert_eq!(status, 404);
    hub.shutdown().await;
}
