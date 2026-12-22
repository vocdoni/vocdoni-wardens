//! AC2 (SPEC.md "Ballot policy"): `CreateElection` carries the ballot policy. The hub checks it
//! after the organizer signature and before it stores anything, stores it with the election,
//! registers it again at each start, forgets it when the election ends and serves it in every
//! state. It refuses a policy over the voter's prover budget.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use wardens_ballot::cost::check_prover_budget;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::{DigestBoundProof, test_policy};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    ApiError, CreateElection, CreateElectionResponse, ErrorCode, decode, encode, routes,
};

/// A cluster whose fake validator the test keeps a handle on.
async fn cluster(name: &str) -> (Cluster, Arc<DigestBoundProof>) {
    cluster_of(name, 3).await
}

async fn cluster_of(name: &str, wardens: usize) -> (Cluster, Arc<DigestBoundProof>) {
    let v = Arc::new(DigestBoundProof::new());
    let shared = v.clone();
    let c = Cluster::start(name, wardens, move |cfg| cfg.validator = shared).await;
    (c, v)
}

/// `body` is refused with `code`, nothing is stored and nothing is registered.
async fn refused(c: &Cluster, v: &DigestBoundProof, body: &CreateElection, code: ErrorCode) {
    let (s, e) = c.http.post_err(routes::ELECTIONS, body).await;
    assert_eq!(e.code, code, "{s} {}", e.detail);
    let eid = body.params.election_id;
    assert_eq!(c.http.get(&routes::election(&eid)).await.0, 404);
    assert_eq!(c.http.get(&routes::policy(&eid)).await.0, 404);
    assert!(v.is_empty(), "registered: {}", v.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_is_refused_without_its_own_policy() {
    let (c, v) = cluster("policy_refused").await;
    let mut org = Org::new(90, &ElectionSpec::new(3, 2, 2, 2, 3));
    let good = org.create();
    let other = Org::new(91, &ElectionSpec::new(3, 2, 2, 2, 3))
        .policy
        .encode();
    let mut wider = org.params.clone();
    wider.num_fields += 1;
    let other_rules = test_policy(&mut wider).encode();
    for (what, policy, code) in [
        ("missing", Vec::new(), ErrorCode::InvalidParams),
        ("oversized", vec![0; 8193], ErrorCode::BadRequest),
        ("undecodable", vec![0xAB; 64], ErrorCode::InvalidParams),
        ("other params", other, ErrorCode::InvalidParams),
        ("other rules", other_rules, ErrorCode::InvalidParams),
    ] {
        eprintln!("{what}");
        let body = CreateElection {
            policy,
            ..good.clone()
        };
        refused(&c, &v, &body, code).await;
    }
    // A request with an allowed key and a bad signature registers nothing, policy or not.
    let mut forged = good.clone();
    forged.organizer_sig[7] ^= 1;
    refused(&c, &v, &forged, ErrorCode::BadSignature).await;
    // A client of another protocol is refused before its body is read.
    let (s, b) = c
        .http
        .post_bare(routes::ELECTIONS, encode(&good).unwrap())
        .await;
    assert_eq!(
        (s, decode::<ApiError>(&b).unwrap().code),
        (400, ErrorCode::ProtocolVersion)
    );
    // Its own policy: created, registered, served.
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &good).await;
    assert!(v.is_registered(&org.eid()));
    assert_eq!(
        c.http.get(&routes::policy(&org.eid())).await,
        (200, good.policy.clone())
    );
    c.kill().await;
}

/// A policy whose estimated prover memory is over the browser budget, 64 fields of 20-bit values
/// at ν = 16, is refused `ProverBudget` before anything is stored; a ν = 16 policy of the test
/// mode on the same committee is created.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_over_the_prover_budget_is_refused() {
    let (c, v) = cluster_of("policy_budget", 16).await;
    let mut wide = Org::new(93, &ElectionSpec::new(16, 16, 16, 22, 1));
    let max = (1 << 20) - 2;
    let mode = BallotMode {
        num_fields: 64,
        min_value: 0,
        max_value: max,
        unique_values: false,
        cost_exponent: 2,
        max_value_sum: max * max * 64,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    };
    wide.with_mode(mode, 1);
    assert!(check_prover_budget(&wide.policy).is_err());
    let body = wide.create();
    refused(&c, &v, &body, ErrorCode::ProverBudget).await;
    let (s, e) = c.http.post_err(routes::ELECTIONS, &body).await;
    assert_eq!(s, 400);
    assert!(e.detail.contains("MiB"), "{}", e.detail);

    let mut org = Org::new(94, &ElectionSpec::new(16, 9, 9, 4, 3));
    assert!(check_prover_budget(&org.policy).is_ok());
    let _: CreateElectionResponse = c.http.post_ok(routes::ELECTIONS, &org.create()).await;
    assert!(v.is_registered(&org.eid()));
    c.kill().await;
}

/// A restarted hub registers the stored policy before it serves: the election takes ballots.
/// A finished election is unregistered and its policy is still served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_policy_survives_a_restart_and_is_kept_after_the_end() {
    let (mut c, _) = cluster("policy_restart").await;
    let mut org = Org::new(92, &ElectionSpec::new(3, 2, 2, 2, 3));
    let vks = c.ready(&mut org).await;
    let v = Arc::new(DigestBoundProof::new());
    let shared = v.clone();
    c.restart(move |cfg| cfg.validator = shared).await;
    assert!(v.is_registered(&org.eid()), "registered at start");
    let b = org.ballot(&vks, 0, &[1, 2]);
    c.http.submit_logged(&org.params, &org.batch(vec![b])).await;
    let _: wardens_protocol::wire::CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    c.http
        .wait_state(&org.eid(), sc(Duration::from_secs(60)), |s| {
            s == ElectionState::Finished
        })
        .await;
    wait_for(sc(Duration::from_secs(10)), || async {
        (!v.is_registered(&org.eid())).then_some(())
    })
    .await
    .expect("unregistered at the end");
    assert_eq!(
        c.http.get(&routes::policy(&org.eid())).await,
        (200, org.policy.encode())
    );
    c.kill().await;
}
