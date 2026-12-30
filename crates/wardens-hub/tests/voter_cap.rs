//! CSP elections at the hub (SPEC.md "Census and CSP modes", "Voter cap"): creation without a
//! census, credentials checked at admission, stored and served with each logged package, and the
//! voter cap checked when an envelope is queued and by the election worker when it is offered.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::{CensusEntry, ElectionParams};
use wardens_protocol::wire::{
    AdmissionError, BatchPackagesResponse, ErrorCode, LogResponse, PackageStatus, routes,
};

/// Each envelope's fate once settled: `Ok` if logged, else the error that refused it.
async fn submit(
    c: &Cluster,
    params: &ElectionParams,
    envs: Vec<BallotEnvelope>,
) -> Vec<Result<(), AdmissionError>> {
    let batch = batch_of(params.election_id, envs);
    let each = c.http.submit_each(params, &batch).await;
    each.into_iter()
        .map(|r| r.map(|s| assert!(matches!(s, PackageStatus::Logged { .. }), "{s:?}")))
        .collect()
}

async fn csp_cluster(name: &str, voters: usize, max_voters: u32) -> (Cluster, Org, VerifiedKeySet) {
    let c = Cluster::start(name, 3, |_| {}).await;
    let mut org = Org::new_csp(71, &ElectionSpec::new(3, 2, 2, 1, voters), max_voters);
    let vks = c.ready(&mut org).await;
    (c, org, vks)
}

const CAP: [Result<(), AdmissionError>; 1] = [Err(AdmissionError::VoterCapReached)];

/// A CSP election is created without a census and serves none; a census sent with it is
/// refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_csp_election_has_no_census() {
    let c = Cluster::start("csp-no-census", 3, |_| {}).await;
    let mut with_census = Org::new_csp(72, &ElectionSpec::new(3, 2, 2, 1, 2), 5);
    let mut body = with_census.create();
    body.census = vec![CensusEntry::unit(with_census.census[0])];
    let (status, e) = c.http.post_err(routes::ELECTIONS, &body).await;
    assert_eq!((status, e.code), (400, ErrorCode::CensusMismatch), "{e:?}");
    let mut org = Org::new_csp(73, &ElectionSpec::new(3, 2, 2, 1, 2), 5);
    c.ready(&mut org).await;
    let (status, _) = c.http.get(&routes::census(&org.eid())).await;
    assert_eq!(status, 404);
    c.kill().await;
}

/// Credentials at admission: none, or one of another length, is refused; a logged package is
/// served with its credential, so `GET /batches/{n}/packages` alone is enough for an audit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn credentials_are_checked_stored_and_served() {
    let (c, mut org, vks) = csp_cluster("csp-credentials", 3, 10).await;
    let mut bare = org.ballot(&vks, 0, &[1]);
    bare.csp_sig = None;
    let none = submit(&c, &org.params, vec![bare]).await;
    assert_eq!(none, [Err(AdmissionError::NoCredential)]);
    let mut short = org.ballot(&vks, 0, &[1]);
    short.csp_sig.as_mut().unwrap().pop();
    let bad = submit(&c, &org.params, vec![short]).await;
    assert_eq!(bad, [Err(AdmissionError::BadCredential)]);
    let b = vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[1])];
    assert_eq!(submit(&c, &org.params, b.clone()).await, [Ok(()), Ok(())]);
    let served: BatchPackagesResponse = c.http.get_ok(&routes::batch_packages(&org.eid(), 0)).await;
    // Served without their ballot proofs (`/batches/{n}/packages`).
    let public: Vec<_> = (b.iter().map(|e| org.public(e)))
        .map(|e| BallotEnvelope {
            validity_proof: None,
            ..e
        })
        .collect();
    assert_eq!(served.envelopes, public);
    c.kill().await;
}

/// `N = 3`. An invalid submission reserves nothing; in one request the first new voter ids in
/// position order take the free slots and the next one alone is refused; a revote at the cap is
/// admitted, a new voter is not, and a hub restart keeps the count and the credentials.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_voter_over_the_cap_is_refused_alone() {
    let (mut c, mut org, vks) = csp_cluster("csp-cap", 5, 3).await;
    let mut forged = org.ballot(&vks, 3, &[1]);
    forged.voter_sig[9] ^= 1;
    assert_eq!(
        submit(&c, &org.params, vec![forged]).await,
        [Err(AdmissionError::BadVoterSignature)]
    );
    let first = org.ballot(&vks, 0, &[1]);
    assert_eq!(submit(&c, &org.params, vec![first]).await, [Ok(())]);
    let b = vec![
        org.ballot(&vks, 1, &[1]),
        org.ballot(&vks, 0, &[0]),
        org.ballot(&vks, 2, &[1]),
        org.ballot(&vks, 3, &[1]),
    ];
    assert_eq!(
        submit(&c, &org.params, b.clone()).await,
        [Ok(()), Ok(()), Ok(()), CAP[0]]
    );
    let new = org.ballot(&vks, 3, &[1]);
    assert_eq!(submit(&c, &org.params, vec![new]).await, CAP);
    let revote = org.ballot(&vks, 2, &[0]);
    assert_eq!(submit(&c, &org.params, vec![revote]).await, [Ok(())]);
    c.restart(|_| {}).await;
    let new = org.ballot(&vks, 4, &[1]);
    assert_eq!(submit(&c, &org.params, vec![new]).await, CAP);
    let revote = org.ballot(&vks, 1, &[0]);
    assert_eq!(submit(&c, &org.params, vec![revote]).await, [Ok(())]);
    let served: BatchPackagesResponse = c.http.get_ok(&routes::batch_packages(&org.eid(), 1)).await;
    let public: Vec<_> = (b[..3].iter().map(|e| org.public(e)))
        .map(|e| BallotEnvelope {
            validity_proof: None,
            ..e
        })
        .collect();
    assert_eq!(served.envelopes, public);
    c.kill().await;
}

/// Three submissions of one new voter each, at `N = 2`, at once: exactly two voter ids are
/// logged and the third is refused at the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_submissions_log_exactly_the_cap() {
    let (c, mut org, vks) = csp_cluster("csp-cap-race", 3, 2).await;
    let batches: Vec<Vec<BallotEnvelope>> =
        (0..3).map(|v| vec![org.ballot(&vks, v, &[1])]).collect();
    let (c, org) = (Arc::new(c), Arc::new(org));
    let tasks: Vec<_> = batches
        .into_iter()
        .map(|b| {
            let (c, org) = (c.clone(), org.clone());
            tokio::spawn(async move { submit(&c, &org.params, b).await })
        })
        .collect();
    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await.unwrap());
    }
    assert_eq!(results.iter().filter(|r| *r == &[Ok(())]).count(), 2);
    assert_eq!(results.iter().filter(|r| *r == &CAP).count(), 1);
    let log: LogResponse = c.http.get_ok(&routes::log(&org.eid())).await;
    assert_eq!(log.entries.iter().map(|e| e.k).sum::<u32>(), 2);
    Arc::try_unwrap(c).ok().unwrap().kill().await;
}

/// A census weight above the policy's `max_weight` is refused at creation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_census_weight_above_max_weight_is_refused_at_creation() {
    use wardens_ballot::testing::TEST_MAX_WEIGHT;
    let c = Cluster::start("census-max-weight", 3, |_| {}).await;
    let mut org = Org::new(74, &ElectionSpec::new(3, 2, 2, 1, 2));
    let mut census = unit_census(&org.census);
    census[1].weight = TEST_MAX_WEIGHT + 1;
    org.params.eligibility = wardens_protocol::params::Eligibility::Census {
        root: wardens_protocol::params::census_root(&census).unwrap(),
        size: 2,
    };
    let mut body = org.create();
    body.census = census.clone();
    let (status, e) = c.http.post_err(routes::ELECTIONS, &body).await;
    assert_eq!((status, e.code), (400, ErrorCode::CensusMismatch), "{e:?}");
    assert!(e.detail.contains("max_weight"), "{e:?}");
    census[1].weight = TEST_MAX_WEIGHT;
    org.params.eligibility = wardens_protocol::params::Eligibility::Census {
        root: wardens_protocol::params::census_root(&census).unwrap(),
        size: 2,
    };
    let mut body = org.create();
    body.census = census;
    let _: wardens_protocol::wire::CreateElectionResponse =
        c.http.post_ok(routes::ELECTIONS, &body).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    c.kill().await;
}

/// F4: one voter key casts a vote and revotes up to its burst; past it only that key's envelope
/// is refused, with the wait for its next token, and the voters sent with it are logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_key_past_its_burst_is_refused_alone_with_its_wait() {
    let c = Cluster::start("voter-rate", 3, |cfg| {
        cfg.voter_burst = 3;
        cfg.voter_refill = Duration::from_secs(60);
    })
    .await;
    let mut org = Org::new_csp(74, &ElectionSpec::new(3, 2, 2, 1, 4), 10);
    let vks = c.ready(&mut org).await;
    for v in [&[1u64][..], &[0], &[1]] {
        let b = org.ballot(&vks, 0, v);
        assert_eq!(submit(&c, &org.params, vec![b]).await, [Ok(())]);
    }
    let batch = vec![
        org.ballot(&vks, 1, &[1]),
        org.ballot(&vks, 0, &[0]),
        org.ballot(&vks, 2, &[0]),
    ];
    let out = submit(&c, &org.params, batch).await;
    assert_eq!((out[0], out[2]), (Ok(()), Ok(())), "{out:?}");
    let Err(AdmissionError::VoterRateLimited { retry_after_ms }) = out[1] else {
        panic!("{out:?}")
    };
    assert!(
        (50_000..=60_000).contains(&retry_after_ms),
        "{retry_after_ms}"
    );
    c.kill().await;
}
