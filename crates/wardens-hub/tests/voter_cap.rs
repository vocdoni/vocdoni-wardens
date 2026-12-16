//! CSP elections at the hub (SPEC.md "Census and CSP modes", "Voter cap"): creation without a
//! census, credentials checked at admission, stored and served with each logged package, and the
//! voter cap checked by the election worker when a batch is offered.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use wardens_crypto::{Ciphertext, Digest};
use wardens_protocol::ElectionId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::complaint::{ComplaintClaim, ComplaintError, ComplaintVerifier};
use wardens_protocol::package::{BallotEnvelope, Package};
use wardens_protocol::params::{CensusEntry, ElectionParams};
use wardens_protocol::validator::{BallotValidator, ValidityError};
use wardens_protocol::wire::{
    AdmissionError, BatchCommittedResponse, BatchPackagesResponse, ErrorCode, decode, encode,
    routes,
};

async fn submit(
    c: &Cluster,
    eid: ElectionId,
    envs: Vec<BallotEnvelope>,
) -> Result<BatchCommittedResponse, Vec<(u32, AdmissionError)>> {
    let (s, b) = c
        .http
        .post(
            &routes::batches(&eid),
            encode(&batch_of(eid, envs)).unwrap(),
        )
        .await;
    if s == 200 {
        return Ok(decode(&b).unwrap());
    }
    let e: wardens_protocol::wire::ApiError = decode(&b).unwrap();
    assert_eq!(e.code, ErrorCode::BatchRejected, "{e:?}");
    Err(e.batch_errors)
}

async fn csp_cluster(name: &str, voters: usize, max_voters: u32) -> (Cluster, Org, VerifiedKeySet) {
    let c = Cluster::start(name, 3, |_| {}).await;
    let mut org = Org::new_csp(71, &ElectionSpec::new(3, 2, 2, 1, voters), max_voters);
    let vks = c.ready(&mut org).await;
    (c, org, vks)
}

const CAP: [(u32, AdmissionError); 1] = [(0, AdmissionError::VoterCapReached)];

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
    let none = submit(&c, org.eid(), vec![bare]).await.unwrap_err();
    assert_eq!(none, vec![(0, AdmissionError::NoCredential)]);
    let mut short = org.ballot(&vks, 0, &[1]);
    short.csp_sig.as_mut().unwrap().pop();
    let bad = submit(&c, org.eid(), vec![short]).await.unwrap_err();
    assert_eq!(bad, vec![(0, AdmissionError::BadCredential)]);
    let b = vec![org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[1])];
    submit(&c, org.eid(), b.clone()).await.unwrap();
    let served: BatchPackagesResponse = c.http.get_ok(&routes::batch_packages(&org.eid(), 0)).await;
    let public: Vec<_> = b.iter().map(|e| org.public(e)).collect();
    assert_eq!(served.envelopes, public);
    c.kill().await;
}

/// `N = 3`. An invalid submission reserves nothing; in one batch the first new voter ids in
/// position order take the free slots and the next one is refused; a revote at the cap is
/// admitted, a new voter is not, and a hub restart keeps the count and the credentials.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_worker_refuses_the_voter_over_the_cap() {
    let (mut c, mut org, vks) = csp_cluster("csp-cap", 5, 3).await;
    let mut forged = org.ballot(&vks, 3, &[1]);
    forged.voter_sig[9] ^= 1;
    assert!(submit(&c, org.eid(), vec![forged]).await.is_err());
    submit(&c, org.eid(), vec![org.ballot(&vks, 0, &[1])])
        .await
        .unwrap();
    let b = vec![
        org.ballot(&vks, 1, &[1]),
        org.ballot(&vks, 0, &[0]),
        org.ballot(&vks, 2, &[1]),
        org.ballot(&vks, 3, &[1]),
    ];
    let refused = submit(&c, org.eid(), b.clone()).await.unwrap_err();
    assert_eq!(refused, vec![(3, AdmissionError::VoterCapReached)]);
    submit(&c, org.eid(), b[..3].to_vec()).await.unwrap();
    assert_eq!(
        submit(&c, org.eid(), vec![org.ballot(&vks, 3, &[1])])
            .await
            .unwrap_err(),
        CAP
    );
    submit(&c, org.eid(), vec![org.ballot(&vks, 2, &[0])])
        .await
        .unwrap();
    c.restart(|_| {}).await;
    assert_eq!(
        submit(&c, org.eid(), vec![org.ballot(&vks, 4, &[1])])
            .await
            .unwrap_err(),
        CAP
    );
    submit(&c, org.eid(), vec![org.ballot(&vks, 1, &[0])])
        .await
        .unwrap();
    let served: BatchPackagesResponse = c.http.get_ok(&routes::batch_packages(&org.eid(), 1)).await;
    let public: Vec<_> = b[..3].iter().map(|e| org.public(e)).collect();
    assert_eq!(served.envelopes, public);
    c.kill().await;
}

/// Three batches of one new voter each, at `N = 2`, submitted at once: exactly two voter ids
/// are logged and the third batch is refused at the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_batches_log_exactly_the_cap() {
    let (c, mut org, vks) = csp_cluster("csp-cap-race", 3, 2).await;
    let batches: Vec<Vec<BallotEnvelope>> =
        (0..3).map(|v| vec![org.ballot(&vks, v, &[1])]).collect();
    let (c, org) = (Arc::new(c), Arc::new(org));
    let tasks: Vec<_> = batches
        .into_iter()
        .map(|b| {
            let (c, org) = (c.clone(), org.clone());
            tokio::spawn(async move { submit(&c, org.eid(), b).await })
        })
        .collect();
    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await.unwrap());
    }
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 2);
    assert_eq!(
        results
            .iter()
            .filter(|r| r.as_ref().err() == Some(&CAP.to_vec()))
            .count(),
        1
    );
    let info = c.http.info(&org.eid()).await;
    assert_eq!(info.batch_count, 2);
    Arc::try_unwrap(c).ok().unwrap().kill().await;
}

/// Accepts every complaint (this file tests no complaint).
struct AnyComplaint;

impl ComplaintVerifier for AnyComplaint {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &Ciphertext,
        _: &Digest,
        _: &ComplaintClaim,
        _: &[u8],
    ) -> Result<(), ComplaintError> {
        Ok(())
    }
}

/// Bounds every weight at 2.
struct MaxWeightTwo;

impl BallotValidator for MaxWeightTwo {
    fn check(
        &self,
        _: &ElectionParams,
        _: &Package,
        _: u64,
        _: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        Ok(())
    }

    fn max_weight(&self, _: &ElectionParams) -> Option<u64> {
        Some(2)
    }
}

/// A census weight above the validator's `max_weight` is refused at creation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_census_weight_above_max_weight_is_refused_at_creation() {
    let c = Cluster::start("census-max-weight", 3, |cfg| {
        cfg.validator = Some(Arc::new(MaxWeightTwo));
        cfg.complaint_verifier = Some(Arc::new(AnyComplaint));
    })
    .await;
    let mut org = Org::new(74, &ElectionSpec::new(3, 2, 2, 1, 2));
    let mut census = unit_census(&org.census);
    census[1].weight = 3;
    org.params.flags |= wardens_protocol::params::FLAG_VERIFIED;
    org.params.eligibility = wardens_protocol::params::Eligibility::Census {
        root: wardens_protocol::params::census_root(&census).unwrap(),
        size: 2,
    };
    let mut body = org.create();
    body.census = census.clone();
    let (status, e) = c.http.post_err(routes::ELECTIONS, &body).await;
    assert_eq!((status, e.code), (400, ErrorCode::CensusMismatch), "{e:?}");
    assert!(e.detail.contains("max_weight"), "{e:?}");
    census[1].weight = 2;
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
