//! CSP mode end to end (AC2): voters get a credential from the CSP after the election exists,
//! vote and revote; the hub and every warden check each credential; the tally is the plain one
//! and `verify_verified_election` checks it from `GET /batches/{n}/packages` alone. The voter
//! cap holds at the issuer and, without it, at the hub.
use std::time::Duration;

use csp::{Condition, CspSigningKey, Denied, Grant, Identity, IssueError, Issuer, MemoryStore};
use wardens_protocol::ElectionId;
use wardens_protocol::credential::Credential;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::AdmissionError;
use wardens_sdk::SdkError;

use crate::harness::*;
use crate::verified::timeouts;

/// Grants voter number `n` the identity `voter-n`, weight 1.
struct Numbered;

impl Condition for Numbered {
    type Proof = u32;
    fn check(&self, _: &ElectionId, n: &u32) -> Result<Grant, Denied> {
        Ok(Grant {
            identity: Identity::new(format!("voter-{n}")),
            weight: 1,
        })
    }
}

async fn csp_ballots(
    e: &Election,
    votes: &[Vote],
    creds: &[(u32, Credential)],
) -> Vec<wardens_protocol::package::BallotEnvelope> {
    let (keys, votes, creds) = (e.keys.clone(), votes.to_vec(), creds.to_vec());
    tokio::task::spawn_blocking(move || {
        votes
            .iter()
            .map(|(n, v)| {
                let cred = &creds.iter().find(|(m, _)| m == n).expect("credential").1;
                let at = now_s().clamp(keys.params.start, keys.params.end);
                let mut env = ballot_at(&keys, *n, v, at);
                assert_eq!(cred.weight, 1, "ballot_at weighs 1");
                env.csp_sig = Some(cred.signature.clone());
                env
            })
            .collect()
    })
    .await
    .expect("ballot task")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csp_voters_vote_with_credentials_up_to_the_cap() {
    let c = Cluster::start(
        "csp-e2e",
        ClusterConfig::new(3, timeouts(Duration::from_secs(20))),
    )
    .await;
    let issuer = Issuer::new(CspSigningKey::from_seed(&[0x5C; 32]), MemoryStore::new());
    let e = c
        .create_csp(c.spec(&[1, 2, 3], 2, 2, 2, 600), issuer.public_key(), 4)
        .await;
    // Credentials are issued once the election exists, with the issuer cap at max_voters.
    let creds: Vec<(u32, Credential)> = (0..4)
        .map(|n| {
            let cred = issuer.issue(&Numbered, &e.id, &n, &voter_vid(n), Some(4));
            (n, cred.expect("credential"))
        })
        .collect();
    let votes: Vec<Vote> = vec![
        (0, vec![1, 0]),
        (1, vec![2, 2]),
        (2, vec![0, 5]),
        (3, vec![4, 1]),
        (1, vec![3, 3]),
    ];
    let ballots = csp_ballots(&e, &votes, &creds).await;
    c.submit(&e, ballots[..3].to_vec()).await;
    c.submit(&e, ballots[3..].to_vec()).await;

    // A fifth identity: the issuer refuses it at the cap; a credential issued past the cap is
    // refused by the hub's worker.
    assert_eq!(
        issuer.issue(&Numbered, &e.id, &4, &voter_vid(4), Some(4)),
        Err(IssueError::CapReached)
    );
    let extra = issuer
        .issue(&Numbered, &e.id, &4, &voter_vid(4), None)
        .unwrap();
    let over = csp_ballots(&e, &[(4, vec![1, 1])], &[(4, extra)]).await;
    match c.try_submit(&e, over).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.batch_errors, vec![(0, AdmissionError::VoterCapReached)]);
        }
        other => panic!("expected the cap, got {other:?}"),
    }

    assert_eq!(c.close(&e).await, ElectionState::Closing);
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    let expected = expected_tally(2, &votes, &[]);
    assert_eq!(r.state, ElectionState::Finished);
    assert_eq!(r.result.as_ref().unwrap().tally, expected);
    assert_eq!(expected, vec![8, 9]);
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}
