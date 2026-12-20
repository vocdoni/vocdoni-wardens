//! AC-E11: each admission rejection comes back as its specific `AdmissionError`.
use std::time::Duration;

use wardens_ballot::testing::with_fake_proof;
use wardens_crypto::os_rng;
use wardens_hub::HubTimeouts;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{AdmissionError, SubmitBatch, SubmitOutcome};

use crate::harness::*;

/// Offset of `voter_id` and of warden 1's `t0` (after `ct_1`) in a CanonicalPackage.
const VOTER_ID_AT: usize = 1 + 32;
const T0_AT: usize = wardens_protocol::package::HEADER_LEN + 1088;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e11_admission_specific_errors() {
    let c = Cluster::start(
        "e11",
        ClusterConfig::new(
            3,
            HubTimeouts {
                ack_timeout: Duration::from_secs(20),
                ceremony_timeout: Duration::from_secs(30),
                report_timeout: Duration::from_secs(10),
                tally_deadline: Duration::from_secs(120),
                partial_grace: Duration::from_millis(300),
                tick: Duration::from_millis(200),
                auth_timeout: Duration::from_secs(60),
                ready_deadline: Duration::from_secs(60),
                transfer_idle: Duration::from_secs(60),
                transfer_deadline: Duration::from_secs(900),
                quarantine_timeout: Duration::from_secs(120),
                nack_grace: Duration::from_millis(300),
                reconnect_grace: Duration::from_secs(2),
                progress_stall: Duration::from_secs(60),
                offer_backoff: Duration::from_millis(500),
                offer_backoff_max: Duration::from_secs(5),
            },
        ),
    )
    .await;
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    let votes: Vec<Vote> = voters.iter().map(|n| (*n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    c.submit(&e, ballots[..5].to_vec()).await;
    let log_before = c.client().log(&e.id).await.unwrap();
    // A package with no digest (malformed, or of another election) is signed over its raw
    // bytes: the hub refuses its header before it checks the signature. One that parses gets
    // the fake proof of its new bytes, so only the refusal under test applies.
    let resign = |pkg: Vec<u8>, voter: u32| {
        let sk = voter_sk(voter);
        let signed = BallotEnvelope::sign(&e.params, pkg.clone(), &sk, &mut os_rng());
        signed
            .map(|env| with_fake_proof(&e.params, env))
            .unwrap_or_else(|_| {
                let digest = wardens_protocol::package::pkg_digest(&pkg);
                BallotEnvelope {
                    version: wardens_protocol::package::ENVELOPE_VERSION,
                    voter_sig: sk.sign("ballot", &digest, &mut os_rng()).unwrap(),
                    voter_pk: sk.public_key().as_bytes().to_vec(),
                    package: pkg,
                    validity_proof: None,
                    csp_sig: None,
                }
            })
    };
    let fresh = |k: usize| ballots[k].clone();

    let client = c.client();
    // Each envelope's own outcome (SPEC.md "Ingest queue"): the refused ones by position, the
    // others queued.
    let reject = |envelopes: Vec<BallotEnvelope>| {
        let client = client.clone();
        let eid = e.id;
        async move {
            let r = client
                .submit(&SubmitBatch {
                    election_id: eid,
                    envelopes,
                })
                .await
                .expect("answered per envelope");
            let mut refused = Vec::new();
            for (pos, o) in (0u32..).zip(r.outcomes) {
                match o {
                    SubmitOutcome::Refused { error } => refused.push((pos, error)),
                    SubmitOutcome::Queued { .. } => {}
                    o => panic!("{pos}: {o:?}"),
                }
            }
            refused
        }
    };

    // Ineligible voter: voter 99 is not in the census.
    let outsider = build_ballots(&e.keys, &[(99, vec![1])]).await.remove(0);
    assert_eq!(
        reject(vec![outsider]).await,
        vec![(0, AdmissionError::NotInCensus)]
    );

    // Bad voter signature.
    let mut env = fresh(5);
    env.voter_sig[10] ^= 1;
    assert_eq!(
        reject(vec![env]).await,
        vec![(0, AdmissionError::BadVoterSignature)]
    );

    // voter_id does not match the signer: voter 6's package under voter 7's key and signature.
    let env = resign(fresh(6).package, 7);
    assert_eq!(
        reject(vec![env]).await,
        vec![(0, AdmissionError::VoterIdMismatch)]
    );

    // Duplicate package: against the committed log, the same package logged, and within one
    // request, the second copy refused.
    let again = client
        .submit(&SubmitBatch {
            election_id: e.id,
            envelopes: vec![fresh(0)],
        })
        .await
        .unwrap();
    assert!(
        matches!(again.outcomes[..], [SubmitOutcome::AlreadyLogged { .. }]),
        "{again:?}"
    );
    assert_eq!(
        reject(vec![fresh(6), fresh(6)]).await,
        vec![(1, AdmissionError::DuplicatePackage)]
    );

    // Reused (voter_id, nonce) with different bytes: against the log, and within one batch.
    let reuse = |k: usize| {
        let mut pkg = fresh(k).package;
        pkg[T0_AT] ^= 1;
        resign(pkg, u32::try_from(k).unwrap())
    };
    assert_eq!(
        reject(vec![reuse(1)]).await,
        vec![(0, AdmissionError::ReusedNonce)]
    );
    assert_eq!(
        reject(vec![fresh(8), reuse(8)]).await,
        vec![(1, AdmissionError::ReusedNonce)]
    );

    // Malformed: one byte short.
    let mut pkg = fresh(5).package;
    pkg.pop();
    assert_eq!(
        reject(vec![resign(pkg, 5)]).await,
        vec![(0, AdmissionError::Malformed)]
    );

    // A signed `cast_at` before `start`, or further ahead of the hub's clock than CLOCK_SKEW.
    use wardens_protocol::package::CLOCK_SKEW;
    for at in [e.params.start - 1, now_s() + CLOCK_SKEW + 60] {
        let env = build_ballot_cast_at(&e.keys, 5, vec![1], at).await;
        assert_eq!(
            reject(vec![env]).await,
            vec![(0, AdmissionError::CastAtOutOfWindow)],
            "{at}"
        );
    }

    // Wrong election id.
    let mut pkg = fresh(5).package;
    pkg[1] ^= 0xFF;
    assert_eq!(
        reject(vec![resign(pkg, 5)]).await,
        vec![(0, AdmissionError::WrongElection)]
    );

    // A bad envelope is refused alone, at its position; the valid one beside it is queued.
    let mut env = fresh(9);
    env.package[VOTER_ID_AT] ^= 1;
    let errs = reject(vec![fresh(5), resign(env.package, 9)]).await;
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].0, 1);

    // Only the valid envelopes beside refused ones reached the log, after it; the untouched
    // ones commit afterwards, the queued ones found logged.
    let log = c.client().log(&e.id).await.unwrap();
    assert_eq!(
        log.entries[..log_before.entries.len()],
        log_before.entries[..]
    );
    let r = c.submit(&e, ballots[5..].to_vec()).await;
    assert!(
        r.fates
            .iter()
            .all(|f| matches!(f, wardens_sdk::Fate::Logged { .. })),
        "{:?}",
        r.fates
    );
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished);
    assert_eq!(r.result.unwrap().tally, vec![10]);
    c.shutdown().await;
}
