//! A warden checks every ballot's eligibility itself, in both modes: census membership, voter id
//! and voter signature at custody and at catch-up, and the census at the key ceremony.
mod common;

use common::*;
use wardens_crypto::UserSigningKey;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::wire::{ErrorCode, WardenToHub};

fn refusal(r: Option<WardenToHub>) -> (ErrorCode, String) {
    match r {
        Some(WardenToHub::Error { code, detail }) => (code, detail),
        other => panic!("expected an Error reply, got {other:?}"),
    }
}

/// A ballot of voter `v` as the hub would forward it.
fn signed(h: &mut Harness, v: usize, vote: u64) -> BallotEnvelope {
    let p = h.ballot(v, &[vote]);
    h.e.envelope(&p)
}

/// One envelope that fails each eligibility check alone, named by the refusal it must get.
fn ineligible(h: &mut Harness) -> Vec<(&'static str, BallotEnvelope)> {
    let honest = signed(h, 1, 1);
    let mut out = Vec::new();

    let outsider = UserSigningKey::generate(&mut rng(77));
    let vid = wardens_protocol::params::voter_id(outsider.public_key().as_bytes());
    let (vks, matrix) = (h.vks.as_ref().unwrap(), &h.e.matrix);
    let pkg = wardens_protocol::package::build_package(
        vks,
        matrix,
        &vid,
        1,
        vks.params.start,
        &[1],
        &mut h.rng,
    )
    .unwrap();
    let mut env =
        h.e.to_public(BallotEnvelope::sign(&h.e.params, pkg, &outsider, &mut rng(78)).unwrap());
    env.validity_proof = honest.validity_proof.clone();
    out.push(("NotInCensus", env));

    let mut env = honest.clone();
    env.voter_pk = signed(h, 0, 1).voter_pk;
    out.push(("VoterIdMismatch", env));

    let mut env = honest.clone();
    env.voter_sig = signed(h, 1, 0).voter_sig;
    out.push(("BadVoterSignature", env));

    let mut env = honest.clone();
    env.voter_pk.truncate(100);
    out.push(("BadVoterSignature", env));

    let mut env = honest;
    env.voter_sig.clear();
    out.push(("BadVoterSignature", env));
    out
}

async fn each_ineligible_offer_is_refused(mut h: Harness) {
    h.ready().await;
    let good = signed(&mut h, 0, 1);
    for (why, bad) in ineligible(&mut h) {
        let offer = h.offer_envelopes(0, h.head, vec![good.clone(), bad]);
        let (code, detail) = refusal(h.node.handle_push(offer).await);
        assert_eq!(code, ErrorCode::BatchRejected, "{why}: {detail}");
        assert!(
            detail.contains(&format!("package 1: {why}")),
            "{why}: {detail}"
        );
        assert_eq!(h.count("SELECT COUNT(*) FROM batches"), 0, "{why}");
        assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 0, "{why}");
    }
    // The same batch with every envelope eligible is acked.
    let offer = h.offer_envelopes(0, h.head, vec![good]);
    let r = h.node.handle_push(offer).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
}

#[tokio::test]
async fn an_unverified_warden_refuses_each_ineligible_ballot() {
    let h = Harness::new("elig_unverified", election(&[0, 1, 2], 2, 2, 1, 3, 81));
    each_ineligible_offer_is_refused(h).await;
}

#[tokio::test]
async fn a_verified_warden_refuses_each_ineligible_ballot() {
    let mut h = Harness::new(
        "elig_verified",
        verified_election(&[0, 1, 2], 2, 2, 1, 3, 82),
    );
    h.node = open_verified_node(&h.dir, &h.hub, &h.e);
    each_ineligible_offer_is_refused(h).await;
}

#[tokio::test]
async fn catch_up_refuses_a_served_batch_with_a_bad_signature() {
    let mut h = Harness::new("elig_catch_up", election(&[0, 1, 2], 2, 2, 1, 3, 83));
    h.ready().await;
    // Batch 0 was certified by wardens 2 and 3 while this one was away.
    let batch0 = vec![h.ballot(0, &[1]), h.ballot(1, &[1])];
    h.hub_commit(batch0.clone(), vec![], &[2, 3]);
    let honest = h.e.envelopes(&batch0);
    let mut forged = honest.clone();
    forged[1].voter_sig = signed(&mut h, 1, 0).voter_sig;
    h.hub.with(|s| s.batches[0] = forged);
    let batch1 = vec![h.ballot(2, &[0])];
    let offer = h.offer(1, h.head, &batch1);
    let (code, detail) = refusal(h.node.handle_push(offer.clone()).await);
    assert!(detail.contains("BadVoterSignature"), "{code:?}: {detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM batches"), 0);
    // Served with its signature, the same batch is caught up and the offer acked.
    h.hub.with(|s| s.batches[0] = honest);
    let r = h.node.handle_push(offer).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
}

#[tokio::test]
async fn the_key_ceremony_needs_the_census_of_the_signed_params() {
    let mut h = Harness::new("elig_ceremony", election(&[0, 1, 2], 2, 2, 1, 3, 84));
    let eid = h.e.eid();
    let mut wrong = h.e.census.clone();
    wrong[0].voter_id[0] ^= 1;
    wrong.sort_unstable();
    let mut heavier = h.e.census.clone();
    heavier[1].weight = 2;
    for (served, want) in [
        (wrong, ErrorCode::CensusMismatch),
        (heavier, ErrorCode::CensusMismatch),
        (h.e.census[1..].to_vec(), ErrorCode::CensusMismatch),
    ] {
        h.hub.with(|s| s.censuses.insert(eid, served));
        let (code, detail) = refusal(h.node.handle_push(h.e.ceremony_request()).await);
        assert_eq!(code, want, "{detail}");
        assert_eq!(h.count("SELECT COUNT(*) FROM elections"), 0);
        assert!(read_node_seed(&h.dir, &eid).is_none(), "no key, no seed");
    }
    // Without a census nothing is answered either.
    h.hub.with(|s| s.censuses.remove(&eid));
    let r = h.node.handle_push(h.e.ceremony_request()).await;
    assert!(matches!(r, Some(WardenToHub::Error { .. })), "{r:?}");
    // The real census: the key, with the census stored for every later check.
    let census = h.e.census.clone();
    h.hub.with(|s| s.censuses.insert(eid, census));
    h.ready().await;
    assert_eq!(h.count("SELECT COUNT(*) FROM census"), 3);
    // A later hub serving another census changes nothing: the stored one is used.
    h.hub.with(|s| s.censuses.remove(&eid));
    let b = vec![h.ballot(0, &[1])];
    let r = h.node.handle_push(h.offer(0, h.head, &b)).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
}

/// A warden without a stored census (an election from before censuses were stored) acks
/// nothing.
#[tokio::test]
async fn an_election_without_a_stored_census_is_refused() {
    let mut h = Harness::new("elig_no_census", election(&[0, 1, 2], 2, 2, 1, 3, 85));
    h.ready().await;
    h.db().execute("DELETE FROM census", []).unwrap();
    let b = vec![h.ballot(0, &[1])];
    let (code, _) = refusal(h.node.handle_push(h.offer(0, h.head, &b)).await);
    assert_eq!(code, ErrorCode::InvalidState);
    assert_eq!(h.count("SELECT COUNT(*) FROM batches"), 0);
}

/// Accepts a proof iff it is the weight it is checked for, as LE bytes.
struct WeightProof;

impl wardens_protocol::validator::BallotValidator for WeightProof {
    fn check(
        &self,
        _: &wardens_protocol::params::ElectionParams,
        _: &wardens_protocol::package::Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        (proof == Some(&weight.to_le_bytes()[..]))
            .then_some(())
            .ok_or(wardens_protocol::validator::ValidityError::Invalid(
                "weight".into(),
            ))
    }
}

/// The weight a warden checks a proof with is the one it stored at the ceremony.
#[tokio::test]
async fn a_warden_checks_each_proof_with_the_stored_census_weight() {
    let e = weighted_election(&[0, 1, 2], 3, 86, &[(1, 3)]);
    let mut h = Harness::new("elig_weight", e);
    h.node = open_node(&h.dir, &h.hub, trusted_all())
        .with_validator(Some(std::sync::Arc::new(WeightProof)))
        .with_complaints(
            Some(std::sync::Arc::new(
                wardens_protocol::complaint_testing::TagComplaintProver,
            )),
            Some(complaint_verifier(&h.dir, &h.e)),
        );
    h.ready().await;
    let proven = |env: &BallotEnvelope, w: u64| BallotEnvelope {
        version: wardens_protocol::package::ENVELOPE_VERSION,
        validity_proof: Some(w.to_le_bytes().to_vec()),
        ..env.clone()
    };
    let light = signed(&mut h, 0, 1);
    let p = h.weighted_ballot(1, &[1], 3);
    let heavy = h.e.envelope(&p);
    let offer = h.offer_envelopes(0, h.head, vec![proven(&light, 1), proven(&heavy, 1)]);
    let (code, detail) = refusal(h.node.handle_push(offer).await);
    assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
    assert!(detail.contains("package 1"), "{detail}");
    // A package binding weight 1 for the voter of weight 3 is refused before its proof.
    let unweighted = signed(&mut h, 1, 1);
    let offer = h.offer_envelopes(0, h.head, vec![proven(&light, 1), proven(&unweighted, 1)]);
    let (code, detail) = refusal(h.node.handle_push(offer).await);
    assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
    assert!(detail.contains("WeightMismatch"), "{detail}");
    let offer = h.offer_envelopes(0, h.head, vec![proven(&light, 1), proven(&heavy, 3)]);
    let r = h.node.handle_push(offer).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
}

/// SPEC.md "Ballot order": a warden refuses at custody a package dated more than CLOCK_SKEW
/// ahead of its clock, though inside `[start, end + CLOCK_SKEW]`, and one before `start`.
#[tokio::test]
async fn a_warden_refuses_a_cast_at_ahead_of_its_clock() {
    use wardens_protocol::package::CLOCK_SKEW;
    let mut h = Harness::new("elig_cast_at", election(&[0, 1, 2], 2, 2, 1, 3, 84));
    h.ready().await;
    let good = signed(&mut h, 0, 1);
    let at = |h: &mut Harness, cast_at: u64| {
        let vid = h.e.voter_id(1);
        let (vks, matrix) = (h.vks.as_ref().unwrap(), &h.e.matrix);
        let pkg = wardens_protocol::package::build_package(
            vks,
            matrix,
            &vid,
            1,
            cast_at,
            &[1],
            &mut h.rng,
        )
        .unwrap();
        h.e.envelope(&pkg)
    };
    let start = h.e.params.start;
    let ahead = now() + CLOCK_SKEW + 120;
    assert!(ahead < h.e.params.end);
    for cast_at in [ahead, start - 1] {
        let bad = at(&mut h, cast_at);
        let offer = h.offer_envelopes(0, h.head, vec![good.clone(), bad]);
        let (code, detail) = refusal(h.node.handle_push(offer).await);
        assert_eq!(code, ErrorCode::BatchRejected, "{detail}");
        assert!(
            detail.contains("package 1: CastAtOutOfWindow"),
            "{cast_at}: {detail}"
        );
        assert_eq!(h.count("SELECT COUNT(*) FROM acks"), 0);
    }
    let in_time = at(&mut h, now() + CLOCK_SKEW - 60);
    let offer = h.offer_envelopes(0, h.head, vec![good, in_time]);
    let r = h.node.handle_push(offer).await;
    assert!(matches!(r, Some(WardenToHub::CustodyAck(_))), "{r:?}");
}
