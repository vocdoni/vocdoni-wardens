//! Verified-mode freeze at the warden: the ack is checked, signed once and re-sent unchanged,
//! a different freeze halts the election, and a sum is released only under a certificate of
//! all nu wardens over the acked freeze.
mod common;

use common::*;
use wardens_crypto::Digest;
use wardens_protocol::freeze::{
    Freeze, FreezeAck, FreezeCertificate, FreezeRequest, counted_set_digest,
};
use wardens_protocol::tally::{ExclusionReport, ExclusionSet, LoggedPackage, select_counted};
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub};

/// A verified election (node = index 1 of 3, theta 2) with one committed batch of three
/// ballots, closed: returns the harness and the node's own report.
async fn closed(name: &str) -> (Harness, ExclusionReport) {
    let e = verified_election(&[0, 1, 2], 2, 2, 1, 3, 31);
    let mut h = Harness::new(name, e);
    h.node = open_verified_node(&h.dir, &h.hub);
    h.ready().await;
    let packages = (0..3).map(|v| h.ballot(v, &[1])).collect();
    h.commit(packages).await;
    let report = h.tally_start().await;
    (h, report)
}

/// The node's report, warden 2's and (if `with3`) warden 3's, each naming `bad`; `X` and the
/// counted set follow the verified-mode rule.
fn request(h: &Harness, own: &ExclusionReport, bad: &[Digest], with3: bool) -> FreezeRequest {
    let mut reports = vec![own.clone(), h.e.report(2, h.head, bad.to_vec())];
    if with3 {
        reports.push(h.e.report(3, h.head, bad.to_vec()));
    }
    let min = h.e.params.exclusion_min_reports();
    let set = ExclusionSet::from_reports_min(h.e.eid(), h.head, &reports, min);
    let log: Vec<LoggedPackage> = h.logged().into_iter().map(|(p, _)| p).collect();
    let counted = select_counted(&log, &set.as_set());
    FreezeRequest {
        manifest: h.manifest(),
        set,
        reports,
        counted_set_digest: counted_set_digest(&h.e.eid(), &counted),
    }
}

/// Acks of `indices` over `f`; index 1 is signed with the node's own key.
fn certificate(h: &Harness, f: &Freeze, indices: &[u8]) -> FreezeCertificate {
    let acks = indices
        .iter()
        .map(|&i| FreezeAck::create(f.clone(), i, &h.e.sk(i), &mut rng(u64::from(i))).unwrap())
        .collect();
    FreezeCertificate {
        freeze: f.clone(),
        acks,
    }
}

async fn push(h: &Harness, msg: HubToWarden) -> Option<WardenToHub> {
    h.node.handle_push(msg).await
}

fn refused(reply: Option<WardenToHub>) -> ErrorCode {
    match reply {
        Some(WardenToHub::Error { code, .. }) => code,
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test]
async fn freeze_ack_is_signed_once_and_resent_after_a_restart() {
    let (mut h, own) = closed("freeze_ack_restart").await;
    let req = request(&h, &own, &[], true);
    let Some(WardenToHub::FreezeAck(first)) = push(
        &h,
        HubToWarden::FreezeRequest {
            request: req.clone(),
        },
    )
    .await
    else {
        panic!("expected a FreezeAck");
    };
    assert_eq!((first.freeze.clone(), first.index), (req.freeze(), 1));
    first.verify(&h.e.params, &trusted_all()).unwrap();

    h.node = open_verified_node(&h.dir, &h.hub);
    let again = push(&h, HubToWarden::FreezeRequest { request: req }).await;
    assert_eq!(again, Some(WardenToHub::FreezeAck(first)), "same bytes");
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 1);
}

#[tokio::test]
async fn a_freeze_request_that_fails_its_check_binds_nothing() {
    let (h, own) = closed("freeze_refused").await;
    let mut wrong = request(&h, &own, &[], true);
    wrong.counted_set_digest = [0; 32];
    let code = refused(push(&h, HubToWarden::FreezeRequest { request: wrong }).await);
    assert_eq!(code, ErrorCode::BadRequest);
    let mut few = request(&h, &own, &[], true);
    few.reports.truncate(1);
    let code = refused(push(&h, HubToWarden::FreezeRequest { request: few }).await);
    assert_eq!(code, ErrorCode::BadRequest);
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
    assert_eq!(h.count("SELECT halted FROM elections"), 0);
    // The honest request is still acked.
    let req = request(&h, &own, &[], true);
    let reply = push(&h, HubToWarden::FreezeRequest { request: req }).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
}

#[tokio::test]
async fn a_different_freeze_halts_the_warden() {
    let (h, own) = closed("freeze_conflict").await;
    let b0 = h.logged()[0].0.digest;
    // Wardens 2 and 3 name package 0: excluded. Without report 3 it stays counted.
    let a = request(&h, &own, &[b0], true);
    let b = request(&h, &own, &[b0], false);
    assert_eq!(a.set.excluded, vec![b0]);
    assert!(b.set.excluded.is_empty());
    let reply = push(&h, HubToWarden::FreezeRequest { request: a.clone() }).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
    let code = refused(push(&h, HubToWarden::FreezeRequest { request: b }).await);
    assert_eq!(code, ErrorCode::ConflictingTallyInput);
    assert_eq!(h.count("SELECT halted FROM elections"), 1);
    // Halted: the first freeze and even its certificate get nothing more.
    let code = refused(push(&h, HubToWarden::FreezeRequest { request: a.clone() }).await);
    assert_eq!(code, ErrorCode::ConflictingTallyInput);
    let cert = certificate(&h, &a.freeze(), &[1, 2, 3]);
    let code = refused(push(&h, HubToWarden::FreezeCertificate { certificate: cert }).await);
    assert_eq!(code, ErrorCode::ConflictingTallyInput);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
}

#[tokio::test]
async fn a_sum_needs_a_full_certificate_over_the_acked_freeze() {
    let (h, own) = closed("freeze_certificate").await;
    let req = request(&h, &own, &[], true);
    let f = req.freeze();
    let cert_msg = |c: FreezeCertificate| HubToWarden::FreezeCertificate { certificate: c };
    // Before the warden's own ack: refused, even with every signature valid.
    let code = refused(push(&h, cert_msg(certificate(&h, &f, &[1, 2, 3]))).await);
    assert_eq!(code, ErrorCode::InvalidState);

    let reply = push(&h, HubToWarden::FreezeRequest { request: req }).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
    let code = refused(push(&h, cert_msg(certificate(&h, &f, &[1, 2]))).await);
    assert_eq!(code, ErrorCode::BadRequest, "nu - 1 acks");
    let code = refused(push(&h, cert_msg(certificate(&h, &f, &[1, 2, 2]))).await);
    assert_eq!(code, ErrorCode::BadRequest, "a repeated index");
    let mut other = f.clone();
    other.counted_set_digest = [9; 32];
    let code = refused(push(&h, cert_msg(certificate(&h, &other, &[1, 2, 3]))).await);
    assert_eq!(code, ErrorCode::ConflictingTallyInput, "another freeze");
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);

    let valid = certificate(&h, &f, &[1, 2, 3]);
    let reply = push(&h, cert_msg(valid.clone())).await;
    let Some(WardenToHub::ProvenPartial { partial, proof }) = reply.clone() else {
        panic!("expected a ProvenPartial, got {reply:?}");
    };
    partial
        .verify_proven(&h.e.params, &trusted_all(), &f.counted_set_digest, &proof)
        .unwrap();
    let sums = partial.field_sums(&h.e.params).unwrap();
    assert_eq!(proof, test_tally_proof(&f.counted_set_digest, &sums));
    assert_eq!(push(&h, cert_msg(valid)).await, reply, "re-sent unchanged");
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 1);
}
