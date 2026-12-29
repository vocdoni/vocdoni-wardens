//! Verified-mode freeze at the warden: its Ready lists its unopenable final packages with
//! complaints, the freeze request is checked (Ready quorum, complaints, union, counted set),
//! the ack is signed once and only when every counted package opens, a different freeze halts,
//! and a sum or abstain is released only under a quorum certificate, by signers and non-signers.
mod common;

use common::*;
use wardens_crypto::Digest;
use wardens_protocol::complaint::{
    ComplaintProver, Ready, ReadyEntry, complaint_digest, complaint_inputs, encode_complaint,
};
use wardens_protocol::complaint_testing::TagComplaintProver;
use wardens_protocol::freeze::{
    Freeze, FreezeAck, FreezeCertificate, FreezeRequest, counted_set_digest,
};
use wardens_protocol::package::parse_full_package;
use wardens_protocol::tally::{CommitmentSums, ExclusionSet, LoggedPackage, counted_set};
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub};

/// A verified election (node = index 1 of `nu`, theta 2) with one committed batch: voters
/// 0..n vote 1, and the voters in `bad` send a ciphertext that fails at the given index.
async fn closed(name: &str, nu: usize, n: usize, bad: &[(usize, u8)]) -> (Harness, Ready) {
    let members: Vec<usize> = (0..nu).collect();
    let e = election(&members, 2, 2, 1, n + 2, 31);
    let mut h = Harness::new(name, e);
    h.node = open_node(&h.dir, &h.hub, &h.e);
    h.ready().await;
    let packages = (0..n)
        .map(|v| match bad.iter().find(|(b, _)| *b == v) {
            Some((_, i)) => h.bad_ballot(v, &[1], *i),
            None => h.ballot(v, &[1]),
        })
        .collect();
    // Bad packages would be NACKed at custody: commit by catch-up, the residual path.
    h.commit_by_catch_up(packages).await;
    let (ready, complaints) = h.tally_start_ready().await;
    store(&h, &ready, &complaints);
    (h, ready)
}

/// Puts a Ready's complaints on the fake hub, where the node fetches them.
fn store(h: &Harness, ready: &Ready, complaints: &[Vec<u8>]) {
    h.hub.with(|s| {
        for (d, p) in ready.digests().zip(complaints) {
            s.complaints.insert((ready.index, *d), p.clone());
        }
    });
}

fn digest(h: &Harness, pos: usize) -> Digest {
    h.logged()[pos].0.digest
}

/// Simulated warden `index`'s Ready listing the packages at `positions` (true or not), with
/// test complaints stored on the fake hub.
fn sim_ready(h: &Harness, index: u8, positions: &[usize]) -> Ready {
    let ek = h.hub.with(|s| {
        let ks = s.info.as_ref().unwrap().key_set.clone().unwrap();
        ks.keys[usize::from(index - 1)].ek.clone()
    });
    let logged = h.logged();
    let mut entries = Vec::new();
    let mut proofs = Vec::new();
    for &pos in positions {
        let (lp, bytes) = &logged[pos];
        let pkg = parse_full_package(&h.e.params, bytes).unwrap();
        let (_, ctx, _) = complaint_inputs(index, &pkg).unwrap();
        let ct = pkg.ct(index).unwrap();
        let (claim, tag) = TagComplaintProver
            .prove(&h.e.params, index, h.e.seed(index), &ek, ct, &ctx)
            .unwrap();
        let proof = encode_complaint(&claim, ct, &tag);
        entries.push(ReadyEntry {
            digest: lp.digest,
            proof_digest: complaint_digest(&proof),
        });
        proofs.push(proof);
    }
    entries.sort_by_key(|e| e.digest);
    let ready = Ready::create(
        &h.manifest(),
        index,
        entries,
        &h.e.sk(index),
        &mut rng(u64::from(index)),
    )
    .unwrap();
    // Proofs in list order.
    let proofs: Vec<Vec<u8>> = ready
        .digests()
        .map(|d| {
            let pos = logged.iter().position(|(lp, _)| lp.digest == *d).unwrap();
            proofs[positions.iter().position(|p| *p == pos).unwrap()].clone()
        })
        .collect();
    store(h, &ready, &proofs);
    ready
}

/// A request over `readys`: `X` their union and the counted set that follows.
fn request(h: &Harness, readys: Vec<Ready>) -> FreezeRequest {
    let set = ExclusionSet::from_digests(
        h.e.eid(),
        h.head,
        readys.iter().flat_map(|r| r.digests().copied()),
    );
    let logged = h.logged();
    let log: Vec<LoggedPackage> = logged.iter().map(|(p, _)| *p).collect();
    let counted = counted_set(&h.e.params, &log, &set.as_set()).unwrap();
    let mut sums = CommitmentSums::new(&h.e.params);
    for c in &counted {
        let (_, bytes) = logged.iter().find(|(p, _)| p == c).unwrap();
        sums.add(&parse_full_package(&h.e.params, bytes).unwrap())
            .unwrap();
    }
    let proofs = counted.iter().map(|c| {
        let (_, bytes) = logged.iter().find(|(p, _)| p == c).unwrap();
        (c.digest, h.body_hash_of(bytes))
    });
    FreezeRequest {
        manifest: h.manifest(),
        set,
        readys,
        counted_set_digest: counted_set_digest(&h.e.eid(), &counted),
        sums_digest: sums.digest(&h.e.eid()),
        proofs_root: wardens_protocol::proofs::ProofsTree::new(proofs).root(),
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

fn freeze_msg(r: &FreezeRequest) -> HubToWarden {
    HubToWarden::FreezeRequest { request: r.clone() }
}

fn cert_msg(c: FreezeCertificate) -> HubToWarden {
    HubToWarden::FreezeCertificate { certificate: c }
}

fn refused(reply: Option<WardenToHub>) -> (ErrorCode, String) {
    match reply {
        Some(WardenToHub::Error { code, detail }) => (code, detail),
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test]
async fn the_ready_lists_unopenable_final_packages_with_valid_complaints() {
    // The packages of voters 1 and 2 fail at the node; voter 3's fails at warden 2 only.
    let (h, own) = closed("ready_lists", 3, 4, &[(1, 1), (2, 1), (3, 2)]).await;
    assert_eq!(own.index, 1);
    let mut want = vec![digest(&h, 1), digest(&h, 2)];
    want.sort();
    assert_eq!(own.digests().copied().collect::<Vec<_>>(), want);
    let verifier = complaint_verifier(&h.dir, &h.e);
    let ek = h.node_key.as_ref().unwrap().ek.clone();
    for d in own.digests() {
        let bytes = &h
            .logged()
            .into_iter()
            .find(|(p, _)| p.digest == *d)
            .unwrap()
            .1;
        let pkg = parse_full_package(&h.e.params, bytes).unwrap();
        let proof = h.hub.with(|s| s.complaints[&(1, *d)].clone());
        wardens_protocol::complaint::verify_complaint(
            Some(verifier.as_ref()),
            &h.e.params,
            &h.e.matrix,
            1,
            &ek,
            &pkg,
            &proof,
        )
        .unwrap();
    }
    own.verify(
        &h.e.params,
        &trusted_all(),
        &h.manifest(),
        &own.digests().copied().collect(),
    )
    .unwrap();
    assert_eq!(h.count("SELECT COUNT(*) FROM exclusion_report"), 1);
}

#[tokio::test]
async fn a_superseded_package_is_never_listed() {
    let e = election(&[0, 1, 2], 2, 2, 1, 4, 32);
    let mut h = Harness::new("ready_superseded", e);
    h.node = open_node(&h.dir, &h.hub, &h.e);
    h.ready().await;
    let first = vec![h.bad_ballot(0, &[1], 1), h.ballot(1, &[1])];
    h.commit_by_catch_up(first).await;
    let again = vec![h.ballot(0, &[0])];
    h.commit_by_catch_up(again).await;
    let (own, complaints) = h.tally_start_ready().await;
    assert!(
        own.unopenable.is_empty() && complaints.is_empty(),
        "{own:?}"
    );
}

#[tokio::test]
async fn freeze_ack_is_signed_once_and_resent_after_a_restart() {
    let (mut h, own) = closed("freeze_ack_restart", 3, 3, &[]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    let Some(WardenToHub::FreezeAck(first)) = push(&h, freeze_msg(&req)).await else {
        panic!("expected a FreezeAck");
    };
    assert_eq!((first.freeze.clone(), first.index), (req.freeze(), 1));
    first.verify(&h.e.params, &trusted_all()).unwrap();

    h.node = open_node(&h.dir, &h.hub, &h.e);
    let again = push(&h, freeze_msg(&req)).await;
    assert_eq!(again, Some(WardenToHub::FreezeAck(first)), "same bytes");
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 1);
}

/// A request for the freeze this warden acked already is answered with the stored ack, without
/// reading the log again: it still comes once the package bytes are gone.
#[tokio::test]
async fn a_repeated_freeze_request_gets_the_stored_ack_without_a_recount() {
    let (h, own) = closed("freeze_ack_repeat", 3, 64, &[]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    let t = std::time::Instant::now();
    let first = push(&h, freeze_msg(&req)).await;
    let full = t.elapsed();
    assert!(
        matches!(first, Some(WardenToHub::FreezeAck(_))),
        "{first:?}"
    );
    h.db().execute("DELETE FROM package_blobs", []).unwrap();
    h.db()
        .execute_batch("UPDATE packages SET body_id = NULL; DELETE FROM package_bodies;")
        .unwrap();
    let t = std::time::Instant::now();
    let again = push(&h, freeze_msg(&req)).await;
    let stored = t.elapsed();
    assert_eq!(again, first, "same bytes, with no package to read");
    eprintln!("freeze request to ack, 64 packages: {full:?} checked, {stored:?} stored");
}

#[tokio::test]
async fn a_freeze_request_that_fails_its_check_binds_nothing() {
    // Voter 0's package fails at warden 2, which lists it.
    let (h, own) = closed("freeze_refused", 3, 3, &[(0, 2)]).await;
    let honest = request(
        &h,
        vec![own.clone(), sim_ready(&h, 2, &[0]), sim_ready(&h, 3, &[])],
    );
    assert_eq!(honest.set.excluded, vec![digest(&h, 0)]);

    let mut wrong = honest.clone();
    wrong.counted_set_digest = [0; 32];
    let (code, detail) = refused(push(&h, freeze_msg(&wrong)).await);
    assert_eq!(code, ErrorCode::BadRequest, "{detail}");
    // Commitment sums other than the counted set's: no ack vouches for them.
    let mut wrong_sums = honest.clone();
    wrong_sums.sums_digest[0] ^= 1;
    let (code, detail) = refused(push(&h, freeze_msg(&wrong_sums)).await);
    assert_eq!(code, ErrorCode::BadRequest, "{detail}");
    assert!(detail.contains("commitment sums"), "{detail}");
    let few = request(&h, honest.readys[..2].to_vec());
    let (code, detail) = refused(push(&h, freeze_msg(&few)).await);
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(detail.contains("quorum"), "{detail}");
    // `X` other than the union of the lists: voter 0 kept although warden 2 proved it bad.
    let mut not_union = honest.clone();
    not_union.set = ExclusionSet::from_digests(h.e.eid(), h.head, []);
    let log: Vec<LoggedPackage> = h.logged().into_iter().map(|(p, _)| p).collect();
    not_union.counted_set_digest = counted_set_digest(
        &h.e.eid(),
        &counted_set(&h.e.params, &log, &Default::default()).unwrap(),
    );
    let (code, detail) = refused(push(&h, freeze_msg(&not_union)).await);
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(detail.contains("exclusion set"), "{detail}");
    // Warden 3 lies about voter 1's package, which opens: its complaint fails.
    let lying = request(
        &h,
        vec![own, sim_ready(&h, 2, &[0]), sim_ready(&h, 3, &[1])],
    );
    let (code, detail) = refused(push(&h, freeze_msg(&lying)).await);
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(detail.contains("opens"), "{detail}");

    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_exclusion"), 0);
    assert_eq!(h.count("SELECT halted FROM elections"), 0);
    // The honest request is still acked.
    let reply = push(&h, freeze_msg(&honest)).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
}

/// H1: a complaint read the hub answers `Busy` is retried once; one still not read refuses
/// the freeze as `Busy`, never as "no valid complaint", and binds nothing.
#[tokio::test]
async fn a_busy_complaint_read_is_retried_and_never_counts_as_invalid() {
    // Voter 0's package fails at warden 2, which lists it: the node reads that complaint.
    let (h, own) = closed("freeze_busy", 3, 3, &[(0, 2)]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[0]), sim_ready(&h, 3, &[])]);
    h.hub.with(|s| s.complaint_busy = 2);
    let (code, detail) = refused(push(&h, freeze_msg(&req)).await);
    assert_eq!(code, ErrorCode::Busy, "{detail}");
    assert!(detail.contains("not read"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
    h.hub.with(|s| s.complaint_busy = 1);
    let reply = push(&h, freeze_msg(&req)).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
    assert_eq!(h.hub.with(|s| s.complaint_busy), 0, "retried");
}

#[tokio::test]
async fn a_different_freeze_halts_the_warden() {
    // Voter 0's package fails at warden 2, which signs two Ready messages: with and without it.
    let (h, own) = closed("freeze_conflict", 3, 3, &[(0, 2)]).await;
    let a = request(
        &h,
        vec![own.clone(), sim_ready(&h, 2, &[0]), sim_ready(&h, 3, &[])],
    );
    let b = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    assert_ne!(a.freeze(), b.freeze());
    let reply = push(&h, freeze_msg(&a)).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
    let (code, _) = refused(push(&h, freeze_msg(&b)).await);
    assert_eq!(code, ErrorCode::ConflictingTallyInput);
    assert_eq!(h.count("SELECT halted FROM elections"), 1);
    // Halted: the first freeze and even its certificate get nothing more.
    let (code, _) = refused(push(&h, freeze_msg(&a)).await);
    assert_eq!(code, ErrorCode::ConflictingTallyInput);
    let (code, _) = refused(push(&h, cert_msg(certificate(&h, &a.freeze(), &[1, 2, 3]))).await);
    assert_eq!(code, ErrorCode::ConflictingTallyInput);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
}

#[tokio::test]
async fn a_sum_needs_a_quorum_certificate_over_the_acked_freeze() {
    let (h, own) = closed("freeze_certificate", 4, 3, &[]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    let f = req.freeze();
    // Before any ack and with no request on the hub: refused, even with valid signatures.
    let (code, _) = refused(push(&h, cert_msg(certificate(&h, &f, &[2, 3, 4]))).await);
    assert_eq!(code, ErrorCode::InvalidState);

    let reply = push(&h, freeze_msg(&req)).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
    let (code, _) = refused(push(&h, cert_msg(certificate(&h, &f, &[1, 2]))).await);
    assert_eq!(code, ErrorCode::BadRequest, "below the quorum of 3");
    let (code, _) = refused(push(&h, cert_msg(certificate(&h, &f, &[1, 2, 2]))).await);
    assert_eq!(code, ErrorCode::BadRequest, "a repeated index");
    assert_eq!(
        h.count("SELECT halted FROM elections"),
        0,
        "invalid ones halt nothing"
    );

    // A quorum of 3 of 4, the node among them.
    let valid = certificate(&h, &f, &[1, 3, 4]);
    let reply = push(&h, cert_msg(valid.clone())).await;
    let Some(WardenToHub::PartialResult(partial)) = reply.clone() else {
        panic!("expected a PartialResult, got {reply:?}");
    };
    partial.verify(&h.e.params, &trusted_all()).unwrap();
    assert_eq!(partial.counted_set_digest, f.counted_set_digest);
    let counted: Vec<Vec<u8>> = h.logged().into_iter().map(|(_, b)| b).collect();
    partial
        .check_aggregate(
            &h.e.params,
            &h.e.matrix,
            &f.counted_set_digest,
            &h.e.commitment_sums(&counted),
        )
        .unwrap();
    assert_eq!(push(&h, cert_msg(valid)).await, reply, "re-sent unchanged");
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 1);
}

/// SPEC.md "Verified tally": a valid quorum certificate over a freeze other than the acked one
/// halts the warden for good; a retry, even after a restart, gets the halted answer.
#[tokio::test]
async fn a_certificate_over_another_freeze_halts_durably() {
    let (mut h, own) = closed("freeze_certificate_conflict", 4, 3, &[]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    let f = req.freeze();
    let reply = push(&h, freeze_msg(&req)).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
    let mut other = f.clone();
    other.counted_set_digest = [9; 32];
    let (code, _) = refused(push(&h, cert_msg(certificate(&h, &other, &[1, 2, 3]))).await);
    assert_eq!(code, ErrorCode::ConflictingTallyInput, "another freeze");
    assert_eq!(h.count("SELECT halted FROM elections"), 1, "halt persisted");

    let valid = certificate(&h, &f, &[1, 3, 4]);
    let (code, _) = refused(push(&h, cert_msg(valid.clone())).await);
    assert_eq!(code, ErrorCode::ConflictingTallyInput, "retry");
    h.node = open_node(&h.dir, &h.hub, &h.e);
    let (code, _) = refused(push(&h, cert_msg(valid)).await);
    assert_eq!(code, ErrorCode::ConflictingTallyInput, "after a restart");
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
}

#[tokio::test]
async fn a_non_signer_checks_the_request_and_publishes_under_the_certificate() {
    // nu = 4, quorum 3. Voter 1's package fails at the node only, voter 2's at warden 2 only,
    // and the freeze carries the Ready messages of wardens 2-4, not the node's: voter 1 counts
    // and the node cannot sum.
    let (h, _own) = closed("freeze_non_signer", 4, 3, &[(1, 1), (2, 2)]).await;
    let (r3, r4) = (sim_ready(&h, 3, &[]), sim_ready(&h, 4, &[]));
    let req = request(&h, vec![sim_ready(&h, 2, &[2]), r3.clone(), r4.clone()]);
    assert_eq!(req.set.excluded, vec![digest(&h, 2)]);
    let (code, detail) = refused(push(&h, freeze_msg(&req)).await);
    assert_eq!(code, ErrorCode::InvalidState, "{detail}");
    assert!(detail.contains("does not open"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_exclusion"), 0);

    let cert = certificate(&h, &req.freeze(), &[2, 3, 4]);
    // The hub serves a valid request other than the certified one (warden 2 equivocated and
    // left voter 2 out): refused, and nothing is bound.
    let other = request(&h, vec![sim_ready(&h, 2, &[]), r3, r4]);
    h.hub.with(|s| s.freeze_request = Some(other));
    let (code, _) = refused(push(&h, cert_msg(cert.clone())).await);
    assert_eq!(code, ErrorCode::BadRequest);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_exclusion"), 0);

    h.hub.with(|s| s.freeze_request = Some(req.clone()));
    match push(&h, cert_msg(cert.clone())).await {
        Some(WardenToHub::Abstain(a)) => {
            assert_eq!(a.exclusion_digest, req.set.exclusion_digest);
            a.verify(&h.e.params, &trusted_all()).unwrap();
        }
        other => panic!("expected an Abstain, got {other:?}"),
    }
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_exclusion"), 1);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 1);
}

#[tokio::test]
async fn an_empty_counted_set_publishes_nothing() {
    // The only ballot fails at the node, which proves it: nothing is counted.
    let (h, own) = closed("freeze_empty", 3, 1, &[(0, 1)]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    assert_eq!(req.counted_set_digest, counted_set_digest(&h.e.eid(), &[]));
    let reply = push(&h, freeze_msg(&req)).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
    let reply = push(&h, cert_msg(certificate(&h, &req.freeze(), &[1, 2, 3]))).await;
    assert_eq!(reply, None);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
}

/// SPEC.md "Custody": an ack promises a sum under the certificate, so a warden whose seed file
/// is gone (not destroyed by D8) acks no new freeze, even with every status `ok`.
#[tokio::test]
async fn a_missing_seed_gets_no_new_freeze_ack() {
    let (h, own) = closed("freeze_missing_seed", 4, 3, &[]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    let seed = h.dir.join("secrets").join(format!(
        "{}.seed",
        wardens_protocol::wire::hex32(&h.e.eid())
    ));
    let bytes = std::fs::read(&seed).unwrap();
    std::fs::remove_file(&seed).unwrap();
    let (code, detail) = refused(push(&h, freeze_msg(&req)).await);
    assert_eq!(code, ErrorCode::InvalidState, "{detail}");
    assert!(detail.contains("missing"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
    // With the seed back, the same request is acked.
    std::fs::write(&seed, bytes).unwrap();
    let reply = push(&h, freeze_msg(&req)).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
}

/// SPEC.md "Custody": a warden that lacks its own ciphertext of a counted package acks no
/// freeze, even with every status `ok`; with the row back, the same request is acked.
#[tokio::test]
async fn a_missing_own_ciphertext_gets_no_freeze_ack() {
    let (h, own) = closed("freeze_missing_own_ct", 4, 3, &[]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    let ct: Vec<u8> = h
        .db()
        .query_row("SELECT ct FROM own_cts WHERE position = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    h.db()
        .execute("DELETE FROM own_cts WHERE position = 1", [])
        .unwrap();
    let (code, detail) = refused(push(&h, freeze_msg(&req)).await);
    assert_eq!(code, ErrorCode::InvalidState, "{detail}");
    assert!(detail.contains("own ciphertexts"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
    h.db()
        .execute(
            "INSERT INTO own_cts (election_id, batch_no, position, ct) VALUES (?1, 0, 1, ?2)",
            rusqlite::params![h.e.eid().as_slice(), ct],
        )
        .unwrap();
    let reply = push(&h, freeze_msg(&req)).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
}

/// The own ciphertext at position 1 replaced by `edit` of it, its package's status still `ok`;
/// returns the original.
fn corrupt_own_ct(h: &Harness, edit: CtEdit) -> Vec<u8> {
    let ct: Vec<u8> = h
        .db()
        .query_row("SELECT ct FROM own_cts WHERE position = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    let mut bad = ct.clone();
    edit(&mut bad);
    // A storage fault: the schema's length check does not hold it back.
    let db = h.db();
    db.pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    db.execute("UPDATE own_cts SET ct = ?1 WHERE position = 1", [bad])
        .unwrap();
    assert_eq!(
        h.count("SELECT COUNT(*) FROM packages WHERE status = 'ok'"),
        3
    );
    ct
}

/// An edit of a stored own ciphertext.
type CtEdit = fn(&mut Vec<u8>);

fn ct_edits() -> [(&'static str, CtEdit); 2] {
    [
        ("flipped", |ct| ct[7] ^= 1),
        ("truncated", |ct| ct.truncate(1087)),
    ]
}

/// SPEC.md "Custody": a stored own ciphertext of a counted package that no longer binds,
/// flipped or truncated under an `ok` status, gets no new freeze ack: the row is dropped for a
/// repair; with it back, the same request is acked.
#[tokio::test]
async fn an_own_ciphertext_that_no_longer_binds_gets_no_freeze_ack() {
    for (what, edit) in ct_edits() {
        let (h, own) = closed(&format!("freeze_unbound_own_ct_{what}"), 4, 3, &[]).await;
        let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
        let ct = corrupt_own_ct(&h, edit);
        let (code, detail) = refused(push(&h, freeze_msg(&req)).await);
        assert_eq!(code, ErrorCode::InvalidState, "{what}: {detail}");
        assert!(detail.contains("no longer binds"), "{what}: {detail}");
        assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0, "{what}");
        assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0, "{what}");
        assert_eq!(
            h.count("SELECT COUNT(*) FROM own_cts WHERE position = 1"),
            0,
            "{what}: dropped for a repair"
        );
        h.db()
            .execute(
                "INSERT INTO own_cts (election_id, batch_no, position, ct) VALUES (?1, 0, 1, ?2)",
                rusqlite::params![h.e.eid().as_slice(), ct],
            )
            .unwrap();
        let reply = push(&h, freeze_msg(&req)).await;
        assert!(
            matches!(reply, Some(WardenToHub::FreezeAck(_))),
            "{what}: {reply:?}"
        );
    }
}

/// Kill test of the one above: with the binding check off, the same corrupted rows get the
/// freeze ack, so the refusal there is the binding check's.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn without_the_check_an_unbound_own_ciphertext_gets_a_freeze_ack() {
    for (what, edit) in ct_edits() {
        let (mut h, own) = closed(&format!("freeze_unbound_kill_{what}"), 4, 3, &[]).await;
        let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
        corrupt_own_ct(&h, edit);
        let hooks = wardens_node::hooks::NodeHooks {
            skip_ct_check: true,
            ..Default::default()
        };
        h.node = open_node(&h.dir, &h.hub, &h.e).with_hooks(hooks);
        let reply = push(&h, freeze_msg(&req)).await;
        assert!(
            matches!(reply, Some(WardenToHub::FreezeAck(_))),
            "{what}: {reply:?}"
        );
    }
}

/// The hub's freeze summary names the Ready messages to fetch: indices that cannot be a quorum
/// of distinct committee positions are refused before a single fetch.
#[tokio::test]
async fn a_freeze_summary_with_impossible_indices_fetches_nothing() {
    use wardens_protocol::state::ElectionState;
    use wardens_protocol::wire::FreezeSummary;
    let (h, own) = closed("freeze_summary_indices", 4, 3, &[]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    h.hub.with(|s| {
        s.freeze_request = Some(req.clone());
        s.info.as_mut().unwrap().state = ElectionState::Tallying;
    });
    for bad in [
        vec![1u8; 3000],
        vec![1, 2],
        vec![1, 2, 2],
        vec![1, 2, 5],
        vec![0, 1, 2],
        vec![1, 2, 3, 4, 4],
    ] {
        h.hub.with(|s| {
            s.summary = Some(FreezeSummary {
                ready_indices: bad.clone(),
                ..FreezeSummary::of(&req)
            });
            s.ready_calls = 0;
        });
        let out = h.node.reconcile_all().await;
        assert!(
            out.iter().all(|m| !matches!(m, WardenToHub::FreezeAck(_))),
            "{bad:?}"
        );
        assert_eq!(h.hub.with(|s| s.ready_calls), 0, "{bad:?}: nothing fetched");
    }
    h.hub.with(|s| s.summary = None);
    let out = h.node.reconcile_all().await;
    assert!(
        out.iter().any(|m| matches!(m, WardenToHub::FreezeAck(_))),
        "{out:?}"
    );
    assert_eq!(h.hub.with(|s| s.ready_calls), 3);
}

/// The hub's list of complaints it still lacks is only a hint: each is uploaded once, and only
/// if this warden's stored Ready lists it.
#[tokio::test]
async fn missing_uploads_are_the_ready_listings_the_hub_lacks_once_each() {
    use wardens_protocol::wire::ReadyStatus;
    let (h, own) = closed("freeze_missing_uploads", 3, 3, &[(1, 1), (2, 1)]).await;
    let listed: Vec<Digest> = own.digests().copied().collect();
    assert_eq!(listed.len(), 2);
    h.hub.with(|s| {
        s.ready_status = Some(ReadyStatus {
            stored: true,
            complete: false,
            missing: vec![listed[1], listed[1], [9; 32], listed[1], listed[0]],
        })
    });
    let todo = h.node.missing_uploads(&h.e.eid()).await.unwrap();
    assert_eq!(todo, vec![listed[1], listed[0]]);
}

/// A complaint upload is signed once: a retry re-sends the same signature, which verifies over
/// the stored proof.
#[tokio::test]
async fn a_retried_complaint_upload_reuses_its_signature() {
    use wardens_protocol::complaint::verify_upload;
    let (h, own) = closed("freeze_upload_sig", 3, 3, &[(1, 1)]).await;
    let d = *own.digests().next().unwrap();
    let upload = |m: Option<WardenToHub>| match m {
        Some(WardenToHub::Complaint {
            index, proof, sig, ..
        }) => (index, proof, sig),
        other => panic!("expected a Complaint, got {other:?}"),
    };
    let (index, proof, first) = upload(h.node.complaint_message(&h.e.eid(), d).await.unwrap());
    let (_, _, again) = upload(h.node.complaint_message(&h.e.eid(), d).await.unwrap());
    assert_eq!(first, again, "signed again on a retry");
    verify_upload(&h.e.params, &trusted_all(), index, &d, &proof, &again).unwrap();
}

/// AC5, warden half: the freeze binds the bodies this warden checked. A `proofs_root` that does
/// not recompute from the stored body addresses of the counted set gets no ack and binds
/// nothing; the honest one is acked.
#[tokio::test]
async fn a_freeze_with_a_wrong_proofs_root_is_refused() {
    let (h, own) = closed("freeze_proofs_root", 3, 3, &[]).await;
    let honest = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    let mut wrong = honest.clone();
    wrong.proofs_root[0] ^= 1;
    let (code, detail) = refused(push(&h, freeze_msg(&wrong)).await);
    assert_eq!(code, ErrorCode::BadRequest, "{detail}");
    assert!(detail.contains("proofs root"), "{detail}");
    // A root over another body of one counted package: the same refusal.
    let mut other = honest.clone();
    let logged = h.logged();
    let pairs = logged.iter().enumerate().map(|(i, (p, bytes))| {
        let mut b = h.body_hash_of(bytes);
        b[0] ^= u8::from(i == 0);
        (p.digest, b)
    });
    other.proofs_root = wardens_protocol::proofs::ProofsTree::new(pairs).root();
    let (code, _) = refused(push(&h, freeze_msg(&other)).await);
    assert_eq!(code, ErrorCode::BadRequest);
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_exclusion"), 0);
    let reply = push(&h, freeze_msg(&honest)).await;
    assert!(
        matches!(reply, Some(WardenToHub::FreezeAck(_))),
        "{reply:?}"
    );
}

/// The ack signs `proofs_root` under `freeze-ack-proofs`: its signature verifies under that tag
/// over the 197-byte body, and not under `freeze-ack-sums` over the protocol 12 body.
#[tokio::test]
async fn the_freeze_ack_is_signed_under_freeze_ack_proofs() {
    use wardens_protocol::freeze::{freeze_ack_body, freeze_ack_tag};
    use wardens_protocol::tags::sig as st;
    let (h, own) = closed("freeze_ack_proofs", 3, 3, &[]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    let Some(WardenToHub::FreezeAck(ack)) = push(&h, freeze_msg(&req)).await else {
        panic!("expected a FreezeAck");
    };
    assert_eq!(ack.freeze.proofs_root, Some(req.proofs_root));
    assert_eq!(freeze_ack_tag(&ack.freeze), st::FREEZE_ACK_PROOFS);
    let pk = warden_sk(0).public_key();
    let body = freeze_ack_body(&ack.freeze, ack.index);
    assert_eq!(body.len(), 197);
    pk.verify(st::FREEZE_ACK_PROOFS, &body, &ack.sig).unwrap();
    let legacy = Freeze {
        proofs_root: None,
        ..ack.freeze.clone()
    };
    let old = freeze_ack_body(&legacy, ack.index);
    assert!(pk.verify(st::FREEZE_ACK_SUMS, &old, &ack.sig).is_err());
    assert!(pk.verify(st::FREEZE_ACK_SUMS, &body, &ack.sig).is_err());
    ack.verify(&h.e.params, &trusted_all()).unwrap();
}
