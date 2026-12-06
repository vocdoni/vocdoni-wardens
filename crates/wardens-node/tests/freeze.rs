//! Verified-mode freeze at the warden: its Ready lists its unopenable final packages with
//! complaints, the freeze request is checked (Ready quorum, complaints, union, zero set,
//! selection, min_selected), the ack is signed once and only when every entry outside X and
//! every valid zero package opens, a different freeze halts, and a proven sum or abstain is
//! released only under a quorum certificate, by signers and non-signers.
mod common;

use common::*;
use wardens_crypto::Digest;
use wardens_protocol::complaint::{Ready, ReadyEntry, complaint_digest, complaint_inputs};
use wardens_protocol::complaint_testing::complaint_tag;
use wardens_protocol::freeze::{Freeze, FreezeAck, FreezeCertificate, FreezeRequest};
use wardens_protocol::package::parse_package;
use wardens_protocol::selection::{flag_data_digest, selection_digest};
use wardens_protocol::tally::ExclusionSet;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub};

/// A verified election (node = index 1 of `nu`, theta 2) with one committed batch: voters
/// 0..n vote 1, and the voters in `bad` send a ciphertext that fails at the given index.
async fn closed(name: &str, nu: usize, n: usize, bad: &[(usize, u8)]) -> (Harness, Ready) {
    let members: Vec<usize> = (0..nu).collect();
    let e = verified_election(&members, 2, 2, 1, n + 2, 31);
    let mut h = Harness::new(name, e);
    h.node = open_verified_node(&h.dir, &h.hub, &h.e);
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
        let pkg = parse_package(&h.e.params, bytes).unwrap();
        let (ct, ctx, hi) = complaint_inputs(index, &pkg).unwrap();
        let proof = complaint_tag(index, &ek, ct, &ctx, hi);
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

/// A request over `readys`: `X` their union, the honest selection over it (registered on the
/// fake hub) and the zero set that follows.
fn request(h: &Harness, readys: Vec<Ready>) -> FreezeRequest {
    let set = ExclusionSet::from_digests(
        h.e.eid(),
        h.head,
        readys.iter().flat_map(|r| r.digests().copied()),
    );
    let x = set.as_set();
    let out = h.selection(&x);
    let req = FreezeRequest {
        manifest: h.manifest(),
        zero_set: h
            .zero
            .iter()
            .map(|z| (z.dealer, z.digest()))
            .filter(|(_, d)| !x.contains(d))
            .collect(),
        set,
        readys,
        selection_digest: selection_digest(&out.proof),
        flag_digest: flag_data_digest(&h.e.eid(), h.e.params.nu, &out.flags),
        n_selected: out.n_selected,
    };
    // The hub serves a selection from the start; `push` switches to the one a message names.
    h.hub.with(|s| {
        s.selection.get_or_insert_with(|| out.clone());
        s.selections.insert((req.flag_digest, req.n_selected), out);
    });
    req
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

/// Pushes `msg`; the fake hub then serves the selection a freeze message names.
async fn push(h: &Harness, msg: HubToWarden) -> Option<WardenToHub> {
    let named = match &msg {
        HubToWarden::FreezeRequest { request } => Some((request.flag_digest, request.n_selected)),
        HubToWarden::FreezeCertificate { certificate } => Some((
            certificate.freeze.flag_digest,
            certificate.freeze.n_selected,
        )),
        _ => None,
    };
    if let Some(d) = named {
        h.hub.with(|s| {
            if let Some(out) = s.selections.get(&d).cloned() {
                s.selection = Some(out);
            }
        });
    }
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
        let pkg = parse_package(&h.e.params, bytes).unwrap();
        let proof = h.hub.with(|s| s.complaints[&(1, *d)].clone());
        wardens_protocol::complaint::verify_complaint(
            Some(verifier.as_ref()),
            &h.e.params,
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
async fn a_superseded_package_is_still_listed() {
    // r3 stress: skipping it would publish which packages a later one superseded.
    let e = verified_election(&[0, 1, 2], 2, 2, 1, 4, 32);
    let mut h = Harness::new("ready_superseded", e);
    h.node = open_verified_node(&h.dir, &h.hub, &h.e);
    h.ready().await;
    let bad = h.bad_ballot(0, &[1], 1);
    let d = wardens_protocol::package::pkg_digest(&bad);
    let first = vec![bad, h.ballot(1, &[1])];
    h.commit_by_catch_up(first).await;
    let again = vec![h.ballot(0, &[0])];
    h.commit_by_catch_up(again).await;
    let (own, complaints) = h.tally_start_ready().await;
    assert_eq!(own.digests().copied().collect::<Vec<_>>(), vec![d]);
    assert_eq!(complaints.len(), 1, "{own:?}");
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

    h.node = open_verified_node(&h.dir, &h.hub, &h.e);
    let again = push(&h, freeze_msg(&req)).await;
    assert_eq!(again, Some(WardenToHub::FreezeAck(first)), "same bytes");
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 1);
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
    wrong.flag_digest = [0; 32];
    let (code, detail) = refused(push(&h, freeze_msg(&wrong)).await);
    assert_eq!(code, ErrorCode::BadRequest, "{detail}");
    assert!(detail.contains("selection"), "{detail}");
    let few = request(&h, honest.readys[..2].to_vec());
    let (code, detail) = refused(push(&h, freeze_msg(&few)).await);
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(detail.contains("quorum"), "{detail}");
    // `X` other than the union of the lists: voter 0 kept although warden 2 proved it bad.
    let mut not_union = honest.clone();
    not_union.set = ExclusionSet::from_digests(h.e.eid(), h.head, []);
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
    let mut other = f.clone();
    other.flag_digest = [9; 32];
    let (code, _) = refused(push(&h, cert_msg(certificate(&h, &other, &[1, 2, 3]))).await);
    assert_eq!(code, ErrorCode::ConflictingTallyInput, "another freeze");
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);

    // A quorum of 3 of 4, the node among them.
    let valid = certificate(&h, &f, &[1, 3, 4]);
    let reply = push(&h, cert_msg(valid.clone())).await;
    let Some(WardenToHub::ProvenPartial { partial, proof }) = reply.clone() else {
        panic!("expected a ProvenPartial, got {reply:?}");
    };
    partial
        .verify_proven(&h.e.params, &trusted_all(), &f.digest(), &proof)
        .unwrap();
    assert_eq!(proof[..32], f.digest(), "the proof is bound to the freeze");
    assert_eq!(push(&h, cert_msg(valid)).await, reply, "re-sent unchanged");
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 1);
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
async fn below_min_selected_gets_no_ack() {
    // The only ballot fails at the node, which proves it: nothing counts, min_selected is 1.
    let (h, own) = closed("freeze_min_selected", 3, 1, &[(0, 1)]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    assert_eq!(req.n_selected, 0);
    let (code, detail) = refused(push(&h, freeze_msg(&req)).await);
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(detail.contains("min_selected"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
}

#[tokio::test]
async fn a_tampered_selection_gets_no_ack() {
    let (h, own) = closed("freeze_tampered_selection", 3, 3, &[]).await;
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    // The hub changes one flag and names the changed flags: the digests match, the proof not.
    let mut out = h
        .hub
        .with(|s| s.selections[&(req.flag_digest, req.n_selected)].clone());
    out.flags[0] = (wardens_crypto::Fp::from_canonical(out.flags[0]).unwrap()
        + wardens_crypto::Fp::ONE)
        .value();
    let mut bad = req.clone();
    bad.flag_digest = flag_data_digest(&h.e.eid(), h.e.params.nu, &out.flags);
    h.hub
        .with(|s| s.selections.insert((bad.flag_digest, bad.n_selected), out));
    let (code, detail) = refused(push(&h, freeze_msg(&bad)).await);
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(detail.contains("selection"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
}

#[tokio::test]
async fn a_zero_package_in_its_name_it_did_not_deal_is_refused() {
    let members: Vec<usize> = (0..3).collect();
    let e = verified_election(&members, 2, 2, 1, 3, 33);
    let mut h = Harness::new("zero_not_dealt", e);
    h.node = open_verified_node(&h.dir, &h.hub, &h.e);
    h.ready().await;
    let b = vec![h.ballot(0, &[1])];
    h.commit_by_catch_up(b).await;
    h.close_side().await;
    // Another zero package signed with the node's key (a lost database dealt it again).
    use wardens_protocol::zero::{ZeroPackage, ZeroProver};
    let vks = h.vks.clone().unwrap();
    let (pkg, proof) = wardens_protocol::testing::WitnessZeroProver
        .deal(&h.e.params, 1, &vks.eks)
        .unwrap();
    let other = ZeroPackage::create(&h.e.params, 1, pkg, proof, &h.e.sk(1), &mut rng(3)).unwrap();
    h.hub.with(|s| s.zero_packages[0] = other);
    let m = h.manifest();
    h.hub.with(|s| s.manifest = Some(m.clone()));
    let (code, detail) = refused(push(&h, HubToWarden::TallyStart { manifest: m }).await);
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(detail.contains("zero packages"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM exclusion_report"), 0);
}

/// Accepts every selection proof: the checks before it must stand on their own.
struct AcceptAll;

impl wardens_protocol::selection::SelectionVerifier for AcceptAll {
    fn verify(
        &self,
        _: &wardens_protocol::selection::SelectionStatement<'_>,
        _: &[wardens_crypto::Fp],
        _: u32,
        _: &[u8],
    ) -> Result<(), wardens_protocol::selection::SelectionError> {
        Ok(())
    }
}

#[tokio::test]
async fn overlapping_census_and_dummy_lists_get_no_ack() {
    // RH6 (M2): both lists match their roots, a census member is also a dummy, and the
    // injected selection verifier accepts anything: the warden still refuses.
    let e = verified_election_overlapping(&[0, 1, 2, 3], 3, 34);
    let mut h = Harness::new("freeze_overlap", e);
    h.node = open_verified_node(&h.dir, &h.hub, &h.e).with_revotes(
        Some(std::sync::Arc::new(
            wardens_protocol::testing::WitnessZeroProver,
        )),
        Some(std::sync::Arc::new(
            wardens_protocol::testing::WitnessZeroVerifier,
        )),
        Some(std::sync::Arc::new(AcceptAll)),
    );
    h.ready().await;
    let b = vec![h.ballot(1, &[1]), h.ballot(2, &[1])];
    h.commit_by_catch_up(b).await;
    let (own, complaints) = h.tally_start_ready().await;
    store(&h, &own, &complaints);
    let req = request(&h, vec![own, sim_ready(&h, 2, &[]), sim_ready(&h, 3, &[])]);
    let (code, detail) = refused(push(&h, freeze_msg(&req)).await);
    assert_eq!(code, ErrorCode::BadRequest, "{detail}");
    assert!(
        detail.contains("dummy voter id is in the census"),
        "{detail}"
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
}

#[tokio::test]
async fn fewer_than_theta_valid_zero_packages_get_no_ack() {
    // L10: dealers 2-4 deal packages warden 2 cannot open (its ciphertext spoiled, re-signed);
    // warden 2 proves it and lists them, so one valid zero package is left for theta = 2.
    let (mut h, _) = closed("freeze_few_zero", 4, 2, &[]).await;
    for z in h.zero.iter_mut().filter(|z| z.dealer > 1) {
        let pkg = corrupt_ct(&h.e.params, z.package.clone(), 2);
        let proof = z.proof.clone();
        *z = wardens_protocol::zero::ZeroPackage::create(
            &h.e.params,
            z.dealer,
            pkg,
            proof,
            &h.e.sk(z.dealer),
            &mut rng(u64::from(z.dealer)),
        )
        .unwrap();
    }
    // A fresh node database sees the spoiled copies; its own (dealer 1) stays the one it dealt.
    let zero = h.zero.clone();
    h.hub.with(|s| s.zero_packages = zero.clone());
    h.db()
        .execute("DELETE FROM zero_packages WHERE mine = 0", [])
        .unwrap();
    let own = decode_ready(&h);
    let ek = h.hub.with(|s| {
        s.info.as_ref().unwrap().key_set.clone().unwrap().keys[1]
            .ek
            .clone()
    });
    let mut entries = Vec::new();
    let mut proofs = Vec::new();
    for z in zero.iter().filter(|z| z.dealer > 1) {
        let pkg = parse_package(&h.e.params, &z.package).unwrap();
        let (ct, ctx, hi) = complaint_inputs(2, &pkg).unwrap();
        let proof = complaint_tag(2, &ek, ct, &ctx, hi);
        entries.push(ReadyEntry {
            digest: z.digest(),
            proof_digest: complaint_digest(&proof),
        });
        proofs.push((z.digest(), proof));
    }
    entries.sort_by_key(|e| e.digest);
    let r2 = Ready::create(&h.manifest(), 2, entries, &h.e.sk(2), &mut rng(2)).unwrap();
    h.hub.with(|s| {
        for (d, p) in &proofs {
            s.complaints.insert((2, *d), p.clone());
        }
    });
    let req = request(&h, vec![own, r2, sim_ready(&h, 3, &[])]);
    assert_eq!(req.zero_set.len(), 1);
    let (code, detail) = refused(push(&h, freeze_msg(&req)).await);
    assert_eq!(code, ErrorCode::BadRequest, "{detail}");
    assert!(detail.contains("zero packages"), "{detail}");
    assert_eq!(h.count("SELECT COUNT(*) FROM freeze_ack"), 0);
}

/// This node's stored Ready.
fn decode_ready(h: &Harness) -> Ready {
    let bytes: Vec<u8> = h
        .db()
        .query_row("SELECT message FROM exclusion_report", [], |r| r.get(0))
        .unwrap();
    match wardens_protocol::wire::decode(&bytes).unwrap() {
        WardenToHub::Ready(r) => r,
        other => panic!("{other:?}"),
    }
}
