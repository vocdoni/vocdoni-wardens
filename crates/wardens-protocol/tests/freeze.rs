//! Verified-mode freeze: the warden's freeze-request check, the unanimous certificate and the
//! proven partial signature.
mod common;

use common::*;
use wardens_crypto::{Digest, Fp};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{FreezeAck, FreezeCertificate, FreezeRequest, counted_set_digest};
use wardens_protocol::params::{ElectionParams, FLAG_VERIFIED};
use wardens_protocol::tally::{ExclusionReport, ExclusionSet, FinalManifest, LoggedPackage};

const HEAD: Digest = [7; 32];

fn pkg(batch_no: u32, position: u32, voter: u8, digest: u8) -> LoggedPackage {
    LoggedPackage {
        batch_no,
        position,
        voter_id: [voter; 32],
        digest: [digest; 32],
    }
}

/// Voter 1 votes twice (digests 1 then 4); voter 2 once (2); voter 3 once (3).
fn log() -> Vec<LoggedPackage> {
    vec![
        pkg(0, 0, 1, 1),
        pkg(0, 1, 2, 2),
        pkg(0, 2, 3, 3),
        pkg(1, 0, 1, 4),
    ]
}

fn verified(f: &Fixture) -> ElectionParams {
    let mut p = f.params.clone();
    p.flags |= FLAG_VERIFIED;
    p
}

fn report(f: &mut Fixture, params: &ElectionParams, index: u8, bad: &[u8]) -> ExclusionReport {
    let bad = bad.iter().map(|b| [*b; 32]).collect();
    let sk = &f.wardens[usize::from(index - 1)];
    ExclusionReport::create(params.election_id, index, HEAD, bad, sk, &mut f.rng).unwrap()
}

/// nu = 3, theta = 2: `X` needs 2 reports. Wardens 1 and 2 report voter 1's last package (4).
fn honest(f: &mut Fixture, params: &ElectionParams) -> FreezeRequest {
    let reports = vec![
        report(f, params, 1, &[4]),
        report(f, params, 2, &[4]),
        report(f, params, 3, &[]),
    ];
    let set = ExclusionSet::from_reports_min(params.election_id, HEAD, &reports, 2);
    let counted = [pkg(0, 1, 2, 2), pkg(0, 2, 3, 3)];
    FreezeRequest {
        manifest: FinalManifest {
            election_id: params.election_id,
            batch_count: 2,
            manifest_head: HEAD,
        },
        set,
        reports,
        counted_set_digest: counted_set_digest(&params.election_id, &counted),
    }
}

#[test]
fn honest_freeze_request_passes_and_names_the_counted_set() {
    let mut f = fixture(3, 2, 3, 1, 1, 1);
    let params = verified(&f);
    let req = honest(&mut f, &params);
    assert_eq!(req.set.excluded, vec![[4; 32]]);
    let freeze = req.check(&params, &f.trusted, &log()).unwrap();
    assert_eq!(freeze, req.freeze());
}

#[test]
fn a_resurrected_package_changes_the_counted_set_digest() {
    let mut f = fixture(3, 2, 3, 1, 1, 2);
    let params = verified(&f);
    let mut req = honest(&mut f, &params);
    // Voter 1's last package is excluded; counting the earlier one (1) instead is refused.
    let resurrected = [pkg(0, 0, 1, 1), pkg(0, 1, 2, 2), pkg(0, 2, 3, 3)];
    req.counted_set_digest = counted_set_digest(&params.election_id, &resurrected);
    assert_eq!(
        req.check(&params, &f.trusted, &log()),
        Err(TallyError::CountedSetMismatch)
    );
}

#[test]
fn freeze_request_refuses_a_set_off_the_threshold_rule() {
    let mut f = fixture(3, 2, 3, 1, 1, 3);
    let params = verified(&f);
    let mut req = honest(&mut f, &params);
    // The union of the reports (one report suffices) is not the verified-mode rule.
    let r3 = report(&mut f, &params, 3, &[2]);
    req.reports[2] = r3;
    req.set = ExclusionSet::from_reports(params.election_id, HEAD, &req.reports);
    let counted = [pkg(0, 2, 3, 3)];
    req.counted_set_digest = counted_set_digest(&params.election_id, &counted);
    assert_eq!(
        req.check(&params, &f.trusted, &log()),
        Err(TallyError::ExclusionMismatch)
    );
}

#[test]
fn freeze_request_needs_theta_distinct_valid_reports() {
    let mut f = fixture(3, 2, 3, 1, 1, 4);
    let params = verified(&f);
    let req = honest(&mut f, &params);

    let mut few = req.clone();
    few.reports.truncate(1);
    assert!(matches!(
        few.check(&params, &f.trusted, &log()),
        Err(TallyError::TooFewReports { got: 1, theta: 2 })
    ));

    let mut dup = req.clone();
    dup.reports[1] = dup.reports[0].clone();
    assert_eq!(
        dup.check(&params, &f.trusted, &log()),
        Err(TallyError::DuplicateIndex(1))
    );

    let mut forged = req.clone();
    forged.reports[2].index = 1;
    forged.reports.swap(0, 2);
    forged.reports.truncate(2);
    assert!(matches!(
        forged.check(&params, &f.trusted, &log()),
        Err(TallyError::Signature(_))
    ));

    let mut other_head = req;
    other_head.counted_set_digest = [0; 32];
    other_head.manifest.manifest_head = [8; 32];
    assert_eq!(
        other_head.check(&params, &f.trusted, &log()),
        Err(TallyError::MismatchedInputs)
    );
}

#[test]
fn certificate_needs_every_warden_over_one_freeze() {
    let mut f = fixture(3, 2, 3, 1, 1, 5);
    let params = verified(&f);
    let freeze = honest(&mut f, &params).freeze();
    let acks: Vec<FreezeAck> = (1..=3u8)
        .map(|i| {
            FreezeAck::create(
                freeze.clone(),
                i,
                &f.wardens[usize::from(i - 1)],
                &mut f.rng,
            )
            .unwrap()
        })
        .collect();
    let cert = FreezeCertificate {
        freeze: freeze.clone(),
        acks: acks.clone(),
    };
    cert.verify(&params, &f.trusted).unwrap();

    let mut short = cert.clone();
    short.acks.pop();
    assert_eq!(
        short.verify(&params, &f.trusted),
        Err(TallyError::IncompleteCertificate { got: 2, nu: 3 })
    );

    let mut dup = cert.clone();
    dup.acks[2] = dup.acks[1].clone();
    assert_eq!(
        dup.verify(&params, &f.trusted),
        Err(TallyError::DuplicateIndex(2))
    );

    // An ack moved to another index does not verify for that index.
    let mut forged = cert.clone();
    forged.acks[0] = FreezeAck {
        index: 1,
        ..acks[1].clone()
    };
    assert!(matches!(
        forged.verify(&params, &f.trusted),
        Err(TallyError::Signature(_))
    ));

    // A warden's ack over another freeze cannot complete this certificate.
    let mut other = freeze.clone();
    other.exclusion_digest = [9; 32];
    let mut split = cert;
    split.acks[0] = FreezeAck::create(other, 1, &f.wardens[0], &mut f.rng).unwrap();
    assert_eq!(
        split.verify(&params, &f.trusted),
        Err(TallyError::FreezeMismatch)
    );
}

#[test]
fn counted_set_digest_binds_order_and_content() {
    let eid = [3u8; 32];
    let a = [pkg(0, 0, 1, 1), pkg(0, 1, 2, 2)];
    let b = [pkg(0, 1, 2, 2), pkg(0, 0, 1, 1)];
    assert_ne!(counted_set_digest(&eid, &a), counted_set_digest(&eid, &b));
    assert_ne!(
        counted_set_digest(&eid, &a),
        counted_set_digest(&eid, &a[..1])
    );
    assert_ne!(
        counted_set_digest(&eid, &a),
        counted_set_digest(&[4; 32], &a)
    );
    // Its own tag: the same bytes under another tag give another digest.
    let bytes = [eid.as_slice(), &0u32.to_le_bytes()].concat();
    assert_eq!(
        counted_set_digest(&eid, &[]),
        wardens_crypto::h("counted-set", &[&bytes])
    );
    assert_ne!(
        counted_set_digest(&eid, &[]),
        wardens_crypto::h("exclusion", &[&bytes])
    );
}

#[test]
fn proven_partial_binds_counted_set_and_proof() {
    use wardens_protocol::tally::PartialResult;
    let mut f = fixture(3, 2, 3, 1, 1, 6);
    let params = verified(&f);
    let sums = [Fp::from(5u8)];
    let p = PartialResult::create_proven(
        params.election_id,
        2,
        HEAD,
        [1; 32],
        [2; 32],
        b"proof",
        &sums,
        &f.wardens[1],
        &mut f.rng,
    )
    .unwrap();
    p.verify_proven(&params, &f.trusted, &[2; 32], b"proof")
        .unwrap();
    assert!(
        p.verify_proven(&params, &f.trusted, &[2; 32], b"other")
            .is_err()
    );
    assert!(
        p.verify_proven(&params, &f.trusted, &[3; 32], b"proof")
            .is_err()
    );
    // Separate tags: neither kind of partial passes for the other.
    assert!(p.verify(&params, &f.trusted).is_err());
    let plain = PartialResult::create(
        params.election_id,
        2,
        HEAD,
        [1; 32],
        &sums,
        &f.wardens[1],
        &mut f.rng,
    )
    .unwrap();
    assert!(
        plain
            .verify_proven(&params, &f.trusted, &[2; 32], b"proof")
            .is_err()
    );
}
