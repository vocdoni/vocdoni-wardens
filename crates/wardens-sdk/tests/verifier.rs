//! Independent verification of unverified elections, offline.
mod common;
use common::*;
use wardens_crypto::Fp;
use wardens_protocol::batch::CustodyAck;
use wardens_protocol::error::{CeremonyError, CustodyError, ParamsError, TallyError};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{Consistency, ExclusionSet, PartialResult};
use wardens_sdk::{ElectionData, VerifyError, verify_certificate_offline, verify_election_data};

fn data() -> ElectionData {
    election().data.clone()
}

fn verify(d: &ElectionData) -> Result<wardens_sdk::VerifiedOutcome, VerifyError> {
    verify_election_data(d, &election().params.election_id, &election().trusted)
}

#[test]
fn verify_election_data_accepts_valid_election() {
    let e = election();
    let out = verify(&data()).unwrap();
    assert_eq!(out.tally, e.expected_tally);
    assert_eq!(out.consistency, Consistency::Consistent);
    assert_eq!(out.excluded, 1);
    assert_eq!(out.partials, 3);
    assert_eq!(out.state, ElectionState::Finished);
}

#[test]
fn rejects_untrusted_or_tampered_key_set() {
    let mut d = data();
    d.key_set.keys[0].g[0] ^= 1;
    assert!(matches!(
        verify(&d),
        Err(VerifyError::KeySet(CeremonyError::Signature(_)))
    ));
}

#[test]
fn rejects_census_not_matching_root() {
    let mut d = data();
    d.census.pop();
    assert!(matches!(verify(&d), Err(VerifyError::Params(_))));
}

#[test]
fn rejects_tampered_partial() {
    let e = election();
    let mut d = data();
    d.result.partials[0].sums[0] ^= 1;
    assert!(matches!(
        verify(&d),
        Err(VerifyError::Tally(
            TallyError::Signature(_) | TallyError::NonCanonical
        ))
    ));
    let mut d = data();
    d.result.partials[0].randomness[0] ^= 1;
    assert!(matches!(
        verify(&d),
        Err(VerifyError::Tally(TallyError::Signature(_)))
    ));
    // Validly signed by warden 2, but the aggregate does not open its commitment sum.
    let p = &e.data.result.partials[1];
    let sums = shifted_sums(p, 0, Fp::ONE);
    let forged_s = forge_partial(p, &sums, &p.randomness, &e.wardens[1]);
    let sums = shifted_sums(p, 0, Fp::ZERO);
    let forged_r = forge_partial(p, &sums, &shifted_randomness(p, 1), &e.wardens[1]);
    let too_long = forge_partial(p, &sums, &shifted_randomness(p, 10_000), &e.wardens[1]);
    let mut other_set = p.clone();
    other_set.counted_set_digest = [0xCD; 32];
    let other_set = forge_partial(&other_set, &sums, &p.randomness, &e.wardens[1]);
    for forged in [forged_s, forged_r, too_long, other_set] {
        let mut d = data();
        d.result.partials[1] = forged;
        assert!(matches!(
            verify(&d),
            Err(VerifyError::BadAggregate { index: 2, .. })
        ));
    }
    // Every warden shifting field 0 by one constant keeps the partials consistent: each
    // aggregate still fails.
    let mut d = data();
    for (n, p) in d.result.partials.iter_mut().enumerate() {
        *p = forge_partial(
            p,
            &shifted_sums(p, 0, Fp::ONE),
            &p.randomness,
            &e.wardens[n],
        );
    }
    let computed = wardens_protocol::tally::tally_partials(&e.params, &d.result.partials).unwrap();
    assert_eq!(computed.consistency, Consistency::Consistent);
    d.result.result.as_mut().unwrap().tally = computed.tally;
    assert!(matches!(
        verify(&d),
        Err(VerifyError::BadAggregate { index: 1, .. })
    ));
}

#[test]
fn rejects_exclusion_set_not_union_of_frozen_reports() {
    let e = election();
    let mut d = data();
    // A well-formed set (digest recomputes) with one extra digest that no report named.
    let set = d.exclusions.set.as_ref().unwrap();
    let mut x = set.excluded.clone();
    x.push([0xFF; 32]);
    x.sort_unstable();
    let forged = ExclusionSet {
        election_id: set.election_id,
        manifest_head: set.manifest_head,
        exclusion_digest: wardens_protocol::tally::exclusion_digest(
            &set.election_id,
            &set.manifest_head,
            &x,
        ),
        excluded: x,
    };
    assert!(forged.check().is_ok());
    d.exclusions.set = Some(forged);
    assert_eq!(verify(&d), Err(VerifyError::ExclusionNotUnion));
    // A set whose digest does not recompute is rejected too.
    let mut d = data();
    d.exclusions.set.as_mut().unwrap().excluded.clear();
    assert!(matches!(verify(&d), Err(VerifyError::Tally(_))));
    // Dropping a frozen report that named a digest breaks the union.
    let mut d = data();
    d.exclusions.frozen_reports.retain(|r| r.bad.is_empty());
    assert_eq!(verify(&d), Err(VerifyError::ExclusionNotUnion));
    let _ = e;
}

#[test]
fn rejects_missing_exclusion_set_and_duplicate_report() {
    let mut d = data();
    d.exclusions.set = None;
    assert_eq!(verify(&d), Err(VerifyError::MissingExclusionSet));
    let mut d = data();
    let dup = d.exclusions.frozen_reports[0].clone();
    d.exclusions.frozen_reports.push(dup);
    assert_eq!(verify(&d), Err(VerifyError::DuplicateReport(1)));
}

#[test]
fn rejects_partial_over_other_exclusion_digest() {
    let e = election();
    let mut d = data();
    let old = &d.result.partials[0];
    let sum = opening_sum(&e.params, &e.matrix, &e.seeds[0], 1, &counted_packages(e));
    // Properly signed by warden 1 over its true aggregate, but for a different exclusion digest.
    d.result.partials[0] = PartialResult::create(
        old.election_id,
        old.index,
        old.manifest_head,
        [0xAB; 32],
        old.counted_set_digest,
        &sum,
        &e.wardens[0],
        &mut rng(1),
    )
    .unwrap();
    assert_eq!(verify(&d), Err(VerifyError::InputsMismatch(1)));
}

#[test]
fn rejects_result_mismatch() {
    let mut d = data();
    d.result.result.as_mut().unwrap().tally[0] += 1;
    assert_eq!(verify(&d), Err(VerifyError::ResultMismatch));
    let mut d = data();
    d.result.result.as_mut().unwrap().consistency = Consistency::NoCrossCheck;
    assert_eq!(verify(&d), Err(VerifyError::ResultMismatch));
    let mut d = data();
    d.result.result = None;
    assert_eq!(verify(&d), Err(VerifyError::MissingResult));
}

#[test]
fn rejects_broken_head_chain() {
    let mut d = data();
    d.log[1].prev_head[0] ^= 1;
    assert!(matches!(
        verify(&d),
        Err(VerifyError::Custody(CustodyError::HeadChain(1)))
    ));
    // Wrong manifest head.
    let mut d = data();
    d.manifest.manifest_head[0] ^= 1;
    assert!(matches!(verify(&d), Err(VerifyError::HeadMismatch { .. })));
    // Truncated log: the chain is intact but is shorter than the manifest.
    let mut d = data();
    d.log.pop();
    assert!(matches!(verify(&d), Err(VerifyError::HeadMismatch { .. })));
}

#[test]
fn rejects_batch_count_mismatch() {
    let mut d = data();
    d.manifest.batch_count = 5;
    assert!(matches!(
        verify(&d),
        Err(VerifyError::BatchCountMismatch {
            got: 2,
            expected: 5
        })
    ));
}

#[test]
fn accepts_failed_inconsistent_without_result() {
    let e = election();
    // Voter 3's shares lie on no polynomial: every aggregate opens, the cross-check fails.
    let off = build_election(Last::OffPolynomial);
    let d = off.data.clone();
    assert_eq!(
        d.result.state,
        ElectionState::Failed(FailReason::Inconsistent)
    );
    let out = verify_election_data(&d, &off.params.election_id, &off.trusted).unwrap();
    assert!(out.tally.is_empty());
    assert_eq!(out.state, ElectionState::Failed(FailReason::Inconsistent));
    let verify = |d: &ElectionData| verify_election_data(d, &off.params.election_id, &off.trusted);

    // A warden cannot fake the failure: a polynomial-breaking sum fails its aggregate.
    let mut lying = data();
    let p = &lying.result.partials[2];
    lying.result.partials[2] = forge_partial(
        p,
        &shifted_sums(p, 0, Fp::ONE),
        &p.randomness,
        &e.wardens[2],
    );
    lying.result.state = ElectionState::Failed(FailReason::Inconsistent);
    lying.result.result = None;
    assert!(matches!(
        verify_election_data(&lying, &e.params.election_id, &e.trusted),
        Err(VerifyError::BadAggregate { index: 3, .. })
    ));

    // A published result on a failed election is rejected.
    let mut with_result = d.clone();
    with_result.result.result = Some(wardens_protocol::tally::ElectionResult {
        election_id: off.params.election_id,
        tally: off.expected_tally.clone(),
        consistency: Consistency::Consistent,
    });
    assert_eq!(verify(&with_result), Err(VerifyError::UnexpectedResult));

    // The failure claim must be proven: consistent partials cannot be called inconsistent.
    let mut false_claim = data();
    false_claim.result.state = ElectionState::Failed(FailReason::Inconsistent);
    false_claim.result.result = None;
    assert_eq!(
        verify_election_data(&false_claim, &e.params.election_id, &e.trusted),
        Err(VerifyError::FailureNotProven)
    );
}

#[test]
fn rejects_non_terminal_and_timeout_states() {
    let mut d = data();
    d.result.state = ElectionState::Tallying;
    assert!(matches!(verify(&d), Err(VerifyError::NotVerifiable(_))));
}

#[test]
fn certificate_offline_rejects_tampered_forged_duplicate_and_foreign() {
    let e = election();
    let log = &e.data.log;
    let cert = log[0].cert.clone();
    let pkgs = served_packages(e, 0);
    verify_certificate_offline(&e.params, &e.trusted, &cert, &pkgs, log).unwrap();

    // Tampered package bytes: D_b no longer recomputes.
    let mut bad = pkgs.clone();
    bad[0][120] ^= 1;
    assert_eq!(
        verify_certificate_offline(&e.params, &e.trusted, &cert, &bad, log),
        Err(VerifyError::Custody(CustodyError::DigestMismatch))
    );
    // Wrong package count.
    assert_eq!(
        verify_certificate_offline(&e.params, &e.trusted, &cert, &pkgs[..2], log),
        Err(VerifyError::Custody(CustodyError::CountMismatch))
    );

    // Forged ack: signature of warden 2 relabelled as warden 3 fails; so does a flipped byte.
    let mut forged = cert.clone();
    forged.acks[1].sig[5] ^= 1;
    assert!(matches!(
        verify_certificate_offline(&e.params, &e.trusted, &forged, &pkgs, log),
        Err(VerifyError::Custody(CustodyError::Signature(_)))
    ));
    let mut relabelled = cert.clone();
    relabelled.acks[1].index = 3;
    assert!(matches!(
        verify_certificate_offline(&e.params, &e.trusted, &relabelled, &pkgs, log),
        Err(VerifyError::Custody(CustodyError::Signature(_)))
    ));

    // Duplicate acks of one warden count once: 1 distinct position < q = 2.
    let mut dup = cert.clone();
    dup.acks = vec![cert.acks[0].clone(), cert.acks[0].clone()];
    assert!(matches!(
        verify_certificate_offline(&e.params, &e.trusted, &dup, &pkgs, log),
        Err(VerifyError::Custody(CustodyError::InsufficientQuorum {
            got: 1,
            quorum: 2
        }))
    ));

    // Untrusted signer: a trust set without the signers rejects the certificate.
    let others = wardens_protocol::params::TrustedWardens::from_public_keys(
        [3usize, 4].map(|i| warden_sk(i).public_key()),
    )
    .unwrap();
    assert!(verify_certificate_offline(&e.params, &others, &cert, &pkgs, log).is_err());

    // Foreign certificate: a valid certificate whose log does not hold that entry.
    assert!(matches!(
        verify_certificate_offline(&e.params, &e.trusted, &cert, &pkgs, &log[1..]),
        Err(VerifyError::Custody(CustodyError::CertNotInLog(0)))
    ));
    // A certificate of another election (acks bound to a different id).
    let mut foreign = cert.clone();
    foreign.election_id = [7u8; 32];
    assert!(matches!(
        verify_certificate_offline(&e.params, &e.trusted, &foreign, &pkgs, log),
        Err(VerifyError::Custody(
            CustodyError::DigestMismatch | CustodyError::WrongElection
        ))
    ));
    // A genuine ack with a different D_b than the certificate.
    let mut mismatched = cert.clone();
    let other: &CustodyAck = &log[1].cert.acks[0];
    mismatched.acks[0] = other.clone();
    assert!(matches!(
        verify_certificate_offline(&e.params, &e.trusted, &mismatched, &pkgs, log),
        Err(VerifyError::Custody(CustodyError::AckMismatch))
    ));
}

#[test]
fn certificate_offline_validates_params_before_counting_acks() {
    let e = election();
    let log = &e.data.log;
    let cert = log[0].cert.clone();
    let pkgs = served_packages(e, 0);
    let public = public_of(&e.params, &e.batch_packages[0]);

    // Committee [A, A, B]: the ack body carries no index, so warden A's single ack relabelled
    // as index 2 also verifies against committee[1] = A and would count as a second position.
    let mut dup_params = e.params.clone();
    dup_params.committee[1] = dup_params.committee[0];
    let mut dup = cert.clone();
    let a = cert.acks.iter().find(|x| x.index == 1).unwrap().clone();
    let mut a2 = a.clone();
    a2.index = 2;
    dup.acks = vec![a, a2];
    assert!(
        dup.verify_with_packages(&dup_params, &e.trusted, &public)
            .is_ok()
    );
    assert_eq!(
        verify_certificate_offline(&dup_params, &e.trusted, &dup, &pkgs, log),
        Err(VerifyError::Params(ParamsError::DuplicateMember))
    );

    // quorum_q = 0: a certificate with no ack at all would pass the quorum count.
    let mut zero_q = e.params.clone();
    zero_q.quorum_q = 0;
    let mut empty = cert.clone();
    empty.acks.clear();
    assert!(
        empty
            .verify_with_packages(&zero_q, &e.trusted, &public)
            .is_ok()
    );
    assert_eq!(
        verify_certificate_offline(&zero_q, &e.trusted, &empty, &pkgs, log),
        Err(VerifyError::Params(ParamsError::Quorum))
    );
}

#[test]
fn rejects_fewer_than_theta_frozen_reports() {
    // Reports 1 and 2 are empty; report 3 names the excluded package, so removing empty
    // reports keeps the union intact and only the report count changes.
    let mut d = data();
    let empty_at = |d: &ElectionData| {
        d.exclusions
            .frozen_reports
            .iter()
            .position(|r| r.bad.is_empty())
            .unwrap()
    };
    let i = empty_at(&d);
    d.exclusions.frozen_reports.remove(i);
    assert_eq!(d.exclusions.frozen_reports.len(), usize::from(THETA));
    verify(&d).unwrap();

    let i = empty_at(&d);
    d.exclusions.frozen_reports.remove(i);
    assert_eq!(
        verify(&d),
        Err(VerifyError::TooFewReports {
            got: 1,
            theta: THETA
        })
    );

    // No reports at all: also too few (the empty union would match an empty set).
    let mut d = data();
    d.exclusions.frozen_reports.clear();
    assert_eq!(
        verify(&d),
        Err(VerifyError::TooFewReports {
            got: 0,
            theta: THETA
        })
    );
}

#[test]
fn rejects_tally_above_max_value_times_counted_bound() {
    let e = election();
    // A modified client shares 1009 in field 0, on one polynomial: every aggregate opens and the
    // partials are consistent, but the tally moves past max_value * min(census, Σ K).
    let over = build_election(Last::OverMax);
    let d = &over.data;
    let published = d.result.result.as_ref().unwrap();
    assert_eq!(published.consistency, Consistency::Consistent);
    assert_eq!(published.tally[0], e.expected_tally[0] + 1000);
    // |C| = 3 (voter 1 re-votes, voter 2 is excluded), max_value = 10.
    assert_eq!(
        verify_election_data(d, &over.params.election_id, &over.trusted),
        Err(VerifyError::TallyOutOfRange {
            field: 0,
            value: e.expected_tally[0] + 1000,
            bound: u128::from(MAX_VALUE) * 3,
        })
    );
    // The bound is the exact counted set, not the smaller of the census and Σ K (4 here).
    let slight = build_election(Last::SlightlyOver);
    assert_eq!(slight.expected_tally[0], 32);
    assert_eq!(
        verify_election_data(&slight.data, &slight.params.election_id, &slight.trusted),
        Err(VerifyError::TallyOutOfRange {
            field: 0,
            value: 32,
            bound: u128::from(MAX_VALUE) * 3,
        })
    );
}

/// An unverified election is checked ballot by ballot too: every logged package against its
/// batch, with its voter's key and signature, logged once.
#[test]
fn every_logged_ballot_of_an_unverified_election_is_checked() {
    use wardens_protocol::wire::AdmissionError;
    let mut unsigned = data();
    unsigned.batches[0][1].voter_sig.clear();
    assert_eq!(
        verify(&unsigned),
        Err(VerifyError::Ineligible {
            batch_no: 0,
            position: 1,
            error: AdmissionError::BadVoterSignature
        })
    );
    let mut rekeyed = data();
    rekeyed.batches[0][0].voter_pk = rekeyed.batches[0][1].voter_pk.clone();
    assert_eq!(
        verify(&rekeyed),
        Err(VerifyError::Ineligible {
            batch_no: 0,
            position: 0,
            error: AdmissionError::VoterIdMismatch
        })
    );
    let mut short = data();
    short.batches[0].pop();
    assert_eq!(verify(&short), Err(VerifyError::BatchDataMismatch(0)));
    let mut missing = data();
    missing.batches.pop();
    assert!(matches!(
        verify(&missing),
        Err(VerifyError::BatchCountMismatch { .. })
    ));
}

/// A mirror serving the complete, valid data of another election is refused: the caller names
/// the election it asked for.
#[test]
fn offline_data_of_another_election_is_refused() {
    let e = election();
    verify(&data()).unwrap();
    assert_eq!(
        verify_election_data(&data(), &[0x77; 32], &e.trusted),
        Err(VerifyError::WrongElection)
    );
}

/// A warden publishes one partial or one abstain, in an unverified election too.
#[test]
fn one_record_per_index_in_an_unverified_election() {
    use wardens_protocol::tally::Abstain;
    let e = election();
    let p = &e.data.result.partials[0];
    let abstain = |i: u8| {
        Abstain::create(
            e.params.election_id,
            i,
            p.manifest_head,
            p.exclusion_digest,
            &e.wardens[usize::from(i) - 1],
            &mut rng(6),
        )
        .unwrap()
    };
    // Warden 3 abstains instead: still a valid election with θ = 2 partials.
    let mut ok = data();
    ok.result.partials.truncate(2);
    ok.result.abstains.push(abstain(3));
    let published = ok.result.result.as_mut().unwrap();
    published.consistency = Consistency::NoCrossCheck;
    assert_eq!(verify(&ok).unwrap().tally, e.expected_tally);
    // Warden 1 publishes both, or abstains twice.
    let mut both = data();
    both.result.abstains.push(abstain(1));
    assert_eq!(verify(&both), Err(VerifyError::DuplicateRecord(1)));
    let mut twice = ok.clone();
    twice.result.abstains.push(abstain(3));
    assert_eq!(verify(&twice), Err(VerifyError::DuplicateRecord(3)));
}

/// An exclusion set or a frozen report bound to another manifest head is refused. A report's
/// own head has no other check: `ExclusionSet::from_reports` takes the manifest head as given.
#[test]
fn exclusion_set_and_reports_are_bound_to_the_manifest_head() {
    use wardens_protocol::tally::ExclusionReport;
    let e = election();
    let other = [0xAB; 32];
    let mut d = data();
    let set = d.exclusions.set.clone().unwrap();
    d.exclusions.set = Some(ExclusionSet::from_digests(
        e.params.election_id,
        other,
        set.excluded.iter().copied(),
    ));
    assert_eq!(verify(&d), Err(VerifyError::ManifestHeadMismatch));

    // Warden 1 signs its (unchanged) list for another manifest.
    let mut d = data();
    let r = &d.exclusions.frozen_reports[0];
    let moved = ExclusionReport::create(
        e.params.election_id,
        r.index,
        other,
        r.bad.clone(),
        &e.wardens[0],
        &mut rng(7),
    )
    .unwrap();
    moved.verify(&e.params, &e.trusted).unwrap();
    d.exclusions.frozen_reports[0] = moved;
    assert_eq!(verify(&d), Err(VerifyError::ManifestHeadMismatch));
}

/// An abstain is bound to the manifest head and the exclusion digest like a partial.
#[test]
fn abstains_are_bound_to_the_manifest_and_exclusion_set() {
    use wardens_protocol::tally::Abstain;
    let e = election();
    let p = &e.data.result.partials[2];
    for (head, excl) in [
        ([0xAB; 32], p.exclusion_digest),
        (p.manifest_head, [0xCD; 32]),
        (p.manifest_head, p.exclusion_digest),
    ] {
        let mut d = data();
        d.result.partials.truncate(2);
        d.result.result.as_mut().unwrap().consistency = Consistency::NoCrossCheck;
        let a = Abstain::create(
            e.params.election_id,
            3,
            head,
            excl,
            &e.wardens[2],
            &mut rng(8),
        )
        .unwrap();
        d.result.abstains.push(a);
        let bound = (head, excl) == (p.manifest_head, p.exclusion_digest);
        assert_eq!(
            verify(&d).map(|o| o.tally),
            if bound {
                Ok(e.expected_tally.clone())
            } else {
                Err(VerifyError::InputsMismatch(3))
            }
        );
    }
}

/// The verified-election checks refuse an unverified election instead of skipping the freeze.
#[tokio::test]
async fn verified_checks_refuse_an_unverified_election() {
    use wardens_protocol::complaint_testing::{DecapsComplaintVerifier, lookup_in};
    use wardens_sdk::{
        HubClient, ReceiptError, SdkError, TallyEvidence, VerifiedElectionData,
        verify_ballot_counted, verify_verified_election, verify_verified_election_data,
    };
    let e = election();
    let id = e.params.election_id;
    let cv =
        DecapsComplaintVerifier::new(lookup_in(e.seeds.iter().map(|s| *s.as_bytes()).collect()));
    let d = VerifiedElectionData {
        data: data(),
        evidence: TallyEvidence {
            request: None,
            complaints: Default::default(),
            certificate: None,
        },
    };
    assert_eq!(
        verify_verified_election_data(&d, &id, &e.trusted, &cv, None),
        Err(VerifyError::NotVerifiedElection)
    );
    let receipt =
        wardens_protocol::package::full_pkg_digest(&e.params, &e.batch_packages[0][0]).unwrap();
    assert_eq!(
        verify_ballot_counted(&e.trusted, &e.params, &receipt, &d, &cv, None),
        Err(ReceiptError::Verify(VerifyError::NotVerifiedElection))
    );
    let (url, fetches) = serve_election(&e.data, None).await;
    let c = HubClient::new(&url, std::time::Duration::from_secs(30)).unwrap();
    assert!(matches!(
        verify_verified_election(&c, &id, &e.trusted, &cv, None).await,
        Err(SdkError::Verify(VerifyError::NotVerifiedElection))
    ));
    assert_eq!(fetches.load(std::sync::atomic::Ordering::Relaxed), 0);
}
