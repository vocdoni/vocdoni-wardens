//! D5.5 key-set verification and D6 custody: D_b, head chain, acks, certificates.
//! AC-U8 (distinct positions), unit level of AC-E10 and AC-E18.
mod common;
use common::*;
use wardens_protocol::batch::*;
use wardens_protocol::ceremony::*;
use wardens_protocol::error::{CeremonyError, CustodyError, ParamsError};
use wardens_protocol::package::build_package;
use wardens_protocol::params::{TrustedWardens, voter_id};

struct Batch {
    packages: Vec<Vec<u8>>,
    cert: CustodyCertificate,
    entry: LogEntryInfo,
}

fn make_batch(f: &mut Fixture, batch_no: u32, prev_head: [u8; 32], signers: &[u8]) -> Batch {
    let packages: Vec<Vec<u8>> = f
        .voters
        .iter()
        .take(3)
        .map(|v| {
            let vid = voter_id(v.public_key().as_bytes());
            build_package(
                &f.verified,
                &f.matrix,
                &vid,
                1,
                f.verified.params.start,
                &[1],
                &mut f.rng,
            )
            .unwrap()
        })
        .collect();
    let d_b = batch_digest(&f.params.election_id, &package_digests(&packages));
    let k = packages.len() as u32;
    let acks = signers
        .iter()
        .map(|&i| {
            CustodyAck::create(
                f.params.election_id,
                batch_no,
                prev_head,
                d_b,
                k,
                i,
                &f.wardens[usize::from(i) - 1],
                &mut f.rng,
            )
            .unwrap()
        })
        .collect();
    let cert = CustodyCertificate {
        election_id: f.params.election_id,
        batch_no,
        prev_head,
        d_b,
        k,
        acks,
    };
    let entry = LogEntryInfo {
        batch_no,
        prev_head,
        d_b,
        k,
        cert: cert.clone(),
        log_head: log_head_next(&prev_head, batch_no, &d_b),
    };
    Batch {
        packages,
        cert,
        entry,
    }
}

#[test]
fn key_set_verifies_and_genesis_matches() {
    let f = fixture(3, 2, 2, 1, 1, 20);
    let v = f.key_set.verify(&f.trusted, None).unwrap();
    assert_eq!(
        v.key_set_digest,
        key_set_digest(&f.params.digest(), &f.key_set.keys)
    );
    assert_eq!(
        v.genesis,
        log_head_genesis(&f.params.election_id, &v.params_digest, &v.key_set_digest)
    );
}

#[test]
fn key_set_rejects_bad_signature_untrusted_duplicate_and_digest_mismatch() {
    let f = fixture(3, 2, 2, 1, 1, 21);
    let mut bad_sig = f.key_set.clone();
    bad_sig.keys[1].sig[10] ^= 1;
    assert!(matches!(
        bad_sig.verify(&f.trusted, None),
        Err(CeremonyError::Signature(_))
    ));
    let partial =
        TrustedWardens::from_public_keys((1..8).map(|i| warden_sk(i).public_key())).unwrap();
    assert_eq!(
        f.key_set.verify(&partial, None).unwrap_err(),
        CeremonyError::Params(ParamsError::UntrustedWarden)
    );
    let mut dup = f.key_set.clone();
    dup.params.committee[2] = dup.params.committee[0];
    assert_eq!(
        dup.verify(&f.trusted, None).unwrap_err(),
        CeremonyError::Params(ParamsError::DuplicateMember)
    );
    // params changed after the ceremony: params_digest no longer matches the signed keys.
    let mut changed = f.key_set.clone();
    changed.params.max_value += 1;
    assert!(matches!(
        changed.verify(&f.trusted, None),
        Err(CeremonyError::Signature(_))
    ));
    let mut swapped = f.key_set.clone();
    swapped.keys.swap(0, 1);
    assert!(matches!(
        swapped.verify(&f.trusted, None),
        Err(CeremonyError::BadIndex(_))
    ));
    let mut bad_ek = f.key_set.clone();
    bad_ek.keys[0].ek = vec![0xFF; wardens_crypto::EK_LEN];
    assert!(matches!(
        bad_ek.verify(&f.trusted, None),
        Err(CeremonyError::EncapsKey(_))
    ));
}

#[test]
fn certificate_verifies_with_quorum_and_packages() {
    let mut f = fixture(3, 2, 2, 1, 3, 22);
    let genesis = f.verified.genesis;
    let b = make_batch(&mut f, 0, genesis, &[1, 3]);
    b.cert.verify(&f.params, &f.trusted).unwrap();
    b.cert
        .verify_with_packages(&f.params, &f.trusted, &b.packages)
        .unwrap();
    assert_eq!(
        verify_log(
            &f.params,
            &f.trusted,
            &genesis,
            std::slice::from_ref(&b.entry)
        )
        .unwrap(),
        b.entry.log_head
    );
    verify_cert_in_log(&b.cert, std::slice::from_ref(&b.entry)).unwrap();
}

#[test]
fn certificate_counts_distinct_positions_only() {
    let mut f = fixture(3, 2, 2, 1, 3, 23);
    let genesis = f.verified.genesis;
    let b = make_batch(&mut f, 0, genesis, &[2, 2]);
    assert_eq!(
        b.cert.verify(&f.params, &f.trusted),
        Err(CustodyError::InsufficientQuorum { got: 1, quorum: 2 })
    );
}

/// F1: more acks than members are refused before any signature is checked (a list of valid
/// copies included), and a repeated position's signature is not checked, as it cannot count.
#[test]
fn certificate_checks_only_the_acks_that_can_count() {
    let mut f = fixture(3, 2, 2, 1, 3, 25);
    let genesis = f.verified.genesis;
    let b = make_batch(&mut f, 0, genesis, &[1, 2, 3]);
    let mut padded = b.cert.clone();
    padded.acks.push(b.cert.acks[0].clone());
    assert_eq!(
        padded.verify(&f.params, &f.trusted),
        Err(CustodyError::TooManyAcks { got: 4, nu: 3 })
    );
    let b = make_batch(&mut f, 0, genesis, &[1, 2]);
    let mut repeated = b.cert.clone();
    let mut copy = b.cert.acks[1].clone();
    copy.sig[100] ^= 1;
    repeated.acks.push(copy);
    repeated.verify(&f.params, &f.trusted).unwrap();
    // The first ack of a position is the one checked.
    repeated.acks.swap(1, 2);
    assert!(matches!(
        repeated.verify(&f.params, &f.trusted),
        Err(CustodyError::Signature(_))
    ));
}

#[test]
fn certificate_rejects_forged_ack_tampered_package_and_wrong_k() {
    let mut f = fixture(3, 2, 2, 1, 3, 24);
    let genesis = f.verified.genesis;
    let b = make_batch(&mut f, 0, genesis, &[1, 2]);
    let mut forged = b.cert.clone();
    forged.acks[1].sig[100] ^= 1;
    assert!(matches!(
        forged.verify(&f.params, &f.trusted),
        Err(CustodyError::Signature(_))
    ));
    let mut wrong_signer = b.cert.clone();
    wrong_signer.acks[1].index = 3; // signed by warden 2, claims position 3
    assert!(matches!(
        wrong_signer.verify(&f.params, &f.trusted),
        Err(CustodyError::Signature(_))
    ));
    let mut tampered = b.packages.clone();
    tampered[0][200] ^= 1;
    assert_eq!(
        b.cert
            .verify_with_packages(&f.params, &f.trusted, &tampered),
        Err(CustodyError::DigestMismatch)
    );
    assert_eq!(
        b.cert
            .verify_with_packages(&f.params, &f.trusted, &b.packages[..2]),
        Err(CustodyError::CountMismatch)
    );
    // The same checks from the digests alone (`GET /batches/{n}/digests`).
    let digests = package_digests(&b.packages);
    b.cert
        .verify_with_digests(&f.params, &f.trusted, &digests)
        .unwrap();
    let mut swapped = digests.clone();
    swapped.swap(0, 1);
    assert_eq!(
        b.cert.verify_with_digests(&f.params, &f.trusted, &swapped),
        Err(CustodyError::DigestMismatch)
    );
    assert_eq!(
        b.cert
            .verify_with_digests(&f.params, &f.trusted, &digests[..2]),
        Err(CustodyError::CountMismatch)
    );
    let mut extra = digests.clone();
    extra.push(digests[0]);
    assert_eq!(
        b.cert.verify_with_digests(&f.params, &f.trusted, &extra),
        Err(CustodyError::CountMismatch)
    );
    assert!(matches!(
        forged.verify_with_digests(&f.params, &f.trusted, &digests),
        Err(CustodyError::Signature(_))
    ));
    let mut moved = b.cert.clone();
    moved.batch_no = 1;
    assert_eq!(
        moved.verify(&f.params, &f.trusted),
        Err(CustodyError::AckMismatch)
    );
}

#[test]
fn log_verification_detects_chain_breaks_and_foreign_certs() {
    let mut f = fixture(3, 2, 2, 1, 3, 25);
    let genesis = f.verified.genesis;
    let b0 = make_batch(&mut f, 0, genesis, &[1, 2]);
    let b1 = make_batch(&mut f, 1, b0.entry.log_head, &[2, 3]);
    let log = vec![b0.entry.clone(), b1.entry.clone()];
    assert_eq!(
        verify_log(&f.params, &f.trusted, &genesis, &log).unwrap(),
        b1.entry.log_head
    );
    assert_eq!(
        verify_log(
            &f.params,
            &f.trusted,
            &genesis,
            std::slice::from_ref(&b1.entry)
        ),
        Err(CustodyError::LogPosition(1))
    );
    let mut broken = log.clone();
    broken[1].log_head[0] ^= 1;
    assert_eq!(
        verify_log(&f.params, &f.trusted, &genesis, &broken),
        Err(CustodyError::HeadChain(1))
    );
    // A valid certificate for a batch that is not in the log.
    let other = make_batch(&mut f, 1, b0.entry.log_head, &[1, 3]);
    assert_eq!(
        verify_cert_in_log(&other.cert, &log),
        Err(CustodyError::CertNotInLog(1))
    );
    assert_eq!(
        verify_cert_in_log(&b1.cert, &log[..1]),
        Err(CustodyError::CertNotInLog(1))
    );
    assert_eq!(
        verify_log(&f.params, &f.trusted, &genesis, &[]).unwrap(),
        genesis
    );
}

#[test]
fn log_suffix_verification_chains_from_the_given_head() {
    let mut f = fixture(3, 2, 2, 1, 3, 26);
    let genesis = f.verified.genesis;
    let b0 = make_batch(&mut f, 0, genesis, &[1, 2]);
    let b1 = make_batch(&mut f, 1, b0.entry.log_head, &[2, 3]);
    let head0 = b0.entry.log_head;
    let suffix = std::slice::from_ref(&b1.entry);
    assert_eq!(
        verify_log_from(&f.params, &f.trusted, 1, &head0, suffix).unwrap(),
        b1.entry.log_head
    );
    assert_eq!(
        verify_log_from(&f.params, &f.trusted, 1, &head0, &[]).unwrap(),
        head0
    );
    // Wrong start position, wrong start head, broken chain, bad certificate: all refused.
    assert_eq!(
        verify_log_from(&f.params, &f.trusted, 2, &head0, suffix),
        Err(CustodyError::LogPosition(1))
    );
    assert_eq!(
        verify_log_from(&f.params, &f.trusted, 1, &genesis, suffix),
        Err(CustodyError::HeadChain(1))
    );
    let mut broken = b1.entry.clone();
    broken.log_head[0] ^= 1;
    assert_eq!(
        verify_log_from(&f.params, &f.trusted, 1, &head0, &[broken]),
        Err(CustodyError::HeadChain(1))
    );
    let mut forged = b1.entry.clone();
    forged.cert.acks.truncate(1);
    assert!(matches!(
        verify_log_from(&f.params, &f.trusted, 1, &head0, &[forged]),
        Err(CustodyError::InsufficientQuorum { .. })
    ));
}
