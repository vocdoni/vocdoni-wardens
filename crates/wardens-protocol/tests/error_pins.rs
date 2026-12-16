//! Each refusal of the ceremony, custody, partial, params and decode paths, pinned to its exact
//! error. `UnexpectedProof` and `NonCanonicalField` are reachable from the public API only here.
mod common;

use common::*;
use wardens_crypto::lattice::OpeningSum;
use wardens_protocol::batch::CustodyAck;
use wardens_protocol::ceremony::WardenElectionKey;
use wardens_protocol::error::{
    CeremonyError, CustodyError, DecodeError, PackageError, ParamsError, TallyError,
};
use wardens_protocol::package::{PackageLayout, build_package, parse_full_package, parse_package};
use wardens_protocol::params::{ElectionParams, TrustedWardens, voter_id};
use wardens_protocol::tally::PartialResult;
use wardens_protocol::validator::{BallotValidator, NoProofValidator, ValidityError};
use wardens_protocol::wire::{decode, encode};

/// The trusted set without warden 0.
fn without_first() -> TrustedWardens {
    TrustedWardens::from_public_keys((1..3).map(|i| warden_sk(i).public_key())).unwrap()
}

#[test]
fn ceremony_key_refusals() {
    let f = fixture(3, 2, 2, 1, 1, 61);
    let pd = f.params.digest();
    let key: &WardenElectionKey = &f.key_set.keys[0];
    key.verify(&f.params, &pd, &f.trusted).unwrap();

    let mut other = key.clone();
    other.election_id[0] ^= 1;
    assert_eq!(
        other.verify(&f.params, &pd, &f.trusted).unwrap_err(),
        CeremonyError::WrongElection(other.election_id)
    );
    assert_eq!(
        key.verify(&f.params, &pd, &without_first()).unwrap_err(),
        CeremonyError::UntrustedSigner
    );
    for index in [0u8, 4] {
        let mut k = key.clone();
        k.index = index;
        assert_eq!(
            k.verify(&f.params, &pd, &f.trusted).unwrap_err(),
            CeremonyError::BadIndex(index)
        );
    }
    let mut short = f.key_set.clone();
    short.keys.pop();
    assert_eq!(
        short.verify(&f.trusted, None).unwrap_err(),
        CeremonyError::KeyCount
    );
    let mut long = f.key_set.clone();
    long.keys.push(long.keys[0].clone());
    assert_eq!(
        long.verify(&f.trusted, None).unwrap_err(),
        CeremonyError::KeyCount
    );
}

#[test]
fn custody_ack_refusals() {
    let mut f = fixture(3, 2, 2, 1, 1, 62);
    let ack = CustodyAck::create(
        f.params.election_id,
        0,
        [1; 32],
        [2; 32],
        1,
        1,
        &f.wardens[0],
        &mut f.rng,
    )
    .unwrap();
    ack.verify(&f.params, &f.trusted).unwrap();
    for index in [0u8, 4] {
        let mut a = ack.clone();
        a.index = index;
        assert_eq!(
            a.verify(&f.params, &f.trusted),
            Err(CustodyError::BadIndex(index))
        );
    }
    assert_eq!(
        ack.verify(&f.params, &without_first()),
        Err(CustodyError::UntrustedSigner)
    );
}

#[test]
fn partial_index_and_signer_refusals() {
    let mut f = fixture(3, 2, 2, 1, 1, 63);
    let eid = f.params.election_id;
    let sum = OpeningSum::new(1);
    let p = PartialResult::create(
        eid,
        1,
        [3; 32],
        [4; 32],
        [5; 32],
        &sum,
        &f.wardens[0],
        &mut f.rng,
    )
    .unwrap();
    p.verify(&f.params, &f.trusted).unwrap();
    for index in [0u8, 4] {
        let mut q = p.clone();
        q.index = index;
        assert_eq!(
            q.verify(&f.params, &f.trusted),
            Err(TallyError::BadIndex(index))
        );
    }
    assert_eq!(
        p.verify(&f.params, &without_first()),
        Err(TallyError::UntrustedSigner)
    );
}

#[test]
fn organizer_key_of_the_wrong_length_is_refused() {
    let f = fixture(3, 2, 2, 1, 1, 64);
    let mut p = f.params.clone();
    p.organizer_pk.pop();
    assert_eq!(p.validate(&f.trusted, None), Err(ParamsError::OrganizerKey));
    p.organizer_pk.push(0);
    p.organizer_pk.push(0);
    assert_eq!(p.validate(&f.trusted, None), Err(ParamsError::OrganizerKey));
}

#[test]
fn the_default_validator_refuses_any_proof() {
    let mut f = fixture(3, 2, 2, 1, 1, 65);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1],
        &mut f.rng,
    )
    .unwrap();
    let pkg = parse_full_package(&f.params, &bytes).unwrap();
    assert_eq!(NoProofValidator.check(&f.params, &pkg, 1, None), Ok(()));
    assert_eq!(
        NoProofValidator.check(&f.params, &pkg, 1, Some(&[])),
        Err(ValidityError::UnexpectedProof)
    );
}

#[test]
fn non_canonical_words_and_trailing_bytes_are_named() {
    let mut f = fixture(3, 2, 2, 2, 1, 66);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1, 0],
        &mut f.rng,
    )
    .unwrap();
    let layout = PackageLayout::new(&f.params);
    for at in [
        layout.t0_range(2).unwrap().start,
        layout.t1_range(2).unwrap().start,
    ] {
        let mut nc = bytes.clone();
        nc[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            parse_full_package(&f.params, &nc),
            Err(PackageError::Decode(DecodeError::NonCanonicalField))
        );
    }
    // The same words of the public form.
    let public = parse_full_package(&f.params, &bytes)
        .unwrap()
        .package
        .to_bytes();
    for at in [
        layout.public_t0_range(2).unwrap().start,
        layout.public_t1_range(2).unwrap().start,
    ] {
        let mut nc = public.clone();
        nc[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            parse_package(&f.params, &nc),
            Err(PackageError::Decode(DecodeError::NonCanonicalField))
        );
    }
    let mut c = f.params.canonical();
    c.push(0);
    assert_eq!(
        ElectionParams::decode_canonical(&c),
        Err(DecodeError::TrailingBytes)
    );
    let mut w = encode(&[1u8, 2, 3]).unwrap();
    w.push(0);
    assert_eq!(decode::<Vec<u8>>(&w), Err(DecodeError::TrailingBytes));
}
