//! AC-U7: every wire and canonical decoder on arbitrary bytes (>= 10^4 cases each), no panic;
//! a declared length or count of u32::MAX is rejected without allocating it.
use proptest::prelude::*;
use wardens_crypto::lattice::{R_BYTES, R_LEN};
use wardens_protocol::complaint::{decode_complaint, encode_complaint};
use wardens_protocol::error::DecodeError;
use wardens_protocol::params::{ElectionParams, Eligibility};
use wardens_protocol::tally::PartialResult;
use wardens_protocol::wire::*;

fn minimal_params(nu: u8, nf: u8) -> ElectionParams {
    ElectionParams {
        version: 1,
        election_id: [0; 32],
        organizer_nonce: [0; 32],
        nu,
        theta: 1,
        quorum_q: 1,
        num_fields: nf,
        max_value: 1,
        start: 0,
        end: 1,
        flags: 1,
        organizer_pk: vec![],
        eligibility: Eligibility::Census {
            root: [0; 32],
            size: 1,
        },
        ballot_rules: [0x52; 32],
        committee: vec![[0; 32]; usize::from(nu)],
    }
}

macro_rules! fuzz_decode {
    ($bytes:expr, $($t:ty),+) => { $( let _ = decode::<$t>($bytes); )+ };
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn fuzz_postcard_wire_decoders(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        fuzz_decode!(&bytes,
            Frame<HubToWarden>, Frame<WardenToHub>, CreateElection, CreateElectionResponse,
            ElectionInfo, CensusResponse, SubmitBatch, BatchCommittedResponse, CloseElection,
            CloseResponse, LogResponse, BatchResponse, ManifestResponse, ExclusionsResponse,
            ResultResponse, WardensResponse, ApiError);
        let _ = peek_envelope_count(&bytes);
        let _ = parse_hex32(&String::from_utf8_lossy(&bytes));
    }

    #[test]
    fn fuzz_canonical_params_decoder(bytes in proptest::collection::vec(any::<u8>(), 0..2400)) {
        let _ = ElectionParams::decode_canonical(&bytes);
    }

    #[test]
    fn fuzz_package_parser(bytes in proptest::collection::vec(any::<u8>(), 0..2048), nu in 1u8..=3, nf in 1u8..=2) {
        let _ = wardens_protocol::package::parse_package(&minimal_params(nu, nf), &bytes);
    }

    #[test]
    fn fuzz_package_parser_exact_length(seed in any::<u8>(), flip in 0usize..PKG_3_2, word in any::<u64>()) {
        // nu = 3, nf = 2; exercise the commitment and ciphertext paths, not just the length check.
        let mut bytes = vec![seed; PKG_3_2];
        bytes[0] = wardens_protocol::package::PACKAGE_VERSION;
        bytes[1..33].copy_from_slice(&[0; 32]);
        let at = flip.min(PKG_3_2 - 8);
        bytes[at..at + 8].copy_from_slice(&word.to_le_bytes());
        let _ = wardens_protocol::package::parse_package(&minimal_params(3, 2), &bytes);
    }

    #[test]
    fn fuzz_partial_randomness(bytes in proptest::collection::vec(any::<u8>(), 0..64), len in prop_oneof![Just(R_BYTES), 0usize..R_BYTES + 8]) {
        let mut randomness: Vec<u8> = bytes.iter().copied().cycle().take(len).collect();
        if bytes.is_empty() {
            randomness = vec![0; len];
        }
        let p = PartialResult {
            election_id: [0; 32],
            index: 1,
            manifest_head: [0; 32],
            exclusion_digest: [0; 32],
            counted_set_digest: [0; 32],
            sums: vec![0],
            randomness,
            sig: vec![],
        };
        if let Ok(r) = p.randomness() {
            prop_assert_eq!(r.len(), R_LEN);
        }
    }

    #[test]
    fn fuzz_complaint_blob(bytes in proptest::collection::vec(any::<u8>(), 0..80)) {
        if let Ok((claim, proof)) = decode_complaint(&bytes) {
            prop_assert!(!proof.is_empty());
            prop_assert_eq!(encode_complaint(&claim, proof), bytes);
        }
    }
}

/// `97 + 3·(1088 + 10_240 + 16)`.
const PKG_3_2: usize = 34_129;

/// postcard varint of u32::MAX.
const VARINT_U32_MAX: [u8; 5] = [0xFF, 0xFF, 0xFF, 0xFF, 0x0F];

#[test]
fn postcard_count_u32_max_is_rejected() {
    // SubmitBatch = election_id (32 raw bytes) || varint(count) || envelopes...
    let mut body = vec![0u8; 32];
    body.extend_from_slice(&VARINT_U32_MAX);
    assert_eq!(peek_envelope_count(&body).unwrap(), u64::from(u32::MAX));
    assert!(decode::<SubmitBatch>(&body).is_err());
    // CensusResponse = varint(count) || ids; a byte vector inside a frame, likewise.
    assert!(decode::<CensusResponse>(&VARINT_U32_MAX).is_err());
    let mut frame = vec![0x01, 0x00]; // id = 1, variant 0 = SessionAuth
    frame.extend_from_slice(&VARINT_U32_MAX);
    assert!(decode::<Frame<WardenToHub>>(&frame).is_err());
}

#[test]
fn canonical_length_u32_max_is_rejected_before_reading() {
    let mut r = wardens_protocol::encoding::Reader::new(&[0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3]);
    assert_eq!(
        r.var_bytes(1952),
        Err(DecodeError::LengthTooLarge {
            len: u64::from(u32::MAX),
            max: 1952
        })
    );
}
