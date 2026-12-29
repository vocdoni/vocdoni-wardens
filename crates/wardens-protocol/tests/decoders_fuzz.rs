//! AC-U7: every wire and canonical decoder on arbitrary bytes (>= 10^4 cases each), no panic;
//! a declared length or count of u32::MAX is rejected without allocating it.
use proptest::prelude::*;
use wardens_crypto::lattice::{R_BYTES, R_LEN};
use wardens_protocol::complaint::{decode_complaint, encode_complaint};
use wardens_protocol::error::DecodeError;
use wardens_protocol::group::{GroupAmend, GroupCommon, GroupManifest, UrlPolicy};
use wardens_protocol::package::{
    HEADER_LEN, PACKAGE_VERSION, PackageForm, PackageLayout, parse_full_package, parse_package,
};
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
            ElectionInfo, CensusResponse, SubmitBatch, CloseElection,
            CloseResponse, LogResponse, BatchResponse, ManifestResponse, ExclusionsResponse,
            ResultResponse, WardensResponse, ApiError, SubmitResponse, PackageStatus,
            QueueStatus, BatchDigestsResponse, GroupPost, GroupObjectsResponse,
            BatchPackagesResponse, CountedProofResponse, FreezeResponse);
        let _ = peek_envelope_count(&bytes);
        let _ = parse_hex32(&String::from_utf8_lossy(&bytes));
    }

    #[test]
    fn fuzz_group_decoders(bytes in proptest::collection::vec(any::<u8>(), 0..2400)) {
        let p = UrlPolicy { loopback_http: true };
        let _ = GroupManifest::decode(&bytes, p);
        let _ = GroupAmend::decode(&bytes, p);
        let _ = GroupCommon::decode(&bytes);
    }

    #[test]
    fn fuzz_canonical_params_decoder(bytes in proptest::collection::vec(any::<u8>(), 0..2400)) {
        let _ = ElectionParams::decode_canonical(&bytes);
    }

    #[test]
    fn fuzz_package_parser(bytes in proptest::collection::vec(any::<u8>(), 0..2048), nu in 1u8..=3, nf in 1u8..=2) {
        let _ = parse_package(&minimal_params(nu, nf), &bytes);
        let _ = parse_full_package(&minimal_params(nu, nf), &bytes);
    }

    #[test]
    fn fuzz_package_parser_exact_length(fill in any::<u8>(), flip in 0usize..pkg_3_2(PackageForm::Full), word in any::<u64>(), public in any::<bool>()) {
        // nu = 3, nf = 2; from a package of either form that parses, so the weight, ciphertext
        // or digest and commitment paths are reached, not just the length check.
        let form = if public { PackageForm::Public } else { PackageForm::Full };
        let mut bytes = valid_3_2(form);
        let at = flip.min(bytes.len() - 8);
        bytes[at..at + 8].copy_from_slice(&word.to_le_bytes());
        if fill % 2 == 1 {
            bytes[HEADER_LEN..].iter_mut().step_by(usize::from(fill)).for_each(|b| *b = fill);
        }
        let (full, public) = (
            parse_full_package(&minimal_params(3, 2), &bytes),
            parse_package(&minimal_params(3, 2), &bytes),
        );
        // Each decoder refuses the other's form: their lengths differ.
        prop_assert!(full.is_err() || public.is_err());
        if let Ok(p) = public {
            prop_assert_eq!(p.to_bytes(), bytes);
        } else if let Ok(f) = full {
            prop_assert_eq!(f.to_bytes(), bytes);
        }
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
    fn fuzz_complaint_blob(bytes in proptest::collection::vec(any::<u8>(), 0..1200), tag in 0u8..12) {
        // Half the inputs start with a tag and hold a whole ciphertext, so the seed and proof
        // paths are reached.
        let mut bytes = bytes;
        if tag < 6 && bytes.len() > 1 {
            bytes[0] = tag;
            bytes.resize(bytes.len().max(1 + 1088 + 32 + usize::from(tag)), tag);
        }
        if let Ok((claim, ct, proof)) = decode_complaint(&bytes) {
            prop_assert!(!proof.is_empty());
            prop_assert!(bytes[0] == 0x03 || bytes[0] == 0x04);
            prop_assert_eq!(encode_complaint(&claim, &ct, proof), bytes);
        }
    }
}

fn pkg_3_2(form: PackageForm) -> usize {
    PackageLayout { nu: 3, nf: 2 }.len_of(form)
}

/// A package of `minimal_params(3, 2)` in `form` that parses: election 0, weight 1, all-zero
/// slots.
fn valid_3_2(form: PackageForm) -> Vec<u8> {
    let mut bytes = vec![0; pkg_3_2(form)];
    bytes[0] = PACKAGE_VERSION;
    bytes[HEADER_LEN - 16..HEADER_LEN - 8].copy_from_slice(&1u64.to_le_bytes());
    bytes
}

#[test]
fn the_fuzzed_package_parses_unmutated() {
    assert_eq!(pkg_3_2(PackageForm::Full), 113 + 3 * (1088 + 10_240 + 16));
    assert_eq!(pkg_3_2(PackageForm::Public), 113 + 3 * (32 + 10_240 + 16));
    let full = parse_full_package(&minimal_params(3, 2), &valid_3_2(PackageForm::Full)).unwrap();
    assert_eq!((full.weight, full.cts.len()), (1, 3));
    let public = parse_package(&minimal_params(3, 2), &valid_3_2(PackageForm::Public)).unwrap();
    assert_eq!((public.weight, public.cds.len()), (1, 3));
}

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

/// The protocol 14 messages and responses round-trip, and refuse trailing bytes, a padded
/// varint and a count of u32::MAX without allocating it.
#[test]
fn protocol_14_messages_decode_strictly() {
    use wardens_protocol::counted::{CountedProof, LeafPath};
    let path = LeafPath {
        position: 3,
        leaf: [4; 32],
        siblings: vec![[5; 32]],
    };
    let hub = HubToWarden::EnvelopesAvailable {
        election_id: [1; 32],
        first_seq: 200,
        items: vec![([2; 32], [3; 32], 660_000, 201)],
    };
    let warden = [
        WardenToHub::EnvelopesChecked {
            election_id: [1; 32],
            verified: vec![[2; 32]],
            failed: vec![([3; 32], ErrorCode::BadSignature)],
        },
        WardenToHub::BodiesMissing {
            election_id: [1; 32],
            batch_no: 300,
            d_b: [4; 32],
            digests: vec![[2; 32]],
        },
    ];
    let counted = CountedProofResponse {
        proof: CountedProof::Member(path.clone()),
        body: Some(CountedBody {
            body_hash: [6; 32],
            proofs_path: path,
        }),
    };
    fn strict<T>(v: &T)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let bytes = encode(v).unwrap();
        assert_eq!(&decode::<T>(&bytes).unwrap(), v);
        assert_eq!(
            decode::<T>(&[bytes.as_slice(), &[0]].concat()),
            Err(DecodeError::TrailingBytes)
        );
        assert!(decode::<T>(&bytes[..bytes.len() - 1]).is_err());
    }
    strict(&hub);
    for w in &warden {
        strict(w);
    }
    strict(&counted);
    // A padded first_seq (200 = 0xC8 0x01) is refused.
    let bytes = encode(&hub).unwrap();
    let at = 1 + 32;
    assert_eq!(bytes[at..at + 2], [0xC8, 0x01]);
    let padded = [&bytes[..at], &[0xC8, 0x81, 0x00], &bytes[at + 2..]].concat();
    assert_eq!(
        decode::<HubToWarden>(&padded),
        Err(DecodeError::InvalidValue("non-canonical encoding"))
    );
    // EnvelopesAvailable claiming u32::MAX items.
    let mut huge = vec![15u8];
    huge.extend_from_slice(&[1; 32]);
    huge.push(0);
    huge.extend_from_slice(&VARINT_U32_MAX);
    assert!(decode::<HubToWarden>(&huge).is_err());
}
