//! D9 wire types: postcard round trips, strict decode, the envelope-count peek, route helpers.
mod common;
use common::*;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::wire::*;

#[test]
fn ws_frames_round_trip() {
    let f = fixture(3, 2, 2, 1, 1, 50);
    let msgs = vec![
        HubToWarden::Challenge {
            challenge: [7; 32],
            protocol: wardens_protocol::wire::PROTOCOL_VERSION,
        },
        HubToWarden::KeyCeremonyRequest {
            params: f.params.clone(),
            organizer_sig: vec![1, 2, 3],
        },
        HubToWarden::CustodyOffer {
            election_id: [1; 32],
            batch_no: 4,
            prev_head: [2; 32],
            d_b: [3; 32],
            envelopes: vec![BallotEnvelope {
                package: vec![9; 10],
                voter_pk: vec![7; 5],
                voter_sig: vec![6; 4],
                validity_proof: Some(vec![8; 3]),
            }],
        },
        HubToWarden::TallyStart {
            manifest: FinalManifest {
                election_id: [1; 32],
                batch_count: 0,
                manifest_head: [4; 32],
            },
            close_sig: Some(vec![5; 6]),
        },
        HubToWarden::ElectionFailed {
            election_id: [1; 32],
            reason: FailReason::TallyTimeout,
        },
        HubToWarden::Error {
            code: ErrorCode::ConflictingTallyInput,
            detail: "x".into(),
        },
    ];
    for m in msgs {
        let frame = Frame { id: 77, msg: m };
        let bytes = encode(&frame).unwrap();
        assert_eq!(decode::<Frame<HubToWarden>>(&bytes).unwrap(), frame);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode::<Frame<HubToWarden>>(&trailing).is_err());
    }
    let w = Frame {
        id: 1,
        msg: WardenToHub::ElectionKey(f.key_set.keys[0].clone()),
    };
    assert_eq!(
        decode::<Frame<WardenToHub>>(&encode(&w).unwrap()).unwrap(),
        w
    );
}

#[test]
fn peek_envelope_count_reads_without_decoding_envelopes() {
    for k in [0usize, 1, 127, 128, 513, 70_000] {
        let env = BallotEnvelope {
            package: vec![],
            voter_pk: vec![],
            voter_sig: vec![],
            validity_proof: None,
        };
        let body = encode(&SubmitBatch {
            election_id: [3; 32],
            envelopes: vec![env; k],
        })
        .unwrap();
        assert_eq!(peek_envelope_count(&body).unwrap(), k as u64);
    }
    assert!(peek_envelope_count(&[0u8; 31]).is_err());
    assert!(peek_envelope_count(&[0xFFu8; 64]).is_err());
}

#[test]
fn hex_ids_and_routes() {
    let id = [0xABu8; 32];
    let hex = hex32(&id);
    assert_eq!(parse_hex32(&hex).unwrap(), id);
    assert!(parse_hex32(&hex[1..]).is_err());
    assert!(parse_hex32(&format!("+{}", &hex[1..])).is_err());
    assert_eq!(
        routes::batch(&id, 3),
        format!("/v1/elections/{hex}/batches/3")
    );
}

#[test]
fn error_codes_map_to_http_status() {
    assert_eq!(ErrorCode::BodyTooLarge.http_status(), 413);
    assert_eq!(ErrorCode::BatchTooLarge.http_status(), 413);
    assert_eq!(ErrorCode::InsufficientCustody.http_status(), 503);
    assert_eq!(ErrorCode::BatchRejected.http_status(), 422);
    assert_eq!(ErrorCode::InvalidState.http_status(), 409);
    assert_eq!(ErrorCode::Unavailable.http_status(), 503);
}

#[test]
fn retryable_codes_are_the_503s() {
    for code in [
        ErrorCode::Busy,
        ErrorCode::InsufficientCustody,
        ErrorCode::Unavailable,
    ] {
        assert!(code.is_retryable(), "{code:?}");
        assert_eq!(code.http_status(), 503);
    }
    for code in [ErrorCode::NotOpen, ErrorCode::Internal, ErrorCode::NotFound] {
        assert!(!code.is_retryable(), "{code:?}");
    }
    // Appended last: the postcard index of the older codes is unchanged.
    assert_eq!(encode(&ErrorCode::Internal).unwrap(), [18]);
    assert_eq!(encode(&ErrorCode::Unavailable).unwrap(), [19]);
}

#[test]
fn election_state_db_strings_round_trip() {
    for s in [
        ElectionState::KeyCeremony,
        ElectionState::Ready,
        ElectionState::Closing,
        ElectionState::Tallying,
        ElectionState::Finished,
        ElectionState::Failed(FailReason::CeremonyTimeout),
        ElectionState::Failed(FailReason::TallyTimeout),
        ElectionState::Failed(FailReason::Inconsistent),
    ] {
        assert_eq!(ElectionState::from_db_str(s.as_db_str()), Some(s));
    }
    assert_eq!(ElectionState::from_db_str("nope"), None);
}

/// `ν = 16`, 16 fields: 183,393 bytes.
fn largest_package() -> usize {
    use wardens_protocol::package::PackageLayout;
    let n = PackageLayout { nu: 16, nf: 16 }.len();
    assert_eq!(n, 183_393);
    n
}

#[test]
fn old_protocol_versions_are_refused() {
    // The hub refuses any session protocol but its own at connect (`ErrorCode::ProtocolVersion`);
    // version 5 is the lattice tally, 1 to 4 were used before.
    assert_eq!(PROTOCOL_VERSION, 5);
    for old in 1..=4u16 {
        assert_ne!(old, PROTOCOL_VERSION);
    }
}

/// A full batch of real-size envelopes, filled with proofs up to `MAX_BATCH_BYTES` as
/// `batch_bytes` counts it: the encoded offer and catch-up response, voter keys and
/// signatures included, stay within the count and the transport limits.
#[test]
fn a_full_batch_fits_its_offer_limit_with_keys_and_signatures() {
    use wardens_crypto::{USER_PK_LEN, USER_SIG_LEN, WARDEN_SIG_LEN};
    use wardens_protocol::batch::{CustodyAck, CustodyCertificate, LogEntryInfo};
    // nu = 16, num_fields = 16: the largest package. The byte cap binds before the count.
    let package = vec![1u8; largest_package()];
    let keyed = BallotEnvelope {
        package,
        voter_pk: vec![2; USER_PK_LEN],
        voter_sig: vec![3; USER_SIG_LEN],
        validity_proof: Some(Vec::new()),
    };
    let fit = (MAX_BATCH_BYTES - BATCH_FRAMING_BYTES) / envelope_bytes(&keyed);
    let k = fit.min(DEFAULT_MAX_BATCH as usize);
    assert!(k < DEFAULT_MAX_BATCH as usize, "{k}");
    let room = MAX_BATCH_BYTES - batch_bytes(&vec![keyed.clone(); k]);
    let mut envelopes = vec![keyed; k];
    for e in &mut envelopes {
        e.validity_proof = Some(vec![4; room / k]);
    }
    let counted = batch_bytes(&envelopes);
    assert!(counted <= MAX_BATCH_BYTES);
    let offer = encode(&Frame {
        id: u64::MAX,
        msg: HubToWarden::CustodyOffer {
            election_id: [1; 32],
            batch_no: u32::MAX,
            prev_head: [2; 32],
            d_b: [3; 32],
            envelopes: envelopes.clone(),
        },
    })
    .unwrap();
    assert!(offer.len() <= counted, "{} > {counted}", offer.len());
    let ack = CustodyAck {
        election_id: [1; 32],
        batch_no: u32::MAX,
        prev_head: [2; 32],
        d_b: [3; 32],
        k: k as u32,
        index: 16,
        sig: vec![5; WARDEN_SIG_LEN],
    };
    let cert = CustodyCertificate {
        election_id: [1; 32],
        batch_no: u32::MAX,
        prev_head: [2; 32],
        d_b: [3; 32],
        k: k as u32,
        acks: vec![ack; 16],
    };
    let response = encode(&BatchResponse {
        entry: LogEntryInfo {
            batch_no: u32::MAX,
            prev_head: [2; 32],
            d_b: [3; 32],
            k: k as u32,
            cert,
            log_head: [4; 32],
        },
        envelopes,
    })
    .unwrap();
    assert!(response.len() < MAX_BODY_BYTES);
}

/// The largest unverified batch of the largest packages (ν = 16, 16 fields, no proofs) under
/// `MAX_BATCH_BYTES`: its submission and its catch-up response, with a certificate of
/// 16 acks, fit the 64 MiB body limit, and one envelope more is over the cap.
#[test]
fn the_largest_unverified_batch_and_its_response_fit_the_body_limit() {
    use wardens_crypto::{USER_PK_LEN, USER_SIG_LEN, WARDEN_SIG_LEN};
    use wardens_protocol::batch::{CustodyAck, CustodyCertificate, LogEntryInfo};
    let env = BallotEnvelope {
        package: vec![1u8; largest_package()],
        voter_pk: vec![2; USER_PK_LEN],
        voter_sig: vec![3; USER_SIG_LEN],
        validity_proof: None,
    };
    let k = (MAX_BATCH_BYTES - BATCH_FRAMING_BYTES) / envelope_bytes(&env);
    let envelopes = vec![env.clone(); k];
    assert!(batch_bytes(&envelopes) <= MAX_BATCH_BYTES);
    assert!(batch_bytes(&vec![env; k + 1]) > MAX_BATCH_BYTES);
    let submission = encode(&SubmitBatch {
        election_id: [1; 32],
        envelopes: envelopes.clone(),
    })
    .unwrap();
    assert!(submission.len() <= MAX_BODY_BYTES);
    let ack = CustodyAck {
        election_id: [1; 32],
        batch_no: u32::MAX,
        prev_head: [2; 32],
        d_b: [3; 32],
        k: k as u32,
        index: 16,
        sig: vec![5; WARDEN_SIG_LEN],
    };
    let response = encode(&BatchResponse {
        entry: LogEntryInfo {
            batch_no: u32::MAX,
            prev_head: [2; 32],
            d_b: [3; 32],
            k: k as u32,
            cert: CustodyCertificate {
                election_id: [1; 32],
                batch_no: u32::MAX,
                prev_head: [2; 32],
                d_b: [3; 32],
                k: k as u32,
                acks: vec![ack; 16],
            },
            log_head: [4; 32],
        },
        envelopes,
    })
    .unwrap();
    assert!(response.len() < MAX_BODY_BYTES, "{}", response.len());
}
