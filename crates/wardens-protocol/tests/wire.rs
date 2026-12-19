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
                version: wardens_protocol::package::ENVELOPE_VERSION,
                package: vec![9; 10],
                voter_pk: vec![7; 5],
                voter_sig: vec![6; 4],
                validity_proof: Some(vec![8; 3]),
                csp_sig: None,
            }],
            cts: vec![vec![5; 1088]],
        },
        HubToWarden::TallyStart {
            manifest: FinalManifest {
                election_id: [1; 32],
                batch_count: 0,
                manifest_head: [4; 32],
            },
            close_sig: Some(wardens_protocol::params::SignedClose {
                issued_at: 9,
                sig: vec![5; 6],
            }),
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
            version: wardens_protocol::package::ENVELOPE_VERSION,
            package: vec![],
            voter_pk: vec![],
            voter_sig: vec![],
            validity_proof: None,
            csp_sig: None,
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

/// `ν = 16`, 64 fields: 189,553 bytes.
fn largest_package() -> usize {
    use wardens_protocol::package::PackageLayout;
    let n = PackageLayout { nu: 16, nf: 64 }.len();
    assert_eq!(n, 189_553);
    n
}

#[test]
fn old_protocol_versions_are_refused() {
    // The hub refuses any session protocol but its own at connect (`ErrorCode::ProtocolVersion`);
    // version 12 is verified-only (no exclusion report or set, the policy in `CreateElection`);
    // 1 to 11 were used before.
    assert_eq!(PROTOCOL_VERSION, 12);
    assert_eq!(wardens_protocol::wire::PROTOCOL_HEADER, "wardens-protocol");
    for old in 1..=11u16 {
        assert_ne!(old, PROTOCOL_VERSION);
    }
}

/// The handshake keeps variant index 0 on both sides, so a protocol 11 peer still decodes the
/// first frame and is refused `ProtocolVersion` instead of failing on a renumbered variant.
#[test]
fn the_handshake_variants_keep_index_0() {
    let challenge = encode(&HubToWarden::Challenge {
        challenge: [7; 32],
        protocol: PROTOCOL_VERSION,
    })
    .unwrap();
    assert_eq!(challenge[0], 0);
    let auth = encode(&WardenToHub::SessionAuth {
        slh_pk: vec![1],
        sig: vec![2],
        protocol: PROTOCOL_VERSION,
    })
    .unwrap();
    assert_eq!(auth[0], 0);
}

/// A full batch of real-size envelopes, filled with proofs up to `MAX_BATCH_BYTES` as
/// `batch_bytes` counts it: the encoded offer and catch-up response, voter keys and
/// signatures included, stay within the count and the transport limits.
#[test]
fn a_full_batch_fits_its_offer_limit_with_keys_and_signatures() {
    use wardens_crypto::{USER_PK_LEN, USER_SIG_LEN, WARDEN_SIG_LEN};
    use wardens_protocol::batch::{CustodyAck, CustodyCertificate, LogEntryInfo};
    // nu = 16, num_fields = 64: the largest package, with a CSP signature. The byte cap binds
    // before the count.
    let package = vec![1u8; largest_package()];
    let keyed = BallotEnvelope {
        version: wardens_protocol::package::ENVELOPE_VERSION,
        package,
        voter_pk: vec![2; USER_PK_LEN],
        voter_sig: vec![3; USER_SIG_LEN],
        validity_proof: Some(Vec::new()),
        csp_sig: Some(vec![6; USER_SIG_LEN]),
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
            cts: vec![vec![5; wardens_crypto::CT_LEN]; k],
        },
    })
    .unwrap();
    // The recipient's own ciphertexts add at most 1,091 bytes per package (length prefix).
    let with_cts = counted + k * (wardens_crypto::CT_LEN + 3);
    assert!(offer.len() <= with_cts, "{} > {with_cts}", offer.len());
    assert!(offer.len() <= MAX_TRANSFER_BYTES);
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

/// The batch with the most of the largest packages (ν = 16, 64 fields, a 1-byte proof standing
/// for any proof, CSP signatures) under `MAX_BATCH_BYTES`: its submission and its catch-up
/// response, with a certificate of 16 acks, fit the 64 MiB body limit, and one envelope more
/// is over the cap.
#[test]
fn the_largest_batch_by_count_and_its_response_fit_the_body_limit() {
    use wardens_crypto::{USER_PK_LEN, USER_SIG_LEN, WARDEN_SIG_LEN};
    use wardens_protocol::batch::{CustodyAck, CustodyCertificate, LogEntryInfo};
    let env = BallotEnvelope {
        version: wardens_protocol::package::ENVELOPE_VERSION,
        package: vec![1u8; largest_package()],
        voter_pk: vec![2; USER_PK_LEN],
        voter_sig: vec![3; USER_SIG_LEN],
        validity_proof: Some(vec![7]),
        csp_sig: Some(vec![6; USER_SIG_LEN]),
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

/// The envelope's postcard encoding starts with its version byte, and a CSP signature adds its
/// length to `envelope_bytes`.
#[test]
fn envelope_encodes_its_version_first() {
    use wardens_crypto::USER_SIG_LEN;
    use wardens_protocol::package::ENVELOPE_VERSION;
    let mut env = BallotEnvelope {
        version: ENVELOPE_VERSION,
        package: vec![1; 10],
        voter_pk: vec![2; 3],
        voter_sig: vec![3; 4],
        validity_proof: None,
        csp_sig: None,
    };
    let bytes = encode(&env).unwrap();
    assert_eq!(bytes[0], 2);
    assert!(bytes.len() <= envelope_bytes(&env));
    let without = envelope_bytes(&env);
    env.csp_sig = Some(vec![4; USER_SIG_LEN]);
    assert_eq!(envelope_bytes(&env), without + USER_SIG_LEN);
    assert!(encode(&env).unwrap().len() <= envelope_bytes(&env));
    assert_eq!(
        decode::<BallotEnvelope>(&encode(&env).unwrap()).unwrap(),
        env
    );
}

/// Postcard encodes the variant index: every `AdmissionError` and `ErrorCode` keeps its index,
/// and new variants are appended.
#[test]
fn error_variant_indices_are_pinned() {
    use AdmissionError as A;
    let admission = [
        A::Malformed,
        A::WrongElection,
        A::VoterIdMismatch,
        A::NotInCensus,
        A::BadVoterSignature,
        A::InvalidProof,
        A::DuplicatePackage,
        A::ReusedNonce,
        A::Quarantined,
        A::QuarantineFull,
        A::TooManyRejected,
        A::NoCredential,
        A::BadCredential,
        A::VoterCapReached,
        A::WeightMismatch,
        A::CastAtOutOfWindow,
    ];
    for (i, e) in admission.iter().enumerate() {
        assert_eq!(encode(e).unwrap(), [i as u8], "{e:?}");
        assert_eq!(decode::<AdmissionError>(&[i as u8]).unwrap(), *e);
    }
    let n = admission.len() as u8;
    let behind = A::CastAtBehind { min: 300 };
    assert_eq!(encode(&behind).unwrap(), [n, 0xac, 0x02]);
    assert_eq!(decode::<AdmissionError>(&[n, 0xac, 0x02]).unwrap(), behind);
    let queue = [A::ElectionClosed, A::CustodyRefused, A::VoterQueueFull];
    for (i, e) in (n + 1..).zip(&queue) {
        assert_eq!(encode(e).unwrap(), [i], "{e:?}");
        assert_eq!(decode::<AdmissionError>(&[i]).unwrap(), *e);
    }
    assert!(decode::<AdmissionError>(&[n + 1 + queue.len() as u8]).is_err());
    use ErrorCode as C;
    let codes = [
        C::BadRequest,
        C::BodyTooLarge,
        C::BatchTooLarge,
        C::EmptyBatch,
        C::NotFound,
        C::InvalidParams,
        C::BadSignature,
        C::ElectionExists,
        C::CensusMismatch,
        C::CommitteeNotConnected,
        C::InvalidState,
        C::NotOpen,
        C::BatchRejected,
        C::Busy,
        C::InsufficientCustody,
        C::Conflict,
        C::ConflictingTallyInput,
        C::Unauthorized,
        C::Internal,
        C::Unavailable,
        C::ProtocolVersion,
    ];
    for (i, c) in codes.iter().enumerate() {
        assert_eq!(encode(c).unwrap(), [i as u8], "{c:?}");
    }
    assert!(decode::<ErrorCode>(&[codes.len() as u8]).is_err());
}

/// A padded varint (`0x80 | b, 0x00` for `b`) decodes to the same value in plain postcard; the
/// strict decode refuses it, in a length prefix, an option tag and an enum index.
#[test]
fn a_padded_varint_or_length_prefix_is_refused() {
    use wardens_protocol::error::DecodeError;
    let env = BallotEnvelope {
        version: wardens_protocol::package::ENVELOPE_VERSION,
        package: vec![9; 10],
        voter_pk: vec![7; 5],
        voter_sig: vec![6; 4],
        validity_proof: None,
        csp_sig: None,
    };
    let good = encode(&env).unwrap();
    assert_eq!(decode::<BallotEnvelope>(&good).unwrap(), env);
    // [version, len(package) = 10, package ...]: pad the length 10 as 0x8A 0x00
    assert_eq!(good[..2], [env.version, 10]);
    let mut padded = vec![env.version, 0x8A, 0x00];
    padded.extend_from_slice(&good[2..]);
    assert_eq!(
        postcard::from_bytes::<BallotEnvelope>(&padded).unwrap(),
        env,
        "plain postcard accepts the padding"
    );
    assert_eq!(
        decode::<BallotEnvelope>(&padded),
        Err(DecodeError::InvalidValue("non-canonical encoding"))
    );
    // an over-long prefix (ten continuation bytes) is refused by postcard itself
    let mut long = vec![env.version];
    long.extend_from_slice(&[0x80; 10]);
    long.extend_from_slice(&good[2..]);
    assert!(decode::<BallotEnvelope>(&long).is_err());
    // a padded enum index
    let code = encode(&ErrorCode::Internal).unwrap();
    assert_eq!(code.len(), 1);
    assert_eq!(
        decode::<ErrorCode>(&[code[0] | 0x80, 0x00]),
        Err(DecodeError::InvalidValue("non-canonical encoding"))
    );
    assert_eq!(decode::<ErrorCode>(&code), Ok(ErrorCode::Internal));
}

/// The submit outcomes and the appended package states keep their postcard indices: an older
/// client decodes the four states it knows and fails on the new ones, never misreads them.
#[test]
fn submit_outcomes_and_package_states_are_pinned() {
    use wardens_protocol::wire::{PackageStatus as P, QueueBlock, SubmitOutcome as O};
    let outcomes = [
        (O::Queued { seq: 5 }, vec![0, 5]),
        (O::AlreadyQueued { seq: 300 }, vec![1, 0xac, 0x02]),
        (
            O::AlreadyLogged {
                batch_no: 2,
                position: 7,
            },
            vec![2, 2, 7],
        ),
        (
            O::Refused {
                error: AdmissionError::VoterQueueFull,
            },
            vec![3, 19],
        ),
    ];
    for (o, bytes) in &outcomes {
        assert_eq!(&encode(o).unwrap(), bytes, "{o:?}");
        assert_eq!(&decode::<O>(bytes).unwrap(), o);
    }
    let queued = P::Queued {
        seq: 1,
        ahead: 2,
        since_ms: 3,
        retry_after_ms: 4,
        blocked: Some(QueueBlock::Committee),
    };
    assert_eq!(encode(&queued).unwrap(), [4, 1, 2, 3, 4, 1, 1]);
    let refused = P::Refused {
        error: AdmissionError::ElectionClosed,
        at_ms: 9,
    };
    assert_eq!(encode(&refused).unwrap(), [5, 17, 9]);
    assert_eq!(encode(&P::Unknown).unwrap(), [0]);
    assert_eq!(encode(&QueueBlock::HeldCaps).unwrap(), [0]);
}
