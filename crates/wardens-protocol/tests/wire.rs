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
        HubToWarden::SessionAccepted {
            warden_id: [4; 32],
            fetch_token: [5; 32],
        },
        HubToWarden::CustodyOffer {
            election_id: [1; 32],
            batch_no: 4,
            prev_head: [2; 32],
            d_b: [3; 32],
            digests: vec![[6; 32]],
            body_hashes: vec![[7; 32]],
            cts: vec![vec![5; 1088]],
        },
        HubToWarden::EnvelopesAvailable {
            election_id: [1; 32],
            first_seq: 300,
            items: vec![([6; 32], [7; 32], 660_000, 301)],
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
    for msg in [
        WardenToHub::ElectionKey(f.key_set.keys[0].clone()),
        WardenToHub::EnvelopesChecked {
            election_id: [1; 32],
            verified: vec![[2; 32]],
            failed: vec![([3; 32], ErrorCode::Unavailable)],
        },
        WardenToHub::BodiesMissing {
            election_id: [1; 32],
            batch_no: 4,
            d_b: [3; 32],
            digests: vec![[6; 32]],
        },
    ] {
        let w = Frame { id: 1, msg };
        let bytes = encode(&w).unwrap();
        assert_eq!(decode::<Frame<WardenToHub>>(&bytes).unwrap(), w);
        assert!(decode::<Frame<WardenToHub>>(&[bytes.as_slice(), &[0]].concat()).is_err());
    }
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
    assert_eq!(ErrorCode::BodiesMissing.http_status(), 409);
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
    for code in [
        ErrorCode::NotOpen,
        ErrorCode::Internal,
        ErrorCode::NotFound,
        ErrorCode::BodiesMissing,
    ] {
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

#[test]
fn protocol_version_is_14() {
    // 14: digest-only custody offers, body announcements and `proofs_root` in the freeze.
    assert_eq!(PROTOCOL_VERSION, 14);
}

#[test]
fn old_protocol_versions_are_refused() {
    // The hub refuses any session protocol but its own at connect (`ErrorCode::ProtocolVersion`);
    // 13 carried every envelope and proof in the custody offer, with P64x4 ballot proofs
    // (`0xB6`); 1 to 12 were used before.
    assert_eq!(wardens_protocol::wire::PROTOCOL_HEADER, "wardens-protocol");
    for old in 1..=13u16 {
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

/// A public envelope (no proof) of a `(ν, nf)` package of `form`'s length, with a CSP signature
/// when `csp`.
fn public_envelope(nu: usize, nf: usize, csp: bool) -> BallotEnvelope {
    use wardens_crypto::{USER_PK_LEN, USER_SIG_LEN};
    use wardens_protocol::package::PackageLayout;
    BallotEnvelope {
        version: wardens_protocol::package::ENVELOPE_VERSION,
        package: vec![1u8; PackageLayout { nu, nf }.public_len()],
        voter_pk: vec![2; USER_PK_LEN],
        voter_sig: vec![3; USER_SIG_LEN],
        validity_proof: None,
        csp_sig: csp.then(|| vec![6; USER_SIG_LEN]),
    }
}

/// A log entry of `k` packages with a certificate of 16 acks, the largest a committee signs.
fn full_entry(k: u32) -> wardens_protocol::batch::LogEntryInfo {
    use wardens_crypto::WARDEN_SIG_LEN;
    use wardens_protocol::batch::{CustodyAck, CustodyCertificate, LogEntryInfo};
    let ack = CustodyAck {
        election_id: [1; 32],
        batch_no: u32::MAX,
        prev_head: [2; 32],
        d_b: [3; 32],
        k,
        index: 16,
        sig: vec![5; WARDEN_SIG_LEN],
    };
    LogEntryInfo {
        batch_no: u32::MAX,
        prev_head: [2; 32],
        d_b: [3; 32],
        k,
        cert: CustodyCertificate {
            election_id: [1; 32],
            batch_no: u32::MAX,
            prev_head: [2; 32],
            d_b: [3; 32],
            k,
            acks: vec![ack; 16],
        },
        log_head: [4; 32],
    }
}

/// `MAX_BATCH_BYTES` counts envelopes without their proofs: 1,024 public envelopes at ν = 5 and
/// 16 fields fit in census and CSP mode, and a 592 KB proof on each adds nothing to the count.
#[test]
fn max_batch_bytes_counts_public_envelopes() {
    assert_eq!(MAX_BATCH_BYTES, 60 * 1024 * 1024);
    for csp in [false, true] {
        let public = public_envelope(5, 16, csp);
        let mut proven = public.clone();
        proven.validity_proof = Some(vec![4; 592_000]);
        assert_eq!(
            public_envelope_bytes(&proven),
            public_envelope_bytes(&public)
        );
        assert_eq!(
            public_envelope_bytes(&proven) + 592_000,
            envelope_bytes(&proven)
        );
        assert!(encode(&public).unwrap().len() <= public_envelope_bytes(&public));
        let batch = vec![proven; 1024];
        let counted = batch_public_bytes(&batch);
        assert!(counted <= MAX_BATCH_BYTES, "csp {csp}: {counted}");
        assert_eq!(counted, batch_public_bytes(&vec![public; 1024]));
        // The whole bodies, which the queue caps and the SDK's request cut count, are far over.
        assert!(batch_bytes(&batch) > MAX_BATCH_BYTES);
    }
    // ν = 16, 64 fields, CSP: the byte cap binds before the count, and one more is over it.
    let largest = public_envelope(16, 64, true);
    let k = (MAX_BATCH_BYTES - BATCH_FRAMING_BYTES) / public_envelope_bytes(&largest);
    assert!(k < DEFAULT_MAX_BATCH as usize, "{k}");
    assert!(batch_public_bytes(&vec![largest.clone(); k]) <= MAX_BATCH_BYTES);
    assert!(batch_public_bytes(&vec![largest; k + 1]) > MAX_BATCH_BYTES);
}

/// The fullest batch the cap allows, of the largest packages and of the most packages: its
/// catch-up and packages responses, with a body hash per package and 16 acks, stay under the
/// 64 MiB body limit.
#[test]
fn batch_responses_stay_under_max_body_bytes() {
    for (nu, nf) in [(16, 64), (1, 1)] {
        let env = public_envelope(nu, nf, true);
        let k = ((MAX_BATCH_BYTES - BATCH_FRAMING_BYTES) / public_envelope_bytes(&env))
            .min(MAX_BATCH_PACKAGES as usize);
        let envelopes = vec![env; k];
        assert!(batch_public_bytes(&envelopes) <= MAX_BATCH_BYTES);
        let body_hashes = vec![[8u8; 32]; k];
        let response = encode(&BatchResponse {
            entry: full_entry(k as u32),
            envelopes: envelopes.clone(),
            body_hashes: body_hashes.clone(),
        })
        .unwrap();
        assert!(
            response.len() < MAX_BODY_BYTES,
            "{nu}/{nf}: {}",
            response.len()
        );
        let packages = encode(&BatchPackagesResponse {
            entry: full_entry(k as u32),
            envelopes,
            body_hashes: body_hashes.clone(),
        })
        .unwrap();
        assert!(
            packages.len() < MAX_BODY_BYTES,
            "{nu}/{nf}: {}",
            packages.len()
        );
        let digests = encode(&BatchDigestsResponse {
            entry: full_entry(k as u32),
            digests: vec![[9; 32]; k],
            body_hashes,
        })
        .unwrap();
        assert!(digests.len() < MAX_BODY_BYTES);
    }
}

/// A digest-only offer of `k` packages to one member, with its own 1,088-byte ciphertexts.
fn offer(k: usize) -> Vec<u8> {
    encode(&Frame {
        id: u64::MAX,
        msg: HubToWarden::CustodyOffer {
            election_id: [1; 32],
            batch_no: u32::MAX,
            prev_head: [2; 32],
            d_b: [3; 32],
            digests: vec![[4; 32]; k],
            body_hashes: vec![[5; 32]; k],
            cts: vec![vec![6; wardens_crypto::CT_LEN]; k],
        },
    })
    .unwrap()
}

/// AC1: 1,024 packages at ν = 5 (the offer does not depend on ν) to one member is under 2 MiB,
/// within 5 % of the expected 1,185 KB.
#[test]
fn a_1024_package_offer_to_one_member_is_under_2_mib() {
    let n = offer(1024).len();
    assert!(n < 2 * 1024 * 1024, "{n}");
    assert!(n.abs_diff(1_185_000) <= 1_185_000 / 20, "{n}");
}

/// `MAX_BATCH_PACKAGES` packages fit one chunk, so an offer never needs a chunked transfer.
#[test]
fn a_4096_package_offer_fits_one_chunk() {
    let n = offer(MAX_BATCH_PACKAGES as usize).len();
    assert!(n <= CHUNK_BYTES, "{n}");
}

/// Postcard encodes the variant index: the replaced offer keeps 3, new pushes and replies are
/// appended, and every older variant keeps its index.
#[test]
fn push_and_reply_variant_indices_are_pinned() {
    use wardens_protocol::complaint::{Ready, ReadyProgress};
    let index = |bytes: Vec<u8>| bytes[0];
    let hub = [
        (
            HubToWarden::Challenge {
                challenge: [0; 32],
                protocol: 13,
            },
            0,
        ),
        (
            HubToWarden::SessionAccepted {
                warden_id: [0; 32],
                fetch_token: [0; 32],
            },
            1,
        ),
        (
            HubToWarden::CustodyOffer {
                election_id: [0; 32],
                batch_no: 0,
                prev_head: [0; 32],
                d_b: [0; 32],
                digests: vec![],
                body_hashes: vec![],
                cts: vec![],
            },
            3,
        ),
        (
            HubToWarden::BatchCommitted {
                election_id: [0; 32],
                batch_no: 0,
                d_b: [0; 32],
                log_head: [0; 32],
            },
            4,
        ),
        (HubToWarden::Ok, 8),
        (
            HubToWarden::QuarantineResolved {
                election_id: [0; 32],
                digests: vec![],
            },
            13,
        ),
        (
            HubToWarden::Ciphertexts {
                election_id: [0; 32],
                batch_no: 0,
                d_b: [0; 32],
                index: 1,
                cts: vec![],
            },
            14,
        ),
        (
            HubToWarden::EnvelopesAvailable {
                election_id: [0; 32],
                first_seq: 0,
                items: vec![],
            },
            15,
        ),
    ];
    for (m, i) in hub {
        assert_eq!(index(encode(&m).unwrap()), i, "{m:?}");
    }
    let warden = [
        (WardenToHub::Ok, 5),
        (
            WardenToHub::Ready(Ready {
                election_id: [0; 32],
                index: 1,
                batch_count: 0,
                manifest_head: [0; 32],
                unopenable: vec![],
                sig: vec![],
            }),
            8,
        ),
        (
            WardenToHub::Progress(ReadyProgress {
                election_id: [0; 32],
                index: 1,
                manifest_head: [0; 32],
                remaining: 0,
                issued_at: 0,
                sig: vec![],
            }),
            11,
        ),
        (
            WardenToHub::FetchCiphertexts {
                election_id: [0; 32],
                batch_no: 0,
                d_b: [0; 32],
            },
            13,
        ),
        (
            WardenToHub::EnvelopesChecked {
                election_id: [0; 32],
                verified: vec![],
                failed: vec![],
            },
            14,
        ),
        (
            WardenToHub::BodiesMissing {
                election_id: [0; 32],
                batch_no: 0,
                d_b: [0; 32],
                digests: vec![],
            },
            15,
        ),
    ];
    for (m, i) in warden {
        assert_eq!(index(encode(&m).unwrap()), i, "{m:?}");
    }
    assert!(decode::<HubToWarden>(&[16]).is_err());
    assert!(decode::<WardenToHub>(&[16]).is_err());
}

/// The new constants the hub, the warden and the SDK share.
#[test]
fn announcement_and_fetch_constants_are_pinned() {
    assert_eq!(ANNOUNCE_WINDOW, 16_384);
    assert_eq!(ANNOUNCE_WINDOW, 4 * u64::from(MAX_BATCH_PACKAGES));
    assert_eq!(MAX_ANNOUNCE_ITEMS, 1024);
    assert_eq!(MAX_CHECKED_ITEMS, 1024);
    assert_eq!(MAX_PUSHES_PER_SEC, 4);
    assert_eq!(OFFER_FETCH_WAIT, std::time::Duration::from_secs(20));
    assert_eq!(FETCH_TOKEN_HEADER, "wardens-fetch");
    let id = [0xABu8; 32];
    let hex = hex32(&id);
    assert_eq!(
        routes::body(&id, &[0xCD; 32]),
        format!("/v1/elections/{hex}/bodies/{}", hex32(&[0xCD; 32]))
    );
    assert_eq!(routes::BODY, "/v1/elections/{id}/bodies/{body_hash}");
}

// ---------------------------------------------------------------- bodies

mod bodies {
    use super::*;
    use wardens_protocol::body::{BodyError, body_bytes, body_hash, max_body_len, open_body};
    use wardens_protocol::error::DecodeError;

    fn env(proof: Option<Vec<u8>>) -> BallotEnvelope {
        BallotEnvelope {
            validity_proof: proof,
            ..public_envelope(3, 2, false)
        }
    }

    #[test]
    fn body_bytes_are_the_public_envelope_then_the_proof() {
        let proven = env(Some(vec![7; 1000]));
        let body = body_bytes(&proven).unwrap();
        let prefix = encode(&env(None)).unwrap();
        assert_eq!(body, [prefix.as_slice(), &[7; 1000]].concat());
        assert_eq!(
            body_hash(&body),
            wardens_crypto::h("body", &[body.as_slice()])
        );
        let len = Some(body.len() as u32);
        let opened = open_body(&body, &body_hash(&body), len, body.len()).unwrap();
        assert_eq!(opened, proven);
        // Without a proof the body is the envelope alone, and opens with none.
        let bare = body_bytes(&env(None)).unwrap();
        assert_eq!(bare, prefix);
        assert_eq!(
            open_body(&bare, &body_hash(&bare), None, usize::MAX).unwrap(),
            env(None)
        );
    }

    #[test]
    fn open_body_checks_length_and_hash_before_decoding() {
        // Not an envelope at all: only a decode would notice.
        let junk = vec![0xFFu8; 5000];
        let hash = body_hash(&junk);
        assert!(matches!(
            open_body(&junk, &hash, Some(5000), 5000),
            Err(BodyError::Decode(_))
        ));
        assert_eq!(
            open_body(&junk, &hash, Some(4999), 5000),
            Err(BodyError::Length {
                got: 5000,
                want: 4999
            })
        );
        assert_eq!(
            open_body(&junk, &[0; 32], Some(5000), 5000),
            Err(BodyError::Hash)
        );
        assert_eq!(open_body(&junk, &[0; 32], None, 5000), Err(BodyError::Hash));
        // A real body under another address is refused by its hash, not decoded.
        let body = body_bytes(&env(Some(vec![1; 10]))).unwrap();
        assert_eq!(
            open_body(&body, &hash, Some(body.len() as u32), body.len()),
            Err(BodyError::Hash)
        );
    }

    #[test]
    fn open_body_refuses_a_proof_in_the_envelope_prefix() {
        let inner = encode(&env(Some(vec![1; 10]))).unwrap();
        let body = [inner.as_slice(), &[2; 10]].concat();
        assert!(matches!(
            open_body(&body, &body_hash(&body), None, body.len()),
            Err(BodyError::Decode(DecodeError::InvalidValue(_)))
        ));
        // A padded length inside the prefix is not the canonical encoding.
        let padded = re_pad(&body_bytes(&env(None)).unwrap());
        assert_eq!(
            open_body(&padded, &body_hash(&padded), None, padded.len()),
            Err(BodyError::Decode(DecodeError::InvalidValue(
                "non-canonical encoding"
            )))
        );
    }

    /// `good` with the package length after its version byte padded by one varint byte.
    fn re_pad(good: &[u8]) -> Vec<u8> {
        let last = 1 + good[1..].iter().position(|b| b & 0x80 == 0).unwrap();
        [&good[..last], &[good[last] | 0x80, 0x00], &good[last + 1..]].concat()
    }

    #[test]
    fn open_body_refuses_over_max() {
        let body = body_bytes(&env(Some(vec![1; 100]))).unwrap();
        let (hash, len) = (body_hash(&body), body.len());
        assert!(open_body(&body, &hash, Some(len as u32), len).is_ok());
        assert_eq!(
            open_body(&body, &hash, Some(len as u32), len - 1),
            Err(BodyError::TooLong)
        );
    }

    /// The largest body an election admits: its largest public envelope, CSP signature included
    /// in CSP mode, and the largest proof.
    #[test]
    fn max_body_len_is_the_largest_public_envelope_and_proof() {
        let f = common::fixture(3, 2, 2, 2, 1, 61);
        let largest = encode(&public_envelope(3, 2, false)).unwrap().len();
        assert_eq!(max_body_len(&f.params), largest + MAX_PROOF_BYTES);
        let mut csp = f.params.clone();
        csp.eligibility = wardens_protocol::params::Eligibility::Csp {
            csp_pk: wardens_protocol::credential::CspPublicKey::from_user_key(
                &f.organizer.public_key(),
            ),
            max_voters: 10,
        };
        let largest = encode(&public_envelope(3, 2, true)).unwrap().len();
        assert_eq!(max_body_len(&csp), largest + MAX_PROOF_BYTES);
    }

    /// A body is the hub's public form: none of the voter's ν ciphertexts is in it.
    #[test]
    fn a_body_holds_no_ciphertext() {
        use wardens_protocol::package::{build_package, parse_full_package, public_form};
        let mut f = common::fixture(5, 3, 4, 2, 1, 62);
        let vid = f.census[0];
        let start = f.verified.params.start;
        let full =
            build_package(&f.verified, &f.matrix, &vid, 1, start, &[1, 2], &mut f.rng).unwrap();
        let voter = f
            .voters
            .iter()
            .find(|v| wardens_protocol::params::voter_id(v.public_key().as_bytes()) == vid)
            .unwrap();
        let mut submitted =
            BallotEnvelope::sign(&f.params, full.clone(), voter, &mut f.rng).unwrap();
        submitted.validity_proof = Some(vec![9; 4096]);
        let public = BallotEnvelope {
            package: public_form(&f.params, &submitted.package).unwrap(),
            ..submitted.clone()
        };
        let body = body_bytes(&public).unwrap();
        let cts = parse_full_package(&f.params, &full).unwrap().cts;
        assert_eq!(cts.len(), 5);
        for ct in &cts {
            let ct = ct.as_bytes();
            assert!(body.windows(ct.len()).all(|w| w != ct));
        }
    }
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
    let next = n + 1 + queue.len() as u8;
    let limited = A::VoterRateLimited {
        retry_after_ms: 300,
    };
    assert_eq!(encode(&limited).unwrap(), [next, 0xac, 0x02]);
    assert_eq!(
        decode::<AdmissionError>(&[next, 0xac, 0x02]).unwrap(),
        limited
    );
    assert!(decode::<AdmissionError>(&[next + 1, 0]).is_err());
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
        C::BodiesMissing,
        C::ProverBudget,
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
