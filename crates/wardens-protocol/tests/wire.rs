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
            packages: vec![vec![9; 10]],
            proofs: vec![vec![8; 3]],
        },
        HubToWarden::TallyStart {
            manifest: FinalManifest {
                election_id: [1; 32],
                batch_count: 0,
                manifest_head: [4; 32],
            },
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
            opening: None,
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
