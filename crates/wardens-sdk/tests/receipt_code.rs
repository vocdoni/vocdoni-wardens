//! The verification code: round trip, strict decoding and resolution against the hub's params.
mod common;

use std::collections::HashMap;
use std::time::Duration;

use common::{election, serve, static_routes};
use wardens_protocol::wire::{ElectionInfo, encode, routes};
use wardens_sdk::{HubClient, ReceiptCode, ReceiptCodeError, SdkError, resolve_receipt_code};

fn code() -> ReceiptCode {
    ReceiptCode {
        election_id: [0xE1; 32],
        pkg_digest: [0xD2; 32],
        params_digest: [0xA3; 32],
    }
}

#[test]
fn a_code_is_130_url_safe_characters_and_round_trips() {
    let c = code();
    let s = c.encode();
    assert_eq!(s.len(), 130);
    assert!(
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert_eq!(ReceiptCode::decode(&s).unwrap(), c);
    assert_eq!(ReceiptCode::decode(&format!(" \n{s}\t ")).unwrap(), c);
    assert_eq!(c.to_bytes()[0], 0x01);
}

#[test]
fn decoding_is_strict() {
    let s = code().encode();
    assert_eq!(
        ReceiptCode::decode(&s[..129]),
        Err(ReceiptCodeError::Length)
    );
    assert_eq!(
        ReceiptCode::decode(&format!("{s}A")),
        Err(ReceiptCodeError::Length)
    );
    assert_eq!(
        ReceiptCode::decode(&format!("{}==", &s[..128])),
        Err(ReceiptCodeError::Alphabet)
    );
    let std_alphabet = format!("+{}", &s[1..]);
    assert_eq!(
        ReceiptCode::decode(&std_alphabet),
        Err(ReceiptCodeError::Alphabet)
    );
    // The last character carries 2 data bits and 4 zero bits: any of those set is refused.
    let mut last = s.clone().into_bytes();
    let i = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        .iter()
        .position(|&a| a == last[129])
        .unwrap();
    last[129] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[i | 1];
    assert_eq!(
        ReceiptCode::decode(std::str::from_utf8(&last).unwrap()),
        Err(ReceiptCodeError::TrailingBits)
    );
    let mut v2 = code().to_bytes();
    v2[0] = 0x02;
    let other = ReceiptCode::decode(&encode_raw(&v2));
    assert_eq!(other, Err(ReceiptCodeError::Version(2)));
    // The same bytes with version 1 decode: the refusal above is the version's.
    v2[0] = 0x01;
    assert!(ReceiptCode::decode(&encode_raw(&v2)).is_ok());
}

/// base64url without padding of any 97 bytes, as a hostile encoder would write them.
fn encode_raw(b: &[u8; 97]) -> String {
    let c = ReceiptCode {
        election_id: b[1..33].try_into().unwrap(),
        pkg_digest: b[33..65].try_into().unwrap(),
        params_digest: b[65..97].try_into().unwrap(),
    };
    let mut s = c.encode();
    if b[0] != 1 {
        // The first character holds the version's top 6 bits: 0x02 -> 'A', then 0b10 in the next.
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let second = alphabet.iter().position(|&a| a == s.as_bytes()[1]).unwrap();
        let fixed = (second & 0x0F) | (usize::from(b[0] & 0x03) << 4);
        s.replace_range(1..2, &(alphabet[fixed] as char).to_string());
    }
    s
}

#[tokio::test]
async fn a_code_resolves_to_the_hubs_params_only_when_its_digest_matches() {
    let e = election();
    let id = e.params.election_id;
    let info = ElectionInfo {
        params: e.params.clone(),
        organizer_sig: e.organizer_sig.clone(),
        state: wardens_protocol::state::ElectionState::Finished,
        key_set: None,
        batch_count: 0,
        log_head: None,
        close_sig: None,
    };
    let mut routes_map = HashMap::new();
    routes_map.insert(
        format!("GET {}", routes::election(&id)),
        (200, encode(&info).unwrap()),
    );
    let url = serve(static_routes(routes_map)).await;
    let client = HubClient::new(&url, Duration::from_secs(5)).unwrap();
    let good = ReceiptCode::new(&e.params, &[9; 32]);
    let got = resolve_receipt_code(&client, &ReceiptCode::decode(&good.encode()).unwrap())
        .await
        .unwrap();
    assert_eq!(got, e.params);
    let mut other = good;
    other.params_digest[0] ^= 1;
    assert!(matches!(
        resolve_receipt_code(&client, &other).await,
        Err(SdkError::ReceiptCodeParams)
    ));
}
