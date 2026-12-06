//! Known answers for the hidden-revote identifiers (spec "Identifiers and formats"). Every
//! expected value comes from Python `hashlib.shake_256`, not from this code.
use wardens_crypto::{
    SharedKey, flag_key, flag_pad, flag_tag, handle, voter_id_from_secret, zero_handle,
};

fn seq(start: u8) -> [u8; 32] {
    core::array::from_fn(|i| start + i as u8)
}

#[test]
fn voter_id_known_answers() {
    assert_eq!(
        hex::encode(voter_id_from_secret(&[0x55; 32])),
        "7b327064b64d4e6899ab5535a016aac2288b05c4d96159462049362a23c8789a"
    );
    assert_eq!(
        hex::encode(voter_id_from_secret(&seq(0))),
        "76c7b3eea327998c1744dd7aa2a46925a872d4e211e9712c197c0a4bc254b4e9"
    );
}

#[test]
fn handle_known_answers() {
    let vid = voter_id_from_secret(&[0x55; 32]);
    assert_eq!(
        hex::encode(handle(&[0x11; 32], &vid, &[0x66; 32])),
        "4407b86e980a7baead85efb474c910e020edcfa4e6d6f70f07648330f381c089"
    );
    assert_eq!(
        hex::encode(handle(&seq(32), &seq(64), &seq(96))),
        "65d9685158a293276e41cf05bb9539a6bd243520b004ab47b9e727bbbf69e011"
    );
}

#[test]
fn flag_tag_known_answers() {
    assert_eq!(
        hex::encode(flag_tag(3, &[0x77; 32])),
        "e107a5c3a51f642e09cab8f143d65331dd2c7fddc68949bd5875baa2cb7b33e1"
    );
    assert_eq!(
        hex::encode(flag_tag(1, &seq(0))),
        "657ee2ac5e430b5491a403ee3a95473107997be49eac883c325babba4fa2be96"
    );
}

#[test]
fn handle_depends_on_every_input() {
    let base = handle(&seq(32), &seq(64), &seq(96));
    let mut other = seq(0);
    other[31] ^= 1;
    assert_ne!(handle(&other, &seq(64), &seq(96)), base);
    assert_ne!(handle(&seq(32), &other, &seq(96)), base);
    assert_ne!(handle(&seq(32), &seq(64), &other), base);
    assert_ne!(flag_tag(2, &seq(0)), flag_tag(1, &seq(0)));
}

#[test]
fn flag_key_known_answers() {
    let ss = SharedKey::from_bytes([0x88; 32]);
    assert_eq!(
        hex::encode(*flag_key(2, &ss, &[0x11; 32])),
        "86332aab475f26af391ccbe24dfcf71728a4201f924b1e485091b8a5c3f1aea5"
    );
    let ss = SharedKey::from_bytes(seq(0));
    assert_eq!(
        hex::encode(*flag_key(5, &ss, &seq(32))),
        "15db58cc3d5bc44dc17b1290425d9808745e3a1fbdad79ea5ada6d6ee988707b"
    );
}

#[test]
fn flag_pad_known_answers() {
    let kf = [0x77; 32];
    for (i, k, want) in [
        (1u8, 0u64, 0x962cbb24df82dc57u64),
        (1, 7, 0xf96038cb7ac75068),
        (1, 8, 0x9bf2d568dea7818b),
        (3, 12345, 0x9a712397a44585cf),
        (16, 65535, 0xbde7e3dc8215dfbd),
    ] {
        assert_eq!(flag_pad(i, &kf, k).value(), want, "i {i} k {k}");
    }
    assert_eq!(flag_pad(2, &seq(0), 9).value(), 0x601a510ecd998376);
}

#[test]
fn zero_handle_known_answers() {
    assert_eq!(
        hex::encode(zero_handle(&[0x11; 32], 3)),
        "adaf53ee2c26ec843e1bee5c02f4c691dbc317664d759a574133d366ce3ce97c"
    );
    assert_eq!(
        hex::encode(zero_handle(&seq(0), 1)),
        "33f34ccd9f6a784928ef9eae0033d60be6a504c719ce1fd10833cc5af178a465"
    );
}
