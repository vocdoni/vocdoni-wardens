//! AC1: known-answer vectors for the ballot context and the per-warden SHAKE256 stream (masks and
//! `h_i`). The stream values come from Python `hashlib.shake_256`, not from this code; nf 1..16
//! cover one, two and three squeeze blocks and both block boundaries.
use wardens_crypto::{SharedKey, ballot_ctx, shake_header, warden_stream};

const EID: [u8; 32] = [0x11; 32];
const VOTER_ID: [u8; 32] = [0x22; 32];
const NONCE: [u8; 32] = [0x33; 32];
const CTX: &str = "22570d8aba51b9577bae3e17a409ef441cdcaf9a00062e0a8df68b43e6f453b8";

fn key() -> SharedKey {
    SharedKey::from_bytes([0x44; 32])
}

fn ctx() -> [u8; 32] {
    ballot_ctx(&EID, &VOTER_ID, &NONCE)
}

#[test]
fn ballot_ctx_known_answer() {
    assert_eq!(hex::encode(ctx()), CTX);
    // Independent of `wardens_crypto::h`: BLAKE3 derive-key with the context spelled out.
    let direct = blake3::derive_key(
        "vocdoni-wardens v1 ballot-ctx",
        &[EID, VOTER_ID, NONCE].concat(),
    );
    assert_eq!(ctx(), direct);
}

#[test]
fn ballot_ctx_depends_on_every_field() {
    let base = ctx();
    let mut other = [0x11; 32];
    other[31] ^= 1;
    assert_ne!(ballot_ctx(&other, &VOTER_ID, &NONCE), base);
    assert_ne!(ballot_ctx(&EID, &other, &NONCE), base);
    assert_ne!(ballot_ctx(&EID, &VOTER_ID, &other), base);
}

const H_1: &str = "ffb666da540be97260b8072d0666635c6ef93f4260994242b2d2ea708c9ac6c2";
const H_3: &str = "d14552f1805bfb791308e24f907e3f93c5b6c8fea31dc3895a25610476f07d53";

/// Mask fields 0..16 of warden 1, from Python `hashlib.shake_256`.
const MASK_1: [u64; 16] = [
    0x00d5eaec5163a4b1,
    0x5ef4c7b7dde555c2,
    0xf4045625dd3775c2,
    0x88d7fa0e0a7ebf52,
    0x4722b73f367e669c,
    0x92f940de82e636b5,
    0x74bd2a675852e071,
    0x29f2e34866535ec3,
    0xa3ac65f4179fbee7,
    0x4c24efac7c9ce2d4,
    0x4ddc88ce718ba50b,
    0x1c06e23176d7521b,
    0x913185162cfba2b3,
    0x1cfe30f4c0dc7a37,
    0x71296c049f391639,
    0xf0c419d5c49b6703,
];

/// `(field, value)` of warden 3, from the same script.
const MASK_3: [(usize, u64); 4] = [
    (0, 0x393384c94b1f728a),
    (5, 0xc1d7d25a6ca439c3),
    (6, 0x440526d8cade643a),
    (15, 0x06380a51a1d7766f),
];

#[test]
fn header_is_v3_stream_kind() {
    assert_eq!(shake_header(7), [0x76, 0x02, 0x04, 0x07]);
}

#[test]
fn stream_known_answers_for_every_block_count() {
    let (k, ctx) = (key(), ctx());
    for nf in [1usize, 2, 6, 7, 8, 14, 15, 16] {
        let (h, mask) = warden_stream(&k, &ctx, 1, nf);
        assert_eq!(hex::encode(h), H_1, "h at nf {nf}");
        let got: Vec<u64> = mask.iter().map(|m| m.value()).collect();
        assert_eq!(got, MASK_1[..nf], "warden 1 nf {nf}");
    }
    let (h, mask) = warden_stream(&k, &ctx, 3, 16);
    assert_eq!(hex::encode(h), H_3);
    for (f, want) in MASK_3 {
        assert_eq!(mask[f].value(), want, "warden 3 field {f}");
    }
}

#[test]
fn field_6_starts_block_1() {
    // Contiguous squeezing would read field 6 across the block 0/1 boundary.
    let (_, mask) = warden_stream(&key(), &ctx(), 1, 7);
    assert_ne!(mask[6].value(), 0xca3aff316f78913f);
}

#[test]
fn shorter_mask_is_a_prefix() {
    let (k, ctx) = (key(), ctx());
    let (h_long, long) = warden_stream(&k, &ctx, 3, 16);
    let (h_short, short) = warden_stream(&k, &ctx, 3, 4);
    assert_eq!(short[..], long[..4]);
    assert_eq!(h_short, h_long);
}
