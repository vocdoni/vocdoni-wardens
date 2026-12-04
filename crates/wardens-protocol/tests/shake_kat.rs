//! AC1: known-answer vectors for the ballot context, the SHAKE256 mask stream and the share
//! commitment. The SHAKE rows were checked against Python `hashlib.shake_256`; nf 2, 8, 9 and
//! 16 cover one and two absorb and squeeze blocks.
use wardens_crypto::{Fp, P, SharedKey, ballot_ctx, mask_stream};
use wardens_protocol::package::share_commit;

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

fn fps(values: impl IntoIterator<Item = u64>) -> Vec<Fp> {
    values
        .into_iter()
        .map(|v| Fp::from_canonical(v).unwrap())
        .collect()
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

/// `(index, shares, mask[0], mask[nf-1], h)` from the plan's KAT table.
fn rows() -> Vec<(u8, Vec<Fp>, u64, u64, &'static str)> {
    vec![
        (
            1,
            fps([1, 2]),
            0xa240dc8923f08d4f,
            0xb36aa1a6badbb5e9,
            "2bfddfed31eb94364b41a248f167a6578da0c20aea78382fb9b7ab6bd834089c",
        ),
        (
            16,
            fps([P - 1; 8]),
            0x865d7d0ec6a06e06,
            0xa75aa149ab69d62f,
            "7e95071e12b4fe20e4e4b58a9f3d2070cdfa6739f99a8f91f1f6338d28948324",
        ),
        (
            5,
            fps(1..=9),
            0x78cdd90d2d18fffb,
            0x74c5e8e4387ac516,
            "80eebd00f8aff22f9c9177a232b6d9935bc76f3a3223534e42816e63f4566446",
        ),
        (
            3,
            fps(1..=16),
            0x2ff72c65951ea26b,
            0xe09ab9fb17119efd,
            "e729aa7af490defd00ed90c5a04ff15c5d521bbf7bad211490b5103a7d1d119e",
        ),
    ]
}

#[test]
fn mask_and_commitment_known_answers() {
    let (k, ctx) = (key(), ctx());
    for (index, shares, first, last, h) in rows() {
        let nf = shares.len();
        let mask = mask_stream(&k, &ctx, index, nf);
        assert_eq!(mask.len(), nf);
        assert_eq!(mask[0].value(), first, "mask_0 i {index} nf {nf}");
        assert_eq!(mask[nf - 1].value(), last, "mask_last i {index} nf {nf}");
        assert_eq!(
            hex::encode(share_commit(&ctx, index, &shares, &k)),
            h,
            "h i {index} nf {nf}"
        );
    }
}

#[test]
fn shorter_mask_is_a_prefix() {
    let (k, ctx) = (key(), ctx());
    let long = mask_stream(&k, &ctx, 3, 16);
    assert_eq!(mask_stream(&k, &ctx, 3, 4)[..], long[..4]);
}
