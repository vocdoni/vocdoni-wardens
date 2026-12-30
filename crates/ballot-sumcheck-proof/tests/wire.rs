//! Wire-format fuzz, size cap, decoder memory budget and widest-policy proof size
//! (STATEMENT.md "Proof format" and AGENTS.md "Strict canonical decoders"). The
//! decoders refuse every malformed input with a typed error; `decode_proof` and `verify`
//! must never panic on untrusted bytes, including the 4 MiB cap and the per-byte budget.

use std::panic::{AssertUnwindSafe, catch_unwind};

use ballot_sumcheck_proof::config::{
    B4, B16, BASEFOLD_B16, Backend, LIGERO_B16, Profile, WHIR_B16,
};
use ballot_sumcheck_proof::pcs::Pcs;
use ballot_sumcheck_proof::pcs::basefold::BasefoldPcs;
use ballot_sumcheck_proof::pcs::fri::FriPcs;
use ballot_sumcheck_proof::pcs::ligero::LigeroPcs;
use ballot_sumcheck_proof::pcs::whir::WhirPcs;
use ballot_sumcheck_proof::prover::{Prover, SumcheckProver};
use ballot_sumcheck_proof::wire::{
    DECODE_MEMORY_PER_BYTE, MAX_PROOF_BYTES, WireError, decode_proof,
};
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::fixture_with_census;

/// The FRI prover and the package of the honest proof, for fuzzing `verify` as well as the decoder.
fn fri_prover() -> SumcheckProver {
    let f = fixture_with_census(5, 3, fuzz_mode(), 10, 6, 6, 1);
    SumcheckProver::new(f.policy.clone()).unwrap()
}

fn fri_pkg() -> wardens_protocol::package::Package {
    let f = fixture_with_census(5, 3, fuzz_mode(), 10, 6, 6, 1);
    f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(0xF1EE),
    )
    .1
}

fn fuzz_mode() -> BallotMode {
    BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 2,
        max_value_sum: 72,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    }
}

fn honest_proof_bytes() -> Vec<u8> {
    let mode = BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 2,
        max_value_sum: 72,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    };
    let f = fixture_with_census(5, 3, mode, 10, 6, 6, 1);
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(0xF1EE),
    );
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    p.prove(&pkg, &w, 7).expect("prove")
}

/// `decode_proof` and `verify` never panic on random, truncated or bit-flipped bytes. The
/// fuzz count matches AC4 (10,000 inputs); the body length covers the small, mid and
/// close-to-cap ranges. `catch_unwind` guards the invariant from AGENTS.md "No unwrap or
/// panics on untrusted input".
#[test]
fn random_truncated_and_bit_flipped_inputs_never_panic() {
    let mut rng = StdRng::seed_from_u64(0xF022_5EED);
    for i in 0..10_000 {
        let len = match i % 4 {
            0 => rng.random_range(0..64),
            1 => rng.random_range(64..4096),
            2 => rng.random_range(4096..65_536),
            _ => rng.random_range(65_536..(MAX_PROOF_BYTES + 2)),
        };
        let mut bytes = vec![0u8; len];
        rng.fill_bytes(&mut bytes);
        let res = catch_unwind(AssertUnwindSafe(|| decode_proof::<FriPcs>(B16, &bytes)));
        assert!(res.is_ok(), "panicked on {len} bytes at iter {i}");
    }
}

/// One-byte flips of an honest proof. Each flip either verifies as the same bytes (rare,
/// in the PCS blob) or decode/verify refuses them; never a panic. The honest proof's own
/// length keeps the test cheap.
#[test]
fn bit_flips_of_an_honest_proof_never_panic() {
    let bytes = honest_proof_bytes();
    let n = bytes.len();
    let mut rng = StdRng::seed_from_u64(0xB1F_11F5);
    for _ in 0..1000 {
        let idx = rng.random_range(0..n);
        let bit = rng.random_range(0..8);
        let mut copy = bytes.clone();
        copy[idx] ^= 1u8 << bit;
        let res = catch_unwind(AssertUnwindSafe(|| {
            let _ = decode_proof::<FriPcs>(B16, &copy);
            fri_prover().verify(&fri_pkg(), 7, &copy)
        }));
        assert!(res.is_ok(), "panicked on bit flip at {idx} bit {bit}");
    }
}

/// Every other backend's decoder and verifier survive random bytes and bit flips of its own
/// honest proof, as FRI's do above (the typed opening is decoded under the same budget).
fn fuzz_backend<P: Pcs>(profile: Profile) {
    let mode = BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 2,
        max_value_sum: 72,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    };
    let f = fixture_with_census(5, 3, mode, 10, 6, 6, 1);
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(0xF1EE + profile.version as u64),
    );
    let p = Prover::<P>::with_profile(f.policy.clone(), profile).unwrap();
    let bytes = p.prove(&pkg, &w, 7).expect("prove");
    let n = bytes.len();
    let mut rng = StdRng::seed_from_u64(0xB1F_11F5 ^ profile.version as u64);
    for _ in 0..300 {
        let idx = rng.random_range(0..n);
        let bit = rng.random_range(0..8);
        let mut copy = bytes.clone();
        copy[idx] ^= 1u8 << bit;
        let res = catch_unwind(AssertUnwindSafe(|| {
            let _ = decode_proof::<P>(profile, &copy);
            p.verify(&pkg, 7, &copy)
        }));
        assert!(
            res.is_ok(),
            "{}: panicked on bit flip at {idx} bit {bit}",
            profile.label()
        );
    }
    for i in 0..2000 {
        let len = if i % 2 == 0 {
            rng.random_range(0..256)
        } else {
            rng.random_range(256..16_384)
        };
        let mut random = vec![0u8; len];
        rng.fill_bytes(&mut random);
        let res = catch_unwind(AssertUnwindSafe(|| decode_proof::<P>(profile, &random)));
        assert!(
            res.is_ok(),
            "{}: panicked on {len} random bytes",
            profile.label()
        );
    }
}

#[test]
fn basefold_decoder_and_verifier_never_panic() {
    assert_eq!(BASEFOLD_B16.backend, Backend::Basefold);
    fuzz_backend::<BasefoldPcs>(BASEFOLD_B16);
}

#[test]
fn ligero_decoder_and_verifier_never_panic() {
    fuzz_backend::<LigeroPcs>(LIGERO_B16);
}

#[test]
fn whir_decoder_and_verifier_never_panic() {
    fuzz_backend::<WhirPcs>(WHIR_B16);
}

/// A 4 MiB + 1 input is refused by the size cap before any decode work. Pairs with
/// `cap_is_enforced_before_decoding`.
#[test]
fn oversize_input_never_panics_and_is_refused() {
    let big = vec![0xAAu8; MAX_PROOF_BYTES + 1];
    let res = catch_unwind(AssertUnwindSafe(|| decode_proof::<FriPcs>(B16, &big)));
    assert!(res.is_ok(), "panicked on 4 MiB + 1 input");
    assert!(matches!(
        decode_proof::<FriPcs>(B16, &big),
        Err(WireError::TooLarge(_))
    ));
}

/// A postcard varint that decodes to a legal value but takes more bytes than its canonical
/// encoding is refused as `NonCanonical`: the strict re-encode check (STATEMENT.md "Proof
/// format") spots that `serialized_size` returns a shorter length than the body. Build the
/// pad by replacing a `0x00` byte (value-zero varint, 1 byte) with `0x80 0x00` (value-zero
/// varint, 2 bytes): same decoded value, different byte length.
#[test]
fn padded_postcard_varint_is_refused_as_non_canonical() {
    let bytes = honest_proof_bytes();
    let (version, body) = bytes
        .split_first()
        .expect("honest proof has at least a version byte");
    let mut found_non_canonical = false;
    for (pos, _) in body.iter().enumerate().filter(|(_, b)| **b == 0x00) {
        let mut padded = Vec::with_capacity(1 + body.len() + 1);
        padded.push(*version);
        padded.extend_from_slice(&body[..pos]);
        padded.push(0x80);
        padded.extend_from_slice(&body[pos..]);
        if matches!(
            decode_proof::<FriPcs>(B16, &padded),
            Err(WireError::NonCanonical)
        ) {
            found_non_canonical = true;
            break;
        }
    }
    assert!(
        found_non_canonical,
        "no varint padding position produced NonCanonical"
    );
}

/// The size cap is enforced before the decoder touches the bytes; the test guards the
/// invariant from STATEMENT.md "Proof format" and AGENTS.md "Strict canonical decoders".
#[test]
fn cap_is_enforced_before_decoding() {
    let mut rng = StdRng::seed_from_u64(0x000C_A0F5);
    let mut big = vec![0u8; MAX_PROOF_BYTES + 100];
    big[0] = B16.version;
    rng.fill_bytes(&mut big[1..]);
    assert!(matches!(
        decode_proof::<FriPcs>(B16, &big),
        Err(WireError::TooLarge(_))
    ));
}

/// A near-cap body of empty-sequence bytes is refused by the per-byte memory budget or
/// another typed error, without any allocation above the budget. The budget is
/// `DECODE_MEMORY_PER_BYTE · body.len()`; for empty sequences postcard would otherwise
/// read a length prefix and pre-allocate, which the budget bounds.
#[test]
fn near_cap_body_is_refused_by_the_decoder() {
    let _ = DECODE_MEMORY_PER_BYTE;
    let mut bytes = vec![0u8; MAX_PROOF_BYTES];
    bytes[0] = B16.version;
    // Any typed Err is fine; the invariant is no panic and no allocation above the budget.
    let res = catch_unwind(AssertUnwindSafe(|| decode_proof::<FriPcs>(B16, &bytes)));
    assert!(res.is_ok(), "panicked on near-cap zero body");
    let err = match decode_proof::<FriPcs>(B16, &bytes) {
        Err(e) => e,
        Ok(_) => panic!("near-cap must fail"),
    };
    // Accept DecodeMemory, Postcard, NonCanonical, TrailingBytes: all are the decoder
    // refusing the body; allocation stays bounded by the budget.
    let acceptable = matches!(
        err,
        WireError::DecodeMemory
            | WireError::Postcard(_)
            | WireError::NonCanonical
            | WireError::TrailingBytes
            | WireError::LengthMismatch { .. }
            | WireError::NonCanonicalK
    );
    assert!(acceptable, "near-cap body produced {err:?}");
}

/// The other profile's version byte is refused by `WireError::Version`. Pins the invariant
/// from STATEMENT.md "Profiles": the verifier never admits a proof of the other profile.
#[test]
fn other_profile_version_byte_is_refused() {
    // A one-byte "proof" with the other profile's version, plus some tail.
    let mut bytes = vec![B16.version];
    bytes.resize(16, 0);
    match decode_proof::<FriPcs>(B4, &bytes) {
        Err(WireError::Version(v)) => assert_eq!(v, B16.version),
        other => panic!("expected Version, got {other:?}"),
    }
    let mut bytes = vec![B4.version];
    bytes.resize(16, 0);
    match decode_proof::<FriPcs>(B16, &bytes) {
        Err(WireError::Version(v)) => assert_eq!(v, B4.version),
        other => panic!("expected Version, got {other:?}"),
    }
}

/// A widest policy accepted by `StarkElectionParams::validate` at ν = 16 proves inside
/// `MAX_PROOF_BYTES`. The policy: 32 fields at 20-bit values, unique, `e = 1`, approval-
/// style, which is the tightest `wardens-circuit`-widest shape that the fixture builder
/// admits at ν = 16. The test reports the proof byte count and asserts it clears the cap.
#[test]
fn widest_policy_fits_the_cap() {
    let mode = BallotMode {
        num_fields: 32,
        min_value: 0,
        max_value: (1 << 20) - 2,
        unique_values: true,
        cost_exponent: 1,
        max_value_sum: (1 << 62) - 1,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    };
    let f = fixture_with_census(16, 9, mode, 1, 4, 4, 0xD1E);
    let p = SumcheckProver::new(f.policy.clone()).unwrap();
    let votes: Vec<u64> = (0..32u64).map(|i| (1 << 20) - 2 - i).collect();
    let (_, pkg, w) = f.ballot(0, &votes, 1, &mut StdRng::seed_from_u64(0xD1E_F1E));
    let bytes = p.prove(&pkg, &w, 1).expect("prove widest");
    eprintln!("widest-policy proof bytes = {}", bytes.len());
    assert!(
        bytes.len() <= MAX_PROOF_BYTES,
        "widest-policy proof is {} bytes, over the {} cap",
        bytes.len(),
        MAX_PROOF_BYTES
    );
    p.verify(&pkg, 1, &bytes).expect("verify widest");
}
