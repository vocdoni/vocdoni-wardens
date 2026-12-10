//! Native Decaps (the model the circuit's witness follows) against ml-kem through wardens-crypto
//! (SPEC.md "Complaint proofs" differential), on random keys and valid, bit-flipped, overwritten
//! and random ciphertexts: 2,880 cases.
use wardens_complaint::native::{Ciphertext, PublicKey, SecretKey, decaps, encrypt, g};
use wardens_crypto::{Ciphertext as WCt, KemDecapsKey, KemSeed};

fn xorshift(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

#[test]
fn native_decaps_matches_ml_kem_on_random_inputs() {
    let mut s = 0x9E3779B97F4A7C15u64;
    let (mut valid, mut invalid) = (0, 0);
    for key in 0..24u8 {
        let mut sb = [0u8; 64];
        sb.iter_mut().for_each(|b| *b = xorshift(&mut s) as u8);
        let seed = KemSeed::from_bytes(&sb);
        let dk = KemDecapsKey::from_seed(&seed);
        let ek = dk.encaps_key().to_bytes();
        let pk = PublicKey::from_bytes(&ek).unwrap();
        let sk = SecretKey::from_seed(&seed, &pk).unwrap();
        for case in 0..120u32 {
            let mut m = [0u8; 32];
            m.iter_mut().for_each(|b| *b = xorshift(&mut s) as u8);
            let (_, r) = g(&m, &pk.h_ek);
            let mut ct = encrypt(&pk, &m, &r);
            match case % 4 {
                0 => {}
                1 => {
                    let at = (xorshift(&mut s) as usize) % ct.len();
                    ct[at] ^= 1 << (xorshift(&mut s) % 8);
                }
                2 => {
                    for _ in 0..3 {
                        let at = (xorshift(&mut s) as usize) % ct.len();
                        ct[at] = xorshift(&mut s) as u8;
                    }
                }
                _ => ct.iter_mut().for_each(|b| *b = xorshift(&mut s) as u8),
            }
            let want = dk.decaps(&WCt::from_slice(&ct).unwrap());
            let c = Ciphertext::from_bytes(&ct).unwrap();
            let got = decaps(&pk, &sk, &c);
            assert_eq!(&got[..], &want.as_bytes()[..], "key {key} case {case}");
            let (kp, _) = g(&wardens_complaint::native::decrypt(&sk, &c), &pk.h_ek);
            if kp == got { valid += 1 } else { invalid += 1 }
        }
    }
    // Both branches of Decaps are exercised: about a quarter re-encrypt.
    assert!(
        valid >= 600 && invalid >= 1800,
        "valid {valid}, invalid {invalid}"
    );
}
