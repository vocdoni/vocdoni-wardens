//! AC-U1: Goldilocks field axioms, canonical encoding round trip, non-canonical rejection.
use proptest::prelude::*;
use wardens_crypto::{Fp, P};

fn fp() -> impl Strategy<Value = Fp> {
    prop_oneof![
        (0..P).prop_map(|v| Fp::from_canonical(v).unwrap()),
        Just(Fp::ZERO),
        Just(Fp::ONE),
        Just(Fp::from_canonical(P - 1).unwrap()),
        Just(Fp::from_canonical(P - 2).unwrap()),
        Just(Fp::from_canonical(1 << 32).unwrap()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn field_add_mul_commutative_associative(a in fp(), b in fp(), c in fp()) {
        prop_assert_eq!(a + b, b + a);
        prop_assert_eq!(a * b, b * a);
        prop_assert_eq!((a + b) + c, a + (b + c));
        prop_assert_eq!((a * b) * c, a * (b * c));
    }

    #[test]
    fn field_distributive_identities_inverses(a in fp(), b in fp(), c in fp()) {
        prop_assert_eq!(a * (b + c), a * b + a * c);
        prop_assert_eq!(a + Fp::ZERO, a);
        prop_assert_eq!(a * Fp::ONE, a);
        prop_assert_eq!(a + (-a), Fp::ZERO);
        prop_assert_eq!(a - b, a + (-b));
        if a != Fp::ZERO {
            prop_assert_eq!(a * a.inverse().unwrap(), Fp::ONE);
        }
    }

    #[test]
    fn field_matches_u128_reference(a in fp(), b in fp()) {
        let p = u128::from(P);
        prop_assert_eq!(u128::from((a + b).value()), (u128::from(a.value()) + u128::from(b.value())) % p);
        prop_assert_eq!(u128::from((a * b).value()), (u128::from(a.value()) * u128::from(b.value())) % p);
        prop_assert_eq!(u128::from((a - b).value()), (u128::from(a.value()) + p - u128::from(b.value())) % p);
    }

    #[test]
    fn field_encoding_round_trip(a in fp()) {
        prop_assert_eq!(Fp::from_le_bytes(a.to_le_bytes()).unwrap(), a);
        prop_assert_eq!(Fp::from_le_slice(&a.to_le_bytes()).unwrap(), a);
    }

    #[test]
    fn field_rejects_non_canonical(v in P..=u64::MAX) {
        prop_assert!(Fp::from_le_bytes(v.to_le_bytes()).is_err());
        prop_assert!(Fp::from_canonical(v).is_none());
    }

    #[test]
    fn field_reduction_helpers(v in any::<u64>(), w in any::<u128>()) {
        prop_assert_eq!(Fp::from_u64_reduced(v).value(), v % P);
        prop_assert_eq!(u128::from(Fp::from_u128_reduced(w).value()), w % u128::from(P));
    }
}

#[test]
fn field_constants_and_wrong_lengths() {
    assert_eq!(
        P,
        (1u64 << 63) - (1u64 << 31) + (1u64 << 63) - (1u64 << 31) + 1
    );
    assert!(Fp::from_le_slice(&[0u8; 7]).is_err());
    assert!(Fp::from_le_slice(&[0u8; 9]).is_err());
    assert_eq!(Fp::ZERO.inverse(), None);
    assert_eq!(Fp::from_canonical(P - 1).unwrap() + Fp::ONE, Fp::ZERO);
}
