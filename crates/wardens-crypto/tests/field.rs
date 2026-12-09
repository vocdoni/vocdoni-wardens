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

const EPSILON: u64 = 0xFFFF_FFFF;

/// Boundary values of the reduction: 0, 1, p−1, p−2, 2^32, 2^63 and ε = 2^32 − 1.
fn edges() -> [Fp; 7] {
    [0, 1, P - 1, P - 2, 1 << 32, 1 << 63, EPSILON].map(|v| Fp::from_canonical(v).unwrap())
}

fn add_ref(a: Fp, b: Fp) -> u64 {
    ((u128::from(a.value()) + u128::from(b.value())) % u128::from(P)) as u64
}

fn sub_ref(a: Fp, b: Fp) -> u64 {
    ((u128::from(a.value()) + u128::from(P) - u128::from(b.value())) % u128::from(P)) as u64
}

fn neg_ref(a: Fp) -> u64 {
    ((u128::from(P) - u128::from(a.value())) % u128::from(P)) as u64
}

fn mul_ref(a: Fp, b: Fp) -> u64 {
    ((u128::from(a.value()) * u128::from(b.value())) % u128::from(P)) as u64
}

fn signed_ref(x: i64) -> u64 {
    i128::from(x).rem_euclid(i128::from(P)) as u64
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn mul_matches_the_u128_reference(a in fp(), b in fp()) {
        prop_assert_eq!((a * b).value(), mul_ref(a, b));
        for e in edges() {
            prop_assert_eq!((a * e).value(), mul_ref(a, e));
        }
    }

    #[test]
    fn add_sub_neg_match_the_reference(a in fp(), b in fp()) {
        prop_assert_eq!((a + b).value(), add_ref(a, b));
        prop_assert_eq!((a - b).value(), sub_ref(a, b));
        prop_assert_eq!((-a).value(), neg_ref(a));
        for e in edges() {
            prop_assert_eq!((a + e).value(), add_ref(a, e));
            prop_assert_eq!((e - a).value(), sub_ref(e, a));
        }
    }

    #[test]
    fn from_signed_matches_the_reference_on_random_inputs(x in any::<i64>()) {
        prop_assert_eq!(Fp::from_signed(x).value(), signed_ref(x));
    }
}

#[test]
fn edges_match_the_reference() {
    for a in edges() {
        assert_eq!((-a).value(), neg_ref(a));
        for b in edges() {
            assert_eq!((a + b).value(), add_ref(a, b), "{a:?} + {b:?}");
            assert_eq!((a - b).value(), sub_ref(a, b), "{a:?} - {b:?}");
            assert_eq!((a * b).value(), mul_ref(a, b), "{a:?} * {b:?}");
        }
    }
}

#[test]
fn from_signed_matches_the_reference() {
    for x in [
        0,
        1,
        -1,
        127,
        -127,
        1 << 31,
        -(1 << 31),
        i64::MIN,
        i64::MIN + 1,
        i64::MAX,
    ] {
        assert_eq!(Fp::from_signed(x).value(), signed_ref(x), "{x}");
    }
    assert_eq!(Fp::from_signed(-127) + Fp::from_signed(127), Fp::ZERO);
}

#[test]
fn ct_eq_and_conditional_select() {
    use subtle::{ConditionallySelectable, ConstantTimeEq};
    let (a, b) = (Fp::from_signed(-5), Fp::from_signed(7));
    assert!(bool::from(a.ct_eq(&a)));
    assert!(!bool::from(a.ct_eq(&b)));
    assert_eq!(Fp::conditional_select(&a, &b, 0.into()), a);
    assert_eq!(Fp::conditional_select(&a, &b, 1.into()), b);
}

/// `src/field.rs` outside its test module has no `%`: a library division is variable time.
#[test]
fn field_source_has_no_modulo() {
    let src =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/field.rs")).unwrap();
    let mut scanned = 0;
    for (n, line) in src.lines().enumerate() {
        if line.trim_start().starts_with("#[cfg(test)]") {
            break;
        }
        let code = line.split("//").next().unwrap_or("");
        assert!(!code.contains('%'), "src/field.rs:{}: {line}", n + 1);
        scanned += 1;
    }
    assert!(scanned > 100, "the scan stopped early");
}
