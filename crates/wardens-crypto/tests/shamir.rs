//! AC-U2: Shamir properties (paper Lemma 1, Prop. 1 / Cor. 1, Lemma 2 via the explicit Delta_T shift).
use proptest::prelude::*;
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::{
    CryptoError, Fp, P, eval_poly, interpolate_at, lagrange_coefficients, reconstruct, share,
    share_with_coeffs,
};

/// All subsets of {1..nu} with exactly `k` elements (nu <= 16).
fn subsets(nu: u8, k: u8) -> Vec<Vec<u8>> {
    (0u32..(1 << nu))
        .filter(|m| m.count_ones() == u32::from(k))
        .map(|m| (1..=nu).filter(|i| m & (1 << (i - 1)) != 0).collect())
        .collect()
}

fn points(shares: &[Fp], idx: &[u8]) -> Vec<(u8, Fp)> {
    idx.iter()
        .map(|&i| (i, shares[usize::from(i) - 1]))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn shamir_every_theta_subset_reconstructs(seed in any::<u64>(), nu in 1u8..=16, t in 0u8..16, s in 0..P) {
        let theta = 1 + t % nu;
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let secret = Fp::from_canonical(s).unwrap();
        let shares = share(secret, theta, nu, &mut rng).unwrap();
        prop_assert_eq!(shares.len(), usize::from(nu));
        // Cap the work for wide committees: check at most 200 subsets.
        for idx in subsets(nu, theta).into_iter().take(200) {
            prop_assert_eq!(reconstruct(&points(&shares, &idx)).unwrap(), secret);
        }
    }

    #[test]
    fn shamir_sum_of_sharings_reconstructs_sum(seed in any::<u64>(), nu in 2u8..=16, t in 0u8..16, n in 1usize..20) {
        let theta = 1 + t % nu;
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let mut sum_secret = Fp::ZERO;
        let mut sum_shares = vec![Fp::ZERO; usize::from(nu)];
        for _ in 0..n {
            let s = Fp::random(&mut rng);
            sum_secret += s;
            let sh = share(s, theta, nu, &mut rng).unwrap();
            for (acc, x) in sum_shares.iter_mut().zip(sh.iter()) { *acc += *x; }
        }
        let idx: Vec<u8> = (1..=theta).collect();
        prop_assert_eq!(reconstruct(&points(&sum_shares, &idx)).unwrap(), sum_secret);
        let idx_hi: Vec<u8> = (nu - theta + 1..=nu).collect();
        prop_assert_eq!(reconstruct(&points(&sum_shares, &idx_hi)).unwrap(), sum_secret);
    }

    /// Lemma 2: for |T| < theta, the shares on T are consistent with every secret s'.
    /// Delta_T(x) = (s' - s) * prod_{t in T} (x - t) / (0 - t) has degree |T| <= theta - 1,
    /// vanishes on T and shifts the secret to s'.
    #[test]
    fn shamir_fewer_than_theta_consistent_with_every_secret(seed in any::<u64>(), nu in 2u8..=16, t in 0u8..16, s2 in 0..P) {
        let theta = 2 + t % (nu - 1);
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let secret = Fp::random(&mut rng);
        let other = Fp::from_canonical(s2).unwrap();
        let shares = share(secret, theta, nu, &mut rng).unwrap();
        let tset: Vec<u8> = (1..theta).collect(); // |T| = theta - 1
        let delta = |x: Fp| -> Fp {
            tset.iter().fold(other - secret, |acc, &ti| {
                let ti = Fp::from(ti);
                acc * (x - ti) * (-ti).inverse().unwrap()
            })
        };
        let shifted: Vec<Fp> = (1..=nu).map(|i| shares[usize::from(i) - 1] + delta(Fp::from(i))).collect();
        for &ti in &tset {
            prop_assert_eq!(shifted[usize::from(ti) - 1], shares[usize::from(ti) - 1]);
        }
        let idx: Vec<u8> = (nu - theta + 1..=nu).collect();
        prop_assert_eq!(reconstruct(&points(&shifted, &idx)).unwrap(), other);
        let mut with_t = tset.clone();
        with_t.push(nu);
        prop_assert_eq!(reconstruct(&points(&shifted, &with_t)).unwrap(), other);
    }
}

#[test]
fn shamir_interpolate_matches_eval() {
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let coeffs: Vec<Fp> = (0..4).map(|_| Fp::random(&mut rng)).collect();
    let pts: Vec<(u8, Fp)> = [2u8, 5, 9, 11]
        .iter()
        .map(|&x| (x, eval_poly(&coeffs, Fp::from(x))))
        .collect();
    for x in [0u8, 1, 3, 16] {
        assert_eq!(
            interpolate_at(&pts, Fp::from(x)).unwrap(),
            eval_poly(&coeffs, Fp::from(x))
        );
    }
}

#[test]
fn shamir_rejects_bad_inputs() {
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    assert!(matches!(
        share(Fp::ONE, 0, 3, &mut rng),
        Err(CryptoError::InvalidThreshold)
    ));
    assert!(matches!(
        share(Fp::ONE, 4, 3, &mut rng),
        Err(CryptoError::InvalidThreshold)
    ));
    assert!(matches!(
        share_with_coeffs(Fp::ONE, 0, 0, &mut rng),
        Err(CryptoError::InvalidThreshold)
    ));
    assert!(matches!(reconstruct(&[]), Err(CryptoError::NoPoints)));
    assert!(matches!(
        lagrange_coefficients(&[], Fp::ZERO),
        Err(CryptoError::NoPoints)
    ));
    assert!(matches!(
        reconstruct(&[(0, Fp::ONE)]),
        Err(CryptoError::ZeroIndex)
    ));
    assert!(matches!(
        reconstruct(&[(2, Fp::ONE), (0, Fp::ONE)]),
        Err(CryptoError::ZeroIndex)
    ));
    assert!(matches!(
        reconstruct(&[(1, Fp::ONE), (1, Fp::ONE)]),
        Err(CryptoError::DuplicateIndex(1))
    ));
    assert!(matches!(
        interpolate_at(&[(7, Fp::ONE), (3, Fp::ONE), (7, Fp::ZERO)], Fp::ONE),
        Err(CryptoError::DuplicateIndex(7))
    ));
}
